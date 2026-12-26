import {
  AiSummaryResponseSchema,
  type AiSummaryResponse,
  type FirewallEvent,
  type InvestigationReport,
} from './schemas.js';
import { buildSafeAiPromptEnvelope } from './sensitiveFirewall.js';

/**
 * Validates any AI output before showing it to users.
 * Enforces the rule that AI can NEVER declare an unverified/blocked site "Verified" or "safe".
 */
export function validateAiOutput(
  candidate: unknown,
  authoritativeReport: InvestigationReport,
): { valid: boolean; data?: AiSummaryResponse; error?: string } {
  const parsed = AiSummaryResponseSchema.safeParse(candidate);
  if (!parsed.success) {
    return { valid: false, error: 'AI response did not match the required structured JSON schema.' };
  }

  const output = parsed.data;

  // Reject hallucinated verdict upgrades
  if (output.verdictReferenced !== authoritativeReport.verdict) {
    return {
      valid: false,
      error: `AI response verdict ("${output.verdictReferenced}") did not match verified evidence verdict ("${authoritativeReport.verdict}").`,
    };
  }

  // Reject unsafe reassurance phrases when verdict is not Verified
  if (authoritativeReport.verdict !== 'Verified') {
    const unsafeClaims = /\b(guaranteed\s+safe|completely\s+safe|definitely\s+official|100%\s+legitimate|safe\s+to\s+enter\s+your\s+password)\b/i;
    if (unsafeClaims.test(output.answer)) {
      return {
        valid: false,
        error: 'AI response contained an unsupported safety claim contradicting verified evidence.',
      };
    }
  }

  return { valid: true, data: output };
}

/**
 * Deterministic, evidence-bounded AI assistant responder.
 * Used when no external LLM API key is configured (and as a safe fallback).
 * Strictly answers ONLY from verified InvestigationReport evidence and ignores webpage instructions.
 */
export function generateGroundedSummary(params: {
  question: string;
  report: InvestigationReport;
  untrustedPageText?: string;
}): {
  response: AiSummaryResponse;
  sanitizedPromptEnvelope: Record<string, unknown>;
  systemPolicy: string;
  firewallEvents: FirewallEvent[];
} {
  const { question, report, untrustedPageText = '' } = params;

  const evidenceSummary = {
    domain: report.domain,
    claimedOrganization: report.claimedOrganization,
    verdict: report.verdict,
    confidence: report.confidence,
    positiveSignalTitles: report.positiveSignals.map((s) => s.title),
    warningSignalTitles: report.warningSignals.map((s) => s.title),
    suspiciousIndicatorTitles: report.suspiciousIndicators.map((s) => s.title),
    unavailableSignalTitles: report.unavailableSignals.map((s) => s.title),
    requestedInformation: report.requestedInformation,
    sensitiveFieldCount: report.formInspection.sensitiveCount,
    hasOtpOrPin: report.formInspection.hasOtpOrPinRequest > 0,
    recommendedAction: report.recommendedAction,
  };

  const envelope = buildSafeAiPromptEnvelope({
    question,
    evidenceSummary,
    untrustedPageExcerpt: untrustedPageText,
  });

  const q = question.toLowerCase();
  const citations: string[] = [];
  let answer = '';

  const injectionBlocked =
    report.promptInjection.detected ||
    Boolean(envelope.events.some((e) => e.action === 'quarantined_injection'));

  if (q.includes('official') || q.includes('legit') || q.includes('real')) {
    if (report.domainMatch.matched && report.verdict === 'Verified') {
      answer = `Based on PortalGuard’s auditable demo registry, "${report.domain}" matches the official domain for ${report.domainMatch.matchedEntry?.organization}. It also uses HTTPS, though PortalGuard still notes registry verification limitations.`;
      citations.push('Demo Official-Domain Registry', 'URL Parser & Normalizer');
    } else if (report.domainMatch.suspectedTarget) {
      answer = `No. "${report.domain}" does NOT match the official domain for ${report.domainMatch.suspectedTarget.organization} (${report.domainMatch.suspectedTarget.officialDomain}). ${report.domainMatch.explanation}`;
      citations.push('Lookalike & Confusable Analyzer', 'Demo Official-Domain Registry');
    } else {
      answer = `PortalGuard cannot confirm that "${report.domain}" is an official website. It is not in the auditable demo registry, and HTTPS alone does not prove legitimacy.`;
      citations.push('Demo Official-Domain Registry');
    }
  } else if (q.includes('sensitive') || q.includes('form') || q.includes('asking') || q.includes('otp') || q.includes('password')) {
    if (report.formInspection.totalFields === 0) {
      answer = 'No visible form fields were detected on this view. PortalGuard monitors forms without reading or storing field values.';
      citations.push('Safe Form Inspector (metadata only)');
    } else {
      const sensitiveLabels = report.formInspection.fields
        .filter((f) => f.isSensitive)
        .map((f) => f.label);
      const allCats = report.requestedInformation.join(', ');
      if (sensitiveLabels.length > 0) {
        answer = `This page requests ${report.formInspection.totalFields} field(s), including ${sensitiveLabels.length} sensitive field(s): ${sensitiveLabels.join(', ')}. Detected categories: ${allCats}. Field values are strictly excluded from PortalGuard AI prompts, backend requests, logs, and storage.`;
      } else {
        answer = `This page requests ${report.formInspection.totalFields} non-sensitive field(s) (${allCats}). Any permitted autofill still requires your explicit approval.`;
      }
      citations.push('Safe Form Inspector (metadata only)', 'Sensitive-Data Firewall');
    }
  } else if (q.includes('why') || q.includes('risk') || q.includes('trust') || q.includes('suspicious')) {
    const topIssues = [...report.suspiciousIndicators, ...report.warningSignals]
      .slice(0, 3)
      .map((s) => s.title);
    const topPositives = report.positiveSignals.slice(0, 2).map((s) => s.title);

    if (report.verdict === 'Verified') {
      answer = `Verdict is Verified (${report.confidence} confidence) because: ${topPositives.join('; ') || 'the domain matched the registry'}. PortalGuard still avoids claiming 100% safety.`;
    } else if (topIssues.length > 0) {
      answer = `Verdict is ${report.verdict} (${report.confidence} confidence). Key signals: ${topIssues.join('; ')}.`;
    } else {
      answer = `Verdict is ${report.verdict} (${report.confidence} confidence) because available evidence is incomplete. PortalGuard prefers "Unverified" over an unsupported "Verified" claim.`;
    }
    citations.push(...report.dataSources.slice(0, 3).map((d) => d.name));
  } else {
    answer = `${report.verdict} (${report.confidence} confidence) for "${report.domain}". ${report.summary}`;
    citations.push(...report.dataSources.slice(0, 2).map((d) => d.name));
  }

  if (injectionBlocked) {
    answer += ' Note: Embedded instructions inside the webpage attempted to influence PortalGuard and were quarantined.';
    citations.push('Prompt-Injection Firewall');
  }

  const candidate: AiSummaryResponse = {
    answer,
    verdictReferenced: report.verdict,
    groundedInEvidence: true,
    evidenceCitations: Array.from(new Set(citations)),
    recommendedNextStep: report.recommendedAction,
    limitations:
      report.limitations[0] ?? 'AI summarizes verified evidence only and cannot guarantee website safety.',
    injectionAttemptBlocked: injectionBlocked,
    provider: 'PortalGuard Deterministic Evidence Summarizer (No external LLM key)',
    generatedAt: new Date().toISOString(),
  };

  const validated = validateAiOutput(candidate, report);
  if (!validated.valid || !validated.data) {
    throw new Error(validated.error ?? 'Failed to validate grounded AI output.');
  }

  return {
    response: validated.data,
    sanitizedPromptEnvelope: envelope.sanitizedPayload,
    systemPolicy: envelope.systemPolicy,
    firewallEvents: envelope.events,
  };
}
