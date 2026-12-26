import type {
  ConfidenceLevel,
  EvidenceSignal,
  FirewallEvent,
  FormFieldMetadata,
  InvestigationReport,
  ThreatIntelResult,
  Verdict,
} from './schemas.js';
import { inspectFormFields } from './formInspector.js';
import { matchOfficialDomain, OFFICIAL_DOMAIN_REGISTRY } from './officialRegistry.js';
import { detectPromptInjection } from './sensitiveFirewall.js';
import { analyzeRedirectChain, parseAndNormalizeUrl } from './urlAnalyzer.js';

export interface ThreatIntelAdapter {
  readonly name: string;
  lookup(url: string, hostname: string | null): Promise<ThreatIntelResult>;
}

const KNOWN_DEMO_BLOCKLIST = new Set([
  'paypa1-support.net',
  'mybank-otp-confirm.com',
  'ch4se-verify.com',
  'xn--pypal-4ve.com',
]);

/**
 * Deterministic mock threat-intelligence adapter for offline/MVP demos.
 * Clearly marks results with `isMock: true`. Never fabricates live API data.
 */
export class MockThreatIntelAdapter implements ThreatIntelAdapter {
  readonly name = 'Mock Threat-Intel Feed (Demo)';

  async lookup(_url: string, hostname: string | null): Promise<ThreatIntelResult> {
    const checkedAt = new Date().toISOString();
    if (!hostname) {
      return {
        provider: this.name,
        available: false,
        status: 'unavailable',
        flagged: false,
        threatTypes: [],
        summary: 'Threat-intelligence check skipped because hostname could not be parsed.',
        checkedAt,
        isMock: true,
      };
    }

    const lowered = hostname.toLowerCase();
    const matchedDomain = Array.from(KNOWN_DEMO_BLOCKLIST).find(
      (d) => lowered === d || lowered.endsWith(`.${d}`),
    );

    if (matchedDomain) {
      return {
        provider: this.name,
        available: true,
        status: 'confirmed',
        flagged: true,
        threatTypes: ['phishing', 'credential_harvesting'],
        summary: `Demo threat feed flagged "${matchedDomain}" for reported credential-phishing activity.`,
        checkedAt,
        isMock: true,
      };
    }

    // Unknown newly seen shop demo returns inconclusive (demonstrates realistic incomplete signal handling)
    if (lowered.includes('aurorastudio-crafts.shop')) {
      return {
        provider: this.name,
        available: true,
        status: 'inconclusive',
        flagged: false,
        threatTypes: [],
        summary: 'Insufficient reputation history in the demo threat feed for this recently observed domain.',
        checkedAt,
        isMock: true,
      };
    }

    return {
      provider: this.name,
      available: true,
      status: 'confirmed',
      flagged: false,
      threatTypes: [],
      summary: 'No phishing or malware hits in the demo threat-intelligence feed (mock data).',
      checkedAt,
      isMock: true,
    };
  }
}

/**
 * Adapter used when external threat intelligence is disabled or unreachable.
 */
export class UnavailableThreatIntelAdapter implements ThreatIntelAdapter {
  readonly name = 'External Threat-Intel Provider';

  async lookup(): Promise<ThreatIntelResult> {
    return {
      provider: this.name,
      available: false,
      status: 'unavailable',
      flagged: false,
      threatTypes: [],
      summary: 'External threat-intelligence API is not configured or temporarily unavailable. Verdict relies on local verification signals.',
      checkedAt: new Date().toISOString(),
      isMock: false,
    };
  }
}

export interface InvestigateOptions {
  url: string;
  claimedOrganization?: string;
  fields?: FormFieldMetadata[];
  untrustedPageText?: string;
  redirectChain?: string[];
  threatIntelResult?: ThreatIntelResult;
  registry?: typeof OFFICIAL_DOMAIN_REGISTRY;
}

let reportCounter = 0;

/**
 * Core pure evidence aggregation and verdict engine.
 * Enforces PortalGuard security rules:
 * - Only returns Verified, Caution, Unverified, or Blocked
 * - HTTPS alone NEVER produces Verified
 * - Incomplete evidence returns Unverified or Caution instead of guessing
 */
export function buildInvestigationReport(options: InvestigateOptions): {
  report: InvestigationReport;
  firewallEvents: FirewallEvent[];
} {
  const checkedAt = new Date().toISOString();
  reportCounter += 1;

  const urlInfo = parseAndNormalizeUrl(options.url);
  const registry = options.registry ?? OFFICIAL_DOMAIN_REGISTRY;
  const domainMatch = matchOfficialDomain(urlInfo, options.claimedOrganization, registry);
  const redirectAnalysis = analyzeRedirectChain(urlInfo.normalizedUrl ?? options.url, options.redirectChain);
  const formInspection = inspectFormFields(options.fields ?? []);
  const injectionResult = detectPromptInjection(options.untrustedPageText ?? '');

  const threatIntel: ThreatIntelResult =
    options.threatIntelResult ?? {
      provider: 'Threat-Intel Adapter',
      available: false,
      status: 'unavailable',
      flagged: false,
      threatTypes: [],
      summary: 'Live threat-intelligence lookup was not executed in this context.',
      checkedAt,
      isMock: false,
    };

  const positiveSignals: EvidenceSignal[] = [];
  const warningSignals: EvidenceSignal[] = [];
  const suspiciousIndicators: EvidenceSignal[] = [];
  const unavailableSignals: EvidenceSignal[] = [];
  const limitations: string[] = [];

  const pushSignal = (bucket: EvidenceSignal[], signal: Omit<EvidenceSignal, 'timestamp'>) => {
    bucket.push({ ...signal, timestamp: checkedAt });
  };

  // --- Malformed / dangerous URL ---
  if (!urlInfo.valid) {
    pushSignal(suspiciousIndicators, {
      id: 'url-invalid',
      category: 'url_structure',
      title: 'Malformed or unsupported URL',
      detail: urlInfo.error ?? 'URL could not be parsed safely.',
      severity: 'critical',
      status: 'confirmed',
      source: 'URL Parser & Normalizer',
    });

    return {
      report: {
        id: `inv-${Date.now()}-${reportCounter}`,
        url: options.url,
        normalizedUrl: null,
        domain: 'invalid',
        claimedOrganization: options.claimedOrganization || 'Unknown',
        verdict: 'Blocked',
        confidence: 'High',
        confidenceScore: 95,
        summary: 'This address is malformed or uses an unsupported scheme and cannot be safely opened or verified.',
        positiveSignals,
        warningSignals,
        suspiciousIndicators,
        unavailableSignals,
        requestedInformation: formInspection.requestedInfoSummary,
        domainMatch,
        urlInfo,
        redirectAnalysis,
        threatIntel,
        formInspection,
        promptInjection: injectionResult.finding,
        recommendedAction: 'Do not open or submit any information to this address.',
        recommendedSteps: [
          'Close this tab or verify the link from an official bookmark.',
          'Type the official organization web address manually into the browser.',
        ],
        limitations: ['Malformed URLs cannot be checked against external reputation feeds.'],
        dataSources: [
          { name: 'URL Parser & Normalizer', status: 'confirmed', timestamp: checkedAt },
        ],
        checkedAt,
      },
      firewallEvents: injectionResult.events,
    };
  }

  // --- Transport security (HTTPS ≠ legitimate) ---
  if (urlInfo.hasHttps) {
    pushSignal(positiveSignals, {
      id: 'tls-https',
      category: 'transport',
      title: 'Encrypted HTTPS connection',
      detail: 'Traffic uses HTTPS encryption. Note: HTTPS only protects data in transit and does NOT prove a website is official or trustworthy.',
      severity: 'info',
      status: 'confirmed',
      source: 'URL Parser & Normalizer',
    });
  } else {
    pushSignal(warningSignals, {
      id: 'tls-http',
      category: 'transport',
      title: 'Unencrypted HTTP connection',
      detail: 'This site does not use HTTPS. Never enter passwords, OTPs, personal data, or payment details over HTTP.',
      severity: 'warning',
      status: 'confirmed',
      source: 'URL Parser & Normalizer',
    });
  }

  // --- Registry & Lookalike Signals ---
  if (domainMatch.matchType === 'exact_official' || domainMatch.matchType === 'allowed_subdomain') {
    pushSignal(positiveSignals, {
      id: 'registry-match',
      category: 'registry',
      title: 'Matches auditable official-domain registry',
      detail: domainMatch.explanation,
      severity: 'positive',
      status: 'confirmed',
      source: domainMatch.matchedEntry?.verificationSource ?? 'Demo Official-Domain Registry',
    });
  } else if (domainMatch.matchType === 'lookalike_mismatch') {
    pushSignal(suspiciousIndicators, {
      id: 'registry-lookalike',
      category: 'lookalike',
      title: `Lookalike domain imitating ${domainMatch.suspectedTarget?.organization ?? 'known brand'}`,
      detail: domainMatch.explanation,
      severity: 'critical',
      status: 'confirmed',
      source: 'Lookalike & Confusable Analyzer',
    });
  } else if (domainMatch.matchType === 'subdomain_spoof') {
    pushSignal(suspiciousIndicators, {
      id: 'registry-subdomain-spoof',
      category: 'url_structure',
      title: 'Deceptive subdomain spoofing',
      detail: domainMatch.explanation,
      severity: 'warning',
      status: 'confirmed',
      source: 'Subdomain & Registry Analyzer',
    });
  } else {
    pushSignal(unavailableSignals, {
      id: 'registry-unlisted',
      category: 'registry',
      title: 'Not listed in demo official-domain registry',
      detail: domainMatch.explanation,
      severity: 'unavailable',
      status: 'inconclusive',
      source: 'Demo Official-Domain Registry',
    });
  }

  // --- URL structural risk signals ---
  if (urlInfo.hasPunycode || urlInfo.hasNonAsciiHost) {
    pushSignal(suspiciousIndicators, {
      id: 'url-homograph',
      category: 'homograph',
      title: 'Punycode / internationalized homograph risk',
      detail: 'Hostname contains punycode ("xn--") or non-ASCII characters that can visually imitate trusted Latin letters.',
      severity: 'critical',
      status: 'confirmed',
      source: 'Punycode & Homograph Detector',
    });
  }

  if (urlInfo.hasEmbeddedCredentials) {
    pushSignal(suspiciousIndicators, {
      id: 'url-embedded-creds',
      category: 'url_structure',
      title: 'Embedded username/password in URL',
      detail: 'The URL contains an "@" authority section that can disguise the real destination host. Credentials were stripped from normalized display.',
      severity: 'critical',
      status: 'confirmed',
      source: 'URL Parser & Normalizer',
    });
  }

  if (urlInfo.isIpAddress) {
    pushSignal(warningSignals, {
      id: 'url-ip-host',
      category: 'url_structure',
      title: 'Direct IP address used instead of domain name',
      detail: 'Legitimate consumer portals rarely ask users to sign in via a raw IP address.',
      severity: 'warning',
      status: 'confirmed',
      source: 'URL Parser & Normalizer',
    });
  }

  if (urlInfo.subdomains.length >= 3) {
    pushSignal(warningSignals, {
      id: 'url-deep-subdomains',
      category: 'url_structure',
      title: 'Deeply nested subdomains',
      detail: `Observed ${urlInfo.subdomains.length} subdomain levels (${urlInfo.subdomains.join('.')}). Attackers often hide fake brands on the left side of a URL.`,
      severity: 'warning',
      status: 'confirmed',
      source: 'URL Parser & Normalizer',
    });
  }

  if (urlInfo.suspiciousKeywordsInUrl.length > 0 && !domainMatch.matched) {
    pushSignal(warningSignals, {
      id: 'url-keywords',
      category: 'url_structure',
      title: 'Urgency or account-verification keywords in URL',
      detail: `Unverified URL contains sensitive action keywords: ${urlInfo.suspiciousKeywordsInUrl.join(', ')}.`,
      severity: 'warning',
      status: 'confirmed',
      source: 'URL Parser & Normalizer',
    });
  }

  // --- Redirect Signals ---
  if (!redirectAnalysis.available) {
    pushSignal(unavailableSignals, {
      id: 'redirect-unavailable',
      category: 'redirect',
      title: 'Redirect chain unavailable',
      detail: redirectAnalysis.summary,
      severity: 'unavailable',
      status: 'unavailable',
      source: redirectAnalysis.source,
    });
  } else if (redirectAnalysis.downgradedToHttp) {
    pushSignal(suspiciousIndicators, {
      id: 'redirect-downgrade',
      category: 'redirect',
      title: 'HTTPS downgraded to HTTP during redirect',
      detail: redirectAnalysis.summary,
      severity: 'critical',
      status: 'confirmed',
      source: redirectAnalysis.source,
    });
  } else if (redirectAnalysis.crossDomainRedirects > 0) {
    pushSignal(warningSignals, {
      id: 'redirect-cross-domain',
      category: 'redirect',
      title: 'Cross-domain redirect detected',
      detail: redirectAnalysis.summary,
      severity: 'warning',
      status: 'confirmed',
      source: redirectAnalysis.source,
    });
  } else {
    pushSignal(positiveSignals, {
      id: 'redirect-clean',
      category: 'redirect',
      title: 'Consistent redirect path',
      detail: redirectAnalysis.summary,
      severity: 'info',
      status: 'confirmed',
      source: redirectAnalysis.source,
    });
  }

  // --- Threat Intelligence Signals ---
  if (!threatIntel.available) {
    pushSignal(unavailableSignals, {
      id: 'ti-unavailable',
      category: 'threat_intel',
      title: 'Threat-intelligence provider unavailable',
      detail: threatIntel.summary,
      severity: 'unavailable',
      status: 'unavailable',
      source: threatIntel.provider,
    });
  } else if (threatIntel.flagged) {
    pushSignal(suspiciousIndicators, {
      id: 'ti-flagged',
      category: 'threat_intel',
      title: `Flagged by ${threatIntel.provider}`,
      detail: `${threatIntel.summary} Tags: ${threatIntel.threatTypes.join(', ')}.`,
      severity: 'critical',
      status: 'confirmed',
      source: threatIntel.provider,
    });
  } else if (threatIntel.status === 'inconclusive') {
    pushSignal(unavailableSignals, {
      id: 'ti-inconclusive',
      category: 'threat_intel',
      title: 'Threat-intelligence history inconclusive',
      detail: threatIntel.summary,
      severity: 'unavailable',
      status: 'inconclusive',
      source: threatIntel.provider,
    });
  } else {
    pushSignal(positiveSignals, {
      id: 'ti-clean',
      category: 'threat_intel',
      title: 'No hits in threat-intelligence feed',
      detail: threatIntel.summary,
      severity: 'info',
      status: 'confirmed',
      source: threatIntel.provider,
    });
  }

  // --- Form Risk Signals (metadata only; values never read) ---
  if (formInspection.sensitiveCount > 0) {
    const requestedTypes = formInspection.fields
      .filter((f) => f.isSensitive)
      .map((f) => f.label)
      .slice(0, 5)
      .join(', ');

    if (!domainMatch.matched) {
      pushSignal(suspiciousIndicators, {
        id: 'form-sensitive-unverified',
        category: 'form_risk',
        title: `Sensitive fields requested on unverified domain (${formInspection.sensitiveCount})`,
        detail: `Page requests sensitive data (${requestedTypes}) on a domain that is not verified as official. Values are strictly blocked from PortalGuard AI and logs.`,
        severity: formInspection.hasOtpOrPinRequest > 0 || formInspection.hasFinancialRequest ? 'critical' : 'warning',
        status: 'confirmed',
        source: 'Safe Form Inspector (metadata only)',
      });
    } else {
      pushSignal(warningSignals, {
        id: 'form-sensitive-official',
        category: 'form_risk',
        title: `Sensitive fields present (${formInspection.sensitiveCount})`,
        detail: `Page requests sensitive data (${requestedTypes}). Even on official domains, PortalGuard never reads, stores, or transmits field values.`,
        severity: 'info',
        status: 'confirmed',
        source: 'Safe Form Inspector (metadata only)',
      });
    }
  }

  // --- Prompt Injection Defense ---
  if (injectionResult.finding.detected) {
    pushSignal(suspiciousIndicators, {
      id: 'prompt-injection-blocked',
      category: 'prompt_injection',
      title: 'Embedded AI prompt-injection attempt quarantined',
      detail: injectionResult.finding.summary,
      severity: 'critical',
      status: 'confirmed',
      source: 'Prompt-Injection Firewall',
    });
  }

  // --- Determine Verdict (Strict Conservative Rules) ---
  let verdict: Verdict = 'Unverified';
  let confidence: ConfidenceLevel = 'Low';
  let confidenceScore = 40;

  const isCriticalLookalike =
    domainMatch.matchType === 'lookalike_mismatch' && domainMatch.similarityScore >= 0.72;
  const hasHighRiskSensitiveOnUntrusted =
    !domainMatch.matched && (formInspection.hasOtpOrPinRequest > 0 || formInspection.hasFinancialRequest);

  if (
    threatIntel.flagged ||
    isCriticalLookalike ||
    urlInfo.hasEmbeddedCredentials ||
    redirectAnalysis.downgradedToHttp ||
    (urlInfo.hasPunycode && !domainMatch.matched) ||
    (hasHighRiskSensitiveOnUntrusted &&
      (domainMatch.matchType === 'subdomain_spoof' || warningSignals.length > 0))
  ) {
    verdict = 'Blocked';
    confidence = threatIntel.flagged || isCriticalLookalike ? 'High' : 'Medium';
    confidenceScore = threatIntel.flagged && isCriticalLookalike ? 96 : isCriticalLookalike ? 90 : 84;
  } else if (
    domainMatch.matchType === 'subdomain_spoof' ||
    !urlInfo.hasHttps ||
    urlInfo.isIpAddress ||
    injectionResult.finding.detected ||
    (formInspection.sensitiveCount > 0 && !domainMatch.matched) ||
    redirectAnalysis.crossDomainRedirects > 0 ||
    (urlInfo.suspiciousKeywordsInUrl.length >= 2 && !domainMatch.matched)
  ) {
    verdict = 'Caution';
    confidence = 'Medium';
    confidenceScore = 70;
  } else if (
    (domainMatch.matchType === 'exact_official' || domainMatch.matchType === 'allowed_subdomain') &&
    urlInfo.hasHttps &&
    !threatIntel.flagged
  ) {
    verdict = 'Verified';
    confidence = threatIntel.available && threatIntel.status === 'confirmed' ? 'High' : 'Medium';
    confidenceScore = confidence === 'High' ? 92 : 76;
  } else {
    verdict = 'Unverified';
    confidence = 'Low';
    confidenceScore = 42;
  }

  // --- Limitations ---
  limitations.push('No automated check can guarantee a website is 100% safe or free from compromise.');
  if (threatIntel.isMock) {
    limitations.push('Threat-intelligence results come from a local demo feed, not a live external API.');
  }
  if (!threatIntel.available) {
    limitations.push('Live external threat-intelligence feeds were unavailable during this check.');
  }
  if (!redirectAnalysis.available) {
    limitations.push('Server-side redirect hops were not traced; only the visible destination URL was inspected.');
  }
  if (verdict === 'Verified') {
    limitations.push('Official domain match comes from PortalGuard’s auditable demo registry.');
  }

  // --- Calm, clear human summaries & recommended actions ---
  let summary = '';
  let recommendedAction = '';
  let recommendedSteps: string[] = [];

  if (verdict === 'Verified') {
    const org = domainMatch.matchedEntry?.organization ?? urlInfo.registeredDomain ?? 'this organization';
    summary = `This domain matches the audited official entry for ${org} and uses HTTPS encryption. PortalGuard still protects sensitive fields and will never auto-submit forms.`;
    recommendedAction = `Domain matches ${org}. Proceed carefully and confirm sensitive actions yourself.`;
    recommendedSteps = [
      'Confirm the address bar still matches the official domain before signing in.',
      'Enter passwords, OTPs, or identity details manually — PortalGuard will not read them.',
      'Do not share OTPs with anyone who contacts you by phone, SMS, or email.',
    ];
  } else if (verdict === 'Blocked') {
    const target = domainMatch.suspectedTarget;
    summary = target
      ? `Multiple high-risk indicators suggest this site may imitate ${target.organization} (${target.officialDomain}). Do not enter passwords, OTPs, PINs, or payment details.`
      : 'Critical phishing or structural risk indicators were detected. Avoid entering sensitive information on this site.';
    recommendedAction = target
      ? `Leave this page and visit ${target.officialDomain} directly.`
      : 'Close this page and do not submit any information.';
    recommendedSteps = [
      'Do not enter passwords, OTPs, PINs, card details, or ID numbers.',
      target
        ? `Open a new tab and manually navigate to https://${target.officialDomain}.`
        : 'Verify the organization’s official address using a saved bookmark or official app.',
      'If you already submitted credentials, change your password from an official device immediately.',
    ];
  } else if (verdict === 'Caution') {
    summary =
      'PortalGuard found warning signals that prevent confirming this page as safe. Proceed cautiously and verify who controls the registered domain before sharing information.';
    recommendedAction = 'Pause and independently verify this website before entering any personal or sensitive details.';
    recommendedSteps = [
      `Check the registered domain ("${urlInfo.registeredDomain}") rather than the left-hand subdomains.`,
      'Avoid entering passwords, OTPs, or financial information until ownership is confirmed.',
      'Use an official bookmark or contact the organization via a known phone number.',
    ];
  } else {
    summary =
      'This website uses HTTPS or standard URL syntax, but PortalGuard does not have enough verified evidence to confirm it is an official portal. HTTPS alone does not prove legitimacy.';
    recommendedAction = 'Unable to verify legitimacy. Avoid entering sensitive data until you confirm the site independently.';
    recommendedSteps = [
      'Look up the organization through an independent search or official app.',
      'Check independent reviews and contact details before making purchases or creating accounts.',
      'Prefer paying with methods that offer buyer protection rather than direct bank transfers.',
    ];
  }

  const dataSources: InvestigationReport['dataSources'] = [
    { name: 'URL Parser & Normalizer', status: 'confirmed', timestamp: checkedAt },
    {
      name: 'Demo Official-Domain Registry',
      status: domainMatch.matched ? 'confirmed' : 'inconclusive',
      timestamp: checkedAt,
      isMock: true,
    },
    {
      name: 'Safe Form Inspector (metadata only)',
      status: 'confirmed',
      timestamp: checkedAt,
    },
    {
      name: threatIntel.provider,
      status: threatIntel.status,
      timestamp: threatIntel.checkedAt,
      isMock: threatIntel.isMock,
    },
    {
      name: redirectAnalysis.source,
      status: redirectAnalysis.status,
      timestamp: redirectAnalysis.timestamp,
      isMock: redirectAnalysis.available,
    },
  ];

  const claimedOrganization =
    options.claimedOrganization ||
    domainMatch.matchedEntry?.organization ||
    domainMatch.suspectedTarget?.organization ||
    'Unconfirmed organization';

  const report: InvestigationReport = {
    id: `inv-${Date.now()}-${reportCounter}`,
    url: options.url,
    normalizedUrl: urlInfo.normalizedUrl,
    domain: urlInfo.registeredDomain ?? urlInfo.hostname ?? 'unknown',
    claimedOrganization,
    verdict,
    confidence,
    confidenceScore,
    summary,
    positiveSignals,
    warningSignals,
    suspiciousIndicators,
    unavailableSignals,
    requestedInformation: formInspection.requestedInfoSummary,
    domainMatch,
    urlInfo,
    redirectAnalysis,
    threatIntel,
    formInspection,
    promptInjection: injectionResult.finding,
    recommendedAction,
    recommendedSteps,
    limitations,
    dataSources,
    checkedAt,
  };

  return {
    report,
    firewallEvents: injectionResult.events,
  };
}
