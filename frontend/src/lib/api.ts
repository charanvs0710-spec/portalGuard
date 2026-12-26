import { generateGroundedSummary } from '@shared/aiSummarizer.js';
import { OfficialWebsiteDiscovery } from '@shared/officialWebsiteDiscovery.js';
import { OFFICIAL_DOMAIN_REGISTRY } from '@shared/officialRegistry.js';
import type {
  AiSummaryResponse,
  ApprovalEvent,
  DiscoveryResult,
  FirewallEvent,
  FormFieldMetadata,
  InvestigationReport,
  OfficialDomainEntry,
} from '@shared/schemas.js';
import { scrubPayload } from '@shared/sensitiveFirewall.js';
import { buildInvestigationReport, MockThreatIntelAdapter } from '@shared/verdictEngine.js';
import { parseAndNormalizeUrl } from '@shared/urlAnalyzer.js';

export type ConnectionMode = 'live' | 'offline' | 'error';

export interface DiscoverApiResult {
  result: DiscoveryResult;
  sourceMode: 'backend' | 'local_fallback';
  backendUnavailable: boolean;
  notice?: string;
}

const localDiscoveryService = new OfficialWebsiteDiscovery();

export interface InvestigateResult {
  report: InvestigationReport;
  firewallEvents: FirewallEvent[];
  sourceMode: 'backend' | 'local_fallback';
  notice?: string;
}

export interface AiQueryResult {
  response: AiSummaryResponse;
  sanitizedPromptEnvelope: Record<string, unknown>;
  systemPolicy: string;
  firewallEvents: FirewallEvent[];
  sourceMode: 'backend' | 'local_fallback';
}

const localThreatIntel = new MockThreatIntelAdapter();

/**
 * Strips any accidental sensitive properties BEFORE leaving the browser.
 * Only strict FormFieldMetadata descriptors are allowed over the network.
 */
function sanitizeFieldsForNetwork(fields: FormFieldMetadata[]): {
  safeFields: FormFieldMetadata[];
  events: FirewallEvent[];
} {
  const events: FirewallEvent[] = [];
  const safeFields: FormFieldMetadata[] = fields.map((f) => {
    const scrub = scrubPayload(f, 'backend_request');
    events.push(...scrub.events);
    return {
      id: f.id,
      name: f.name ?? '',
      label: f.label ?? '',
      type: f.type ?? 'text',
      autocomplete: f.autocomplete ?? '',
      placeholder: f.placeholder ?? '',
      required: Boolean(f.required),
      formAction: f.formAction ?? '',
    };
  });
  return { safeFields, events };
}

export async function runInvestigation(params: {
  url: string;
  claimedOrganization?: string;
  fields: FormFieldMetadata[];
  untrustedPageText: string;
  redirectChain?: string[];
  storeHistory: boolean;
  mode: ConnectionMode;
}): Promise<InvestigateResult> {
  if (params.mode === 'error') {
    throw new Error('Simulated backend error (503 Service Unavailable). Retry or switch to Offline Fallback mode.');
  }

  const { safeFields, events: outboundEvents } = sanitizeFieldsForNetwork(params.fields);

  if (params.mode === 'live') {
    try {
      const controller = new AbortController();
      const timeout = window.setTimeout(() => controller.abort(), 3500);
      const res = await fetch('/api/investigate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          url: params.url,
          claimedOrganization: params.claimedOrganization,
          fields: safeFields,
          untrustedPageText: params.untrustedPageText,
          redirectChain: params.redirectChain,
          storeHistory: params.storeHistory,
        }),
      });
      window.clearTimeout(timeout);

      if (!res.ok) {
        const errBody = await res.json().catch(() => ({}));
        throw new Error((errBody as { error?: string }).error || `Backend returned HTTP ${res.status}`);
      }

      const data = (await res.json()) as {
        report: InvestigationReport;
        firewallEvents: FirewallEvent[];
      };
      return {
        report: data.report,
        firewallEvents: [...outboundEvents, ...data.firewallEvents],
        sourceMode: 'backend',
      };
    } catch {
      // Graceful fallback keeps PortalGuard usable when backend is offline
      const parsed = parseAndNormalizeUrl(params.url);
      const threatIntelResult = await localThreatIntel.lookup(params.url, parsed.hostname);
      const local = buildInvestigationReport({
        url: params.url,
        claimedOrganization: params.claimedOrganization,
        fields: safeFields,
        untrustedPageText: params.untrustedPageText,
        redirectChain: params.redirectChain,
        threatIntelResult,
      });
      return {
        report: local.report,
        firewallEvents: [...outboundEvents, ...local.firewallEvents],
        sourceMode: 'local_fallback',
        notice: 'Backend API unavailable — using local PortalGuard security engine.',
      };
    }
  }

  // Offline mode: run pure shared engine locally
  const parsed = parseAndNormalizeUrl(params.url);
  const threatIntelResult = await localThreatIntel.lookup(params.url, parsed.hostname);
  const local = buildInvestigationReport({
    url: params.url,
    claimedOrganization: params.claimedOrganization,
    fields: safeFields,
    untrustedPageText: params.untrustedPageText,
    redirectChain: params.redirectChain,
    threatIntelResult,
  });

  return {
    report: local.report,
    firewallEvents: [...outboundEvents, ...local.firewallEvents],
    sourceMode: 'local_fallback',
    notice: 'Running in offline mode with local demo verification.',
  };
}

export async function queryAiAssistant(params: {
  question: string;
  report: InvestigationReport;
  untrustedPageText: string;
  mode: ConnectionMode;
}): Promise<AiQueryResult> {
  if (params.mode === 'live') {
    try {
      const res = await fetch('/api/ai/summarize', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          question: params.question,
          report: params.report,
          untrustedPageText: params.untrustedPageText,
        }),
      });
      if (res.ok) {
        const data = (await res.json()) as Omit<AiQueryResult, 'sourceMode'>;
        return { ...data, sourceMode: 'backend' };
      }
    } catch {
      // Fall back to local grounded summarizer
    }
  }

  const local = generateGroundedSummary({
    question: params.question,
    report: params.report,
    untrustedPageText: params.untrustedPageText,
  });
  return { ...local, sourceMode: 'local_fallback' };
}

export async function submitApprovalEvent(event: ApprovalEvent, mode: ConnectionMode): Promise<void> {
  if (mode !== 'live') return;
  try {
    await fetch('/api/approvals', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(event),
    });
  } catch {
    // Non-blocking in offline fallback
  }
}

export async function fetchRegistryEntries(mode: ConnectionMode): Promise<readonly OfficialDomainEntry[]> {
  if (mode === 'live') {
    try {
      const res = await fetch('/api/registry');
      if (res.ok) {
        const data = (await res.json()) as { entries: OfficialDomainEntry[] };
        return data.entries;
      }
    } catch {
      // Fallback to local registry
    }
  }
  return OFFICIAL_DOMAIN_REGISTRY;
}

/**
 * Demonstrates that the backend Sensitive-Data Firewall strictly rejects forbidden payloads.
 */
export async function testBackendFirewallRejection(): Promise<{
  blocked: boolean;
  message: string;
  blockedKeys: string[];
}> {
  const probePayload = {
    url: 'https://alerts.mybank-otp-confirm.com/step2',
    password: 'REDACTED_TEST_PASSWORD',
    otp: '123456',
    apiKey: 'sk-test-never-transmit',
  };

  try {
    const res = await fetch('/api/investigate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(probePayload),
    });
    const data = (await res.json()) as { error?: string; blockedKeys?: string[] };
    if (res.status === 400) {
      return {
        blocked: true,
        message: data.error ?? 'Backend rejected forbidden keys.',
        blockedKeys: data.blockedKeys ?? [],
      };
    }
    return {
      blocked: false,
      message: `Unexpected status ${res.status}`,
      blockedKeys: [],
    };
  } catch {
    const localScrub = scrubPayload(probePayload, 'backend_request');
    return {
      blocked: localScrub.blockedCount > 0,
      message: 'Backend offline — local Sensitive-Data Firewall stripped forbidden keys before transmission.',
      blockedKeys: localScrub.events.map((e) => e.fieldOrKey),
    };
  }
}

export async function discoverWebsites(
  query: string,
  mode: ConnectionMode,
): Promise<DiscoverApiResult> {
  if (mode === 'error') {
    throw new Error('Backend discovery service unavailable (simulated 503 error).');
  }

  if (mode === 'live') {
    try {
      const controller = new AbortController();
      const timeout = window.setTimeout(() => controller.abort(), 4000);
      const res = await fetch('/api/discover', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({ query }),
      });
      window.clearTimeout(timeout);

      if (!res.ok) {
        const errBody = await res.json().catch(() => ({}));
        throw new Error((errBody as { error?: string }).error || `Backend returned HTTP ${res.status}`);
      }

      const result = (await res.json()) as DiscoveryResult;
      return {
        result,
        sourceMode: 'backend',
        backendUnavailable: false,
      };
    } catch {
      const result = await localDiscoveryService.discoverOfficialWebsites(query);
      return {
        result,
        sourceMode: 'local_fallback',
        backendUnavailable: true,
        notice: 'Backend unavailable — running local Official Website Discovery with demo data.',
      };
    }
  }

  const result = await localDiscoveryService.discoverOfficialWebsites(query);
  return {
    result,
    sourceMode: 'local_fallback',
    backendUnavailable: false,
    notice: 'Offline mode — running local Official Website Discovery with demo data.',
  };
}
