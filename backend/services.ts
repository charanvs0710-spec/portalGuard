import fs from 'node:fs';
import path from 'node:path';
import {
  OfficialDomainsFileSchema,
  type ApprovalEvent,
  type InvestigationReport,
  type OfficialDomainEntry,
  type OfficialDomainFileRecord,
  type SecurityEvent,
} from '../shared/schemas.js';
import {
  BRAVE_SEARCH_DEFAULT_URL,
  BraveSearchProvider,
  DefaultThreatIntelProvider,
  FallbackSearchProvider,
  LiveSearchProvider,
  MockSearchProvider,
  RegistryOfficialSourceProvider,
  SharedDomainVerificationProvider,
  UnavailableSearchProvider,
  type SearchProvider,
} from '../shared/discoveryProviders.js';
import { OFFICIAL_DOMAIN_REGISTRY } from '../shared/officialRegistry.js';
import { OfficialWebsiteDiscovery } from '../shared/officialWebsiteDiscovery.js';
import { MockThreatIntelAdapter, UnavailableThreatIntelAdapter, type ThreatIntelAdapter } from '../shared/verdictEngine.js';

export interface BackendConfig {
  port: number;
  host: string;
  corsOrigin: string;
  threatIntelProvider: string;
  searchProvider: string;
  searchApiKey: string;
  searchApiUrl: string;
  searchTimeoutMs: number;
  searchMaxResults: number;
  discoveryCacheTtlMs: number;
  officialDomainsFile: string;
  rateLimitWindowMs: number;
  rateLimitMaxRequests: number;
}

export function loadConfig(): BackendConfig {
  return {
    port: Number(process.env.PORT ?? 4100),
    host: process.env.HOST ?? '127.0.0.1',
    corsOrigin: process.env.CORS_ORIGIN ?? 'http://localhost:5173',
    threatIntelProvider: process.env.THREAT_INTEL_PROVIDER ?? 'mock',
    searchProvider: process.env.SEARCH_PROVIDER ?? 'mock',
    searchApiKey: process.env.SEARCH_API_KEY ?? '',
    searchApiUrl: process.env.SEARCH_API_URL ?? '',
    searchTimeoutMs: Number(process.env.SEARCH_TIMEOUT_MS ?? 5000),
    searchMaxResults: Number(process.env.SEARCH_MAX_RESULTS ?? 8),
    discoveryCacheTtlMs: Number(process.env.DISCOVERY_CACHE_TTL_MS ?? 5 * 60_000),
    officialDomainsFile: process.env.OFFICIAL_DOMAINS_FILE ?? path.resolve(process.cwd(), 'data/official-domains.json'),
    rateLimitWindowMs: Number(process.env.RATE_LIMIT_WINDOW_MS ?? 60_000),
    rateLimitMaxRequests: Number(process.env.RATE_LIMIT_MAX_REQUESTS ?? 60),
  };
}

export function loadOfficialDomainsFile(filePath: string): {
  entries: readonly OfficialDomainEntry[];
  sourceRecords: readonly OfficialDomainFileRecord[];
  sourceName: string;
  isMock: boolean;
} {
  try {
    if (!fs.existsSync(filePath)) {
      return {
        entries: OFFICIAL_DOMAIN_REGISTRY,
        sourceRecords: [],
        sourceName: 'PortalGuard Auditable Official-Domain Registry (Demo)',
        isMock: true,
      };
    }
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    const parsed = OfficialDomainsFileSchema.safeParse(raw);
    if (!parsed.success) {
      return {
        entries: OFFICIAL_DOMAIN_REGISTRY,
        sourceRecords: [],
        sourceName: 'PortalGuard Auditable Official-Domain Registry (Demo)',
        isMock: true,
      };
    }

    const fileRecords = parsed.data.records.filter((r) => r.verificationStatus === 'verified');
    const mergedById = new Map<string, OfficialDomainEntry>();
    for (const existing of OFFICIAL_DOMAIN_REGISTRY) {
      mergedById.set(existing.id, existing);
    }
    for (const rec of fileRecords) {
      mergedById.set(rec.id, {
        id: rec.id,
        organization: rec.organization,
        category: rec.category,
        officialDomain: rec.domain,
        allowedSubdomains: rec.allowedSubdomains,
        aliases: rec.aliases,
        country: rec.country,
        verificationSource: rec.sourceName,
        lastAuditedAt: rec.lastVerifiedAt,
      });
    }

    return {
      entries: Array.from(mergedById.values()),
      sourceRecords: fileRecords,
      sourceName: `${parsed.data.sourceId} (v${parsed.data.schemaVersion})`,
      isMock: parsed.data.isDemoDataset,
    };
  } catch {
    return {
      entries: OFFICIAL_DOMAIN_REGISTRY,
      sourceRecords: [],
      sourceName: 'PortalGuard Auditable Official-Domain Registry (Demo)',
      isMock: true,
    };
  }
}

export function createThreatIntelAdapter(provider: string): ThreatIntelAdapter {
  if (provider === 'unavailable' || provider === 'none') {
    return new UnavailableThreatIntelAdapter();
  }
  return new MockThreatIntelAdapter();
}

export function createSearchProvider(
  config: Pick<
    BackendConfig,
    'searchProvider' | 'searchApiKey' | 'searchApiUrl' | 'searchTimeoutMs'
  > & { searchMaxResults?: number },
  options?: { allowLoopbackForTests?: boolean; fetchImpl?: typeof fetch },
): SearchProvider {
  const mode = config.searchProvider.toLowerCase().trim();

  if (mode === '' || mode === 'mock') {
    return new MockSearchProvider();
  }
  if (mode === 'unavailable' || mode === 'none') {
    return new UnavailableSearchProvider('Search provider is disabled via SEARCH_PROVIDER=unavailable.');
  }

  // Concrete provider: Brave Web Search API v1
  if (mode === 'brave') {
    if (!config.searchApiKey.trim()) {
      return new FallbackSearchProvider(
        new UnavailableSearchProvider(
          'SEARCH_PROVIDER="brave" is missing SEARCH_API_KEY; falling back to mock discovery.',
        ),
        new MockSearchProvider(),
      );
    }
    try {
      const brave = new BraveSearchProvider({
        apiKey: config.searchApiKey,
        apiUrl: config.searchApiUrl.trim() || BRAVE_SEARCH_DEFAULT_URL,
        count: config.searchMaxResults ?? 8,
        timeoutMs: config.searchTimeoutMs,
        fetchImpl: options?.fetchImpl,
        allowLoopbackForTests: options?.allowLoopbackForTests,
      });
      return new FallbackSearchProvider(brave, new MockSearchProvider());
    } catch (err) {
      const reason = err instanceof Error ? err.message : 'Invalid Brave Search configuration.';
      return new FallbackSearchProvider(
        new UnavailableSearchProvider(`Brave Search disabled: ${reason}`),
        new MockSearchProvider(),
      );
    }
  }

  // Generic configurable live provider adapter
  if (mode === 'generic' || mode === 'live') {
    if (!config.searchApiKey.trim() || !config.searchApiUrl.trim()) {
      return new FallbackSearchProvider(
        new UnavailableSearchProvider(
          `SEARCH_PROVIDER="${config.searchProvider}" is missing SEARCH_API_KEY or SEARCH_API_URL; falling back to mock discovery.`,
        ),
        new MockSearchProvider(),
      );
    }
    try {
      const live = new LiveSearchProvider({
        providerName: `Live Search (${config.searchProvider})`,
        apiUrl: config.searchApiUrl,
        apiKey: config.searchApiKey,
        timeoutMs: config.searchTimeoutMs,
        fetchImpl: options?.fetchImpl,
        allowLoopbackForTests: options?.allowLoopbackForTests,
      });
      return new FallbackSearchProvider(live, new MockSearchProvider());
    } catch (err) {
      const reason = err instanceof Error ? err.message : 'Invalid live search configuration.';
      return new FallbackSearchProvider(
        new UnavailableSearchProvider(`Live search disabled: ${reason}`),
        new MockSearchProvider(),
      );
    }
  }

  // Unknown provider value -> safe fallback (never crash the server)
  return new FallbackSearchProvider(
    new UnavailableSearchProvider(
      `Unsupported SEARCH_PROVIDER="${config.searchProvider}". Use "mock", "brave", "generic", or "unavailable".`,
    ),
    new MockSearchProvider(),
  );
}

export function createDiscoveryService(
  config: Pick<
    BackendConfig,
    'searchProvider' | 'searchApiKey' | 'searchApiUrl' | 'searchTimeoutMs' | 'officialDomainsFile'
  > & { searchMaxResults?: number },
  threatIntelAdapter: ThreatIntelAdapter,
  options?: { allowLoopbackForTests?: boolean; fetchImpl?: typeof fetch; searchProviderOverride?: SearchProvider },
): OfficialWebsiteDiscovery {
  const officialData = loadOfficialDomainsFile(config.officialDomainsFile);
  return new OfficialWebsiteDiscovery({
    searchProvider: options?.searchProviderOverride ?? createSearchProvider(config, options),
    officialSourceProvider: new RegistryOfficialSourceProvider(officialData.entries, {
      sourceRecords: officialData.sourceRecords,
      sourceName: officialData.sourceName,
      isMock: officialData.isMock,
    }),
    threatIntelProvider: new DefaultThreatIntelProvider(threatIntelAdapter),
    domainVerificationProvider: new SharedDomainVerificationProvider(officialData.entries),
  });
}

/**
 * Privacy-first in-memory store.
 * Browsing/investigation history is ONLY recorded when the user explicitly sets storeHistory=true.
 */
export class PrivacyStore {
  private readonly history: InvestigationReport[] = [];
  private readonly approvals: ApprovalEvent[] = [];
  private readonly securityEvents: SecurityEvent[] = [];
  private readonly maxItems = 50;

  addInvestigation(report: InvestigationReport, optIn: boolean): void {
    if (!optIn) return;
    this.history.unshift(report);
    if (this.history.length > this.maxItems) {
      this.history.pop();
    }
    this.addSecurityEvent({
      id: `evt-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      type: 'investigation',
      domain: report.domain,
      verdict: report.verdict,
      detail: `Opt-in investigation stored (${report.verdict}).`,
      timestamp: report.checkedAt,
    });
  }

  addApproval(event: ApprovalEvent): void {
    this.approvals.unshift(event);
    if (this.approvals.length > this.maxItems) {
      this.approvals.pop();
    }
    this.addSecurityEvent({
      id: `evt-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      type: event.decision === 'report' ? 'report' : 'approval',
      domain: event.domain,
      detail: `User selected "${event.decision}" for ${event.actionType} (${event.fieldIds.length} field(s)).`,
      timestamp: event.timestamp,
    });
  }

  addSecurityEvent(event: SecurityEvent): void {
    this.securityEvents.unshift(event);
    if (this.securityEvents.length > this.maxItems) {
      this.securityEvents.pop();
    }
  }

  getHistory(): InvestigationReport[] {
    return [...this.history];
  }

  getApprovals(): ApprovalEvent[] {
    return [...this.approvals];
  }

  getSecurityEvents(): SecurityEvent[] {
    return [...this.securityEvents];
  }

  clearAll(): void {
    this.history.length = 0;
    this.approvals.length = 0;
    this.securityEvents.length = 0;
  }
}
