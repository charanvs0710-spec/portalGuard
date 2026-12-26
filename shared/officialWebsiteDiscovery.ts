import type {
  DiscoveryApiState,
  DiscoveryCandidate,
  DiscoveryDataMode,
  DiscoveryInterpretation,
  DiscoveryRankTier,
  DiscoveryResult,
  DomainCategory,
  EvidenceSignal,
  OfficialDomainEntry,
  ParsedDiscoveryQuery,
} from './schemas.js';
import { generateGroundedSummary } from './aiSummarizer.js';
import {
  DefaultThreatIntelProvider,
  MockSearchProvider,
  normalizeUrlSafe,
  RegistryOfficialSourceProvider,
  SharedDomainVerificationProvider,
  type DomainVerificationProvider,
  type OfficialSourceProvider,
  type SearchProvider,
  type ThreatIntelProvider,
} from './discoveryProviders.js';
import { computeSimilarity, getDomainLabel, toConfusableSkeleton } from './urlAnalyzer.js';

const STOP_WORDS = new Set([
  'find',
  'the',
  'official',
  'website',
  'web',
  'site',
  'portal',
  'page',
  'login',
  'for',
  'of',
  'my',
  'a',
  'an',
  'genuine',
  'real',
  'verified',
  'trusted',
  'safe',
  'link',
  'url',
  'where',
  'is',
  'to',
  'application',
  'apply',
  'online',
  'go',
  'open',
  'me',
]);

const CATEGORY_HINTS: { category: DomainCategory; words: string[] }[] = [
  {
    category: 'government',
    words: ['government', 'gov', 'passport', 'tax', 'irs', 'ssa', 'social security', 'scholarship', 'hmrc', 'federal', 'ministry', 'incometax', 'itr'],
  },
  {
    category: 'banking',
    words: ['bank', 'banking', 'chase', 'paypal', 'mybank', 'payment', 'credit union', 'netbanking'],
  },
  {
    category: 'education',
    words: ['university', 'college', 'school', 'campus', 'student', 'mit', 'northstar', 'edu'],
  },
  {
    category: 'ai',
    words: ['chatgpt', 'openai', 'gemini', 'deepmind', 'ai', 'gpt'],
  },
  {
    category: 'shopping',
    words: ['shop', 'shopping', 'store', 'amazon', 'order', 'marketplace', 'crafts'],
  },
  {
    category: 'social_media',
    words: ['social', 'linkedin', 'github', 'network', 'profile'],
  },
];

const COUNTRY_HINTS: { country: string; patterns: RegExp[] }[] = [
  { country: 'IN', patterns: [/\bindia\b/i, /\bindian\b/i, /\bkarnataka\b/i, /\bpassport\s*seva\b/i, /\bincometax\b/i, /\b\.gov\.in\b/i] },
  { country: 'US', patterns: [/\busa?\b/i, /\bunited\s+states\b/i, /\birs\b/i, /\bssa\b/i, /\bfederal\b/i, /\b\.gov\b(?!\.)/i] },
  { country: 'UK', patterns: [/\buk\b/i, /\bunited\s+kingdom\b/i, /\bbritain\b/i, /\bhmrc\b/i, /\b\.gov\.uk\b/i] },
];

const SSP_INTERPRETATIONS: readonly DiscoveryInterpretation[] = [
  {
    id: 'ssp-karnataka',
    label: 'Karnataka State Scholarship Portal (India)',
    description: 'Government of Karnataka scholarship portal hosted on karnataka.gov.in.',
    category: 'government',
    country: 'IN',
    suggestedQuery: 'Official Karnataka SSP State Scholarship Portal India',
    exampleOfficialDomain: 'ssp.postmatric.karnataka.gov.in',
  },
  {
    id: 'ssp-us-social-security',
    label: 'Social Security Administration / My Social Security (US)',
    description: 'Users sometimes type SSP when looking for the US Social Security portal (SSA).',
    category: 'government',
    country: 'US',
    suggestedQuery: 'Official Social Security Administration ssa.gov website',
    exampleOfficialDomain: 'ssa.gov',
  },
  {
    id: 'ssp-state-other',
    label: 'Another State Scholarship or Student Portal',
    description: 'Regional education departments across different states/countries use the acronym SSP.',
    category: 'education',
    country: null,
    suggestedQuery: 'Official SSP scholarship portal <state or country>',
  },
  {
    id: 'ssp-enterprise',
    label: 'Self-Service Portal (Organization / Employer / Bank)',
    description: 'Many workplaces, universities, and service providers abbreviate their internal portal as SSP.',
    category: null,
    country: null,
    suggestedQuery: 'Official <organization name> self-service portal',
  },
];

const RANK_TIER_WEIGHT: Record<DiscoveryRankTier, number> = {
  exact_official: 1000,
  trusted_source: 800,
  strong_match: 600,
  search_only: 300,
  blocked_or_suspicious: 50,
};

function detectCategory(lower: string): DomainCategory | null {
  for (const hint of CATEGORY_HINTS) {
    if (hint.words.some((w) => lower.includes(w))) {
      return hint.category;
    }
  }
  return null;
}

function detectCountry(raw: string): string | null {
  for (const hint of COUNTRY_HINTS) {
    if (hint.patterns.some((rx) => rx.test(raw))) {
      return hint.country;
    }
  }
  return null;
}

const STATE_PATTERNS: { state: string; rx: RegExp }[] = [
  { state: 'Karnataka', rx: /\bkarnataka\b/i },
  { state: 'Maharashtra', rx: /\bmaharashtra\b/i },
  { state: 'California', rx: /\bcalifornia\b/i },
  { state: 'Texas', rx: /\btexas\b/i },
  { state: 'Massachusetts', rx: /\bmassachusetts\b/i },
];

const CITY_PATTERNS: { city: string; rx: RegExp }[] = [
  { city: 'Bengaluru', rx: /\b(bengaluru|bangalore)\b/i },
  { city: 'Mumbai', rx: /\bmumbai\b/i },
  { city: 'Delhi', rx: /\bdelhi\b/i },
  { city: 'Cambridge', rx: /\bcambridge\b/i },
];

const KNOWN_ABBREVIATIONS = ['ssp', 'ssa', 'irs', 'sbi', 'nsp', 'itr', 'mit', 'hmrc', 'kyc'];

function detectState(raw: string): string | null {
  return STATE_PATTERNS.find((p) => p.rx.test(raw))?.state ?? null;
}

function detectCity(raw: string): string | null {
  return CITY_PATTERNS.find((p) => p.rx.test(raw))?.city ?? null;
}

function detectAbbreviations(lower: string): string[] {
  const words = lower.split(/[^a-z0-9]+/).filter(Boolean);
  return KNOWN_ABBREVIATIONS.filter((abbr) => words.includes(abbr)).map((a) => a.toUpperCase());
}

function detectLanguage(raw: string): string {
  if (/[\u0900-\u097F]/.test(raw)) return 'hi';
  if (/[\u0C80-\u0CFF]/.test(raw)) return 'kn';
  return 'en';
}

function buildRankingReason(params: {
  rankTier: DiscoveryRankTier;
  confirmed: boolean;
  verdict: string;
  isSearchOnly: boolean;
}): string {
  switch (params.rankTier) {
    case 'exact_official':
      return 'Ranked highest: exact match with a trusted official domain verified in the official-source registry.';
    case 'trusted_source':
      return 'Ranked high: confirmed by a trusted official source record.';
    case 'strong_match':
      return 'Ranked medium: strong organization/domain match, pending full independent verification.';
    case 'search_only':
      return 'Ranked low: search-only result with no official-source confirmation. Never marked Verified from search rank alone.';
    case 'blocked_or_suspicious':
      return params.verdict === 'Blocked'
        ? 'Demoted to lowest priority and never recommended: high-risk lookalike, homograph, redirect, or threat-intel indicators detected.'
        : 'Demoted to lowest priority: suspicious warning signals require manual verification.';
  }
}

function extractCoreTerms(normalized: string): string[] {
  return normalized
    .toLowerCase()
    .replace(/[^a-z0-9.\s-]/g, ' ')
    .split(/\s+/)
    .filter((tok) => tok.length >= 2 && !STOP_WORDS.has(tok));
}

function hasSpecificQualifier(lower: string, qualifiers: string[]): boolean {
  return qualifiers.some((q) => lower.includes(q));
}

function isTypoMatch(term: string, target: string): boolean {
  const a = toConfusableSkeleton(term);
  const b = toConfusableSkeleton(target);
  if (a.length < 4 || b.length < 4) return false;
  return computeSimilarity(a, b) >= 0.72;
}

export interface OfficialWebsiteDiscoveryDependencies {
  searchProvider?: SearchProvider;
  officialSourceProvider?: OfficialSourceProvider;
  threatIntelProvider?: ThreatIntelProvider;
  domainVerificationProvider?: DomainVerificationProvider;
}

export class OfficialWebsiteDiscovery {
  private readonly searchProvider: SearchProvider;
  private readonly officialSourceProvider: OfficialSourceProvider;
  private readonly threatIntelProvider: ThreatIntelProvider;
  private readonly domainVerificationProvider: DomainVerificationProvider;

  constructor(deps: OfficialWebsiteDiscoveryDependencies = {}) {
    this.searchProvider = deps.searchProvider ?? new MockSearchProvider();
    this.officialSourceProvider = deps.officialSourceProvider ?? new RegistryOfficialSourceProvider();
    this.threatIntelProvider = deps.threatIntelProvider ?? new DefaultThreatIntelProvider();
    this.domainVerificationProvider = deps.domainVerificationProvider ?? new SharedDomainVerificationProvider();
  }

  /**
   * Parses natural-language user intent, detects ambiguity, matches official sources,
   * and returns structured evidence metadata.
   */
  async parseQuery(rawQuery: string): Promise<ParsedDiscoveryQuery> {
    const normalizedQuery = rawQuery.trim().replace(/\s+/g, ' ');
    const lower = normalizedQuery.toLowerCase();
    const category = detectCategory(lower);
    const state = detectState(normalizedQuery);
    const city = detectCity(normalizedQuery);
    const language = detectLanguage(normalizedQuery);
    const abbreviations = detectAbbreviations(lower);
    const country = detectCountry(normalizedQuery) ?? (state === 'Karnataka' || state === 'Maharashtra' ? 'IN' : null);
    const coreTerms = extractCoreTerms(normalizedQuery);

    const possibleRegistryMatches = await this.officialSourceProvider.lookupByQuery(
      coreTerms.length > 0 ? coreTerms : [lower],
      category,
      country,
    );

    // 1. Ambiguity check: SSP without state, country, or department
    const mentionsSsp = /\bssp\b/i.test(normalizedQuery);
    if (
      mentionsSsp &&
      !hasSpecificQualifier(lower, ['karnataka', 'india', 'postmatric', 'prematric', 'state scholarship', 'social security', 'ssa', 'department'])
    ) {
      return {
        originalQuery: rawQuery,
        normalizedQuery,
        intendedOrganization: 'SSP (unspecified service)',
        category: category ?? 'government',
        country,
        state,
        city,
        language,
        abbreviations,
        isAmbiguous: true,
        ambiguityReason:
          'SSP may refer to more than one service. Please specify the organization, state, country, or department.',
        interpretations: [...SSP_INTERPRETATIONS],
        possibleRegistryMatches: possibleRegistryMatches.slice(0, 3),
      };
    }

    // 1b. Ambiguity check: generic "scholarship portal" without state/country/national qualifier
    const isGenericScholarship =
      /\bscholarship\b/i.test(normalizedQuery) &&
      !hasSpecificQualifier(lower, ['karnataka', 'ssp', 'national', 'nsp', 'india', 'us', 'uk']);
    if (isGenericScholarship) {
      return {
        originalQuery: rawQuery,
        normalizedQuery,
        intendedOrganization: 'Scholarship portal (unspecified region)',
        category: 'government',
        country,
        state,
        city,
        language,
        abbreviations,
        isAmbiguous: true,
        ambiguityReason:
          'Scholarship portals vary by country, state, and department. Please specify which scholarship portal you need.',
        interpretations: [
          {
            id: 'sch-karnataka-ssp',
            label: 'Karnataka State Scholarship Portal (SSP)',
            description: 'Official Karnataka government scholarship portal.',
            category: 'government',
            country: 'IN',
            suggestedQuery: 'Official SSP website in Karnataka',
            exampleOfficialDomain: 'ssp.postmatric.karnataka.gov.in',
          },
          {
            id: 'sch-india-nsp',
            label: 'National Scholarship Portal (India)',
            description: 'Official Government of India central scholarship portal.',
            category: 'government',
            country: 'IN',
            suggestedQuery: 'Official National Scholarship Portal India',
            exampleOfficialDomain: 'scholarships.gov.in',
          },
        ],
        possibleRegistryMatches: possibleRegistryMatches.slice(0, 3),
      };
    }

    // 2. Ambiguity check: generic "my university" / "official university" without institution name
    const isGenericUniversity =
      /\b(university|college|school)\b/i.test(normalizedQuery) &&
      !hasSpecificQualifier(lower, ['mit', 'massachusetts', 'northstar', 'harvard', 'stanford', 'oxford', 'cambridge']);
    if (isGenericUniversity) {
      return {
        originalQuery: rawQuery,
        normalizedQuery,
        intendedOrganization: 'University (unspecified institution)',
        category: 'education',
        country,
        state,
        city,
        language,
        abbreviations,
        isAmbiguous: true,
        ambiguityReason:
          'Multiple universities exist and PortalGuard will not guess which institution you attend. Please specify your university name or country.',
        interpretations: [
          {
            id: 'uni-mit',
            label: 'Massachusetts Institute of Technology (MIT)',
            description: 'Verified demo entry in the education registry.',
            category: 'education',
            country: 'US',
            suggestedQuery: 'Official MIT university website',
            exampleOfficialDomain: 'mit.edu',
          },
          {
            id: 'uni-northstar',
            label: 'Northstar University (Demo)',
            description: 'Demo university portal included for verification and spoof testing.',
            category: 'education',
            country: 'US',
            suggestedQuery: 'Official Northstar University portal',
            exampleOfficialDomain: 'northstar-edu.org',
          },
          {
            id: 'uni-custom',
            label: 'Your specific university',
            description: 'Enter the full institution name so PortalGuard can check official .edu / .ac domains.',
            category: 'education',
            country: null,
            suggestedQuery: 'Official <University Name> website',
          },
        ],
        possibleRegistryMatches: possibleRegistryMatches.filter((e) => e.category === 'education'),
      };
    }

    // 3. Ambiguity check: generic "genuine bank login page" without bank name
    const isGenericBank =
      /\bbank\b/i.test(normalizedQuery) &&
      !hasSpecificQualifier(lower, ['chase', 'paypal', 'mybank', 'northstar', 'jpmorgan', 'citi', 'wells', 'hdfc', 'sbi', 'barclays']);
    if (isGenericBank) {
      return {
        originalQuery: rawQuery,
        normalizedQuery,
        intendedOrganization: 'Bank (unspecified financial institution)',
        category: 'banking',
        country,
        state,
        city,
        language,
        abbreviations,
        isAmbiguous: true,
        ambiguityReason:
          'There are many financial institutions and fake bank login pages are a common phishing target. Please specify your exact bank name and country.',
        interpretations: [
          {
            id: 'bank-chase',
            label: 'Chase Bank (US)',
            description: 'Verified demo entry for Chase Bank.',
            category: 'banking',
            country: 'US',
            suggestedQuery: 'Official Chase Bank login page',
            exampleOfficialDomain: 'chase.com',
          },
          {
            id: 'bank-paypal',
            label: 'PayPal (Global)',
            description: 'Verified demo entry for PayPal payments.',
            category: 'banking',
            country: 'Global',
            suggestedQuery: 'Official PayPal website',
            exampleOfficialDomain: 'paypal.com',
          },
          {
            id: 'bank-mybank',
            label: 'Northstar Federal Bank (Demo)',
            description: 'Demo banking portal included for security testing.',
            category: 'banking',
            country: 'Demo',
            suggestedQuery: 'Official Northstar Federal Bank login',
            exampleOfficialDomain: 'mybank.example',
          },
        ],
        possibleRegistryMatches: possibleRegistryMatches.filter((e) => e.category === 'banking'),
      };
    }

    // Infer clean organization label (including typo match against official registry)
    let intendedOrganization = possibleRegistryMatches[0]?.organization ?? (coreTerms.join(' ') || normalizedQuery);
    if (possibleRegistryMatches.length === 0) {
      const allEntries = this.officialSourceProvider.getAllEntries();
      for (const entry of allEntries) {
        const label = getDomainLabel(entry.officialDomain);
        const aliasHit = entry.aliases.find((alias) =>
          coreTerms.some((term) => isTypoMatch(term, alias.replace(/\s+/g, ''))),
        );
        if (aliasHit || coreTerms.some((term) => isTypoMatch(term, label))) {
          intendedOrganization = entry.organization;
          possibleRegistryMatches.push(entry);
          break;
        }
      }
    }

    return {
      originalQuery: rawQuery,
      normalizedQuery,
      intendedOrganization,
      category: category ?? possibleRegistryMatches[0]?.category ?? null,
      country: country ?? possibleRegistryMatches[0]?.country ?? null,
      state,
      city,
      language,
      abbreviations,
      isAmbiguous: false,
      ambiguityReason: null,
      interpretations: [],
      possibleRegistryMatches,
    };
  }

  /**
   * Required public interface:
   * discoverOfficialWebsites(query: string): Promise<DiscoveryResult>
   */
  async discoverOfficialWebsites(query: string): Promise<DiscoveryResult> {
    const checkedAt = new Date().toISOString();
    const trimmed = query.trim();

    if (!trimmed) {
      return {
        query,
        status: 'no_verified_result',
        apiState: 'invalid_query',
        dataMode: this.searchProvider.isMock ? 'mock' : 'live',
        cached: false,
        cachedAt: null,
        cacheExpiresAt: null,
        fallbackReason: null,
        parsedQuery: {
          originalQuery: query,
          normalizedQuery: '',
          intendedOrganization: 'Unknown',
          category: null,
          country: null,
          state: null,
          city: null,
          language: 'en',
          abbreviations: [],
          isAmbiguous: false,
          ambiguityReason: null,
          interpretations: [],
          possibleRegistryMatches: [],
        },
        candidates: [],
        message: 'Please enter the name of an organization, government service, bank, university, or AI tool.',
        clarificationPrompt: null,
        interpretations: [],
        providers: this.buildProviderSummary(true),
        isUsingDemoData: this.searchProvider.isMock || this.officialSourceProvider.isMock || this.threatIntelProvider.isMock,
        checkedAt,
        limitations: ['Empty query cannot be searched or verified.'],
      };
    }

    const parsedQuery = await this.parseQuery(trimmed);

    // Never guess silently when ambiguous
    if (parsedQuery.isAmbiguous) {
      return {
        query: trimmed,
        status: 'ambiguous',
        apiState: 'ambiguous_query',
        dataMode: this.searchProvider.isMock ? 'mock' : 'live',
        cached: false,
        cachedAt: null,
        cacheExpiresAt: null,
        fallbackReason: null,
        parsedQuery,
        candidates: [],
        message: parsedQuery.ambiguityReason ?? 'Your request is ambiguous. Please clarify which organization you mean.',
        clarificationPrompt: parsedQuery.ambiguityReason,
        interpretations: parsedQuery.interpretations,
        providers: this.buildProviderSummary(true),
        isUsingDemoData: this.searchProvider.isMock || this.officialSourceProvider.isMock || this.threatIntelProvider.isMock,
        checkedAt,
        limitations: [
          'PortalGuard refuses to guess silently when a term maps to multiple official services.',
          'Select one of the suggested clarifications or add a country, state, or department name.',
        ],
      };
    }

    // 1. Gather search results (untrusted discovery input — NEVER proof of legitimacy)
    const searchResp = await this.searchProvider.search(
      parsedQuery.normalizedQuery,
      parsedQuery.category,
      parsedQuery.country,
    );

    // 2. Deduplicate candidate pool combining search results + official registry matches
    const seenUrls = new Set<string>();
    const rawPool: {
      url: string;
      claimedOrganization: string;
      category: DomainCategory | null;
      sourceName: string;
      sourceTimestamp: string;
      isFromSearchOnly: boolean;
      isMock: boolean;
      redirectChain?: string[];
      untrustedPageText?: string;
    }[] = [];

    for (const item of searchResp.results) {
      const norm = normalizeUrlSafe(item.url);
      const key = (norm.normalizedUrl ?? item.url).toLowerCase();
      if (seenUrls.has(key)) continue;
      seenUrls.add(key);
      rawPool.push({
        url: item.url,
        claimedOrganization: item.claimedOrganization,
        category: item.category ?? parsedQuery.category,
        sourceName: item.sourceName,
        sourceTimestamp: item.timestamp,
        isFromSearchOnly: true,
        isMock: item.isMock,
        redirectChain: item.redirectChain,
        untrustedPageText: item.untrustedPageText,
      });
    }

    // Inject matching official registry entries so exact official domains are verified
    // even when search returns incomplete results or is unavailable
    for (const entry of parsedQuery.possibleRegistryMatches) {
      const url = `https://${entry.officialDomain}/`;
      const domainAlreadyPresent = rawPool.some((p) => {
        const n = normalizeUrlSafe(p.url);
        return n.hostname === entry.officialDomain || n.registeredDomain === entry.officialDomain;
      });
      if (!domainAlreadyPresent) {
        rawPool.push({
          url,
          claimedOrganization: entry.organization,
          category: entry.category,
          sourceName: entry.verificationSource,
          sourceTimestamp: entry.lastAuditedAt,
          isFromSearchOnly: false,
          isMock: true,
        });
      }
    }

    // Handle search provider unavailable with zero registry matches
    if (!searchResp.available && rawPool.length === 0) {
      return {
        query: trimmed,
        status: 'search_provider_unavailable',
        apiState: 'provider_unavailable',
        dataMode: 'fallback',
        cached: false,
        cachedAt: null,
        cacheExpiresAt: null,
        fallbackReason: searchResp.fallbackReason ?? searchResp.error ?? 'Search provider unavailable.',
        parsedQuery,
        candidates: [],
        message:
          searchResp.error ??
          'The search provider is currently unavailable and no local official-registry entry matched your query.',
        clarificationPrompt: null,
        interpretations: [],
        providers: this.buildProviderSummary(false),
        isUsingDemoData: this.officialSourceProvider.isMock || this.threatIntelProvider.isMock,
        checkedAt,
        limitations: [
          'External search provider is unavailable.',
          'PortalGuard will not invent or guess URLs without verified evidence.',
        ],
      };
    }

    // 3. Verify EVERY candidate through the shared security core + all provider adapters
    const candidates: DiscoveryCandidate[] = [];

    for (let i = 0; i < rawPool.length; i++) {
      const item = rawPool[i];
      const urlInfo = normalizeUrlSafe(item.url);

      const [officialConfirmation, threatIntelResult] = await Promise.all([
        this.officialSourceProvider.lookupByDomain(urlInfo, item.claimedOrganization),
        this.threatIntelProvider.check(item.url, urlInfo.hostname),
      ]);

      const verification = await this.domainVerificationProvider.verify({
        url: item.url,
        claimedOrganization: item.claimedOrganization,
        redirectChain: item.redirectChain,
        untrustedPageText: item.untrustedPageText,
        threatIntelResult,
      });

      const { report, domainMatch } = verification;

      // Strict guardrail: never mark Verified solely from search ranking, HTTPS, appearance, or a single untrusted source
      const hasOfficialConfirmation = officialConfirmation.confirmed && report.urlInfo.hasHttps && !threatIntelResult.flagged;
      const isSearchOnly = !hasOfficialConfirmation && item.isFromSearchOnly;

      let rankTier: DiscoveryRankTier = 'search_only';
      let recommendedAsOfficial = false;

      if (report.verdict === 'Blocked' || report.verdict === 'Caution') {
        rankTier = 'blocked_or_suspicious';
        recommendedAsOfficial = false;
      } else if (
        hasOfficialConfirmation &&
        (domainMatch.matchType === 'exact_official' || domainMatch.matchType === 'allowed_subdomain')
      ) {
        rankTier = 'exact_official';
        recommendedAsOfficial = report.verdict === 'Verified';
      } else if (hasOfficialConfirmation) {
        rankTier = 'trusted_source';
        recommendedAsOfficial = report.verdict === 'Verified';
      } else if (!item.isFromSearchOnly && parsedQuery.possibleRegistryMatches.length > 0) {
        rankTier = 'strong_match';
      } else {
        rankTier = 'search_only';
      }

      // Compute deterministic priority score (higher = shown earlier)
      const rankScore =
        RANK_TIER_WEIGHT[rankTier] +
        report.confidenceScore +
        (officialConfirmation.confirmed ? 50 : 0) -
        (isSearchOnly ? 20 : 0);

      // Evidence list combining security core signals + discovery provenance
      const evidence: EvidenceSignal[] = [
        ...report.suspiciousIndicators,
        ...report.warningSignals,
        ...report.positiveSignals,
        ...report.unavailableSignals,
      ];

      if (item.isFromSearchOnly && !officialConfirmation.confirmed) {
        evidence.push({
          id: `disc-search-only-${i}`,
          category: 'registry',
          title: 'Search-only result (not verified)',
          detail: 'This link appeared in search results only and is not confirmed by an official-domain directory. Search ranking alone never proves legitimacy.',
          severity: 'unavailable',
          status: 'inconclusive',
          source: item.sourceName,
          timestamp: item.sourceTimestamp,
        });
      }

      const aiGrounded = generateGroundedSummary({
        question: 'Is this the official website?',
        report,
        untrustedPageText: item.untrustedPageText ?? '',
      });

      const resolvedSourceName = officialConfirmation.confirmed
        ? `${officialConfirmation.sourceName}${item.isFromSearchOnly ? ` + ${item.sourceName}` : ''}`
        : item.sourceName;

      const resolvedDomain =
        officialConfirmation.confirmed && officialConfirmation.entry
          ? officialConfirmation.entry.officialDomain
          : report.domain;

      const candidateDataMode: DiscoveryDataMode =
        searchResp.dataMode === 'fallback'
          ? 'fallback'
          : !searchResp.isMock && searchResp.available
            ? 'live'
            : 'mock';

      const regionLabel = [
        parsedQuery.state ?? null,
        officialConfirmation.entry?.country ?? parsedQuery.country ?? null,
      ]
        .filter(Boolean)
        .join(', ') || null;

      candidates.push({
        id: `cand-${i}-${resolvedDomain}`,
        organization: officialConfirmation.entry?.organization ?? item.claimedOrganization,
        url: report.normalizedUrl ?? item.url,
        domain: resolvedDomain,
        category: officialConfirmation.entry?.category ?? item.category ?? parsedQuery.category,
        region: regionLabel,
        verdict: report.verdict,
        confidence: report.confidence,
        confidenceScore: report.confidenceScore,
        evidence,
        sourceName: resolvedSourceName,
        sourceUrl: officialConfirmation.sourceUrl,
        sourceType: officialConfirmation.confirmed ? officialConfirmation.sourceType : 'search_result',
        sourceTimestamp: officialConfirmation.confirmed
          ? officialConfirmation.entry?.lastAuditedAt ?? officialConfirmation.timestamp
          : item.sourceTimestamp,
        trustedSourceStrategy: officialConfirmation.strategyLabel,
        recommendedAction:
          report.verdict === 'Blocked'
            ? 'Do NOT open or enter credentials. This result shows phishing or lookalike indicators.'
            : report.verdict === 'Verified'
              ? `Confirmed in auditable source registry. Verify "${resolvedDomain}" in your address bar before signing in.`
              : report.recommendedAction,
        rankTier,
        rankScore,
        rankingReason: buildRankingReason({
          rankTier,
          confirmed: officialConfirmation.confirmed,
          verdict: report.verdict,
          isSearchOnly,
        }),
        recommendedAsOfficial,
        isSearchOnly,
        isMock: candidateDataMode === 'mock' || (item.isMock && officialConfirmation.isMock),
        dataMode: candidateDataMode,
        lastCheckedAt: report.checkedAt,
        aiSummary: aiGrounded.response.answer,
        limitations: report.limitations,
        report,
      });
    }

    // Sort: exact official first, then trusted source, strong match, search-only, blocked/suspicious last
    candidates.sort((a, b) => b.rankScore - a.rankScore);

    const hasVerified = candidates.some((c) => c.verdict === 'Verified');
    const resolvedDataMode: DiscoveryDataMode =
      searchResp.dataMode === 'fallback'
        ? 'fallback'
        : searchResp.dataMode === 'live'
          ? 'live'
          : 'mock';
    const isUsingDemoData = resolvedDataMode !== 'live';

    const resolvedApiState = (fallback: DiscoveryApiState): DiscoveryApiState => {
      if (fallback !== 'live_results' && fallback !== 'mock_results' && fallback !== 'fallback_results') {
        return fallback;
      }
      if (resolvedDataMode === 'fallback') return 'fallback_results';
      if (resolvedDataMode === 'live') return 'live_results';
      return 'mock_results';
    };

    if (!searchResp.available && candidates.length > 0) {
      return {
        query: trimmed,
        status: 'results_found',
        apiState: 'fallback_results',
        dataMode: 'fallback',
        cached: false,
        cachedAt: null,
        cacheExpiresAt: null,
        fallbackReason: searchResp.fallbackReason ?? searchResp.error ?? 'Search provider unavailable.',
        parsedQuery,
        candidates,
        message:
          'Search provider is unavailable — showing matches verified directly against the auditable official-domain registry.',
        clarificationPrompt: null,
        interpretations: [],
        providers: this.buildProviderSummary(false),
        isUsingDemoData,
        checkedAt,
        limitations: [
          'Live search provider was unavailable; results rely on the local official-domain registry.',
          'Local registry covers curated organizations only.',
        ],
      };
    }

    if (candidates.length === 0 || (!hasVerified && candidates.every((c) => c.verdict === 'Unverified' || c.verdict === 'Blocked'))) {
      return {
        query: trimmed,
        status: 'no_verified_result',
        apiState: 'no_verified_result',
        dataMode: resolvedDataMode,
        cached: false,
        cachedAt: null,
        cacheExpiresAt: null,
        fallbackReason: searchResp.fallbackReason ?? null,
        parsedQuery,
        candidates,
        message:
          candidates.length === 0
            ? `No verified official website found for "${trimmed}". PortalGuard will not guess an unverified URL.`
            : `No Verified official website could be confirmed for "${trimmed}". Review cautionary/unverified results carefully before visiting.`,
        clarificationPrompt: null,
        interpretations: [],
        providers: this.buildProviderSummary(searchResp.available),
        isUsingDemoData,
        checkedAt,
        limitations: [
          'Absence from the demo registry or search corpus does not prove no official website exists.',
          'Try adding the full organization name, department, or country (e.g., "Official IRS tax website US").',
        ],
      };
    }

    return {
      query: trimmed,
      status: 'results_found',
      apiState: resolvedApiState(resolvedDataMode === 'live' ? 'live_results' : 'mock_results'),
      dataMode: resolvedDataMode,
      cached: false,
      cachedAt: null,
      cacheExpiresAt: null,
      fallbackReason: searchResp.fallbackReason ?? null,
      parsedQuery,
      candidates,
      message: hasVerified
        ? `Found ${candidates.filter((c) => c.verdict === 'Verified').length} verified official website match(es) for "${parsedQuery.intendedOrganization}".`
        : `Found ${candidates.length} candidate(s), though none could be fully verified.`,
      clarificationPrompt: null,
      interpretations: [],
      providers: this.buildProviderSummary(searchResp.available),
      isUsingDemoData,
      checkedAt,
      limitations: [
        resolvedDataMode === 'fallback'
          ? 'Showing fallback results because the configured live search provider failed or was missing credentials.'
          : isUsingDemoData
            ? 'Discovery results use clearly labeled demo/mock providers — configure SEARCH_PROVIDER, SEARCH_API_URL, and SEARCH_API_KEY on the backend for live discovery.'
            : 'Always verify the final domain in your browser address bar before entering sensitive details.',
        'Search rankings alone are never treated as proof of authenticity.',
      ],
    };
  }

  private buildProviderSummary(searchAvailable: boolean) {
    return {
      search: {
        name: this.searchProvider.name,
        available: searchAvailable,
        isMock: this.searchProvider.isMock,
      },
      officialSource: {
        name: this.officialSourceProvider.name,
        available: true,
        isMock: this.officialSourceProvider.isMock,
      },
      threatIntel: {
        name: this.threatIntelProvider.name,
        available: true,
        isMock: this.threatIntelProvider.isMock,
      },
      domainVerification: {
        name: this.domainVerificationProvider.name,
        available: true,
        isMock: this.domainVerificationProvider.isMock,
      },
    };
  }
}

export function extractRegisteredLabelSafe(entry: OfficialDomainEntry): string {
  return getDomainLabel(entry.officialDomain);
}
