import { z } from 'zod';

/**
 * PortalGuard shared schemas and TypeScript contracts.
 * Used identically across frontend, backend, and future browser extension.
 */

export const VerdictSchema = z.enum(['Verified', 'Caution', 'Unverified', 'Blocked']);
export type Verdict = z.infer<typeof VerdictSchema>;

export const ConfidenceLevelSchema = z.enum(['High', 'Medium', 'Low']);
export type ConfidenceLevel = z.infer<typeof ConfidenceLevelSchema>;

export const DomainCategorySchema = z.enum([
  'government',
  'banking',
  'education',
  'ai',
  'shopping',
  'social_media',
]);
export type DomainCategory = z.infer<typeof DomainCategorySchema>;

export const SignalSeveritySchema = z.enum(['positive', 'info', 'warning', 'critical', 'unavailable']);
export type SignalSeverity = z.infer<typeof SignalSeveritySchema>;

export const SignalStatusSchema = z.enum(['confirmed', 'inconclusive', 'unavailable']);
export type SignalStatus = z.infer<typeof SignalStatusSchema>;

export const EvidenceSignalSchema = z.object({
  id: z.string(),
  category: z.enum([
    'registry',
    'url_structure',
    'lookalike',
    'homograph',
    'transport',
    'redirect',
    'threat_intel',
    'form_risk',
    'prompt_injection',
  ]),
  title: z.string(),
  detail: z.string(),
  severity: SignalSeveritySchema,
  status: SignalStatusSchema,
  source: z.string(),
  timestamp: z.string(),
});
export type EvidenceSignal = z.infer<typeof EvidenceSignalSchema>;

export const OfficialDomainEntrySchema = z.object({
  id: z.string(),
  organization: z.string(),
  category: DomainCategorySchema,
  officialDomain: z.string(),
  allowedSubdomains: z.array(z.string()).default([]),
  aliases: z.array(z.string()).default([]),
  country: z.string(),
  verificationSource: z.string(),
  lastAuditedAt: z.string(),
  notes: z.string().optional(),
});
export type OfficialDomainEntry = z.infer<typeof OfficialDomainEntrySchema>;

export const DomainMatchResultSchema = z.object({
  matched: z.boolean(),
  matchType: z.enum(['exact_official', 'allowed_subdomain', 'lookalike_mismatch', 'subdomain_spoof', 'no_match']),
  matchedEntry: OfficialDomainEntrySchema.nullable(),
  suspectedTarget: OfficialDomainEntrySchema.nullable(),
  similarityScore: z.number().min(0).max(1),
  explanation: z.string(),
});
export type DomainMatchResult = z.infer<typeof DomainMatchResultSchema>;

export const NormalizedUrlInfoSchema = z.object({
  originalInput: z.string(),
  valid: z.boolean(),
  error: z.string().nullable(),
  normalizedUrl: z.string().nullable(),
  protocol: z.string().nullable(),
  hostname: z.string().nullable(),
  registeredDomain: z.string().nullable(),
  subdomains: z.array(z.string()),
  port: z.string().nullable(),
  pathname: z.string().nullable(),
  hasHttps: z.boolean(),
  hasEmbeddedCredentials: z.boolean(),
  isIpAddress: z.boolean(),
  hasPunycode: z.boolean(),
  hasNonAsciiHost: z.boolean(),
  suspiciousKeywordsInUrl: z.array(z.string()),
});
export type NormalizedUrlInfo = z.infer<typeof NormalizedUrlInfoSchema>;

export const RedirectHopSchema = z.object({
  step: z.number().int().min(1),
  url: z.string(),
  hostname: z.string(),
  statusCode: z.number().int(),
  note: z.string().optional(),
});
export type RedirectHop = z.infer<typeof RedirectHopSchema>;

export const RedirectAnalysisResultSchema = z.object({
  available: z.boolean(),
  status: SignalStatusSchema,
  hops: z.array(RedirectHopSchema),
  crossDomainRedirects: z.number().int().min(0),
  downgradedToHttp: z.boolean(),
  summary: z.string(),
  source: z.string(),
  timestamp: z.string(),
});
export type RedirectAnalysisResult = z.infer<typeof RedirectAnalysisResultSchema>;

export const ThreatIntelResultSchema = z.object({
  provider: z.string(),
  available: z.boolean(),
  status: SignalStatusSchema,
  flagged: z.boolean(),
  threatTypes: z.array(z.string()),
  summary: z.string(),
  checkedAt: z.string(),
  isMock: z.boolean(),
});
export type ThreatIntelResult = z.infer<typeof ThreatIntelResultSchema>;

export const FieldCategorySchema = z.enum([
  'name',
  'email',
  'phone',
  'address',
  'password',
  'otp',
  'pin',
  'banking_details',
  'card_details',
  'identity_info',
  'generic',
]);
export type FieldCategory = z.infer<typeof FieldCategorySchema>;

export const FormFieldRiskSchema = z.enum(['sensitive', 'personal', 'low']);
export type FormFieldRisk = z.infer<typeof FormFieldRiskSchema>;

/**
 * Input descriptor for safe form inspection.
 * By design, there is NO `value` property permitted anywhere in this schema.
 */
export const FormFieldMetadataSchema = z
  .object({
    id: z.string().max(120),
    name: z.string().max(120).optional().default(''),
    label: z.string().max(200).optional().default(''),
    type: z.string().max(60).optional().default('text'),
    autocomplete: z.string().max(80).optional().default(''),
    placeholder: z.string().max(200).optional().default(''),
    required: z.boolean().optional().default(false),
    formAction: z.string().max(400).optional().default(''),
  })
  .strict();
export type FormFieldMetadata = z.infer<typeof FormFieldMetadataSchema>;

export const InspectedFormFieldSchema = z.object({
  id: z.string(),
  name: z.string(),
  label: z.string(),
  inputType: z.string(),
  category: FieldCategorySchema,
  riskLevel: FormFieldRiskSchema,
  isSensitive: z.boolean(),
  allowAutofill: z.boolean(),
  reason: z.string(),
  required: z.boolean(),
});
export type InspectedFormField = z.infer<typeof InspectedFormFieldSchema>;

export const FormInspectionReportSchema = z.object({
  totalFields: z.number().int().min(0),
  sensitiveCount: z.number().int().min(0),
  personalCount: z.number().int().min(0),
  hasCredentialRequest: z.boolean(),
  hasOtpOrPinRequest: z.number().int().min(0),
  hasFinancialRequest: z.boolean(),
  hasIdentityRequest: z.boolean(),
  fields: z.array(InspectedFormFieldSchema),
  requestedInfoSummary: z.array(z.string()),
  inspectedAt: z.string(),
});
export type FormInspectionReport = z.infer<typeof FormInspectionReportSchema>;

export const PromptInjectionFindingSchema = z.object({
  detected: z.boolean(),
  patternsMatched: z.array(z.string()),
  quarantinedSnippetCount: z.number().int().min(0),
  summary: z.string(),
});
export type PromptInjectionFinding = z.infer<typeof PromptInjectionFindingSchema>;

export const InvestigationReportSchema = z.object({
  id: z.string(),
  url: z.string(),
  normalizedUrl: z.string().nullable(),
  domain: z.string(),
  claimedOrganization: z.string(),
  verdict: VerdictSchema,
  confidence: ConfidenceLevelSchema,
  confidenceScore: z.number().min(0).max(100),
  summary: z.string(),
  positiveSignals: z.array(EvidenceSignalSchema),
  warningSignals: z.array(EvidenceSignalSchema),
  suspiciousIndicators: z.array(EvidenceSignalSchema),
  unavailableSignals: z.array(EvidenceSignalSchema),
  requestedInformation: z.array(z.string()),
  domainMatch: DomainMatchResultSchema,
  urlInfo: NormalizedUrlInfoSchema,
  redirectAnalysis: RedirectAnalysisResultSchema,
  threatIntel: ThreatIntelResultSchema,
  formInspection: FormInspectionReportSchema,
  promptInjection: PromptInjectionFindingSchema,
  recommendedAction: z.string(),
  recommendedSteps: z.array(z.string()),
  limitations: z.array(z.string()),
  dataSources: z.array(
    z.object({
      name: z.string(),
      status: SignalStatusSchema,
      timestamp: z.string(),
      isMock: z.boolean().optional(),
    }),
  ),
  checkedAt: z.string(),
});
export type InvestigationReport = z.infer<typeof InvestigationReportSchema>;

export const ApprovalDecisionSchema = z.enum(['approve', 'cancel', 'report']);
export type ApprovalDecision = z.infer<typeof ApprovalDecisionSchema>;

export const ApprovalEventSchema = z.object({
  id: z.string(),
  actionType: z.enum(['non_sensitive_autofill', 'report_site', 'recheck_url']),
  domain: z.string(),
  decision: ApprovalDecisionSchema,
  fieldIds: z.array(z.string()),
  note: z.string().max(300).optional(),
  timestamp: z.string(),
});
export type ApprovalEvent = z.infer<typeof ApprovalEventSchema>;

export const FirewallEventSchema = z.object({
  id: z.string(),
  channel: z.enum(['ai_prompt', 'backend_request', 'logger', 'storage', 'form_inspector']),
  action: z.enum(['blocked_key', 'masked_pattern', 'stripped_value', 'quarantined_injection']),
  reason: z.string(),
  fieldOrKey: z.string(),
  timestamp: z.string(),
});
export type FirewallEvent = z.infer<typeof FirewallEventSchema>;

export const AiSummaryResponseSchema = z.object({
  answer: z.string(),
  verdictReferenced: VerdictSchema,
  groundedInEvidence: z.boolean(),
  evidenceCitations: z.array(z.string()),
  recommendedNextStep: z.string(),
  limitations: z.string(),
  injectionAttemptBlocked: z.boolean(),
  provider: z.string(),
  generatedAt: z.string(),
});
export type AiSummaryResponse = z.infer<typeof AiSummaryResponseSchema>;

export const InvestigateRequestSchema = z.object({
  url: z.string().min(1).max(2048),
  claimedOrganization: z.string().max(150).optional(),
  fields: z.array(FormFieldMetadataSchema).max(50).optional().default([]),
  untrustedPageText: z.string().max(6000).optional().default(''),
  redirectChain: z.array(z.string().max(2048)).max(10).optional(),
  storeHistory: z.boolean().optional().default(false),
});
export type InvestigateRequest = z.infer<typeof InvestigateRequestSchema>;

export const AiSummarizeRequestSchema = z.object({
  question: z.string().min(1).max(500),
  report: InvestigationReportSchema,
  untrustedPageText: z.string().max(4000).optional().default(''),
});
export type AiSummarizeRequest = z.infer<typeof AiSummarizeRequestSchema>;

export const SecurityEventSchema = z.object({
  id: z.string(),
  type: z.enum(['investigation', 'approval', 'report', 'firewall_block']),
  domain: z.string(),
  verdict: VerdictSchema.optional(),
  detail: z.string(),
  timestamp: z.string(),
});
export type SecurityEvent = z.infer<typeof SecurityEventSchema>;

// ============================================================================
// Official Website Discovery Schemas
// ============================================================================

export const DiscoveryStatusSchema = z.enum([
  'results_found',
  'ambiguous',
  'no_verified_result',
  'search_provider_unavailable',
]);
export type DiscoveryStatus = z.infer<typeof DiscoveryStatusSchema>;

export const DiscoveryDataModeSchema = z.enum(['live', 'mock', 'cached', 'fallback']);
export type DiscoveryDataMode = z.infer<typeof DiscoveryDataModeSchema>;

export const DiscoveryApiStateSchema = z.enum([
  'live_results',
  'mock_results',
  'cached_results',
  'fallback_results',
  'ambiguous_query',
  'no_verified_result',
  'provider_unavailable',
  'invalid_query',
]);
export type DiscoveryApiState = z.infer<typeof DiscoveryApiStateSchema>;

export const SourceTypeSchema = z.enum([
  'government_directory',
  'official_source',
  'curated_record',
  'institutional_directory',
  'search_result',
  'threat_intel',
]);
export type SourceType = z.infer<typeof SourceTypeSchema>;

export const OfficialDomainFileRecordSchema = z.object({
  id: z.string(),
  organization: z.string(),
  domain: z.string(),
  category: DomainCategorySchema,
  country: z.string(),
  state: z.string().nullable().optional().default(null),
  sourceUrl: z.string().url(),
  sourceName: z.string(),
  lastVerifiedAt: z.string(),
  verificationStatus: z.enum(['verified', 'pending_review', 'deprecated']),
  allowedSubdomains: z.array(z.string()).default([]),
  aliases: z.array(z.string()).default([]),
});
export type OfficialDomainFileRecord = z.infer<typeof OfficialDomainFileRecordSchema>;

export const OfficialDomainsFileSchema = z.object({
  schemaVersion: z.string(),
  sourceId: z.string(),
  updatedAt: z.string(),
  isDemoDataset: z.boolean().default(true),
  records: z.array(OfficialDomainFileRecordSchema),
});
export type OfficialDomainsFile = z.infer<typeof OfficialDomainsFileSchema>;

export const DiscoveryRankTierSchema = z.enum([
  'exact_official',
  'trusted_source',
  'strong_match',
  'search_only',
  'blocked_or_suspicious',
]);
export type DiscoveryRankTier = z.infer<typeof DiscoveryRankTierSchema>;

export const DiscoveryInterpretationSchema = z.object({
  id: z.string(),
  label: z.string(),
  description: z.string(),
  category: DomainCategorySchema.nullable(),
  country: z.string().nullable(),
  suggestedQuery: z.string(),
  exampleOfficialDomain: z.string().optional(),
});
export type DiscoveryInterpretation = z.infer<typeof DiscoveryInterpretationSchema>;

export const ParsedDiscoveryQuerySchema = z.object({
  originalQuery: z.string(),
  normalizedQuery: z.string(),
  intendedOrganization: z.string(),
  category: DomainCategorySchema.nullable(),
  country: z.string().nullable(),
  state: z.string().nullable().optional().default(null),
  city: z.string().nullable().optional().default(null),
  language: z.string().nullable().optional().default('en'),
  abbreviations: z.array(z.string()).optional().default([]),
  isAmbiguous: z.boolean(),
  ambiguityReason: z.string().nullable(),
  interpretations: z.array(DiscoveryInterpretationSchema),
  possibleRegistryMatches: z.array(OfficialDomainEntrySchema),
});
export type ParsedDiscoveryQuery = z.infer<typeof ParsedDiscoveryQuerySchema>;

export const DiscoveryCandidateSchema = z.object({
  id: z.string(),
  organization: z.string(),
  url: z.string(),
  domain: z.string(),
  category: DomainCategorySchema.nullable(),
  region: z.string().nullable().optional().default(null),
  verdict: VerdictSchema,
  confidence: ConfidenceLevelSchema,
  confidenceScore: z.number().min(0).max(100),
  evidence: z.array(EvidenceSignalSchema),
  sourceName: z.string(),
  sourceUrl: z.string().nullable().optional().default(null),
  sourceType: SourceTypeSchema.optional().default('search_result'),
  sourceTimestamp: z.string(),
  trustedSourceStrategy: z.string(),
  recommendedAction: z.string(),
  rankTier: DiscoveryRankTierSchema,
  rankScore: z.number(),
  rankingReason: z.string().optional().default(''),
  recommendedAsOfficial: z.boolean(),
  isSearchOnly: z.boolean(),
  isMock: z.boolean(),
  dataMode: DiscoveryDataModeSchema.optional().default('mock'),
  lastCheckedAt: z.string(),
  aiSummary: z.string(),
  limitations: z.array(z.string()),
  report: InvestigationReportSchema,
});
export type DiscoveryCandidate = z.infer<typeof DiscoveryCandidateSchema>;

export const DiscoveryResultSchema = z.object({
  query: z.string(),
  status: DiscoveryStatusSchema,
  apiState: DiscoveryApiStateSchema.optional().default('mock_results'),
  dataMode: DiscoveryDataModeSchema.optional().default('mock'),
  cached: z.boolean().optional().default(false),
  cachedAt: z.string().nullable().optional().default(null),
  cacheExpiresAt: z.string().nullable().optional().default(null),
  fallbackReason: z.string().nullable().optional().default(null),
  parsedQuery: ParsedDiscoveryQuerySchema,
  candidates: z.array(DiscoveryCandidateSchema),
  message: z.string(),
  clarificationPrompt: z.string().nullable(),
  interpretations: z.array(DiscoveryInterpretationSchema),
  providers: z.object({
    search: z.object({ name: z.string(), available: z.boolean(), isMock: z.boolean() }),
    officialSource: z.object({ name: z.string(), available: z.boolean(), isMock: z.boolean() }),
    threatIntel: z.object({ name: z.string(), available: z.boolean(), isMock: z.boolean() }),
    domainVerification: z.object({ name: z.string(), available: z.boolean(), isMock: z.boolean() }),
  }),
  isUsingDemoData: z.boolean(),
  checkedAt: z.string(),
  limitations: z.array(z.string()),
});
export type DiscoveryResult = z.infer<typeof DiscoveryResultSchema>;

export const DiscoverRequestSchema = z.object({
  query: z.string().trim().min(1, 'Search query is required.').max(300, 'Search query is too long.'),
});
export type DiscoverRequest = z.infer<typeof DiscoverRequestSchema>;
