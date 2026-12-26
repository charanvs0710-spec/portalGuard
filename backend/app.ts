import express from 'express';
import cors from 'cors';
import { z } from 'zod';
import {
  AiSummarizeRequestSchema,
  ApprovalEventSchema,
  DiscoverRequestSchema,
  FormFieldMetadataSchema,
  InvestigateRequestSchema,
} from '../shared/schemas.js';
import { generateGroundedSummary } from '../shared/aiSummarizer.js';
import { DiscoveryCache } from '../shared/discoveryCache.js';
import { inspectFormFields } from '../shared/formInspector.js';
import { matchOfficialDomain, OFFICIAL_DOMAIN_REGISTRY } from '../shared/officialRegistry.js';
import { analyzeRedirectChain, parseAndNormalizeUrl } from '../shared/urlAnalyzer.js';
import { buildInvestigationReport } from '../shared/verdictEngine.js';
import { safeLog } from './logger.js';
import { createRateLimiter, securityHeaders, sensitiveDataFirewall } from './middleware.js';
import {
  createDiscoveryService,
  createThreatIntelAdapter,
  loadConfig,
  PrivacyStore,
  type BackendConfig,
} from './services.js';

export function createApp(
  overrides?: Partial<BackendConfig> & { discoveryCacheTtlMs?: number; allowLoopbackForTests?: boolean; fetchImpl?: typeof fetch },
) {
  const config = { ...loadConfig(), ...overrides };
  const app = express();
  const threatIntelAdapter = createThreatIntelAdapter(config.threatIntelProvider);
  const discoveryService = createDiscoveryService(config, threatIntelAdapter, {
    allowLoopbackForTests: overrides?.allowLoopbackForTests,
    fetchImpl: overrides?.fetchImpl,
  });
  const discoveryCache = new DiscoveryCache({ ttlMs: config.discoveryCacheTtlMs });
  const store = new PrivacyStore();

  app.disable('x-powered-by');
  app.use(securityHeaders);
  app.use(
    cors({
      origin: config.corsOrigin === '*' ? true : [config.corsOrigin, 'http://127.0.0.1:5173'],
      methods: ['GET', 'POST', 'DELETE'],
    }),
  );
  app.use(express.json({ limit: '64kb' }));
  app.use(createRateLimiter(config.rateLimitWindowMs, config.rateLimitMaxRequests));
  app.use(sensitiveDataFirewall);

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'portalguard-backend',
      version: '0.2.0',
      threatIntelProvider: threatIntelAdapter.name,
      searchProvider: config.searchProvider,
      searchLiveConfigured: Boolean(
        config.searchApiKey.trim() &&
          (config.searchProvider.toLowerCase() === 'brave' ||
            ((config.searchProvider.toLowerCase() === 'generic' || config.searchProvider.toLowerCase() === 'live') &&
              config.searchApiUrl.trim())),
      ),
      aiProvider: 'deterministic-evidence-bounded',
      historyDefault: 'disabled_unless_opt_in',
      timestamp: new Date().toISOString(),
    });
  });

  app.post('/api/discover', async (req, res) => {
    const parsed = DiscoverRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: 'Invalid discovery request.',
        apiState: 'invalid_query',
        issues: parsed.error.issues,
      });
      return;
    }

    try {
      const cached = discoveryCache.get(parsed.data.query);
      if (cached) {
        safeLog('info', 'Official website discovery served from cache', {
          apiState: cached.result.apiState,
          cachedAt: cached.cachedAt,
          candidateCount: cached.result.candidates.length,
        });
        res.json(cached.result);
        return;
      }

      const result = await discoveryService.discoverOfficialWebsites(parsed.data.query);
      const cacheMeta = discoveryCache.set(parsed.data.query, result);

      safeLog('info', 'Official website discovery completed', {
        status: result.status,
        apiState: result.apiState,
        dataMode: result.dataMode,
        candidateCount: result.candidates.length,
        isUsingDemoData: result.isUsingDemoData,
      });
      res.json(
        cacheMeta
          ? { ...result, cachedAt: null, cacheExpiresAt: cacheMeta.expiresAt }
          : result,
      );
    } catch (err) {
      safeLog('error', 'Official website discovery failed', {
        message: err instanceof Error ? err.message : 'Unknown error',
      });
      res.status(500).json({
        error: 'Unable to complete official website discovery at this time.',
        apiState: 'provider_unavailable',
      });
    }
  });

  app.get('/api/registry', (req, res) => {
    const category = typeof req.query.category === 'string' ? req.query.category : null;
    const entries = category
      ? OFFICIAL_DOMAIN_REGISTRY.filter((e) => e.category === category)
      : OFFICIAL_DOMAIN_REGISTRY;

    res.json({
      count: entries.length,
      isDemoRegistry: true,
      entries,
      timestamp: new Date().toISOString(),
    });
  });

  app.post('/api/verify-domain', (req, res) => {
    const bodySchema = z.object({
      url: z.string().min(1).max(2048),
      claimedOrganization: z.string().max(150).optional(),
    });
    const parsed = bodySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid domain verification request.', issues: parsed.error.issues });
      return;
    }

    const urlInfo = parseAndNormalizeUrl(parsed.data.url);
    const domainMatch = matchOfficialDomain(urlInfo, parsed.data.claimedOrganization);
    res.json({
      urlInfo,
      domainMatch,
      checkedAt: new Date().toISOString(),
    });
  });

  app.post('/api/redirects/analyze', (req, res) => {
    const bodySchema = z.object({
      url: z.string().min(1).max(2048),
      redirectChain: z.array(z.string().max(2048)).max(10).optional(),
    });
    const parsed = bodySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid redirect analysis request.', issues: parsed.error.issues });
      return;
    }

    const result = analyzeRedirectChain(parsed.data.url, parsed.data.redirectChain);
    res.json(result);
  });

  app.post('/api/forms/inspect', (req, res) => {
    const bodySchema = z.object({
      fields: z.array(FormFieldMetadataSchema).max(50),
    });
    const parsed = bodySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: 'Invalid form metadata payload. Field values are strictly forbidden.',
        issues: parsed.error.issues,
      });
      return;
    }

    const report = inspectFormFields(parsed.data.fields);
    res.json(report);
  });

  app.post('/api/investigate', async (req, res) => {
    const parsed = InvestigateRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid investigation request.', issues: parsed.error.issues });
      return;
    }

    try {
      const urlInfo = parseAndNormalizeUrl(parsed.data.url);
      const threatIntelResult = await threatIntelAdapter.lookup(parsed.data.url, urlInfo.hostname);

      const { report, firewallEvents } = buildInvestigationReport({
        url: parsed.data.url,
        claimedOrganization: parsed.data.claimedOrganization,
        fields: parsed.data.fields,
        untrustedPageText: parsed.data.untrustedPageText,
        redirectChain: parsed.data.redirectChain,
        threatIntelResult,
      });

      store.addInvestigation(report, parsed.data.storeHistory);

      safeLog('info', 'URL investigation completed', {
        domain: report.domain,
        verdict: report.verdict,
        storedHistory: parsed.data.storeHistory,
        firewallEvents: firewallEvents.length,
      });

      res.json({ report, firewallEvents });
    } catch (err) {
      safeLog('error', 'Investigation failed', {
        message: err instanceof Error ? err.message : 'Unknown error',
      });
      res.status(500).json({ error: 'Unable to complete URL investigation at this time.' });
    }
  });

  app.post('/api/ai/summarize', (req, res) => {
    const parsed = AiSummarizeRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid AI summarization request.', issues: parsed.error.issues });
      return;
    }

    try {
      const result = generateGroundedSummary({
        question: parsed.data.question,
        report: parsed.data.report,
        untrustedPageText: parsed.data.untrustedPageText,
      });

      res.json(result);
    } catch (err) {
      safeLog('error', 'AI summary validation failed', {
        message: err instanceof Error ? err.message : 'Unknown error',
      });
      res.status(500).json({ error: 'AI summary failed safety validation and was withheld.' });
    }
  });

  app.post('/api/approvals', (req, res) => {
    const parsed = ApprovalEventSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid approval event payload.', issues: parsed.error.issues });
      return;
    }

    store.addApproval(parsed.data);
    safeLog('info', 'User approval decision recorded', {
      actionType: parsed.data.actionType,
      decision: parsed.data.decision,
      domain: parsed.data.domain,
    });
    res.status(201).json({ recorded: true, event: parsed.data });
  });

  app.get('/api/history', (_req, res) => {
    res.json({
      history: store.getHistory(),
      approvals: store.getApprovals(),
      events: store.getSecurityEvents(),
      note: 'Investigation history only contains items where the user explicitly opted in.',
    });
  });

  app.delete('/api/history', (_req, res) => {
    store.clearAll();
    res.json({ cleared: true });
  });

  // Fallback 404
  app.use((_req, res) => {
    res.status(404).json({ error: 'Endpoint not found.' });
  });

  return { app, config, store };
}
