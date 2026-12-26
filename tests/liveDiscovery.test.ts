import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { Server } from 'node:http';
import { createApp } from '../backend/app.js';
import { createDiscoveryService, createSearchProvider, loadOfficialDomainsFile } from '../backend/services.js';
import { DiscoveryCache } from '../shared/discoveryCache.js';
import {
  FallbackSearchProvider,
  LiveSearchProvider,
  MockSearchProvider,
  RegistryOfficialSourceProvider,
  SharedDomainVerificationProvider,
  DefaultThreatIntelProvider,
  validateSearchApiUrl,
} from '../shared/discoveryProviders.js';
import { OfficialWebsiteDiscovery } from '../shared/officialWebsiteDiscovery.js';
import { MockThreatIntelAdapter } from '../shared/verdictEngine.js';

describe('LiveSearchProvider, fallback, SSRF guards, and caching', () => {
  it('blocks SSRF private/loopback/non-HTTPS SEARCH_API_URL in production mode', () => {
    expect(() => validateSearchApiUrl('http://api.example.com/search')).toThrow();
    expect(() => validateSearchApiUrl('https://127.0.0.1/search')).toThrow();
    expect(() => validateSearchApiUrl('https://169.254.169.254/latest/meta-data')).toThrow();
    expect(() => validateSearchApiUrl('https://10.0.0.5/search')).toThrow();
    expect(validateSearchApiUrl('https://api.example.com/search').hostname).toBe('api.example.com');
  });

  it('requires API key and falls back safely to mock when missing', async () => {
    expect(() => new LiveSearchProvider({ apiUrl: 'https://api.example.com/search', apiKey: '' })).toThrow();

    const provider = createSearchProvider({
      searchProvider: 'brave',
      searchApiKey: '',
      searchApiUrl: 'https://api.example.com/search',
      searchTimeoutMs: 2000,
    });
    const res = await provider.search('Official ChatGPT website', 'ai', 'Global');
    expect(res.dataMode).toBe('fallback');
    expect(res.fallbackReason).toContain('missing SEARCH_API_KEY');
    expect(res.isMock).toBe(true);
  });

  it('returns live_results with mocked fetch and strips dangerous URL schemes', async () => {
    const fakeFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          results: [
            { title: 'OpenAI ChatGPT', url: 'https://chatgpt.com/', snippet: 'Official ChatGPT app.' },
            { title: 'Bad JS Scheme', url: 'javascript:alert(1)', snippet: 'Evil link' },
            { title: 'Search Only Blog', url: 'https://random-ai-blog.example/post', snippet: 'Unverified article' },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );

    const live = new LiveSearchProvider({
      providerName: 'Test Live Provider',
      apiUrl: 'https://api.example.com/search',
      apiKey: 'secret-test-key-XYZ',
      fetchImpl: fakeFetch,
    });

    const discovery = new OfficialWebsiteDiscovery({
      searchProvider: live,
      officialSourceProvider: new RegistryOfficialSourceProvider(),
      threatIntelProvider: new DefaultThreatIntelProvider(),
      domainVerificationProvider: new SharedDomainVerificationProvider(),
    });

    const result = await discovery.discoverOfficialWebsites('Official ChatGPT website');
    expect(result.apiState).toBe('live_results');
    expect(result.dataMode).toBe('live');
    expect(result.candidates.some((c) => c.url.startsWith('javascript:'))).toBe(false);

    const verified = result.candidates.find((c) => c.domain === 'chatgpt.com');
    expect(verified?.verdict).toBe('Verified');
    expect(verified?.recommendedAsOfficial).toBe(true);

    const searchOnly = result.candidates.find((c) => c.domain === 'random-ai-blog.example');
    expect(searchOnly?.verdict).toBe('Unverified');
    expect(searchOnly?.isSearchOnly).toBe(true);
    expect(searchOnly?.recommendedAsOfficial).toBe(false);
  });

  it('falls back safely on live provider failure, timeout, and invalid JSON without leaking API key', async () => {
    const secretKey = 'super-secret-api-key-987654';

    // 1. Live failure containing key in error text
    const failingFetch: typeof fetch = async () => {
      throw new Error(`Upstream failed with token ${secretKey}`);
    };
    const failing = new LiveSearchProvider({
      apiUrl: 'https://api.example.com/search',
      apiKey: secretKey,
      fetchImpl: failingFetch,
    });
    const failResp = await failing.search('ChatGPT', 'ai', null);
    expect(failResp.available).toBe(false);
    expect(failResp.error).not.toContain(secretKey);

    // 2. Timeout
    const slowFetch: typeof fetch = async (_url, init) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          const err = new Error('Aborted');
          err.name = 'AbortError';
          reject(err);
        });
      });
    const timeoutProvider = new LiveSearchProvider({
      apiUrl: 'https://api.example.com/search',
      apiKey: secretKey,
      timeoutMs: 30,
      fetchImpl: slowFetch,
    });
    const timeoutResp = await timeoutProvider.search('ChatGPT', 'ai', null);
    expect(timeoutResp.available).toBe(false);
    expect(timeoutResp.error).toContain('timed out');

    // 3. Invalid schema response
    const invalidFetch: typeof fetch = async () =>
      new Response(JSON.stringify({ unexpected: 'shape' }), { status: 200 });
    const invalidProvider = new LiveSearchProvider({
      apiUrl: 'https://api.example.com/search',
      apiKey: secretKey,
      fetchImpl: invalidFetch,
    });
    const invalidResp = await invalidProvider.search('ChatGPT', 'ai', null);
    expect(invalidResp.available).toBe(false);
    expect(invalidResp.error).toContain('schema validation');

    // 4. Fallback wrapper
    const fallback = new FallbackSearchProvider(failing, new MockSearchProvider());
    const fbResp = await fallback.search('Official ChatGPT website', 'ai', null);
    expect(fbResp.dataMode).toBe('fallback');
    expect(fbResp.fallbackReason).not.toContain(secretKey);
    expect(fbResp.results.length).toBeGreaterThan(0);
  });

  it('never sends sensitive secret patterns inside search query to provider', async () => {
    let capturedUrl = '';
    const spyFetch: typeof fetch = async (input) => {
      capturedUrl = String(input);
      return new Response(JSON.stringify({ results: [] }), { status: 200 });
    };
    const live = new LiveSearchProvider({
      apiUrl: 'https://api.example.com/search',
      apiKey: 'secret-key-abc',
      fetchImpl: spyFetch,
    });
    await live.search('bank login password=mySecretPassword123', 'banking', null);
    expect(capturedUrl).not.toContain('mySecretPassword123');
    expect(capturedUrl).toContain('REDACTED');
  });

  it('caches safe results and evicts expired entries', async () => {
    let fakeNow = 1000;
    const cache = new DiscoveryCache({ ttlMs: 5000, now: () => fakeNow });

    const service = createDiscoveryService(
      {
        searchProvider: 'mock',
        searchApiKey: '',
        searchApiUrl: '',
        searchTimeoutMs: 2000,
        officialDomainsFile: 'data/official-domains.json',
      },
      new MockThreatIntelAdapter(),
    );

    const res = await service.discoverOfficialWebsites('Official passport website');
    const saved = cache.set('Official passport website', res);
    expect(saved).not.toBeNull();

    const hit = cache.get('official passport website');
    expect(hit?.result.cached).toBe(true);
    expect(hit?.result.dataMode).toBe('cached');
    expect(hit?.result.apiState).toBe('cached_results');

    // Expire cache
    fakeNow += 6000;
    expect(cache.get('official passport website')).toBeNull();

    // Refuse caching secret-like query
    expect(cache.set('password=123456', res)).toBeNull();
  });

  it('loads data/official-domains.json with source URLs, verifies SBI, Karnataka SSP, and blocks SBI lookalike', async () => {
    const fileData = loadOfficialDomainsFile('data/official-domains.json');
    expect(fileData.sourceRecords.length).toBeGreaterThanOrEqual(10);

    const service = createDiscoveryService(
      {
        searchProvider: 'mock',
        searchApiKey: '',
        searchApiUrl: '',
        searchTimeoutMs: 2000,
        officialDomainsFile: 'data/official-domains.json',
      },
      new MockThreatIntelAdapter(),
    );

    const sbi = await service.discoverOfficialWebsites('Genuine SBI website');
    expect(sbi.status).toBe('results_found');
    expect(sbi.candidates[0].verdict).toBe('Verified');
    expect(['sbi.co.in', 'onlinesbi.sbi']).toContain(sbi.candidates[0].domain);
    expect(sbi.candidates[0].sourceUrl).toContain('https://');
    expect(sbi.candidates[0].rankingReason.length).toBeGreaterThan(0);

    const sbiFake = sbi.candidates.find((c) => c.domain.includes('sbi-kyc-update-alert.net'));
    expect(sbiFake).toBeDefined();
    expect(sbiFake?.verdict).not.toBe('Verified');
    expect(sbiFake?.recommendedAsOfficial).toBe(false);

    const sspKarn = await service.discoverOfficialWebsites('Official SSP website in Karnataka');
    expect(sspKarn.status).toBe('results_found');
    expect(sspKarn.parsedQuery.state).toBe('Karnataka');
    expect(sspKarn.parsedQuery.country).toBe('IN');
    expect(sspKarn.parsedQuery.abbreviations).toContain('SSP');
    expect(sspKarn.candidates[0].verdict).toBe('Verified');
    expect(sspKarn.candidates[0].domain).toContain('karnataka.gov.in');
  });

  it('does not leak SEARCH_API_KEY in logs or /api/health', async () => {
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const secretKey = 'DO-NOT-LOG-THIS-KEY-777';
    const { app } = createApp({
      searchProvider: 'generic',
      searchApiKey: secretKey,
      searchApiUrl: 'https://api.example.com/search',
      fetchImpl: async () => {
        throw new Error(`Boom ${secretKey}`);
      },
    });

    let server: Server | undefined;
    try {
      let baseUrl = '';
      await new Promise<void>((resolve) => {
        server = app.listen(0, '127.0.0.1', () => {
          const addr = server!.address();
          if (addr && typeof addr === 'object') baseUrl = `http://127.0.0.1:${addr.port}`;
          resolve();
        });
      });

      const healthRes = await fetch(`${baseUrl}/api/health`);
      const healthText = await healthRes.text();
      expect(healthText).not.toContain(secretKey);

      const discRes = await fetch(`${baseUrl}/api/discover`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: 'Official ChatGPT website' }),
      });
      expect(discRes.status).toBe(200);
      const discText = await discRes.text();
      expect(discText).not.toContain(secretKey);
      const discJson = JSON.parse(discText) as { apiState: string; dataMode: string };
      expect(discJson.apiState).toBe('fallback_results');
      expect(discJson.dataMode).toBe('fallback');

      const allLogs = [...logSpy.mock.calls, ...warnSpy.mock.calls, ...errSpy.mock.calls]
        .flat()
        .join(' ');
      expect(allLogs).not.toContain(secretKey);
    } finally {
      if (server) {
        await new Promise<void>((resolve) => server!.close(() => resolve()));
      }
      logSpy.mockRestore();
      warnSpy.mockRestore();
      errSpy.mockRestore();
    }
  });
});

describe('POST /api/discover cache and invalid query states', () => {
  let server: Server;
  let baseUrl = '';

  beforeAll(async () => {
    const { app } = createApp({ discoveryCacheTtlMs: 60_000 });
    await new Promise<void>((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        if (addr && typeof addr === 'object') baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('serves second identical query as cached_results', async () => {
    const first = await fetch(`${baseUrl}/api/discover`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: 'Official passport website' }),
    });
    const firstJson = (await first.json()) as { apiState: string; cached: boolean };
    expect(firstJson.apiState).toBe('mock_results');
    expect(firstJson.cached).toBe(false);

    const second = await fetch(`${baseUrl}/api/discover`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: 'Official passport website' }),
    });
    const secondJson = (await second.json()) as { apiState: string; cached: boolean; cachedAt: string | null };
    expect(secondJson.apiState).toBe('cached_results');
    expect(secondJson.cached).toBe(true);
    expect(secondJson.cachedAt).toBeTruthy();
  });

  it('returns invalid_query on empty body', async () => {
    const res = await fetch(`${baseUrl}/api/discover`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: '' }),
    });
    expect(res.status).toBe(400);
    const body = (await res.json()) as { apiState: string };
    expect(body.apiState).toBe('invalid_query');
  });
});
