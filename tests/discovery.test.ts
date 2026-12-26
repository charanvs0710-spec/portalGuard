import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Server } from 'node:http';
import { createApp } from '../backend/app.js';
import {
  DefaultThreatIntelProvider,
  MockSearchProvider,
  RegistryOfficialSourceProvider,
  SharedDomainVerificationProvider,
  UnavailableSearchProvider,
} from '../shared/discoveryProviders.js';
import { OfficialWebsiteDiscovery } from '../shared/officialWebsiteDiscovery.js';

function createDiscovery(searchUnavailable = false) {
  return new OfficialWebsiteDiscovery({
    searchProvider: searchUnavailable ? new UnavailableSearchProvider() : new MockSearchProvider(),
    officialSourceProvider: new RegistryOfficialSourceProvider(),
    threatIntelProvider: new DefaultThreatIntelProvider(),
    domainVerificationProvider: new SharedDomainVerificationProvider(),
  });
}

describe('OfficialWebsiteDiscovery service', () => {
  it('ranks exact official-domain matches first and labels mock providers clearly', async () => {
    const discovery = createDiscovery();
    const result = await discovery.discoverOfficialWebsites('Official passport website');

    expect(result.status).toBe('results_found');
    expect(result.isUsingDemoData).toBe(true);
    expect(result.providers.search.isMock).toBe(true);
    expect(result.candidates.length).toBeGreaterThanOrEqual(2);

    const top = result.candidates[0];
    expect(top.verdict).toBe('Verified');
    expect(top.rankTier).toBe('exact_official');
    expect(top.recommendedAsOfficial).toBe(true);
    expect(['travel.state.gov', 'passportindia.gov.in']).toContain(top.domain);
    expect(top.sourceName.length).toBeGreaterThan(0);
    expect(top.sourceTimestamp.length).toBeGreaterThan(0);
  });

  it('returns ambiguity clarification for "Find the official SSP website" instead of guessing', async () => {
    const discovery = createDiscovery();
    const result = await discovery.discoverOfficialWebsites('Find the official SSP website');

    expect(result.status).toBe('ambiguous');
    expect(result.parsedQuery.isAmbiguous).toBe(true);
    expect(result.clarificationPrompt).toContain(
      'SSP may refer to more than one service. Please specify the organization, state, country, or department.',
    );
    expect(result.interpretations.length).toBeGreaterThanOrEqual(3);
    expect(result.candidates).toHaveLength(0);
  });

  it('resolves SSP once user specifies state/country', async () => {
    const discovery = createDiscovery();
    const result = await discovery.discoverOfficialWebsites('Official Karnataka SSP State Scholarship Portal India');

    expect(result.status).toBe('results_found');
    expect(result.parsedQuery.isAmbiguous).toBe(false);
    expect(result.candidates[0].verdict).toBe('Verified');
    expect(result.candidates[0].domain).toBe('karnataka.gov.in');
  });

  it('returns ambiguity clarification for generic university and bank queries', async () => {
    const discovery = createDiscovery();

    const uni = await discovery.discoverOfficialWebsites('Official website of my university');
    expect(uni.status).toBe('ambiguous');
    expect(uni.interpretations.length).toBeGreaterThan(0);

    const bank = await discovery.discoverOfficialWebsites('Find the genuine bank login page');
    expect(bank.status).toBe('ambiguous');
    expect(bank.interpretations.length).toBeGreaterThan(0);
  });

  it('handles misspelled organization names (e.g., "Official ChatGPT" typos)', async () => {
    const discovery = createDiscovery();
    const result = await discovery.discoverOfficialWebsites('Official chagpt website');

    expect(result.status).toBe('results_found');
    expect(result.candidates.some((c) => c.domain === 'chatgpt.com' && c.verdict === 'Verified')).toBe(true);
  });

  it('detects lookalike domains and NEVER recommends Blocked results as official', async () => {
    const discovery = createDiscovery();
    const result = await discovery.discoverOfficialWebsites('Official PayPal website');

    const lookalike = result.candidates.find((c) => c.domain.includes('paypa1-support.net'));
    expect(lookalike).toBeDefined();
    expect(lookalike?.verdict).toBe('Blocked');
    expect(lookalike?.rankTier).toBe('blocked_or_suspicious');
    expect(lookalike?.recommendedAsOfficial).toBe(false);

    // Official match must rank strictly ahead of blocked lookalike
    const officialIdx = result.candidates.findIndex((c) => c.domain === 'paypal.com');
    const blockedIdx = result.candidates.findIndex((c) => c.domain.includes('paypa1-support.net'));
    expect(officialIdx).toBeGreaterThanOrEqual(0);
    expect(officialIdx).toBeLessThan(blockedIdx);
  });

  it('never marks search-only results as Verified', async () => {
    const discovery = createDiscovery();
    const result = await discovery.discoverOfficialWebsites('aurorastudio ceramics');

    expect(result.status).toBe('no_verified_result');
    expect(result.candidates.length).toBeGreaterThan(0);
    const searchOnly = result.candidates[0];
    expect(searchOnly.isSearchOnly).toBe(true);
    expect(searchOnly.rankTier).toBe('search_only');
    expect(searchOnly.verdict).toBe('Unverified');
    expect(searchOnly.recommendedAsOfficial).toBe(false);
  });

  it('returns no_verified_result for unknown queries with zero matches', async () => {
    const discovery = createDiscovery();
    const result = await discovery.discoverOfficialWebsites('Official Zyxwvut12345 nonexistent bureau');

    expect(result.status).toBe('no_verified_result');
    expect(result.candidates).toHaveLength(0);
  });

  it('detects blocked punycode/homograph candidates and refuses to recommend them', async () => {
    const discovery = createDiscovery();
    const result = await discovery.discoverOfficialWebsites('xn--pypal homograph');

    const homograph = result.candidates.find((c) => c.domain.includes('xn--pypal'));
    expect(homograph).toBeDefined();
    expect(homograph?.verdict).toBe('Blocked');
    expect(homograph?.recommendedAsOfficial).toBe(false);
  });

  it('reports search_provider_unavailable when search is offline and no registry match exists', async () => {
    const discovery = createDiscovery(true);
    const result = await discovery.discoverOfficialWebsites('Zyxwvut unknown service');

    expect(result.status).toBe('search_provider_unavailable');
    expect(result.providers.search.available).toBe(false);
    expect(result.candidates).toHaveLength(0);
  });

  it('verifies official ChatGPT website and government tax website demos', async () => {
    const discovery = createDiscovery();

    const chatgpt = await discovery.discoverOfficialWebsites('Official ChatGPT website');
    expect(chatgpt.status).toBe('results_found');
    expect(chatgpt.candidates[0].verdict).toBe('Verified');
    expect(['chatgpt.com', 'openai.com']).toContain(chatgpt.candidates[0].domain);

    const tax = await discovery.discoverOfficialWebsites('Official government tax website');
    expect(tax.status).toBe('results_found');
    expect(tax.candidates[0].verdict).toBe('Verified');
    expect(['irs.gov', 'incometax.gov.in']).toContain(tax.candidates[0].domain);
  });
});

describe('POST /api/discover endpoint', () => {
  let server: Server;
  let baseUrl = '';

  beforeAll(async () => {
    const { app } = createApp({ rateLimitMaxRequests: 100 });
    await new Promise<void>((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        if (addr && typeof addr === 'object') {
          baseUrl = `http://127.0.0.1:${addr.port}`;
        }
        resolve();
      });
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  });

  it('returns ambiguous clarification for SSP via POST /api/discover', async () => {
    const res = await fetch(`${baseUrl}/api/discover`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: 'Find the official SSP website' }),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      status: string;
      clarificationPrompt: string;
      isUsingDemoData: boolean;
    };
    expect(body.status).toBe('ambiguous');
    expect(body.clarificationPrompt).toContain('SSP may refer to more than one service');
    expect(body.isUsingDemoData).toBe(true);
  });

  it('rejects empty discovery query with HTTP 400', async () => {
    const res = await fetch(`${baseUrl}/api/discover`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: '   ' }),
    });
    expect(res.status).toBe(400);
  });

  it('returns ranked verified candidates for Official ChatGPT website', async () => {
    const res = await fetch(`${baseUrl}/api/discover`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: 'Official ChatGPT website' }),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      status: string;
      candidates: { domain: string; verdict: string; recommendedAsOfficial: boolean }[];
    };
    expect(body.status).toBe('results_found');
    expect(body.candidates[0].verdict).toBe('Verified');
    expect(body.candidates[0].recommendedAsOfficial).toBe(true);
    expect(body.candidates.filter((c) => c.verdict === 'Blocked').every((c) => !c.recommendedAsOfficial)).toBe(true);
  });
});
