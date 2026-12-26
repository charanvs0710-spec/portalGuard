# PortalGuard — Privacy-First Browser Security Agent (MVP)

PortalGuard is a human-controlled, security-first browser agent that helps users verify official websites, detect lookalike/phishing domains, understand evidence-based risk verdicts, inspect online form sensitivity without reading field values, and block sensitive data from entering AI prompts, API requests, logs, or storage.

---

## Architecture Overview

```text
portalguard/
├── shared/                # Pure TypeScript security core shared by frontend, backend, and extension
│   ├── schemas.ts         # Zod schemas & strict contracts (no `value` allowed on form metadata)
│   ├── urlAnalyzer.ts     # URL parser/normalizer, punycode/homograph skeleton, Levenshtein, redirects
│   ├── officialRegistry.ts# Auditable demo registry (gov, banking, education, AI, shopping, social)
│   ├── formInspector.ts   # Metadata-only field risk classifier (never reads values)
│   ├── sensitiveFirewall.ts# Forbidden-key blocker, secret masker, prompt-injection quarantine
│   ├── verdictEngine.ts   # Threat-intel adapters & conservative 4-verdict calculator
│   ├── discoveryProviders.ts # SearchProvider, OfficialSourceProvider, ThreatIntelProvider, DomainVerificationProvider
│   ├── officialWebsiteDiscovery.ts # OfficialWebsiteDiscovery service (parsing, ambiguity, ranking)
│   ├── aiSummarizer.ts    # Evidence-bounded AI responder & schema/safety output validator
│   └── demoScenarios.ts   # 5 interactive demo scenarios covering every verdict and OTP phishing
├── backend/               # Express + TypeScript secure API server
│   ├── app.ts             # Routes (/api/health, /api/investigate, /api/registry, /api/forms/inspect, etc.)
│   ├── middleware.ts      # Security headers, sliding-window rate limiter, sensitive-data firewall
│   ├── logger.ts          # Masked structured logger
│   ├── services.ts        # Config loader, threat-intel adapter factory, opt-in PrivacyStore
│   └── server.ts          # Server entrypoint (default http://127.0.0.1:4100)
├── frontend/              # React 18 + Vite + Tailwind simulated browser & AI side panel
│   └── src/
│       ├── App.tsx
│       ├── lib/           # API client with offline/error fallback & verdict styling tokens
│       └── components/    # BrowserShell, MockWebpage, SidePanel, TrustBadge, ApprovalDialog
├── extension/             # Least-privilege Manifest V3 Chrome/Edge extension skeleton
│   ├── manifest.json      # activeTab, scripting, sidePanel, storage (no <all_urls>/cookies/history)
│   ├── background.js      # Active-tab metadata-only inspector (never reads el.value)
│   ├── sidepanel.html
│   └── sidepanel.js
└── tests/                 # Vitest unit & backend API integration tests
```

---

## Core Security Guarantees

1. **Exact Four Verdicts:** `Verified`, `Caution`, `Unverified`, `Blocked` — each includes confidence level, evidence signals, last checked timestamp, recommended action, and limitations.
2. **HTTPS ≠ Legitimacy:** HTTPS is reported strictly as transport encryption, never as proof that a website is official.
3. **Sensitive-Data Firewall:** Passwords, OTPs, PINs, card CVVs, banking credentials, cookies, tokens, and private keys are excluded from:
   - AI prompt envelopes
   - Backend API payloads (enforced by Zod `.strict()` and firewall middleware returning HTTP `400`)
   - Structured logs
   - Browser storage / opt-in history
4. **Prompt-Injection Defense:** Untrusted webpage content is scanned, quarantined, and never placed into AI instruction context.
5. **Evidence-Bounded AI:** AI responses are schema-validated and rejected if they contradict the verified verdict or claim safety on non-`Verified` domains.
6. **Human-in-the-Loop Control:** Non-sensitive autofill requires explicit approval (`Approve`, `Cancel`, `Report`). Forms are never automatically submitted.
7. **Privacy by Default:** Investigation history is **OFF by default** and recorded only when the user opts in.

---

## Demo Scenarios Included

1. **Official Government Portal** (`https://www.ssa.gov/myaccount`) → `Verified`
2. **Lookalike Banking Domain** (`https://secure.paypa1-support.net/verify`) → `Blocked` (typosquat + redirect chain + embedded prompt-injection attempt)
3. **Suspicious Subdomain Portal** (`https://login.northstar-edu.org.portal-access.info/sso`) → `Caution`
4. **Unverified New Website** (`https://aurorastudio-crafts.shop/contact`) → `Unverified` (HTTPS only, inconclusive evidence)
5. **OTP & Banking Password Page** (`https://alerts.mybank-otp-confirm.com/step2`) → `Blocked` (live sensitive-data firewall demonstration)

---

## Getting Started

```bash
# 1. Install dependencies
npm install

# 2. Configure optional environment variables (no secrets required for demo mode)
cp .env.example .env

# 3. Run backend + frontend together
npm run dev
```

Or run them separately:
```bash
npm run dev:backend   # http://127.0.0.1:4100
npm run dev:frontend  # http://localhost:5173
```

### Verification Commands

```bash
npm run typecheck   # Type-checks frontend, shared, tests, and backend
npm test            # Runs Vitest unit + API integration suite
npm run build       # Builds production frontend (dist/) and backend (dist-backend/)
```

### Loading the MV3 Browser Extension Skeleton
See [extension/README.md](extension/README.md).

---

## Backend API Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Service status & active provider info |
| `GET` | `/api/registry` | Auditable demo official-domain registry (optional `?category=`) |
| `POST` | `/api/verify-domain` | Compare a URL against the official-domain registry |
| `POST` | `/api/redirects/analyze` | Analyze a redirect chain for cross-domain jumps / HTTP downgrades |
| `POST` | `/api/forms/inspect` | Classify visible form metadata (rejects raw `value` fields) |
| `POST` | `/api/investigate` | Run full evidence aggregation & verdict calculation |
| `POST` | `/api/discover` | Official Website Discovery from natural-language query |
| `POST` | `/api/ai/summarize` | Return validated, evidence-bounded explanation (injection-safe) |
| `POST` | `/api/approvals` | Record human approval/cancel/report decisions |
| `GET` / `DELETE` | `/api/history` | View or clear opt-in investigation history |

---

## Official Website Discovery

PortalGuard includes a natural-language **Official Website Discovery** workflow (`POST /api/discover` and the **Discover** tab in the side panel):

### How Discovery Works
1. **Query parsing & ambiguity detection:** Extracts intended organization/service, category, and country/region. If a query is ambiguous (such as `"Find the official SSP website"`, `"Official website of my university"`, or `"Find the genuine bank login page"`), PortalGuard refuses to guess silently and returns a clarification prompt with possible interpretations.
2. **Candidate gathering:** Queries the configured `SearchProvider` and cross-references `OfficialSourceProvider`. Search results are always treated as untrusted inputs.
3. **Full security verification:** Every candidate runs through PortalGuard's shared security core (URL normalization, lookalike/typosquat detection, punycode/homograph detection, official-domain registry, redirect analysis, threat intelligence, verdict engine, and evidence-bounded AI summary).
4. **Trusted-source strategy:**
   - **Government sites:** Prefer official government directories and verified `.gov`, `.gov.in`, and `.gov.uk` domains.
   - **Banking, education, shopping, social, and AI services:** Require official organization sources and curated domain records.
5. **Ranking rules:**
   - `exact_official` (highest) → `trusted_source` → `strong_match` → `search_only` (low, never marked `Verified`) → `blocked_or_suspicious` (lowest, **never recommended as official**).
6. **Safe opening confirmation:** Clicking **Open verified website** opens a confirmation modal displaying Domain, Verdict, Confidence, Evidence, and Last checked time before navigating. `Blocked` results never show an **Open verified website** button.

### Provider Status (Mock vs. Live)

| Provider Adapter | Default in MVP | Status |
| --- | --- | --- |
| `SearchProvider` | `MockSearchProvider` | **Mock (demo data, `isMock: true`)** |
| `OfficialSourceProvider` | `RegistryOfficialSourceProvider` | **Demo auditable registry (`isMock: true`)** |
| `ThreatIntelProvider` | `DefaultThreatIntelProvider` (`MockThreatIntelAdapter`) | **Mock (demo feed, `isMock: true`)** |
| `DomainVerificationProvider` | `SharedDomainVerificationProvider` | **Live local deterministic security core** |

### Configuring a Real Search Provider (Brave Search API v1)
PortalGuard includes a concrete server-side **`BraveSearchProvider`** adapter targeting the official Brave Web Search API (`https://api.search.brave.com/res/v1/web/search`) with `X-Subscription-Token` authentication, strict Zod validation (`BraveSearchResponseSchema`), HTTPS + SSRF protection, timeouts, response-size caps, dangerous URL filtering, and automatic safe fallback.

1. Obtain an API key from the Brave Search API dashboard (https://brave.com/search/api/).
2. Copy `.env.example` to `.env` and store the key **server-side only** (never in `frontend/` or `extension/`, and never commit `.env`):
   ```env
   SEARCH_PROVIDER=brave
   SEARCH_API_KEY=your_brave_api_key_here
   # Optional overrides:
   SEARCH_API_URL=
   SEARCH_TIMEOUT_MS=5000
   SEARCH_MAX_RESULTS=8
   DISCOVERY_CACHE_TTL_MS=300000
   OFFICIAL_DOMAINS_FILE=./data/official-domains.json
   ```
3. Restart the backend (`npm run dev:backend`). Check `GET http://127.0.0.1:4100/api/health` — it should report `searchProvider: "brave"` and `searchLiveConfigured: true` (the key itself is never returned).
4. Run a manual discovery check from the **Discover** tab or via `POST /api/discover` with `{ "query": "Official SSP website in Karnataka" }`.
5. **Mode selection behavior:**
   - `SEARCH_PROVIDER=mock` (or unset) → uses `MockSearchProvider` (`apiState: mock_results`, `dataMode: mock`).
   - `SEARCH_PROVIDER=brave` with `SEARCH_API_KEY` → uses `BraveSearchProvider` (`apiState: live_results`, `dataMode: live`).
   - `SEARCH_PROVIDER=generic` with both `SEARCH_API_KEY` and `SEARCH_API_URL` → uses `LiveSearchProvider`.
   - `SEARCH_PROVIDER=unavailable` → disables search (`apiState: provider_unavailable`).
   - Missing key, unknown provider name, HTTP error, timeout, or invalid JSON/schema → falls back safely (`apiState: fallback_results`, `dataMode: fallback`).
6. **Adding another provider:** Implement `SearchProvider` in `shared/discoveryProviders.ts` and register it in `createSearchProvider()` inside `backend/services.ts`.
7. **Adding an official domain:** Append a record to [data/official-domains.json](data/official-domains.json) with `organization`, `domain`, `category`, `country`, `state`, `sourceUrl`, `sourceName`, `lastVerifiedAt`, `verificationStatus`, `allowedSubdomains`, and `aliases`.
8. **Caching & privacy:** `DiscoveryCache` caches only public, non-sensitive query results in memory for `DISCOVERY_CACHE_TTL_MS` (default 5 min), returns `apiState: cached_results` with `cachedAt`/`cacheExpiresAt`, evicts expired entries, refuses secret-like queries, and never stores browsing history by default.
9. **Why search results are not proof of authenticity:** Search rankings can be poisoned by ads, SEO abuse, or lookalike clones. Every candidate is verified against PortalGuard's URL normalizer, lookalike/homograph detectors, official-source records, redirect checks, and verdict engine.

---

## Known Limitations

- Official Website Discovery uses a deterministic **mock search provider** (`isMock: true`) and never pretends mock results are live.
- The official-domain registry is a curated **demo dataset** (18 entries across 6 categories), not a live global registry.
- Threat-intelligence uses a deterministic **mock adapter** (`isMock: true`) until an external provider key is configured server-side.
- The simulated web prototype does not fetch arbitrary live third-party websites or perform server-side HTTP redirect tracing for custom URLs.
- AI summarization uses a deterministic, evidence-bounded engine by default (no external LLM API key required).

## Recommended Next Steps

1. Sync `officialRegistry.ts` with signed public feeds (e.g., `.gov` dotgov-data, institutional allowlists, HSTS preload).
2. Implement server-side `ThreatIntelAdapter` plugins (Google Safe Browsing, URLhaus, VirusTotal) behind environment variables.
3. Add SSRF-hardened server-side redirect tracing (blocking RFC1918/loopback IPs and enforcing strict timeouts).
4. Bundle the React side panel directly into `extension/sidepanel.html` so the unpacked MV3 extension shares the full UI with offline fallback.
5. Add automated Playwright E2E and accessibility (`axe`) checks.
