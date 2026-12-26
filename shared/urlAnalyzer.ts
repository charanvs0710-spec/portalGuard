import type { NormalizedUrlInfo, RedirectAnalysisResult, RedirectHop } from './schemas.js';

const MULTI_PART_TLDS = new Set([
  'co.uk',
  'org.uk',
  'gov.uk',
  'ac.uk',
  'com.au',
  'gov.au',
  'edu.au',
  'co.in',
  'gov.in',
  'nic.in',
  'ac.in',
  'co.jp',
  'go.jp',
  'com.br',
  'gov.br',
  'co.nz',
  'govt.nz',
]);

const SUSPICIOUS_URL_KEYWORDS = [
  'login',
  'signin',
  'verify',
  'verification',
  'update-account',
  'suspend',
  'suspended',
  'urgent',
  'alert',
  'otp',
  'passcode',
  'security-check',
  'confirm-identity',
  'unlock',
  'reset-password',
  'billing-issue',
  'refund-claim',
  'kyc-update',
];

const DANGEROUS_PROTOCOLS = new Set(['javascript:', 'data:', 'vbscript:', 'file:', 'blob:']);

/**
 * Common Cyrillic/Greek/digit homoglyph mappings to ASCII skeleton for lookalike detection.
 */
const CONFUSABLE_MAP: Record<string, string> = {
  // Cyrillic
  '\u0430': 'a', // а
  '\u0435': 'e', // е
  '\u043e': 'o', // о
  '\u0440': 'p', // р
  '\u0441': 'c', // с
  '\u0443': 'y', // у
  '\u0445': 'x', // х
  '\u0456': 'i', // і
  '\u0455': 's', // ѕ
  '\u0458': 'j', // ј
  // Greek
  '\u03b1': 'a', // α
  '\u03bf': 'o', // ο
  '\u03c1': 'p', // ρ
  '\u03b5': 'e', // ε
  '\u03b9': 'i', // ι
  '\u03ba': 'k', // κ
  // Leet-speak / visual digit substitutions
  '0': 'o',
  '1': 'l',
  '3': 'e',
  '4': 'a',
  '5': 's',
  '7': 't',
  '@': 'a',
  '$': 's',
};

export function toConfusableSkeleton(input: string): string {
  const lowered = input.toLowerCase();
  let result = '';
  for (const ch of lowered) {
    result += CONFUSABLE_MAP[ch] ?? ch;
  }
  // Visual digraph lookalikes: rn -> m, vv -> w
  return result.replace(/rn/g, 'm').replace(/vv/g, 'w');
}

export function extractRegisteredDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.$/, '');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean) || clean.includes(':')) {
    return clean;
  }
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

export function extractSubdomains(hostname: string, registeredDomain: string): string[] {
  const clean = hostname.toLowerCase().replace(/\.$/, '');
  if (clean === registeredDomain || !clean.endsWith(`.${registeredDomain}`)) {
    return [];
  }
  const prefix = clean.slice(0, clean.length - registeredDomain.length - 1);
  return prefix.split('.').filter(Boolean);
}

function isIpv4OrIpv6(hostname: string): boolean {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
    return hostname.split('.').every((octet) => Number(octet) <= 255);
  }
  return hostname.startsWith('[') && hostname.endsWith(']');
}

export function parseAndNormalizeUrl(rawInput: string): NormalizedUrlInfo {
  const originalInput = rawInput ?? '';
  const trimmed = originalInput.trim();

  if (!trimmed) {
    return invalidUrl(originalInput, 'URL is empty.');
  }

  if (trimmed.length > 2048) {
    return invalidUrl(originalInput, 'URL exceeds maximum safe length (2048 characters).');
  }

  // Detect control characters / whitespace injection
  if (/[\x00-\x1f\x7f]/.test(trimmed)) {
    return invalidUrl(originalInput, 'URL contains invalid control characters.');
  }

  // Check for dangerous explicit schemes
  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(trimmed);
  if (schemeMatch) {
    const scheme = `${schemeMatch[1].toLowerCase()}:`;
    if (DANGEROUS_PROTOCOLS.has(scheme)) {
      return invalidUrl(originalInput, `Unsupported or dangerous URL scheme "${scheme}".`);
    }
    if (scheme !== 'http:' && scheme !== 'https:') {
      return invalidUrl(originalInput, `Only http:// and https:// URLs can be inspected (received "${scheme}").`);
    }
  }

  // Allow user to enter bare domain like "www.irs.gov" by assuming https:// only for parsing
  const candidate = schemeMatch ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return invalidUrl(originalInput, 'URL syntax is malformed and could not be parsed.');
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname || hostname.includes('..') || hostname.startsWith('-') || hostname.endsWith('-')) {
    return invalidUrl(originalInput, 'Hostname is empty or malformed.');
  }

  const hasNonAsciiHost = /[^\x00-\x7F]/.test(rawInput);
  const hasPunycode = hostname.split('.').some((label) => label.startsWith('xn--'));
  const hasEmbeddedCredentials = Boolean(parsed.username || parsed.password);
  const isIpAddress = isIpv4OrIpv6(hostname);

  if (!isIpAddress && !hostname.includes('.')) {
    return invalidUrl(originalInput, 'Hostname must include a valid domain and top-level domain.');
  }

  const registeredDomain = extractRegisteredDomain(hostname);
  const subdomains = extractSubdomains(hostname, registeredDomain);

  // Strip embedded credentials & fragments from normalized display URL so secrets never leak
  const safeNormalized = new URL(parsed.toString());
  safeNormalized.username = '';
  safeNormalized.password = '';
  safeNormalized.hash = '';

  const lowerUrlForKeywords = `${hostname}${parsed.pathname}`.toLowerCase();
  const suspiciousKeywordsInUrl = SUSPICIOUS_URL_KEYWORDS.filter((kw) => lowerUrlForKeywords.includes(kw));

  return {
    originalInput,
    valid: true,
    error: null,
    normalizedUrl: safeNormalized.toString(),
    protocol: parsed.protocol,
    hostname,
    registeredDomain,
    subdomains,
    port: parsed.port || null,
    pathname: parsed.pathname || '/',
    hasHttps: parsed.protocol === 'https:',
    hasEmbeddedCredentials,
    isIpAddress,
    hasPunycode,
    hasNonAsciiHost,
    suspiciousKeywordsInUrl,
  };
}

function invalidUrl(originalInput: string, error: string): NormalizedUrlInfo {
  return {
    originalInput,
    valid: false,
    error,
    normalizedUrl: null,
    protocol: null,
    hostname: null,
    registeredDomain: null,
    subdomains: [],
    port: null,
    pathname: null,
    hasHttps: false,
    hasEmbeddedCredentials: false,
    isIpAddress: false,
    hasPunycode: false,
    hasNonAsciiHost: false,
    suspiciousKeywordsInUrl: [],
  };
}

export function levenshteinDistance(a: string, b: string): number {
  const s = a.toLowerCase();
  const t = b.toLowerCase();
  const m = s.length;
  const n = t.length;

  if (m === 0) return n;
  if (n === 0) return m;

  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

export function computeSimilarity(a: string, b: string): number {
  const maxLen = Math.max(a.length, b.length);
  if (maxLen === 0) return 1;
  const dist = levenshteinDistance(a, b);
  return Math.max(0, Number((1 - dist / maxLen).toFixed(3)));
}

/**
 * Strips the TLD portion to compare core domain labels (e.g. "paypa1" vs "paypal").
 */
export function getDomainLabel(registeredDomain: string): string {
  const parts = registeredDomain.split('.');
  return parts[0] ?? registeredDomain;
}

export function analyzeRedirectChain(
  finalUrl: string,
  chain?: string[],
): RedirectAnalysisResult {
  const timestamp = new Date().toISOString();

  if (!chain || chain.length === 0) {
    return {
      available: false,
      status: 'unavailable',
      hops: [],
      crossDomainRedirects: 0,
      downgradedToHttp: false,
      summary: 'Live server-side redirect tracing is not active for this URL. Only the destination URL was analyzed.',
      source: 'Redirect Analyzer (offline/adapter interface)',
      timestamp,
    };
  }

  const fullChain = chain[chain.length - 1] === finalUrl ? chain : [...chain, finalUrl];
  const hops: RedirectHop[] = [];
  let crossDomainRedirects = 0;
  let downgradedToHttp = false;
  let prevDomain: string | null = null;
  let hadHttps = false;

  fullChain.forEach((hopUrl, idx) => {
    const parsed = parseAndNormalizeUrl(hopUrl);
    const domain = parsed.registeredDomain ?? 'unknown';
    const isLast = idx === fullChain.length - 1;
    let note = isLast ? 'Final destination' : 'Redirect hop';

    if (prevDomain && prevDomain !== domain) {
      crossDomainRedirects += 1;
      note = `Cross-domain jump (${prevDomain} → ${domain})`;
    }
    if (hadHttps && parsed.valid && !parsed.hasHttps) {
      downgradedToHttp = true;
      note = 'Protocol downgraded from HTTPS to HTTP';
    }
    if (parsed.hasHttps) hadHttps = true;
    prevDomain = domain;

    hops.push({
      step: idx + 1,
      url: parsed.normalizedUrl ?? hopUrl,
      hostname: parsed.hostname ?? 'invalid',
      statusCode: isLast ? 200 : idx === 0 ? 302 : 301,
      note,
    });
  });

  const summary =
    downgradedToHttp
      ? `Redirect chain downgraded from HTTPS to HTTP across ${hops.length} hops.`
      : crossDomainRedirects > 0
        ? `Observed ${crossDomainRedirects} cross-domain redirect${crossDomainRedirects === 1 ? '' : 's'} across ${hops.length} hops.`
        : `All ${hops.length} hops stayed within the same domain.`;

  return {
    available: true,
    status: 'confirmed',
    hops,
    crossDomainRedirects,
    downgradedToHttp,
    summary,
    source: 'Redirect Analyzer (simulated trace)',
    timestamp,
  };
}
