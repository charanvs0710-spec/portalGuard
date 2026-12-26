import type { DomainMatchResult, NormalizedUrlInfo, OfficialDomainEntry } from './schemas.js';
import {
  computeSimilarity,
  getDomainLabel,
  toConfusableSkeleton,
} from './urlAnalyzer.js';

/**
 * Auditable demo registry of known official domains.
 * In production, entries should be synced from signed public registries
 * (e.g., .gov dotgov-data, HSTS preload, verified institutional feeds).
 */
export const OFFICIAL_DOMAIN_REGISTRY: readonly OfficialDomainEntry[] = [
  {
    id: 'gov-ssa',
    organization: 'Social Security Administration',
    category: 'government',
    officialDomain: 'ssa.gov',
    allowedSubdomains: ['www', 'secure', 'faq'],
    aliases: ['social security', 'ssa', 'my social security'],
    country: 'US',
    verificationSource: 'Demo Auditable .gov Registry',
    lastAuditedAt: '2026-12-01T00:00:00.000Z',
    notes: 'Official US federal government portal. Always verify the exact .gov ending.',
  },
  {
    id: 'gov-irs',
    organization: 'Internal Revenue Service',
    category: 'government',
    officialDomain: 'irs.gov',
    allowedSubdomains: ['www', 'sa', 'apps'],
    aliases: ['irs', 'tax portal', 'internal revenue'],
    country: 'US',
    verificationSource: 'Demo Auditable .gov Registry',
    lastAuditedAt: '2026-12-01T00:00:00.000Z',
  },
  {
    id: 'gov-uk',
    organization: 'GOV.UK Digital Services',
    category: 'government',
    officialDomain: 'gov.uk',
    allowedSubdomains: ['www', 'account', 'tax'],
    aliases: ['hmrc', 'gov uk', 'uk government', 'uk passport'],
    country: 'UK',
    verificationSource: 'Demo Auditable .gov.uk Registry',
    lastAuditedAt: '2026-12-01T00:00:00.000Z',
  },
  {
    id: 'gov-us-passport',
    organization: 'U.S. Department of State — Passports',
    category: 'government',
    officialDomain: 'travel.state.gov',
    allowedSubdomains: ['www', 'pptform'],
    aliases: ['passport', 'us passport', 'passport application', 'department of state', 'travel state'],
    country: 'US',
    verificationSource: 'Demo Auditable .gov Registry',
    lastAuditedAt: '2026-12-12T00:00:00.000Z',
    notes: 'Official U.S. government passport application and renewal guidance portal.',
  },
  {
    id: 'gov-in-passport',
    organization: 'Passport Seva — Ministry of External Affairs (India)',
    category: 'government',
    officialDomain: 'passportindia.gov.in',
    allowedSubdomains: ['www', 'portal2'],
    aliases: ['passport seva', 'india passport', 'indian passport', 'mea passport'],
    country: 'IN',
    verificationSource: 'Demo Auditable .gov.in Registry',
    lastAuditedAt: '2026-12-12T00:00:00.000Z',
    notes: 'Official Government of India passport application portal.',
  },
  {
    id: 'gov-in-tax',
    organization: 'Income Tax Department — Government of India',
    category: 'government',
    officialDomain: 'incometax.gov.in',
    allowedSubdomains: ['www', 'eportal'],
    aliases: ['income tax india', 'india tax', 'itr', 'e-filing tax', 'incometax'],
    country: 'IN',
    verificationSource: 'Demo Auditable .gov.in Registry',
    lastAuditedAt: '2026-12-12T00:00:00.000Z',
  },
  {
    id: 'gov-in-ssp-karnataka',
    organization: 'State Scholarship Portal (Karnataka, India)',
    category: 'government',
    officialDomain: 'karnataka.gov.in',
    allowedSubdomains: ['www', 'ssp.postmatric', 'ssp.prematric'],
    aliases: ['karnataka ssp', 'ssp karnataka', 'state scholarship portal karnataka', 'post matric scholarship karnataka'],
    country: 'IN',
    verificationSource: 'Demo Auditable .gov.in Registry',
    lastAuditedAt: '2026-12-21T00:00:00.000Z',
    notes: 'State scholarship portal under the official karnataka.gov.in domain.',
  },
  {
    id: 'gov-in-nsp',
    organization: 'National Scholarship Portal (India)',
    category: 'government',
    officialDomain: 'scholarships.gov.in',
    allowedSubdomains: ['www'],
    aliases: ['nsp', 'national scholarship portal', 'india scholarship portal'],
    country: 'IN',
    verificationSource: 'Demo Auditable .gov.in Registry',
    lastAuditedAt: '2026-12-21T00:00:00.000Z',
  },
  {
    id: 'bank-sbi',
    organization: 'State Bank of India (SBI)',
    category: 'banking',
    officialDomain: 'sbi.co.in',
    allowedSubdomains: ['www', 'onlinesbi', 'bank'],
    aliases: ['sbi', 'state bank of india', 'yono sbi', 'sbi login'],
    country: 'IN',
    verificationSource: 'Demo Verified Financial Registry',
    lastAuditedAt: '2026-12-21T00:00:00.000Z',
  },
  {
    id: 'bank-sbi-online',
    organization: 'SBI Online Banking (Retail)',
    category: 'banking',
    officialDomain: 'onlinesbi.sbi',
    allowedSubdomains: ['www', 'retail', 'corp'],
    aliases: ['onlinesbi', 'sbi netbanking', 'sbi online', 'state bank online'],
    country: 'IN',
    verificationSource: 'Demo Verified Financial Registry',
    lastAuditedAt: '2026-12-21T00:00:00.000Z',
  },
  {
    id: 'bank-paypal',
    organization: 'PayPal',
    category: 'banking',
    officialDomain: 'paypal.com',
    allowedSubdomains: ['www', 'signin', 'developer'],
    aliases: ['paypal', 'pay pal'],
    country: 'Global',
    verificationSource: 'Demo Verified Financial Registry',
    lastAuditedAt: '2026-12-05T00:00:00.000Z',
  },
  {
    id: 'bank-chase',
    organization: 'Chase Bank',
    category: 'banking',
    officialDomain: 'chase.com',
    allowedSubdomains: ['www', 'secure', 'secure01a'],
    aliases: ['chase', 'jpmorgan chase'],
    country: 'US',
    verificationSource: 'Demo Verified Financial Registry',
    lastAuditedAt: '2026-12-05T00:00:00.000Z',
  },
  {
    id: 'bank-mybank-demo',
    organization: 'Northstar Federal Bank (Demo)',
    category: 'banking',
    officialDomain: 'mybank.example',
    allowedSubdomains: ['www', 'online', 'login'],
    aliases: ['mybank', 'northstar bank', 'northstar federal'],
    country: 'Demo',
    verificationSource: 'Demo Verified Financial Registry',
    lastAuditedAt: '2026-12-10T00:00:00.000Z',
  },
  {
    id: 'edu-northstar',
    organization: 'Northstar University (Demo)',
    category: 'education',
    officialDomain: 'northstar-edu.org',
    allowedSubdomains: ['www', 'portal', 'library'],
    aliases: ['northstar university', 'northstar edu'],
    country: 'US',
    verificationSource: 'Demo Verified Education Registry',
    lastAuditedAt: '2026-12-03T00:00:00.000Z',
  },
  {
    id: 'edu-mit',
    organization: 'Massachusetts Institute of Technology',
    category: 'education',
    officialDomain: 'mit.edu',
    allowedSubdomains: ['www', 'ocw', 'canvas'],
    aliases: ['mit', 'massachusetts institute of technology'],
    country: 'US',
    verificationSource: 'Demo Verified Education Registry',
    lastAuditedAt: '2026-12-03T00:00:00.000Z',
  },
  {
    id: 'ai-chatgpt',
    organization: 'ChatGPT (OpenAI)',
    category: 'ai',
    officialDomain: 'chatgpt.com',
    allowedSubdomains: ['www', 'auth'],
    aliases: ['chatgpt', 'chat gpt', 'openai chat'],
    country: 'Global',
    verificationSource: 'Demo Verified Technology Registry',
    lastAuditedAt: '2026-12-12T00:00:00.000Z',
    notes: 'Official ChatGPT web application domain operated by OpenAI.',
  },
  {
    id: 'ai-openai',
    organization: 'OpenAI',
    category: 'ai',
    officialDomain: 'openai.com',
    allowedSubdomains: ['www', 'platform', 'help', 'auth'],
    aliases: ['openai', 'open ai', 'chatgpt'],
    country: 'Global',
    verificationSource: 'Demo Verified Technology Registry',
    lastAuditedAt: '2026-12-08T00:00:00.000Z',
  },
  {
    id: 'ai-deepmind',
    organization: 'Google DeepMind / Gemini',
    category: 'ai',
    officialDomain: 'google.com',
    allowedSubdomains: ['www', 'gemini', 'ai', 'accounts'],
    aliases: ['google', 'gemini', 'deepmind'],
    country: 'Global',
    verificationSource: 'Demo Verified Technology Registry',
    lastAuditedAt: '2026-12-08T00:00:00.000Z',
  },
  {
    id: 'shop-amazon',
    organization: 'Amazon',
    category: 'shopping',
    officialDomain: 'amazon.com',
    allowedSubdomains: ['www', 'smile', 'pay'],
    aliases: ['amazon', 'prime'],
    country: 'Global',
    verificationSource: 'Demo Verified Commerce Registry',
    lastAuditedAt: '2026-12-04T00:00:00.000Z',
  },
  {
    id: 'social-github',
    organization: 'GitHub',
    category: 'social_media',
    officialDomain: 'github.com',
    allowedSubdomains: ['www', 'gist', 'docs'],
    aliases: ['github'],
    country: 'Global',
    verificationSource: 'Demo Verified Platform Registry',
    lastAuditedAt: '2026-12-04T00:00:00.000Z',
  },
  {
    id: 'social-linkedin',
    organization: 'LinkedIn',
    category: 'social_media',
    officialDomain: 'linkedin.com',
    allowedSubdomains: ['www', 'business', 'learning'],
    aliases: ['linkedin'],
    country: 'Global',
    verificationSource: 'Demo Verified Platform Registry',
    lastAuditedAt: '2026-12-04T00:00:00.000Z',
  },
];

/**
 * Compares a parsed URL against the official-domain registry.
 * Detects exact matches, allowed subdomains, subdomain spoofing
 * (e.g., login.northstar-edu.org.portal-access.info), and lookalike/typosquat domains.
 */
export function matchOfficialDomain(
  urlInfo: NormalizedUrlInfo,
  claimedOrganization?: string,
  registry: readonly OfficialDomainEntry[] = OFFICIAL_DOMAIN_REGISTRY,
): DomainMatchResult {
  if (!urlInfo.valid || !urlInfo.registeredDomain || !urlInfo.hostname) {
    return {
      matched: false,
      matchType: 'no_match',
      matchedEntry: null,
      suspectedTarget: null,
      similarityScore: 0,
      explanation: 'Domain could not be compared because the URL is invalid or incomplete.',
    };
  }

  const host = urlInfo.hostname.toLowerCase();
  const regDomain = urlInfo.registeredDomain.toLowerCase();
  const hostSkeleton = toConfusableSkeleton(host);
  const labelSkeleton = toConfusableSkeleton(getDomainLabel(regDomain));
  const rawLabel = getDomainLabel(regDomain);

  // 1. Exact official domain or allowed subdomain (supports scoped entries like travel.state.gov)
  for (const entry of registry) {
    const official = entry.officialDomain.toLowerCase();
    const isScopedOfficial = host === official || host.endsWith(`.${official}`);
    if (regDomain === official || (official.split('.').length >= 3 && isScopedOfficial)) {
      if (host === official) {
        return {
          matched: true,
          matchType: 'exact_official',
          matchedEntry: entry,
          suspectedTarget: null,
          similarityScore: 1,
          explanation: `Domain "${host}" exactly matches the official domain for ${entry.organization} in the auditable demo registry.`,
        };
      }
      const prefix = host.slice(0, host.length - official.length - 1);
      const prefixParts = prefix.split('.').filter(Boolean);
      const primarySub = prefixParts[prefixParts.length - 1] ?? '';
      if (entry.allowedSubdomains.includes(primarySub) || entry.allowedSubdomains.includes(prefix)) {
        return {
          matched: true,
          matchType: 'allowed_subdomain',
          matchedEntry: entry,
          suspectedTarget: null,
          similarityScore: 1,
          explanation: `Subdomain "${host}" belongs to verified official domain "${official}" (${entry.organization}) and matches an approved subdomain prefix.`,
        };
      }
      // Subdomain exists under official domain but not listed in allowedSubdomains
      return {
        matched: true,
        matchType: 'exact_official',
        matchedEntry: entry,
        suspectedTarget: null,
        similarityScore: 0.95,
        explanation: `Registered domain "${official}" matches ${entry.organization}, though subdomain "${prefix}" is not explicitly listed in the demo allowlist.`,
      };
    }
  }

  // 2. Subdomain spoofing (official domain embedded inside a subdomain of an attacker's domain)
  for (const entry of registry) {
    const official = entry.officialDomain.toLowerCase();
    const officialLabel = getDomainLabel(official);
    const subJoined = urlInfo.subdomains.join('.');
    if (
      subJoined.includes(official) ||
      (subJoined.length > 0 && officialLabel.length >= 4 && subJoined.includes(officialLabel))
    ) {
      return {
        matched: false,
        matchType: 'subdomain_spoof',
        matchedEntry: null,
        suspectedTarget: entry,
        similarityScore: 0.9,
        explanation: `The subdomain references "${entry.organization}" (${official}), but the actual registered domain controlling this site is "${regDomain}".`,
      };
    }
  }

  // 3. Lookalike / typosquat / brand-in-domain mismatch
  let bestTarget: OfficialDomainEntry | null = null;
  let bestScore = 0;
  let bestReason = '';

  const claimedLower = claimedOrganization?.toLowerCase().trim() ?? '';

  for (const entry of registry) {
    const officialLabel = getDomainLabel(entry.officialDomain);
    const officialSkeleton = toConfusableSkeleton(officialLabel);

    // Check raw domain containing brand name + extra words (e.g. "paypa1-support.net", "mybank-otp-confirm.com")
    const segments = rawLabel.split(/[-_]+/).filter(Boolean);
    const skeletonSegments = segments.map((s) => toConfusableSkeleton(s));

    const containsOfficialSkeleton =
      officialSkeleton.length >= 4 &&
      (labelSkeleton.includes(officialSkeleton) || skeletonSegments.includes(officialSkeleton));

    if (containsOfficialSkeleton && regDomain !== entry.officialDomain) {
      const score = 0.92;
      if (score > bestScore) {
        bestScore = score;
        bestTarget = entry;
        bestReason = `Domain "${regDomain}" contains a name visually identical to "${officialLabel}" (${entry.organization}), but the registered domain is not "${entry.officialDomain}".`;
      }
      continue;
    }

    // Check alias match inside domain (e.g. "mybank" inside "mybank-otp-confirm.com")
    const aliasInDomain = entry.aliases.find((alias) => {
      const compact = toConfusableSkeleton(alias.replace(/[^a-z0-9]/gi, ''));
      return compact.length >= 4 && labelSkeleton.includes(compact);
    });
    if (aliasInDomain && regDomain !== entry.officialDomain) {
      const score = 0.88;
      if (score > bestScore) {
        bestScore = score;
        bestTarget = entry;
        bestReason = `Domain "${regDomain}" imitates "${entry.organization}" using alias "${aliasInDomain}", which differs from official domain "${entry.officialDomain}".`;
      }
      continue;
    }

    // Check edit-distance similarity against core label (both raw & skeleton)
    const simRaw = computeSimilarity(rawLabel, officialLabel);
    const simSkeleton = computeSimilarity(labelSkeleton, officialSkeleton);
    const maxSim = Math.max(simRaw, simSkeleton);

    if (officialLabel.length >= 4 && maxSim >= 0.72 && regDomain !== entry.officialDomain) {
      if (maxSim > bestScore) {
        bestScore = maxSim;
        bestTarget = entry;
        bestReason = `Domain "${regDomain}" closely resembles "${entry.officialDomain}" (${Math.round(maxSim * 100)}% similarity via typosquatting or lookalike characters) but is not the official domain.`;
      }
    }

    // Check if host skeleton matches claimed organization's official domain
    if (
      claimedLower &&
      (entry.organization.toLowerCase().includes(claimedLower) ||
        entry.aliases.some((a) => claimedLower.includes(a))) &&
      regDomain !== entry.officialDomain
    ) {
      if (0.85 > bestScore) {
        bestScore = 0.85;
        bestTarget = entry;
        bestReason = `Page claims to represent "${entry.organization}", whose official domain is "${entry.officialDomain}", not "${regDomain}".`;
      }
    }

    // Also catch punycode/confusable mismatch against official domain string
    if (hostSkeleton.includes(officialSkeleton) && urlInfo.hasPunycode) {
      if (0.95 > bestScore) {
        bestScore = 0.95;
        bestTarget = entry;
        bestReason = `Punycode/IDN characters in "${host}" resemble "${entry.officialDomain}" (${entry.organization}). This is a strong homograph phishing signal.`;
      }
    }
  }

  if (bestTarget && bestScore >= 0.72) {
    return {
      matched: false,
      matchType: 'lookalike_mismatch',
      matchedEntry: null,
      suspectedTarget: bestTarget,
      similarityScore: Number(bestScore.toFixed(2)),
      explanation: bestReason,
    };
  }

  return {
    matched: false,
    matchType: 'no_match',
    matchedEntry: null,
    suspectedTarget: null,
    similarityScore: 0,
    explanation: `Domain "${regDomain}" does not appear in PortalGuard's auditable official-domain registry. Absence from the demo registry does not prove malice, but PortalGuard cannot verify legitimacy.`,
  };
}
