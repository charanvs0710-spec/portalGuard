import type { DiscoveryResult } from './schemas.js';
import { isForbiddenKey, maskSensitiveText } from './sensitiveFirewall.js';

interface CacheEntry {
  value: DiscoveryResult;
  cachedAt: string;
  expiresAtMs: number;
  expiresAt: string;
}

export interface DiscoveryCacheOptions {
  ttlMs?: number;
  maxEntries?: number;
  now?: () => number;
}

/**
 * Small server-side TTL cache for public, non-sensitive discovery metadata.
 * - Never caches passwords, OTPs, PINs, cookies, tokens, or private user content.
 * - Does not persist browsing history.
 * - Automatically evicts expired entries on read.
 */
export class DiscoveryCache {
  private readonly store = new Map<string, CacheEntry>();
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly now: () => number;

  constructor(options: DiscoveryCacheOptions = {}) {
    this.ttlMs = options.ttlMs ?? 5 * 60_000;
    this.maxEntries = options.maxEntries ?? 100;
    this.now = options.now ?? (() => Date.now());
  }

  static normalizeKey(query: string): string {
    return query.trim().toLowerCase().replace(/\s+/g, ' ');
  }

  get(query: string): { result: DiscoveryResult; cachedAt: string; expiresAt: string } | null {
    const key = DiscoveryCache.normalizeKey(query);
    const entry = this.store.get(key);
    if (!entry) return null;

    if (this.now() >= entry.expiresAtMs) {
      this.store.delete(key);
      return null;
    }

    return {
      result: {
        ...entry.value,
        cached: true,
        cachedAt: entry.cachedAt,
        cacheExpiresAt: entry.expiresAt,
        dataMode: 'cached',
        apiState: 'cached_results',
      },
      cachedAt: entry.cachedAt,
      expiresAt: entry.expiresAt,
    };
  }

  set(query: string, result: DiscoveryResult): { cachedAt: string; expiresAt: string } | null {
    // Only cache safe public results (never cache outages or sensitive patterns)
    if (result.status === 'search_provider_unavailable') return null;

    const key = DiscoveryCache.normalizeKey(query);
    if (!key) return null;

    // Refuse to cache queries containing secret-like strings or forbidden key assignments
    const maskCheck = maskSensitiveText(query, 'storage');
    if (maskCheck.events.length > 0 || isForbiddenKey(key)) {
      return null;
    }

    const nowMs = this.now();
    const cachedAt = new Date(nowMs).toISOString();
    const expiresAtMs = nowMs + this.ttlMs;
    const expiresAt = new Date(expiresAtMs).toISOString();

    if (this.store.size >= this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
      }
    }

    this.store.set(key, {
      value: result,
      cachedAt,
      expiresAtMs,
      expiresAt,
    });

    return { cachedAt, expiresAt };
  }

  clear(): void {
    this.store.clear();
  }

  get size(): number {
    return this.store.size;
  }
}
