import type { NextFunction, Request, Response } from 'express';
import { detectForbiddenKeys } from '../shared/sensitiveFirewall.js';
import { safeLog } from './logger.js';

/**
 * Adds strict defensive HTTP security headers.
 */
export function securityHeaders(_req: Request, res: Response, next: NextFunction): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
  );
  next();
}

interface RateBucket {
  count: number;
  resetAt: number;
}

/**
 * Sliding-window in-memory rate limiter for abuse protection.
 */
export function createRateLimiter(windowMs = 60_000, maxRequests = 60) {
  const buckets = new Map<string, RateBucket>();

  return (req: Request, res: Response, next: NextFunction): void => {
    const key = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const existing = buckets.get(key);

    if (!existing || now >= existing.resetAt) {
      buckets.set(key, { count: 1, resetAt: now + windowMs });
      res.setHeader('X-RateLimit-Limit', String(maxRequests));
      res.setHeader('X-RateLimit-Remaining', String(maxRequests - 1));
      next();
      return;
    }

    if (existing.count >= maxRequests) {
      const retryAfterSec = Math.ceil((existing.resetAt - now) / 1000);
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({
        error: 'Rate limit exceeded. Please wait before making additional security requests.',
        retryAfterSeconds: retryAfterSec,
      });
      return;
    }

    existing.count += 1;
    res.setHeader('X-RateLimit-Limit', String(maxRequests));
    res.setHeader('X-RateLimit-Remaining', String(maxRequests - existing.count));
    next();
  };
}

/**
 * Sensitive-Data Firewall middleware.
 * Rejects any incoming API request that contains forbidden credential/value keys
 * so passwords, OTPs, PINs, card numbers, cookies, or tokens never reach route handlers or logs.
 */
export function sensitiveDataFirewall(req: Request, res: Response, next: NextFunction): void {
  if (req.body && typeof req.body === 'object') {
    const forbiddenFound = detectForbiddenKeys(req.body);
    if (forbiddenFound.length > 0) {
      safeLog('warn', 'Sensitive-data firewall blocked request containing forbidden keys', {
        path: req.path,
        blockedKeys: forbiddenFound,
      });
      res.status(400).json({
        error: 'Request rejected by PortalGuard Sensitive-Data Firewall.',
        detail:
          'Sensitive values or forbidden keys (passwords, OTPs, PINs, tokens, cookies, card numbers, or raw field values) must never be transmitted to the backend.',
        blockedKeys: forbiddenFound,
      });
      return;
    }
  }
  next();
}
