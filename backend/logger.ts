import { maskSensitiveText, scrubPayload } from '../shared/sensitiveFirewall.js';

export type LogLevel = 'info' | 'warn' | 'error';

/**
 * Masked structured logger.
 * Guarantees sensitive keys and secret patterns are redacted before writing to stdout/stderr.
 */
export function safeLog(level: LogLevel, message: string, meta?: Record<string, unknown>): void {
  const safeMsg = maskSensitiveText(message, 'logger').text;
  const safeMeta = meta ? scrubPayload(meta, 'logger').sanitized : undefined;

  const entry = {
    ts: new Date().toISOString(),
    level,
    msg: safeMsg,
    ...(safeMeta ? { meta: safeMeta } : {}),
  };

  const line = JSON.stringify(entry);
  if (level === 'error') {
    console.error(line);
  } else if (level === 'warn') {
    console.warn(line);
  } else {
    console.log(line);
  }
}
