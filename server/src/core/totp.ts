// RFC 6238 TOTP: SHA-1, 6 digits, 30-second steps, as all authenticator apps support.
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { decodeBase32, encodeBase32 } from './base32';

export const PERIOD_SECONDS = 30;
export const DIGITS = 6;

export function generateSecret(): string {
  return encodeBase32(randomBytes(20));
}

export function stepAt(timeMs: number): number {
  return Math.floor(timeMs / 1000 / PERIOD_SECONDS);
}

export function codeAt(secret: string, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));

  const digest = createHmac('sha1', decodeBase32(secret)).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary = digest.readUInt32BE(offset) & 0x7fffffff;

  return String(binary % 10 ** DIGITS).padStart(DIGITS, '0');
}

export type TotpCheck = { ok: true; step: number } | { ok: false; reason: 'invalid' | 'replayed' };

// Allows one step of clock drift each side; refuses already-used steps to stop replay.
export function verifyTotp(
  secret: string,
  code: string,
  options: { now?: number; window?: number; lastUsedStep?: number | null } = {}
): TotpCheck {
  const clean = String(code).replace(/\s/g, '');
  if (!/^\d{6}$/.test(clean)) return { ok: false, reason: 'invalid' };

  const current = stepAt(options.now ?? Date.now());
  const window = options.window ?? 1;

  for (let offset = -window; offset <= window; offset += 1) {
    const step = current + offset;
    if (safeEqual(codeAt(secret, step), clean)) {
      if (options.lastUsedStep != null && step <= options.lastUsedStep) {
        return { ok: false, reason: 'replayed' };
      }
      return { ok: true, step };
    }
  }

  return { ok: false, reason: 'invalid' };
}

export function otpauthUrl(secret: string, account: string, issuer: string): string {
  const label = encodeURIComponent(`${issuer}:${account}`);
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: String(DIGITS),
    period: String(PERIOD_SECONDS),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

export function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}
