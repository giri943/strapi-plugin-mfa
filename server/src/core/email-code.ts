// Six-digit email codes, bound to one user and stored hashed.
import { randomInt } from 'node:crypto';
import { sha256 } from './secret-box';
import { safeEqual } from './totp';

export function generateEmailCode(): string {
  return String(randomInt(0, 1_000_000)).padStart(6, '0');
}

export function hashEmailCode(userId: number | string, code: string): string {
  return sha256(`${userId}:${String(code).replace(/\s/g, '')}`);
}

export function emailCodeMatches(userId: number | string, code: string, storedHash: string | null): boolean {
  if (!storedHash || !/^\d{6}$/.test(String(code).replace(/\s/g, ''))) return false;
  return safeEqual(hashEmailCode(userId, code), storedHash);
}
