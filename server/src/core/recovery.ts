// Single-use recovery codes: shown once, stored only as SHA-256 hashes.
import { randomInt } from 'node:crypto';
import { sha256 } from './secret-box';
import { safeEqual } from './totp';

// No 0/o, 1/l/i, so codes survive being read aloud or handwritten.
const ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';
const GROUP = 5;

export type StoredRecoveryCode = { hash: string; usedAt: string | null };

export function normaliseRecoveryCode(code: string): string {
  return String(code).toLowerCase().replace(/[^a-z0-9]/g, '');
}

export function generateRecoveryCodes(count = 10): { codes: string[]; stored: StoredRecoveryCode[] } {
  const codes: string[] = [];
  for (let i = 0; i < count; i += 1) {
    let raw = '';
    for (let j = 0; j < GROUP * 2; j += 1) raw += ALPHABET[randomInt(ALPHABET.length)];
    codes.push(`${raw.slice(0, GROUP)}-${raw.slice(GROUP)}`);
  }
  return {
    codes,
    stored: codes.map((code) => ({ hash: sha256(normaliseRecoveryCode(code)), usedAt: null })),
  };
}

// Returns the updated list with the matching code marked used, or null when nothing matched.
export function consumeRecoveryCode(
  stored: StoredRecoveryCode[] | null | undefined,
  code: string,
  now = new Date()
): StoredRecoveryCode[] | null {
  const normalised = normaliseRecoveryCode(code);
  if (normalised.length !== GROUP * 2 || !Array.isArray(stored)) return null;

  const hash = sha256(normalised);
  const index = stored.findIndex((entry) => !entry.usedAt && safeEqual(entry.hash, hash));
  if (index === -1) return null;

  return stored.map((entry, i) => (i === index ? { ...entry, usedAt: now.toISOString() } : entry));
}

export function remainingRecoveryCodes(stored: StoredRecoveryCode[] | null | undefined): number {
  return Array.isArray(stored) ? stored.filter((entry) => !entry.usedAt).length : 0;
}
