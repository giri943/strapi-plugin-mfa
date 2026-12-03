import { describe, expect, it } from 'vitest';
import { decodeBase32, encodeBase32 } from '../src/core/base32';
import { codeAt, generateSecret, otpauthUrl, stepAt, verifyTotp } from '../src/core/totp';

// RFC 6238 appendix B, SHA-1 seed "12345678901234567890", last 6 of the 8 digits.
const RFC_SECRET = encodeBase32(Buffer.from('12345678901234567890'));
const RFC_VECTORS: Array<[number, string]> = [
  [59, '287082'],
  [1111111109, '081804'],
  [1111111111, '050471'],
  [1234567890, '005924'],
  [2000000000, '279037'],
  [20000000000, '353130'],
];

describe('base32', () => {
  it('matches RFC 4648 vectors', () => {
    expect(encodeBase32(Buffer.from('foobar'))).toBe('MZXW6YTBOI');
    expect(encodeBase32(Buffer.from('f'))).toBe('MY');
    expect(decodeBase32('MZXW6YTBOI').toString()).toBe('foobar');
  });

  it('ignores case, spaces, dashes and padding', () => {
    expect(decodeBase32('mzxw 6ytb-oi==').toString()).toBe('foobar');
  });

  it('rejects characters outside the alphabet', () => {
    expect(() => decodeBase32('MZXW1')).toThrow();
  });
});

describe('totp', () => {
  it.each(RFC_VECTORS)('RFC 6238 vector at %i', (seconds, code) => {
    expect(codeAt(RFC_SECRET, stepAt(seconds * 1000))).toBe(code);
  });

  it('generates 160-bit secrets', () => {
    expect(decodeBase32(generateSecret())).toHaveLength(20);
    expect(generateSecret()).not.toBe(generateSecret());
  });

  it('accepts one step of drift either side and no more', () => {
    const now = 1_700_000_000_000;
    const step = stepAt(now);
    expect(verifyTotp(RFC_SECRET, codeAt(RFC_SECRET, step - 1), { now })).toEqual({ ok: true, step: step - 1 });
    expect(verifyTotp(RFC_SECRET, codeAt(RFC_SECRET, step + 1), { now })).toEqual({ ok: true, step: step + 1 });
    expect(verifyTotp(RFC_SECRET, codeAt(RFC_SECRET, step - 2), { now }).ok).toBe(false);
  });

  it('refuses a step at or before the last used one', () => {
    const now = 1_700_000_000_000;
    const step = stepAt(now);
    const code = codeAt(RFC_SECRET, step);
    expect(verifyTotp(RFC_SECRET, code, { now, lastUsedStep: step })).toEqual({ ok: false, reason: 'replayed' });
    expect(verifyTotp(RFC_SECRET, code, { now, lastUsedStep: step - 1 }).ok).toBe(true);
  });

  it('rejects malformed codes', () => {
    for (const code of ['', '12345', '1234567', 'abcdef', '12 34 5']) {
      expect(verifyTotp(RFC_SECRET, code).ok).toBe(false);
    }
  });

  it('tolerates spaces inside a code', () => {
    const now = 1_700_000_000_000;
    const code = codeAt(RFC_SECRET, stepAt(now));
    expect(verifyTotp(RFC_SECRET, `${code.slice(0, 3)} ${code.slice(3)}`, { now }).ok).toBe(true);
  });

  it('builds an otpauth URI apps understand', () => {
    const uri = new URL(otpauthUrl('ABC', 'jane@example.com', 'My CMS'));
    expect(uri.protocol).toBe('otpauth:');
    expect(uri.host).toBe('totp');
    expect(decodeURIComponent(uri.pathname)).toBe('/My CMS:jane@example.com');
    expect(uri.searchParams.get('secret')).toBe('ABC');
    expect(uri.searchParams.get('issuer')).toBe('My CMS');
  });
});
