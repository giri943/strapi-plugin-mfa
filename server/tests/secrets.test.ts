import { describe, expect, it } from 'vitest';
import { emailCodeMatches, generateEmailCode, hashEmailCode } from '../src/core/email-code';
import {
  consumeRecoveryCode,
  generateRecoveryCodes,
  normaliseRecoveryCode,
  remainingRecoveryCodes,
} from '../src/core/recovery';
import { createSecretBox } from '../src/core/secret-box';

const KEY = 'k'.repeat(40);

describe('secret box', () => {
  it('round-trips and uses a fresh IV each time', () => {
    const box = createSecretBox(KEY);
    const a = box.encrypt('JBSWY3DPEHPK3PXP');
    const b = box.encrypt('JBSWY3DPEHPK3PXP');
    expect(a).not.toBe(b);
    expect(a.startsWith('v1:')).toBe(true);
    expect(box.decrypt(a)).toBe('JBSWY3DPEHPK3PXP');
  });

  it('fails with another key', () => {
    const sealed = createSecretBox(KEY).encrypt('secret');
    expect(() => createSecretBox('x'.repeat(40)).decrypt(sealed)).toThrow();
  });

  it('fails when the ciphertext is tampered with', () => {
    const box = createSecretBox(KEY);
    const [version, iv, tag, body] = box.encrypt('secret').split(':');
    const flipped = Buffer.from(body, 'base64url');
    flipped[0] ^= 1;
    expect(() => box.decrypt([version, iv, tag, flipped.toString('base64url')].join(':'))).toThrow();
  });

  it('refuses an empty key and unknown formats', () => {
    expect(() => createSecretBox('')).toThrow();
    expect(() => createSecretBox(KEY).decrypt('plain-text')).toThrow();
  });
});

describe('recovery codes', () => {
  it('generates ten readable, unique codes stored only as hashes', () => {
    const { codes, stored } = generateRecoveryCodes();
    expect(codes).toHaveLength(10);
    expect(new Set(codes).size).toBe(10);
    for (const code of codes) expect(code).toMatch(/^[a-hj-km-np-z2-9]{5}-[a-hj-km-np-z2-9]{5}$/);
    expect(JSON.stringify(stored)).not.toContain(codes[0]);
    expect(remainingRecoveryCodes(stored)).toBe(10);
  });

  it('accepts each code once, ignoring case and separators', () => {
    const { codes, stored } = generateRecoveryCodes();
    const after = consumeRecoveryCode(stored, ` ${codes[3].toUpperCase().replace('-', ' ')} `);
    expect(after).not.toBeNull();
    expect(remainingRecoveryCodes(after)).toBe(9);
    expect(consumeRecoveryCode(after, codes[3])).toBeNull();
    expect(consumeRecoveryCode(after, codes[4])).not.toBeNull();
  });

  it('rejects unknown codes and bad input', () => {
    const { stored } = generateRecoveryCodes();
    expect(consumeRecoveryCode(stored, 'aaaaa-aaaaa')).toBeNull();
    expect(consumeRecoveryCode(stored, '')).toBeNull();
    expect(consumeRecoveryCode(null, 'aaaaa-aaaaa')).toBeNull();
    expect(normaliseRecoveryCode('AB-cd 12')).toBe('abcd12');
  });
});

describe('email codes', () => {
  it('are six digits and bound to one user', () => {
    const code = generateEmailCode();
    expect(code).toMatch(/^\d{6}$/);
    const hash = hashEmailCode(7, code);
    expect(emailCodeMatches(7, code, hash)).toBe(true);
    expect(emailCodeMatches(8, code, hash)).toBe(false);
    expect(emailCodeMatches(7, code, null)).toBe(false);
    expect(emailCodeMatches(7, 'abcdef', hash)).toBe(false);
  });
});
