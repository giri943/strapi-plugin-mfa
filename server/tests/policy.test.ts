import { describe, expect, it } from 'vitest';
import { decideState, isRequired } from '../src/core/decide';
import { generateRecoveryCodes } from '../src/core/recovery';
import { DEFAULT_SETTINGS, validateSettings } from '../src/services/settings';
import type { MfaRecord, Settings } from '../src/types';

const settings = (patch: Partial<Settings> = {}): Settings => ({ ...DEFAULT_SETTINGS, ...patch });
const user = { id: 1, roles: [{ id: 3, code: 'strapi-editor' }] };
const record = (patch: Partial<MfaRecord> = {}): MfaRecord => ({
  id: 1,
  userId: 1,
  totpSecret: 'sealed',
  totpConfirmedAt: '2026-01-01T00:00:00.000Z',
  totpLastStep: null,
  pendingTotpSecret: null,
  pendingTotpCreatedAt: null,
  emailEnabled: false,
  recoveryCodes: generateRecoveryCodes().stored,
  recoveryCodesGeneratedAt: null,
  failedAttempts: 0,
  lockedUntil: null,
  emailCodeHash: null,
  emailCodeExpiresAt: null,
  emailCodeSentAt: null,
  emailCodeAttempts: 0,
  lastVerifiedAt: null,
  ...patch,
});

describe('isRequired', () => {
  it('follows the enforcement mode', () => {
    expect(isRequired(user, settings())).toBe(false);
    expect(isRequired(user, settings({ enforcement: 'all' }))).toBe(true);
    expect(isRequired(user, settings({ enforcement: 'roles', roleIds: [3] }))).toBe(true);
    expect(isRequired(user, settings({ enforcement: 'roles', roleIds: [1] }))).toBe(false);
  });
});

describe('decideState', () => {
  const now = Date.parse('2026-06-01T00:00:00.000Z');

  it('lets unenrolled users through when MFA is optional', () => {
    expect(decideState({ session: null, record: null, user, settings: settings(), now })).toEqual({
      state: 'verified',
      exempt: true,
    });
  });

  it('forces enrolment when required', () => {
    expect(decideState({ session: null, record: null, user, settings: settings({ enforcement: 'all' }), now })).toEqual({
      state: 'enroll',
      methods: ['totp'],
    });
    expect(
      decideState({ session: null, record: null, user, settings: settings({ enforcement: 'all', allowEmail: true }), now })
    ).toEqual({ state: 'enroll', methods: ['totp', 'email'] });
  });

  it('challenges enrolled users even when MFA is optional', () => {
    expect(decideState({ session: null, record: record(), user, settings: settings(), now })).toEqual({
      state: 'challenge',
      methods: ['totp', 'recovery'],
    });
  });

  it('offers email only while the admin allows it', () => {
    const emailOnly = record({ totpSecret: null, totpConfirmedAt: null, emailEnabled: true });
    expect(decideState({ session: null, record: emailOnly, user, settings: settings({ allowEmail: true }), now })).toEqual({
      state: 'challenge',
      methods: ['email', 'recovery'],
    });
    expect(decideState({ session: null, record: emailOnly, user, settings: settings(), now }).state).toBe('verified');
  });

  it('does not offer recovery codes once they are used up', () => {
    const used = record({ recoveryCodes: [{ hash: 'x', usedAt: '2026-01-01T00:00:00.000Z' }] });
    expect(decideState({ session: null, record: used, user, settings: settings(), now })).toEqual({
      state: 'challenge',
      methods: ['totp'],
    });
  });

  it('trusts a verified session for the same user only', () => {
    const session = { userId: 1, verifiedAt: '2026-05-31T00:00:00.000Z' };
    expect(decideState({ session, record: record(), user, settings: settings(), now }).state).toBe('verified');
    expect(decideState({ session: { ...session, userId: 2 }, record: record(), user, settings: settings(), now }).state).toBe(
      'challenge'
    );
  });

  it('asks again once the re-verify window has passed', () => {
    const session = { userId: 1, verifiedAt: '2026-05-20T00:00:00.000Z' };
    expect(decideState({ session, record: record(), user, settings: settings({ reverifyAfterDays: 7 }), now }).state).toBe(
      'challenge'
    );
    expect(decideState({ session, record: record(), user, settings: settings({ reverifyAfterDays: 30 }), now }).state).toBe(
      'verified'
    );
  });
});

describe('validateSettings', () => {
  it('accepts a partial update over the current settings', () => {
    const result = validateSettings({ allowEmail: true });
    expect(result).toEqual({ ok: true, value: { ...DEFAULT_SETTINGS, allowEmail: true } });
  });

  it('drops unknown keys and duplicate roles', () => {
    const result = validateSettings({ enforcement: 'roles', roleIds: [2, 2, 5], extra: 'x' });
    expect(result).toEqual({ ok: true, value: { ...DEFAULT_SETTINGS, enforcement: 'roles', roleIds: [2, 5] } });
  });

  it.each([
    [null],
    [[]],
    [{ enforcement: 'sometimes' }],
    [{ enforcement: 'roles', roleIds: [] }],
    [{ roleIds: ['1'] }],
    [{ allowEmail: 'yes' }],
    [{ reverifyAfterDays: -1 }],
    [{ reverifyAfterDays: 1.5 }],
    [{ reverifyAfterDays: 366 }],
  ])('rejects %j', (input) => {
    expect(validateSettings(input).ok).toBe(false);
  });
});
