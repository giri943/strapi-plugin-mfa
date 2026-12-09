import { describe, expect, it } from 'vitest';
import { decideState, isRequired, mfaApplies } from '../src/core/decide';
import { createRateLimiter } from '../src/core/rate-limit';
import { generateRecoveryCodes } from '../src/core/recovery';
import { DEFAULT_SETTINGS, upgradeStored, validateSettings } from '../src/services/settings';
import type { MfaRecord, Settings } from '../src/types';

// Switched on with self-setup allowed: the behaviour of 2.0's "optional" policy.
const settings = (patch: Partial<Settings> = {}): Settings => ({ ...DEFAULT_SETTINGS, active: true, allowSelfEnroll: true, ...patch });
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
  version: 1,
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

  it('adds admins switched on one by one, in users and roles mode', () => {
    expect(isRequired(user, settings({ userIds: [1] }))).toBe(true);
    expect(isRequired(user, settings({ userIds: [2] }))).toBe(false);
    expect(isRequired(user, settings({ enforcement: 'roles', roleIds: [9], userIds: [1] }))).toBe(true);
  });

  it('is never required while switched off', () => {
    expect(isRequired(user, settings({ active: false, enforcement: 'all' }))).toBe(false);
    expect(isRequired(user, settings({ active: false, userIds: [1] }))).toBe(false);
  });
});

describe('master switch and self-setup', () => {
  const now = Date.parse('2026-06-01T00:00:00.000Z');

  it('is off by default for new installs', () => {
    expect(DEFAULT_SETTINGS.active).toBe(false);
    expect(decideState({ session: null, record: record(), user, settings: DEFAULT_SETTINGS, now })).toEqual({
      state: 'verified',
      exempt: true,
    });
  });

  it('asks nobody for a code while off, even enrolled or required admins', () => {
    const off = settings({ active: false, enforcement: 'all' });
    expect(decideState({ session: null, record: record(), user, settings: off, now }).state).toBe('verified');
    expect(decideState({ session: null, record: null, user, settings: off, now }).state).toBe('verified');
  });

  it('forces setup for an admin switched on one by one', () => {
    const on = settings({ allowSelfEnroll: false, userIds: [1] });
    expect(decideState({ session: null, record: null, user, settings: on, now }).state).toBe('enroll');
    expect(decideState({ session: null, record: record(), user, settings: on, now }).state).toBe('challenge');
  });

  it('does not ask admins who are not required when self-setup is off, even with saved methods', () => {
    const on = settings({ allowSelfEnroll: false });
    expect(decideState({ session: null, record: record(), user, settings: on, now })).toEqual({ state: 'verified', exempt: true });
    expect(mfaApplies(user, on)).toBe(false);
    expect(mfaApplies(user, settings())).toBe(true);
    expect(mfaApplies(user, settings({ active: false }))).toBe(false);
  });
});

describe('upgradeStored', () => {
  it('keeps 2.0 settings working exactly as before', () => {
    expect(upgradeStored({ enforcement: 'optional', roleIds: [], allowEmail: false, reverifyAfterDays: 0 })).toMatchObject({
      active: true,
      allowSelfEnroll: true,
      enforcement: 'users',
    });
    expect(upgradeStored({ enforcement: 'all' })).toMatchObject({ active: true, enforcement: 'all' });
    expect(upgradeStored({ enforcement: 'roles', roleIds: [3] })).toMatchObject({ active: true, enforcement: 'roles' });
  });

  it('leaves new installs and new-style settings alone', () => {
    expect(upgradeStored(null)).toBeNull();
    const current = { ...DEFAULT_SETTINGS, active: false };
    expect(upgradeStored(current)).toBe(current);
  });
});

describe('decideState', () => {
  const now = Date.parse('2026-06-01T00:00:00.000Z');

  it('lets unenrolled users through when they are not required', () => {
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

  it('challenges enrolled users who are not required when self-setup is on', () => {
    expect(decideState({ session: null, record: record(), user, settings: settings(), now })).toEqual({
      state: 'challenge',
      methods: ['totp', 'recovery'],
    });
  });

  it('drops email when turned off, unless it is the only factor', () => {
    const emailOnly = record({ totpSecret: null, totpConfirmedAt: null, emailEnabled: true });
    const both = record({ emailEnabled: true });
    const challenge = { state: 'challenge', methods: ['email', 'recovery'] };
    expect(decideState({ session: null, record: emailOnly, user, settings: settings({ allowEmail: true }), now })).toEqual(challenge);
    // Never a downgrade to password-only.
    expect(decideState({ session: null, record: emailOnly, user, settings: settings(), now })).toEqual(challenge);
    expect(decideState({ session: null, record: both, user, settings: settings(), now })).toEqual({
      state: 'challenge',
      methods: ['totp', 'recovery'],
    });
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

  it('reads the 2.0 policy name "optional" as selected users', () => {
    expect(validateSettings({ enforcement: 'optional' })).toEqual({ ok: true, value: { ...DEFAULT_SETTINGS, enforcement: 'users' } });
  });

  it.each([
    [null],
    [[]],
    [{ active: 'yes' }],
    [{ userIds: [0] }],
    [{ allowSelfEnroll: 1 }],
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

describe('rate limiter', () => {
  it('allows the limit per window, then refuses until the window resets', () => {
    const limiter = createRateLimiter({ limit: 2, windowMs: 1000 });
    expect(limiter.take('u', 0).ok).toBe(true);
    expect(limiter.take('u', 10).ok).toBe(true);
    expect(limiter.take('u', 20)).toEqual({ ok: false, retryAt: 1000 });
    expect(limiter.take('other', 20).ok).toBe(true);
    expect(limiter.take('u', 1000).ok).toBe(true);
  });
});
