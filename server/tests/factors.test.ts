import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createSecretBox } from '../src/core/secret-box';
import { codeAt, stepAt } from '../src/core/totp';
import factorsService from '../src/services/factors';
import { EmailSendError } from '../src/services/mailer';
import { DEFAULT_SETTINGS } from '../src/services/settings';
import stateService from '../src/services/state';
import type { AdminUser, MfaRecord, PluginConfig, Settings } from '../src/types';

const KEY = 'test-key-'.repeat(5);
const CONFIG: PluginConfig = {
  enabled: true,
  encryptionKey: KEY,
  issuer: 'Test CMS',
  maxAttempts: 3,
  lockMinutes: 15,
  emailCodeTtlMinutes: 10,
  emailResendSeconds: 60,
  cacheSeconds: 0,
};
const USER: AdminUser = { id: 1, email: 'jane@example.com', roles: [{ id: 3, code: 'strapi-editor' }] };

type Stores = {
  records: Map<number, MfaRecord>;
  sessions: Map<string, { userId: number; verifiedAt: string; method: string }>;
  sent: string[];
  settings: Settings;
};

function harness(settingsPatch: Partial<Settings> = {}, shared?: Stores) {
  // Passing another harness's stores simulates a second Strapi server on the same database.
  const stores: Stores = shared ?? {
    records: new Map(),
    sessions: new Map(),
    sent: [],
    settings: { ...DEFAULT_SETTINGS, active: true, allowSelfEnroll: true, ...settingsPatch },
  };
  const { records, sessions, sent, settings } = stores;
  const services: Record<string, any> = {};
  const tick = () => new Promise((resolve) => setImmediate(resolve));

  const strapi = {
    config: {
      get: (key: string, fallback?: unknown) => {
        if (key === 'plugin::mfa') return CONFIG;
        const value = (CONFIG as Record<string, unknown>)[key.replace('plugin::mfa.', '')];
        return value ?? fallback;
      },
    },
    log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
    plugin: () => ({ service: (name: string) => services[name] }),
  };

  // Mirrors records.ts: copies on read, compare-and-swap on version for writes.
  services.records = {
    find: async (userId: number) => {
      await tick();
      const row = records.get(userId);
      return row ? { ...row } : null;
    },
    save: async (userId: number, read: MfaRecord | null, data: Partial<MfaRecord>) => {
      await tick();
      const current = records.get(userId);
      if (!read) {
        if (current) return false;
        records.set(userId, { id: userId, userId, failedAttempts: 0, ...data, version: 1 } as MfaRecord);
        return true;
      }
      if (!current || (current.version ?? null) !== (read.version ?? null)) return false;
      records.set(userId, { ...current, ...data, version: (read.version ?? 0) + 1 });
      return true;
    },
    remove: async (userId: number) => records.delete(userId),
  };
  services.sessions = {
    find: async (token: string) => sessions.get(token) ?? null,
    markVerified: async (token: string, userId: number, method: string) =>
      sessions.set(token, { userId, method, verifiedAt: new Date().toISOString() }),
    removeForUser: async (userId: number, exceptToken?: string) => {
      for (const [token, row] of sessions) if (row.userId === userId && token !== exceptToken) sessions.delete(token);
    },
  };
  // One sign-in per token string, as with Strapi 5.0–5.23 tokens.
  services.auth = { decode: (token: string) => ({ userId: USER.id, key: token, sessionId: null, expiresAt: null }) };
  services.settings = { get: async () => settings };
  services.crypto = { box: () => createSecretBox(KEY) };
  services.mailer = {
    sendCode: vi.fn(async (_user: AdminUser, code: string) => {
      sent.push(code);
    }),
  };
  services.state = stateService({ strapi });
  services.factors = factorsService({ strapi });

  return { factors: services.factors, state: services.state, mailer: services.mailer, stores, records, sessions, sent, settings };
}

const ageSession = (h: ReturnType<typeof harness>, token: string, minutes: number) => {
  const row = h.sessions.get(token)!;
  row.verifiedAt = new Date(Date.now() - minutes * 60 * 1000).toISOString();
};

async function enrollTotp(h: ReturnType<typeof harness>, token = 'enrol-token') {
  const started = await h.factors.startTotpEnrollment(token, USER);
  if (!started.ok) throw new Error(started.message);
  const confirmed = await h.factors.confirmTotpEnrollment(token, USER, codeAt(started.data.secret, stepAt(Date.now())));
  if (!confirmed.ok) throw new Error(confirmed.message);
  return { secret: started.data.secret, recoveryCodes: confirmed.data.recoveryCodes as string[] };
}

describe('authenticator app', () => {
  let h: ReturnType<typeof harness>;
  beforeEach(() => {
    h = harness({ enforcement: 'all' });
  });

  it('enrols, stores the secret encrypted and issues recovery codes', async () => {
    const { secret, recoveryCodes } = await enrollTotp(h);
    const stored = h.records.get(USER.id)!;
    expect(recoveryCodes).toHaveLength(10);
    expect(stored.totpSecret).not.toContain(secret);
    expect(stored.pendingTotpSecret).toBeNull();
    expect(h.sessions.has('enrol-token')).toBe(true);
  });

  it('challenges a new token and verifies it with the next code', async () => {
    const { secret } = await enrollTotp(h);
    expect((await h.state.resolve('new-token', USER.id, USER)).state).toBe('challenge');
    const replay = await h.factors.verify('new-token', USER, 'totp', codeAt(secret, stepAt(Date.now())));
    expect(replay.ok).toBe(false);
    const result = await h.factors.verify('new-token', USER, 'totp', codeAt(secret, stepAt(Date.now()) + 1));
    expect(result.ok).toBe(true);
    expect((await h.state.resolve('new-token', USER.id, USER)).state).toBe('verified');
  });

  it('refuses enrolment from a token that still owes a code', async () => {
    await enrollTotp(h);
    const result = await h.factors.startTotpEnrollment('attacker-token', USER);
    expect(result).toMatchObject({ ok: false, status: 403, code: 'MFA_REQUIRED' });
  });

  it('expires an unfinished setup after 15 minutes', async () => {
    const started = await h.factors.startTotpEnrollment('t', USER);
    if (!started.ok) throw new Error('start failed');
    h.records.get(USER.id)!.pendingTotpCreatedAt = new Date(Date.now() - 16 * 60 * 1000).toISOString();
    const result = await h.factors.confirmTotpEnrollment('t', USER, codeAt(started.data.secret, stepAt(Date.now())));
    expect(result).toMatchObject({ ok: false, code: 'MFA_ENROLL_EXPIRED' });
  });

  it('locks after too many wrong codes, even for a right one', async () => {
    const { secret } = await enrollTotp(h);
    expect(await h.factors.verify('t2', USER, 'totp', '000000')).toMatchObject({ status: 400, details: { attemptsLeft: 2 } });
    expect(await h.factors.verify('t2', USER, 'totp', '000001')).toMatchObject({ status: 400, details: { attemptsLeft: 1 } });
    expect(await h.factors.verify('t2', USER, 'totp', '000002')).toMatchObject({ status: 429, code: 'MFA_LOCKED' });
    const right = await h.factors.verify('t2', USER, 'totp', codeAt(secret, stepAt(Date.now()) + 1));
    expect(right).toMatchObject({ status: 429 });
  });

  it('falls back to recovery codes when the encryption key changed', async () => {
    const { recoveryCodes } = await enrollTotp(h);
    h.records.get(USER.id)!.totpSecret = createSecretBox('another-key-'.repeat(4)).encrypt('JBSWY3DPEHPK3PXP');
    expect(await h.factors.verify('t2', USER, 'totp', '123456')).toMatchObject({ status: 500, code: 'MFA_KEY_MISMATCH' });
    const recovered = await h.factors.verify('t2', USER, 'recovery', recoveryCodes[0]);
    expect(recovered).toEqual({ ok: true, data: { recoveryCodesLeft: 9 } });
  });

  it('keeps the last factor when MFA is required, removes it when optional', async () => {
    await enrollTotp(h);
    expect(await h.factors.removeFactor('enrol-token', USER, 'totp')).toMatchObject({ ok: false, code: 'MFA_REQUIRED_BY_ADMIN' });
    h.settings.enforcement = 'users';
    expect(await h.factors.removeFactor('enrol-token', USER, 'totp')).toEqual({ ok: true, data: { removed: true } });
    expect(h.records.has(USER.id)).toBe(false);
  });

  it('refuses setup while switched off or when self-setup is not allowed', async () => {
    h.settings.active = false;
    expect(await h.factors.startTotpEnrollment('t-off', USER)).toMatchObject({ ok: false, code: 'MFA_NOT_ALLOWED' });
    h.settings.active = true;
    h.settings.enforcement = 'users';
    h.settings.allowSelfEnroll = false;
    expect(await h.factors.startTotpEnrollment('t-off2', USER)).toMatchObject({ ok: false, code: 'MFA_NOT_ALLOWED' });
    h.settings.userIds = [USER.id];
    expect(await h.factors.startTotpEnrollment('t-on', USER)).toMatchObject({ ok: true });
  });

  it('admin reset wipes factors and verified sessions', async () => {
    await enrollTotp(h);
    await h.factors.resetUser(USER.id, 99);
    expect(h.records.has(USER.id)).toBe(false);
    expect(h.sessions.size).toBe(0);
    expect((await h.state.resolve('enrol-token', USER.id, USER)).state).toBe('enroll');
  });
});

describe('email codes', () => {
  let h: ReturnType<typeof harness>;
  beforeEach(() => {
    h = harness({ enforcement: 'all', allowEmail: true });
  });

  it('are refused while the admin has them turned off', async () => {
    h.settings.allowEmail = false;
    expect(await h.factors.sendEmailCode('t', USER, 'enroll')).toMatchObject({ ok: false, code: 'MFA_METHOD_UNAVAILABLE' });
  });

  it('enrol with a mailed code, then sign in with another', async () => {
    const sent = await h.factors.sendEmailCode('t1', USER, 'enroll');
    expect(sent).toMatchObject({ ok: true, data: { sentTo: 'j***@example.com' } });
    const enrolled = await h.factors.confirmEmailEnrollment('t1', USER, h.sent[0]);
    expect(enrolled.ok && enrolled.data.recoveryCodes).toHaveLength(10);

    expect(await h.state.resolve('t2', USER.id, USER)).toEqual({ state: 'challenge', methods: ['email', 'recovery'] });
    // A used code ends the resend cooldown, so signing in right after setup works.
    expect(await h.factors.sendEmailCode('t2', USER, 'verify')).toMatchObject({ ok: true });
    expect(await h.factors.verify('t2', USER, 'email', h.sent[1])).toMatchObject({ ok: true });
    expect(await h.factors.verify('t3', USER, 'email', h.sent[1])).toMatchObject({ ok: false });
  });

  it('throttles repeated sends', async () => {
    await h.factors.sendEmailCode('t', USER, 'enroll');
    expect(await h.factors.sendEmailCode('t', USER, 'enroll')).toMatchObject({ status: 429, code: 'MFA_EMAIL_THROTTLED' });
  });

  it('rejects an expired code', async () => {
    await h.factors.sendEmailCode('t', USER, 'enroll');
    h.records.get(USER.id)!.emailCodeExpiresAt = new Date(Date.now() - 1000).toISOString();
    expect(await h.factors.confirmEmailEnrollment('t', USER, h.sent[0])).toMatchObject({ ok: false, status: 400 });
  });

  it('reports a failed send instead of hiding it, and allows a retry', async () => {
    h.mailer.sendCode.mockRejectedValueOnce(new EmailSendError('smtp down'));
    expect(await h.factors.sendEmailCode('t', USER, 'enroll')).toMatchObject({ status: 502, code: 'MFA_EMAIL_FAILED' });
    expect(h.records.get(USER.id)!.emailCodeHash).toBeNull();
    expect(await h.factors.sendEmailCode('t', USER, 'enroll')).toMatchObject({ ok: true });
  });

  it('cannot be used for sign-in by an account that never turned them on', async () => {
    await enrollTotp(h);
    expect(await h.factors.sendEmailCode('t2', USER, 'verify')).toMatchObject({ ok: false, code: 'MFA_METHOD_UNAVAILABLE' });
  });
});

describe('concurrent requests', () => {
  it('count every wrong code in a parallel burst and lock at the limit', async () => {
    const h = harness({ enforcement: 'all' });
    await enrollTotp(h);
    const burst = await Promise.all(
      ['000000', '000001', '000002', '000003', '000004', '000005'].map((code) => h.factors.verify('t2', USER, 'totp', code))
    );
    const statuses = burst.map((result: any) => result.status);
    expect(statuses.filter((status: number) => status === 400)).toHaveLength(2);
    expect(statuses.filter((status: number) => status === 429).length).toBeGreaterThanOrEqual(1);
    expect(h.records.get(USER.id)!.lockedUntil).toBeTruthy();
  });

  it('accept a recovery code only once, even from two servers at the same moment', async () => {
    const a = harness({ enforcement: 'all' });
    const { recoveryCodes } = await enrollTotp(a);
    const b = harness({}, a.stores);
    const [first, second] = await Promise.all([
      a.factors.verify('token-a', USER, 'recovery', recoveryCodes[0]),
      b.factors.verify('token-b', USER, 'recovery', recoveryCodes[0]),
    ]);
    expect([first.ok, second.ok].filter(Boolean)).toHaveLength(1);
    expect([first, second].find((result: any) => !result.ok)).toMatchObject({ status: 409, code: 'MFA_BUSY' });
    expect(a.sessions.has('token-a') !== a.sessions.has('token-b')).toBe(true);
  });

  it('send one email when two servers race past the resend limit', async () => {
    const a = harness({ enforcement: 'all', allowEmail: true });
    const b = harness({}, a.stores);
    await Promise.all([a.factors.sendEmailCode('t', USER, 'enroll'), b.factors.sendEmailCode('t', USER, 'enroll')]);
    expect(a.sent.length).toBe(1);
  });
});

describe('changing factors on a signed-in session', () => {
  let h: ReturnType<typeof harness>;
  beforeEach(() => {
    h = harness({ enforcement: 'all', allowEmail: true });
  });

  it('needs a code entered in the last 15 minutes', async () => {
    await enrollTotp(h, 'session');
    ageSession(h, 'session', 16);
    for (const attempt of [
      () => h.factors.startTotpEnrollment('session', USER),
      () => h.factors.regenerateRecoveryCodes('session', USER),
      () => h.factors.removeFactor('session', USER, 'totp'),
      () => h.factors.sendEmailCode('session', USER, 'enroll'),
    ]) {
      expect(await attempt()).toMatchObject({ ok: false, status: 403, code: 'MFA_STEP_UP' });
    }
  });

  it('works again after a step-up code', async () => {
    const { secret } = await enrollTotp(h, 'session');
    ageSession(h, 'session', 16);
    const stepped = await h.factors.stepUp('session', USER, 'totp', codeAt(secret, stepAt(Date.now()) + 1));
    expect(stepped.ok).toBe(true);
    expect(await h.factors.regenerateRecoveryCodes('session', USER)).toMatchObject({ ok: true });
  });

  it('refuses step-up for a token that never passed sign-in', async () => {
    const { secret } = await enrollTotp(h);
    const result = await h.factors.stepUp('pending', USER, 'totp', codeAt(secret, stepAt(Date.now()) + 1));
    expect(result).toMatchObject({ status: 403, code: 'MFA_REQUIRED' });
  });

  it('signs out other sessions when the authenticator is replaced', async () => {
    const { secret } = await enrollTotp(h, 'phone');
    await h.factors.verify('laptop', USER, 'totp', codeAt(secret, stepAt(Date.now()) + 1));
    const started = await h.factors.startTotpEnrollment('phone', USER);
    if (!started.ok) throw new Error(started.message);
    const replaced = await h.factors.confirmTotpEnrollment('phone', USER, codeAt(started.data.secret, stepAt(Date.now())));
    expect(replaced.ok).toBe(true);
    expect(h.sessions.has('phone')).toBe(true);
    expect(h.sessions.has('laptop')).toBe(false);
  });
});

describe('turning email codes off', () => {
  it('keeps email for admins who have nothing else', async () => {
    const h = harness({ enforcement: 'users', allowEmail: true });
    await h.factors.sendEmailCode('t1', USER, 'enroll');
    await h.factors.confirmEmailEnrollment('t1', USER, h.sent[0]);
    h.settings.allowEmail = false;
    expect(await h.state.resolve('t2', USER.id, USER)).toEqual({ state: 'challenge', methods: ['email', 'recovery'] });
    expect(await h.factors.sendEmailCode('t2', USER, 'verify')).toMatchObject({ ok: true });
    expect(await h.factors.verify('t2', USER, 'email', h.sent[1])).toMatchObject({ ok: true });
  });
});
