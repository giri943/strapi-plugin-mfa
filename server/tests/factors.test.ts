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

function harness(settingsPatch: Partial<Settings> = {}) {
  const records = new Map<number, MfaRecord>();
  const sessions = new Map<string, { userId: number; verifiedAt: string; method: string }>();
  const sent: string[] = [];
  const settings: Settings = { ...DEFAULT_SETTINGS, ...settingsPatch };
  const services: Record<string, any> = {};

  const strapi = {
    config: {
      get: (key: string, fallback?: unknown) => {
        if (key === 'plugin.mfa') return CONFIG;
        const value = (CONFIG as Record<string, unknown>)[key.replace('plugin.mfa.', '')];
        return value ?? fallback;
      },
    },
    log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
    plugin: () => ({ service: (name: string) => services[name] }),
  };

  services.records = {
    find: async (userId: number) => records.get(userId) ?? null,
    upsert: async (userId: number, data: Partial<MfaRecord>) => {
      const next = { ...(records.get(userId) ?? ({ id: userId, userId } as MfaRecord)), ...data };
      records.set(userId, next);
      return next;
    },
    remove: async (userId: number) => records.delete(userId),
  };
  services.sessions = {
    find: async (token: string) => sessions.get(token) ?? null,
    markVerified: async (token: string, userId: number, method: string) =>
      sessions.set(token, { userId, method, verifiedAt: new Date().toISOString() }),
    removeForUser: async (userId: number) => {
      for (const [token, row] of sessions) if (row.userId === userId) sessions.delete(token);
    },
  };
  services.settings = { get: async () => settings };
  services.crypto = { box: () => createSecretBox(KEY) };
  services.mailer = {
    sendCode: vi.fn(async (_user: AdminUser, code: string) => {
      sent.push(code);
    }),
  };
  services.state = stateService({ strapi });
  services.factors = factorsService({ strapi });

  return { factors: services.factors, state: services.state, mailer: services.mailer, records, sessions, sent, settings };
}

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
    expect(await h.factors.removeFactor(USER, 'totp')).toMatchObject({ ok: false, code: 'MFA_REQUIRED_BY_ADMIN' });
    h.settings.enforcement = 'optional';
    expect(await h.factors.removeFactor(USER, 'totp')).toEqual({ ok: true, data: { removed: true } });
    expect(h.records.has(USER.id)).toBe(false);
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
