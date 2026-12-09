import { challengeMethods, isRequired, mfaApplies } from '../core/decide';
import { emailCodeMatches, generateEmailCode, hashEmailCode } from '../core/email-code';
import { qrSvg } from '../core/qr';
import { consumeRecoveryCode, generateRecoveryCodes, remainingRecoveryCodes } from '../core/recovery';
import { generateSecret, otpauthUrl, verifyTotp } from '../core/totp';
import type { AdminUser, Method, MfaRecord, PluginConfig, Strapi } from '../types';
import { EmailSendError } from './mailer';

const ENROLL_WINDOW_MS = 15 * 60 * 1000;
// Changing factors needs a code entered this recently ("sudo mode").
export const STEP_UP_WINDOW_MS = 15 * 60 * 1000;

export type Failure = {
  ok: false;
  status: number;
  code: string;
  message: string;
  details?: Record<string, unknown>;
};
export type Result<T> = { ok: true; data: T } | Failure;
type Check = { ok: true; data: Partial<MfaRecord> } | { ok: false; failure?: Failure };

const fail = (status: number, code: string, message: string, details?: Record<string, unknown>): Failure => ({
  ok: false,
  status,
  code,
  message,
  ...(details ? { details } : {}),
});

const busy = () => fail(409, 'MFA_BUSY', 'Your two-step settings changed at the same moment. Try again.');
const unavailable = () => fail(400, 'MFA_METHOD_UNAVAILABLE', 'That verification method is not available.');

export default ({ strapi }: { strapi: Strapi }) => {
  const plugin = () => strapi.plugin('mfa');
  const secretBox = () => plugin().service('crypto').box();
  const records = () => plugin().service('records');
  const sessions = () => plugin().service('sessions');
  const state = () => plugin().service('state');
  const settings = () => plugin().service('settings');
  const config = (): PluginConfig => strapi.config.get('plugin::mfa');

  // Runs one operation per user at a time in this process; save() covers other processes.
  const locks = new Map<number, Promise<unknown>>();
  const exclusive = <T>(userId: number, task: () => Promise<T>): Promise<T> => {
    const run = (locks.get(userId) ?? Promise.resolve()).then(task, task);
    const tail = run.catch(() => undefined);
    locks.set(userId, tail);
    tail.then(() => locks.get(userId) === tail && locks.delete(userId));
    return run;
  };

  // Null means the encryption key changed since setup; recovery codes still work then.
  const readSecret = (sealed: string, userId: number): string | null => {
    try {
      return secretBox().decrypt(sealed);
    } catch {
      strapi.log.error(`[mfa] Cannot decrypt the authenticator secret of admin user ${userId}; the encryption key changed`);
      return null;
    }
  };

  const lockedFailure = (record: MfaRecord | null): Failure | null => {
    if (!record?.lockedUntil) return null;
    const until = new Date(record.lockedUntil).getTime();
    if (until <= Date.now()) return null;
    return fail(429, 'MFA_LOCKED', 'Too many wrong codes. Try again later.', {
      retryAt: new Date(until).toISOString(),
    });
  };

  const recordFailure = async (userId: number, record: MfaRecord | null): Promise<Failure> => {
    const { maxAttempts, lockMinutes } = config();
    const attempts = (record?.failedAttempts ?? 0) + 1;

    if (attempts >= maxAttempts) {
      const lockedUntil = new Date(Date.now() + lockMinutes * 60 * 1000).toISOString();
      if (!(await records().save(userId, record, { failedAttempts: 0, lockedUntil }))) return busy();
      strapi.log.warn(`[mfa] Admin user ${userId} locked for ${lockMinutes} minutes after ${attempts} wrong codes`);
      return fail(429, 'MFA_LOCKED', 'Too many wrong codes. Try again later.', { retryAt: lockedUntil });
    }

    if (!(await records().save(userId, record, { failedAttempts: attempts }))) return busy();
    return fail(400, 'MFA_INVALID_CODE', 'That code is not valid.', {
      attemptsLeft: maxAttempts - attempts,
    });
  };

  // Spends the code and marks the token verified; false when a concurrent request got there first.
  const succeed = async (token: string, user: AdminUser, method: Method, record: MfaRecord | null, data: Partial<MfaRecord>) => {
    const saved = await records().save(user.id, record, {
      ...data,
      failedAttempts: 0,
      lockedUntil: null,
      lastVerifiedAt: new Date().toISOString(),
    });
    if (!saved) return false;
    await sessions().markVerified(token, user.id, method);
    state().invalidate(token);
    strapi.log.info(`[mfa] Admin user ${user.id} verified with ${method}`);
    return true;
  };

  const checkCode = (user: AdminUser, record: MfaRecord, method: Method, code: string): Check => {
    if (method === 'totp') {
      const secret = readSecret(record.totpSecret as string, user.id);
      if (secret === null) {
        return {
          ok: false,
          failure: fail(500, 'MFA_KEY_MISMATCH', "This account's authenticator can't be read. Use a recovery code, or ask an administrator to reset your MFA."),
        };
      }
      const check = verifyTotp(secret, code, { lastUsedStep: record.totpLastStep });
      return check.ok ? { ok: true, data: { totpLastStep: check.step } } : { ok: false };
    }
    if (method === 'email') {
      const expired = !record.emailCodeExpiresAt || new Date(record.emailCodeExpiresAt).getTime() <= Date.now();
      if (expired || !emailCodeMatches(user.id, code, record.emailCodeHash)) return { ok: false };
      return { ok: true, data: { emailCodeHash: null, emailCodeExpiresAt: null, emailCodeSentAt: null } };
    }
    const updated = consumeRecoveryCode(record.recoveryCodes, code);
    return updated ? { ok: true, data: { recoveryCodes: updated } } : { ok: false };
  };

  // Shared by sign-in and step-up: one counted, single-use code check.
  const prove = async (
    token: string,
    user: AdminUser,
    record: MfaRecord | null,
    methods: Method[],
    method: Method,
    code: string
  ): Promise<Result<{ recoveryCodesLeft: number }>> => {
    if (!record || !methods.includes(method)) return unavailable();
    const locked = lockedFailure(record);
    if (locked) return locked;

    const check = checkCode(user, record, method, code);
    if (!check.ok) return check.failure ?? recordFailure(user.id, record);
    if (!(await succeed(token, user, method, record, check.data))) return busy();

    const left = remainingRecoveryCodes(check.data.recoveryCodes ?? record.recoveryCodes);
    if (method === 'recovery') strapi.log.warn(`[mfa] Admin user ${user.id} used a recovery code; ${left} left`);
    return { ok: true, data: { recoveryCodesLeft: left } };
  };

  const withRoles = async (user: AdminUser): Promise<AdminUser> =>
    user.roles ? user : ((await strapi.db.query('admin::user').findOne({ where: { id: user.id }, populate: ['roles'] })) ?? user);

  // Enrolment changes factors, so a token waiting for a code must never reach it.
  const canEnroll = async (token: string, user: AdminUser): Promise<Failure | null> => {
    if (!mfaApplies(await withRoles(user), await settings().get())) {
      return fail(403, 'MFA_NOT_ALLOWED', 'Two-step verification is not turned on for your account.');
    }
    const current = await state().resolve(token, user.id, user);
    if (current.state === 'challenge') {
      return fail(403, 'MFA_REQUIRED', 'Verify your sign-in before changing MFA settings.');
    }
    return null;
  };

  // A stolen verified token must not be enough to swap or remove factors.
  const requireRecentCode = async (token: string, record: MfaRecord | null): Promise<Failure | null> => {
    const methods = challengeMethods(record, await settings().get());
    if (methods.length === 0) return null;
    const session = await sessions().find(token);
    const fresh = session && Date.now() - new Date(session.verifiedAt).getTime() < STEP_UP_WINDOW_MS;
    return fresh ? null : fail(403, 'MFA_STEP_UP', 'Enter a code to confirm it is you.', { methods });
  };

  const guardChange = async (token: string, user: AdminUser, record: MfaRecord | null) =>
    (await canEnroll(token, user)) ?? (await requireRecentCode(token, record));

  const issueRecoveryCodesIfNone = (record: MfaRecord | null) => {
    if (remainingRecoveryCodes(record?.recoveryCodes) > 0) return { codes: null, data: {} };
    const { codes, stored } = generateRecoveryCodes();
    return {
      codes,
      data: { recoveryCodes: stored, recoveryCodesGeneratedAt: new Date().toISOString() },
    };
  };

  return {
    verify(token: string, user: AdminUser, method: Method, code: string): Promise<Result<{ recoveryCodesLeft: number }>> {
      return exclusive(user.id, async () => {
        const current = await state().resolve(token, user.id, user);
        const record: MfaRecord | null = await records().find(user.id);
        if (current.state === 'verified') {
          return { ok: true, data: { recoveryCodesLeft: remainingRecoveryCodes(record?.recoveryCodes) } };
        }
        if (current.state !== 'challenge') return unavailable();
        return prove(token, user, record, current.methods, method, code);
      });
    },

    // Re-checks a code on a signed-in token before sensitive changes.
    stepUp(token: string, user: AdminUser, method: Method, code: string): Promise<Result<{ recoveryCodesLeft: number }>> {
      return exclusive(user.id, async () => {
        const current = await state().resolve(token, user.id, user);
        if (current.state !== 'verified') return fail(403, 'MFA_REQUIRED', 'Verify your sign-in first.');
        const record: MfaRecord | null = await records().find(user.id);
        return prove(token, user, record, challengeMethods(record, await settings().get()), method, code);
      });
    },

    // Sends a code for sign-in, for step-up, or for turning email codes on.
    sendEmailCode(
      token: string,
      user: AdminUser,
      purpose: 'verify' | 'confirm' | 'enroll'
    ): Promise<Result<{ sentTo: string; expiresAt: string }>> {
      return exclusive(user.id, async () => {
        const current = await state().resolve(token, user.id, user);
        const currentSettings = await settings().get();
        const record: MfaRecord | null = await records().find(user.id);

        if (purpose === 'verify') {
          if (current.state !== 'challenge' || !current.methods.includes('email')) {
            return fail(400, 'MFA_METHOD_UNAVAILABLE', 'Email codes are not set up for this account.');
          }
        } else if (purpose === 'confirm') {
          if (current.state !== 'verified' || !challengeMethods(record, currentSettings).includes('email')) {
            return fail(400, 'MFA_METHOD_UNAVAILABLE', 'Email codes are not set up for this account.');
          }
        } else {
          if (!currentSettings.allowEmail) return fail(400, 'MFA_METHOD_UNAVAILABLE', 'Email codes are turned off.');
          const blocked = await guardChange(token, user, record);
          if (blocked) return blocked;
        }

        const locked = lockedFailure(record);
        if (locked) return locked;

        const { emailResendSeconds, emailCodeTtlMinutes } = config();
        const lastSent = record?.emailCodeSentAt ? new Date(record.emailCodeSentAt).getTime() : 0;
        const retryAt = lastSent + emailResendSeconds * 1000;
        if (retryAt > Date.now()) {
          return fail(429, 'MFA_EMAIL_THROTTLED', 'Wait a moment before asking for another code.', {
            retryAt: new Date(retryAt).toISOString(),
          });
        }

        const code = generateEmailCode();
        const expiresAt = new Date(Date.now() + emailCodeTtlMinutes * 60 * 1000).toISOString();
        const saved = await records().save(user.id, record, {
          emailCodeHash: hashEmailCode(user.id, code),
          emailCodeExpiresAt: expiresAt,
          emailCodeSentAt: new Date().toISOString(),
        });
        if (!saved) return busy();

        try {
          await plugin().service('mailer').sendCode(user, code, emailCodeTtlMinutes);
        } catch (error) {
          const latest = await records().find(user.id);
          await records().save(user.id, latest, { emailCodeHash: null, emailCodeExpiresAt: null, emailCodeSentAt: null });
          if (error instanceof EmailSendError) {
            return fail(502, 'MFA_EMAIL_FAILED', 'The email could not be sent. Ask an administrator to check the email settings.');
          }
          throw error;
        }

        return { ok: true, data: { sentTo: maskEmail(user.email), expiresAt } };
      });
    },

    startTotpEnrollment(token: string, user: AdminUser): Promise<Result<{ secret: string; uri: string; qr: string }>> {
      return exclusive(user.id, async () => {
        const record: MfaRecord | null = await records().find(user.id);
        const blocked = await guardChange(token, user, record);
        if (blocked) return blocked;

        const secret = generateSecret();
        const uri = otpauthUrl(secret, user.email, config().issuer);
        const saved = await records().save(user.id, record, {
          pendingTotpSecret: secretBox().encrypt(secret),
          pendingTotpCreatedAt: new Date().toISOString(),
        });
        if (!saved) return busy();

        return { ok: true, data: { secret, uri, qr: qrSvg(uri) } };
      });
    },

    confirmTotpEnrollment(token: string, user: AdminUser, code: string): Promise<Result<{ recoveryCodes: string[] | null }>> {
      return exclusive(user.id, async () => {
        const record: MfaRecord | null = await records().find(user.id);
        const blocked = await guardChange(token, user, record);
        if (blocked) return blocked;
        const locked = lockedFailure(record);
        if (locked) return locked;

        const started = record?.pendingTotpCreatedAt ? new Date(record.pendingTotpCreatedAt).getTime() : 0;
        if (!record?.pendingTotpSecret || Date.now() - started > ENROLL_WINDOW_MS) {
          return fail(400, 'MFA_ENROLL_EXPIRED', 'Setup timed out. Start again to get a new QR code.');
        }

        const secret = readSecret(record.pendingTotpSecret, user.id);
        if (secret === null) {
          return fail(400, 'MFA_ENROLL_EXPIRED', 'Setup timed out. Start again to get a new QR code.');
        }
        const check = verifyTotp(secret, code);
        if (!check.ok) return recordFailure(user.id, record);

        const replacing = Boolean(record.totpConfirmedAt);
        const recovery = issueRecoveryCodesIfNone(record);
        const saved = await succeed(token, user, 'totp', record, {
          totpSecret: secretBox().encrypt(secret),
          totpConfirmedAt: new Date().toISOString(),
          totpLastStep: check.step,
          pendingTotpSecret: null,
          pendingTotpCreatedAt: null,
          ...recovery.data,
        });
        if (!saved) return busy();

        if (replacing) {
          await sessions().removeForUser(user.id, token);
          state().clear();
        }
        strapi.log.info(`[mfa] Admin user ${user.id} ${replacing ? 'replaced' : 'set up'} an authenticator app`);
        return { ok: true, data: { recoveryCodes: recovery.codes } };
      });
    },

    confirmEmailEnrollment(token: string, user: AdminUser, code: string): Promise<Result<{ recoveryCodes: string[] | null }>> {
      return exclusive(user.id, async () => {
        if (!(await settings().get()).allowEmail) {
          return fail(400, 'MFA_METHOD_UNAVAILABLE', 'Email codes are turned off.');
        }
        const record: MfaRecord | null = await records().find(user.id);
        const blocked = await guardChange(token, user, record);
        if (blocked) return blocked;
        const locked = lockedFailure(record);
        if (locked) return locked;

        const expired = !record?.emailCodeExpiresAt || new Date(record.emailCodeExpiresAt).getTime() <= Date.now();
        if (!record || expired || !emailCodeMatches(user.id, code, record.emailCodeHash)) {
          return recordFailure(user.id, record);
        }

        const recovery = issueRecoveryCodesIfNone(record);
        const saved = await succeed(token, user, 'email', record, {
          emailEnabled: true,
          emailCodeHash: null,
          emailCodeExpiresAt: null,
          emailCodeSentAt: null,
          ...recovery.data,
        });
        if (!saved) return busy();
        strapi.log.info(`[mfa] Admin user ${user.id} turned on email codes`);

        return { ok: true, data: { recoveryCodes: recovery.codes } };
      });
    },

    regenerateRecoveryCodes(token: string, user: AdminUser): Promise<Result<{ recoveryCodes: string[] }>> {
      return exclusive(user.id, async () => {
        const record: MfaRecord | null = await records().find(user.id);
        if (challengeMethods(record, await settings().get()).length === 0) {
          return fail(400, 'MFA_NOT_ENROLLED', 'Set up MFA before creating recovery codes.');
        }
        const blocked = await requireRecentCode(token, record);
        if (blocked) return blocked;

        const { codes, stored } = generateRecoveryCodes();
        const saved = await records().save(user.id, record, {
          recoveryCodes: stored,
          recoveryCodesGeneratedAt: new Date().toISOString(),
        });
        if (!saved) return busy();
        strapi.log.info(`[mfa] Admin user ${user.id} replaced their recovery codes`);
        return { ok: true, data: { recoveryCodes: codes } };
      });
    },

    // Removes one factor; removing the last one is refused when MFA is required.
    removeFactor(token: string, user: AdminUser, factor: 'totp' | 'email'): Promise<Result<{ removed: true }>> {
      return exclusive(user.id, async () => {
        const record: MfaRecord | null = await records().find(user.id);
        const currentSettings = await settings().get();
        if (!record) return { ok: true, data: { removed: true } };
        const blocked = await requireRecentCode(token, record);
        if (blocked) return blocked;

        const after: MfaRecord =
          factor === 'totp'
            ? { ...record, totpSecret: null, totpConfirmedAt: null, totpLastStep: null }
            : { ...record, emailEnabled: false };
        const leavesNothing = challengeMethods(after, currentSettings).length === 0;

        if (leavesNothing && isRequired(user, currentSettings)) {
          return fail(400, 'MFA_REQUIRED_BY_ADMIN', 'Your administrator requires MFA, so keep at least one method.');
        }

        if (leavesNothing) {
          await records().remove(user.id);
        } else {
          const patch = factor === 'totp' ? { totpSecret: null, totpConfirmedAt: null, totpLastStep: null } : { emailEnabled: false };
          if (!(await records().save(user.id, record, patch))) return busy();
        }
        state().clear();
        strapi.log.info(`[mfa] Admin user ${user.id} removed ${factor}`);
        return { ok: true, data: { removed: true } };
      });
    },

    // Admin actions that weaken or change sign-in for others need the actor's fresh code.
    async requireFreshCode(token: string, actorId: number): Promise<Failure | null> {
      return requireRecentCode(token, await records().find(actorId));
    },

    // Admin action: wipes a user's factors and signs out their verified tokens.
    resetUser(userId: number, actorId: number) {
      return exclusive(userId, async () => {
        await records().remove(userId);
        await sessions().removeForUser(userId);
        state().clear();
        strapi.log.warn(`[mfa] Admin user ${actorId} reset MFA for admin user ${userId}`);
      });
    },
  };
};

export function maskEmail(email: string): string {
  return String(email).replace(/^(.)[^@]*/, '$1***');
}
