import { challengeMethods, isRequired } from '../core/decide';
import { emailCodeMatches, generateEmailCode, hashEmailCode } from '../core/email-code';
import { qrSvg } from '../core/qr';
import { consumeRecoveryCode, generateRecoveryCodes, remainingRecoveryCodes } from '../core/recovery';
import { generateSecret, otpauthUrl, verifyTotp } from '../core/totp';
import type { AdminUser, Method, MfaRecord, PluginConfig, Strapi } from '../types';
import { EmailSendError } from './mailer';

const ENROLL_WINDOW_MS = 15 * 60 * 1000;

export type Failure = {
  ok: false;
  status: number;
  code: string;
  message: string;
  details?: Record<string, unknown>;
};
export type Result<T> = { ok: true; data: T } | Failure;

const fail = (status: number, code: string, message: string, details?: Record<string, unknown>): Failure => ({
  ok: false,
  status,
  code,
  message,
  ...(details ? { details } : {}),
});

export default ({ strapi }: { strapi: Strapi }) => {
  const plugin = () => strapi.plugin('mfa');
  const secretBox = () => plugin().service('crypto').box();
  const records = () => plugin().service('records');
  const sessions = () => plugin().service('sessions');
  const state = () => plugin().service('state');
  const settings = () => plugin().service('settings');
  const config = (): PluginConfig => strapi.config.get('plugin.mfa');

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
      await records().upsert(userId, { failedAttempts: 0, lockedUntil });
      strapi.log.warn(`[mfa] Admin user ${userId} locked for ${lockMinutes} minutes after ${attempts} wrong codes`);
      return fail(429, 'MFA_LOCKED', 'Too many wrong codes. Try again later.', { retryAt: lockedUntil });
    }

    await records().upsert(userId, { failedAttempts: attempts });
    return fail(400, 'MFA_INVALID_CODE', 'That code is not valid.', {
      attemptsLeft: maxAttempts - attempts,
    });
  };

  const succeed = async (token: string, user: AdminUser, method: Method, data: Partial<MfaRecord>) => {
    await records().upsert(user.id, {
      ...data,
      failedAttempts: 0,
      lockedUntil: null,
      lastVerifiedAt: new Date().toISOString(),
    });
    await sessions().markVerified(token, user.id, method);
    state().invalidate(token);
    strapi.log.info(`[mfa] Admin user ${user.id} verified with ${method}`);
  };

  // Enrolment changes factors, so a token waiting for a code must never reach it.
  const canEnroll = async (token: string, user: AdminUser): Promise<Failure | null> => {
    const current = await state().resolve(token, user.id, user);
    if (current.state === 'challenge') {
      return fail(403, 'MFA_REQUIRED', 'Verify your sign-in before changing MFA settings.');
    }
    return null;
  };

  const issueRecoveryCodesIfNone = (record: MfaRecord | null) => {
    if (remainingRecoveryCodes(record?.recoveryCodes) > 0) return { codes: null, data: {} };
    const { codes, stored } = generateRecoveryCodes();
    return {
      codes,
      data: { recoveryCodes: stored, recoveryCodesGeneratedAt: new Date().toISOString() },
    };
  };

  return {
    async verify(token: string, user: AdminUser, method: Method, code: string): Promise<Result<{ recoveryCodesLeft: number }>> {
      const current = await state().resolve(token, user.id, user);
      const record: MfaRecord | null = await records().find(user.id);

      if (current.state === 'verified') {
        return { ok: true, data: { recoveryCodesLeft: remainingRecoveryCodes(record?.recoveryCodes) } };
      }
      if (current.state !== 'challenge' || !current.methods.includes(method)) {
        return fail(400, 'MFA_METHOD_UNAVAILABLE', 'That verification method is not available.');
      }

      const locked = lockedFailure(record);
      if (locked) return locked;
      if (!record) return fail(400, 'MFA_METHOD_UNAVAILABLE', 'That verification method is not available.');

      if (method === 'totp') {
        const secret = readSecret(record.totpSecret as string, user.id);
        if (secret === null) {
          return fail(500, 'MFA_KEY_MISMATCH', "This account's authenticator can't be read. Use a recovery code, or ask an administrator to reset your MFA.");
        }
        const check = verifyTotp(secret, code, { lastUsedStep: record.totpLastStep });
        if (!check.ok) return recordFailure(user.id, record);
        await succeed(token, user, 'totp', { totpLastStep: check.step });
      } else if (method === 'email') {
        const expired = !record.emailCodeExpiresAt || new Date(record.emailCodeExpiresAt).getTime() <= Date.now();
        if (expired || !emailCodeMatches(user.id, code, record.emailCodeHash)) {
          return recordFailure(user.id, record);
        }
        await succeed(token, user, 'email', { emailCodeHash: null, emailCodeExpiresAt: null, emailCodeSentAt: null });
      } else {
        const updated = consumeRecoveryCode(record.recoveryCodes, code);
        if (!updated) return recordFailure(user.id, record);
        await succeed(token, user, 'recovery', { recoveryCodes: updated });
        strapi.log.warn(`[mfa] Admin user ${user.id} used a recovery code; ${remainingRecoveryCodes(updated)} left`);
        return { ok: true, data: { recoveryCodesLeft: remainingRecoveryCodes(updated) } };
      }

      return { ok: true, data: { recoveryCodesLeft: remainingRecoveryCodes(record.recoveryCodes) } };
    },

    // Sends a code for sign-in (enrolled users) or for turning email codes on.
    async sendEmailCode(token: string, user: AdminUser, purpose: 'verify' | 'enroll'): Promise<Result<{ sentTo: string; expiresAt: string }>> {
      const current = await state().resolve(token, user.id, user);
      const { allowEmail } = await settings().get();
      if (!allowEmail) return fail(400, 'MFA_METHOD_UNAVAILABLE', 'Email codes are turned off.');

      const record: MfaRecord | null = await records().find(user.id);
      if (purpose === 'verify') {
        if (current.state !== 'challenge' || !current.methods.includes('email')) {
          return fail(400, 'MFA_METHOD_UNAVAILABLE', 'Email codes are not set up for this account.');
        }
      } else {
        const blocked = await canEnroll(token, user);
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
      await records().upsert(user.id, {
        emailCodeHash: hashEmailCode(user.id, code),
        emailCodeExpiresAt: expiresAt,
        emailCodeSentAt: new Date().toISOString(),
      });

      try {
        await plugin().service('mailer').sendCode(user, code, emailCodeTtlMinutes);
      } catch (error) {
        await records().upsert(user.id, { emailCodeHash: null, emailCodeExpiresAt: null, emailCodeSentAt: null });
        if (error instanceof EmailSendError) {
          return fail(502, 'MFA_EMAIL_FAILED', 'The email could not be sent. Ask an administrator to check the email settings.');
        }
        throw error;
      }

      return { ok: true, data: { sentTo: maskEmail(user.email), expiresAt } };
    },

    async startTotpEnrollment(token: string, user: AdminUser): Promise<Result<{ secret: string; uri: string; qr: string }>> {
      const blocked = await canEnroll(token, user);
      if (blocked) return blocked;

      const secret = generateSecret();
      const uri = otpauthUrl(secret, user.email, config().issuer);
      await records().upsert(user.id, {
        pendingTotpSecret: secretBox().encrypt(secret),
        pendingTotpCreatedAt: new Date().toISOString(),
      });

      return { ok: true, data: { secret, uri, qr: qrSvg(uri) } };
    },

    async confirmTotpEnrollment(token: string, user: AdminUser, code: string): Promise<Result<{ recoveryCodes: string[] | null }>> {
      const blocked = await canEnroll(token, user);
      if (blocked) return blocked;

      const record: MfaRecord | null = await records().find(user.id);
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

      const recovery = issueRecoveryCodesIfNone(record);
      await succeed(token, user, 'totp', {
        totpSecret: secretBox().encrypt(secret),
        totpConfirmedAt: new Date().toISOString(),
        totpLastStep: check.step,
        pendingTotpSecret: null,
        pendingTotpCreatedAt: null,
        ...recovery.data,
      });
      strapi.log.info(`[mfa] Admin user ${user.id} set up an authenticator app`);

      return { ok: true, data: { recoveryCodes: recovery.codes } };
    },

    async confirmEmailEnrollment(token: string, user: AdminUser, code: string): Promise<Result<{ recoveryCodes: string[] | null }>> {
      const blocked = await canEnroll(token, user);
      if (blocked) return blocked;
      if (!(await settings().get()).allowEmail) {
        return fail(400, 'MFA_METHOD_UNAVAILABLE', 'Email codes are turned off.');
      }

      const record: MfaRecord | null = await records().find(user.id);
      const locked = lockedFailure(record);
      if (locked) return locked;

      const expired = !record?.emailCodeExpiresAt || new Date(record.emailCodeExpiresAt).getTime() <= Date.now();
      if (!record || expired || !emailCodeMatches(user.id, code, record.emailCodeHash)) {
        return recordFailure(user.id, record);
      }

      const recovery = issueRecoveryCodesIfNone(record);
      await succeed(token, user, 'email', {
        emailEnabled: true,
        emailCodeHash: null,
        emailCodeExpiresAt: null,
        emailCodeSentAt: null,
        ...recovery.data,
      });
      strapi.log.info(`[mfa] Admin user ${user.id} turned on email codes`);

      return { ok: true, data: { recoveryCodes: recovery.codes } };
    },

    async regenerateRecoveryCodes(user: AdminUser): Promise<Result<{ recoveryCodes: string[] }>> {
      const record: MfaRecord | null = await records().find(user.id);
      if (challengeMethods(record, await settings().get()).length === 0) {
        return fail(400, 'MFA_NOT_ENROLLED', 'Set up MFA before creating recovery codes.');
      }
      const { codes, stored } = generateRecoveryCodes();
      await records().upsert(user.id, {
        recoveryCodes: stored,
        recoveryCodesGeneratedAt: new Date().toISOString(),
      });
      strapi.log.info(`[mfa] Admin user ${user.id} replaced their recovery codes`);
      return { ok: true, data: { recoveryCodes: codes } };
    },

    // Removes one factor; removing the last one is refused when MFA is required.
    async removeFactor(user: AdminUser, factor: 'totp' | 'email'): Promise<Result<{ removed: true }>> {
      const record: MfaRecord | null = await records().find(user.id);
      const currentSettings = await settings().get();
      if (!record) return { ok: true, data: { removed: true } };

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
      } else if (factor === 'totp') {
        await records().upsert(user.id, { totpSecret: null, totpConfirmedAt: null, totpLastStep: null });
      } else {
        await records().upsert(user.id, { emailEnabled: false });
      }
      state().clear();
      strapi.log.info(`[mfa] Admin user ${user.id} removed ${factor}`);
      return { ok: true, data: { removed: true } };
    },

    // Admin action: wipes a user's factors and signs out their verified tokens.
    async resetUser(userId: number, actorId: number) {
      await records().remove(userId);
      await sessions().removeForUser(userId);
      state().clear();
      strapi.log.warn(`[mfa] Admin user ${actorId} reset MFA for admin user ${userId}`);
    },
  };
};

export function maskEmail(email: string): string {
  return String(email).replace(/^(.)[^@]*/, '$1***');
}
