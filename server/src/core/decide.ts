// Pure decision: is this admin token verified, waiting for a code, or forced to enrol?
import type { AdminUser, Method, MfaRecord, SessionState, Settings } from '../types';
import { remainingRecoveryCodes } from './recovery';

const DAY_MS = 24 * 60 * 60 * 1000;

export function isRequired(user: Pick<AdminUser, 'id' | 'roles'>, settings: Settings): boolean {
  if (!settings.active) return false;
  if (settings.enforcement === 'all') return true;
  if (settings.userIds.includes(user.id)) return true;
  return settings.enforcement === 'roles' && (user.roles ?? []).some((role) => settings.roleIds.includes(role.id));
}

// Whether this admin's codes are asked for and they may set MFA up.
export function mfaApplies(user: Pick<AdminUser, 'id' | 'roles'>, settings: Settings): boolean {
  return settings.active && (settings.allowSelfEnroll || isRequired(user, settings));
}

export function challengeMethods(record: MfaRecord | null, settings: Settings): Method[] {
  if (!record) return [];
  const methods: Method[] = [];
  if (record.totpConfirmedAt && record.totpSecret) methods.push('totp');
  // Turning email off must not strip the only factor from email-only users.
  if (record.emailEnabled && (settings.allowEmail || methods.length === 0)) methods.push('email');
  if (methods.length > 0 && remainingRecoveryCodes(record.recoveryCodes) > 0) methods.push('recovery');
  return methods;
}

export function enrollMethods(settings: Settings): Array<'totp' | 'email'> {
  return settings.allowEmail ? ['totp', 'email'] : ['totp'];
}

export function decideState(input: {
  session: { userId: number; verifiedAt: string } | null;
  record: MfaRecord | null;
  user: Pick<AdminUser, 'id' | 'roles'>;
  settings: Settings;
  now?: number;
}): SessionState {
  const { session, record, user, settings } = input;
  const now = input.now ?? Date.now();

  // Off, or not switched on for this admin: plain Strapi sign-in.
  if (!mfaApplies(user, settings)) return { state: 'verified', exempt: true };

  if (session && session.userId === user.id) {
    const age = now - new Date(session.verifiedAt).getTime();
    const limit = settings.reverifyAfterDays * DAY_MS;
    if (settings.reverifyAfterDays === 0 || age < limit) return { state: 'verified', exempt: false };
  }

  const methods = challengeMethods(record, settings);
  if (methods.length > 0) return { state: 'challenge', methods };

  if (isRequired(user, settings)) return { state: 'enroll', methods: enrollMethods(settings) };

  return { state: 'verified', exempt: true };
}
