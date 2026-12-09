import { challengeMethods, isRequired } from '../core/decide';
import { remainingRecoveryCodes } from '../core/recovery';
import { SUPER_ADMIN_CODE } from '../constants';
import type { AdminUser, MfaRecord, Settings, Strapi } from '../types';

function requiredBy(user: AdminUser, settings: Settings): 'all' | 'role' | 'user' | null {
  if (settings.enforcement === 'all') return 'all';
  if (settings.enforcement === 'roles' && (user.roles ?? []).some((role) => settings.roleIds.includes(role.id))) return 'role';
  return settings.userIds.includes(user.id) ? 'user' : null;
}

export default ({ strapi }: { strapi: Strapi }) => ({
  // Admin users with their MFA status, for the settings page.
  async list(currentUserId?: number) {
    const plugin = strapi.plugin('mfa');
    const users: AdminUser[] = await strapi.db.query('admin::user').findMany({
      populate: ['roles'],
      orderBy: { id: 'asc' },
      limit: 1000,
    });
    const records: MfaRecord[] = await plugin.service('records').findMany(users.map((user) => user.id));
    const settings = await plugin.service('settings').get();
    const byUser = new Map(records.map((record) => [record.userId, record]));
    const now = Date.now();

    return users.map((user) => {
      const record = byUser.get(user.id) ?? null;
      const methods = challengeMethods(record, settings);
      return {
        id: user.id,
        isSelf: user.id === currentUserId,
        name: [user.firstname, user.lastname].filter(Boolean).join(' ') || user.email,
        email: user.email,
        isActive: user.isActive !== false,
        roles: (user.roles ?? []).map((role) => ({ id: role.id, name: role.name ?? role.code })),
        totp: methods.includes('totp'),
        email2fa: methods.includes('email'),
        recoveryCodesLeft: remainingRecoveryCodes(record?.recoveryCodes),
        required: isRequired(user, settings),
        // What makes it required: 'all' and 'role' cannot be switched off per user.
        requiredBy: requiredBy(user, settings),
        switchedOn: settings.userIds.includes(user.id),
        isSuperAdmin: (user.roles ?? []).some((role) => role.code === SUPER_ADMIN_CODE),
        locked: Boolean(record?.lockedUntil && new Date(record.lockedUntil).getTime() > now),
        lastVerifiedAt: record?.lastVerifiedAt ?? null,
      };
    });
  },
});
