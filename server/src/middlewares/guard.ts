// Blocks admin API calls from tokens that have not passed MFA yet.
import type { KoaContext, Next, Strapi } from '../types';
import { adminBasePath } from './pages';
import { adminUserId, bearerToken, sendError } from './token';

// Just enough for the admin to boot, show the MFA page and sign out.
export const ALLOWED_WHILE_PENDING = new Set([
  'GET /admin/init',
  'GET /admin/project-settings',
  'GET /admin/project-type',
  'GET /admin/information',
  'GET /admin/telemetry-properties',
  'GET /admin/license-limit-information',
  'GET /admin/users/me',
  'GET /admin/users/me/permissions',
  'POST /admin/renew-token',
  'POST /admin/access-token',
  'POST /admin/logout',
  'GET /mfa/status',
  'POST /mfa/verify',
  'POST /mfa/email/send',
  'POST /mfa/enroll/totp/start',
  'POST /mfa/enroll/totp/confirm',
  'POST /mfa/enroll/email/confirm',
]);

export function isAllowedWhilePending(method: string, path: string): boolean {
  const normalised = path.length > 1 ? path.replace(/\/+$/, '') : path;
  return ALLOWED_WHILE_PENDING.has(`${method.toUpperCase()} ${normalised}`);
}

export default (strapi: Strapi) =>
  async function mfaGuard(ctx: KoaContext, next: Next) {
    const token = bearerToken(ctx);
    if (!token) return next();

    const userId = adminUserId(strapi, token);
    if (userId === null || isAllowedWhilePending(ctx.method, ctx.path)) return next();

    // Switched off: no lookups, Strapi behaves as if the plugin were absent.
    const settings = await strapi.plugin('mfa').service('settings').get();
    if (!settings.active) return next();

    const current = await strapi.plugin('mfa').service('state').resolve(token, userId);
    if (current.state === 'verified') return next();

    return sendError(ctx, 403, 'MFA_REQUIRED', 'Multi-factor authentication required', {
      state: current.state,
      adminPath: adminBasePath(strapi),
    });
  };
