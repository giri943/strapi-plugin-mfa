// Follows Strapi's own token calls so MFA state moves with renewals and ends at sign-out.
import type { KoaContext, Next, Strapi } from '../types';
import { bearerToken } from './token';

// Strapi 5.24+ keeps the admin refresh token in this cookie.
export const REFRESH_COOKIE = 'strapi_admin_refresh';

const normalise = (path: string) => (path.length > 1 ? path.replace(/\/+$/, '') : path);

export default (strapi: Strapi) => {
  const plugin = () => strapi.plugin('mfa');
  const warn = (what: string, error: unknown) =>
    strapi.log.warn(`[mfa] ${what} failed: ${error instanceof Error ? error.message : String(error)}`);

  // Strapi 5.0–5.23: POST /admin/renew-token swaps one JWT for another.
  const renewToken = async (ctx: KoaContext, next: Next) => {
    const oldToken = ctx.request.body?.token;
    await next();
    const newToken = ctx.body?.data?.token;
    if (ctx.status !== 200 || typeof oldToken !== 'string' || typeof newToken !== 'string') return;
    await plugin().service('sessions').carryOver(oldToken, newToken).catch((e: unknown) => warn('Carrying MFA to a renewed token', e));
  };

  // Strapi 5.24+: POST /admin/access-token rotates the session and returns its access token.
  const accessToken = async (ctx: KoaContext, next: Next) => {
    await next();
    const newToken = ctx.body?.data?.token;
    if (ctx.status !== 200 || typeof newToken !== 'string') return;
    await plugin().service('sessions').carryOverSession(newToken).catch((e: unknown) => warn('Carrying MFA to a refreshed session', e));
  };

  // Newer admins sign out without a bearer token, so the refresh cookie names the session.
  const logout = async (ctx: KoaContext, next: Next) => {
    const token = bearerToken(ctx);
    const refresh = ctx.cookies?.get(REFRESH_COOKIE);
    const sessionId = refresh ? await plugin().service('auth').sessionFromRefreshToken(refresh) : null;
    await next();
    try {
      if (token) {
        await plugin().service('sessions').remove(token);
        plugin().service('state').invalidate(token);
      }
      if (sessionId) await plugin().service('sessions').removeSession(sessionId);
    } catch (error) {
      warn('Clearing MFA at sign-out', error);
    }
  };

  const handlers: Record<string, (ctx: KoaContext, next: Next) => Promise<void>> = {
    '/admin/renew-token': renewToken,
    '/admin/access-token': accessToken,
    '/admin/logout': logout,
  };

  return async function mfaTokenLifecycle(ctx: KoaContext, next: Next) {
    const handler = ctx.method === 'POST' ? handlers[normalise(ctx.path)] : undefined;
    return handler ? handler(ctx, next) : next();
  };
};
