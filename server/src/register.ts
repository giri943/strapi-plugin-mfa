import { randomUUID } from 'node:crypto';
import jwt from 'jsonwebtoken';
import { bearerToken } from './middlewares/token';
import type { KoaContext, Next, Strapi } from './types';

type Route = { method: string; path: string; config?: { middlewares?: unknown[] } };

const addRouteMiddleware = (strapi: Strapi, method: string, path: string, middleware: unknown) => {
  const routes: Route[] = strapi.admin?.routes?.admin?.routes ?? [];
  const route = routes.find((r) => r.method === method && r.path === path);
  if (!route) {
    strapi.log.warn(`[mfa] Admin route ${method} ${path} not found; MFA may not carry over correctly`);
    return;
  }
  route.config = route.config ?? {};
  route.config.middlewares = [...(route.config.middlewares ?? []), middleware];
};

// Strapi signs only {id} with a seconds timestamp, so same-second logins share a token.
const addUniqueTokenId = (strapi: Strapi) => {
  strapi.container.get('services').extend('admin::token', (service: Strapi) => ({
    ...service,
    createJwtToken(user: { id: number }) {
      const { options, secret } = service.getTokenOptions();
      if (options?.jwtid) return service.createJwtToken(user);
      return jwt.sign({ id: user.id }, secret, { ...options, jwtid: randomUUID() });
    },
  }));
};

export default ({ strapi }: { strapi: Strapi }) => {
  if (!strapi.config.get('plugin.mfa.enabled', true)) return;

  addUniqueTokenId(strapi);

  // A renewed token inherits the verified state of the token it replaces.
  addRouteMiddleware(strapi, 'POST', '/renew-token', async (ctx: KoaContext, next: Next) => {
    const oldToken = ctx.request.body?.token;
    await next();
    const newToken = ctx.body?.data?.token;
    if (typeof oldToken === 'string' && typeof newToken === 'string') {
      await strapi.plugin('mfa').service('sessions').carryOver(oldToken, newToken);
    }
  });

  addRouteMiddleware(strapi, 'POST', '/logout', async (ctx: KoaContext, next: Next) => {
    const token = bearerToken(ctx);
    await next();
    if (token) {
      await strapi.plugin('mfa').service('sessions').remove(token);
      strapi.plugin('mfa').service('state').invalidate(token);
    }
  });
};
