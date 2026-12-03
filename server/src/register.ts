import { randomUUID } from 'node:crypto';
import jwt from 'jsonwebtoken';
import type { Strapi } from './types';

const JTI = /^[0-9a-f-]{36}$/;

// A renewal keeps its sign-in's jti, so same-second renewals match, as in Strapi.
const renewedTokenId = (strapi: Strapi, secret: string, userId: number): string | null => {
  const ctx = strapi.requestContext?.get?.();
  if (ctx?.method !== 'POST' || ctx?.path !== '/admin/renew-token') return null;
  try {
    const payload = jwt.verify(ctx.request?.body?.token, secret) as { id?: unknown; jti?: unknown };
    if (payload?.id !== userId || typeof payload.jti !== 'string' || !JTI.test(payload.jti)) return null;
    return payload.jti;
  } catch {
    return null;
  }
};

// Strapi 5.0–5.23 sign only {id} with a seconds timestamp, so same-second logins share a token.
const addUniqueTokenId = (strapi: Strapi) => {
  // Strapi 5.24+ issue session tokens instead and no longer use this service to sign in.
  if (typeof strapi.sessionManager === 'function') return;
  strapi.get('services').extend('admin::token', (service: Strapi) => {
    if (typeof service?.createJwtToken !== 'function' || typeof service?.getTokenOptions !== 'function') return service;
    return {
      ...service,
      createJwtToken(user: { id: number }) {
        const { options, secret } = service.getTokenOptions();
        if (options?.jwtid) return service.createJwtToken(user);
        const jwtid = renewedTokenId(strapi, secret, user.id) ?? randomUUID();
        return jwt.sign({ id: user.id }, secret, { ...options, jwtid });
      },
    };
  });
};

export default ({ strapi }: { strapi: Strapi }) => {
  if (!strapi.config.get('plugin::mfa.enabled', true)) return;
  addUniqueTokenId(strapi);
};
