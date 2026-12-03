import type { KoaContext, Strapi } from '../types';

export function bearerToken(ctx: KoaContext): string | null {
  const [scheme, token] = String(ctx.request.header.authorization || '').split(/\s+/);
  return scheme && scheme.toLowerCase() === 'bearer' && token ? token : null;
}

// Returns the admin user id when the token is a valid admin JWT.
export function adminUserId(strapi: Strapi, token: string): number | null {
  const { payload, isValid } = strapi.service('admin::token').decodeJwtToken(token);
  return isValid && payload && payload.id != null ? Number(payload.id) : null;
}

export function sendError(
  ctx: KoaContext,
  status: number,
  code: string,
  message: string,
  details: Record<string, unknown> = {}
) {
  ctx.status = status;
  ctx.body = {
    data: null,
    error: { status, name: errorName(status), message, details: { code, ...details } },
  };
}

function errorName(status: number): string {
  if (status === 400) return 'ValidationError';
  if (status === 401) return 'UnauthorizedError';
  if (status === 403) return 'ForbiddenError';
  if (status === 429) return 'RateLimitError';
  return 'ApplicationError';
}
