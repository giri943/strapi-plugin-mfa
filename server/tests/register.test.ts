import { afterEach, describe, expect, it, vi } from 'vitest';
import jwt from 'jsonwebtoken';
import register from '../src/register';

const SECRET = 'test-secret';

const setup = (opts: { sessionManager?: boolean } = {}) => {
  let ctx: unknown;
  let extender: ((s: unknown) => any) | undefined;
  const base = {
    getTokenOptions: () => ({ secret: SECRET, options: { expiresIn: '30d' } }),
    createJwtToken: (user: { id: number }) => jwt.sign({ id: user.id }, SECRET, { expiresIn: '30d' }),
  };
  const strapi: any = {
    config: { get: (_k: string, d: unknown) => d },
    requestContext: { get: () => ctx },
    get: () => ({ extend: (_uid: string, fn: (s: unknown) => any) => (extender = fn) }),
  };
  if (opts.sessionManager) strapi.sessionManager = () => ({});
  register({ strapi });
  const service = extender ? extender(base) : base;
  const renewing = (token: string) => (ctx = { method: 'POST', path: '/admin/renew-token', request: { body: { token } } });
  const signingIn = () => (ctx = { method: 'POST', path: '/admin/login', request: { body: {} } });
  return { service, renewing, signingIn, extended: Boolean(extender) };
};

const jti = (token: string) => (jwt.decode(token) as { jti?: string }).jti;

describe('admin token ids (Strapi 5.0–5.23)', () => {
  afterEach(() => vi.useRealTimers());

  it('gives every sign-in its own token, also in the same second', () => {
    vi.useFakeTimers({ now: new Date('2026-01-01T00:00:00Z') });
    const { service, signingIn } = setup();
    signingIn();
    const a = service.createJwtToken({ id: 1 });
    const b = service.createJwtToken({ id: 1 });
    expect(a).not.toBe(b);
    expect(jti(a)).not.toBe(jti(b));
  });

  it('keeps the jti on renewal, so a same-second renewal returns the same token', () => {
    vi.useFakeTimers({ now: new Date('2026-01-01T00:00:00Z') });
    const { service, signingIn, renewing } = setup();
    signingIn();
    const token = service.createJwtToken({ id: 1 });
    renewing(token);
    expect(service.createJwtToken({ id: 1 })).toBe(token);
    vi.setSystemTime(new Date('2026-01-01T00:00:05Z'));
    const later = service.createJwtToken({ id: 1 });
    expect(later).not.toBe(token);
    expect(jti(later)).toBe(jti(token));
  });

  it('does not reuse a jti from another user, a foreign secret or a token without one', () => {
    const { service, signingIn, renewing } = setup();
    signingIn();
    const other = service.createJwtToken({ id: 2 });
    renewing(other);
    expect(jti(service.createJwtToken({ id: 1 }))).not.toBe(jti(other));

    const forged = jwt.sign({ id: 1, jti: '11111111-1111-1111-1111-111111111111' }, 'other-secret');
    renewing(forged);
    expect(jti(service.createJwtToken({ id: 1 }))).not.toBe('11111111-1111-1111-1111-111111111111');

    renewing(jwt.sign({ id: 1 }, SECRET));
    expect(jti(service.createJwtToken({ id: 1 }))).toMatch(/^[0-9a-f-]{36}$/);
  });

  it('leaves the token service alone on Strapi 5.24+', () => {
    expect(setup({ sessionManager: true }).extended).toBe(false);
  });
});
