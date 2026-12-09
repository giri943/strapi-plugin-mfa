import { describe, expect, it, vi } from 'vitest';
import guard, { isAllowedWhilePending } from '../src/middlewares/guard';
import type { SessionState } from '../src/types';

const fakeStrapi = (state: SessionState, validIds: Record<string, number> = { good: 1 }, active = true) => {
  const resolve = vi.fn(async () => state);
  const settings = { get: vi.fn(async () => ({ active })) };
  const services: Record<string, unknown> = {
    auth: { decode: (token: string) => (token in validIds ? { userId: validIds[token], key: token } : null) },
    settings,
    state: { resolve },
  };
  return {
    resolve,
    settings,
    strapi: {
      config: { get: (_key: string, fallback?: unknown) => fallback },
      plugin: () => ({ service: (name: string) => services[name] }),
    },
  };
};

const ctx = (method: string, path: string, token?: string) => ({
  method,
  path,
  request: { header: token ? { authorization: `Bearer ${token}` } : {} },
  status: 404,
  body: undefined as unknown,
});

describe('isAllowedWhilePending', () => {
  it('allows the boot and MFA endpoints only', () => {
    expect(isAllowedWhilePending('GET', '/admin/users/me')).toBe(true);
    expect(isAllowedWhilePending('get', '/admin/users/me/')).toBe(true);
    expect(isAllowedWhilePending('POST', '/mfa/verify')).toBe(true);
    expect(isAllowedWhilePending('POST', '/admin/renew-token')).toBe(true);
    expect(isAllowedWhilePending('POST', '/admin/access-token')).toBe(true);
    expect(isAllowedWhilePending('PUT', '/admin/users/me')).toBe(false);
    expect(isAllowedWhilePending('POST', '/admin/project-settings')).toBe(false);
    expect(isAllowedWhilePending('GET', '/admin/users')).toBe(false);
    expect(isAllowedWhilePending('POST', '/mfa/recovery-codes')).toBe(false);
    expect(isAllowedWhilePending('GET', '/mfa/settings')).toBe(false);
  });
});

describe('guard', () => {
  it('passes requests without a bearer token or with a non-admin token', async () => {
    const { strapi, resolve } = fakeStrapi({ state: 'challenge', methods: ['totp'] });
    const next = vi.fn(async () => undefined);
    await guard(strapi)(ctx('GET', '/api/articles'), next);
    await guard(strapi)(ctx('GET', '/api/articles', 'users-permissions-jwt'), next);
    expect(next).toHaveBeenCalledTimes(2);
    expect(resolve).not.toHaveBeenCalled();
  });

  it('blocks a pending admin token with 403 MFA_REQUIRED', async () => {
    const { strapi } = fakeStrapi({ state: 'challenge', methods: ['totp'] });
    const next = vi.fn(async () => undefined);
    const context = ctx('GET', '/content-manager/init', 'good');
    await guard(strapi)(context, next);
    expect(next).not.toHaveBeenCalled();
    expect(context.status).toBe(403);
    expect(context.body).toMatchObject({ error: { status: 403, details: { code: 'MFA_REQUIRED', state: 'challenge', adminPath: '/admin' } } });
  });

  it('lets a pending token reach the allow-list', async () => {
    const { strapi, resolve } = fakeStrapi({ state: 'enroll', methods: ['totp'] });
    const next = vi.fn(async () => undefined);
    await guard(strapi)(ctx('GET', '/admin/users/me', 'good'), next);
    expect(next).toHaveBeenCalled();
    expect(resolve).not.toHaveBeenCalled();
  });

  it('lets a verified token through', async () => {
    const { strapi } = fakeStrapi({ state: 'verified', exempt: false });
    const next = vi.fn(async () => undefined);
    await guard(strapi)(ctx('DELETE', '/admin/users/4', 'good'), next);
    expect(next).toHaveBeenCalled();
  });

  it('does nothing while switched off', async () => {
    const { strapi, resolve } = fakeStrapi({ state: 'enroll', methods: ['totp'] }, { good: 1 }, false);
    const next = vi.fn(async () => undefined);
    await guard(strapi)(ctx('GET', '/content-manager/init', 'good'), next);
    expect(next).toHaveBeenCalled();
    expect(resolve).not.toHaveBeenCalled();
  });

  it('fails closed when the settings lookup throws', async () => {
    const { strapi, settings } = fakeStrapi({ state: 'verified', exempt: false });
    settings.get.mockRejectedValueOnce(new Error('db down'));
    const next = vi.fn(async () => undefined);
    await expect(guard(strapi)(ctx('GET', '/admin/users', 'good'), next)).rejects.toThrow('db down');
    expect(next).not.toHaveBeenCalled();
  });

  it('fails closed when the state lookup throws', async () => {
    const { strapi, resolve } = fakeStrapi({ state: 'verified', exempt: false });
    resolve.mockRejectedValueOnce(new Error('db down'));
    const next = vi.fn(async () => undefined);
    await expect(guard(strapi)(ctx('GET', '/admin/users', 'good'), next)).rejects.toThrow('db down');
    expect(next).not.toHaveBeenCalled();
  });
});
