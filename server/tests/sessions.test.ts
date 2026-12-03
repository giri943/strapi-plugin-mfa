import { describe, expect, it, vi } from 'vitest';
import lifecycle from '../src/middlewares/lifecycle';
import authService, { sessionKey } from '../src/services/auth';
import sessionsService from '../src/services/sessions';
import { sha256 } from '../src/core/secret-box';

type Row = Record<string, any>;

// Just enough of Strapi's query engine for these services.
function table() {
  const rows: Row[] = [];
  let nextId = 1;
  const matches = (row: Row, where: Row = {}) =>
    Object.entries(where).every(([key, rule]) => {
      if (rule && typeof rule === 'object' && '$ne' in rule) return row[key] !== rule.$ne;
      if (rule && typeof rule === 'object' && '$lte' in rule) return new Date(row[key]) <= new Date(rule.$lte);
      return row[key] === rule;
    });
  return {
    rows,
    findOne: async ({ where }: Row) => rows.find((row) => matches(row, where)) ?? null,
    create: async ({ data }: Row) => {
      const row = { id: nextId++, ...data };
      rows.push(row);
      return row;
    },
    update: async ({ where, data }: Row) => Object.assign(rows.find((row) => matches(row, where))!, data),
    delete: async ({ where }: Row) => {
      const index = rows.findIndex((row) => matches(row, where));
      if (index >= 0) rows.splice(index, 1);
    },
    deleteMany: async ({ where }: Row) => {
      const keep = rows.filter((row) => !matches(row, where));
      const count = rows.length - keep.length;
      rows.splice(0, rows.length, ...keep);
      return { count };
    },
  };
}

const HOUR = 60 * 60 * 1000;

// mode 'session' fakes Strapi 5.24+, mode 'token' fakes Strapi 5.0–5.23.
function harness(mode: 'session' | 'token') {
  const mfaSessions = table();
  const strapiSessions = table();
  const services: Record<string, any> = {};
  // Access token "a:<user>:<session>"; legacy token "t:<user>:<anything>".
  const manager = {
    validateAccessToken: (token: string) => {
      const [kind, userId, sessionId] = token.split(':');
      return kind === 'a' ? { isValid: true, payload: { userId, sessionId, type: 'access' } } : { isValid: false, payload: null };
    },
    validateRefreshToken: async (token: string) => {
      const [kind, userId, sessionId] = token.split(':');
      return kind === 'r' ? { isValid: true, userId, sessionId } : { isValid: false };
    },
  };
  const strapi: Record<string, any> = {
    config: { get: (key: string, fallback?: unknown) => (key === 'admin.auth.sessions.accessTokenLifespan' ? 1800 : fallback) },
    log: { warn: vi.fn(), error: vi.fn() },
    db: { query: (uid: string) => (uid === 'admin::session' ? strapiSessions : mfaSessions) },
    plugin: () => ({ service: (name: string) => services[name] }),
    service: (uid: string) =>
      uid === 'admin::token'
        ? {
            decodeJwtToken: (token: string) => {
              const [kind, id] = token.split(':');
              return kind === 't' ? { isValid: true, payload: { id: Number(id), exp: Math.floor((Date.now() + HOUR) / 1000) } } : { isValid: false, payload: null };
            },
          }
        : null,
  };
  if (mode === 'session') strapi.sessionManager = () => manager;
  services.auth = authService({ strapi });
  services.sessions = sessionsService({ strapi });
  services.state = { invalidate: vi.fn() };
  return { strapi, services, mfaSessions, strapiSessions, auth: services.auth, sessions: services.sessions };
}

describe('auth.decode', () => {
  it('reads Strapi 5.24+ access tokens by session', () => {
    const { auth } = harness('session');
    expect(auth.decode('a:7:s1')).toEqual({ userId: 7, sessionId: 's1', key: sessionKey('s1'), expiresAt: null });
    // Two access tokens of one session are one sign-in.
    expect(auth.decode('a:7:s1')!.key).toBe(auth.decode('a:7:s1')!.key);
  });

  it('reads Strapi 5.0–5.23 tokens by token hash', () => {
    const { auth } = harness('token');
    const decoded = auth.decode('t:7:x')!;
    expect(decoded).toMatchObject({ userId: 7, sessionId: null, key: sha256('t:7:x') });
    expect(decoded.expiresAt).toBeGreaterThan(Date.now());
  });

  it('rejects anything else', () => {
    const { auth } = harness('session');
    for (const token of ['', 'garbage', 'r:7:s1', 'a:0:s1', 'a:abc:s1', 'a:7:']) expect(auth.decode(token)).toBeNull();
  });
});

describe('sessions in session mode (Strapi 5.24+)', () => {
  it('verifies the session, not just the token, and ends with the session', async () => {
    const h = harness('session');
    const end = new Date(Date.now() + 5 * HOUR).toISOString();
    await h.strapiSessions.create({ data: { sessionId: 's1', userId: '7', absoluteExpiresAt: end } });
    await h.sessions.markVerified('a:7:s1', 7, 'totp');
    expect(h.mfaSessions.rows[0]).toMatchObject({ tokenHash: sessionKey('s1'), userId: 7, expiresAt: end });
    expect(await h.sessions.find('a:7:s1')).not.toBeNull();
    expect(await h.sessions.find('a:7:s2')).toBeNull();
  });

  it('refuses to mark a token of another user', async () => {
    const h = harness('session');
    await expect(h.sessions.markVerified('a:8:s1', 7, 'totp')).rejects.toThrow();
  });

  it('carries a verified session to its child and keeps the first verification time', async () => {
    const h = harness('session');
    await h.strapiSessions.create({ data: { sessionId: 's1', userId: '7', childId: 's2' } });
    await h.strapiSessions.create({ data: { sessionId: 's2', userId: '7' } });
    const verifiedAt = new Date(Date.now() - HOUR);
    await h.sessions.markVerified('a:7:s1', 7, 'recovery', verifiedAt);

    expect(await h.sessions.carryOverSession('a:7:s2')).toBe(true);
    const child = await h.sessions.find('a:7:s2');
    expect(child).toMatchObject({ userId: 7, method: 'recovery', verifiedAt: verifiedAt.toISOString() });
    // The parent stays valid only as long as its access tokens can.
    const parent = await h.sessions.find('a:7:s1');
    expect(new Date(parent!.expiresAt).getTime()).toBeLessThanOrEqual(Date.now() + 1800_000 + 60_000);
  });

  it('does not carry over without a Strapi parent link', async () => {
    const h = harness('session');
    await h.sessions.markVerified('a:7:s1', 7, 'totp');
    await h.strapiSessions.create({ data: { sessionId: 's2', userId: '7' } });
    expect(await h.sessions.carryOverSession('a:7:s2')).toBe(false);
    expect(await h.sessions.find('a:7:s2')).toBeNull();
  });

  it('does not carry over from an unverified parent', async () => {
    const h = harness('session');
    await h.strapiSessions.create({ data: { sessionId: 's1', userId: '7', childId: 's2' } });
    expect(await h.sessions.carryOverSession('a:7:s2')).toBe(false);
  });

  it('does not carry another user\'s verification', async () => {
    const h = harness('session');
    await h.strapiSessions.create({ data: { sessionId: 's1', userId: '7', childId: 's2' } });
    await h.sessions.markVerified('a:7:s1', 7, 'totp');
    expect(await h.sessions.carryOverSession('a:8:s2')).toBe(false);
    expect(await h.sessions.find('a:8:s2')).toBeNull();
  });

  it('signs other sessions out but keeps the current one', async () => {
    const h = harness('session');
    await h.sessions.markVerified('a:7:s1', 7, 'totp');
    await h.sessions.markVerified('a:7:s2', 7, 'totp');
    await h.sessions.markVerified('a:8:s3', 8, 'totp');
    await h.sessions.removeForUser(7, 'a:7:s2');
    expect(await h.sessions.find('a:7:s1')).toBeNull();
    expect(await h.sessions.find('a:7:s2')).not.toBeNull();
    expect(await h.sessions.find('a:8:s3')).not.toBeNull();
  });
});

describe('sessions in token mode (Strapi 5.0–5.23)', () => {
  it('carries a verified token to its renewal', async () => {
    const h = harness('token');
    const verifiedAt = new Date(Date.now() - HOUR);
    await h.sessions.markVerified('t:7:old', 7, 'totp', verifiedAt);
    expect(await h.sessions.carryOver('t:7:old', 't:7:new')).toBe(true);
    expect(await h.sessions.find('t:7:new')).toMatchObject({ verifiedAt: verifiedAt.toISOString() });
  });

  it('does not carry a token to another user\'s token', async () => {
    const h = harness('token');
    await h.sessions.markVerified('t:7:old', 7, 'totp');
    expect(await h.sessions.carryOver('t:7:old', 't:8:new')).toBe(false);
  });
});

describe('token lifecycle middleware', () => {
  const ctx = (path: string, extra: Record<string, any> = {}) => ({
    method: 'POST',
    path,
    status: 404,
    body: undefined as any,
    request: { header: {}, body: {} },
    cookies: { get: () => undefined },
    ...extra,
  });

  it('carries MFA across /admin/access-token', async () => {
    const h = harness('session');
    await h.strapiSessions.create({ data: { sessionId: 's1', userId: '7', childId: 's2' } });
    await h.sessions.markVerified('a:7:s1', 7, 'totp');
    const context = ctx('/admin/access-token');
    await lifecycle(h.strapi)(context, async () => {
      context.status = 200;
      context.body = { data: { token: 'a:7:s2' } };
    });
    expect(await h.sessions.find('a:7:s2')).not.toBeNull();
  });

  it('carries MFA across /admin/renew-token', async () => {
    const h = harness('token');
    await h.sessions.markVerified('t:7:old', 7, 'totp');
    const context = ctx('/admin/renew-token', { request: { header: {}, body: { token: 't:7:old' } } });
    await lifecycle(h.strapi)(context, async () => {
      context.status = 200;
      context.body = { data: { token: 't:7:new' } };
    });
    expect(await h.sessions.find('t:7:new')).not.toBeNull();
  });

  it('ignores failed renewals', async () => {
    const h = harness('token');
    await h.sessions.markVerified('t:7:old', 7, 'totp');
    const context = ctx('/admin/renew-token', { request: { header: {}, body: { token: 't:7:old' } } });
    await lifecycle(h.strapi)(context, async () => {
      context.status = 401;
      context.body = { data: { token: 't:7:new' } };
    });
    expect(await h.sessions.find('t:7:new')).toBeNull();
  });

  it('clears the session named by the refresh cookie at sign-out', async () => {
    const h = harness('session');
    await h.sessions.markVerified('a:7:s1', 7, 'totp');
    const context = ctx('/admin/logout', { cookies: { get: (name: string) => (name === 'strapi_admin_refresh' ? 'r:7:s1' : undefined) } });
    await lifecycle(h.strapi)(context, async () => {
      context.status = 200;
    });
    expect(await h.sessions.find('a:7:s1')).toBeNull();
  });

  it('clears the bearer token\'s sign-in at sign-out', async () => {
    const h = harness('token');
    await h.sessions.markVerified('t:7:x', 7, 'totp');
    const context = ctx('/admin/logout', { request: { header: { authorization: 'Bearer t:7:x' }, body: {} } });
    await lifecycle(h.strapi)(context, async () => {
      context.status = 200;
    });
    expect(await h.sessions.find('t:7:x')).toBeNull();
    expect(h.services.state.invalidate).toHaveBeenCalledWith('t:7:x');
  });

  it('leaves other requests alone', async () => {
    const h = harness('session');
    const next = vi.fn(async () => undefined);
    await lifecycle(h.strapi)(ctx('/admin/login'), next);
    await lifecycle(h.strapi)({ ...ctx('/admin/access-token'), method: 'GET' }, next);
    expect(next).toHaveBeenCalledTimes(2);
  });
});
