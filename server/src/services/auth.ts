// Strapi 5.0–5.23 sign admins in with one JWT; 5.24+ use sessions with short access tokens.
import { sha256 } from '../core/secret-box';
import type { Strapi } from '../types';

export type AdminToken = {
  userId: number;
  // Identifies the sign-in: the token itself before 5.24, the Strapi session from 5.24.
  key: string;
  sessionId: string | null;
  expiresAt: number | null;
};

export const sessionKey = (sessionId: string) => sha256(`session:${sessionId}`);

const toUserId = (value: unknown): number | null => {
  const id = Number(value);
  return Number.isInteger(id) && id > 0 ? id : null;
};

export default ({ strapi }: { strapi: Strapi }) => {
  const sessionManager = () => (typeof strapi.sessionManager === 'function' ? strapi.sessionManager('admin') : null);

  const legacyService = () => {
    try {
      return strapi.service('admin::token') ?? null;
    } catch {
      return null;
    }
  };

  const fromSession = (token: string): AdminToken | null => {
    const manager = sessionManager();
    if (!manager) return null;
    let result: { isValid?: boolean; payload?: { userId?: unknown; sessionId?: unknown } | null };
    try {
      result = manager.validateAccessToken(token);
    } catch {
      return null;
    }
    const payload = result?.isValid ? result.payload : null;
    const userId = toUserId(payload?.userId);
    if (!payload?.sessionId || userId === null) return null;
    const sessionId = String(payload.sessionId);
    return { userId, sessionId, key: sessionKey(sessionId), expiresAt: null };
  };

  const fromLegacy = (token: string): AdminToken | null => {
    const service = legacyService();
    if (typeof service?.decodeJwtToken !== 'function') return null;
    const { payload, isValid } = service.decodeJwtToken(token);
    const userId = isValid ? toUserId(payload?.id) : null;
    if (userId === null) return null;
    const expiresAt = typeof payload.exp === 'number' ? payload.exp * 1000 : null;
    return { userId, sessionId: null, key: sha256(token), expiresAt };
  };

  const sessions = () => strapi.db.query('admin::session');

  return {
    // Null unless the string is a valid admin token for this Strapi version.
    decode(token: string): AdminToken | null {
      return fromSession(token) ?? fromLegacy(token);
    },

    // When Strapi ends the session, so the MFA row can end with it.
    async sessionExpiry(sessionId: string): Promise<number | null> {
      const row = await sessions().findOne({ where: { sessionId } });
      const end = row?.absoluteExpiresAt ?? row?.expiresAt;
      return end ? new Date(end).getTime() : null;
    },

    // The session a refresh replaced; Strapi links them through childId.
    async parentOf(sessionId: string): Promise<{ sessionId: string; userId: number | null } | null> {
      const row = await sessions().findOne({ where: { childId: sessionId } });
      return row ? { sessionId: String(row.sessionId), userId: toUserId(row.userId) } : null;
    },

    // The session behind the refresh cookie, for sign-outs that send no bearer token.
    async sessionFromRefreshToken(refreshToken: string): Promise<string | null> {
      const manager = sessionManager();
      if (!manager || typeof manager.validateRefreshToken !== 'function') return null;
      try {
        const result = await manager.validateRefreshToken(refreshToken);
        return result?.isValid && result.sessionId ? String(result.sessionId) : null;
      } catch {
        return null;
      }
    },

    accessTokenLifespanMs(): number {
      const seconds = Number(strapi.config.get('admin.auth.sessions.accessTokenLifespan', 1800));
      return (Number.isFinite(seconds) && seconds > 0 ? seconds : 1800) * 1000;
    },
  };
};
