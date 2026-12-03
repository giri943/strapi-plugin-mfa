// Sign-ins that passed MFA. A sign-in is pending MFA unless its key is stored here.
import { SESSION_UID } from '../constants';
import type { Method, Strapi } from '../types';
import { sessionKey, type AdminToken } from './auth';

const DEFAULT_TTL_MS = 30 * 24 * 60 * 60 * 1000;
// Grace for clock skew between servers when trimming a replaced session.
const SKEW_MS = 60 * 1000;

export type SessionRow = {
  id: number;
  // Kept as tokenHash so Strapi 4 databases migrate without schema changes.
  tokenHash: string;
  userId: number;
  method: Method | null;
  verifiedAt: string;
  expiresAt: string;
};

export default ({ strapi }: { strapi: Strapi }) => {
  const query = () => strapi.db.query(SESSION_UID);
  const auth = () => strapi.plugin('mfa').service('auth');
  const decode = (token: string): AdminToken | null => auth().decode(token);

  const findByKey = async (key: string): Promise<SessionRow | null> => {
    const row = await query().findOne({ where: { tokenHash: key } });
    if (!row) return null;
    if (new Date(row.expiresAt).getTime() <= Date.now()) {
      await query().delete({ where: { id: row.id } });
      return null;
    }
    return row;
  };

  // The sign-in's own end bounds the row; unknown ends fall back to 30 days.
  const expiryOf = async (token: AdminToken): Promise<Date> => {
    const end = token.sessionId ? await auth().sessionExpiry(token.sessionId) : token.expiresAt;
    return new Date(end && end > Date.now() ? end : Date.now() + DEFAULT_TTL_MS);
  };

  const upsert = async (key: string, data: Omit<SessionRow, 'id' | 'tokenHash'>) => {
    const existing = await query().findOne({ where: { tokenHash: key } });
    if (existing) return query().update({ where: { id: existing.id }, data });
    return query().create({ data: { ...data, tokenHash: key } });
  };

  return {
    async find(token: string): Promise<SessionRow | null> {
      const decoded = decode(token);
      return decoded ? findByKey(decoded.key) : null;
    },

    async markVerified(token: string, userId: number, method: Method, verifiedAt = new Date()) {
      const decoded = decode(token);
      if (!decoded || decoded.userId !== userId) throw new Error('[mfa] Cannot verify an invalid admin token');
      return upsert(decoded.key, {
        userId,
        method,
        verifiedAt: verifiedAt.toISOString(),
        expiresAt: (await expiryOf(decoded)).toISOString(),
      });
    },

    // Strapi 5.0–5.23: a renewed token keeps the original verification time.
    async carryOver(oldToken: string, newToken: string): Promise<boolean> {
      const previous = await this.find(oldToken);
      const next = decode(newToken);
      if (!previous || !next || next.userId !== previous.userId) return false;
      await this.markVerified(newToken, previous.userId, previous.method ?? 'totp', new Date(previous.verifiedAt));
      return true;
    },

    // Strapi 5.24+: a refresh creates a child session, which inherits a verified parent.
    async carryOverSession(newToken: string): Promise<boolean> {
      const next = decode(newToken);
      if (!next?.sessionId) return false;
      const parent = await auth().parentOf(next.sessionId);
      if (!parent || parent.userId !== next.userId) return false;
      const previous = await findByKey(sessionKey(parent.sessionId));
      if (!previous || previous.userId !== next.userId) return false;

      await upsert(next.key, {
        userId: next.userId,
        method: previous.method ?? 'totp',
        verifiedAt: previous.verifiedAt,
        expiresAt: (await expiryOf(next)).toISOString(),
      });
      // The parent's access tokens stay valid until they expire, so keep its row until then.
      const until = Date.now() + auth().accessTokenLifespanMs() + SKEW_MS;
      if (new Date(previous.expiresAt).getTime() > until) {
        await query().update({ where: { id: previous.id }, data: { expiresAt: new Date(until).toISOString() } });
      }
      return true;
    },

    async remove(token: string) {
      const decoded = decode(token);
      if (decoded) await query().delete({ where: { tokenHash: decoded.key } });
    },

    async removeSession(sessionId: string) {
      await query().delete({ where: { tokenHash: sessionKey(sessionId) } });
    },

    // Signs the user out of verified sign-ins, optionally keeping the one in use.
    async removeForUser(userId: number, exceptToken?: string) {
      const keep = exceptToken ? decode(exceptToken)?.key : undefined;
      const where = keep ? { userId, tokenHash: { $ne: keep } } : { userId };
      await query().deleteMany({ where });
    },

    async purgeExpired() {
      return query().deleteMany({ where: { expiresAt: { $lte: new Date().toISOString() } } });
    },
  };
};
