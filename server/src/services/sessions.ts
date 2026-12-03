// Verified admin tokens. A token is pending MFA unless its hash is stored here.
import { SESSION_UID } from '../constants';
import { sha256 } from '../core/secret-box';
import type { Method, Strapi } from '../types';

const DEFAULT_TTL_MS = 30 * 24 * 60 * 60 * 1000;

export type SessionRow = {
  id: number;
  tokenHash: string;
  userId: number;
  method: Method | null;
  verifiedAt: string;
  expiresAt: string;
};

export const hashToken = (token: string) => sha256(token);

export default ({ strapi }: { strapi: Strapi }) => {
  const query = () => strapi.db.query(SESSION_UID);

  // The JWT's own expiry bounds the row; tokens without one fall back to 30 days.
  const expiryOf = (token: string): Date => {
    const { payload, isValid } = strapi.service('admin::token').decodeJwtToken(token);
    const exp = isValid && payload && typeof payload.exp === 'number' ? payload.exp * 1000 : 0;
    return new Date(exp > Date.now() ? exp : Date.now() + DEFAULT_TTL_MS);
  };

  return {
    async find(token: string): Promise<SessionRow | null> {
      const row = await query().findOne({ where: { tokenHash: hashToken(token) } });
      if (!row) return null;
      if (new Date(row.expiresAt).getTime() <= Date.now()) {
        await query().delete({ where: { id: row.id } });
        return null;
      }
      return row;
    },

    async markVerified(token: string, userId: number, method: Method, verifiedAt = new Date()) {
      const tokenHash = hashToken(token);
      const data = {
        tokenHash,
        userId,
        method,
        verifiedAt: verifiedAt.toISOString(),
        expiresAt: expiryOf(token).toISOString(),
      };
      const existing = await query().findOne({ where: { tokenHash } });
      if (existing) return query().update({ where: { id: existing.id }, data });
      return query().create({ data });
    },

    // A renewed token keeps the original verification time, so re-verify windows still apply.
    async carryOver(oldToken: string, newToken: string): Promise<boolean> {
      const previous = await this.find(oldToken);
      if (!previous) return false;
      await this.markVerified(newToken, previous.userId, previous.method ?? 'totp', new Date(previous.verifiedAt));
      return true;
    },

    async remove(token: string) {
      await query().delete({ where: { tokenHash: hashToken(token) } });
    },

    // Signs the user out of verified tokens, optionally keeping the one in use.
    async removeForUser(userId: number, exceptToken?: string) {
      const where = exceptToken ? { userId, tokenHash: { $ne: hashToken(exceptToken) } } : { userId };
      await query().deleteMany({ where });
    },

    async purgeExpired() {
      return query().deleteMany({ where: { expiresAt: { $lte: new Date().toISOString() } } });
    },
  };
};
