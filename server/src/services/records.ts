import { USER_UID } from '../constants';
import type { MfaRecord, Strapi } from '../types';

export default ({ strapi }: { strapi: Strapi }) => {
  const query = () => strapi.db.query(USER_UID);

  return {
    async find(userId: number): Promise<MfaRecord | null> {
      return query().findOne({ where: { userId } });
    },

    async findMany(userIds: number[]): Promise<MfaRecord[]> {
      if (userIds.length === 0) return [];
      return query().findMany({ where: { userId: { $in: userIds } } });
    },

    // Writes only if nobody changed the row since it was read; false means a concurrent write won.
    async save(userId: number, read: MfaRecord | null, data: Partial<MfaRecord>): Promise<boolean> {
      if (!read) {
        try {
          await query().create({ data: { failedAttempts: 0, emailCodeAttempts: 0, ...data, userId, version: 1 } });
          return true;
        } catch {
          // The unique userId index rejects a second concurrent create.
          return false;
        }
      }
      const version = read.version ?? null;
      const { count } = await query().updateMany({
        where: { id: read.id, version: version === null ? { $null: true } : version },
        data: { ...data, version: (version ?? 0) + 1 },
      });
      return count === 1;
    },

    async remove(userId: number) {
      await query().deleteMany({ where: { userId } });
    },
  };
};
