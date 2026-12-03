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

    async upsert(userId: number, data: Partial<MfaRecord>): Promise<MfaRecord> {
      const existing = await this.find(userId);
      if (existing) return query().update({ where: { id: existing.id }, data });
      return query().create({ data: { failedAttempts: 0, emailCodeAttempts: 0, ...data, userId } });
    },

    async remove(userId: number) {
      await query().deleteMany({ where: { userId } });
    },
  };
};
