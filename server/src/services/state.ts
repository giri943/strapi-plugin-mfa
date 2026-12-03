import { decideState } from '../core/decide';
import type { AdminUser, SessionState, Strapi } from '../types';
import { hashToken } from './sessions';

type Cached = { value: SessionState; until: number };

export default ({ strapi }: { strapi: Strapi }) => {
  const cache = new Map<string, Cached>();
  const ttlMs = () => strapi.config.get('plugin.mfa.cacheSeconds', 15) * 1000;
  const plugin = () => strapi.plugin('mfa');

  const loadUser = async (userId: number): Promise<AdminUser | null> =>
    strapi.db.query('admin::user').findOne({ where: { id: userId }, populate: ['roles'] });

  return {
    async resolve(token: string, userId: number, knownUser?: AdminUser): Promise<SessionState> {
      const key = hashToken(token);
      const hit = cache.get(key);
      if (hit && hit.until > Date.now()) return hit.value;

      const [session, record, settings] = await Promise.all([
        plugin().service('sessions').find(token),
        plugin().service('records').find(userId),
        plugin().service('settings').get(),
      ]);

      const user = knownUser?.roles ? knownUser : await loadUser(userId);
      const value = decideState({ session, record, settings, user: user ?? { id: userId, roles: [] } });

      if (cache.size > 5000) cache.clear();
      cache.set(key, { value, until: Date.now() + ttlMs() });
      return value;
    },

    invalidate(token: string) {
      cache.delete(hashToken(token));
    },

    clear() {
      cache.clear();
    },
  };
};
