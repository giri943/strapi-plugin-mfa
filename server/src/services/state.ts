import { decideState } from '../core/decide';
import type { AdminUser, SessionState, Strapi } from '../types';

type Cached = { value: SessionState; until: number };

export default ({ strapi }: { strapi: Strapi }) => {
  const cache = new Map<string, Cached>();
  const ttlMs = () => strapi.config.get('plugin::mfa.cacheSeconds', 15) * 1000;
  const plugin = () => strapi.plugin('mfa');

  // Per sign-in: the token before Strapi 5.24, the session from 5.24.
  const keyOf = (token: string): string | null => plugin().service('auth').decode(token)?.key ?? null;

  const loadUser = async (userId: number): Promise<AdminUser | null> =>
    strapi.db.query('admin::user').findOne({ where: { id: userId }, populate: ['roles'] });

  return {
    async resolve(token: string, userId: number, knownUser?: AdminUser): Promise<SessionState> {
      const key = keyOf(token);
      const hit = key ? cache.get(key) : undefined;
      if (hit && hit.until > Date.now()) return hit.value;

      const [session, record, settings] = await Promise.all([
        plugin().service('sessions').find(token),
        plugin().service('records').find(userId),
        plugin().service('settings').get(),
      ]);

      const user = knownUser?.roles ? knownUser : await loadUser(userId);
      const value = decideState({ session, record, settings, user: user ?? { id: userId, roles: [] } });

      if (cache.size > 5000) cache.clear();
      if (key) cache.set(key, { value, until: Date.now() + ttlMs() });
      return value;
    },

    invalidate(token: string) {
      const key = keyOf(token);
      if (key) cache.delete(key);
    },

    clear() {
      cache.clear();
    },
  };
};
