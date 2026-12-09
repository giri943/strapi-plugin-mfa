import { version } from '../../package.json';
import { PLUGIN_ID } from './constants';
import guard from './middlewares/guard';
import lifecycle from './middlewares/lifecycle';
import pages from './middlewares/pages';
import type { Strapi } from './types';

const PURGE_INTERVAL_MS = 60 * 60 * 1000;

export default async ({ strapi }: { strapi: Strapi }) => {
  await strapi.service('admin::permission').actionProvider.registerMany([
    { section: 'plugins', displayName: 'Read settings', uid: 'settings.read', pluginName: PLUGIN_ID },
    { section: 'plugins', displayName: 'Change settings', uid: 'settings.update', pluginName: PLUGIN_ID },
    { section: 'plugins', displayName: 'Reset a user', uid: 'users.reset', pluginName: PLUGIN_ID },
  ]);

  if (!strapi.config.get('plugin::mfa.enabled', true)) {
    strapi.log.warn('[mfa] Disabled by config: admin sign-in does not ask for a second step');
    return;
  }

  const plugin = strapi.plugin(PLUGIN_ID);
  const keySource = plugin.service('crypto').keySource();
  if (!keySource) throw new Error('[mfa] No encryption key: set MFA_ENCRYPTION_KEY or ADMIN_JWT_SECRET');
  // One leaked secret must not both forge tokens and decrypt MFA secrets in production.
  if (keySource === 'adminJwtSecret' && process.env.NODE_ENV === 'production') {
    throw new Error('[mfa] Set plugin config encryptionKey (MFA_ENCRYPTION_KEY) in production. See the README.');
  }
  if (keySource === 'adminJwtSecret') {
    strapi.log.warn(
      '[mfa] Encrypting authenticator secrets with ADMIN_JWT_SECRET. Set plugin config encryptionKey (MFA_ENCRYPTION_KEY) so rotating the JWT secret does not break existing setups.'
    );
  }

  // Bootstrap runs after Strapi's own middlewares, so security and CORS headers still apply.
  strapi.server.use(pages(strapi, version));
  strapi.server.use(guard(strapi));
  strapi.server.use(lifecycle(strapi));

  // Deleted admins leave no MFA rows behind for a future user with a reused id.
  strapi.db.lifecycles.subscribe({
    models: ['admin::user'],
    async afterDelete(event: { result?: { id?: number } }) {
      const userId = event.result?.id;
      if (!userId) return;
      await plugin.service('records').remove(userId);
      await plugin.service('sessions').removeForUser(userId);
      if ((await plugin.service('settings').get()).userIds.includes(userId)) {
        await plugin.service('settings').setUserRequired(userId, false);
      }
      plugin.service('state').clear();
    },
  });

  const purge = () =>
    plugin
      .service('sessions')
      .purgeExpired()
      .catch((error: Error) => strapi.log.error(`[mfa] Purging expired sessions failed: ${error.message}`));
  const timer = setInterval(purge, PURGE_INTERVAL_MS);
  timer.unref?.();
  plugin.purgeTimer = timer;
};
