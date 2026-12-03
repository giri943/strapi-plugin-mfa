import { version } from '../../package.json';
import { PLUGIN_ID } from './constants';
import guard from './middlewares/guard';
import pages from './middlewares/pages';
import type { Strapi } from './types';

const PURGE_INTERVAL_MS = 60 * 60 * 1000;

export default async ({ strapi }: { strapi: Strapi }) => {
  await strapi.admin.services.permission.actionProvider.registerMany([
    { section: 'plugins', displayName: 'Read settings', uid: 'settings.read', pluginName: PLUGIN_ID },
    { section: 'plugins', displayName: 'Change settings', uid: 'settings.update', pluginName: PLUGIN_ID },
    { section: 'plugins', displayName: 'Reset a user', uid: 'users.reset', pluginName: PLUGIN_ID },
  ]);

  if (!strapi.config.get('plugin.mfa.enabled', true)) {
    strapi.log.warn('[mfa] Disabled by config: admin sign-in does not ask for a second step');
    return;
  }

  const plugin = strapi.plugin(PLUGIN_ID);
  const keySource = plugin.service('crypto').keySource();
  if (!keySource) throw new Error('[mfa] No encryption key: set MFA_ENCRYPTION_KEY or ADMIN_JWT_SECRET');
  if (keySource === 'adminJwtSecret') {
    strapi.log.warn(
      '[mfa] Encrypting authenticator secrets with ADMIN_JWT_SECRET. Set plugin config encryptionKey (MFA_ENCRYPTION_KEY) so rotating the JWT secret does not break existing setups.'
    );
  }

  // Bootstrap runs after Strapi's own middlewares, so security and CORS headers still apply.
  strapi.server.use(pages(strapi, version));
  strapi.server.use(guard(strapi));

  const purge = () =>
    plugin
      .service('sessions')
      .purgeExpired()
      .catch((error: Error) => strapi.log.error(`[mfa] Purging expired sessions failed: ${error.message}`));
  const timer = setInterval(purge, PURGE_INTERVAL_MS);
  timer.unref?.();
  plugin.purgeTimer = timer;
};
