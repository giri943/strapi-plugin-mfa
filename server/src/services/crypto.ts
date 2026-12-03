import { createSecretBox, type SecretBox } from '../core/secret-box';
import type { Strapi } from '../types';

export default ({ strapi }: { strapi: Strapi }) => {
  let box: SecretBox | null = null;

  return {
    // Prefers the plugin key; falls back to the admin JWT secret so installs work out of the box.
    keySource(): 'encryptionKey' | 'adminJwtSecret' | null {
      if (strapi.config.get('plugin::mfa.encryptionKey')) return 'encryptionKey';
      if (strapi.config.get('admin.auth.secret')) return 'adminJwtSecret';
      return null;
    },

    box(): SecretBox {
      if (box) return box;
      const key = strapi.config.get('plugin::mfa.encryptionKey') || strapi.config.get('admin.auth.secret');
      if (!key) throw new Error('[mfa] No encryption key: set MFA_ENCRYPTION_KEY or ADMIN_JWT_SECRET');
      box = createSecretBox(key);
      return box;
    },
  };
};
