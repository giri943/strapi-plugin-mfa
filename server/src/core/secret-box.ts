// AES-256-GCM encryption for TOTP secrets at rest.
import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from 'node:crypto';

const VERSION = 'v1';

export type SecretBox = {
  encrypt(plain: string): string;
  decrypt(sealed: string): string;
};

export function createSecretBox(keyMaterial: string): SecretBox {
  if (!keyMaterial) throw new Error('An encryption key is required');

  const key = Buffer.from(
    hkdfSync('sha256', keyMaterial, 'strapi-plugin-mfa', 'totp-secret', 32)
  );

  return {
    encrypt(plain) {
      const iv = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', key, iv);
      const body = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
      const tag = cipher.getAuthTag();
      return [VERSION, iv, tag, body].map((part) => (typeof part === 'string' ? part : part.toString('base64url'))).join(':');
    },

    decrypt(sealed) {
      const [version, iv, tag, body] = String(sealed).split(':');
      if (version !== VERSION || !iv || !tag || body === undefined) {
        throw new Error('Unrecognised encrypted value');
      }
      const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64url'));
      decipher.setAuthTag(Buffer.from(tag, 'base64url'));
      return Buffer.concat([decipher.update(Buffer.from(body, 'base64url')), decipher.final()]).toString('utf8');
    },
  };
}

export function sha256(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}
