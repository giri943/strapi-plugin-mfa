import type { PluginConfig } from '../types';

const positive = (value: unknown, name: string) => {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    throw new Error(`[mfa] config.${name} must be a positive number`);
  }
};

export default {
  default: {
    enabled: true,
    encryptionKey: '',
    issuer: 'Strapi',
    maxAttempts: 5,
    lockMinutes: 15,
    emailCodeTtlMinutes: 10,
    emailResendSeconds: 60,
    cacheSeconds: 15,
  } satisfies PluginConfig,

  validator(config: PluginConfig) {
    if (typeof config.enabled !== 'boolean') throw new Error('[mfa] config.enabled must be a boolean');
    if (config.encryptionKey != null && typeof config.encryptionKey !== 'string') {
      throw new Error('[mfa] config.encryptionKey must be a string');
    }
    if (config.encryptionKey && config.encryptionKey.length < 32) {
      throw new Error('[mfa] config.encryptionKey must be at least 32 characters');
    }
    if (typeof config.issuer !== 'string' || !config.issuer.trim()) {
      throw new Error('[mfa] config.issuer must be a non-empty string');
    }
    for (const key of [
      'maxAttempts',
      'lockMinutes',
      'emailCodeTtlMinutes',
      'emailResendSeconds',
      'cacheSeconds',
    ] as const) {
      positive(config[key], key);
    }
  },
};
