import { PLUGIN_ID } from '../constants';
import type { Enforcement, Settings, Strapi } from '../types';

export const DEFAULT_SETTINGS: Settings = {
  enforcement: 'optional',
  roleIds: [],
  allowEmail: false,
  reverifyAfterDays: 0,
};

const ENFORCEMENTS: Enforcement[] = ['optional', 'all', 'roles'];

export type SettingsCheck = { ok: true; value: Settings } | { ok: false; message: string };

export function validateSettings(input: unknown, current: Settings = DEFAULT_SETTINGS): SettingsCheck {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, message: 'Settings must be an object' };
  }
  const next = { ...current, ...(input as Partial<Settings>) };

  if (!ENFORCEMENTS.includes(next.enforcement)) {
    return { ok: false, message: `enforcement must be one of ${ENFORCEMENTS.join(', ')}` };
  }
  if (!Array.isArray(next.roleIds) || !next.roleIds.every((id) => Number.isInteger(id) && id > 0)) {
    return { ok: false, message: 'roleIds must be a list of role ids' };
  }
  if (next.enforcement === 'roles' && next.roleIds.length === 0) {
    return { ok: false, message: 'Pick at least one role, or require MFA for everyone' };
  }
  if (typeof next.allowEmail !== 'boolean') {
    return { ok: false, message: 'allowEmail must be true or false' };
  }
  if (
    !Number.isInteger(next.reverifyAfterDays) ||
    next.reverifyAfterDays < 0 ||
    next.reverifyAfterDays > 365
  ) {
    return { ok: false, message: 'reverifyAfterDays must be a whole number from 0 to 365' };
  }

  return {
    ok: true,
    value: {
      enforcement: next.enforcement,
      roleIds: [...new Set(next.roleIds)],
      allowEmail: next.allowEmail,
      reverifyAfterDays: next.reverifyAfterDays,
    },
  };
}

export default ({ strapi }: { strapi: Strapi }) => {
  const store = () => strapi.store({ type: 'plugin', name: PLUGIN_ID, key: 'settings' });
  let cached: Settings | null = null;
  let cachedUntil = 0;

  // Short-lived so other instances pick up changes within the cache window.
  const ttlMs = () => strapi.config.get('plugin::mfa.cacheSeconds', 15) * 1000;

  return {
    async get(): Promise<Settings> {
      if (cached && Date.now() < cachedUntil) return cached;
      const stored = await store().get();
      const check = validateSettings(stored ?? {}, DEFAULT_SETTINGS);
      cached = check.ok ? check.value : DEFAULT_SETTINGS;
      cachedUntil = Date.now() + ttlMs();
      return cached;
    },

    async set(input: unknown): Promise<SettingsCheck> {
      const check = validateSettings(input, await this.get());
      if (!check.ok) return check;
      await store().set({ value: check.value });
      cached = check.value;
      cachedUntil = Date.now() + ttlMs();
      return check;
    },

    clearCache() {
      cached = null;
    },
  };
};
