import { PLUGIN_ID } from '../constants';
import type { Enforcement, Settings, Strapi } from '../types';

// Off until a super admin turns it on, so installing changes nothing.
export const DEFAULT_SETTINGS: Settings = {
  active: false,
  enforcement: 'users',
  roleIds: [],
  userIds: [],
  allowSelfEnroll: false,
  allowEmail: false,
  reverifyAfterDays: 0,
};

const ENFORCEMENTS: Enforcement[] = ['users', 'all', 'roles'];
const isIdList = (value: unknown): value is number[] =>
  Array.isArray(value) && value.every((id) => Number.isInteger(id) && id > 0);

export type SettingsCheck = { ok: true; value: Settings } | { ok: false; message: string };

// Settings saved by 2.0 had no master switch; they keep working exactly as before.
export function upgradeStored(stored: unknown): unknown {
  if (!stored || typeof stored !== 'object' || Array.isArray(stored) || 'active' in stored) return stored;
  const legacy = stored as Record<string, unknown>;
  return {
    ...legacy,
    active: true,
    allowSelfEnroll: true,
    enforcement: legacy.enforcement === 'optional' ? 'users' : legacy.enforcement,
  };
}

export function validateSettings(input: unknown, current: Settings = DEFAULT_SETTINGS): SettingsCheck {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, message: 'Settings must be an object' };
  }
  const patch = { ...(input as Record<string, unknown>) };
  // Accepted from 2.0 clients: "optional" is now "selected users".
  if (patch.enforcement === 'optional') patch.enforcement = 'users';
  const next = { ...current, ...(patch as Partial<Settings>) };

  if (typeof next.active !== 'boolean') {
    return { ok: false, message: 'active must be true or false' };
  }
  if (!ENFORCEMENTS.includes(next.enforcement)) {
    return { ok: false, message: `enforcement must be one of ${ENFORCEMENTS.join(', ')}` };
  }
  if (!isIdList(next.roleIds)) {
    return { ok: false, message: 'roleIds must be a list of role ids' };
  }
  if (!isIdList(next.userIds)) {
    return { ok: false, message: 'userIds must be a list of user ids' };
  }
  if (next.enforcement === 'roles' && next.roleIds.length === 0) {
    return { ok: false, message: 'Pick at least one role, or require MFA for everyone' };
  }
  if (typeof next.allowSelfEnroll !== 'boolean') {
    return { ok: false, message: 'allowSelfEnroll must be true or false' };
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
      active: next.active,
      enforcement: next.enforcement,
      roleIds: [...new Set(next.roleIds)],
      userIds: [...new Set(next.userIds)],
      allowSelfEnroll: next.allowSelfEnroll,
      allowEmail: next.allowEmail,
      reverifyAfterDays: next.reverifyAfterDays,
    },
  };
}

export default ({ strapi }: { strapi: Strapi }) => {
  const store = () => strapi.store({ type: 'plugin', name: PLUGIN_ID, key: 'settings' });
  let cached: Settings | null = null;
  let cachedUntil = 0;
  // Serialises read-modify-write updates in this process.
  let writing: Promise<unknown> = Promise.resolve();

  // Short-lived so other instances pick up changes within the cache window.
  const ttlMs = () => strapi.config.get('plugin::mfa.cacheSeconds', 15) * 1000;

  const readFresh = async (): Promise<Settings> => {
    const check = validateSettings(upgradeStored(await store().get()) ?? {}, DEFAULT_SETTINGS);
    return check.ok ? check.value : DEFAULT_SETTINGS;
  };

  const write = async (value: Settings) => {
    await store().set({ value });
    cached = value;
    cachedUntil = Date.now() + ttlMs();
  };

  const serial = <T>(task: () => Promise<T>): Promise<T> => {
    const run = writing.then(task, task);
    writing = run.catch(() => undefined);
    return run;
  };

  return {
    async get(): Promise<Settings> {
      if (cached && Date.now() < cachedUntil) return cached;
      cached = await readFresh();
      cachedUntil = Date.now() + ttlMs();
      return cached;
    },

    // Policy form; the per-user list only changes through setUserRequired.
    set(input: unknown): Promise<SettingsCheck> {
      return serial(async () => {
        const current = await readFresh();
        const patch = input && typeof input === 'object' && !Array.isArray(input) ? { ...input, userIds: current.userIds } : input;
        const check = validateSettings(patch, current);
        if (check.ok) await write(check.value);
        return check;
      });
    },

    setUserRequired(userId: number, required: boolean): Promise<Settings> {
      return serial(async () => {
        const current = await readFresh();
        const others = current.userIds.filter((id) => id !== userId);
        const value = { ...current, userIds: required ? [...others, userId] : others };
        await write(value);
        return value;
      });
    },

    clearCache() {
      cached = null;
    },
  };
};
