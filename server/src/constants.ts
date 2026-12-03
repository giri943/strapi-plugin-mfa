export const PLUGIN_ID = 'mfa';
export const USER_UID = 'plugin::mfa.mfa-user';
export const SESSION_UID = 'plugin::mfa.mfa-session';
export const SUPER_ADMIN_CODE = 'strapi-super-admin';

export const ACTIONS = {
  settingsRead: 'plugin::mfa.settings.read',
  settingsUpdate: 'plugin::mfa.settings.update',
  usersReset: 'plugin::mfa.users.reset',
} as const;
