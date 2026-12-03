// Strapi's v4 types are loose and differ from v5; the plugin types only what it touches.
/* eslint-disable @typescript-eslint/no-explicit-any */
export type Strapi = any;
export type KoaContext = any;
export type Next = () => Promise<unknown>;

export type Enforcement = 'optional' | 'all' | 'roles';

export type Settings = {
  enforcement: Enforcement;
  roleIds: number[];
  allowEmail: boolean;
  reverifyAfterDays: number;
};

export type PluginConfig = {
  enabled: boolean;
  encryptionKey: string;
  issuer: string;
  maxAttempts: number;
  lockMinutes: number;
  emailCodeTtlMinutes: number;
  emailResendSeconds: number;
  cacheSeconds: number;
};

export type Method = 'totp' | 'email' | 'recovery';

export type AdminUser = {
  id: number;
  email: string;
  firstname?: string | null;
  lastname?: string | null;
  isActive?: boolean;
  roles?: Array<{ id: number; code: string; name?: string }>;
};

export type MfaRecord = {
  id: number;
  userId: number;
  totpSecret: string | null;
  totpConfirmedAt: string | null;
  totpLastStep: number | null;
  pendingTotpSecret: string | null;
  pendingTotpCreatedAt: string | null;
  emailEnabled: boolean | null;
  recoveryCodes: Array<{ hash: string; usedAt: string | null }> | null;
  recoveryCodesGeneratedAt: string | null;
  failedAttempts: number | null;
  lockedUntil: string | null;
  emailCodeHash: string | null;
  emailCodeExpiresAt: string | null;
  emailCodeSentAt: string | null;
  emailCodeAttempts: number | null;
  lastVerifiedAt: string | null;
  version: number | null;
};

export type SessionState =
  | { state: 'verified'; exempt: boolean }
  | { state: 'challenge'; methods: Method[] }
  | { state: 'enroll'; methods: Array<'totp' | 'email'> };
