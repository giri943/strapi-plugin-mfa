// One row per admin user who has started or finished MFA setup.
export default {
  schema: {
    kind: 'collectionType',
    collectionName: 'mfa_users',
    info: { singularName: 'mfa-user', pluralName: 'mfa-users', displayName: 'MFA user' },
    options: { draftAndPublish: false },
    pluginOptions: {
      'content-manager': { visible: false },
      'content-type-builder': { visible: false },
    },
    attributes: {
      userId: { type: 'integer', required: true, unique: true },
      totpSecret: { type: 'text', private: true },
      totpConfirmedAt: { type: 'datetime' },
      totpLastStep: { type: 'integer' },
      pendingTotpSecret: { type: 'text', private: true },
      pendingTotpCreatedAt: { type: 'datetime' },
      emailEnabled: { type: 'boolean', default: false },
      recoveryCodes: { type: 'json', private: true },
      recoveryCodesGeneratedAt: { type: 'datetime' },
      failedAttempts: { type: 'integer', default: 0 },
      lockedUntil: { type: 'datetime' },
      emailCodeHash: { type: 'string', private: true },
      emailCodeExpiresAt: { type: 'datetime' },
      emailCodeSentAt: { type: 'datetime' },
      emailCodeAttempts: { type: 'integer', default: 0 },
      lastVerifiedAt: { type: 'datetime' },
      // Bumped on every write; guarded updates use it to stay atomic.
      version: { type: 'integer', default: 0 },
    },
  },
};
