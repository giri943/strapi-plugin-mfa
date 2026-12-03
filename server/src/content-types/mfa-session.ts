// One row per admin token that passed MFA, keyed by the token's SHA-256.
export default {
  schema: {
    kind: 'collectionType',
    collectionName: 'mfa_sessions',
    info: { singularName: 'mfa-session', pluralName: 'mfa-sessions', displayName: 'MFA session' },
    options: { draftAndPublish: false },
    pluginOptions: {
      'content-manager': { visible: false },
      'content-type-builder': { visible: false },
    },
    attributes: {
      tokenHash: { type: 'string', required: true, unique: true },
      userId: { type: 'integer', required: true },
      method: { type: 'string' },
      verifiedAt: { type: 'datetime', required: true },
      expiresAt: { type: 'datetime', required: true },
    },
  },
};
