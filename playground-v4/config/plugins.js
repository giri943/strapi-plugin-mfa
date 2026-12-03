module.exports = ({ env }) => ({
  mfa: {
    enabled: true,
    config: {
      enabled: env.bool('MFA_ENABLED', true),
      encryptionKey: env('MFA_ENCRYPTION_KEY'),
      issuer: env('MFA_ISSUER', 'MFA Playground'),
    },
  },
  // EMAIL_PROVIDER=ses uses Amazon SES; otherwise SMTP, defaulting to the local mail catcher.
  email: {
    config:
      env('EMAIL_PROVIDER') === 'ses'
        ? {
            provider: 'amazon-ses',
            providerOptions: {
              region: env('AWS_REGION', 'ap-south-1'),
              credentials: { accessKeyId: env('AWS_ACCESS_KEY_ID'), secretAccessKey: env('AWS_ACCESS_SECRET') },
              // IPv6-only networks need the dual-stack endpoint (email.<region>.api.aws).
              useDualstackEndpoint: env.bool('SES_DUALSTACK', false),
            },
            settings: {
              defaultFrom: env('EMAIL_DEFAULT_FROM'),
              defaultReplyTo: env('EMAIL_DEFAULT_FROM'),
            },
          }
        : {
            provider: 'nodemailer',
            providerOptions: {
              host: env('SMTP_HOST', '127.0.0.1'),
              port: env.int('SMTP_PORT', 2525),
              secure: env.bool('SMTP_SECURE', false),
              // Only the local mail catcher skips TLS; real servers keep STARTTLS.
              ignoreTLS: env.bool('SMTP_IGNORE_TLS', env('SMTP_HOST', '127.0.0.1') === '127.0.0.1'),
              ...(env('SMTP_USERNAME') ? { auth: { user: env('SMTP_USERNAME'), pass: env('SMTP_PASSWORD') } } : {}),
            },
            settings: {
              defaultFrom: env('EMAIL_FROM_ADDRESS', 'mfa-playground@example.com'),
              defaultReplyTo: env('EMAIL_FROM_ADDRESS', 'mfa-playground@example.com'),
            },
          },
  },
});
