# Changelog

## 1.0.0

First stable release for Strapi 4. Same code as `1.0.0-beta.0`, now tested from npm in a production Strapi 4.26 project on PostgreSQL, installed with yarn.

## 1.0.0-beta.0

First beta for Strapi 4 (JavaScript and TypeScript projects).

- Authenticator app (TOTP) setup with a QR code or a typed key.
- Ten single-use recovery codes, stored as hashes.
- Optional email codes, sent through any Strapi email provider.
- Policy: optional, required for everyone, or required for selected roles; optional re-verification after a number of days.
- Settings page with an admin users overview and per-user reset.
- Server-side enforcement: an admin token that has not passed the second step can only reach the sign-in endpoints.
- Lockout after repeated wrong codes, TOTP replay protection, encrypted secrets.
- Unique `jti` on admin tokens so same-second sign-ins never share a token.

Security review (OWASP Top 10 mapping in `docs/security.md`):

- Attempt counting and single-use codes are atomic (compare-and-swap on a `version` column), so parallel requests cannot bypass the lockout or reuse a code, also across several servers.
- At most 10 code requests a minute per admin.
- Replacing, adding or removing a method, or creating recovery codes, needs a code from the last 15 minutes (`POST /mfa/step-up`). Replacing the app signs out other sessions.
- Turning email codes off no longer leaves email-only admins with password-only access.
- The users list and resets also need `admin::users.read`; only super admins can reset super admins.
- `encryptionKey` is required in production.
- Safer `next` redirect on the MFA page, wrong codes logged with the client IP, no code in the email subject, MFA rows removed when an admin user is deleted.
