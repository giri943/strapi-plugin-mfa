# Changelog

## 2.1.0

Same code as `2.1.0-beta.0`, now tested from npm in a real project.

## 2.1.0-beta.0

- **Off until a super admin turns it on.** A new master switch, off for new installs: admins sign in with only a password, the admin API is not checked, the sign-in screen is not covered, and setup is refused. Only a super admin can switch it on or off.
- **Required, admin by admin.** A **Required** switch on each row of the users list. It saves straight away and applies from the admin's next click; anyone not set up is walked through setup first. Switching someone off keeps their setup for later.
- Policy is now *admins switched on in the list*, *Everyone*, or *Admins with selected roles* plus the list. The old *Optional* policy becomes the list plus the new **Others may turn it on for themselves** option (off by default).
- Changing the policy, a per-user switch or a reset now needs the acting admin's own code from the last 15 minutes, asked for in a dialog on the settings page. Only a super admin can switch off or reset a super admin. Every change is logged with the acting admin.
- Upgrades keep working as before: a policy saved by 2.0 or 1.x is switched on, with self-setup allowed.
- New endpoint `PUT /mfa/users/:id/required`.

## 2.0.1

- README: yarn commands next to the npm ones. No code changes.

## 2.0.0

First stable release for Strapi 5. Same as `2.0.0-beta.0`, plus:

- The admin dashboard no longer shows for a split second after the password step when the sign-in still needs a code. The admin stays covered, in the MFA page's colours, until the plugin knows whether a code is needed.
- README demo recorded on Strapi 5.

## 2.0.0-beta.0

First beta for Strapi 5, from 5.0.0 to the latest release, in JavaScript and TypeScript projects. Strapi 4 stays on 1.x (`npm install strapi-plugin-mfa@1`, `v4` branch).

- Works with both Strapi 5 sign-in models, detected automatically:
  - 5.24 and later (sessions with short access tokens): the second step belongs to Strapi's admin session. It moves to the refreshed session only when Strapi's own session table links them, and the replaced session keeps it only for the access-token lifetime.
  - 5.0 to 5.23 (one token per sign-in): same behaviour as 1.x, including the unique `jti` on admin tokens. A renewed token keeps its sign-in's `jti`, because the Strapi 5 admin renews the token whenever it changes and would otherwise renew without end.
- Sign-out clears the second step also when the admin signs out with only the refresh cookie.
- The MFA page finds the admin token wherever the Strapi release keeps it (localStorage, sessionStorage or the `jwtToken` cookie, including a custom `admin.auth.cookie.name`), and refreshes an expired access token instead of sending the admin back to the login page.
- The admin redirects to the MFA page as soon as any admin request is refused with `MFA_REQUIRED`.
- Settings page rebuilt on Design System 2, using only components available since Strapi 5.0.0. `@strapi/design-system` and `@strapi/icons` are optional peer dependencies, so the plugin always uses the copy your Strapi version ships.
- Same database tables and columns as 1.x.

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
