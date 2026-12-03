# Security notes

This document explains what the plugin protects against, how it stores secrets, and where its limits are.

## What it protects against

A stolen or guessed admin password on its own no longer opens the admin panel or the admin API. The attacker also needs the admin's authenticator app, an unused recovery code or, if you enabled email codes, access to their mailbox.

It does **not** protect against malware on the admin's computer, a stolen token from a session that has already passed MFA, or someone with access to the server, its database or its environment variables.

## How enforcement works

- Every request with a valid admin JWT goes through a middleware that runs after Strapi's own security, CORS and body middlewares.
- A token counts as verified only if the SHA-256 of the token is stored in `mfa_sessions` for the same user and has not expired. Tokens themselves are never stored.
- Until the token is verified, the only calls it can make are the ones the admin needs to boot and show the MFA page, the MFA endpoints themselves, token renewal and sign-out. Everything else returns `403` with `details.code = "MFA_REQUIRED"`. A `403` is used deliberately: Strapi 4's admin signs the user out on `401`.
- The allow-list matches method and exact path. Anything not on it is checked, so unknown routes fail closed. If the state lookup fails (for example the database is down), the request fails rather than passing.
- `POST /admin/renew-token` copies the verified state to the new token, keeping the original verification time so the *ask again after* setting still applies. Renewing a pending token gives a pending token.
- `POST /admin/logout` deletes the verified state of that token.
- Strapi 4 signs admin tokens with `{ id }` and a timestamp in whole seconds, so two sign-ins by the same user in the same second would produce identical tokens. The plugin wraps the admin token service to add a random `jti` to every token so a fresh sign-in can never match an already-verified token. If you set your own `jwtid` in `admin.auth.options`, the plugin leaves token creation alone; avoid doing that.

## Factors

| Factor | How it is checked | How it is stored |
| --- | --- | --- |
| Authenticator app | RFC 6238, SHA-1, 6 digits, 30-second steps, one step of drift either side. A step at or before the last accepted step is refused, so a code cannot be replayed. | AES-256-GCM with a random 96-bit IV. The key is derived with HKDF-SHA256 from `encryptionKey` (or `ADMIN_JWT_SECRET` as a fallback). |
| Recovery codes | Ten codes of 10 characters from a 31-character alphabet (about 49 bits each). Case, spaces and dashes are ignored. Each works once. | SHA-256 hashes only. The plain codes are shown once and never stored. |
| Email codes | Six random digits, valid for 10 minutes, single use, at most one send per 60 seconds. | SHA-256 of user id and code. |

All comparisons use constant-time equality.

## Brute force

Wrong codes are counted per user across every method. After `maxAttempts` (default 5) the account is locked for `lockMinutes` (default 15); during the lockout even a correct code is refused. Strapi's own login rate limit still applies to the password step.

## Enrolment

Setting up, replacing or turning off a method needs a token that has already passed MFA, or one belonging to a user who has nothing set up yet. A token that still owes a code can never add a new authenticator, so a stolen password cannot be used to enrol the attacker's phone.

An unfinished setup expires after 15 minutes. Turning off the last method is refused when the policy requires MFA for that user.

## The MFA pages

`/admin/mfa` and `/admin/mfa/account` are plain HTML and JavaScript served by the plugin, independent of the admin panel's React version. They send a strict Content-Security-Policy (`default-src 'none'`, scripts and styles from the same origin only, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. The `next` redirect only accepts paths inside the admin.

## Logging

Successful verifications, setups, removals, recovery-code use, lockouts, settings changes and admin resets are logged with the admin user id. Codes, secrets and tokens are never logged.

## Known limits

- With several Strapi instances, settings and verification state are cached for `cacheSeconds` (default 15). A reset or sign-out can take that long to reach the other instances.
- Email is a weaker second factor than an app. Leave it off unless your admins need it.
- If `encryptionKey` is not set, rotating `ADMIN_JWT_SECRET` makes stored authenticator secrets unreadable. Users can still sign in with recovery codes, and an admin can reset them.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on [giri943/strapi-plugin-mfa](https://github.com/giri943/strapi-plugin-mfa/security), not a public issue.
