# Security notes

This document explains what the plugin protects against, how it stores secrets, and where its limits are.

## What it protects against

A stolen or guessed admin password on its own no longer opens the admin panel or the admin API. The attacker also needs the admin's authenticator app, an unused recovery code or, if you enabled email codes, access to their mailbox.

It does **not** protect against malware on the admin's computer, a stolen token from a session that has already passed MFA, or someone with access to the server, its database or its environment variables. A stolen verified token is limited, though: it cannot change the account's MFA without a fresh code (see *Changing methods*).

## How enforcement works

- Two-step verification has a master switch, off for new installs. While it is off the guard returns before any lookup, nobody is asked for a code, and setup is refused (`403 MFA_NOT_ALLOWED`). Saved methods are kept but not used.
- While it is on, an admin is asked for a code when they are required (everyone, a selected role, or switched on one by one) or, if *Others may turn it on for themselves* is allowed, when they set it up themselves. Admins who are neither sign in with only a password.
- Every request with a valid admin token goes through a middleware that runs after Strapi's own security, CORS and body middlewares.
- Verification belongs to one sign-in. On Strapi 5.24 and later that is Strapi's admin session (the `sessionId` in the access token); on 5.0 to 5.23 it is the token itself. `mfa_sessions` stores the SHA-256 of the session id or token, for the same user, with an expiry. Tokens and session ids themselves are never stored.
- Until the token is verified, the only calls it can make are the ones the admin needs to boot and show the MFA page, the MFA endpoints themselves, token renewal and sign-out. Everything else returns `403` with `details.code = "MFA_REQUIRED"`. A `403` is used deliberately: Strapi's admin signs the user out on `401`.
- The allow-list matches method and exact path. Anything not on it is checked, so unknown routes fail closed. If the state lookup fails (for example the database is down), the request fails rather than passing.
- Renewing keeps the original verification time, so the *ask again after* setting still applies, and renewing a pending sign-in gives a pending one.
  - Strapi 5.24+: `POST /admin/access-token` rotates the session into a child session. The verified state moves to the child only when Strapi's own session table links the two (`childId`) and both belong to the same user. Strapi keeps accepting the parent's access tokens until they expire, so the parent keeps its verified state for the access-token lifetime (30 minutes by default) and no longer.
  - Strapi 5.0–5.23: `POST /admin/renew-token` copies the verified state to the new token.
- `POST /admin/logout` deletes the verified state of that sign-in, found from the bearer token or, on 5.24+, the refresh cookie.
- Strapi 5.0–5.23 sign admin tokens with `{ id }` and a timestamp in whole seconds, so two sign-ins by the same user in the same second would produce identical tokens. On those versions the plugin wraps the admin token service to add a random `jti` to every sign-in, so a fresh sign-in can never match an already-verified token. A renewal keeps the `jti` of the token it renews (only after verifying that token for the same user), so two sign-ins still never share one. If you set your own `jwtid` in `admin.auth.options`, the plugin leaves token creation alone; avoid doing that. From 5.24 every sign-in has its own session id, so this is not needed.

## Factors

| Factor | How it is checked | How it is stored |
| --- | --- | --- |
| Authenticator app | RFC 6238, SHA-1, 6 digits, 30-second steps, one step of drift either side. A step at or before the last accepted step is refused, so a code cannot be replayed. | AES-256-GCM with a random 96-bit IV. The key is derived with HKDF-SHA256 from `encryptionKey`. Outside production the plugin falls back to `ADMIN_JWT_SECRET` with a warning; in production (`NODE_ENV=production`) it refuses to start without `encryptionKey`, so one leaked secret cannot both forge tokens and decrypt MFA secrets. |
| Recovery codes | Ten codes of 10 characters from a 31-character alphabet (about 49 bits each). Case, spaces and dashes are ignored. Each works once. | SHA-256 hashes only. The plain codes are shown once and never stored. |
| Email codes | Six random digits, valid for 10 minutes, single use, at most one send per 60 seconds. | SHA-256 of user id and code. |

All comparisons use constant-time equality.

## Brute force and races

Wrong codes are counted per user across every method. After `maxAttempts` (default 5) the account is locked for `lockMinutes` (default 15); during the lockout even a correct code is refused. Strapi's own login rate limit still applies to the password step.

These counters hold under parallel requests and across several Strapi servers:

- Every write to an MFA record is a compare-and-swap on a `version` column (`UPDATE … WHERE version = n`, a single statement on every database). If two requests read the same record, only one write wins; the other gets `409 MFA_BUSY` and its code is neither accepted nor revealed as right or wrong.
- Within one server, requests for the same user also run one at a time.
- So a burst of guesses is counted guess by guess, a recovery code, email code or TOTP step works exactly once, and the 60-second email resend limit cannot be raced.
- On top of that, each admin can make at most 10 code requests a minute (`429 MFA_RATE_LIMITED`).

## Enrolment

The first setup is trust on first use: whoever signs in with the password first, after the policy starts requiring MFA or after an admin reset, sets up the account. Switch admins on when they are ready to sign in, and reset accounts only on a verified request. A reset keeps the admin switched on, so they must set up again.

A token that still owes a code can never add a new authenticator, so a stolen password cannot be used to enrol the attacker's phone. An unfinished setup expires after 15 minutes.

## Changing methods

Once an account has a method, replacing the app, turning email codes on, turning a method off or creating new recovery codes needs a code entered in the last 15 minutes. Signing in counts; otherwise the account page asks for one ("Confirm it is you", `POST /mfa/step-up`). A stolen verified token therefore cannot swap the authenticator and lock the real owner out.

Replacing the authenticator signs the account out of every other verified session. Turning off the last method is refused when the policy requires MFA for that user.

Turning *Allow email codes* off stops new email setups. Admins whose only method is email keep using it, so the switch never turns into password-only access; they can add an app and then remove email.

## Admin actions

- The settings and the policy need `plugin::mfa.settings.read` / `settings.update`. The per-user **Required** switch needs `settings.update`, resets need `users.reset`.
- The users list, the per-user switch and resets also need Strapi's own `admin::users.read`, so the plugin never shows more than the Users page would.
- Only a super admin can turn the master switch on or off, change the per-user switch of a super admin, or reset a super admin. Nobody can reset their own MFA from the users list.
- The per-user list changes only through `PUT /mfa/users/:id/required`; a policy save cannot rewrite it.
- Changing the policy, a per-user switch or a reset needs the acting admin's code from the last 15 minutes when they have MFA (`403 MFA_STEP_UP`, then `POST /mfa/step-up`). A stolen verified token cannot quietly switch MFA off for others.
- Every policy change, per-user switch and reset is logged as a warning with the acting admin's id.
- Deleting an admin user deletes their MFA record and verified sessions, and drops them from the per-user list.

## The MFA pages

`/admin/mfa` and `/admin/mfa/account` are plain HTML and JavaScript served by the plugin, independent of the admin panel's React version. They send a strict Content-Security-Policy (`default-src 'none'`, scripts and styles from the same origin only, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. The `next` redirect is parsed with the browser's URL parser and only followed when it has the same origin and a path inside the admin, so tricks like `/%09/evil.com` or `/\evil.com` fall back to the admin home.

## Logging

Successful verifications, setups, replacements, removals, recovery-code use, lockouts, settings changes and admin resets are logged with the admin user id. Every wrong code, lockout and rate-limit hit is logged with the admin user id, client IP and path. Codes, secrets and tokens are never logged. Sign-in emails keep the code out of the subject line so it does not show in notification previews.

## Known limits

- With several Strapi instances, settings and verification state are cached for `cacheSeconds` (default 15). A reset, a switch or a sign-out can take that long to reach the other instances.
- The policy is stored in Strapi's core store. Two super admins changing it on two different servers in the same instant could overwrite each other's change; the page shows the result after each save, so check it if you work in parallel.
- An admin who has no method of their own can change the policy without a code, because there is nothing to ask for. Turn it on for super admins first.
- Email is a weaker second factor than an app. Leave it off unless your admins need it.
- If `encryptionKey` is not set (development only), rotating `ADMIN_JWT_SECRET` makes stored authenticator secrets unreadable. Users can still sign in with recovery codes, and an admin can reset them.
- The 10-a-minute limiter lives in memory per server. The database lockout is the limit that holds across servers.
- With *Ask again after* set to `0`, a verified sign-in lasts as long as Strapi keeps it alive (its session limits from 5.24, token renewal before that). Set a number of days if you want periodic re-checks.
- A token that has not passed MFA can still read `GET /admin/information` (Strapi and Node versions), because the admin needs it to boot.

## OWASP Top 10 (2021)

Reviewed against the plugin's own code and the Strapi 5 internals it hooks into, from 5.0.0 to 5.65.0.

| Category | Status | How the plugin handles it |
| --- | --- | --- |
| A01 Broken Access Control | Addressed | Server-side guard on every admin route with an exact allow-list that fails closed. Admin endpoints use Strapi RBAC, and the users list and resets also need `admin::users.read`. Only super admins can turn MFA off, switch it off for a super admin, or reset one. The `next` redirect is restricted to the same origin. |
| A02 Cryptographic Failures | Addressed | AES-256-GCM with random IVs and HKDF key derivation. A separate `encryptionKey` is required in production. Recovery and email codes are stored as SHA-256 hashes, and codes are compared in constant time. |
| A03 Injection | Addressed | All database access goes through Strapi's query engine with parameters. Settings are validated against a strict schema, and HTML output (pages, email) is escaped or built as DOM text. |
| A04 Insecure Design | Addressed | Pending tokens cannot enrol. Factor changes, policy changes, per-user switches and resets need a fresh code, and replacing the app signs out other sessions. Turning email off cannot downgrade anyone to password-only. Lockout is per user across all methods. |
| A05 Security Misconfiguration | Addressed | Safe defaults: off until a super admin turns it on, lockout on, email off, self-setup off. Upgrades keep the saved policy on, so nobody loses protection. Strict CSP, `X-Frame-Options: DENY`, `no-store` on the MFA pages. Startup fails in production without an encryption key. |
| A06 Vulnerable and Outdated Components | Addressed | Two runtime dependencies (`jsonwebtoken`, `qrcode-generator`), `npm audit` clean at release. Strapi packages are peer dependencies from your project. |
| A07 Identification and Authentication Failures | Addressed | The purpose of the plugin. Atomic attempt counting and single-use codes under concurrency, TOTP replay protection, per-user rate limit, sign-ins tied to Strapi's own sessions from 5.24, unique `jti` per sign-in before that. |
| A08 Software and Data Integrity Failures | Addressed | Page scripts and styles are served from the package itself, with no CDN. No untrusted data is deserialised. GCM authenticates every stored secret. |
| A09 Security Logging and Monitoring Failures | Addressed | Wrong codes, lockouts, rate-limit hits (with IP), setups, removals, resets, per-user switches and settings changes (with the acting admin) are logged. Secrets and codes are never logged. |
| A10 Server-Side Request Forgery | Not applicable | The plugin makes no outbound requests. Email goes through your configured Strapi email provider. |

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on [giri943/strapi-plugin-mfa](https://github.com/giri943/strapi-plugin-mfa/security), not a public issue.
