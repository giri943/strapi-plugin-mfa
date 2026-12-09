<img src="https://raw.githubusercontent.com/giri943/strapi-plugin-mfa/main/docs/logo.png" alt="" width="80" height="80" align="right">

# Two-factor authentication (2FA) for Strapi 5

[![npm](https://img.shields.io/npm/v/strapi-plugin-mfa)](https://www.npmjs.com/package/strapi-plugin-mfa)
[![CI](https://github.com/giri943/strapi-plugin-mfa/actions/workflows/ci.yml/badge.svg)](https://github.com/giri943/strapi-plugin-mfa/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Sponsor](https://img.shields.io/github/sponsors/giri943?label=Sponsor&logo=GitHub)](https://github.com/sponsors/giri943)

Add a second step to your Strapi admin login. After their password, admins type a 6-digit code from an authenticator app on their phone, so a leaked or guessed password is no longer enough to get in.

Free and open source. No Strapi Enterprise licence needed.

<p align="center">
  <a href="https://github.com/giri943/strapi-plugin-mfa/blob/main/assets/video/mfa-demo.mp4">
    <img src="https://raw.githubusercontent.com/giri943/strapi-plugin-mfa/main/assets/video/mfa-demo.webp" alt="Demo on Strapi 5: an admin signs in, sets up an authenticator app, saves recovery codes, reviews the policy and admin users, then signs in again with a code" width="800">
  </a>
  <br>
  <sub>Strapi 5: first sign-in with setup, recovery codes, the policy and admin users page, then an everyday sign-in. <a href="https://github.com/giri943/strapi-plugin-mfa/blob/main/assets/video/mfa-demo.mp4">Watch the full video</a>.</sub>
</p>

## What you get

- **Authenticator apps (TOTP).** Google Authenticator, Microsoft Authenticator, 1Password, Authy, Bitwarden or any other app. Setup is one QR code.
- **Recovery codes.** Ten single-use codes for the day someone loses their phone.
- **Email codes, if you want them.** Optional, off by default.
- **Off until you turn it on.** Installing changes nothing: admins sign in as usual until a super admin switches it on.
- **You decide who needs it.** Switch it on admin by admin, for certain roles, or for everyone.
- **An overview for super admins.** See who has set it up and who is locked out, switch anyone on or off, and reset anyone in one click.
- **Enforced on the server.** Until the code is entered, the admin API refuses every request. It is not just a screen in front of the dashboard.
- **Safe defaults.** Lockout after 5 wrong codes, codes can't be reused (even by parallel requests), secrets are encrypted in the database, and changing your methods asks for a fresh code first.

## Compatibility

| Strapi | Plugin | Install |
| --- | --- | --- |
| 5.0.0 and later | 2.x | `npm install strapi-plugin-mfa`<br>`yarn add strapi-plugin-mfa` |
| 4.15 to 4.26 | 1.x | `npm install strapi-plugin-mfa@1`<br>`yarn add strapi-plugin-mfa@1`<br>([`v4` branch](https://github.com/giri943/strapi-plugin-mfa/tree/v4)) |

Version 2 works in JavaScript and TypeScript projects on every Strapi 5 release, from 5.0.0 to the latest. Strapi 5.24 changed how admin sign-in works (short access tokens and refreshable sessions); the plugin detects which kind your Strapi uses, so there is nothing to configure. Every change is tested end to end on Strapi 5.0.0, 5.23.6, 5.24.2 and the latest 5.x, in a JavaScript and a TypeScript project each, and the latest release is tested again every week.

## Install

**1. Add the package**

```bash
npm install strapi-plugin-mfa
# or
yarn add strapi-plugin-mfa
```

**2. Add an encryption key to `.env`**

The key protects the authenticator secrets stored in your database, and Strapi will not start in production without it. Generate one and keep it with your other secrets:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
```

```dotenv
MFA_ENCRYPTION_KEY=paste-the-value-here
```

**3. Turn the plugin on**

`config/plugins.js`

```js
module.exports = ({ env }) => ({
  mfa: {
    enabled: true,
    config: {
      encryptionKey: env('MFA_ENCRYPTION_KEY'),
      issuer: 'Acme CMS', // the name people see in their authenticator app
    },
  },
});
```

`config/plugins.ts` (TypeScript projects)

```ts
import type { Core } from '@strapi/strapi';

export default ({ env }: Core.Config.Shared.ConfigParams) => ({
  mfa: {
    enabled: true,
    config: {
      encryptionKey: env('MFA_ENCRYPTION_KEY'),
      issuer: 'Acme CMS',
    },
  },
});
```

On early Strapi 5 releases that have no `Core.Config.Shared` type, drop the import and write `({ env })`.

**4. Rebuild and restart**

```bash
npm run build && npm run develop
# or
yarn build && yarn develop
```

Nothing changes for anyone yet: two-step verification starts **off**, and admins sign in with only their password until a super admin turns it on.

## Switch it on for your team

Go to **Settings → Two-step verification → Policy and users**:

1. Turn **Two-step verification** on.
2. Choose **Who must use two-step verification**: the admins you switch on in the list, **Everyone**, or **Admins with selected roles** (plus the list).
3. Save.
4. In **Admin users**, use the **Required** switch to turn it on or off for one admin. Each switch saves straight away.

Admins who must use it are walked through setup at their next click (or next sign-in):

1. Scan the QR code with an authenticator app.
2. Type the 6-digit code the app shows.
3. Save the ten recovery codes somewhere safe, like a password manager.

From then on, every sign-in is the password plus a code from the app.

Admins can replace their phone, turn on email codes (if allowed) or get new recovery codes under **Settings → Two-step verification → My account**. If they signed in more than 15 minutes ago, they are asked for a code first, so someone who borrows an open laptop cannot swap the authenticator.

## If someone gets locked out

| Situation | What to do |
| --- | --- |
| Lost or new phone | Sign in with a recovery code, then set up the new phone under **My account**. |
| Someone should not need it for now | Switch off **Required** next to their name. Their setup is kept for when you switch it back on. |
| No recovery codes either | Ask a super admin to press **Reset** next to their name in **Policy and users**. |
| Too many wrong codes | Wait 15 minutes, or ask for a reset. |
| Every super admin is locked out | Set `enabled: false` inside the plugin's `config`, restart, sign in, turn two-step verification off or reset who needs it, then set `enabled` back to `true`. |

## Settings

| Option in the admin | What it does |
| --- | --- |
| Two-step verification | **Off** (default): nobody is asked for a code, and Strapi works exactly as without the plugin. **On**: the admins chosen below are. Only a super admin can switch it. |
| Who must use two-step verification | **Admins switched on in the list** (the **Required** switch on each row), **Everyone**, or **Admins with selected roles** plus the list. |
| Others may turn it on for themselves | Lets admins who are not required set it up under **My account**. Off by default. |
| Allow email codes | Lets admins get codes by email instead of, or as well as, an app. Email is the weaker choice, so it is off by default. Turning it off later stops new email setups; admins who only have email keep it. |
| Ask again after (days) | `0` asks once per login. Any other number asks again after that many days, even in an open session. |

Options in `config/plugins`, all optional except the key:

| Key | Default | What it does |
| --- | --- | --- |
| `encryptionKey` | none | Encrypts authenticator secrets. Use 32+ random characters. Required when `NODE_ENV=production`; in development the plugin falls back to `ADMIN_JWT_SECRET` and warns you. |
| `issuer` | `Strapi` | Name shown in authenticator apps, emails and the sign-in page. |
| `maxAttempts` | `5` | Wrong codes before a lockout. |
| `lockMinutes` | `15` | How long a lockout lasts. |
| `emailCodeTtlMinutes` | `10` | How long an email code works. |
| `emailResendSeconds` | `60` | Wait between two email codes. |
| `enabled` | `true` | Emergency switch. `false` stops asking for codes. |

## Email codes

Email codes go out through Strapi's own email plugin, so they work with whatever provider you already use: SMTP (Gmail, Office 365), Amazon SES, SendGrid, Mailgun and others. Make sure the provider has a default sender (`defaultFrom`). If an email cannot be sent, the admin sees a clear message and the reason is written to the server log.

## Good to know

- The admin panel must be served by Strapi on the same domain as the API, which is the default setup.
- From Strapi 5.24, the second step belongs to Strapi's admin session: it carries over when the session refreshes its token and ends when the session ends. Before 5.24, Strapi gives two logins in the same second the same token, so the plugin adds a random ID to every admin token.
- Upgrading from Strapi 4? Version 2 uses the same `mfa_users` and `mfa_sessions` tables as version 1.
- On an older Strapi 5 release, a fresh `npm install` or `yarn install` without a lockfile can add a newer `@strapi/admin` next to the one your Strapi uses. Two admin versions in one build can break the admin, for example by signing you out right after login. `npm ls @strapi/admin` (or `yarn why @strapi/admin`) should show one version; if not, add `@strapi/admin` (and the other `@strapi/*` packages) at your Strapi version to `package.json`.
- Two tables are added: `mfa_users` and `mfa_sessions`. They are hidden from the Content Manager.
- Seeing the users list, switching someone on or off, or resetting someone also needs Strapi's own **Users → Read** permission. Only a super admin can switch off or reset a super admin, or turn two-step verification on or off.
- Changing the policy, a **Required** switch or a reset asks for your own code first if you use two-step verification and signed in more than 15 minutes ago.
- Upgrading from 2.0 or 1.x? Your saved policy keeps working as before: it is switched on, and admins who set it up for themselves keep being asked. New installs start off.
- Running several Strapi servers? Changes such as a reset reach the other servers within 15 seconds.

How it protects you, and its OWASP Top 10 review, are in [docs/security.md](docs/security.md).

## Support this project

This plugin is free and built in my spare time. If it helps your team or gets you through a security audit, please consider [sponsoring me on GitHub](https://github.com/sponsors/giri943). It keeps fixes coming.

## Feedback

Found a bug or have an idea? [Open an issue](https://github.com/giri943/strapi-plugin-mfa/issues). Please report security problems privately through [GitHub security advisories](https://github.com/giri943/strapi-plugin-mfa/security/advisories/new), not in a public issue.

## Development

```bash
npm install
npm run check                                          # types, unit tests, build
npm run pack:local -- --install ../my-strapi-5-project  # try it in your own Strapi 5 app
```

To try or test it in a fresh Strapi app of any 5.x version, in JavaScript or TypeScript:

```bash
npm run compat -- create --strapi 5.0.0 --lang js   # new app in .compat-5.0.0-js
npm run compat -- dev    --strapi 5.0.0 --lang js   # strapi develop on http://localhost:1337/admin
npm run compat -- test   --strapi 5.0.0 --lang js --ui   # API and browser tests
```

`--strapi latest` uses the newest release. The browser tests need Chrome or Edge (or `CHROME_PATH`). The [compatibility workflow](.github/workflows/compat.yml) runs the same tests on every push and weekly. The Strapi 4 playground is on the [`v4` branch](https://github.com/giri943/strapi-plugin-mfa/tree/v4).

## Licence

MIT © [Girish Soman](https://github.com/giri943)
