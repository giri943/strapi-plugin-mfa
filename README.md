# Two-step verification (MFA) for Strapi 4

Ask Strapi admins for a second step after their password: a code from an authenticator app, a single-use recovery code or, if you allow it, a code sent by email. Super admins choose who must use it: everyone, selected roles, or nobody (each admin decides).

Free and MIT licensed. No Strapi Enterprise licence needed.

| Version | Strapi |
| ------- | ------ |
| `1.x`   | Strapi 4 (4.15 or later; tested on 4.26) |
| `2.x`   | Strapi 5 (planned) |

## What you get

- **Authenticator apps (TOTP).** Google Authenticator, Microsoft Authenticator, 1Password, Authy, Bitwarden and any other RFC 6238 app. Setup uses a QR code or a typed key.
- **Recovery codes.** Ten single-use codes shown once at setup, stored only as hashes. Admins can replace them at any time.
- **Email codes (optional).** Super admins can let admins receive six-digit codes by email, as their only method or as a backup.
- **Policy.** Make MFA optional, required for everyone, or required for selected roles. Optionally ask again after a set number of days.
- **Admin overview.** See who has set up which method, who is locked out, and reset a user who lost their phone.
- **Server-side enforcement.** Until the second step is done, the admin token can only reach the sign-in endpoints. Hiding the UI is not what protects you; the API refuses the calls.

## Install

```bash
npm install strapi-plugin-mfa
# or
yarn add strapi-plugin-mfa
```

Add an encryption key for the authenticator secrets to your `.env`. Use at least 32 random characters, and keep it as safe as your other secrets:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
```

```dotenv
MFA_ENCRYPTION_KEY=paste-the-generated-value-here
```

Enable the plugin in `config/plugins.js`:

```js
module.exports = ({ env }) => ({
  mfa: {
    enabled: true,
    config: {
      encryptionKey: env('MFA_ENCRYPTION_KEY'),
      issuer: 'Acme CMS', // the name shown in authenticator apps
    },
  },
});
```

Rebuild the admin panel and restart:

```bash
npm run build
npm run develop
```

Nothing changes for your admins until someone sets up MFA or you require it. Each admin can set it up under **Settings → Two-step verification → My account**.

## How sign-in works

1. The admin signs in with email and password as usual.
2. Strapi issues its normal token, but the plugin marks it as waiting for a second step. Every admin API call with that token gets `403 MFA_REQUIRED`, except the few calls the sign-in pages need.
3. The admin is sent to `/admin/mfa`, enters a code, and goes back to where they were.
4. If MFA is required and the admin has not set it up yet, the same page walks them through setup first.

Renewing the token keeps the verified state. Signing out, or an admin resetting the user, ends it.

## Settings

**Settings → Two-step verification → Policy and users** (super admins, or roles you grant the plugin permissions to):

| Setting | Meaning |
| --- | --- |
| Who must use two-step verification | **Optional**: admins choose. **Everyone**. **Selected roles**: only admins with one of the chosen roles. |
| Allow email codes | Lets admins get codes by email. Email is weaker than an app, because anyone who controls the mailbox can sign in with the password. |
| Ask again after (days) | `0` asks once per sign-in session. Any other number asks again when that many days have passed since the last code, even if the session is still open. |

The users table shows each admin's methods, recovery codes left, lockouts and last verification. **Reset** removes all of a user's methods and ends their verified sessions; they set up again at next sign-in if your policy requires it.

Three permissions appear in the plugin's section under **Settings → Roles → Plugins**: read settings, change settings, reset a user.

## Configuration

All keys are optional except where noted.

| Key | Default | Meaning |
| --- | --- | --- |
| `encryptionKey` | `''` | Key for encrypting authenticator secrets (32+ characters). Strongly recommended. Without it the plugin falls back to `ADMIN_JWT_SECRET` and logs a warning; rotating that secret would then break every authenticator setup (recovery codes still work). |
| `issuer` | `'Strapi'` | Name shown in authenticator apps and emails. |
| `maxAttempts` | `5` | Wrong codes allowed before a lockout. |
| `lockMinutes` | `15` | Lockout length. |
| `emailCodeTtlMinutes` | `10` | How long an email code stays valid. |
| `emailResendSeconds` | `60` | Minimum gap between two email codes. |
| `cacheSeconds` | `15` | How long verification state and settings are cached in memory. With several Strapi instances, changes reach the others within this time. |
| `enabled` | `true` | Emergency switch, see below. |

## Lost phone or locked out

- **Use a recovery code.** On the sign-in page choose *Use a recovery code*.
- **Ask another admin.** A super admin (or anyone with the reset permission) can reset you from the users table.
- **Locked out after wrong codes.** Wait for the lockout to end (15 minutes by default), or ask for a reset.
- **Every super admin is locked out.** Set `config.enabled: false` for the plugin, restart, sign in, reset the users who need it, then set it back to `true`. While disabled, nobody is asked for a code.

## Email codes

Email codes use Strapi's email plugin, so configure a provider first (for example `@strapi/provider-email-nodemailer`). If sending fails, the admin sees an error and the failure is logged; nothing fails silently.

## Good to know

- **The admin panel must be served by Strapi**, on the same origin as the API (the default). Setups where the admin is hosted separately are not supported yet.
- **Strapi Enterprise SSO sign-ins** are treated like password sign-ins: the second step applies if the user has MFA set up or your policy requires it. This has not been tested against a live SSO provider yet.
- **Admin tokens get a unique ID.** Strapi 4 signs admin tokens with only the user id and a timestamp in seconds, so two sign-ins in the same second would otherwise share a token. The plugin adds a random `jti` to each new token.
- **Database tables:** `mfa_users` and `mfa_sessions`. They are hidden from the Content Manager and Content-Type Builder.
- **Uninstalling** removes the checks immediately. The two tables stay until you drop them.

See [docs/security.md](docs/security.md) for the threat model and how secrets are stored.

## Issues and feedback

Report bugs and ideas at [github.com/giri943/strapi-plugin-mfa/issues](https://github.com/giri943/strapi-plugin-mfa/issues). For security problems, use GitHub's private vulnerability reporting rather than a public issue.

## Development

```bash
npm install
npm run check      # typecheck, unit tests and build
npm run pack:local -- --install ./playground-v4
```

`playground-v4/` is a Strapi 4 app that installs the packed tarball the same way a user installs from npm.

## Licence

MIT © Girish Soman
