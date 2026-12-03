# Changelog

## 1.0.0-beta.0

First beta for Strapi 4.

- Authenticator app (TOTP) setup with QR code or typed key.
- Ten single-use recovery codes, stored as hashes.
- Optional email codes, turned on by a super admin.
- Policy: optional, required for everyone, or required for selected roles; optional re-verification after a number of days.
- Settings page with an admin users overview and per-user reset.
- Server-side enforcement: pending admin tokens can only reach the sign-in endpoints.
- Lockout after repeated wrong codes; TOTP replay protection.
- Unique `jti` on admin tokens so same-second sign-ins never share a token.
