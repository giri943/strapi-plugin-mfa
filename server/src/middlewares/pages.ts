// Serves the standalone MFA pages; they work the same whatever admin UI version is running.
import css from '../pages/mfa.css?raw';
import js from '../pages/mfa.js?raw';
import type { KoaContext, Next, Strapi } from '../types';

const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
};

export function adminBasePath(strapi: Strapi): string {
  const configured = strapi.config.get('admin.path') || strapi.config.get('admin.url') || '/admin';
  const pathname = /^https?:\/\//.test(configured) ? new URL(configured).pathname : configured;
  const trimmed = `/${String(pathname).replace(/^\/+|\/+$/g, '')}`;
  return trimmed === '/' ? '' : trimmed;
}

const escapeAttr = (value: string) => value.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);

function page(base: string, view: 'auth' | 'account', issuer: string, version: string, cookie: string) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Two-step verification</title>
<link rel="stylesheet" href="${base}/mfa/assets/mfa.css?v=${version}">
</head>
<body data-admin-path="${escapeAttr(base)}" data-view="${view}" data-issuer="${escapeAttr(issuer)}" data-token-cookie="${escapeAttr(cookie)}">
<main class="card" id="app" aria-live="polite"><p class="muted">Loading…</p></main>
<script src="${base}/mfa/assets/mfa.js?v=${version}"></script>
</body>
</html>`;
}

export default (strapi: Strapi, version: string) => {
  const base = adminBasePath(strapi);
  const routes = new Map<string, { type: string; body: () => string; cache: boolean }>([
    [`${base}/mfa`, { type: 'html', body: () => page(base, 'auth', issuer(), version, tokenCookie()), cache: false }],
    [`${base}/mfa/account`, { type: 'html', body: () => page(base, 'account', issuer(), version, tokenCookie()), cache: false }],
    [`${base}/mfa/assets/mfa.js`, { type: 'application/javascript', body: () => js, cache: true }],
    [`${base}/mfa/assets/mfa.css`, { type: 'text/css', body: () => css, cache: true }],
  ]);

  // Newer Strapi 5 releases keep non-remembered admin tokens in this configurable cookie.
  function tokenCookie(): string {
    const name = String(strapi.config.get('admin.auth.cookie.name') || '').trim();
    return /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name) ? name : 'jwtToken';
  }

  function issuer(): string {
    return strapi.config.get('plugin::mfa.issuer', 'Strapi');
  }

  return async function mfaPages(ctx: KoaContext, next: Next) {
    if (ctx.method !== 'GET' && ctx.method !== 'HEAD') return next();
    const path = ctx.path.length > 1 ? ctx.path.replace(/\/+$/, '') : ctx.path;
    const route = routes.get(path);
    if (!route) return next();

    ctx.set(SECURITY_HEADERS);
    if (route.cache) ctx.set('Cache-Control', 'public, max-age=86400, immutable');
    ctx.type = route.type;
    ctx.body = route.body();
  };
};
