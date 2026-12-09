// Sends a signed-in admin to the MFA page whenever their sign-in still needs a second step.
const TOKEN_KEY = 'jwtToken';
// Strapi 5.23+ sets this flag at sign-in, also when the token itself goes to a cookie.
const STATUS_KEY = 'isLoggedIn';
// Responses that hand the admin a new sign-in token.
const SIGN_IN = /\/admin\/(login|register|register-admin)$/;
// Longest time the admin stays covered if a check or redirect never finishes.
const COVER_LIMIT_MS = 6000;
// The usual redirect follows the admin storing its token; this one runs if that never happens.
const FALLBACK_REDIRECT_MS = 2500;
// Last known master switch; while off, sign-in is not covered at all.
const ACTIVE_KEY = 'strapi-plugin-mfa:active';
let checking = false;
let redirecting = false;

type Status = { state?: string; active?: boolean; adminPath?: string };

// A hint for the cover only; the server guard decides who gets in.
function knownOff(): boolean {
  try {
    return localStorage.getItem(ACTIVE_KEY) === '0';
  } catch {
    return false;
  }
}

function remember(status: Status | null) {
  if (typeof status?.active !== 'boolean') return;
  try {
    localStorage.setItem(ACTIVE_KEY, status.active ? '1' : '0');
  } catch {
    // Storage may be blocked; the cover then always shows.
  }
}

function readCookie(name: string): string | null {
  let value: string | null = null;
  document.cookie.split(';').forEach((part) => {
    const index = part.indexOf('=');
    if (index > 0 && part.slice(0, index).trim() === name) {
      try {
        value = decodeURIComponent(part.slice(index + 1).trim());
      } catch {
        value = null;
      }
    }
  });
  return value;
}

// Strapi 5 keeps the admin token in localStorage, sessionStorage or a cookie, by release.
function readToken(): string | null {
  const raw = localStorage.getItem(TOKEN_KEY) || sessionStorage.getItem(TOKEN_KEY) || readCookie(TOKEN_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return raw;
  }
}

const needsSecondStep = (status: Status | null) => status?.state === 'challenge' || status?.state === 'enroll';

// Hides the admin, in the MFA page's own colours, so it never flashes before the redirect.
function cover(): () => void {
  const el = document.createElement('div');
  const dark = window.matchMedia?.('(prefers-color-scheme: dark)').matches;
  Object.assign(el.style, { position: 'fixed', inset: '0', zIndex: '2147483647', background: dark ? '#181826' : '#f6f6f9' });
  el.setAttribute('aria-hidden', 'true');
  (document.body ?? document.documentElement).appendChild(el);
  const timer = setTimeout(() => el.remove(), COVER_LIMIT_MS);
  return () => {
    clearTimeout(timer);
    el.remove();
  };
}

function goToMfa(adminPath: string) {
  if (redirecting) return;
  redirecting = true;
  const onAuthPage = location.pathname.startsWith(`${adminPath}/auth/`);
  const next = onAuthPage ? `${adminPath}/` : `${location.pathname}${location.search}`;
  location.replace(`${adminPath}/mfa?next=${encodeURIComponent(next)}`);
}

async function statusFor(token: string, request: typeof fetch): Promise<Status | null> {
  try {
    const backend = (window as { strapi?: { backendURL?: string } }).strapi?.backendURL ?? '';
    const response = await request(`${backend}/mfa/status`, { headers: { Authorization: `Bearer ${token}` } });
    if (!response.ok) return null;
    const { data } = await response.json();
    remember(data ?? null);
    return data ?? null;
  } catch {
    // The server-side guard still blocks every request, so a failed check is safe.
    return null;
  }
}

async function check() {
  const token = readToken();
  if (!token || checking || redirecting) return;
  checking = true;
  try {
    const status = await statusFor(token, window.fetch);
    if (needsSecondStep(status)) goToMfa(status?.adminPath ?? '');
  } finally {
    checking = false;
  }
}

function urlOf(input: RequestInfo | URL): string {
  if (typeof input === 'string') return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

// Covers the admin as soon as a sign-in succeeds, until we know whether it needs a second step.
async function onSignIn(response: Response, request: typeof fetch) {
  let uncover = knownOff() ? null : cover();
  try {
    const body = await response.clone().json();
    const token = body?.data?.accessToken ?? body?.data?.token;
    const status = typeof token === 'string' ? await statusFor(token, request) : null;
    if (!needsSecondStep(status)) return uncover?.();
    // Turned on since the last visit: cover now, then redirect as usual.
    uncover ??= cover();
    // Keep it covered; check() redirects once the admin has stored its token.
    setTimeout(() => goToMfa(status?.adminPath ?? ''), FALLBACK_REDIRECT_MS);
  } catch {
    uncover?.();
  }
}

// Catches the guard's answer on any admin request, wherever the token is stored.
function watchResponses() {
  const original = window.fetch;
  const request = original.bind(window);
  window.fetch = async function mfaFetch(this: unknown, ...args: Parameters<typeof fetch>) {
    const response = await original.apply(this, args);
    const method = (args[1]?.method ?? (args[0] instanceof Request ? args[0].method : 'GET')).toUpperCase();
    if (response.ok && method === 'POST' && SIGN_IN.test(new URL(urlOf(args[0]), location.href).pathname)) {
      await onSignIn(response, request);
    } else if (response.status === 403 && !redirecting) {
      response
        .clone()
        .json()
        .then((body) => {
          const details = body?.error?.details;
          if (details?.code === 'MFA_REQUIRED') {
            goToMfa(typeof details.adminPath === 'string' ? details.adminPath : '/admin');
          }
        })
        .catch(() => {});
    }
    return response;
  };
}

export function installMfaRedirect() {
  watchResponses();
  const original = Storage.prototype.setItem;
  Storage.prototype.setItem = function setItem(key: string, value: string) {
    original.call(this, key, value);
    if (key === TOKEN_KEY || key === STATUS_KEY) setTimeout(check, 0);
  };
  check();
}
