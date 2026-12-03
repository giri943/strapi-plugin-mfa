// Sends a signed-in admin to the MFA page whenever their sign-in still needs a second step.
const TOKEN_KEY = 'jwtToken';
// Strapi 5.23+ sets this flag at sign-in, also when the token itself goes to a cookie.
const STATUS_KEY = 'isLoggedIn';
let checking = false;
let redirecting = false;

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

function goToMfa(adminPath: string) {
  if (redirecting) return;
  redirecting = true;
  const onAuthPage = location.pathname.startsWith(`${adminPath}/auth/`);
  const next = onAuthPage ? `${adminPath}/` : `${location.pathname}${location.search}`;
  location.replace(`${adminPath}/mfa?next=${encodeURIComponent(next)}`);
}

async function check() {
  const token = readToken();
  if (!token || checking || redirecting) return;
  checking = true;
  try {
    const backend = (window as { strapi?: { backendURL?: string } }).strapi?.backendURL ?? '';
    const response = await fetch(`${backend}/mfa/status`, { headers: { Authorization: `Bearer ${token}` } });
    if (!response.ok) return;
    const { data } = await response.json();
    if (data?.state === 'challenge' || data?.state === 'enroll') goToMfa(data.adminPath ?? '');
  } catch {
    // The server-side guard still blocks every request, so a failed check is safe.
  } finally {
    checking = false;
  }
}

// Catches the guard's answer on any admin request, wherever the token is stored.
function watchResponses() {
  const original = window.fetch;
  window.fetch = async function mfaFetch(this: unknown, ...args: Parameters<typeof fetch>) {
    const response = await original.apply(this, args);
    if (response.status === 403 && !redirecting) {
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
