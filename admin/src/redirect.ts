// Sends a signed-in admin to the MFA page whenever their token still needs a second step.
const TOKEN_KEY = 'jwtToken';
let checking = false;

function readToken(): string | null {
  const raw = localStorage.getItem(TOKEN_KEY) || sessionStorage.getItem(TOKEN_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return raw;
  }
}

async function check() {
  const token = readToken();
  if (!token || checking) return;
  checking = true;
  try {
    const backend = window.strapi?.backendURL ?? '';
    const response = await fetch(`${backend}/mfa/status`, { headers: { Authorization: `Bearer ${token}` } });
    if (!response.ok) return;
    const { data } = await response.json();
    if (data?.state !== 'challenge' && data?.state !== 'enroll') return;

    const base: string = data.adminPath ?? '';
    const onAuthPage = location.pathname.startsWith(`${base}/auth/`);
    const next = onAuthPage ? `${base}/` : `${location.pathname}${location.search}`;
    location.replace(`${base}/mfa?next=${encodeURIComponent(next)}`);
  } catch {
    // The server-side guard still blocks every request, so a failed check is safe.
  } finally {
    checking = false;
  }
}

export function installMfaRedirect() {
  const original = Storage.prototype.setItem;
  Storage.prototype.setItem = function setItem(key: string, value: string) {
    original.call(this, key, value);
    if (key === TOKEN_KEY) setTimeout(check, 0);
  };
  check();
}
