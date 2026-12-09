// End-to-end test of strapi-plugin-mfa against one running Strapi 5 app.
// Usage: node e2e.mjs <baseUrl> <appDir> <token|session>  (scripts/compat/app.mjs runs it)
import { createHmac } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';

const [BASE, APP_DIR, MODE] = process.argv.slice(2);
// The app's own SQLite driver reads the plugin tables directly.
const require = createRequire(path.join(path.resolve(APP_DIR), 'package.json'));
const Database = require('better-sqlite3');
const db = new Database(path.join(APP_DIR, '.tmp', 'data.db'));
db.pragma('busy_timeout = 5000');

const EMAIL = 'owner@example.com';
const PASSWORD = 'OwnerPass123!';
const SESSION = MODE === 'session';
let pass = 0;
let failed = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : failed++;
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${!cond && extra ? '  ' + extra : ''}`);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const b32 = (s) => { const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = 0, val = 0; const out = []; for (const c of s.replace(/=+$/, '')) { val = (val << 5) | A.indexOf(c); bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } } return Buffer.from(out); };
const totp = (secret) => { const step = Math.floor(Date.now() / 30000); const c = Buffer.alloc(8); c.writeBigUInt64BE(BigInt(step)); const d = createHmac('sha1', b32(secret)).update(c).digest(); const o = d[d.length - 1] & 15; return String((d.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0'); };
const nextStep = () => sleep(30_000 - (Date.now() % 30_000) + 400);

// The plugin allows 10 code requests a minute per admin; pace them unless a test wants the limit.
const CODE_PATHS = ['/mfa/verify', '/mfa/step-up', '/mfa/email/send', '/mfa/enroll/totp/confirm', '/mfa/enroll/email/confirm'];
const sent = new Map();
async function pace(userKey) {
  const times = (sent.get(userKey) ?? []).filter((t) => t > Date.now() - 61_000);
  if (times.length >= 9) {
    const wait = times[0] + 61_500 - Date.now();
    console.log(`... pacing ${Math.round(wait / 1000)}s for the rate limit`);
    await sleep(wait);
  }
  sent.set(userKey, [...times.filter((t) => t > Date.now() - 61_000), Date.now()]);
}

// One browser-like client: bearer token plus Strapi 5.24+'s refresh cookie.
class Client {
  constructor(userKey = 'owner') { this.token = null; this.cookie = null; this.userKey = userKey; }
  async call(method, p, body, { paced = true, token = this.token } = {}) {
    if (paced && CODE_PATHS.includes(p)) await pace(this.userKey);
    const headers = {};
    if (token) headers.Authorization = `Bearer ${token}`;
    if (this.cookie) headers.Cookie = this.cookie;
    if (body) headers['Content-Type'] = 'application/json';
    const res = await fetch(BASE + p, { method, headers, body: body ? JSON.stringify(body) : undefined, redirect: 'manual' });
    const setCookie = res.headers.getSetCookie?.() ?? [];
    for (const raw of setCookie) {
      const [pair] = raw.split(';');
      if (pair.startsWith('strapi_admin_refresh=')) this.cookie = pair.endsWith('=') ? null : pair;
    }
    let json = null;
    try { json = await res.clone().json(); } catch { json = null; }
    return { status: res.status, json, headers: res.headers, text: json ? null : await res.text() };
  }
  async login(email = EMAIL, password = PASSWORD) {
    const r = await this.call('POST', '/admin/login', { email, password });
    this.token = r.json?.data?.token ?? null;
    return this.token;
  }
  // Whatever this Strapi version uses to get a fresh token.
  async renew() {
    const r = SESSION ? await this.call('POST', '/admin/access-token', {}, { token: null }) : await this.call('POST', '/admin/renew-token', { token: this.token }, { token: null });
    const next = r.json?.data?.token;
    if (next) this.token = next;
    return { status: r.status, token: next };
  }
}
const code = (r) => r.json?.error?.details?.code;
// Every helper sign-in must work, or later checks could pass for the wrong reason.
const login = async (email, password, userKey) => {
  const c = new Client(userKey);
  const token = await c.login(email, password);
  if (!token) check(`sign-in for ${email ?? EMAIL} returned a token`, false);
  return c;
};
const OWNER_ID = 1;
const unlock = () => db.prepare('update mfa_users set locked_until = null, failed_attempts = 0 where user_id = ?').run(OWNER_ID);

console.log(`== ${BASE} (${MODE} mode) ${APP_DIR}`);

// --- Pages and first admin
const pageRes = await fetch(BASE + '/admin/mfa');
const pageHtml = await pageRes.text();
check('MFA page served with a strict CSP', pageRes.status === 200 && /frame-ancestors 'none'/.test(pageRes.headers.get('content-security-policy') ?? ''));
check('MFA page names the token cookie', pageHtml.includes('data-token-cookie="jwtToken"'));
check('MFA page script served', (await fetch(BASE + '/admin/mfa/assets/mfa.js')).status === 200);

const owner = new Client();
const reg = await owner.call('POST', '/admin/register-admin', { email: EMAIL, password: PASSWORD, firstname: 'Olive', lastname: 'Owner' });
owner.token = reg.json?.data?.token;
check('first admin registered', reg.status === 200 && Boolean(owner.token), JSON.stringify(reg.json?.error));
if (SESSION) check('session mode: refresh cookie set', Boolean(owner.cookie));

let s = await owner.call('GET', '/mfa/status');
check('off by default: verified without a code', s.status === 200 && s.json.data.state === 'verified' && s.json.data.active === false, JSON.stringify(s.json));
check('content-manager reachable while off', (await owner.call('GET', '/content-manager/init')).status === 200);
check('off: setup refused', code(await owner.call('POST', '/mfa/enroll/totp/start')) === 'MFA_NOT_ALLOWED');
const defaults = await owner.call('GET', '/mfa/settings');
check('off by default in settings', defaults.json?.data?.settings?.active === false && defaults.json.data.isSuperAdmin === true, JSON.stringify(defaults.json));

// --- A super admin turns it on, then switches one admin on
const turnedOn = await owner.call('PUT', '/mfa/settings', { active: true, enforcement: 'users' });
check('turned on for selected users', turnedOn.json?.data?.active === true && turnedOn.json.data.allowSelfEnroll === false, JSON.stringify(turnedOn.json));
s = await owner.call('GET', '/mfa/status');
check('on, not switched on for me: no code and no setup', s.json?.data?.state === 'verified' && s.json.data.account.canSetUp === false, JSON.stringify(s.json?.data));
check('on, not switched on for me: setup refused', code(await owner.call('POST', '/mfa/enroll/totp/start')) === 'MFA_NOT_ALLOWED');
check('per-user switch needs a boolean', (await owner.call('PUT', `/mfa/users/${OWNER_ID}/required`, { required: 'yes' })).status === 400);
check('per-user switch for a missing user is 404', (await owner.call('PUT', '/mfa/users/999999/required', { required: true })).status === 404);
const switched = await owner.call('PUT', `/mfa/users/${OWNER_ID}/required`, { required: true });
check('super admin switches an admin on', switched.status === 200, JSON.stringify(switched.json));
s = await owner.call('GET', '/mfa/status');
check('switched on: setup forced', s.json?.data?.state === 'enroll', JSON.stringify(s.json?.data));
check('switched on: admin API blocked until setup', code(await owner.call('GET', '/content-manager/init')) === 'MFA_REQUIRED');

// --- Enrol the authenticator app
const start = await owner.call('POST', '/mfa/enroll/totp/start');
check('enrolment returns a secret and QR', start.status === 200 && start.json.data.qr.startsWith('<svg'), JSON.stringify(start.json));
const secret = start.json.data.secret;
check('wrong enrolment code refused', code(await owner.call('POST', '/mfa/enroll/totp/confirm', { code: '000000' })) === 'MFA_INVALID_CODE');
const confirmed = await owner.call('POST', '/mfa/enroll/totp/confirm', { code: totp(secret) });
check('enrolment confirmed with 10 recovery codes', confirmed.status === 200 && confirmed.json.data.recoveryCodes.length === 10, JSON.stringify(confirmed.json));
const recovery = confirmed.json.data.recoveryCodes;
check('enrolling sign-in stays verified', (await owner.call('GET', '/content-manager/init')).status === 200);

// --- A new sign-in must pass the second step
const second = await login();
s = await second.call('GET', '/mfa/status');
check('new sign-in gets the challenge', s.json?.data?.state === 'challenge' && s.json.data.methods.join() === 'totp,recovery', JSON.stringify(s.json?.data));
const blocked = await second.call('GET', '/content-manager/init');
check('pending sign-in blocked with 403 MFA_REQUIRED and the admin path', blocked.status === 403 && code(blocked) === 'MFA_REQUIRED' && blocked.json.error.details.adminPath === '/admin', JSON.stringify(blocked.json));
check('pending sign-in can load users/me', (await second.call('GET', '/admin/users/me')).status === 200);
check('pending sign-in cannot enrol', (await second.call('POST', '/mfa/enroll/totp/start')).status === 403);
check('pending sign-in cannot create recovery codes', (await second.call('POST', '/mfa/recovery-codes')).status === 403);
check('pending sign-in cannot read settings', (await second.call('GET', '/mfa/settings')).status === 403);
check('pending sign-in cannot list users', (await second.call('GET', '/admin/users')).status === 403);

const renewedPending = await second.renew();
check(`pending sign-in renewed (${SESSION ? 'access-token' : 'renew-token'})`, renewedPending.status === 200 && Boolean(renewedPending.token), JSON.stringify(renewedPending));
check('renewed pending sign-in still blocked', (await second.call('GET', '/content-manager/init')).status === 403);

check('same-step code replay refused', (await second.call('POST', '/mfa/verify', { method: 'totp', code: totp(secret) })).status === 400);
await nextStep();
const verified = await second.call('POST', '/mfa/verify', { method: 'totp', code: totp(secret) });
check('fresh app code verifies', verified.status === 200, JSON.stringify(verified.json));
check('verified sign-in passes', (await second.call('GET', '/content-manager/init')).status === 200);

const parentToken = second.token;
const third0 = await login();
const renewed = await second.renew();
check('verified sign-in renewed', renewed.status === 200 && Boolean(renewed.token) && (!SESSION || renewed.token !== parentToken));
if (!SESSION) {
  // Strapi's admin renews on every token change; a fresh jti each time would loop forever.
  const jti = (t) => JSON.parse(Buffer.from(t.split('.')[1], 'base64url').toString()).jti;
  check('renewal keeps the sign-in token id', Boolean(jti(parentToken)) && jti(renewed.token) === jti(parentToken));
  check('other sign-ins get their own token id', jti(third0.token) !== jti(parentToken));
}
check('renewal keeps the sign-in verified', (await second.call('GET', '/content-manager/init')).status === 200);
const again = await second.renew();
check('second renewal keeps it verified', again.status === 200 && (await second.call('GET', '/content-manager/init')).status === 200);
if (SESSION) {
  // Strapi accepts a rotated session's access tokens until they expire; MFA must too.
  check('replaced access token still accepted until it expires', (await second.call('GET', '/content-manager/init', null, { token: parentToken })).status === 200);
  const rows = db.prepare('select expires_at from mfa_sessions where user_id = ? order by id').all(OWNER_ID);
  const trimmed = rows.filter((r) => Number(new Date(Number(r.expires_at) || r.expires_at)) <= Date.now() + 32 * 60_000).length;
  check('replaced sessions keep MFA only for the access token lifetime', trimmed >= 2, JSON.stringify(rows));
}

// --- Recovery codes and lockout
const third = await login();
const rc = await third.call('POST', '/mfa/verify', { method: 'recovery', code: recovery[0].toUpperCase() });
check('recovery code works, case-insensitive', rc.status === 200 && rc.json.data.recoveryCodesLeft === 9, JSON.stringify(rc.json));
const fourth = await login();
check('used recovery code refused', (await fourth.call('POST', '/mfa/verify', { method: 'recovery', code: recovery[0] })).status === 400);
let last;
for (let i = 0; i < 4; i++) last = await fourth.call('POST', '/mfa/verify', { method: 'totp', code: '111111' });
check('locked after 5 wrong codes', last.status === 429 && code(last) === 'MFA_LOCKED', JSON.stringify(last.json));
check('right code refused while locked', (await fourth.call('POST', '/mfa/verify', { method: 'totp', code: totp(secret) })).status === 429);
unlock();

// --- Settings and users
const users = await second.call('GET', '/mfa/users');
const me = users.json?.data?.find((u) => u.email === EMAIL);
check('users list shows the app', users.status === 200 && me?.totp === true, JSON.stringify(users.json));
const settings = await second.call('GET', '/mfa/settings');
check('settings readable', settings.status === 200 && settings.json.data.settings.enforcement === 'users' && settings.json.data.settings.userIds.includes(OWNER_ID) && settings.json.data.keySource === 'encryptionKey', JSON.stringify(settings.json));
check('roles policy without roles refused', (await second.call('PUT', '/mfa/settings', { enforcement: 'roles', roleIds: [] })).status === 400);
check('policy set to everyone', (await second.call('PUT', '/mfa/settings', { enforcement: 'all', reverifyAfterDays: 0 })).json?.data?.enforcement === 'all');
check('own MFA cannot be reset from the admin endpoint', (await second.call('POST', `/mfa/users/${OWNER_ID}/reset`)).status === 400);
const lastFactor = await second.call('DELETE', '/mfa/factors/totp');
check('last factor cannot be removed when required', code(lastFactor) === 'MFA_REQUIRED_BY_ADMIN', JSON.stringify(lastFactor.json));

// --- Security: races, step-up, replacement, access control, cleanup
await sleep(61_500);
sent.clear();
const racer = await login();
const burst = await Promise.all(Array.from({ length: 9 }, (_, i) => racer.call('POST', '/mfa/verify', { method: 'totp', code: String(100000 + i) }, { paced: false })));
const counted = burst.filter((r) => code(r) === 'MFA_INVALID_CODE').length;
const lockRow = db.prepare('select failed_attempts, locked_until from mfa_users where user_id = ?').get(OWNER_ID);
check('9 parallel wrong codes: at most 4 counted as invalid', counted <= 4, `invalid=${counted} ${burst.map(code).join(',')}`);
check('the burst ends in a lockout', Boolean(lockRow.locked_until), JSON.stringify(lockRow));
const more = await Promise.all(Array.from({ length: 3 }, () => racer.call('POST', '/mfa/verify', { method: 'totp', code: '999999' }, { paced: false })));
check('more than 10 code requests a minute are rate limited', more.some((r) => code(r) === 'MFA_RATE_LIMITED'), more.map(code).join(','));
unlock();
await sleep(61_500);
sent.clear();

const [c1, c2] = [await login(), await login()];
const pair = await Promise.all([c1, c2].map((c) => c.call('POST', '/mfa/verify', { method: 'recovery', code: recovery[1] })));
check('one recovery code used in parallel: exactly one accepted', pair.filter((r) => r.status === 200).length === 1, pair.map((r) => r.status).join(','));

db.prepare('update mfa_sessions set verified_at = ? where user_id = ?').run(Date.now() - 20 * 60_000, OWNER_ID);
check('stale sign-in needs a fresh code to change the policy', code(await second.call('PUT', '/mfa/settings', { reverifyAfterDays: 0 })) === 'MFA_STEP_UP');
check('stale sign-in needs a fresh code to switch an admin', code(await second.call('PUT', `/mfa/users/${OWNER_ID}/required`, { required: true })) === 'MFA_STEP_UP');
check('stale sign-in needs a fresh code to create recovery codes', code(await second.call('POST', '/mfa/recovery-codes')) === 'MFA_STEP_UP');
check('stale sign-in needs a fresh code to remove the app', code(await second.call('DELETE', '/mfa/factors/totp')) === 'MFA_STEP_UP');
await nextStep();
check('step-up with an app code', (await second.call('POST', '/mfa/step-up', { method: 'totp', code: totp(secret) })).status === 200);
check('then creating recovery codes works', (await second.call('POST', '/mfa/recovery-codes')).status === 200);

const other = await login();
await nextStep();
check('second device verifies', (await other.call('POST', '/mfa/verify', { method: 'totp', code: totp(secret) })).status === 200);
const replace = await second.call('POST', '/mfa/enroll/totp/start');
const newSecret = replace.json?.data?.secret;
check('replacing the app from a fresh sign-in', (await second.call('POST', '/mfa/enroll/totp/confirm', { code: totp(newSecret) })).status === 200);
check('replacing the app signs the other device out of MFA', (await other.call('GET', '/content-manager/init')).status === 403);
check('the replacing sign-in still works', (await second.call('GET', '/content-manager/init')).status === 200);

check('policy back to selected users', (await second.call('PUT', '/mfa/settings', { enforcement: 'users', roleIds: [], allowEmail: false, reverifyAfterDays: 0 })).status === 200);
check('policy changes keep the per-user list', (await second.call('GET', '/mfa/settings')).json?.data?.settings?.userIds?.includes(OWNER_ID));
const role = (await second.call('POST', '/admin/roles', { name: `MFA helper ${Date.now()}`, description: 'test' })).json?.data;
const setPerms = (actions) => second.call('PUT', `/admin/roles/${role.id}/permissions`, { permissions: actions.map((action) => ({ action, subject: null, conditions: [], properties: {} })) });
await setPerms(['plugin::mfa.settings.read', 'plugin::mfa.users.reset']);
const helperEmail = `helper${Date.now()}@example.com`;
const created = (await second.call('POST', '/admin/users', { firstname: 'Help', lastname: 'Er', email: helperEmail, roles: [role.id] })).json?.data;
const helper = new Client('helper');
const registered = await helper.call('POST', '/admin/register', { registrationToken: created.registrationToken, userInfo: { firstname: 'Help', lastname: 'Er', password: 'HelperPass123!' } });
helper.token = registered.json?.data?.token;
check('helper admin registered', Boolean(helper.token), JSON.stringify(registered.json));
check('helper without admin::users.read cannot list admins', (await helper.call('GET', '/mfa/users')).status === 403);
check('helper without admin::users.read cannot reset', (await helper.call('POST', `/mfa/users/${OWNER_ID}/reset`)).status === 403);
await setPerms(['plugin::mfa.settings.read', 'plugin::mfa.settings.update', 'plugin::mfa.users.reset', 'admin::users.read']);
const helper2 = await login(helperEmail, 'HelperPass123!', 'helper');
check('helper can read the users list', (await helper2.call('GET', '/mfa/users')).status === 200);
check('non-super-admin cannot reset a super admin', code(await helper2.call('POST', `/mfa/users/${OWNER_ID}/reset`)) === 'MFA_FORBIDDEN');
check('non-super-admin cannot switch a super admin off', code(await helper2.call('PUT', `/mfa/users/${OWNER_ID}/required`, { required: false })) === 'MFA_FORBIDDEN');
check('non-super-admin cannot turn MFA off', code(await helper2.call('PUT', '/mfa/settings', { active: false })) === 'MFA_FORBIDDEN');
check('policy body cannot change the per-user list', (await helper2.call('PUT', '/mfa/settings', { userIds: [] })).json?.data?.userIds?.includes(OWNER_ID));
check('helper switches themselves on', (await helper2.call('PUT', `/mfa/users/${created.id}/required`, { required: true })).status === 200);
check('reset of a missing user is 404', (await second.call('POST', '/mfa/users/999999/reset')).status === 404);
await helper2.call('POST', '/mfa/enroll/totp/start');
check('helper has an MFA row', Boolean(db.prepare('select id from mfa_users where user_id = ?').get(created.id)));
await second.call('DELETE', `/admin/users/${created.id}`);
check('deleting an admin deletes their MFA rows', !db.prepare('select id from mfa_users where user_id = ?').get(created.id));
check('deleting an admin drops them from the per-user list', !(await second.call('GET', '/mfa/settings')).json?.data?.settings?.userIds?.includes(created.id));
await second.call('DELETE', `/admin/roles/${role.id}`);

// --- Off means plain Strapi; on again asks the same sign-in
check('master switch off', (await second.call('PUT', '/mfa/settings', { active: false })).json?.data?.active === false);
const plain = await login();
s = await plain.call('GET', '/mfa/status');
check('off: a new sign-in needs no code', s.json?.data?.state === 'verified' && s.json.data.active === false, JSON.stringify(s.json?.data));
check('off: admin API open without a code', (await plain.call('GET', '/content-manager/init')).status === 200);
check('master switch back on', (await second.call('PUT', '/mfa/settings', { active: true })).json?.data?.active === true);
check('on again: that sign-in must now enter a code', code(await plain.call('GET', '/content-manager/init')) === 'MFA_REQUIRED');

// --- Sign-out ends MFA for that sign-in
const before = db.prepare('select count(*) as n from mfa_sessions where user_id = ?').get(OWNER_ID).n;
const out = await second.call('POST', '/admin/logout', {});
check('sign-out succeeds', out.status === 200, JSON.stringify(out.json));
const after = db.prepare('select count(*) as n from mfa_sessions where user_id = ?').get(OWNER_ID).n;
check('sign-out removes the MFA row of that sign-in', after < before, `${before} -> ${after}`);
check('signed-out token is refused', (await second.call('GET', '/content-manager/init')).status !== 200);

// --- Nothing else changes
check('public API untouched', (await fetch(BASE + '/api/nothing-here')).status === 404);
check('a garbage bearer reaches Strapi (401, not 403)', (await new Client().call('GET', '/content-manager/init', null, { token: 'garbage' })).status === 401);

console.log(`\nRESULT ${BASE} ${MODE}: ${pass} passed, ${failed} failed`);
// The browser test signs in with this app's TOTP secret; kept out of the log.
writeFileSync(path.join(APP_DIR, '.tmp', 'totp-secret'), newSecret);
process.exit(failed ? 1 : 0);
