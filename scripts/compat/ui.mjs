// Drives the real Strapi 5 admin UI through MFA sign-in and the plugin pages.
// Usage: node ui.mjs <baseUrl> <appDir>  (scripts/compat/app.mjs runs it)
// Uses Chrome or Edge from CHROME_PATH, or the usual install location.
import fs from 'node:fs';
import path from 'node:path';
import { createHmac } from 'node:crypto';
import puppeteer from 'puppeteer-core';

const [BASE, APP_DIR] = process.argv.slice(2);
const SECRET = fs.readFileSync(path.join(APP_DIR, '.tmp', 'totp-secret'), 'utf8').trim();
const OUT = path.join(APP_DIR, 'screenshots');
const EMAIL = 'owner@example.com';
const PASSWORD = 'OwnerPass123!';
fs.mkdirSync(OUT, { recursive: true });

let pass = 0;
let failed = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : failed++;
  console.log(`${cond ? 'PASS' : 'FAIL'}  UI ${name}${!cond && extra ? '  ' + extra : ''}`);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const b32 = (s) => { const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = 0, val = 0; const out = []; for (const c of s.replace(/=+$/, '')) { val = (val << 5) | A.indexOf(c); bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } } return Buffer.from(out); };
const totp = () => { const step = Math.floor(Date.now() / 30000); const c = Buffer.alloc(8); c.writeBigUInt64BE(BigInt(step)); const d = createHmac('sha1', b32(SECRET)).update(c).digest(); const o = d[d.length - 1] & 15; return String((d.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0'); };
// Client-side navigation, as when an admin clicks a link in the admin.
const goInApp = (page, to) => page.evaluate((url) => { history.pushState({}, '', url); dispatchEvent(new PopStateEvent('popstate')); }, to);
const nextStep = () => sleep(30_000 - (Date.now() % 30_000) + 400);

async function signInFlow(browser, rememberMe) {
  const label = rememberMe ? 'remember me' : 'session only';
  const context = await browser.createBrowserContext();
  const page = await context.newPage();
  await page.setViewport({ width: 1280, height: 860 });
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  let renewals = 0;
  page.on('request', (r) => { if (r.method() === 'POST' && /\/admin\/(renew-token|access-token)$/.test(r.url())) renewals++; });

  await page.goto(`${BASE}/admin/auth/login`, { waitUntil: 'networkidle2' });
  await page.waitForSelector('input[name="email"]', { timeout: 60_000 });
  await page.type('input[name="email"]', EMAIL);
  await page.type('input[name="password"]', PASSWORD);
  if (rememberMe) await page.click('button[role="checkbox"][name="rememberMe"], input[name="rememberMe"]').catch(() => {});
  await page.click('button[type="submit"]');

  const landed = await page
    .waitForFunction(() => location.pathname === '/admin/mfa', { timeout: 30_000 })
    .then(() => true, () => false);
  check(`${label}: sign-in lands on the MFA page`, landed, page.url());
  if (!landed) {
    await page.screenshot({ path: path.join(OUT, `fail-${rememberMe ? 'remember' : 'session'}.png`) });
    await context.close();
    return;
  }
  const where = await page.evaluate(() => ({
    local: Boolean(localStorage.getItem('jwtToken')),
    session: Boolean(sessionStorage.getItem('jwtToken')),
    cookie: document.cookie.includes('jwtToken='),
  }));
  console.log(`      token stored in: ${Object.keys(where).filter((k) => where[k]).join(',') || 'nowhere'}`);
  await page.waitForSelector('#code', { timeout: 15_000 });
  await page.screenshot({ path: path.join(OUT, `challenge-${rememberMe ? 'remember' : 'session'}.png`) });

  await nextStep();
  await page.type('#code', totp());
  const back = await page
    .waitForFunction(() => !location.pathname.startsWith('/admin/mfa') && !location.pathname.startsWith('/admin/auth'), { timeout: 30_000 })
    .then(() => true, () => false);
  check(`${label}: right code returns to the admin`, back, page.url());

  // The admin must stay put: no bounce back to the MFA page once verified.
  renewals = 0;
  await sleep(4000);
  check(`${label}: no token renewal loop`, renewals <= 2, `${renewals} renewals in 4s`);
  check(`${label}: admin stays signed in after MFA`, !page.url().includes('/admin/mfa') && !page.url().includes('/auth/login'), page.url());
  await page.screenshot({ path: path.join(OUT, `home-${rememberMe ? 'remember' : 'session'}.png`) });

  if (!rememberMe) {
    await goInApp(page, '/admin/settings/mfa/policy');
    const policy = await page
      .waitForFunction(() => document.body.innerText.includes('Admin users') && document.body.innerText.includes('Who must use two-step verification'), { timeout: 30_000 })
      .then(() => true, () => false);
    check('settings page renders policy and users', policy);
    await page.screenshot({ path: path.join(OUT, 'settings.png'), fullPage: true });

    // Change and save the policy through the UI.
    const reverify = await page.$('input[name="reverifyAfterDays"]');
    if (reverify) {
      await reverify.click({ clickCount: 3 });
      await reverify.type('3');
      const [saveButton] = await page.$$('xpath/.//button[normalize-space(.)="Save"]');
      await saveButton.click();
      const saved = await page
        .waitForFunction(() => document.body.innerText.includes('settings saved'), { timeout: 15_000 })
        .then(() => true, () => false);
      check('settings save from the UI', saved);
    } else {
      check('settings page has the re-verify field', false);
    }

    await goInApp(page, '/admin/settings/mfa/account');
    const account = await page
      .waitForFunction(() => location.pathname === '/admin/mfa/account' && document.querySelector('.rows'), { timeout: 30_000 })
      .then(() => true, () => false);
    check('account link opens the MFA account page', account, page.url());
    await page.screenshot({ path: path.join(OUT, 'account.png') });

    // A full reload keeps the verified sign-in.
    if (process.env.SKIP_RELOAD) {
      console.log(`SKIP  UI reload check: ${process.env.SKIP_RELOAD}`);
    } else {
      await page.goto(`${BASE}/admin/settings/mfa/policy`, { waitUntil: 'networkidle2' });
      const reloaded = await page
        .waitForFunction(() => document.body.innerText.includes('Who must use two-step verification'), { timeout: 30_000 })
        .then(() => true, () => false);
      check('full reload keeps the verified sign-in', reloaded, page.url());
    }
  }

  check(`${label}: no page errors`, errors.length === 0, errors.join(' | '));
  await context.close();
}

const BROWSERS = {
  win32: ['C:/Program Files/Google/Chrome/Application/chrome.exe', 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe'],
  darwin: ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'],
  linux: ['/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'],
};
const executablePath = process.env.CHROME_PATH || (BROWSERS[process.platform] ?? []).find((p) => fs.existsSync(p));

(async () => {
  if (!executablePath) throw new Error('No Chrome or Edge found; set CHROME_PATH.');
  const browser = await puppeteer.launch({ executablePath, headless: true, args: process.platform === 'linux' ? ['--no-sandbox'] : [] });
  try {
    await signInFlow(browser, false);
    await signInFlow(browser, true);
  } finally {
    await browser.close();
  }
  console.log(`\nUI RESULT ${BASE}: ${pass} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
