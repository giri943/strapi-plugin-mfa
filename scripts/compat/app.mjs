#!/usr/bin/env node
/**
 * Creates a throwaway Strapi 5 app with this plugin installed, then tests it or runs it.
 *
 *   node scripts/compat/app.mjs create --strapi 5.0.0 --lang ts   # new app in .compat-5.0.0-ts
 *   node scripts/compat/app.mjs test   --strapi 5.0.0 --lang ts   # build, start, API tests
 *   node scripts/compat/app.mjs test   --strapi 5.0.0 --lang ts --ui   # also the browser tests
 *   node scripts/compat/app.mjs dev    --strapi 5.0.0 --lang ts   # strapi develop, to try it by hand
 *
 * `--strapi latest` resolves to the newest release. `--dir` picks another folder, `--port` another
 * port (default 1337), `--tarball` installs a given package instead of building this repo.
 * The test app signs in as owner@example.com / OwnerPass123!.
 */
import { execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..', '..');
const win = process.platform === 'win32';

const [command, ...argv] = process.argv.slice(2);
const flag = (name, fallback) => {
  const i = argv.indexOf(`--${name}`);
  return i === -1 ? fallback : argv[i + 1];
};
const has = (name) => argv.includes(`--${name}`);

const run = (cmd, args, cwd, input) =>
  execFileSync(cmd, args, { cwd, stdio: input === undefined ? 'inherit' : ['pipe', 'inherit', 'inherit'], input, shell: win });
const capture = (cmd, args, cwd) => execFileSync(cmd, args, { cwd, encoding: 'utf8', shell: win });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const fail = (message) => {
  console.error(message);
  process.exit(1);
};

const lang = flag('lang', 'ts');
if (!['js', 'ts'].includes(lang)) fail('--lang must be js or ts');
const requested = flag('strapi', 'latest');
if (!/^(latest|5\.\d+\.\d+)$/.test(requested)) fail('--strapi must be latest or a Strapi 5 version such as 5.0.0');
// Asked only when needed, so `test --dir` works offline.
const strapi = () => (requested === 'latest' ? capture('npm', ['view', '@strapi/strapi', 'version']).trim() : requested);
const dir = path.resolve(root, flag('dir') ?? `.compat-${strapi()}-${lang}`);
const port = Number(flag('port', 1337));
const strapiBin = () => path.join(dir, 'node_modules', '@strapi', 'strapi', 'bin', 'strapi.js');

const versionAtLeast = (version, min) => {
  const [a, b, c] = version.split(/[.-]/).map(Number);
  const [x, y, z] = min.split('.').map(Number);
  return a !== x ? a > x : b !== y ? b > y : c >= z;
};

function packPlugin() {
  const given = flag('tarball');
  if (given) return path.resolve(given);
  console.log('Building and packing the plugin…');
  run('npm', ['run', 'build'], root);
  const staging = path.join(os.tmpdir(), 'strapi-plugin-mfa-packs');
  mkdirSync(staging, { recursive: true });
  const out = capture('npm', ['pack', '--json', '--pack-destination', staging], root);
  const packed = path.join(staging, JSON.parse(out.slice(out.indexOf('[')))[0].filename);
  // A new file name each time, so npm never installs a cached older build.
  const unique = packed.replace(/\.tgz$/, `-${Date.now()}.tgz`);
  copyFileSync(packed, unique);
  rmSync(packed, { force: true });
  return unique;
}

function create() {
  if (existsSync(dir)) {
    if (!has('force')) fail(`${dir} exists. Add --force to replace it.`);
    rmSync(dir, { recursive: true, force: true });
  }
  const tarball = packPlugin();

  // Flags differ between create-strapi-app releases, so ask each one what it accepts.
  const version = strapi();
  const cli = `create-strapi-app@${version}`;
  const help = capture('npx', ['-y', cli, '--help'], os.tmpdir());
  const flags = [`--${lang}`, '--no-install', '--no-run', '--no-example', '--no-git-init', '--use-npm', '--skip-db'];
  for (const optional of ['--skip-cloud', '--non-interactive']) if (help.includes(optional)) flags.push(optional);
  console.log(`Creating a Strapi ${version} ${lang.toUpperCase()} app in ${dir}…`);
  // Older releases still ask one yes/no question; answer no.
  run('npx', ['-y', cli, dir, ...flags], os.tmpdir(), 'n\n');

  const pkgFile = path.join(dir, 'package.json');
  const pkg = JSON.parse(readFileSync(pkgFile, 'utf8'));
  pkg.dependencies['strapi-plugin-mfa'] = `file:${tarball}`;
  // Strapi's packages peer on ^5; npm would pick the newest, mixing two admins in one build.
  const strapiDeps = JSON.parse(capture('npm', ['view', `@strapi/strapi@${version}`, 'dependencies', '--json'], os.tmpdir()));
  for (const [name, range] of Object.entries(strapiDeps)) {
    if (name.startsWith('@strapi/') && /^\d+\.\d+\.\d+$/.test(range)) pkg.dependencies[name] ??= range;
  }
  writeFileSync(pkgFile, JSON.stringify(pkg, null, 2) + '\n');

  const pluginsFile = path.join(dir, 'config', `plugins.${lang}`);
  const pluginConfig = "{\n  mfa: { enabled: true, config: { encryptionKey: env('MFA_ENCRYPTION_KEY'), issuer: 'Compat CMS' } },\n}";
  // Newer TypeScript templates are strict, so type `env` the way the template's own config does.
  const serverConfig = readFileSync(path.join(dir, 'config', `server.${lang}`), 'utf8');
  const imports = (serverConfig.match(/^import type .*$/gm) ?? []).map((line) => `${line}\n\n`).join('');
  const envType = /\(\{ env \}: ([\w.]+)\)/.exec(serverConfig)?.[1];
  const params = envType ? `{ env }: ${envType}` : '{ env }';
  writeFileSync(pluginsFile, lang === 'ts' ? `${imports}export default (${params}) => (${pluginConfig});\n` : `module.exports = ({ env }) => (${pluginConfig});\n`);

  // The tests sign in many times a minute, which Strapi's own login limit would refuse.
  const adminFile = path.join(dir, 'config', `admin.${lang}`);
  writeFileSync(adminFile, readFileSync(adminFile, 'utf8').replace('=> ({', '=> ({\n  rateLimit: { enabled: false },'));

  const envFile = path.join(dir, '.env');
  const env = existsSync(envFile) ? readFileSync(envFile, 'utf8').replace(/^PORT=.*\n?/m, '') : '';
  const extra = `PORT=${port}\nMFA_ENCRYPTION_KEY=${randomBytes(24).toString('hex')}\nSTRAPI_TELEMETRY_DISABLED=true\n`;
  writeFileSync(envFile, `${env}${env && !env.endsWith('\n') ? '\n' : ''}${extra}`);

  console.log('Installing dependencies…');
  run('npm', ['install', '--no-audit', '--no-fund'], dir);
  console.log(`\nReady: ${dir}`);
}

const appPort = () => Number(/^PORT=(\d+)/m.exec(readFileSync(path.join(dir, '.env'), 'utf8'))?.[1] ?? 1337);

function installedStrapi() {
  if (!existsSync(strapiBin())) fail(`No Strapi app in ${dir}. Run the create command first.`);
  return JSON.parse(readFileSync(path.join(dir, 'node_modules', '@strapi', 'strapi', 'package.json'), 'utf8')).version;
}

const node = (script, args, extraEnv = {}) =>
  new Promise((resolve) => {
    const child = spawn(process.execPath, [script, ...args], { cwd: dir, stdio: 'inherit', env: { ...process.env, ...extraEnv } });
    child.on('exit', (code) => resolve(code ?? 1));
  });

async function test() {
  const version = installedStrapi();
  // Strapi 5.24 replaced the single admin token with sessions.
  const mode = versionAtLeast(version, '5.24.0') ? 'session' : 'token';
  const base = `http://localhost:${appPort()}`;
  console.log(`Strapi ${version} ${lang.toUpperCase()} (${mode} mode) on ${base}`);

  // Another server on this port would answer the health check and get the tests.
  if (await fetch(`${base}/_health`).then(() => true, () => false)) {
    fail(`Port ${appPort()} is already in use. Stop that server, or create the app again with another --port.`);
  }

  for (const stale of ['.tmp', 'dist', 'build', '.strapi', 'screenshots']) rmSync(path.join(dir, stale), { recursive: true, force: true });
  run(process.execPath, [strapiBin(), 'build'], dir);

  const logFile = path.join(dir, 'server.log');
  const server = spawn(process.execPath, [strapiBin(), 'start'], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
  const log = [];
  server.stdout.on('data', (d) => log.push(d));
  server.stderr.on('data', (d) => log.push(d));
  let exited = false;
  server.on('exit', () => (exited = true));

  let code = 1;
  try {
    let up = false;
    for (let i = 0; i < 120 && !exited && !up; i++) {
      up = await fetch(`${base}/_health`).then((r) => r.status === 204, () => false);
      if (!up) await sleep(2000);
    }
    if (!up) throw new Error('Strapi did not start; see server.log');

    code = await node(path.join(here, 'e2e.mjs'), [base, dir, mode]);
    if (has('ui')) {
      // Strapi 5.0.0 hangs on any full page reload, with or without this plugin.
      const skip = version !== '5.0.0' ? {} : { SKIP_RELOAD: `Strapi ${version} hangs on a full reload also without this plugin` };
      const ui = await node(path.join(here, 'ui.mjs'), [base, dir], skip);
      code = code || ui;
    }
  } catch (error) {
    console.error(error instanceof Error ? error.message : error);
    code = 1;
  } finally {
    server.kill();
    writeFileSync(logFile, Buffer.concat(log));
  }
  console.log(`\n${code ? 'FAILED' : 'PASSED'}: Strapi ${version} ${lang.toUpperCase()} (server log: ${logFile})`);
  process.exit(code);
}

function dev() {
  installedStrapi();
  console.log(`Admin: http://localhost:${appPort()}/admin`);
  run(process.execPath, [strapiBin(), 'develop'], dir);
}

const commands = { create, test, dev };
if (!commands[command]) fail('Usage: node scripts/compat/app.mjs <create|test|dev> --strapi <version|latest> --lang <js|ts> [--ui]');
await commands[command]();
