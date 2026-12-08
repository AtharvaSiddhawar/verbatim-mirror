#!/usr/bin/env node
/**
 * Comprehensive v3 end-to-end self-test harness for verbatim-mirror.
 * Covers:
 *   1. Syntax check (node --check) on all 6 .mjs scripts.
 *   2. Polite crawling (429 Retry-After backoff + custom User-Agent) & --auth storageState.
 *   3. Hybrid extraction (static + dynamic import() + API JSON + POST /graphql mocks).
 *   4. --export-editable (source-map recovery, formatted output, design-tokens.json, ./frontend/ immutability).
 *   5. Incremental --resume mode.
 *   6. Hardened dual-port server (double-encoded traversal, open redirect, --replay-api-mocks, --handle-form-post).
 *   7. Full HTTP/DOM/Head/Pixel parity + interactive smoke check (including auth-gated route).
 *   8. Visual diff diagnostics & .mirror-diffs PNG generation on intentional mismatch.
 *   9. App bundle verbatim mirroring & SHA-256 checksum parity.
 *  10. Expanded security scanner (SSRF, Prototype Pollution, Cookie flags, High-Entropy Secret, etc.) & Permission Gate.
 */
import fs from 'node:fs';
import os from 'node:os';
import net from 'node:net';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const SKILL_ROOT = path.resolve(SCRIPTS_DIR, '..');
const WORKSPACE_ROOT = path.resolve(SKILL_ROOT, '..');

function assert(cond, msg) {
  if (!cond) throw new Error('SELF-TEST FAILED: ' + msg);
}

function sha256File(p) {
  return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
}

function hashTree(root) {
  const map = {};
  function walk(d) {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.isFile()) map[path.relative(root, full).replace(/\\/g, '/')] = sha256File(full);
    }
  }
  walk(root);
  return map;
}

function findNodePathDirs() {
  const candidates = [
    path.join(SKILL_ROOT, 'node_modules'),
    path.join(WORKSPACE_ROOT, 'backend', 'node_modules'),
    path.join(WORKSPACE_ROOT, '.verify', 'node_modules'),
    path.join(os.homedir(), '.gemini', 'antigravity', 'brain', '737af736-766e-4aff-9595-8bf94d9ec670', 'scratch', 'verify-loop', 'node_modules')
  ];
  return candidates.filter(p => fs.existsSync(p));
}

function runNode(scriptPath, args, envExtra = {}, allowFailure = false) {
  const np = findNodePathDirs().join(path.delimiter);
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [scriptPath, ...args], {
      env: { ...process.env, ...(np ? { NODE_PATH: np } : {}), ...envExtra },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', d => { stdout += d.toString(); });
    child.stderr.on('data', d => { stderr += d.toString(); });
    child.on('error', reject);
    child.on('close', code => {
      if (code === 0 || allowFailure) resolve({ code, stdout, stderr });
      else reject(new Error(`Script ${path.basename(scriptPath)} exited with code ${code}:\n${stdout}\n${stderr}`));
    });
  });
}

function rawHttpGet(host, port, rawTarget) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host, port }, () => {
      sock.write(`GET ${rawTarget} HTTP/1.1\r\nHost: ${host}:${port}\r\nConnection: close\r\n\r\n`);
    });
    let raw = '';
    sock.setEncoding('utf8');
    sock.on('data', c => { raw += c; });
    sock.on('end', () => {
      const [head, ...rest] = raw.split('\r\n\r\n');
      const lines = head.split('\r\n');
      const status = Number(lines[0].split(' ')[1]);
      resolve({ status, head, body: rest.join('\r\n\r\n') });
    });
    sock.on('error', reject);
  });
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = http.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
    srv.on('error', reject);
  });
}

const TINY_PNG = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
  'base64'
);

async function startFixtureOrigin(port) {
  const origin = `http://127.0.0.1:${port}`;
  const html404 = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Not Found</title><link rel="icon" href="/assets/icon.png" type="image/png"><link rel="stylesheet" href="/assets/style.css"></head><body><h1>404 Missing</h1><a href="/">Home</a></body></html>`;
  let rateLimitHits = 0;
  let sawCustomUa = false;

  const sourceMapObj = {
    version: 3,
    sources: ['webpack:///./src/main.js'],
    sourcesContent: ['export function greet() {\n  return "recovered source";\n}\n'],
    names: [],
    mappings: 'AAAA'
  };

  const srv = http.createServer((req, res) => {
    const p = (req.url || '/').split('?')[0];
    if (req.headers['user-agent'] === 'MirrorBot/3.0') sawCustomUa = true;

    if (p === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      return res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Fixture Home</title><link rel="icon" href="/assets/icon.png" type="image/png"><link rel="manifest" href="/app.webmanifest"><link rel="stylesheet" href="/assets/style.css"></head><body><header><button class="menu-toggle" aria-expanded="false" type="button">Menu</button><nav><a href="/about/">About</a><a href="/private/">Private</a></nav></header><main id="root"><h1>Fixture Mirror</h1><div id="api-out"></div><img src="/assets/icon.png" width="16" height="16" alt="icon"><form action="/contact.php" method="post"><button type="submit">Send</button></form></main><script src="/assets/bundle.min.js"></script><script type="module">import('/assets/lazy-chunk.js');</script></body></html>`);
    }
    if (p === '/about/') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      return res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>About Fixture</title><link rel="icon" href="/assets/icon.png" type="image/png"><link rel="prefetch" href="/assets/rate-limited.json"><link rel="stylesheet" href="/assets/style.css"></head><body><h1>About</h1><a href="${origin}/">Home</a></body></html>`);
    }
    if (p === '/about') {
      res.writeHead(301, { Location: `${origin}/about/`, 'Content-Type': 'text/html' });
      return res.end('<html><body>301 Moved</body></html>');
    }
    if (p === '/private/') {
      const cookie = String(req.headers.cookie || '');
      if (!cookie.includes('session=valid-token')) {
        res.writeHead(401, { 'Content-Type': 'text/html' });
        return res.end('<html><body><h1>401 Unauthorized</h1></body></html>');
      }
      res.writeHead(200, { 'Content-Type': 'text/html' });
      return res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Private Area</title><link rel="icon" href="/assets/icon.png" type="image/png"><link rel="stylesheet" href="/assets/style.css"></head><body><h1>Authenticated Portal</h1></body></html>`);
    }
    if (p === '/private') {
      res.writeHead(301, { Location: `${origin}/private/`, 'Content-Type': 'text/html' });
      return res.end('<html><body>301 Moved</body></html>');
    }
    if (p === '/assets/style.css') {
      const body = Buffer.from(':root{--brand:#28163d}body{font-family:Arial,sans-serif;margin:24px;background:#ffffff;color:rgb(17,17,17);border-color:hsl(268,47%,16%)}@media (max-width:768px){body{margin:12px}}');
      res.writeHead(200, { 'Content-Type': 'text/css', 'Content-Length': body.length, ETag: '"css-v3"' });
      return res.end(req.method === 'HEAD' ? undefined : body);
    }
    if (p === '/assets/bundle.min.js') {
      const body = Buffer.from('window.__bundle=1;\n//# sourceMappingURL=bundle.min.js.map\n');
      res.writeHead(200, { 'Content-Type': 'application/javascript', 'Content-Length': body.length, ETag: '"bundle-v3"' });
      return res.end(req.method === 'HEAD' ? undefined : body);
    }
    if (p === '/assets/bundle.min.js.map') {
      const body = Buffer.from(JSON.stringify(sourceMapObj));
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': body.length, ETag: '"map-v3"' });
      return res.end(req.method === 'HEAD' ? undefined : body);
    }
    if (p === '/assets/lazy-chunk.js') {
      const body = Buffer.from(`
        (async () => {
          const r1 = await fetch('/api/items').then(r => r.json());
          const r2 = await fetch('/graphql', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ query: '{ courses { id name } }' })
          }).then(r => r.json());
          const el = document.getElementById('api-out');
          if (el) el.textContent = r1.items[0].name + ' | ' + r2.data.courses[0].name;
        })();
      `);
      res.writeHead(200, { 'Content-Type': 'application/javascript', 'Content-Length': body.length, ETag: '"lazy-v3"' });
      return res.end(req.method === 'HEAD' ? undefined : body);
    }
    if (p === '/assets/rate-limited.json') {
      rateLimitHits++;
      if (rateLimitHits === 1) {
        res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '1' });
        return res.end(JSON.stringify({ error: 'rate limited' }));
      }
      const body = Buffer.from(JSON.stringify({ polite: true }));
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': body.length, ETag: '"rl-v3"' });
      return res.end(req.method === 'HEAD' ? undefined : body);
    }
    if (p === '/api/items' && req.method === 'GET') {
      const body = Buffer.from(JSON.stringify({ items: [{ id: 1, name: 'JEE Foundation' }] }));
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': body.length });
      return res.end(body);
    }
    if (p === '/graphql' && req.method === 'POST') {
      const body = Buffer.from(JSON.stringify({ data: { courses: [{ id: 'c1', name: 'MHT-CET' }] } }));
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': body.length });
      return res.end(body);
    }
    if (p === '/assets/icon.png') {
      res.writeHead(200, { 'Content-Type': 'image/png', 'Content-Length': TINY_PNG.length, ETag: '"icon-v3"' });
      return res.end(req.method === 'HEAD' ? undefined : TINY_PNG);
    }
    if (p === '/app.webmanifest') {
      const body = Buffer.from(JSON.stringify({ name: 'FixturePWA', icons: [{ src: '/assets/icon.png', sizes: '16x16', type: 'image/png' }] }));
      res.writeHead(200, { 'Content-Type': 'application/manifest+json', 'Content-Length': body.length, ETag: '"mf-v3"' });
      return res.end(req.method === 'HEAD' ? undefined : body);
    }
    if (p === '/assets/') {
      res.writeHead(403, { 'Content-Type': 'text/html', 'Cache-Control': 'private, no-cache, no-store, must-revalidate, max-age=0' });
      return res.end('<html><body><h1>403 Forbidden</h1></body></html>');
    }
    if (p === '/contact.php') {
      res.writeHead(405, { 'Content-Type': 'text/html', Allow: 'POST' });
      return res.end('<html><body><h1>405 Method Not Allowed</h1></body></html>');
    }
    if (p === '/robots.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      return res.end(`User-agent: *\nAllow: /\nSitemap: ${origin}/sitemap.xml\n`);
    }
    if (p === '/sitemap.xml') {
      res.writeHead(200, { 'Content-Type': 'application/xml' });
      return res.end(`<?xml version="1.0"?><urlset><url><loc>${origin}/</loc></url><url><loc>${origin}/about/</loc></url></urlset>`);
    }
    if (p === '/404.html') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      return res.end(html404);
    }
    if (!p.endsWith('/')) {
      res.writeHead(301, { Location: `${origin}${p}/`, 'Content-Type': 'text/html' });
      return res.end('<html><body>301 Moved</body></html>');
    }
    res.writeHead(404, { 'Content-Type': 'text/html' });
    return res.end(html404);
  });
  await new Promise(resolve => srv.listen(port, '127.0.0.1', resolve));
  srv.getStats = () => ({ rateLimitHits, sawCustomUa });
  return srv;
}

async function waitForServer(url, timeoutMs = 25000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try {
      const r = await fetch(url);
      if (r.status > 0) return;
    } catch {}
    await new Promise(r => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function main() {
  const scripts = [
    'detect_and_mirror.mjs',
    'export_editable.mjs',
    'server_template.mjs',
    'verify_parity.mjs',
    'security_audit.mjs',
    'test_skill.mjs'
  ];
  for (const s of scripts) {
    execFileSync(process.execPath, ['--check', path.join(SCRIPTS_DIR, s)]);
  }
  console.log('[PASS] 1. Syntax check (node --check) on all 6 v3 scripts');

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'verbatim-mirror-v3-'));
  let fixtureServer = null;
  let mirrorProc = null;

  try {
    const livePort = await getFreePort();
    const localPort = await getFreePort();
    const adminPort = await getFreePort();
    fixtureServer = await startFixtureOrigin(livePort);

    // Verify /private/ rejects unauthenticated access (401)
    const unauthCheck = await fetch(`http://127.0.0.1:${livePort}/private/`);
    assert(unauthCheck.status === 401, `Expected 401 without cookie, got ${unauthCheck.status}`);

    const webFrontend = path.join(tmpRoot, 'web', 'frontend');
    const webResp = path.join(tmpRoot, 'web', 'responses');
    const webEditable = path.join(tmpRoot, 'web', 'editable');
    const webArtifacts = path.join(tmpRoot, 'web', 'artifacts');
    const webDiffs = path.join(tmpRoot, 'web', 'diffs');
    const authStatePath = path.join(tmpRoot, '.mirror-auth', 'storageState.json');

    fs.mkdirSync(path.dirname(authStatePath), { recursive: true });
    fs.writeFileSync(authStatePath, JSON.stringify({
      cookies: [{ name: 'session', value: 'valid-token', domain: '127.0.0.1', path: '/', httpOnly: false, secure: false, sameSite: 'Lax' }],
      origins: []
    }));

    // Run v3 detect_and_mirror with --auth, --delay-ms, --user-agent, and --export-editable
    await runNode(path.join(SCRIPTS_DIR, 'detect_and_mirror.mjs'), [
      '--target', `http://127.0.0.1:${livePort}/`,
      '--frontend', webFrontend,
      '--responses', webResp,
      '--editable-out', webEditable,
      '--local-origin', `http://127.0.0.1:${localPort}`,
      '--auth', authStatePath,
      '--delay-ms', '5',
      '--user-agent', 'MirrorBot/3.0',
      '--export-editable'
    ]);

    const stats = fixtureServer.getStats();
    assert(stats.sawCustomUa === true, 'Custom User-Agent header not received');
    assert(stats.rateLimitHits >= 2, `Expected 429 Retry-After backoff retry (>=2 hits), got ${stats.rateLimitHits}`);
    assert(fs.existsSync(path.join(webFrontend, 'assets', 'rate-limited.json')), 'rate-limited.json missing after 429 retry');
    console.log(`[PASS] 2. Polite crawling & 429 Retry-After backoff verified (hits=${stats.rateLimitHits}, custom UA confirmed)`);

    const manifest = JSON.parse(fs.readFileSync(path.join(webResp, 'manifest.json'), 'utf8'));
    assert(manifest.targetType === 'spa-pwa', `Expected spa-pwa, got ${manifest.targetType}`);
    assert(manifest.discovered200Routes.includes('/private/'), 'Auth-gated /private/ route was not mirrored as 200');
    assert(fs.existsSync(path.join(webFrontend, 'assets', 'lazy-chunk.js')), 'Missing lazy-chunk.js');

    const apiMocksPath = path.join(webResp, 'api_mocks.json');
    assert(fs.existsSync(apiMocksPath), 'api_mocks.json missing');
    const apiMocks = JSON.parse(fs.readFileSync(apiMocksPath, 'utf8'));
    assert(apiMocks.some(m => m.method === 'GET' && m.path === '/api/items'), 'GET /api/items mock missing');
    assert(apiMocks.some(m => m.method === 'POST' && m.path === '/graphql'), 'POST /graphql mock missing');
    console.log('[PASS] 3. Auth-gated route capture + hybrid runtime JS + API/GraphQL recording verified');

    // Verify --export-editable artifacts AND ./frontend/ immutability
    const frontendHashesBefore = hashTree(webFrontend);
    await runNode(path.join(SCRIPTS_DIR, 'export_editable.mjs'), ['--frontend', webFrontend, '--out', webEditable]);
    const frontendHashesAfter = hashTree(webFrontend);
    assert(JSON.stringify(frontendHashesBefore) === JSON.stringify(frontendHashesAfter), './frontend/ was modified during exportEditable!');
    assert(fs.existsSync(path.join(webEditable, 'src-recovered', 'src', 'main.js')), 'Source map src/main.js not recovered');
    assert(fs.existsSync(path.join(webEditable, 'formatted', 'assets', 'style.css')), 'Formatted CSS missing');
    const tokens = JSON.parse(fs.readFileSync(path.join(webEditable, 'design-tokens.json'), 'utf8'));
    assert(tokens.cssVariables['--brand'] === '#28163d' && tokens.colors.includes('#ffffff'), 'Design tokens missing expected values');
    assert(tokens.breakpoints.some(b => b.includes('768px')), 'Media query breakpoint missing in design-tokens.json');
    console.log('[PASS] 4. --export-editable recovered source map, formatted assets, extracted tokens & left ./frontend/ untouched');

    // Incremental --resume check
    await runNode(path.join(SCRIPTS_DIR, 'detect_and_mirror.mjs'), [
      '--target', `http://127.0.0.1:${livePort}/`,
      '--frontend', webFrontend,
      '--responses', webResp,
      '--local-origin', `http://127.0.0.1:${localPort}`,
      '--auth', authStatePath,
      '--resume'
    ]);
    const resumedManifest = JSON.parse(fs.readFileSync(path.join(webResp, 'manifest.json'), 'utf8'));
    assert(resumedManifest.skippedResumeCount >= 1, `Expected --resume to skip >=1 cached files, got ${resumedManifest.skippedResumeCount}`);
    console.log(`[PASS] 5. Incremental --resume verified (resumed=${resumedManifest.skippedResumeCount})`);

    // Start hardened dual-port server with --replay-api-mocks and --handle-form-post
    const np = findNodePathDirs().join(path.delimiter);
    const adminKey = 'self-test-strong-admin-key-2026-abcdef';
    let mirrorErr = '';
    mirrorProc = spawn(
      process.execPath,
      [
        path.join(SCRIPTS_DIR, 'server_template.mjs'),
        '--frontend', webFrontend,
        '--responses', webResp,
        '--port', String(localPort),
        '--admin-port', String(adminPort),
        '--db', path.join(tmpRoot, 'web', 'mirror.db'),
        '--handle-form-post',
        '--replay-api-mocks'
      ],
      {
        env: { ...process.env, ...(np ? { NODE_PATH: np } : {}), ADMIN_KEY: adminKey },
        stdio: ['ignore', 'ignore', 'pipe']
      }
    );
    mirrorProc.stderr.on('data', d => { mirrorErr += d.toString(); });
    try {
      await waitForServer(`http://127.0.0.1:${localPort}/`);
      await waitForServer(`http://127.0.0.1:${adminPort}/api/health`);
    } catch (e) {
      throw new Error(`${e.message}\nServer stderr: ${mirrorErr}`);
    }

    // Security + API replay checks on Port 3000
    assert((await rawHttpGet('127.0.0.1', localPort, '/%252e%252e/backend/.env')).status === 404, 'Double-encoded traversal failed');
    assert((await rawHttpGet('127.0.0.1', localPort, '//evil.com')).status === 404, 'Open redirect failed');

    const replayGet = await (await fetch(`http://127.0.0.1:${localPort}/api/items`)).json();
    const replayGql = await (await fetch(`http://127.0.0.1:${localPort}/graphql`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: '{   courses   { id name } }' })
    })).json();
    assert(replayGet.items?.[0]?.name === 'JEE Foundation', 'Offline GET /api/items replay failed');
    assert(replayGql.data?.courses?.[0]?.name === 'MHT-CET', 'Offline POST /graphql replay failed');

    const postForm = await fetch(`http://127.0.0.1:${localPort}/contact.php`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Test Form' })
    });
    assert(postForm.status === 200 && (await postForm.json()).ok === true, 'Form POST persistence failed');
    console.log('[PASS] 6. Hardened server verified: offline API/GraphQL replay + traversal/redirect blocking + SQLite form POST');

    // Full parity loop with --auth (including /private/ & API-hydrated #api-out DOM)
    const verifyRes = await runNode(path.join(SCRIPTS_DIR, 'verify_parity.mjs'), [
      '--mode', 'web',
      '--live', `http://127.0.0.1:${livePort}`,
      '--local', `http://127.0.0.1:${localPort}`,
      '--manifest', path.join(webResp, 'manifest.json'),
      '--auth', authStatePath,
      '--out', webArtifacts,
      '--diff-dir', webDiffs
    ]);
    assert(verifyRes.stdout.includes('100% Match'), 'Expected 100% Match in verify_parity');
    console.log('[PASS] 7. Full HTTP/DOM/Head/Auth/API/Pixel parity + interactive smoke check passed');

    // Visual diff PNG + failing selector diagnostic test
    const stylePath = path.join(webFrontend, 'assets', 'style.css');
    const origCss = fs.readFileSync(stylePath, 'utf8');
    fs.writeFileSync(stylePath, origCss.replace('#ffffff', '#ff0000'));
    const mismatchRes = await runNode(
      path.join(SCRIPTS_DIR, 'verify_parity.mjs'),
      [
        '--mode', 'web',
        '--live', `http://127.0.0.1:${livePort}`,
        '--local', `http://127.0.0.1:${localPort}`,
        '--manifest', path.join(webResp, 'manifest.json'),
        '--auth', authStatePath,
        '--out', webArtifacts,
        '--diff-dir', webDiffs
      ],
      {},
      true
    );
    fs.writeFileSync(stylePath, origCss);
    assert(mismatchRes.code !== 0 && fs.existsSync(path.join(webDiffs, 'home_desktop_diff.png')) && mismatchRes.stderr.includes('selector='), 'Visual mismatch diagnostic check failed');
    console.log('[PASS] 8. Visual diff diagnostics & .mirror-diffs PNG generation verified');

    // App Bundle SHA-256 test
    const appSrc = path.join(tmpRoot, 'app_src');
    const appOut = path.join(tmpRoot, 'app_mirror');
    const appResp = path.join(tmpRoot, 'app_resp');
    const appArt = path.join(tmpRoot, 'app_artifacts');
    fs.mkdirSync(path.join(appSrc, 'assets'), { recursive: true });
    fs.writeFileSync(path.join(appSrc, 'package.json'), JSON.stringify({ name: 'demo-electron', main: 'main.js', dependencies: { electron: '^30.0.0' } }));
    fs.writeFileSync(path.join(appSrc, 'main.js'), 'const win = { webPreferences: { nodeIntegration: true } };');
    fs.writeFileSync(path.join(appSrc, 'index.html'), '<!doctype html><html><body><img src="assets/icon.png"></body></html>');
    fs.writeFileSync(path.join(appSrc, 'assets', 'icon.png'), TINY_PNG);
    fs.writeFileSync(path.join(appSrc, 'AndroidManifest.xml'), '<manifest><application android:debuggable="true"></application></manifest>');

    await runNode(path.join(SCRIPTS_DIR, 'detect_and_mirror.mjs'), ['--target', appSrc, '--app-out', appOut, '--responses', appResp]);
    const appVerify = await runNode(path.join(SCRIPTS_DIR, 'verify_parity.mjs'), [
      '--mode', 'app',
      '--source', appSrc,
      '--mirror', appOut,
      '--manifest', path.join(appResp, 'manifest.json'),
      '--out', appArt
    ]);
    assert(appVerify.stdout.includes('100% PASS'), 'App SHA-256 verification failed');
    console.log('[PASS] 9. App bundle verbatim mirroring & SHA-256 parity verified');

    // Expanded Security Audit test
    const vulnBackend = path.join(tmpRoot, 'vuln_backend');
    fs.mkdirSync(path.join(vulnBackend, 'admin'), { recursive: true });
    fs.writeFileSync(path.join(vulnBackend, 'server.js'), [
      "const express = require('express');",
      "const cors = require('cors');",
      "const adminApp = express();",
      "adminApp.use(cors({ origin: '*' }));",
      "adminApp.use(express.json());",
      "const key = process.env.ADMIN_KEY || 'weak-secret';",
      "const api_key = 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789';",
      "function auth(req) { return req.get('X-Admin-Key') === key; }",
      "function q(db, id) { return db.prepare(`SELECT * FROM t WHERE id = ${id}`).all(); }",
      "adminApp.post('/proxy', (req, res) => fetch(req.body.url));",
      "adminApp.post('/merge', (req, res) => Object.assign({}, req.body));",
      "adminApp.get('/cookie', (req, res) => res.cookie('sid', '1'));",
      "adminApp.get('/api/admin/export', (req, res) => { res.setHeader('Content-Type', 'text/csv'); res.send('a,b'); });",
      "adminApp.listen(3001);"
    ].join('\n'));
    fs.writeFileSync(path.join(vulnBackend, 'admin', 'index.html'), '<script>document.body.innerHTML = userInput;</script>');

    const secOut = await runNode(path.join(SCRIPTS_DIR, 'security_audit.mjs'), [
      '--backend', vulnBackend,
      '--frontend', webFrontend,
      '--app-mirror', appOut,
      '--out', path.join(tmpRoot, 'sec_report.json')
    ]);
    const secReport = JSON.parse(fs.readFileSync(path.join(tmpRoot, 'sec_report.json'), 'utf8'));
    const cats = new Set(secReport.findings.map(f => f.category));
    for (const expectedCat of [
      'SQL Injection', 'Stored / DOM XSS', 'Server-Side Request Forgery (SSRF)', 'Prototype Pollution',
      'Insecure Cookie Flags', 'High-Entropy Hardcoded Secret', 'Timing Attack / Weak Auth',
      'Hardcoded Auth Fallback', 'Exposed Admin Interface', 'Permissive CORS', 'Missing Body Size Limit',
      'Missing Rate Limiting', 'CSV Formula Injection', 'Insecure App Debug Flag', 'Insecure Electron WebPreferences'
    ]) {
      assert(cats.has(expectedCat), `Scanner missed expected category: ${expectedCat}`);
    }
    assert(secOut.stdout.includes('Do you want me to apply these security fixes now?'), 'Permission gate missing');
    console.log(`[PASS] 10. Security scanner detected all ${secReport.count} fixture vulnerabilities & enforced Permission Gate`);

    if (fs.existsSync(path.join(WORKSPACE_ROOT, 'backend', 'server.js'))) {
      await runNode(path.join(SCRIPTS_DIR, 'security_audit.mjs'), [
        '--backend', path.join(WORKSPACE_ROOT, 'backend'),
        '--frontend', path.join(WORKSPACE_ROOT, 'frontend'),
        '--app-mirror', path.join(tmpRoot, 'none'),
        '--out', path.join(tmpRoot, 'real_sec_report.json'),
        '--fail-on-findings'
      ]);
      console.log('[PASS] 11. Hardened project backend passed security_audit.mjs with 0 vulnerabilities');
    }

    console.log('\nALL VERBATIM-MIRROR V3 SELF-TESTS PASSED!');
  } finally {
    if (mirrorProc && !mirrorProc.killed) {
      await new Promise(resolve => {
        mirrorProc.once('close', resolve);
        mirrorProc.kill();
        setTimeout(resolve, 2000);
      });
    }
    if (fixtureServer) fixtureServer.close();
    try {
      fs.rmSync(tmpRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 150 });
    } catch {}
  }
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
