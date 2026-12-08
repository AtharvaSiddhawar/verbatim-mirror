#!/usr/bin/env node
/**
 * Expanded end-to-end self-test harness for upgraded verbatim-mirror skill.
 */
import fs from 'node:fs';
import os from 'node:os';
import net from 'node:net';
import path from 'node:path';
import http from 'node:http';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const WORKSPACE_ROOT = path.resolve(SCRIPTS_DIR, '..', '..');

function assert(cond, msg) {
  if (!cond) throw new Error('SELF-TEST FAILED: ' + msg);
}

function findNodePathDirs() {
  const candidates = [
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
  const srv = http.createServer((req, res) => {
    const p = (req.url || '/').split('?')[0];
    if (p === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      return res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Fixture Home</title><link rel="icon" href="/assets/icon.png" type="image/png"><link rel="manifest" href="/app.webmanifest"><link rel="stylesheet" href="/assets/style.css"></head><body><header><button class="menu-toggle" aria-expanded="false" type="button">Menu</button><nav><a href="/about/">About</a></nav></header><main id="root"><h1>Fixture Mirror</h1><img src="/assets/icon.png" width="16" height="16" alt="icon"><form action="/contact.php" method="post"><button type="submit">Send</button></form></main><script type="module">import('/assets/lazy-chunk.js');</script></body></html>`);
    }
    if (p === '/about/') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      return res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>About Fixture</title><link rel="icon" href="/assets/icon.png" type="image/png"><link rel="stylesheet" href="/assets/style.css"></head><body><h1>About</h1><a href="${origin}/">Home</a></body></html>`);
    }
    if (p === '/about') {
      res.writeHead(301, { Location: `${origin}/about/`, 'Content-Type': 'text/html' });
      return res.end('<html><body>301 Moved</body></html>');
    }
    if (p === '/assets/style.css') {
      const body = Buffer.from('body{font-family:Arial,sans-serif;margin:24px;background:#ffffff;color:#111111}');
      res.writeHead(200, { 'Content-Type': 'text/css', 'Content-Length': body.length, ETag: '"css-v1"' });
      return res.end(req.method === 'HEAD' ? undefined : body);
    }
    if (p === '/assets/lazy-chunk.js') {
      const body = Buffer.from(`fetch('/assets/runtime-data.json'); export const ok = true;`);
      res.writeHead(200, { 'Content-Type': 'application/javascript', 'Content-Length': body.length, ETag: '"lazy-v1"' });
      return res.end(req.method === 'HEAD' ? undefined : body);
    }
    if (p === '/assets/runtime-data.json') {
      const body = Buffer.from(JSON.stringify({ hydrated: true }));
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': body.length, ETag: '"data-v1"' });
      return res.end(req.method === 'HEAD' ? undefined : body);
    }
    if (p === '/assets/icon.png') {
      res.writeHead(200, { 'Content-Type': 'image/png', 'Content-Length': TINY_PNG.length, ETag: '"icon-v1"' });
      return res.end(req.method === 'HEAD' ? undefined : TINY_PNG);
    }
    if (p === '/app.webmanifest') {
      const body = Buffer.from(JSON.stringify({ name: 'FixturePWA', icons: [{ src: '/assets/icon.png', sizes: '16x16', type: 'image/png' }] }));
      res.writeHead(200, { 'Content-Type': 'application/manifest+json', 'Content-Length': body.length, ETag: '"mf-v1"' });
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
  const scripts = ['detect_and_mirror.mjs', 'server_template.mjs', 'verify_parity.mjs', 'security_audit.mjs', 'test_skill.mjs'];
  for (const s of scripts) {
    execFileSync(process.execPath, ['--check', path.join(SCRIPTS_DIR, s)]);
  }
  console.log('[PASS] 1. Syntax check (node --check) on all 5 skill scripts');

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'verbatim-mirror-v2-'));
  let fixtureServer = null;
  let mirrorProc = null;

  try {
    const livePort = await getFreePort();
    const localPort = await getFreePort();
    const adminPort = await getFreePort();
    fixtureServer = await startFixtureOrigin(livePort);

    const webFrontend = path.join(tmpRoot, 'web', 'frontend');
    const webResp = path.join(tmpRoot, 'web', 'responses');
    const webArtifacts = path.join(tmpRoot, 'web', 'artifacts');
    const webDiffs = path.join(tmpRoot, 'web', 'diffs');

    // Phase 1: Hybrid static + Playwright runtime interception
    await runNode(path.join(SCRIPTS_DIR, 'detect_and_mirror.mjs'), [
      '--target', `http://127.0.0.1:${livePort}/`,
      '--frontend', webFrontend,
      '--responses', webResp,
      '--local-origin', `http://127.0.0.1:${localPort}`
    ]);

    const manifest = JSON.parse(fs.readFileSync(path.join(webResp, 'manifest.json'), 'utf8'));
    assert(manifest.targetType === 'spa-pwa', `Expected spa-pwa, got ${manifest.targetType}`);
    assert(fs.existsSync(path.join(webFrontend, 'assets', 'lazy-chunk.js')), 'Missing dynamically imported lazy-chunk.js');
    assert(fs.existsSync(path.join(webFrontend, 'assets', 'runtime-data.json')), 'Missing Playwright-intercepted runtime-data.json');
    console.log('[PASS] 2. Hybrid extraction captured static assets + runtime dynamic import() + JSON');

    // Incremental resume check
    const resumeRun = await runNode(path.join(SCRIPTS_DIR, 'detect_and_mirror.mjs'), [
      '--target', `http://127.0.0.1:${livePort}/`,
      '--frontend', webFrontend,
      '--responses', webResp,
      '--local-origin', `http://127.0.0.1:${localPort}`,
      '--resume'
    ]);
    const resumedManifest = JSON.parse(fs.readFileSync(path.join(webResp, 'manifest.json'), 'utf8'));
    assert(resumedManifest.skippedResumeCount >= 1, `Expected --resume to skip >=1 cached files, got ${resumedManifest.skippedResumeCount}`);
    console.log(`[PASS] 3. Incremental resume mode verified (resumed=${resumedManifest.skippedResumeCount})`);

    // Phase 2: Start hardened dual-port server with --handle-form-post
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
        '--handle-form-post'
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

    // Security checks on hardened server: double-encoded traversal, open redirect, live-endpoint POST vs GET 405
    const trav = await rawHttpGet('127.0.0.1', localPort, '/%252e%252e/backend/.env');
    assert(trav.status === 404, `Double-encoded traversal returned ${trav.status}`);
    const openRedir = await rawHttpGet('127.0.0.1', localPort, '//evil.com');
    assert(openRedir.status === 404, `Open redirect //evil.com returned ${openRedir.status}`);

    const postForm = await fetch(`http://127.0.0.1:${localPort}/contact.php`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Test Form' })
    });
    assert(postForm.status === 200 && (await postForm.json()).ok === true, 'Live endpoint POST persistence failed');
    const adminList = await (await fetch(`http://127.0.0.1:${adminPort}/api/admin/submissions`, {
      headers: { 'X-Admin-Key': adminKey }
    })).json();
    assert(adminList.submissions.length === 1, 'Expected 1 submission in isolated Port 3001 SQLite');
    console.log('[PASS] 4. Hardened server blocked double-encoded traversal + open redirect & persisted form POST');

    // Phase 3: Full 100% parity + interactive smoke check
    const verifyRes = await runNode(path.join(SCRIPTS_DIR, 'verify_parity.mjs'), [
      '--mode', 'web',
      '--live', `http://127.0.0.1:${livePort}`,
      '--local', `http://127.0.0.1:${localPort}`,
      '--manifest', path.join(webResp, 'manifest.json'),
      '--out', webArtifacts,
      '--diff-dir', webDiffs
    ]);
    assert(verifyRes.stdout.includes('100% Match'), 'Expected 100% Match in verify_parity');
    console.log('[PASS] 5. Full HTTP/DOM/Head/Pixel parity + interactive smoke check passed');

    // Diff PNG generation & failing selector diagnostics on intentional mismatch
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
        '--out', webArtifacts,
        '--diff-dir', webDiffs
      ],
      {},
      true
    );
    fs.writeFileSync(stylePath, origCss);
    assert(mismatchRes.code !== 0, 'Expected verify_parity to fail on intentional visual mismatch');
    assert(fs.existsSync(path.join(webDiffs, 'home_desktop_diff.png')), 'Expected home_desktop_diff.png in .mirror-diffs');
    assert(mismatchRes.stderr.includes('selector='), 'Expected failing DOM selector diagnostic in stderr');
    console.log('[PASS] 6. Visual diff diagnostics & .mirror-diffs PNG generation verified on intentional mismatch');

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
    console.log('[PASS] 7. App bundle verbatim mirroring & SHA-256 checksum parity verified');

    // Expanded Security Audit test (SSRF, Prototype Pollution, Cookie flags, High-Entropy secret, etc.)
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
      'SQL Injection',
      'Stored / DOM XSS',
      'Server-Side Request Forgery (SSRF)',
      'Prototype Pollution',
      'Insecure Cookie Flags',
      'High-Entropy Hardcoded Secret',
      'Timing Attack / Weak Auth',
      'Hardcoded Auth Fallback',
      'Exposed Admin Interface',
      'Permissive CORS',
      'Missing Body Size Limit',
      'Missing Rate Limiting',
      'CSV Formula Injection',
      'Insecure App Debug Flag',
      'Insecure Electron WebPreferences'
    ]) {
      assert(cats.has(expectedCat), `Scanner missed expected category: ${expectedCat}`);
    }
    assert(secOut.stdout.includes('Do you want me to apply these security fixes now?'), 'Permission gate missing');
    console.log(`[PASS] 8. Security scanner caught all ${secReport.count} fixture vulnerabilities (incl. SSRF, Prototype Pollution, High-Entropy Secret, Cookie Flags) & enforced Permission Gate`);

    if (fs.existsSync(path.join(WORKSPACE_ROOT, 'backend', 'server.js'))) {
      await runNode(path.join(SCRIPTS_DIR, 'security_audit.mjs'), [
        '--backend', path.join(WORKSPACE_ROOT, 'backend'),
        '--frontend', path.join(WORKSPACE_ROOT, 'frontend'),
        '--app-mirror', path.join(tmpRoot, 'none'),
        '--out', path.join(tmpRoot, 'real_sec_report.json'),
        '--fail-on-findings'
      ]);
      console.log('[PASS] 9. Hardened project backend passed security_audit.mjs with 0 vulnerabilities');
    }

    console.log('\nALL UPGRADED VERBATIM-MIRROR SELF-TESTS PASSED!');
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
