#!/usr/bin/env node
/**
 * End-to-end self-test harness for verbatim-mirror skill.
 * Tests:
 *   1. Syntax check (node --check) on all skill scripts.
 *   2. Website/SPA/PWA discovery, probing (200/301/403/404/405), mirroring, and Playwright+pixelmatch parity.
 *   3. App bundle verbatim extraction + SHA-256 checksum parity verification.
 *   4. Vulnerability scanner detection across backend, admin UI, and app manifests + Permission Gate output.
 *   5. Zero-finding confirmation on a hardened backend.
 */
import fs from 'node:fs';
import os from 'node:os';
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

function runNode(scriptPath, args, envExtra = {}) {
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
      if (code === 0) resolve(stdout);
      else reject(new Error(`Script ${path.basename(scriptPath)} exited with code ${code}:\n${stdout}\n${stderr}`));
    });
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

// 1x1 PNG buffer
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
      return res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Fixture Home</title><link rel="icon" href="/assets/icon.png" type="image/png"><link rel="manifest" href="/app.webmanifest"><link rel="stylesheet" href="/assets/style.css"></head><body><main id="root"><h1>Fixture Mirror</h1><img src="/assets/icon.png" width="16" height="16" alt="icon"><a href="/about/">About</a><form action="/contact.php" method="post"><button type="submit">Send</button></form></main></body></html>`);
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
      res.writeHead(200, { 'Content-Type': 'text/css' });
      return res.end('body{font-family:Arial,sans-serif;margin:24px;background:#fff;color:#111}');
    }
    if (p === '/assets/icon.png') {
      res.writeHead(200, { 'Content-Type': 'image/png' });
      return res.end(TINY_PNG);
    }
    if (p === '/app.webmanifest') {
      res.writeHead(200, { 'Content-Type': 'application/manifest+json' });
      return res.end(JSON.stringify({ name: 'FixturePWA', icons: [{ src: '/assets/icon.png', sizes: '16x16', type: 'image/png' }] }));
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
  // Step 1: node --check on all skill scripts
  const scripts = ['detect_and_mirror.mjs', 'server_template.mjs', 'verify_parity.mjs', 'security_audit.mjs', 'test_skill.mjs'];
  for (const s of scripts) {
    execFileSync(process.execPath, ['--check', path.join(SCRIPTS_DIR, s)]);
  }
  console.log('[PASS] Syntax check (node --check) on all 5 skill scripts');

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'verbatim-mirror-test-'));
  let fixtureServer = null;
  let mirrorProc = null;

  try {
    // Step 2: Website / SPA-PWA fixture test
    const livePort = await getFreePort();
    const localPort = await getFreePort();
    const adminPort = await getFreePort();
    fixtureServer = await startFixtureOrigin(livePort);

    const webFrontend = path.join(tmpRoot, 'web', 'frontend');
    const webResp = path.join(tmpRoot, 'web', 'responses');
    const webArtifacts = path.join(tmpRoot, 'web', 'artifacts');

    await runNode(path.join(SCRIPTS_DIR, 'detect_and_mirror.mjs'), [
      '--target', `http://127.0.0.1:${livePort}/`,
      '--frontend', webFrontend,
      '--responses', webResp,
      '--local-origin', `http://127.0.0.1:${localPort}`
    ]);

    const manifest = JSON.parse(fs.readFileSync(path.join(webResp, 'manifest.json'), 'utf8'));
    assert(manifest.targetType === 'spa-pwa', `Expected spa-pwa targetType, got ${manifest.targetType}`);
    assert(manifest.discovered200Routes.includes('/') && manifest.discovered200Routes.includes('/about/'), 'Missing discovered routes');
    assert(manifest.methodNotAllowed['/contact.php']?.status === 405, 'Missing 405 form probe');
    assert(manifest.directory403?.status === 403, 'Missing 403 directory probe');
    console.log('[PASS] Phase 1: Web/SPA-PWA detection, extraction & 200/301/403/404/405 probing');

    const np = findNodePathDirs().join(path.delimiter);
    let mirrorErr = '';
    let mirrorOut = '';
    mirrorProc = spawn(
      process.execPath,
      [
        path.join(SCRIPTS_DIR, 'server_template.mjs'),
        '--frontend', webFrontend,
        '--responses', webResp,
        '--port', String(localPort),
        '--admin-port', String(adminPort),
        '--db', path.join(tmpRoot, 'web', 'mirror.db')
      ],
      {
        env: {
          ...process.env,
          ...(np ? { NODE_PATH: np } : {}),
          ADMIN_KEY: 'self-test-strong-admin-key-2026-abcdef'
        },
        stdio: ['ignore', 'pipe', 'pipe']
      }
    );
    mirrorProc.stdout.on('data', d => { mirrorOut += d.toString(); });
    mirrorProc.stderr.on('data', d => { mirrorErr += d.toString(); });
    try {
      await waitForServer(`http://127.0.0.1:${localPort}/`);
      await waitForServer(`http://127.0.0.1:${adminPort}/api/health`);
    } catch (e) {
      throw new Error(`${e.message}\nServer stdout: ${mirrorOut}\nServer stderr: ${mirrorErr}`);
    }

    const verifyOut = await runNode(path.join(SCRIPTS_DIR, 'verify_parity.mjs'), [
      '--mode', 'web',
      '--live', `http://127.0.0.1:${livePort}`,
      '--local', `http://127.0.0.1:${localPort}`,
      '--manifest', path.join(webResp, 'manifest.json'),
      '--out', webArtifacts
    ]);
    assert(verifyOut.includes('100% Match'), 'Expected 100% Match in verify_parity output');
    console.log('[PASS] Phase 2 & 3: Dual-port server + Playwright/pixelmatch 100% parity verified');

    // Step 3: App Bundle SHA-256 test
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

    await runNode(path.join(SCRIPTS_DIR, 'detect_and_mirror.mjs'), [
      '--target', appSrc,
      '--app-out', appOut,
      '--responses', appResp
    ]);
    const appVerifyOut = await runNode(path.join(SCRIPTS_DIR, 'verify_parity.mjs'), [
      '--mode', 'app',
      '--source', appSrc,
      '--mirror', appOut,
      '--manifest', path.join(appResp, 'manifest.json'),
      '--out', appArt
    ]);
    assert(appVerifyOut.includes('100% PASS'), 'App SHA-256 verification failed');
    console.log('[PASS] Phase 1 & 3 (App Mode): Verbatim extraction + SHA-256 hash parity verified');

    // Step 4: Security Audit scanner + Permission Gate test on intentionally vulnerable fixture
    const vulnBackend = path.join(tmpRoot, 'vuln_backend');
    fs.mkdirSync(path.join(vulnBackend, 'admin'), { recursive: true });
    fs.writeFileSync(path.join(vulnBackend, 'server.js'), [
      "const express = require('express');",
      "const cors = require('cors');",
      "const adminApp = express();",
      "adminApp.use(cors({ origin: '*' }));",
      "adminApp.use(express.json());",
      "const key = process.env.ADMIN_KEY || 'weak-secret';",
      "function auth(req) { return req.get('X-Admin-Key') === key; }",
      "function q(db, id) { return db.prepare(`SELECT * FROM t WHERE id = ${id}`).all(); }",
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
    assert(secOut.includes('Do you want me to apply these security fixes now?'), 'Permission gate prompt missing');
    console.log(`[PASS] Phase 4: Security scanner detected all ${secReport.count} fixture vulnerabilities & enforced Permission Gate`);

    // Step 5: Verify clean pass (0 findings) on actual hardened ./backend/ if present
    if (fs.existsSync(path.join(WORKSPACE_ROOT, 'backend', 'server.js'))) {
      await runNode(path.join(SCRIPTS_DIR, 'security_audit.mjs'), [
        '--backend', path.join(WORKSPACE_ROOT, 'backend'),
        '--frontend', path.join(WORKSPACE_ROOT, 'frontend'),
        '--app-mirror', path.join(tmpRoot, 'none'),
        '--out', path.join(tmpRoot, 'real_sec_report.json'),
        '--fail-on-findings'
      ]);
      console.log('[PASS] Hardened project backend passed security_audit.mjs with 0 vulnerabilities');
    }

    console.log('\nALL VERBATIM-MIRROR SKILL SELF-TESTS PASSED!');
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
