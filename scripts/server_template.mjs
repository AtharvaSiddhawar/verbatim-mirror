#!/usr/bin/env node
/**
 * Dual-Port Strict Mirror & Isolated SQLite Backend Template (v3) for verbatim-mirror.
 *
 * Port 3000: Strict verbatim static mirror + optional offline API/GraphQL replay (--replay-api-mocks).
 * Port 3001: Isolated SQLite API + CSP-hardened Admin Console bound strictly to 127.0.0.1.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);

function resolvePkg(name) {
  const skillRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const candidates = [
    process.cwd(),
    skillRoot,
    path.resolve(process.cwd(), 'backend'),
    path.dirname(fileURLToPath(import.meta.url))
  ];
  for (const base of candidates) {
    try {
      return require(require.resolve(name, { paths: [base] }));
    } catch {}
  }
  return require(name);
}

const express = resolvePkg('express');
const rateLimit = resolvePkg('express-rate-limit');

function parseArgs(argv) {
  const args = {
    frontend: './frontend',
    responses: './backend/static_responses',
    port: Number(process.env.PORT || 3000),
    adminPort: Number(process.env.ADMIN_PORT || 3001),
    dbPath: process.env.DB_PATH || './backend/data/mirror.db',
    withBackend: false,
    handleFormPost: process.env.HANDLE_FORM_POST === 'true',
    replayApiMocks: process.env.REPLAY_API_MOCKS === 'true'
  };
  for (let i = 2; i < argv.length; i++) {
    const k = argv[i];
    const v = argv[i + 1];
    if (k === '--frontend' && v) { args.frontend = v; i++; }
    else if (k === '--responses' && v) { args.responses = v; i++; }
    else if (k === '--port' && v) { args.port = Number(v); i++; }
    else if (k === '--admin-port' && v) { args.adminPort = Number(v); i++; }
    else if (k === '--db' && v) { args.dbPath = v; i++; }
    else if (k === '--with-backend') { args.withBackend = true; }
    else if (k === '--handle-form-post') { args.handleFormPost = true; }
    else if (k === '--replay-api-mocks') { args.replayApiMocks = true; }
  }
  return args;
}

function readOptional(filePath, fallback = '') {
  return fs.existsSync(filePath) ? fs.readFileSync(filePath, 'utf8') : fallback;
}

function applyMirroredHeaders(res, headers = {}) {
  const forward = [
    'allow',
    'cache-control',
    'pragma',
    'x-content-type-options',
    'x-frame-options',
    'referrer-policy',
    'permissions-policy',
    'content-type'
  ];
  for (const key of forward) {
    if (headers[key]) res.setHeader(key, headers[key]);
  }
}

function normalizeBodyHash(rawBody, contentType = '') {
  const s = String(rawBody || '').trim();
  if (!s) return '';
  if (contentType.includes('json') || s.startsWith('{') || s.startsWith('[')) {
    try {
      const parsed = JSON.parse(s);
      if (parsed && typeof parsed === 'object' && typeof parsed.query === 'string') {
        parsed.query = parsed.query.replace(/\s+/g, ' ').trim();
      }
      const canonical = JSON.stringify(parsed, Object.keys(parsed || {}).sort());
      return crypto.createHash('sha256').update(Buffer.from(canonical, 'utf8')).digest('hex');
    } catch {}
  }
  return crypto.createHash('sha256').update(Buffer.from(s, 'utf8')).digest('hex');
}

const SENSITIVE_PATH_RE = /(^|\/)\.(env|git|hg|svn|htaccess|htpasswd|ds_store)(\/|$)|\.(db|db-wal|db-shm|sqlite|sqlite3|sql|bak|swp|log|pem|key)$/i;

function decodeMulti(raw) {
  let cur = String(raw || '');
  for (let i = 0; i < 3; i++) {
    try {
      const next = decodeURIComponent(cur);
      if (next === cur) return cur;
      cur = next;
    } catch {
      return null;
    }
  }
  return cur;
}

function isUnsafePath(rawUrl, decodedOnce, decodedMulti) {
  const pathOnly = String(rawUrl || '').split('?')[0];
  if (decodedOnce === null || decodedMulti === null) return true;
  for (const candidate of [pathOnly, decodedOnce, decodedMulti]) {
    if (candidate.includes('\0')) return true;
    if (candidate.includes('\\')) return true;
    if (candidate.startsWith('//')) return true;
    if (candidate.split('/').some(s => s === '..' || s === '.')) return true;
    if (SENSITIVE_PATH_RE.test(candidate)) return true;
  }
  return false;
}

const opts = parseArgs(process.argv);
const FRONTEND_DIR = path.resolve(opts.frontend);
const RESP_DIR = path.resolve(opts.responses);
const MANIFEST_PATH = path.join(RESP_DIR, 'manifest.json');
const manifest = fs.existsSync(MANIFEST_PATH) ? JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8')) : {};

const HTML_301 = readOptional(
  path.join(RESP_DIR, manifest.redirect301?.file || '301-template.html'),
  '<html><body><h1>301 Moved Permanently</h1></body></html>'
);
const HTML_403 = readOptional(
  path.join(RESP_DIR, manifest.directory403?.file || '403.html'),
  '<html><body><h1>403 Forbidden</h1></body></html>'
);
const HTML_404_PATH = path.join(FRONTEND_DIR, '404.html');

const apiMocksPath = path.join(RESP_DIR, manifest.apiMocksFile || 'api_mocks.json');
const apiMocks = (opts.replayApiMocks && fs.existsSync(apiMocksPath))
  ? JSON.parse(fs.readFileSync(apiMocksPath, 'utf8'))
  : [];

const submitLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { ok: false, error: 'Too many submissions. Please try again shortly.' }
});

const hasForms = Array.isArray(manifest.discoveredForms) && manifest.discoveredForms.length > 0;
const backendEnabled = opts.withBackend || opts.handleFormPost || hasForms || process.env.ENABLE_BACKEND === 'true';
let db = null;
if (backendEnabled) {
  const Database = resolvePkg('better-sqlite3');
  const dbPath = path.resolve(opts.dbPath);
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  db = new Database(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS submissions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      form_type TEXT NOT NULL DEFAULT 'general',
      payload_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'new',
      notes TEXT NOT NULL DEFAULT '',
      ip_address TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);
}

// ============================================================================
// PORT 3000: Strict Verbatim Static Mirror
// ============================================================================
const mirrorApp = express();
mirrorApp.disable('x-powered-by');

function send404(res) {
  if (fs.existsSync(HTML_404_PATH)) {
    return res.status(404).type('text/html').sendFile(HTML_404_PATH);
  }
  const fallback404 = path.join(RESP_DIR, manifest.custom404?.file || '404.html');
  if (fs.existsSync(fallback404)) {
    return res.status(404).type('text/html').sendFile(fallback404);
  }
  return res.status(404).type('text/plain').send('Not Found');
}

mirrorApp.use((req, res, next) => {
  let decodedOnce = null;
  try {
    decodedOnce = decodeURIComponent(req.path);
  } catch {
    decodedOnce = null;
  }
  const decodedMulti = decodeMulti(req.originalUrl.split('?')[0]);
  if (isUnsafePath(req.originalUrl, decodedOnce, decodedMulti)) {
    return send404(res);
  }
  req._safeDecodedPath = decodedOnce;
  next();
});

// Offline API / GraphQL replay ONLY for explicitly recorded endpoints
if (apiMocks.length > 0) {
  const recordedPaths = new Set(apiMocks.map(m => m.path));
  mirrorApp.use((req, res, next) => {
    if (!recordedPaths.has(req.path)) return next();
    const method = req.method.toUpperCase();
    const pathWithQuery = req.originalUrl;

    const dispatchMock = (rawBody) => {
      const bodyHash = method === 'GET' ? '' : normalizeBodyHash(rawBody, req.get('content-type') || '');
      const match =
        apiMocks.find(m => m.method === method && m.pathWithQuery === pathWithQuery && m.bodyHash === bodyHash) ||
        apiMocks.find(m => m.method === method && m.path === req.path && m.bodyHash === bodyHash) ||
        apiMocks.find(m => m.method === method && m.path === req.path);
      if (!match) return next();
      res.status(match.status || 200);
      applyMirroredHeaders(res, match.headers);
      return res.send(match.responseBody);
    };

    if (method === 'GET' || method === 'HEAD') return dispatchMock('');
    return express.text({ type: '*/*', limit: '100kb' })(req, res, (err) => {
      if (err) return next(err);
      return dispatchMock(typeof req.body === 'string' ? req.body : '');
    });
  });
}

for (const [routePath, meta] of Object.entries(manifest.methodNotAllowed || {})) {
  const body = readOptional(path.join(RESP_DIR, meta.file));
  if (opts.handleFormPost && db) {
    mirrorApp.post(
      routePath,
      submitLimiter,
      express.json({ limit: '100kb' }),
      express.urlencoded({ extended: false, limit: '100kb' }),
      (req, res) => {
        const payload = (req.body && typeof req.body === 'object' && !Array.isArray(req.body)) ? req.body : {};
        const info = db.prepare(
          'INSERT INTO submissions (form_type, payload_json, ip_address) VALUES (?, ?, ?)'
        ).run(routePath.replace(/^\/+/, '').slice(0, 64) || 'form', JSON.stringify(payload), String(req.socket.remoteAddress || ''));
        return res.status(200).json({ ok: true, id: info.lastInsertRowid, message: 'Submission saved.' });
      }
    );
  } else {
    mirrorApp.post(routePath, submitLimiter, (_req, res) => {
      res.status(meta.status || 405);
      applyMirroredHeaders(res, meta.headers);
      res.send(body);
    });
  }
  mirrorApp.all(routePath, (_req, res) => {
    res.status(meta.status || 405);
    applyMirroredHeaders(res, meta.headers);
    res.send(body);
  });
}

for (const [routePath, meta] of Object.entries(manifest.specialOverrides || {})) {
  const body = readOptional(path.join(RESP_DIR, meta.file));
  mirrorApp.get(routePath, (_req, res) => {
    res.status(meta.status || 200);
    applyMirroredHeaders(res, meta.headers);
    res.send(body);
  });
}

mirrorApp.use(
  express.static(FRONTEND_DIR, {
    index: false,
    redirect: false,
    etag: false,
    dotfiles: 'ignore',
    lastModified: true
  })
);

mirrorApp.use((req, res) => {
  const decodedPath = req._safeDecodedPath;
  const safeRel = path.normalize(decodedPath).replace(/^(\.\.(\/|\\|$))+/, '').replace(/^[/\\]+/, '');
  const fullTarget = path.resolve(FRONTEND_DIR, safeRel);
  if (fullTarget !== FRONTEND_DIR && !fullTarget.startsWith(FRONTEND_DIR + path.sep)) {
    return send404(res);
  }

  if (manifest.trailingSlashRedirect !== false && !decodedPath.endsWith('/')) {
    const rawHost = String(req.get('host') || '');
    const safeHost = /^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(rawHost) ? rawHost : `localhost:${opts.port}`;
    const safePath = '/' + req.path.replace(/^[/\\]+/, '').replace(/[\r\n]/g, '');
    const rawQuery = req.url.includes('?') ? req.url.slice(req.url.indexOf('?')).replace(/[\r\n]/g, '') : '';
    const location = `http://${safeHost}${safePath}/${rawQuery}`;
    try {
      if (new URL(location).origin !== `http://${safeHost}`) return send404(res);
    } catch {
      return send404(res);
    }
    res.status(manifest.redirect301?.status || 301);
    res.setHeader('Location', location);
    res.setHeader('Content-Type', 'text/html');
    return res.send(HTML_301);
  }

  const indexFile = path.join(fullTarget, 'index.html');
  if (fs.existsSync(indexFile) && fs.statSync(indexFile).isFile()) {
    return res.status(200).type('text/html').sendFile(indexFile);
  }

  if (fs.existsSync(fullTarget) && fs.statSync(fullTarget).isDirectory()) {
    const isAssetDir = !Array.isArray(manifest.assetDirs) || manifest.assetDirs.includes(decodedPath);
    if (!isAssetDir) return send404(res);
    res.status(manifest.directory403?.status || 403);
    applyMirroredHeaders(res, manifest.directory403?.headers || {
      'cache-control': 'private, no-cache, no-store, must-revalidate, max-age=0',
      pragma: 'no-cache',
      'content-type': 'text/html'
    });
    return res.send(HTML_403);
  }

  if (manifest.spaFallback === true && fs.existsSync(path.join(FRONTEND_DIR, 'index.html'))) {
    return res.status(200).type('text/html').sendFile(path.join(FRONTEND_DIR, 'index.html'));
  }

  return send404(res);
});

mirrorApp.use((err, _req, res, _next) => {
  if (res.headersSent) return;
  if (err && err.type === 'entity.too.large') return res.status(413).type('text/plain').send('Payload too large.');
  if (err instanceof SyntaxError && err.status === 400 && 'body' in err) return res.status(400).type('text/plain').send('Malformed request body.');
  console.error('[mirror] Internal error:', err?.message || 'Unknown error');
  return res.status(500).type('text/plain').send('Internal server error.');
});

mirrorApp.listen(opts.port, '127.0.0.1', () => {
  console.log(`Strict verbatim mirror listening on http://127.0.0.1:${opts.port}`);
});

// ============================================================================
// PORT 3001: Isolated SQLite API + Admin Console (127.0.0.1 only)
// ============================================================================
if (backendEnabled && db) {
  const helmet = resolvePkg('helmet');
  const cors = resolvePkg('cors');

  const ADMIN_KEY = String(process.env.ADMIN_KEY || '');
  if (!ADMIN_KEY || ADMIN_KEY.length < 24 || /^(change-me|replace-with)/i.test(ADMIN_KEY)) {
    console.error('FATAL: ADMIN_KEY environment variable must be set to a strong secret (>= 24 chars).');
    process.exit(1);
  }

  const adminApp = express();
  adminApp.disable('x-powered-by');
  adminApp.use(helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'"],
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        frameAncestors: ["'none'"]
      }
    },
    crossOriginEmbedderPolicy: false
  }));
  adminApp.use(cors({
    origin(origin, cb) {
      if (!origin || origin === `http://localhost:${opts.port}`) return cb(null, true);
      return cb(null, false);
    },
    methods: ['GET', 'POST', 'PATCH', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'X-Admin-Key']
  }));
  adminApp.use(express.json({ limit: '100kb' }));
  adminApp.use(express.urlencoded({ extended: false, limit: '100kb' }));
  adminApp.use('/api/', rateLimit({ windowMs: 15 * 60 * 1000, max: 150, standardHeaders: true, legacyHeaders: false }));
  adminApp.use('/api/admin/', rateLimit({ windowMs: 15 * 60 * 1000, max: 10, skipSuccessfulRequests: true, standardHeaders: true, legacyHeaders: false }));

  function requireAdmin(req, res, next) {
    const provided = String(req.get('X-Admin-Key') || '');
    if (!provided) return res.status(401).json({ ok: false, error: 'Unauthorized' });
    const providedHash = crypto.createHash('sha256').update(provided).digest();
    const expectedHash = crypto.createHash('sha256').update(ADMIN_KEY).digest();
    if (!crypto.timingSafeEqual(providedHash, expectedHash)) {
      return res.status(401).json({ ok: false, error: 'Unauthorized' });
    }
    next();
  }

  adminApp.get('/api/health', (_req, res) => {
    db.prepare('SELECT 1').get();
    res.json({ ok: true, status: 'healthy', db: 'connected' });
  });

  adminApp.post('/api/submissions', submitLimiter, (req, res) => {
    const body = req.body;
    if (!req.is('application/json') || !body || typeof body !== 'object' || Array.isArray(body)) {
      return res.status(400).json({ ok: false, error: 'Expected JSON object payload' });
    }
    const formType = String(body.formType || 'general').replace(/[\r\n\0]/g, '').slice(0, 64);
    const info = db.prepare(
      'INSERT INTO submissions (form_type, payload_json, ip_address) VALUES (?, ?, ?)'
    ).run(formType, JSON.stringify(body), String(req.socket.remoteAddress || ''));
    res.status(201).json({ ok: true, id: info.lastInsertRowid });
  });

  adminApp.get('/api/admin/submissions', requireAdmin, (_req, res) => {
    const rows = db.prepare('SELECT * FROM submissions ORDER BY id DESC').all();
    res.json({ ok: true, submissions: rows });
  });

  adminApp.patch('/api/admin/submissions/:id', requireAdmin, (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ ok: false, error: 'Invalid ID' });
    const status = String(req.body?.status || 'new').slice(0, 32);
    const notes = String(req.body?.notes || '').slice(0, 2000);
    const info = db.prepare(
      "UPDATE submissions SET status = ?, notes = ?, updated_at = datetime('now') WHERE id = ?"
    ).run(status, notes, id);
    if (!info.changes) return res.status(404).json({ ok: false, error: 'Not found' });
    res.json({ ok: true, item: db.prepare('SELECT * FROM submissions WHERE id = ?').get(id) });
  });

  adminApp.get('/api/admin/export', requireAdmin, (_req, res) => {
    const rows = db.prepare('SELECT * FROM submissions ORDER BY id DESC').all();
    const esc = (v) => {
      let s = String(v ?? '');
      if (/^[\s\t\r\n]*[=+\-@]|^[=+\-@\t\r]/.test(s)) s = `'${s}`;
      return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const header = 'id,form_type,status,notes,payload_json,created_at,updated_at';
    const lines = rows.map(r => [r.id, r.form_type, r.status, r.notes, r.payload_json, r.created_at, r.updated_at].map(esc).join(','));
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="submissions.csv"');
    res.send([header, ...lines].join('\r\n'));
  });

  adminApp.get('/admin.js', (_req, res) => {
    res.type('application/javascript; charset=utf-8').send(`'use strict';
let key='';
const out=document.getElementById('out');
const exp=document.getElementById('exp');
function mk(t,txt){const e=document.createElement(t);if(txt!==undefined)e.textContent=String(txt);return e;}
document.getElementById('f').addEventListener('submit',async e=>{
  e.preventDefault();key=document.getElementById('k').value;
  const r=await fetch('/api/admin/submissions',{headers:{'X-Admin-Key':key}});
  if(!r.ok){out.textContent='Unauthorized';return;}
  const d=await r.json();exp.hidden=false;
  const tbl=mk('table');const hr=mk('tr');
  ['ID','Type','Status','Payload','Created'].forEach(h=>hr.appendChild(mk('th',h)));
  tbl.appendChild(hr);
  d.submissions.forEach(x=>{
    const tr=mk('tr');
    tr.append(mk('td',x.id),mk('td',x.form_type),mk('td',x.status));
    const ptd=mk('td');ptd.appendChild(mk('pre',x.payload_json));
    tr.append(ptd,mk('td',x.created_at));
    tbl.appendChild(tr);
  });
  out.replaceChildren(tbl);
});
exp.addEventListener('click',async()=>{
  const r=await fetch('/api/admin/export',{headers:{'X-Admin-Key':key}});
  const b=await r.blob();const a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='submissions.csv';a.click();
});`);
  });

  adminApp.get(['/', '/admin', '/admin/'], (_req, res) => {
    res.type('text/html; charset=utf-8').send(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Local Submissions Admin</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem;background:#f8fafc;color:#0f172a}
table{width:100%;border-collapse:collapse;background:#fff;margin-top:1rem}th,td{border:1px solid #e2e8f0;padding:8px 10px;text-align:left;font-size:14px}
th{background:#f1f5f9}input,button{padding:8px 12px;font:inherit}</style></head>
<body><h1>Local Submissions Console (Port ${opts.adminPort})</h1>
<form id="f"><input id="k" type="password" placeholder="X-Admin-Key" required> <button type="submit">Load</button>
<button id="exp" type="button" hidden>Export CSV</button></form>
<div id="out"></div>
<script src="/admin.js" defer></script></body></html>`);
  });

  adminApp.use((err, _req, res, _next) => {
    if (res.headersSent) return;
    if (err && err.type === 'entity.too.large') return res.status(413).json({ ok: false, error: 'Payload too large' });
    if (err instanceof SyntaxError && err.status === 400 && 'body' in err) return res.status(400).json({ ok: false, error: 'Malformed JSON' });
    console.error('[adminApp] Internal error:', err?.message || 'Unknown error');
    res.status(500).json({ ok: false, error: 'Internal server error' });
  });

  adminApp.listen(opts.adminPort, '127.0.0.1', () => {
    console.log(`Isolated SQLite API & Admin Console listening on http://127.0.0.1:${opts.adminPort}/admin`);
  });
}
