#!/usr/bin/env node
/**
 * Dual-Port Strict Mirror & Isolated SQLite Backend Template (v4) for verbatim-mirror.
 *
 * Port 3000: Strict verbatim static mirror + header-aware RSC/Vary negotiation,
 *            HTTP 206 Partial Content byte-range streaming, /_ext/ CDN MIME replay,
 *            and optional offline API (--replay-api-mocks) & WS/SSE stream replay (--replay-streams).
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
    replayApiMocks: process.env.REPLAY_API_MOCKS === 'true',
    replayStreams: process.env.REPLAY_STREAMS === 'true',
    coopCoep: process.env.COOP_COEP === 'true'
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
    else if (k === '--replay-streams') { args.replayStreams = true; }
    else if (k === '--coop-coep') { args.coopCoep = true; }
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
    'vary',
    'accept-ranges',
    'cross-origin-opener-policy',
    'cross-origin-embedder-policy',
    'cross-origin-resource-policy',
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
const allLoadedMocks = fs.existsSync(apiMocksPath)
  ? JSON.parse(fs.readFileSync(apiMocksPath, 'utf8'))
  : [];
const apiMocks = allLoadedMocks.filter(m => m.isNegotiated || opts.replayApiMocks);

const wsMocksPath = path.join(RESP_DIR, manifest.wsMocksFile || 'ws_mocks.json');
const wsMocks = (opts.replayStreams && fs.existsSync(wsMocksPath))
  ? JSON.parse(fs.readFileSync(wsMocksPath, 'utf8'))
  : [];

const sseMocksPath = path.join(RESP_DIR, manifest.sseMocksFile || 'sse_mocks.json');
const sseMocks = (opts.replayStreams && fs.existsSync(sseMocksPath))
  ? JSON.parse(fs.readFileSync(sseMocksPath, 'utf8'))
  : [];

const cdnHeadersByLocalPath = new Map();
for (const cm of manifest.cdnMappings || []) {
  if (cm?.localPath && cm?.headers) cdnHeadersByLocalPath.set(cm.localPath, cm.headers);
}

const MIME_BY_EXT = {
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.wasm': 'application/wasm',
  '.mp4': 'video/mp4',
  '.webm': 'video/webm',
  '.mp3': 'audio/mpeg',
  '.wav': 'audio/wav',
  '.ogg': 'audio/ogg',
  '.pdf': 'application/pdf',
  '.bin': 'application/octet-stream'
};

function scoreHeaderVariant(candidate, method, pathWithQuery, pathname, bodyHash, reqHeaders) {
  if (candidate.method !== method) return -10000;
  const candPath = candidate.pathname || candidate.path;
  if (candPath !== pathname) return -10000;

  const vh = candidate.varyHeaders || {};
  const incRsc = String(reqHeaders['rsc'] || '').trim().toLowerCase();
  const candRsc = String(vh['rsc'] || '').trim().toLowerCase();
  if (Boolean(incRsc) !== Boolean(candRsc)) return -1000;
  if (incRsc && candRsc && incRsc !== candRsc) return -1000;

  const incHx = String(reqHeaders['hx-request'] || '').trim().toLowerCase();
  const candHx = String(vh['hx-request'] || '').trim().toLowerCase();
  if (Boolean(incHx) !== Boolean(candHx)) return -1000;

  const incTree = String(reqHeaders['next-router-state-tree'] || '').trim();
  const candTree = String(vh['next-router-state-tree'] || '').trim();
  if (Boolean(candTree) && incTree !== candTree) return -500;

  let score = 10;
  if (candidate.pathWithQuery === pathWithQuery) score += 100;
  else if ((candidate.query || '') === '' && pathWithQuery === pathname) score += 40;

  if (candidate.bodyHash === bodyHash) score += 50;
  else if (bodyHash && candidate.bodyHash && candidate.bodyHash !== bodyHash) score -= 20;

  const reqAccept = String(reqHeaders['accept'] || '').toLowerCase();
  const candAccept = String(vh['accept'] || '').toLowerCase();
  const candCt = String(candidate.headers?.['content-type'] || '').toLowerCase();

  if (reqAccept && reqAccept !== '*/*') {
    if (candAccept && reqAccept === candAccept) score += 80;
    else if (reqAccept.includes('application/json')) {
      if (candCt.includes('application/json') || candAccept.includes('application/json')) score += 60;
      else if (candCt.includes('text/html') || candCt.includes('text/x-component')) return -500;
    } else if (reqAccept.includes('text/x-component')) {
      if (candCt.includes('text/x-component') || candAccept.includes('text/x-component')) score += 60;
      else if (candCt.includes('text/html') || candCt.includes('application/json')) return -500;
    } else if (reqAccept.includes('text/html')) {
      if (candCt.includes('text/html') || candAccept.includes('text/html')) score += 60;
      else if (candCt.includes('application/json')) return -500;
    }
  } else if (candCt.includes('text/html')) {
    score += 5;
  }

  for (const [hk, hv] of Object.entries(vh)) {
    if (hk === 'accept') continue;
    const iv = String(reqHeaders[hk] || '').trim().toLowerCase();
    if (iv && iv === String(hv).trim().toLowerCase()) score += 40;
  }
  return score;
}

function buildWsFrame(payload, opcode = 0x1) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload ?? ''), 'utf8');
  const len = data.length;
  let hdr;
  if (len < 126) {
    hdr = Buffer.alloc(2);
    hdr[0] = 0x80 | opcode;
    hdr[1] = len;
  } else if (len < 65536) {
    hdr = Buffer.alloc(4);
    hdr[0] = 0x80 | opcode;
    hdr[1] = 126;
    hdr.writeUInt16BE(len, 2);
  } else {
    hdr = Buffer.alloc(10);
    hdr[0] = 0x80 | opcode;
    hdr[1] = 127;
    hdr.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([hdr, data]);
}

function parseWsFrames(buffer) {
  const frames = [];
  let offset = 0;
  while (offset + 2 <= buffer.length) {
    const b0 = buffer[offset];
    const b1 = buffer[offset + 1];
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let payloadLen = b1 & 0x7f;
    let pos = offset + 2;
    if (payloadLen === 126) {
      if (pos + 2 > buffer.length) break;
      payloadLen = buffer.readUInt16BE(pos);
      pos += 2;
    } else if (payloadLen === 127) {
      if (pos + 8 > buffer.length) break;
      payloadLen = Number(buffer.readBigUInt64BE(pos));
      pos += 8;
    }
    const maskLen = masked ? 4 : 0;
    if (pos + maskLen + payloadLen > buffer.length) break;
    const maskKey = masked ? buffer.subarray(pos, pos + 4) : null;
    pos += maskLen;
    const payload = Buffer.from(buffer.subarray(pos, pos + payloadLen));
    if (maskKey) {
      for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i % 4];
    }
    frames.push({ opcode, payload });
    offset = pos + payloadLen;
  }
  return { frames, remaining: buffer.subarray(offset) };
}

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

const isolationHeaders = { ...(manifest.isolationHeaders || {}) };
if (opts.coopCoep) {
  if (!isolationHeaders['cross-origin-opener-policy']) isolationHeaders['cross-origin-opener-policy'] = 'same-origin';
  if (!isolationHeaders['cross-origin-embedder-policy']) isolationHeaders['cross-origin-embedder-policy'] = 'require-corp';
  if (!isolationHeaders['cross-origin-resource-policy']) isolationHeaders['cross-origin-resource-policy'] = 'same-origin';
}
if (Object.keys(isolationHeaders).length > 0) {
  mirrorApp.use((_req, res, next) => {
    for (const [k, v] of Object.entries(isolationHeaders)) {
      if (v) res.setHeader(k, v);
    }
    next();
  });
}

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

// Header-Aware Negotiated Variants & Offline API/GraphQL Replay (recorded paths only)
if (apiMocks.length > 0) {
  const recordedPaths = new Set(apiMocks.map(m => m.pathname || m.path));
  mirrorApp.use((req, res, next) => {
    if (!recordedPaths.has(req.path)) return next();
    const method = req.method.toUpperCase();
    const pathWithQuery = req.originalUrl;

    const dispatchMock = (rawBody) => {
      const bodyHash = method === 'GET' ? '' : normalizeBodyHash(rawBody, req.get('content-type') || '');
      let best = null;
      let bestScore = -1;
      for (const m of apiMocks) {
        const s = scoreHeaderVariant(m, method, pathWithQuery, req.path, bodyHash, req.headers);
        if (s > bestScore) {
          bestScore = s;
          best = m;
        }
      }
      if (!best || bestScore <= 0) return next();
      res.status(best.status || 200);
      applyMirroredHeaders(res, best.headers);
      return res.send(best.responseBody);
    };

    if (method === 'GET' || method === 'HEAD') return dispatchMock('');
    return express.text({ type: '*/*', limit: '100kb' })(req, res, (err) => {
      if (err) return next(err);
      return dispatchMock(typeof req.body === 'string' ? req.body : '');
    });
  });
}

// Offline SSE (text/event-stream) replay ONLY for explicitly recorded stream endpoints
if (sseMocks.length > 0) {
  const sseByPath = new Map();
  for (const s of sseMocks) sseByPath.set(s.pathWithQuery, s);
  mirrorApp.use((req, res, next) => {
    if (req.method !== 'GET') return next();
    const stream = sseByPath.get(req.originalUrl) || sseMocks.find(s => s.pathname === req.path);
    if (!stream) return next();

    res.status(200);
    res.setHeader('Content-Type', stream.headers?.['content-type'] || 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    const timers = new Set();
    let closed = false;
    req.on('close', () => {
      closed = true;
      for (const t of timers) clearTimeout(t);
      timers.clear();
    });

    const events = Array.isArray(stream.events) ? stream.events : [];
    let prevT = 0;
    let cumDelay = 0;
    for (const ev of events) {
      const delta = Math.max(0, Math.min(200, (ev.tMs || 0) - prevT));
      prevT = ev.tMs || 0;
      cumDelay += delta;
      const timer = setTimeout(() => {
        timers.delete(timer);
        if (closed || res.writableEnded) return;
        let frame = '';
        if (ev.lastEventId) frame += `id: ${String(ev.lastEventId).replace(/[\r\n]/g, '')}\n`;
        if (ev.type && ev.type !== 'message') frame += `event: ${String(ev.type).replace(/[\r\n]/g, '')}\n`;
        for (const ln of String(ev.data ?? '').split(/\r?\n/)) {
          frame += `data: ${ln}\n`;
        }
        frame += '\n';
        res.write(frame);
      }, cumDelay);
      timers.add(timer);
    }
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

// HTTP 206 Partial Content byte-range streaming & /_ext/ mirrored CDN headers
mirrorApp.use((req, res, next) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') return next();
  const decodedPath = req._safeDecodedPath;
  const safeRel = path.normalize(decodedPath).replace(/^(\.\.(\/|\\|$))+/, '').replace(/^[/\\]+/, '');
  if (!safeRel) return next();
  const fullTarget = path.resolve(FRONTEND_DIR, safeRel);
  if (fullTarget !== FRONTEND_DIR && !fullTarget.startsWith(FRONTEND_DIR + path.sep)) {
    return send404(res);
  }
  if (!fs.existsSync(fullTarget)) return next();
  const st = fs.statSync(fullTarget);
  if (!st.isFile()) return next();

  const cdnHdrs = cdnHeadersByLocalPath.get(decodedPath);
  const ext = path.extname(fullTarget).toLowerCase();
  const mime = cdnHdrs?.['content-type'] || MIME_BY_EXT[ext] || 'application/octet-stream';
  res.setHeader('Accept-Ranges', 'bytes');

  const rangeHeader = req.headers.range;
  if (!rangeHeader) {
    if (cdnHdrs) applyMirroredHeaders(res, cdnHdrs);
    return next();
  }

  const total = st.size;
  const m = /^bytes=(\d*)-(\d*)$/i.exec(String(rangeHeader).trim());
  if (!m || (!m[1] && !m[2]) || total === 0) {
    res.status(416);
    res.setHeader('Content-Range', `bytes */${total}`);
    return res.end();
  }
  let start;
  let end;
  if (!m[1]) {
    const suffix = Number(m[2]);
    start = Math.max(0, total - suffix);
    end = total - 1;
  } else {
    start = Number(m[1]);
    end = m[2] ? Math.min(total - 1, Number(m[2])) : total - 1;
  }
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || start > end || start >= total) {
    res.status(416);
    res.setHeader('Content-Range', `bytes */${total}`);
    return res.end();
  }

  res.status(206);
  res.setHeader('Content-Range', `bytes ${start}-${end}/${total}`);
  res.setHeader('Content-Length', String(end - start + 1));
  res.setHeader('Content-Type', mime);
  if (cdnHdrs) {
    if (cdnHdrs['cache-control']) res.setHeader('Cache-Control', cdnHdrs['cache-control']);
  }
  if (req.method === 'HEAD') return res.end();
  const stream = fs.createReadStream(fullTarget, { start, end });
  stream.on('error', () => {
    if (!res.headersSent) res.status(500).end();
    else res.destroy();
  });
  return stream.pipe(res);
});

mirrorApp.use(
  express.static(FRONTEND_DIR, {
    index: false,
    redirect: false,
    etag: false,
    dotfiles: 'ignore',
    lastModified: true,
    setHeaders(res, filePath) {
      res.setHeader('Accept-Ranges', 'bytes');
      const rel = '/' + path.relative(FRONTEND_DIR, filePath).replace(/\\/g, '/');
      const cdnHdrs = cdnHeadersByLocalPath.get(rel);
      if (cdnHdrs) applyMirroredHeaders(res, cdnHdrs);
    }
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

const mirrorServer = mirrorApp.listen(opts.port, '127.0.0.1', () => {
  console.log(`Strict verbatim mirror listening on http://127.0.0.1:${opts.port}`);
});

if (wsMocks.length > 0) {
  mirrorServer.on('upgrade', (req, socket, head) => {
    try {
      const u = new URL(req.url || '/', `http://127.0.0.1:${opts.port}`);
      const mock = wsMocks.find(w => w.pathWithQuery === u.pathname + u.search) ||
        wsMocks.find(w => w.pathname === u.pathname);
      const wsKey = String(req.headers['sec-websocket-key'] || '').trim();
      if (!mock || !wsKey || isUnsafePath(u.pathname, u.pathname, u.pathname)) {
        socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
      }

      const accept = crypto.createHash('sha1').update(wsKey + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
      socket.write(
        'HTTP/1.1 101 Switching Protocols\r\n' +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
      );

      const inFrames = (mock.frames || []).filter(f => f.dir === 'in');
      const initialFrames = inFrames.filter(f => (f.afterOutIndex ?? -1) < 0);
      const reactiveFrames = inFrames.filter(f => (f.afterOutIndex ?? -1) >= 0);

      const timers = new Set();
      let closed = false;
      const cleanUp = () => {
        closed = true;
        for (const t of timers) clearTimeout(t);
        timers.clear();
      };
      socket.on('close', cleanUp);
      socket.on('error', cleanUp);

      let prevT = 0;
      let cumDelay = 0;
      for (const f of initialFrames) {
        const delta = Math.max(0, Math.min(180, (f.tMs || 0) - prevT));
        prevT = f.tMs || 0;
        cumDelay += delta;
        const payload = f.isBinary ? Buffer.from(f.payload, 'base64') : f.payload;
        if (cumDelay <= 15) {
          socket.write(buildWsFrame(payload, f.isBinary ? 0x2 : 0x1));
          continue;
        }
        const timer = setTimeout(() => {
          timers.delete(timer);
          if (closed || socket.destroyed) return;
          socket.write(buildWsFrame(payload, f.isBinary ? 0x2 : 0x1));
        }, cumDelay);
        timers.add(timer);
      }

      let outIdx = 0;
      let recvBuf = head && head.length ? Buffer.from(head) : Buffer.alloc(0);
      const processIncoming = (chunk) => {
        recvBuf = Buffer.concat([recvBuf, chunk]);
        const parsed = parseWsFrames(recvBuf);
        recvBuf = parsed.remaining;
        for (const fr of parsed.frames) {
          if (fr.opcode === 0x8) {
            if (!socket.destroyed) socket.end(buildWsFrame(Buffer.alloc(0), 0x8));
            cleanUp();
            return;
          }
          if (fr.opcode === 0x9) {
            if (!socket.destroyed) socket.write(buildWsFrame(fr.payload, 0xa));
            continue;
          }
          if (fr.opcode === 0x1 || fr.opcode === 0x2) {
            const matched = reactiveFrames.filter(f => f.afterOutIndex === outIdx);
            for (const rf of matched) {
              const payload = rf.isBinary ? Buffer.from(rf.payload, 'base64') : rf.payload;
              if (!socket.destroyed) socket.write(buildWsFrame(payload, rf.isBinary ? 0x2 : 0x1));
            }
            outIdx++;
          }
        }
      };

      if (recvBuf.length > 0) processIncoming(Buffer.alloc(0));
      socket.on('data', processIncoming);
    } catch {
      socket.destroy();
    }
  });
}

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
