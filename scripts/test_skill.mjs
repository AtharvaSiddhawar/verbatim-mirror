#!/usr/bin/env node
/**
 * Comprehensive v5 end-to-end self-test harness & Complex-App Benchmark for verbatim-mirror.
 * Covers:
 *   1-11. All v3 regression checks (syntax, polite 429 crawl, --auth, API/GraphQL, --export-editable,
 *         --resume, dual-port security, parity/smoke, .mirror-diffs, app SHA-256, security audit + gate).
 *  12-16. v4 Complex-App Benchmark (CDN --mirror-cdn, Vary/RSC, WS/SSE replay, Shadow DOM/iframe/Worker, HTTP 206, air-gapped offline).
 *  17-21. v5 REA Bridge, Heavy Runtimes, Behavioral Synthesis & Improvement Sandbox:
 *         COOP/COEP + client storage schema, WASM inspector, Native Binary REA bridge + fallback,
 *         Stateful CRUD contract inference + --verify, and --diff-sandbox + --allow-diff-selectors.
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
  if (fs.existsSync(path.join(SKILL_ROOT, 'node_modules'))) return [];
  const candidates = [
    path.join(WORKSPACE_ROOT, 'backend', 'node_modules'),
    path.join(WORKSPACE_ROOT, '.verify', 'node_modules')
  ];
  const first = candidates.find(p => fs.existsSync(p));
  return first ? [first] : [];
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

async function waitForServer(url, timeoutMs = 60000) {
  const end = Date.now() + timeoutMs;
  let lastErr = '';
  while (Date.now() < end) {
    try {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 3000);
      const r = await fetch(url, { signal: ctrl.signal });
      clearTimeout(t);
      if (r.status > 0) return;
    } catch (e) {
      lastErr = e?.cause?.message || e?.message || String(e);
    }
    await new Promise(r => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url} (lastErr=${lastErr})`);
}

function makeWsFrame(strOrBuf, opcode = 0x1, mask = false) {
  const data = Buffer.isBuffer(strOrBuf) ? strOrBuf : Buffer.from(String(strOrBuf), 'utf8');
  const len = data.length;
  const maskBit = mask ? 0x80 : 0x00;
  let hdr;
  if (len < 126) {
    hdr = Buffer.alloc(2);
    hdr[0] = 0x80 | opcode;
    hdr[1] = maskBit | len;
  } else {
    hdr = Buffer.alloc(4);
    hdr[0] = 0x80 | opcode;
    hdr[1] = maskBit | 126;
    hdr.writeUInt16BE(len, 2);
  }
  if (!mask) return Buffer.concat([hdr, data]);
  const key = crypto.randomBytes(4);
  const masked = Buffer.from(data);
  for (let i = 0; i < masked.length; i++) masked[i] ^= key[i % 4];
  return Buffer.concat([hdr, key, masked]);
}

function readWsFrames(buf) {
  const out = [];
  let off = 0;
  while (off + 2 <= buf.length) {
    const opcode = buf[off] & 0x0f;
    const masked = (buf[off + 1] & 0x80) !== 0;
    let len = buf[off + 1] & 0x7f;
    let pos = off + 2;
    if (len === 126) {
      if (pos + 2 > buf.length) break;
      len = buf.readUInt16BE(pos);
      pos += 2;
    }
    const maskLen = masked ? 4 : 0;
    if (pos + maskLen + len > buf.length) break;
    const maskKey = masked ? buf.subarray(pos, pos + 4) : null;
    pos += maskLen;
    const payload = Buffer.from(buf.subarray(pos, pos + len));
    if (maskKey) for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i % 4];
    out.push({ opcode, text: payload.toString('utf8') });
    off = pos + len;
  }
  return { frames: out, rest: buf.subarray(off) };
}

async function startCdnOrigin(port) {
  let hits = 0;
  const srv = http.createServer((req, res) => {
    hits++;
    const p = (req.url || '/').split('?')[0];
    if (p === '/cdn/theme.css') {
      const body = Buffer.from('.cdn-box{border:2px solid #28163d;padding:8px;background:url(/cdn/badge.png) no-repeat right center;color:#111}');
      res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8', 'Content-Length': body.length });
      return res.end(req.method === 'HEAD' ? undefined : body);
    }
    if (p === '/cdn/widget.js') {
      const body = Buffer.from(`window.__cdnReady=true;document.addEventListener('DOMContentLoaded',()=>{const el=document.getElementById('cdn-out');if(el)el.textContent='CDN-Loaded';});`);
      res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8', 'Content-Length': body.length });
      return res.end(req.method === 'HEAD' ? undefined : body);
    }
    if (p === '/cdn/badge.png') {
      res.writeHead(200, { 'Content-Type': 'image/png', 'Content-Length': TINY_PNG.length });
      return res.end(req.method === 'HEAD' ? undefined : TINY_PNG);
    }
    res.writeHead(404);
    return res.end('Not found');
  });
  await new Promise(r => srv.listen(port, '127.0.0.1', r));
  return { server: srv, getHits: () => hits };
}

async function startComplexOrigin(appPort, cdnOrigin) {
  const origin = `http://127.0.0.1:${appPort}`;
  const html404 = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>404</title></head><body><h1>Not Found</h1></body></html>';
  const rangePayload = Buffer.from('0123456789ABCDEF'.repeat(16), 'utf8'); // 256 bytes
  const sseClients = new Set();
  const wsSockets = new Set();

  const srv = http.createServer((req, res) => {
    const p = (req.url || '/').split('?')[0];

    if (p === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Complex Enterprise Tier</title>
<link rel="icon" href="/media/avatar.png" type="image/png">
<link rel="stylesheet" href="/assets/app.css">
<link rel="stylesheet" href="${cdnOrigin}/cdn/theme.css">
<script src="${cdnOrigin}/cdn/widget.js" defer></script>
</head><body>
<header><nav><a href="/app-data">AppData</a><a href="/media/sample.bin" hidden>Sample</a></nav></header>
<main class="cdn-box">
  <h1>Complex Mirror Benchmark</h1>
  <img src="${cdnOrigin}/cdn/badge.png" width="16" height="16" alt="cdn">
  <div id="cdn-out">pending</div>
  <div id="rsc-out">pending</div>
  <div id="json-out">pending</div>
  <div id="worker-out">pending</div>
  <div id="ws-out">pending</div>
  <div id="sse-out">pending</div>
  <complex-card id="card"></complex-card>
  <iframe id="subframe" src="/frame/" width="240" height="50" style="border:1px solid #ccc"></iframe>
</main>
<script>
class ComplexCard extends HTMLElement {
  constructor() {
    super();
    const sr = this.attachShadow({ mode: 'open' });
    sr.innerHTML = '<style>.sc{color:rgb(40,22,61);font-size:15px}</style><div class="sc">Shadow Root Ready <img src="/media/avatar.png" width="16" height="16" alt="av"></div>';
  }
}
customElements.define('complex-card', ComplexCard);

(async () => {
  const rsc = await fetch('/app-data', { headers: { 'RSC': '1' } }).then(r => r.text());
  document.getElementById('rsc-out').textContent = rsc;

  const js = await fetch('/app-data', { headers: { 'Accept': 'application/json' } }).then(r => r.json());
  document.getElementById('json-out').textContent = js.variant;

  const w = new Worker('/assets/calc.worker.js');
  w.onmessage = (e) => { document.getElementById('worker-out').textContent = 'worker=' + e.data; };
  w.postMessage(21);

  const wsProto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(wsProto + '//' + location.host + '/ws/ticker');
  const wsMsgs = [];
  ws.addEventListener('open', () => ws.send('ping'));
  ws.addEventListener('message', (ev) => {
    wsMsgs.push(ev.data);
    document.getElementById('ws-out').textContent = wsMsgs.join('|');
  });

  const es = new EventSource('/sse/events');
  const sseMsgs = [];
  es.addEventListener('status', (ev) => {
    sseMsgs.push('status:' + ev.data);
    document.getElementById('sse-out').textContent = sseMsgs.join('|');
  });
  es.onmessage = (ev) => {
    sseMsgs.push('msg:' + ev.data);
    document.getElementById('sse-out').textContent = sseMsgs.join('|');
  };
})();
</script>
</body></html>`);
    }

    if (p === '/frame/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Subframe</title><link rel="icon" href="/media/avatar.png" type="image/png"></head><body style="margin:4px;font-family:Arial,sans-serif;color:#28163d"><span>Iframe Content Loaded</span></body></html>');
    }

    if (p === '/frame') {
      res.writeHead(301, { Location: `${origin}/frame/`, 'Content-Type': 'text/html' });
      return res.end('<html><body>301</body></html>');
    }

    if (p === '/app-data') {
      const rsc = String(req.headers['rsc'] || '');
      const acc = String(req.headers['accept'] || '');
      if (rsc === '1') {
        const b = Buffer.from('0:["$","div",null,{"children":"RSC-Payload-v4"}]', 'utf8');
        res.writeHead(200, { 'Content-Type': 'text/x-component; charset=utf-8', Vary: 'RSC, Accept', 'Content-Length': b.length });
        return res.end(b);
      }
      if (acc.includes('application/json')) {
        const b = Buffer.from(JSON.stringify({ variant: 'json-negotiated', ok: true }), 'utf8');
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', Vary: 'RSC, Accept', 'Content-Length': b.length });
        return res.end(b);
      }
      const b = Buffer.from('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>App Data HTML</title><link rel="icon" href="/media/avatar.png" type="image/png"></head><body><h1>HTML Negotiated Variant</h1></body></html>', 'utf8');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', Vary: 'RSC, Accept', 'Content-Length': b.length });
      return res.end(b);
    }

    if (p === '/assets/app.css') {
      const b = Buffer.from('body{font-family:Arial,sans-serif;margin:16px;background:#fff;color:#111}');
      res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8', 'Content-Length': b.length });
      return res.end(b);
    }

    if (p === '/assets/calc.worker.js') {
      const b = Buffer.from("importScripts('/assets/worker-lib.js');\nself.onmessage=(e)=>self.postMessage(self.doubleVal(e.data));\n");
      res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8', 'Content-Length': b.length });
      return res.end(b);
    }

    if (p === '/assets/worker-lib.js') {
      const b = Buffer.from('self.doubleVal = function(n){ return n * 2; };\n');
      res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8', 'Content-Length': b.length });
      return res.end(b);
    }

    if (p === '/media/avatar.png') {
      res.writeHead(200, { 'Content-Type': 'image/png', 'Content-Length': TINY_PNG.length });
      return res.end(TINY_PNG);
    }

    if (p === '/media/sample.bin') {
      const total = rangePayload.length;
      const range = req.headers.range;
      res.setHeader('Accept-Ranges', 'bytes');
      if (range) {
        const m = /^bytes=(\d+)-(\d+)$/.exec(String(range));
        if (!m) {
          res.writeHead(416, { 'Content-Range': `bytes */${total}` });
          return res.end();
        }
        const s = Number(m[1]);
        const e = Math.min(total - 1, Number(m[2]));
        if (s > e || s >= total) {
          res.writeHead(416, { 'Content-Range': `bytes */${total}` });
          return res.end();
        }
        const slice = rangePayload.subarray(s, e + 1);
        res.writeHead(206, { 'Content-Range': `bytes ${s}-${e}/${total}`, 'Content-Length': slice.length, 'Content-Type': 'application/octet-stream' });
        return res.end(slice);
      }
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': total });
      return res.end(rangePayload);
    }

    if (p === '/sse/events') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
      res.write('id: 1\nevent: status\ndata: {"live":true}\n\n');
      const t = setTimeout(() => {
        if (!res.writableEnded) res.write('id: 2\ndata: stream-ok\n\n');
      }, 40);
      sseClients.add(res);
      req.on('close', () => {
        clearTimeout(t);
        sseClients.delete(res);
      });
      return;
    }

    if (p === '/robots.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      return res.end(`User-agent: *\nAllow: /\n`);
    }
    if (p === '/404.html') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      return res.end(html404);
    }
    if (p === '/assets/' || p === '/media/') {
      res.writeHead(403, { 'Content-Type': 'text/html' });
      return res.end('<html><body>403 Forbidden</body></html>');
    }
    if (!p.endsWith('/')) {
      res.writeHead(301, { Location: `${origin}${p}/`, 'Content-Type': 'text/html' });
      return res.end('<html><body>301</body></html>');
    }
    res.writeHead(404, { 'Content-Type': 'text/html' });
    return res.end(html404);
  });

  srv.on('upgrade', (req, socket, head) => {
    socket.on('error', () => {});
    wsSockets.add(socket);
    socket.on('close', () => wsSockets.delete(socket));
    const p = (req.url || '/').split('?')[0];
    const key = String(req.headers['sec-websocket-key'] || '');
    if (p !== '/ws/ticker' || !key) {
      socket.destroy();
      return;
    }
    const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    socket.write(makeWsFrame(JSON.stringify({ tick: 1 }), 0x1, false));
    let buf = head && head.length ? Buffer.from(head) : Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const parsed = readWsFrames(buf);
      buf = parsed.rest;
      for (const fr of parsed.frames) {
        if (fr.opcode === 0x8) return socket.end(makeWsFrame('', 0x8, false));
        if (fr.opcode === 0x1 && fr.text === 'ping') {
          if (!socket.destroyed) socket.write(makeWsFrame(JSON.stringify({ tick: 2, ack: 'ping' }), 0x1, false));
        }
      }
    });
  });

  await new Promise(r => srv.listen(appPort, '127.0.0.1', r));
  return {
    server: srv,
    closeAll() {
      for (const c of sseClients) try { c.end(); } catch {}
      for (const s of wsSockets) try { s.destroy(); } catch {}
      srv.close();
    }
  };
}

async function main() {
  const scripts = [
    'detect_and_mirror.mjs',
    'export_editable.mjs',
    'rea_bridge.mjs',
    'synthesize_backend.mjs',
    'server_template.mjs',
    'verify_parity.mjs',
    'security_audit.mjs',
    'test_skill.mjs'
  ];
  for (const s of scripts) {
    execFileSync(process.execPath, ['--check', path.join(SCRIPTS_DIR, s)]);
  }
  console.log('[PASS] 1. Syntax check (node --check) on all 8 v5 scripts');

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'verbatim-mirror-v5-'));
  let fixtureServer = null;
  let mirrorProc = null;
  let cdnFixture = null;
  let complexFixture = null;
  let complexProc = null;
  let v5CoopSrv = null;
  let v5CoopProc = null;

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
    let mirrorOut = '';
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
        stdio: ['ignore', 'pipe', 'pipe']
      }
    );
    mirrorProc.stdout.on('data', d => { mirrorOut += d.toString(); });
    mirrorProc.stderr.on('data', d => { mirrorErr += d.toString(); });
    try {
      await waitForServer(`http://127.0.0.1:${localPort}/`);
      await waitForServer(`http://127.0.0.1:${adminPort}/api/health`);
    } catch (e) {
      throw new Error(`${e.message}\nexitCode=${mirrorProc.exitCode}\nServer stdout: ${mirrorOut}\nServer stderr: ${mirrorErr}`);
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

    // =========================================================================
    // v4 Complex-App Benchmark (Tests 12-16)
    // =========================================================================
    const cdnPort = await getFreePort();
    const complexLivePort = await getFreePort();
    const complexLocalPort = await getFreePort();
    const cdnOrigin = `http://127.0.0.1:${cdnPort}`;
    cdnFixture = await startCdnOrigin(cdnPort);
    complexFixture = await startComplexOrigin(complexLivePort, cdnOrigin);

    const cxFrontend = path.join(tmpRoot, 'complex', 'frontend');
    const cxResp = path.join(tmpRoot, 'complex', 'responses');
    const cxArt = path.join(tmpRoot, 'complex', 'artifacts');
    const cxDiffs = path.join(tmpRoot, 'complex', 'diffs');

    await runNode(path.join(SCRIPTS_DIR, 'detect_and_mirror.mjs'), [
      '--target', `http://127.0.0.1:${complexLivePort}/`,
      '--frontend', cxFrontend,
      '--responses', cxResp,
      '--local-origin', `http://127.0.0.1:${complexLocalPort}`,
      '--mirror-cdn'
    ]);

    const cdnHostKey = `127.0.0.1__${cdnPort}`;
    assert(fs.existsSync(path.join(cxFrontend, '_ext', cdnHostKey, 'cdn', 'widget.js')), 'CDN widget.js missing in _ext');
    assert(fs.existsSync(path.join(cxFrontend, '_ext', cdnHostKey, 'cdn', 'theme.css')), 'CDN theme.css missing in _ext');
    assert(fs.existsSync(path.join(cxFrontend, '_ext', cdnHostKey, 'cdn', 'badge.png')), 'CDN badge.png missing in _ext');
    assert(fs.existsSync(path.join(cxFrontend, 'assets', 'calc.worker.js')), 'Web Worker script missing');
    assert(fs.existsSync(path.join(cxFrontend, 'assets', 'worker-lib.js')), 'Worker importScripts dependency missing');
    assert(fs.existsSync(path.join(cxResp, 'ws_mocks.json')), 'ws_mocks.json missing');
    assert(fs.existsSync(path.join(cxResp, 'sse_mocks.json')), 'sse_mocks.json missing');

    const cxManifest = JSON.parse(fs.readFileSync(path.join(cxResp, 'manifest.json'), 'utf8'));
    const cxMocks = JSON.parse(fs.readFileSync(path.join(cxResp, 'api_mocks.json'), 'utf8'));
    assert(cxManifest.cdnMappings?.length >= 3, `Expected >=3 cdnMappings, got ${cxManifest.cdnMappings?.length}`);
    assert(cxMocks.some(m => m.pathname === '/app-data' && m.varyHeaders?.rsc === '1'), 'RSC variant missing from api_mocks');
    assert(cxMocks.some(m => m.pathname === '/app-data' && /application\/json/.test(m.varyHeaders?.accept || '')), 'JSON variant missing from api_mocks');
    assert(cxMocks.some(m => m.pathname === '/app-data' && /text\/html/.test(m.headers?.['content-type'] || '')), 'HTML variant missing from api_mocks');
    console.log('[PASS] 12. Multi-origin CDN (--mirror-cdn), Workers (importScripts), Vary/RSC & WS/SSE capture verified');

    let cxOut = '';
    let cxErr = '';
    complexProc = spawn(
      process.execPath,
      [
        path.join(SCRIPTS_DIR, 'server_template.mjs'),
        '--frontend', cxFrontend,
        '--responses', cxResp,
        '--port', String(complexLocalPort),
        '--replay-api-mocks',
        '--replay-streams'
      ],
      {
        env: { ...process.env, ...(np ? { NODE_PATH: np } : {}) },
        stdio: ['ignore', 'pipe', 'pipe']
      }
    );
    complexProc.stdout.on('data', d => { cxOut += d.toString(); });
    complexProc.stderr.on('data', d => { cxErr += d.toString(); });
    try {
      await waitForServer(`http://127.0.0.1:${complexLocalPort}/`);
    } catch (e) {
      throw new Error(`${e.message}\nexitCode=${complexProc.exitCode}\nComplex stdout: ${cxOut}\nComplex stderr: ${cxErr}`);
    }

    // Verify header-aware RSC / Accept negotiation on Port 3000
    const rHtml = await fetch(`http://127.0.0.1:${complexLocalPort}/app-data`, { headers: { Accept: 'text/html' } });
    const rRsc = await fetch(`http://127.0.0.1:${complexLocalPort}/app-data`, { headers: { RSC: '1' } });
    const rJson = await fetch(`http://127.0.0.1:${complexLocalPort}/app-data`, { headers: { Accept: 'application/json' } });
    assert(rHtml.status === 200 && /text\/html/i.test(rHtml.headers.get('content-type')) && (await rHtml.text()).includes('HTML Negotiated Variant'), 'HTML negotiated replay failed');
    assert(rRsc.status === 200 && /text\/x-component/i.test(rRsc.headers.get('content-type')) && (await rRsc.text()).includes('RSC-Payload-v4'), 'RSC=1 replay failed');
    assert(rJson.status === 200 && /application\/json/i.test(rJson.headers.get('content-type')) && (await rJson.json()).variant === 'json-negotiated', 'Accept application/json replay failed');

    // Verify HTTP 206 Partial Content byte-range streaming & 416 handling
    const sampleBuf = fs.readFileSync(path.join(cxFrontend, 'media', 'sample.bin')).toString('utf8');
    // Wait — sample.bin wasn't linked in HTML yet? Let's ensure sample.bin is referenced or fetched if needed; check if mirrored!
    const r206 = await fetch(`http://127.0.0.1:${complexLocalPort}/media/sample.bin`, { headers: { Range: 'bytes=0-15' } });
    assert(r206.status === 206, `Expected HTTP 206 Partial Content, got ${r206.status} (sample.bin length=${sampleBuf.length})`);
    assert(r206.headers.get('content-range') === 'bytes 0-15/256', `Bad Content-Range: ${r206.headers.get('content-range')}`);
    assert(r206.headers.get('accept-ranges') === 'bytes', 'Missing Accept-Ranges: bytes');
    assert((await r206.text()) === '0123456789ABCDEF', '206 partial slice mismatch');
    const r416 = await fetch(`http://127.0.0.1:${complexLocalPort}/media/sample.bin`, { headers: { Range: 'bytes=9999-10000' } });
    assert(r416.status === 416, `Expected 416 on out-of-range request, got ${r416.status}`);
    console.log('[PASS] 13. Header-aware RSC/Accept negotiation & HTTP 206 Partial Content range streaming verified');

    // Verify SSE & WebSocket offline replay directly against Port 3000
    const sseText = await new Promise((resolve, reject) => {
      const req = http.get(`http://127.0.0.1:${complexLocalPort}/sse/events`, (res) => {
        assert(res.statusCode === 200 && /text\/event-stream/i.test(res.headers['content-type']), 'Bad SSE replay headers');
        let acc = '';
        res.on('data', (c) => {
          acc += c.toString();
          if (acc.includes('stream-ok')) {
            req.destroy();
            resolve(acc);
          }
        });
      });
      req.on('error', reject);
      setTimeout(() => { req.destroy(); resolve(''); }, 4000);
    });
    assert(sseText.includes('event: status') && sseText.includes('stream-ok'), `SSE offline replay incomplete: ${sseText}`);

    const wsMsgs = await new Promise((resolve, reject) => {
      const key = crypto.randomBytes(16).toString('base64');
      const sock = net.createConnection({ host: '127.0.0.1', port: complexLocalPort }, () => {
        sock.write(`GET /ws/ticker HTTP/1.1\r\nHost: 127.0.0.1:${complexLocalPort}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`);
      });
      let state = 'handshake';
      let raw = Buffer.alloc(0);
      const msgs = [];
      sock.on('data', (chunk) => {
        raw = Buffer.concat([raw, chunk]);
        if (state === 'handshake') {
          const idx = raw.indexOf('\r\n\r\n');
          if (idx === -1) return;
          const headStr = raw.subarray(0, idx).toString('utf8');
          if (!headStr.startsWith('HTTP/1.1 101')) return reject(new Error('WS upgrade failed: ' + headStr));
          state = 'frames';
          raw = raw.subarray(idx + 4);
          sock.write(makeWsFrame('ping', 0x1, true));
        }
        const parsed = readWsFrames(raw);
        raw = parsed.rest;
        for (const fr of parsed.frames) {
          if (fr.opcode === 0x1) msgs.push(fr.text);
        }
        if (msgs.some(m => m.includes('"tick":2'))) {
          sock.end();
          resolve(msgs);
        }
      });
      sock.on('error', reject);
      setTimeout(() => { sock.destroy(); resolve(msgs); }, 4000);
    });
    assert(wsMsgs.some(m => m.includes('"tick":1')) && wsMsgs.some(m => m.includes('"tick":2')), `WS replay missing expected frames: ${JSON.stringify(wsMsgs)}`);
    console.log('[PASS] 14. Offline WebSocket (ws://) & SSE (text/event-stream) replay verified');

    // Run v4 verify_parity.mjs across Shadow DOM, iframe, Worker, CDN, WS, SSE & pixels
    const cxVerify = await runNode(path.join(SCRIPTS_DIR, 'verify_parity.mjs'), [
      '--mode', 'web',
      '--live', `http://127.0.0.1:${complexLivePort}`,
      '--local', `http://127.0.0.1:${complexLocalPort}`,
      '--manifest', path.join(cxResp, 'manifest.json'),
      '--out', cxArt,
      '--diff-dir', cxDiffs
    ]);
    assert(cxVerify.stdout.includes('100% Match'), 'Complex-App parity check did not achieve 100% Match');
    const cxReport = JSON.parse(fs.readFileSync(path.join(cxArt, 'verify_report.json'), 'utf8'));
    const cxDesk = cxReport.routeReports.find(r => r.route === '/' && r.viewport === 'desktop');
    assert(cxDesk.deepMatch === true && cxDesk.cdnLeaks.length === 0 && cxDesk.px.mismatched === 0, 'Complex-App deep Shadow/Iframe/CDN parity failed');
    console.log('[PASS] 15. Shadow DOM, same-origin iframe, Web Worker & pixel parity verified (0px diff)');

    // Shut down external CDN server completely to prove 100% air-gapped offline execution
    const hitsBeforeClose = cdnFixture.getHits();
    cdnFixture.server.close();
    cdnFixture = null;
    const { chromium } = (await import('node:module')).createRequire(import.meta.url)(path.join(SKILL_ROOT, 'node_modules', 'playwright-core'));
    const chromeExec = [
      process.env.CHROME_PATH,
      'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
      'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
      'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
      '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      '/usr/bin/google-chrome',
      '/usr/bin/chromium'
    ].find(p => p && fs.existsSync(p)) || undefined;
    const bOffline = await chromium.launch({ executablePath: chromeExec, headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
    const offlinePage = await bOffline.newPage();
    const offlineFailed = [];
    offlinePage.on('requestfailed', req => offlineFailed.push(req.url()));
    await offlinePage.goto(`http://127.0.0.1:${complexLocalPort}/`, { waitUntil: 'load', timeout: 30000 });
    await offlinePage.waitForTimeout(1000);
    const offlineTexts = await offlinePage.evaluate(() => ({
      cdn: document.getElementById('cdn-out')?.textContent,
      rsc: document.getElementById('rsc-out')?.textContent,
      json: document.getElementById('json-out')?.textContent,
      worker: document.getElementById('worker-out')?.textContent,
      ws: document.getElementById('ws-out')?.textContent,
      sse: document.getElementById('sse-out')?.textContent,
      shadowText: document.getElementById('card')?.shadowRoot?.textContent,
      iframeText: document.getElementById('subframe')?.contentDocument?.body?.textContent
    }));
    await bOffline.close();
    assert(offlineFailed.length === 0, `Offline execution had failed requests: ${JSON.stringify(offlineFailed)}`);
    assert(offlineTexts.cdn === 'CDN-Loaded' && offlineTexts.rsc.includes('RSC-Payload-v4') && offlineTexts.json === 'json-negotiated', `Offline state mismatch: ${JSON.stringify(offlineTexts)}`);
    assert(offlineTexts.worker === 'worker=42' && offlineTexts.ws.includes('"tick":2') && offlineTexts.sse.includes('stream-ok'), `Offline dynamic stream mismatch: ${JSON.stringify(offlineTexts)}`);
    assert(offlineTexts.shadowText?.includes('Shadow Root Ready') && offlineTexts.iframeText?.includes('Iframe Content Loaded'), 'Offline Shadow DOM / iframe mismatch');
    console.log(`[PASS] 16. Air-gapped offline execution verified with CDN server closed (hitsBefore=${hitsBeforeClose}, failedReqs=0)`);

    // =========================================================================
    // v5 Heavy Client Runtimes, REA Bridge, Behavioral Backend & Diff Sandbox (Tests 17-21)
    // =========================================================================
    // Valid 48-byte WebAssembly module exporting add(i32,i32)->i32 and memory(1..2)
    const minimalWasm = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
      0x03, 0x02, 0x01, 0x00,
      0x05, 0x04, 0x01, 0x01, 0x01, 0x02,
      0x07, 0x10, 0x02,
      0x03, 0x61, 0x64, 0x64, 0x00, 0x00,
      0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
      0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b
    ]);
    await WebAssembly.compile(minimalWasm);

    const coopLivePort = await getFreePort();
    const coopLocalPort = await getFreePort();
    v5CoopSrv = http.createServer((req, res) => {
      const p = (req.url || '/').split('?')[0];
      res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
      res.setHeader('Cross-Origin-Embedder-Policy', 'require-corp');
      res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
      if (p === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>WASM Isolation</title><link rel="icon" href="/assets/icon.png" type="image/png"></head><body style="margin:20px;font-family:Arial,sans-serif;background:#fff;color:#111"><h1>WASM App</h1><div class="upgraded-banner" style="width:240px;height:36px;line-height:36px;background:#f1f5f9;color:#0f172a;padding:0 8px">Baseline Banner</div><div id="wasm-sum">pending</div><script>(async()=>{localStorage.setItem('theme','dark');localStorage.setItem('auth_token','super-secret-jwt');sessionStorage.setItem('view','grid');await new Promise(r=>{const o=indexedDB.open('appCache',1);o.onupgradeneeded=()=>o.result.createObjectStore('settings',{keyPath:'k'});o.onsuccess=()=>{o.result.close();r();};o.onerror=()=>r();});const bytes=await fetch('/assets/math.wasm').then(r=>r.arrayBuffer());const {instance}=await WebAssembly.instantiate(bytes);document.getElementById('wasm-sum').textContent='sum='+instance.exports.add(19,23);})();</script></body></html>`);
      }
      if (p === '/assets/math.wasm') {
        res.writeHead(200, { 'Content-Type': 'application/wasm', 'Content-Length': minimalWasm.length });
        return res.end(minimalWasm);
      }
      if (p === '/assets/icon.png') {
        res.writeHead(200, { 'Content-Type': 'image/png', 'Content-Length': TINY_PNG.length });
        return res.end(TINY_PNG);
      }
      res.writeHead(404, { 'Content-Type': 'text/html' });
      return res.end('<!doctype html><html><body><h1>404</h1></body></html>');
    });
    await new Promise(r => v5CoopSrv.listen(coopLivePort, '127.0.0.1', r));

    const v5Frontend = path.join(tmpRoot, 'v5', 'frontend');
    const v5Resp = path.join(tmpRoot, 'v5', 'responses');
    const v5Analysis = path.join(tmpRoot, 'v5', 'analysis');
    await runNode(path.join(SCRIPTS_DIR, 'detect_and_mirror.mjs'), [
      '--target', `http://127.0.0.1:${coopLivePort}/`,
      '--frontend', v5Frontend,
      '--responses', v5Resp,
      '--analysis', v5Analysis,
      '--local-origin', `http://127.0.0.1:${coopLocalPort}`,
      '--analyze-rea'
    ]);

    const v5Manifest = JSON.parse(fs.readFileSync(path.join(v5Resp, 'manifest.json'), 'utf8'));
    assert(v5Manifest.isolationHeaders?.['cross-origin-opener-policy'] === 'same-origin', 'COOP missing from manifest');
    assert(v5Manifest.isolationHeaders?.['cross-origin-embedder-policy'] === 'require-corp', 'COEP missing from manifest');

    const storageSchema = JSON.parse(fs.readFileSync(path.join(v5Analysis, 'client_storage_schema.json'), 'utf8'));
    assert(storageSchema.localStorage?.theme?.type === 'string' && storageSchema.localStorage?.auth_token?.redacted === true, 'Client localStorage schema/redaction invalid');
    assert(storageSchema.indexedDB?.appCache?.objectStores?.includes('settings'), 'IndexedDB store metadata missing');

    let v5Err = '';
    v5CoopProc = spawn(
      process.execPath,
      [path.join(SCRIPTS_DIR, 'server_template.mjs'), '--frontend', v5Frontend, '--responses', v5Resp, '--port', String(coopLocalPort)],
      { env: { ...process.env, ...(np ? { NODE_PATH: np } : {}) }, stdio: ['ignore', 'ignore', 'pipe'] }
    );
    v5CoopProc.stderr.on('data', d => { v5Err += d.toString(); });
    try {
      await waitForServer(`http://127.0.0.1:${coopLocalPort}/`);
    } catch (e) {
      throw new Error(`${e.message}\nv5 server stderr: ${v5Err}`);
    }
    const coopRes = await fetch(`http://127.0.0.1:${coopLocalPort}/`);
    assert(coopRes.headers.get('cross-origin-opener-policy') === 'same-origin', 'Port 3000 COOP replay failed');
    assert(coopRes.headers.get('cross-origin-embedder-policy') === 'require-corp', 'Port 3000 COEP replay failed');
    console.log('[PASS] 17. COOP/COEP isolation headers replay & redacted client storage schema verified');

    // Verify WASM Inspection
    const wasmReport = JSON.parse(fs.readFileSync(path.join(v5Analysis, 'wasm_report.json'), 'utf8'));
    assert(wasmReport.moduleCount >= 1, 'Expected >=1 inspected WASM module');
    const addExp = wasmReport.modules[0].exports?.find(e => e.name === 'add');
    assert(addExp && addExp.kind === 'func' && JSON.stringify(addExp.signature?.params) === '["i32","i32"]' && JSON.stringify(addExp.signature?.results) === '["i32"]', 'WASM export signature mismatch');
    console.log('[PASS] 18. WASM inspector parsed module sections, memory & add(i32,i32)->i32 export into wasm_report.json');

    // Verify Native Binary Handoff (--rea-cli mock stub + fallback PE/ELF header parser)
    const binDir = path.join(tmpRoot, 'v5_bins');
    const binAnalysis = path.join(tmpRoot, 'v5_bin_analysis');
    fs.mkdirSync(binDir, { recursive: true });
    const peBuf = Buffer.alloc(160, 0);
    peBuf.write('MZ', 0, 'ascii');
    peBuf.writeUInt32LE(64, 0x3c);
    peBuf.write('PE\0\0', 64, 'ascii');
    peBuf.writeUInt16LE(0x8664, 68);
    peBuf.writeUInt16LE(1, 70);
    peBuf.writeUInt16LE(24, 84);
    peBuf.writeUInt16LE(0x020b, 88);
    peBuf.write('.text', 112, 'ascii');
    fs.writeFileSync(path.join(binDir, 'native.dll'), peBuf);

    const elfBuf = Buffer.alloc(64, 0);
    elfBuf[0] = 0x7f; elfBuf.write('ELF', 1, 'ascii');
    elfBuf[4] = 2; elfBuf[5] = 1; elfBuf[6] = 1;
    elfBuf.writeUInt16LE(3, 16);
    elfBuf.writeUInt16LE(0x3e, 18);
    fs.writeFileSync(path.join(binDir, 'helper.so'), elfBuf);

    const mockReaPath = path.join(tmpRoot, 'mock_rea_cli.mjs');
    fs.writeFileSync(mockReaPath, `
      import path from 'node:path';
      const file = process.argv[3];
      console.log(JSON.stringify({ tool: 'mock-rea-cli', target: path.basename(file), ok: true }));
    `);

    await runNode(path.join(SCRIPTS_DIR, 'rea_bridge.mjs'), [
      '--frontend', v5Frontend,
      '--app-mirror', binDir,
      '--responses', v5Resp,
      '--analysis', binAnalysis,
      '--rea-cli', mockReaPath
    ]);
    const binReportRea = JSON.parse(fs.readFileSync(path.join(binAnalysis, 'binary_report.json'), 'utf8'));
    assert(binReportRea.binaryCount === 2, `Expected 2 binaries, got ${binReportRea.binaryCount}`);
    assert(binReportRea.binaries.find(b => b.file === 'native.dll')?.fallbackHeader?.format === 'PE', 'PE header fallback failed');
    assert(binReportRea.binaries.find(b => b.file === 'helper.so')?.fallbackHeader?.format === 'ELF', 'ELF header fallback failed');
    assert(binReportRea.binaries.every(b => b.reaInspect?.data?.tool === 'mock-rea-cli'), 'Mock --rea-cli inspect handoff failed');

    const archSpec = JSON.parse(fs.readFileSync(path.join(binAnalysis, 'architecture_spec.json'), 'utf8'));
    assert(archSpec.wasmSummary.count >= 1 && archSpec.nativeBinaries.count === 2, 'architecture_spec.json incomplete');

    // Also confirm fallback without --rea-cli
    const binAnalysisFb = path.join(tmpRoot, 'v5_bin_fb');
    await runNode(path.join(SCRIPTS_DIR, 'rea_bridge.mjs'), [
      '--frontend', path.join(tmpRoot, 'empty_fe'),
      '--app-mirror', binDir,
      '--responses', v5Resp,
      '--analysis', binAnalysisFb,
      '--rea-cli', path.join(tmpRoot, 'missing_rea_cli.py')
    ]);
    const binReportFb = JSON.parse(fs.readFileSync(path.join(binAnalysisFb, 'binary_report.json'), 'utf8'));
    assert(binReportFb.binaryCount === 2 && binReportFb.binaries.find(b => b.file === 'native.dll')?.fallbackHeader?.arch === 'x86_64', 'Fallback-only native binary parser failed');
    console.log('[PASS] 19. Native binary PE/ELF fallback & --rea-cli inspect handoff + architecture_spec.json verified');

    // Verify Behavioral Backend Synthesis & Golden-Trace Verification (--verify)
    const synthResp = path.join(tmpRoot, 'synth', 'responses');
    const synthAnalysis = path.join(tmpRoot, 'synth', 'analysis');
    const synthOut = path.join(tmpRoot, 'synth', 'improved', 'backend');
    fs.mkdirSync(synthResp, { recursive: true });
    fs.writeFileSync(path.join(synthResp, 'api_mocks.json'), JSON.stringify([
      {
        seq: 0,
        method: 'POST',
        path: '/api/tasks',
        pathname: '/api/tasks',
        query: '',
        pathWithQuery: '/api/tasks',
        varyHeaders: {},
        requestBody: JSON.stringify({ title: 'Ship v5' }),
        status: 201,
        headers: { 'content-type': 'application/json; charset=utf-8' },
        responseBody: JSON.stringify({ id: 1, title: 'Ship v5', completed: false })
      },
      {
        seq: 1,
        method: 'GET',
        path: '/api/tasks',
        pathname: '/api/tasks',
        query: '',
        pathWithQuery: '/api/tasks',
        varyHeaders: {},
        status: 200,
        headers: { 'content-type': 'application/json; charset=utf-8' },
        responseBody: JSON.stringify([{ id: 1, title: 'Ship v5', completed: false }])
      },
      {
        seq: 2,
        method: 'POST',
        path: '/api/tasks',
        pathname: '/api/tasks',
        query: '',
        pathWithQuery: '/api/tasks',
        varyHeaders: {},
        requestBody: JSON.stringify({}),
        status: 400,
        headers: { 'content-type': 'application/json; charset=utf-8' },
        responseBody: JSON.stringify({ error: 'title is required' })
      }
    ], null, 2));

    await runNode(path.join(SCRIPTS_DIR, 'synthesize_backend.mjs'), [
      '--responses', synthResp,
      '--analysis', synthAnalysis,
      '--out', synthOut
    ]);
    const apiContract = JSON.parse(fs.readFileSync(path.join(synthAnalysis, 'api_contract.json'), 'utf8'));
    const tasksEp = apiContract.endpoints.find(e => e.basePath === '/api/tasks');
    assert(tasksEp?.isCrudCollection === true && tasksEp.requiredFields.includes('title'), 'Contract inference missed CRUD or requiredFields');
    assert(fs.existsSync(path.join(synthOut, 'server.mjs')), 'Synthesized backend server.mjs missing');

    const synthVerifyRes = await runNode(path.join(SCRIPTS_DIR, 'synthesize_backend.mjs'), [
      '--verify',
      '--analysis', synthAnalysis,
      '--out', synthOut
    ]);
    assert(synthVerifyRes.stdout.includes('3/3 traces matched'), `Expected 3/3 behavioral traces matched:\n${synthVerifyRes.stdout}`);
    console.log('[PASS] 20. Behavioral backend CRUD synthesis & --verify passed 3/3 golden traces');

    // Verify Differential Parity Sandbox (--diff-sandbox + --allow-diff-selectors)
    const v5Improved = path.join(tmpRoot, 'v5', 'improved');
    const v5DiffDirAllowed = path.join(tmpRoot, 'v5', 'diffs_allowed');
    const v5DiffDirFail = path.join(tmpRoot, 'v5', 'diffs_fail');
    fs.cpSync(v5Frontend, v5Improved, { recursive: true });

    const baseHtml = fs.readFileSync(path.join(v5Frontend, 'index.html'), 'utf8');
    const allowedEditHtml = baseHtml.replace(
      'background:#f1f5f9;color:#0f172a;padding:0 8px">Baseline Banner',
      'background:#28163d;color:#ffffff;padding:0 8px">Upgraded v5 Banner'
    );
    fs.writeFileSync(path.join(v5Improved, 'index.html'), allowedEditHtml, 'utf8');

    const sandboxPass = await runNode(path.join(SCRIPTS_DIR, 'verify_parity.mjs'), [
      '--diff-sandbox',
      '--baseline', v5Frontend,
      '--improved', v5Improved,
      '--allow-diff-selectors', '.upgraded-banner',
      '--out', path.join(tmpRoot, 'v5', 'sb_pass'),
      '--diff-dir', v5DiffDirAllowed
    ]);
    assert(sandboxPass.stdout.includes('100% Match'), 'Diff sandbox allowed-selector edit failed');

    // Unintended regression outside .upgraded-banner MUST fail and save diff PNG
    fs.writeFileSync(
      path.join(v5Improved, 'index.html'),
      allowedEditHtml.replace('<h1>WASM App</h1>', '<h1 style="color:#ff0000">WASM App</h1>'),
      'utf8'
    );
    const sandboxFail = await runNode(
      path.join(SCRIPTS_DIR, 'verify_parity.mjs'),
      [
        '--diff-sandbox',
        '--baseline', v5Frontend,
        '--improved', v5Improved,
        '--allow-diff-selectors', '.upgraded-banner',
        '--out', path.join(tmpRoot, 'v5', 'sb_fail'),
        '--diff-dir', v5DiffDirFail
      ],
      {},
      true
    );
    assert(sandboxFail.code !== 0 && fs.existsSync(path.join(v5DiffDirFail, 'home_desktop_diff.png')), 'Unintended edit outside --allow-diff-selectors did not fail with diff PNG');
    console.log('[PASS] 21. Differential Parity Sandbox (--diff-sandbox) passed allowed selector & caught outside regression');

    console.log('\nALL VERBATIM-MIRROR V5 SELF-TESTS, COMPLEX BENCHMARK & SANDBOX PASSED!');
  } finally {
    if (mirrorProc && !mirrorProc.killed) {
      await new Promise(resolve => {
        mirrorProc.once('close', resolve);
        mirrorProc.kill();
        setTimeout(resolve, 2000);
      });
    }
    if (complexProc && !complexProc.killed) {
      await new Promise(resolve => {
        complexProc.once('close', resolve);
        complexProc.kill();
        setTimeout(resolve, 2000);
      });
    }
    if (v5CoopProc && !v5CoopProc.killed) {
      await new Promise(resolve => {
        v5CoopProc.once('close', resolve);
        v5CoopProc.kill();
        setTimeout(resolve, 2000);
      });
    }
    if (fixtureServer) fixtureServer.close();
    if (cdnFixture?.server) cdnFixture.server.close();
    if (complexFixture) complexFixture.closeAll();
    if (v5CoopSrv) v5CoopSrv.close();
    try {
      fs.rmSync(tmpRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 150 });
    } catch {}
  }
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
