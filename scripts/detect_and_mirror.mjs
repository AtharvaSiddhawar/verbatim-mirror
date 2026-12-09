#!/usr/bin/env node
/**
 * Hybrid Static + Playwright Network-Intercept Extractor (v5) for verbatim-mirror.
 * Supports:
 *   - Websites / SSR / MPA / SPA / PWA (--target https://example.com/)
 *   - Multi-origin CDN asset mirroring (--mirror-cdn, --cdn-allowlist) -> /_ext/<host>/...
 *   - Header-aware RSC / HTMX / Vary & COOP/COEP/CORP isolation headers (--coop-coep)
 *   - Client storage schema capture (IndexedDB / localStorage / sessionStorage) -> ./analysis/
 *   - WebSocket (ws_mocks.json) & SSE (sse_mocks.json) stream recording
 *   - Web Workers & Service Workers (importScripts / .wasm)
 *   - Auth-gated SPAs (--auth [storageState.json])
 *   - Offline API/GraphQL/CRUD capture (api_mocks.json)
 *   - Polite crawling & 429/503 Retry-After backoff (--delay-ms, --user-agent)
 *   - Optional maintainability export (--export-editable), REA bridge (--analyze-rea, --rea-cli) & backend synthesis (--synthesize-backend)
 *   - App packages / bundles: Electron (.asar), Tauri, Capacitor, APK/ZIP, local dirs
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import readline from 'node:readline';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { exportEditable } from './export_editable.mjs';
import { analyzeRea } from './rea_bridge.mjs';
import { synthesizeBackend } from './synthesize_backend.mjs';

const require = createRequire(import.meta.url);

function resolveOptionalPkg(name) {
  const skillRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const candidates = [
    process.cwd(),
    skillRoot,
    path.resolve(process.cwd(), '.verify'),
    path.resolve(process.cwd(), 'backend'),
    path.dirname(fileURLToPath(import.meta.url))
  ];
  for (const base of candidates) {
    try {
      return require(require.resolve(name, { paths: [base] }));
    } catch {}
  }
  try {
    return require(name);
  } catch {
    return null;
  }
}

function parseArgs(argv) {
  const args = {
    target: '',
    frontend: './frontend',
    appOut: './app_mirror',
    responses: './backend/static_responses',
    editableOut: './editable',
    analysis: './analysis',
    backendOut: './improved/backend',
    localOrigin: 'http://localhost:3000',
    maxPages: 250,
    concurrency: 6,
    delayMs: 0,
    userAgent: '',
    authPath: '',
    useAuth: false,
    mirrorCdn: false,
    cdnAllowlist: [],
    coopCoep: false,
    analyzeRea: false,
    reaCli: process.env.REA_CLI_PATH || '',
    synthesizeBackend: false,
    exportEditable: false,
    resume: false,
    noBrowser: false,
    chromePath: process.env.CHROME_PATH || ''
  };
  for (let i = 2; i < argv.length; i++) {
    const k = argv[i];
    const v = argv[i + 1];
    if ((k === '--target' || k === '--url' || k === '--app') && v) { args.target = v; i++; }
    else if (k === '--frontend' && v) { args.frontend = v; i++; }
    else if (k === '--app-out' && v) { args.appOut = v; i++; }
    else if (k === '--responses' && v) { args.responses = v; i++; }
    else if (k === '--editable-out' && v) { args.editableOut = v; i++; }
    else if (k === '--analysis' && v) { args.analysis = v; i++; }
    else if (k === '--backend-out' && v) { args.backendOut = v; i++; }
    else if (k === '--local-origin' && v) { args.localOrigin = v.replace(/\/+$/, ''); i++; }
    else if (k === '--max-pages' && v) { args.maxPages = Number(v) || 250; i++; }
    else if (k === '--concurrency' && v) { args.concurrency = Math.max(1, Number(v) || 6); i++; }
    else if (k === '--delay-ms' && v) { args.delayMs = Math.max(0, Number(v) || 0); i++; }
    else if (k === '--user-agent' && v) { args.userAgent = v; i++; }
    else if (k === '--auth') {
      args.useAuth = true;
      if (v && !v.startsWith('--')) { args.authPath = v; i++; }
      else { args.authPath = './.mirror-auth/storageState.json'; }
    }
    else if (k === '--mirror-cdn') { args.mirrorCdn = true; }
    else if (k === '--cdn-allowlist' && v) {
      args.mirrorCdn = true;
      args.cdnAllowlist = v.split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
      i++;
    }
    else if (k === '--coop-coep') { args.coopCoep = true; }
    else if (k === '--analyze-rea') { args.analyzeRea = true; }
    else if (k === '--rea-cli' && v) { args.analyzeRea = true; args.reaCli = v; i++; }
    else if (k === '--synthesize-backend') { args.synthesizeBackend = true; }
    else if (k === '--export-editable') { args.exportEditable = true; }
    else if (k === '--resume') { args.resume = true; }
    else if (k === '--no-browser') { args.noBrowser = true; }
    else if (k === '--chrome' && v) { args.chromePath = v; i++; }
  }
  if (!args.target) {
    console.error('Usage: node detect_and_mirror.mjs --target <https://url | ./local_app_or_archive>');
    process.exit(1);
  }
  return args;
}

const STANDARD_PROBES = [
  '/',
  '/robots.txt',
  '/sitemap.xml',
  '/sitemap_index.xml',
  '/404.html',
  '/site.webmanifest',
  '/manifest.json',
  '/browserconfig.xml',
  '/favicon.ico',
  '/apple-touch-icon.png',
  '/humans.txt',
  '/ads.txt',
  '/sw.js',
  '/admin/',
  '/admin',
  '/login/',
  '/login',
  '/wp-admin/',
  '/wp-login.php',
  '/wp-json/',
  '/cms/',
  '/portal/',
  '/dashboard/',
  '/api/',
  '/graphql',
  '/.well-known/security.txt',
  '/non-existent-mirror-probe/'
];

const ASSET_EXT_RE = /\.(css|js|mjs|cjs|map|svg|png|jpe?g|webp|avif|gif|ico|woff2?|ttf|otf|eot|wasm|mp4|webm|mp3|wav|ogg|m4a|flac|bin|pdf|json|xml|txt|webmanifest)$/i;

function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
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
      return sha256Buffer(Buffer.from(canonical, 'utf8'));
    } catch {}
  }
  return sha256Buffer(Buffer.from(s, 'utf8'));
}

function saveFileIfChanged(dest, buf) {
  const nextHash = sha256Buffer(buf);
  if (fs.existsSync(dest)) {
    const prevHash = sha256Buffer(fs.readFileSync(dest));
    if (prevHash === nextHash) return { written: false, sha256: nextHash };
  }
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, buf);
  return { written: true, sha256: nextHash };
}

function ensureGitignorePattern(pattern) {
  const giPath = path.resolve('.gitignore');
  const existing = fs.existsSync(giPath) ? fs.readFileSync(giPath, 'utf8') : '';
  if (!existing.split(/\r?\n/).some(line => line.trim() === pattern)) {
    const next = existing ? `${existing.replace(/\s*$/, '')}\n${pattern}\n` : `${pattern}\n`;
    fs.writeFileSync(giPath, next, 'utf8');
  }
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function rewriteOriginUrls(text, targetOrigin, localOrigin, cdnMappings = []) {
  const escapedOrigin = escapeRegExp(targetOrigin);
  let out = text.replace(
    new RegExp(`(href|src|action|poster)=["']${escapedOrigin}/([^"']*)["']`, 'gi'),
    '$1="/$2"'
  );
  out = out.replace(
    /srcset=["']([^"']+)["']/gi,
    (_full, val) => `srcset="${val.replace(new RegExp(`${escapedOrigin}/`, 'gi'), '/')}"`
  );
  out = out.replace(new RegExp(`${escapedOrigin}/`, 'gi'), `${localOrigin}/`);
  out = out.replace(new RegExp(`${escapedOrigin}(?=["'<\\s]|$)`, 'gi'), localOrigin);

  // Rewrite ws:// / wss:// references targeting the origin host[:port]
  try {
    const tU = new URL(targetOrigin);
    const lU = new URL(localOrigin);
    const tHostEsc = escapeRegExp(tU.host);
    out = out.replace(new RegExp(`wss?:\\/\\/${tHostEsc}(?=[/"'\\s]|$)`, 'gi'), `ws://${lU.host}`);
  } catch {}

  // Rewrite mirrored external CDN asset URLs -> /_ext/<hostDir><pathname>
  if (cdnMappings.length > 0) {
    const sorted = [...cdnMappings].sort((a, b) => b.originalUrl.length - a.originalUrl.length);
    for (const m of sorted) {
      if (m.originalUrl) {
        out = out.replace(new RegExp(escapeRegExp(m.originalUrl), 'g'), m.localPath);
      }
      const noQuery = `${m.origin}${m.pathname}`;
      if (noQuery && noQuery !== m.originalUrl) {
        out = out.replace(new RegExp(escapeRegExp(noQuery), 'g'), m.localPath);
      }
      try {
        const mu = new URL(m.originalUrl);
        out = out.replace(new RegExp(escapeRegExp(`//${mu.host}${mu.pathname}`), 'g'), m.localPath);
      } catch {}
    }
  }
  return out;
}

function cdnHostDir(urlObj) {
  const h = urlObj.hostname.toLowerCase();
  return urlObj.port ? `${h}__${urlObj.port}` : h;
}

function isSameTargetOriginHost(hostname, targetHost) {
  const h = hostname.toLowerCase();
  return h === targetHost || h === `www.${targetHost}` || `www.${h}` === targetHost;
}

function isCdnOriginAllowed(hostname, opts) {
  if (!opts.mirrorCdn) return false;
  const h = hostname.toLowerCase();
  if (!opts.cdnAllowlist || opts.cdnAllowlist.length === 0) return true;
  return opts.cdnAllowlist.some(allowed => h === allowed || h.endsWith(`.${allowed}`));
}

const NEGOTIATION_HEADER_NAMES = [
  'rsc',
  'next-router-state-tree',
  'next-router-prefetch',
  'hx-request',
  'hx-target',
  'hx-boosted',
  'x-requested-with',
  'accept'
];

function extractVaryHeaders(reqHeadersObj = {}, varyResponseHeader = '') {
  const out = {};
  const lower = {};
  for (const [k, v] of Object.entries(reqHeadersObj || {})) {
    lower[String(k).toLowerCase()] = String(v);
  }
  const names = new Set(NEGOTIATION_HEADER_NAMES);
  if (varyResponseHeader) {
    for (const token of String(varyResponseHeader).split(',')) {
      const h = token.trim().toLowerCase();
      if (h && !['accept-encoding', 'user-agent', 'cookie', 'origin'].includes(h)) {
        names.add(h);
      }
    }
  }
  for (const h of [...names].sort()) {
    const v = lower[h];
    if (v !== undefined && v !== '') {
      if (h === 'accept' && v.trim() === '*/*') continue;
      out[h] = v;
    }
  }
  return out;
}

function canonicalVaryKey(varyHeaders = {}) {
  const keys = Object.keys(varyHeaders).sort();
  return keys.map(k => `${k}=${varyHeaders[k]}`).join('&');
}

function rewriteCdnRootRelativeRefs(text, cdnOrigin, hostDir, cdnPathSet) {
  const prefix = `/_ext/${hostDir}`;
  return text.replace(/(url\((?:'|"|)|href=["']|src=["']|importScripts\(["']|["'])(\/[^"'\s)]+)/g, (full, pre, refPath) => {
    const cleanRef = refPath.split('?')[0].split('#')[0];
    if (refPath.startsWith('/_ext/')) return full;
    if (cdnPathSet.has(cleanRef) || cdnPathSet.has(`${cdnOrigin}${cleanRef}`)) {
      return `${pre}${prefix}${refPath}`;
    }
    return full;
  });
}

function localFilePath(outDir, urlPath) {
  const clean = urlPath.split('?')[0].split('#')[0];
  if (clean === '/' || clean === '') return path.join(outDir, 'index.html');
  if (clean.endsWith('/')) return path.join(outDir, clean.slice(1), 'index.html');
  return path.join(outDir, clean.slice(1));
}

function parseRetryAfterMs(headerVal) {
  if (!headerVal) return 0;
  const trimmed = String(headerVal).trim();
  if (/^\d+$/.test(trimmed)) return Number(trimmed) * 1000;
  const parsedDate = Date.parse(trimmed);
  if (!Number.isNaN(parsedDate)) return Math.max(0, parsedDate - Date.now());
  return 0;
}

function buildCookieHeader(storageState, targetUrl) {
  if (!storageState?.cookies?.length) return '';
  const u = new URL(targetUrl);
  const host = u.hostname.toLowerCase();
  const pathname = u.pathname || '/';
  const pairs = [];
  for (const c of storageState.cookies) {
    const dom = String(c.domain || '').replace(/^\./, '').toLowerCase();
    if (!dom) continue;
    const hostMatches = host === dom || host.endsWith('.' + dom);
    const pathMatches = pathname.startsWith(c.path || '/');
    if (hostMatches && pathMatches) {
      pairs.push(`${c.name}=${c.value}`);
    }
  }
  return pairs.join('; ');
}

async function fetchWithBackoff(url, opts = {}, context = {}) {
  const maxAttempts = context.maxAttempts || 4;
  const delayMs = context.delayMs || 0;
  const headers = new Headers(opts.headers || {});
  if (context.userAgent && !headers.has('User-Agent')) {
    headers.set('User-Agent', context.userAgent);
  }
  if (context.storageState) {
    const cookieStr = buildCookieHeader(context.storageState, url);
    if (cookieStr && !headers.has('Cookie')) headers.set('Cookie', cookieStr);
  }

  let lastErr;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    if (delayMs > 0) await new Promise(r => setTimeout(r, delayMs));
    try {
      const res = await fetch(url, { ...opts, headers });
      if ((res.status === 429 || res.status === 503) && attempt < maxAttempts - 1) {
        const retryAfterMs = parseRetryAfterMs(res.headers.get('retry-after'));
        const expMs = 450 * Math.pow(2, attempt);
        const jitter = Math.floor(Math.random() * 200);
        const waitMs = Math.min(30000, Math.max(retryAfterMs, expMs) + jitter);
        await res.arrayBuffer().catch(() => {});
        await new Promise(r => setTimeout(r, waitMs));
        continue;
      }
      return res;
    } catch (err) {
      lastErr = err;
      if (attempt < maxAttempts - 1) {
        const waitMs = 400 * Math.pow(2, attempt) + Math.floor(Math.random() * 150);
        await new Promise(r => setTimeout(r, waitMs));
      }
    }
  }
  throw lastErr;
}

async function runPool(items, concurrency, worker) {
  let idx = 0;
  async function next() {
    while (idx < items.length) {
      const current = items[idx++];
      await worker(current);
    }
  }
  const runners = Array.from({ length: Math.min(concurrency, Math.max(1, items.length)) }, () => next());
  await Promise.all(runners);
}

function classifyUrl(raw, currentPath, targetOrigin, targetHost, outPages, outAssets, outCdn = null, opts = null, baseOrigin = targetOrigin) {
  if (!raw || /^(data:|mailto:|tel:|javascript:|#|blob:)/i.test(raw.trim())) return;
  let u;
  try {
    u = new URL(raw.trim(), baseOrigin + currentPath);
  } catch {
    return;
  }
  if (!/^https?:$/i.test(u.protocol)) return;
  const h = u.hostname.toLowerCase();
  if (u.origin === targetOrigin && isSameTargetOriginHost(h, targetHost)) {
    const p = u.pathname;
    if (ASSET_EXT_RE.test(p)) outAssets.add(p);
    else outPages.add(p);
    return;
  }
  if (outCdn && opts?.mirrorCdn && isCdnOriginAllowed(h, opts)) {
    outCdn.add(u.href);
  }
}

function extractFromHtml(html, currentPath, targetOrigin, targetHost, opts = null) {
  const pages = new Set();
  const assets = new Set();
  const forms = new Set();
  const cdnUrls = new Set();

  for (const m of html.matchAll(/(?:href|src|poster|data-src|data-poster)=["']([^"']+)["']/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets, cdnUrls, opts);
  }
  for (const m of html.matchAll(/<form[^>]*action=["']([^"']+)["']/gi)) {
    try {
      const u = new URL(m[1].trim(), targetOrigin + currentPath);
      if (isSameTargetOriginHost(u.hostname, targetHost)) forms.add(u.pathname);
    } catch {}
  }
  for (const m of html.matchAll(/srcset=["']([^"']+)["']/gi)) {
    for (const part of m[1].split(',')) {
      const u = part.trim().split(/\s+/)[0];
      if (u) classifyUrl(u, currentPath, targetOrigin, targetHost, pages, assets, cdnUrls, opts);
    }
  }
  for (const m of html.matchAll(/url\((?:'|"|)([^'")]+)(?:'|"|)\)/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets, cdnUrls, opts);
  }
  for (const m of html.matchAll(/["'](\/(?:assets|static|media|images|img|css|js|fonts|_next|build|dist)\/[^"'\s)]+)["']/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets, cdnUrls, opts);
  }
  for (const m of html.matchAll(/navigator\.serviceWorker\.register\(\s*["']([^"']+)["']/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets, cdnUrls, opts);
  }
  for (const m of html.matchAll(/new\s+(?:Shared)?Worker\(\s*["']([^"']+)["']/gi)) {
    const raw = m[1].trim();
    let u;
    try { u = new URL(raw, targetOrigin + currentPath); } catch {}
    if (u && u.origin === targetOrigin) assets.add(u.pathname);
    else if (u && opts?.mirrorCdn && isCdnOriginAllowed(u.hostname, opts)) cdnUrls.add(u.href);
  }
  for (const m of html.matchAll(/import\(\s*["']([^"']+)["']\s*\)/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets, cdnUrls, opts);
  }
  return { pages: [...pages], assets: [...assets], forms: [...forms], cdnUrls: [...cdnUrls] };
}

function extractFromCssOrJs(text, currentPath, targetOrigin, targetHost, opts = null, baseOrigin = targetOrigin) {
  const assets = new Set();
  const pages = new Set();
  const cdnUrls = new Set();
  for (const m of text.matchAll(/url\((?:'|"|)([^'")]+)(?:'|"|)\)/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets, cdnUrls, opts, baseOrigin);
  }
  for (const m of text.matchAll(/@import\s+(?:url\()?["']([^"']+)["']\)?/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets, cdnUrls, opts, baseOrigin);
  }
  for (const m of text.matchAll(/import\s*\(\s*["']([^"']+)["']\s*\)/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets, cdnUrls, opts, baseOrigin);
  }
  for (const m of text.matchAll(/new\s+(?:Shared)?Worker\(\s*["']([^"']+)["']/gi)) {
    const raw = m[1].trim();
    try {
      const u = new URL(raw, baseOrigin + currentPath);
      if (u.origin === targetOrigin) assets.add(u.pathname);
      else if (opts?.mirrorCdn && isCdnOriginAllowed(u.hostname, opts)) cdnUrls.add(u.href);
    } catch {}
  }
  for (const m of text.matchAll(/importScripts\(([^)]+)\)/gi)) {
    for (const q of m[1].matchAll(/["']([^"']+)["']/g)) {
      classifyUrl(q[1], currentPath, targetOrigin, targetHost, pages, assets, cdnUrls, opts, baseOrigin);
    }
  }
  for (const m of text.matchAll(/["'](\/[^"'\s)]+\.(?:js|mjs|css|woff2?|png|jpe?g|webp|svg|wasm|json|webmanifest|mp4|webm|bin|mp3))["']/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets, cdnUrls, opts, baseOrigin);
  }
  for (const m of text.matchAll(/["'](https?:\/\/[^"'\s)]+\.(?:js|mjs|css|woff2?|png|jpe?g|webp|svg|wasm|json|webmanifest|mp4|webm|bin|mp3))["']/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets, cdnUrls, opts, baseOrigin);
  }
  for (const m of text.matchAll(/["'](\/(?:assets|static|media|images|img|css|js|fonts|_next|build|dist)\/[^"'\s)]+)["']/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets, cdnUrls, opts, baseOrigin);
  }
  return { assets: [...assets], cdnUrls: [...cdnUrls] };
}

function pickHeaders(headers) {
  const keys = [
    'content-type',
    'location',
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
    'etag',
    'last-modified'
  ];
  const out = {};
  for (const k of keys) {
    const v = typeof headers.get === 'function' ? headers.get(k) : headers[k];
    if (v !== null && v !== undefined) out[k] = String(v);
  }
  return out;
}

function findChromeExecutable(preferred) {
  if (preferred && fs.existsSync(preferred)) return preferred;
  const candidates = [
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser'
  ];
  return candidates.find(p => fs.existsSync(p)) || undefined;
}

async function ensureAuthStorageState(opts, targetOrigin) {
  if (!opts.useAuth) return null;
  const authPath = path.resolve(opts.authPath);
  ensureGitignorePattern('.mirror-auth/');
  if (fs.existsSync(authPath)) {
    console.log('[auth] Using existing storageState:', authPath);
    return JSON.parse(fs.readFileSync(authPath, 'utf8'));
  }

  const pw = resolveOptionalPkg('playwright-core');
  if (!pw) {
    throw new Error('playwright-core is required for interactive --auth login.');
  }
  const executablePath = findChromeExecutable(opts.chromePath);
  fs.mkdirSync(path.dirname(authPath), { recursive: true });
  const browser = await pw.chromium.launch({ executablePath, headless: false });
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    ...(opts.userAgent ? { userAgent: opts.userAgent } : {})
  });
  const page = await context.newPage();
  await page.goto(targetOrigin + '/', { waitUntil: 'load', timeout: 60000 });

  await new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.question('\n[auth] Complete login in the open browser window, then press ENTER to save session state...', () => {
      rl.close();
      resolve();
    });
  });

  const state = await context.storageState({ path: authPath });
  await browser.close();
  console.log('[auth] Saved storageState to:', authPath);
  return state;
}

async function sampleSseStreamFallback(url, fetchCtx) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 900);
  const events = [];
  const start = Date.now();
  try {
    const res = await fetchWithBackoff(url, { headers: { Accept: 'text/event-stream' }, signal: ctrl.signal }, { ...fetchCtx, maxAttempts: 1 });
    const reader = res.body?.getReader?.();
    if (!reader) return events;
    const dec = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (value) buf += dec.decode(value, { stream: true });
      const blocks = buf.split(/\r?\n\r?\n/);
      buf = blocks.pop() || '';
      for (const blk of blocks) {
        if (!blk.trim()) continue;
        let type = 'message';
        let id = '';
        const dataLines = [];
        for (const ln of blk.split(/\r?\n/)) {
          if (ln.startsWith('event:')) type = ln.slice(6).trim();
          else if (ln.startsWith('id:')) id = ln.slice(3).trim();
          else if (ln.startsWith('data:')) dataLines.push(ln.slice(5).replace(/^ /, ''));
        }
        events.push({ type, data: dataLines.join('\n'), lastEventId: id, tMs: Date.now() - start });
      }
      if (done) break;
    }
  } catch {}
  clearTimeout(timer);
  return events;
}

async function captureRuntimeWithPlaywright(opts, targetOrigin, targetHost, routes, frontendDir, existingAssetHashes, storageState, apiMocksMap, cdnAssetsMap) {
  const pw = resolveOptionalPkg('playwright-core');
  if (!pw) {
    console.log('[runtime-intercept] playwright-core unavailable; skipping runtime capture.');
    return { runtimeAssets: [], apiMocks: [...apiMocksMap.values()], wsMocks: [], sseMocks: [], cdnRuntime: [], workerAssets: [], skipped: true };
  }
  const executablePath = findChromeExecutable(opts.chromePath);
  const browser = await pw.chromium.launch({
    executablePath,
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage']
  });

  const capturedAssets = new Map();
  const wsMocksMap = new Map();
  const sseMocksMap = new Map();
  const sseUrlsSeen = new Map();
  const workerAssets = new Set();
  const storageSnapshot = { localStorage: {}, sessionStorage: {}, indexedDB: {} };
  let traceSeq = 0;

  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    ...(opts.userAgent ? { userAgent: opts.userAgent } : {}),
    ...(storageState ? { storageState } : {})
  });

  // Non-invasive EventSource recorder in extraction browser only
  await context.addInitScript(() => {
    const OrigES = window.EventSource;
    if (!OrigES) return;
    window.__vmSseStreams = [];
    window.EventSource = function(url, init) {
      const es = new OrigES(url, init);
      const rec = { url: String(url), startMs: Date.now(), events: [], hooked: { message: true } };
      window.__vmSseStreams.push(rec);
      const recordEv = (type, ev) => {
        rec.events.push({
          type,
          data: String(ev.data ?? ''),
          lastEventId: String(ev.lastEventId ?? ''),
          tMs: Date.now() - rec.startMs
        });
      };
      es.addEventListener('message', (ev) => recordEv('message', ev));
      const origAdd = es.addEventListener.bind(es);
      es.addEventListener = function(type, listener, optsArg) {
        if (type && !rec.hooked[type]) {
          rec.hooked[type] = true;
          origAdd(type, (ev) => recordEv(type, ev));
        }
        return origAdd(type, listener, optsArg);
      };
      return es;
    };
    window.EventSource.prototype = OrigES.prototype;
    window.EventSource.CONNECTING = OrigES.CONNECTING;
    window.EventSource.OPEN = OrigES.OPEN;
    window.EventSource.CLOSED = OrigES.CLOSED;
  });

  const page = await context.newPage();

  page.on('worker', async (worker) => {
    try {
      const wu = new URL(worker.url());
      if (wu.origin === targetOrigin && isSameTargetOriginHost(wu.hostname, targetHost)) {
        workerAssets.add(wu.pathname);
      }
    } catch {}
  });

  page.on('websocket', (ws) => {
    try {
      const u = new URL(ws.url());
      if (u.origin.replace(/^ws/, 'http') !== targetOrigin && !isCdnOriginAllowed(u.hostname, opts)) return;
      const startMs = Date.now();
      const key = u.pathname + u.search;
      const rec = wsMocksMap.get(key) || {
        url: ws.url(),
        pathname: u.pathname,
        query: u.search,
        pathWithQuery: key,
        frames: []
      };
      wsMocksMap.set(key, rec);
      let outCount = 0;

      ws.on('framesent', ({ payload }) => {
        const isBinary = Buffer.isBuffer(payload);
        rec.frames.push({
          dir: 'out',
          tMs: Date.now() - startMs,
          outIndex: outCount++,
          isBinary,
          payload: isBinary ? payload.toString('base64') : String(payload)
        });
      });

      ws.on('framereceived', ({ payload }) => {
        const isBinary = Buffer.isBuffer(payload);
        rec.frames.push({
          dir: 'in',
          tMs: Date.now() - startMs,
          afterOutIndex: outCount - 1,
          isBinary,
          payload: isBinary ? payload.toString('base64') : String(payload)
        });
      });
    } catch {}
  });

  page.on('response', async (res) => {
    try {
      const req = res.request();
      const u = new URL(res.url());
      const h = u.hostname.toLowerCase();
      const isSameTarget = u.origin === targetOrigin && isSameTargetOriginHost(h, targetHost);
      const resType = req.resourceType();
      const method = req.method().toUpperCase();
      const resHeaders = res.headers();
      const contentType = (resHeaders['content-type'] || '').toLowerCase();

      // Mirror external CDN assets under /_ext/<hostDir><pathname>
      if (!isSameTarget) {
        if (opts.mirrorCdn && isCdnOriginAllowed(h, opts) && res.status() === 200 && method === 'GET') {
          const hostDir = cdnHostDir(u);
          const localPath = `/_ext/${hostDir}${u.pathname}`;
          if (!cdnAssetsMap.has(u.href)) {
            const buf = await res.body();
            cdnAssetsMap.set(u.href, {
              originalUrl: u.href,
              origin: u.origin,
              hostname: h,
              hostDir,
              pathname: u.pathname,
              localPath,
              contentType,
              headers: {
                ...(resHeaders['content-type'] ? { 'content-type': resHeaders['content-type'] } : {}),
                ...(resHeaders['cache-control'] ? { 'cache-control': resHeaders['cache-control'] } : {})
              },
              buf
            });
          }
        }
        return;
      }

      const p = u.pathname;
      const query = u.search || '';
      const pathWithQuery = p + query;

      // Track open SSE streams without calling res.text() which would block forever on live SSE
      if (contentType.includes('text/event-stream')) {
        if (!sseUrlsSeen.has(pathWithQuery)) {
          sseUrlsSeen.set(pathWithQuery, {
            pathname: p,
            query,
            pathWithQuery,
            url: res.url(),
            headers: {
              'content-type': resHeaders['content-type'] || 'text/event-stream',
              'cache-control': resHeaders['cache-control'] || 'no-cache'
            }
          });
        }
        return;
      }

      const varyHeaders = extractVaryHeaders(req.headers(), resHeaders['vary'] || '');
      const hasNegotiationHeader = Boolean(
        varyHeaders.rsc ||
        varyHeaders['next-router-state-tree'] ||
        varyHeaders['hx-request'] ||
        contentType.includes('text/x-component') ||
        (resHeaders['vary'] && /rsc|hx-request|next-router|accept/i.test(resHeaders['vary']))
      );

      // Capture same-origin XHR/Fetch JSON, GraphQL, RSC & negotiated responses keyed by (method, pathname, query, varyHeaders)
      if (((resType === 'fetch' || resType === 'xhr') && (contentType.includes('application/json') || contentType.includes('text/x-component') || contentType.includes('text/html') || /graphql/i.test(p) || hasNegotiationHeader || res.status() < 500)) ||
          hasNegotiationHeader) {
        if ((resType === 'fetch' || resType === 'xhr') || hasNegotiationHeader) {
          const postData = req.postData() || '';
          const bodyHash = method === 'GET' ? '' : normalizeBodyHash(postData, req.headers()['content-type'] || '');
          const textBody = res.status() < 500 ? await res.text() : '';
          const respHash = sha256Buffer(Buffer.from(textBody, 'utf8')).slice(0, 8);
          const mockKey = `${method}:${pathWithQuery}:${canonicalVaryKey(varyHeaders)}:${bodyHash}:${res.status()}:${respHash}`;
          if (!apiMocksMap.has(mockKey) && res.status() < 500) {
            apiMocksMap.set(mockKey, {
              seq: traceSeq++,
              method,
              path: p,
              pathname: p,
              query,
              pathWithQuery,
              varyHeaders,
              requestBody: method === 'GET' ? undefined : postData.slice(0, 65536),
              bodyHash,
              status: res.status(),
              headers: {
                ...(resHeaders['content-type'] ? { 'content-type': resHeaders['content-type'] } : {}),
                ...(resHeaders['cache-control'] ? { 'cache-control': resHeaders['cache-control'] } : {}),
                ...(resHeaders['vary'] ? { vary: resHeaders['vary'] } : {})
              },
              responseBody: textBody,
              isNegotiated: hasNegotiationHeader
            });
          }
        }
        if (!ASSET_EXT_RE.test(p)) return;
      }

      if (res.status() !== 200) return;
      if (p.endsWith('/') || routes.includes(p)) return;
      if (capturedAssets.has(p)) return;
      if (method !== 'GET') return;
      if ((resType === 'fetch' || resType === 'xhr') && !ASSET_EXT_RE.test(p)) return;

      const buf = await res.body();
      capturedAssets.set(p, { buf, contentType });
    } catch {}
  });

  for (const route of routes.slice(0, 40)) {
    try {
      await page.goto(`${targetOrigin}${route}`, { waitUntil: 'load', timeout: 30000 });
      await page.evaluate(async () => {
        await document.fonts.ready;
        for (const img of Array.from(document.images)) {
          img.scrollIntoView({ behavior: 'instant', block: 'center' });
          await new Promise(r => setTimeout(r, 40));
        }
        window.scrollTo(0, 0);
      });
      await page.waitForTimeout(1100);

      const sseCaptured = await page.evaluate(() => {
        return (window.__vmSseStreams || []).map(s => {
          try {
            const u = new URL(s.url, location.href);
            return { pathname: u.pathname, query: u.search || '', pathWithQuery: u.pathname + (u.search || ''), events: s.events };
          } catch {
            return null;
          }
        }).filter(Boolean);
      });
      for (const s of sseCaptured) {
        if (!s.events.length) continue;
        const meta = sseUrlsSeen.get(s.pathWithQuery);
        const existing = sseMocksMap.get(s.pathWithQuery);
        if (!existing || s.events.length > existing.events.length) {
          sseMocksMap.set(s.pathWithQuery, {
            pathname: s.pathname,
            query: s.query,
            pathWithQuery: s.pathWithQuery,
            headers: meta?.headers || { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' },
            events: s.events
          });
        }
      }

      // Inspect client storage metadata safely (excluding raw secrets/auth tokens)
      const routeStorage = await page.evaluate(async () => {
        const sensitiveRe = /(?:token|auth|session|secret|jwt|password|passwd|cookie|api_?key|bearer)/i;
        const inspectKv = (store) => {
          const out = {};
          try {
            for (let i = 0; i < store.length; i++) {
              const k = store.key(i);
              const v = String(store.getItem(k) ?? '');
              if (sensitiveRe.test(k)) {
                out[k] = { type: 'redacted', redacted: true, length: v.length };
              } else {
                let valType = 'string';
                try {
                  const parsed = JSON.parse(v);
                  valType = Array.isArray(parsed) ? 'json-array' : (parsed && typeof parsed === 'object' ? 'json-object' : typeof parsed);
                } catch {}
                out[k] = { type: valType, redacted: false, length: v.length };
              }
            }
          } catch {}
          return out;
        };

        const idb = {};
        try {
          if (typeof indexedDB !== 'undefined' && typeof indexedDB.databases === 'function') {
            const dbs = await indexedDB.databases();
            for (const d of dbs) {
              if (!d.name) continue;
              const stores = await new Promise((resolve) => {
                try {
                  const req = indexedDB.open(d.name);
                  req.onsuccess = () => {
                    try {
                      const db = req.result;
                      const names = Array.from(db.objectStoreNames || []);
                      db.close();
                      resolve(names);
                    } catch { resolve([]); }
                  };
                  req.onerror = () => resolve([]);
                  setTimeout(() => resolve([]), 800);
                } catch { resolve([]); }
              });
              idb[d.name] = { version: d.version || 1, objectStores: stores };
            }
          }
        } catch {}

        return {
          localStorage: inspectKv(window.localStorage),
          sessionStorage: inspectKv(window.sessionStorage),
          indexedDB: idb
        };
      });
      Object.assign(storageSnapshot.localStorage, routeStorage.localStorage);
      Object.assign(storageSnapshot.sessionStorage, routeStorage.sessionStorage);
      Object.assign(storageSnapshot.indexedDB, routeStorage.indexedDB);
    } catch {}
  }

  await browser.close();

  // Fallback stream sampler for SSE endpoints opened without EventSource (e.g. fetch ReadableStream)
  for (const [k, meta] of sseUrlsSeen.entries()) {
    if (!sseMocksMap.has(k) || sseMocksMap.get(k).events.length === 0) {
      const evs = await sampleSseStreamFallback(meta.url, { delayMs: 0, userAgent: opts.userAgent, storageState });
      if (evs.length > 0) {
        sseMocksMap.set(k, {
          pathname: meta.pathname,
          query: meta.query,
          pathWithQuery: meta.pathWithQuery,
          headers: meta.headers,
          events: evs
        });
      }
    }
  }

  const runtimeAssets = [];
  for (const [p, { buf, contentType }] of capturedAssets.entries()) {
    const dest = localFilePath(frontendDir, p);
    const isTextDoc = contentType.includes('text/html') || contentType.includes('xml');
    const outBuf = isTextDoc ? Buffer.from(rewriteOriginUrls(buf.toString('utf8'), targetOrigin, opts.localOrigin), 'utf8') : buf;
    const { written, sha256 } = saveFileIfChanged(dest, outBuf);
    existingAssetHashes[p] = { sha256, bytes: outBuf.length };
    runtimeAssets.push(p);
    if (written) console.log('RUNTIME INTERCEPT:', p, outBuf.length);
  }
  return {
    runtimeAssets,
    workerAssets: [...workerAssets],
    wsMocks: [...wsMocksMap.values()],
    sseMocks: [...sseMocksMap.values()],
    clientStorage: storageSnapshot,
    skipped: false
  };
}

async function mirrorWebTarget(opts) {
  const startUrl = new URL(opts.target);
  const targetOrigin = startUrl.origin;
  const targetHost = startUrl.hostname.toLowerCase();
  const frontendDir = path.resolve(opts.frontend);
  const respDir = path.resolve(opts.responses);
  const manifestPath = path.join(respDir, 'manifest.json');
  fs.mkdirSync(frontendDir, { recursive: true });
  fs.mkdirSync(respDir, { recursive: true });

  const storageState = await ensureAuthStorageState(opts, targetOrigin);
  const fetchCtx = { delayMs: opts.delayMs, userAgent: opts.userAgent, storageState };

  const prevManifest = (opts.resume && fs.existsSync(manifestPath))
    ? JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
    : null;
  const assetHashes = { ...(prevManifest?.assetHashes || {}) };
  let skippedResume = 0;

  const apiMocksMap = new Map();
  const cdnAssetsMap = new Map();
  const cdnQueue = [];
  const visitedCdn = new Set();

  const pageQueue = [startUrl.pathname || '/'];
  const assetQueue = [];
  const formEndpoints = new Set();
  const visitedPages = new Set();
  const visitedAssets = new Set();
  const discovered200Routes = new Set();
  const probedEndpoints = [];
  let isSpaOrPwa = false;

  try {
    const rRes = await fetchWithBackoff(`${targetOrigin}/robots.txt`, {}, fetchCtx);
    if (rRes.ok) {
      const rTxt = await rRes.text();
      saveFileIfChanged(path.join(frontendDir, 'robots.txt'), Buffer.from(rewriteOriginUrls(rTxt, targetOrigin, opts.localOrigin), 'utf8'));
      for (const m of rTxt.matchAll(/^Sitemap:\s*(\S+)/gim)) {
        try {
          const su = new URL(m[1]);
          if (su.hostname.toLowerCase() === targetHost) pageQueue.push(su.pathname);
        } catch {}
      }
    }
  } catch {}

  for (const smPath of ['/sitemap.xml', '/sitemap_index.xml']) {
    try {
      const sRes = await fetchWithBackoff(`${targetOrigin}${smPath}`, {}, fetchCtx);
      if (sRes.ok) {
        const sTxt = await sRes.text();
        saveFileIfChanged(localFilePath(frontendDir, smPath), Buffer.from(rewriteOriginUrls(sTxt, targetOrigin, opts.localOrigin), 'utf8'));
        for (const m of sTxt.matchAll(/<loc>([^<]+)<\/loc>/gi)) {
          try {
            const lu = new URL(m[1].trim());
            if (lu.hostname.toLowerCase() === targetHost) pageQueue.push(lu.pathname);
          } catch {}
        }
      }
    } catch {}
  }

  while (pageQueue.length > 0 && visitedPages.size < opts.maxPages) {
    const batch = [];
    while (pageQueue.length > 0 && batch.length < opts.concurrency && (visitedPages.size + batch.length) < opts.maxPages) {
      const p = pageQueue.shift();
      if (!visitedPages.has(p)) {
        visitedPages.add(p);
        batch.push(p);
      }
    }
    if (!batch.length) break;

    await runPool(batch, opts.concurrency, async (p) => {
      try {
        const reqHdrs = { Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8' };
        const res = await fetchWithBackoff(`${targetOrigin}${p}`, { redirect: 'manual', headers: reqHdrs }, fetchCtx);
        if (res.status >= 300 && res.status < 400) {
          const loc = res.headers.get('location');
          if (loc) {
            try {
              const lu = new URL(loc, targetOrigin + p);
              if (lu.hostname.toLowerCase() === targetHost && !visitedPages.has(lu.pathname)) {
                pageQueue.push(lu.pathname);
              }
            } catch {}
          }
          return;
        }
        if (res.status !== 200) return;

        const ct = (res.headers.get('content-type') || '').toLowerCase();
        const buf = Buffer.from(await res.arrayBuffer());
        const baseSha = sha256Buffer(buf);

        // Probe Vary header negotiation dimensions if advertised (RSC, HX-Request, Accept)
        const varyHdr = res.headers.get('vary') || '';
        if (varyHdr && /\b(rsc|next-router-state-tree|hx-request|hx-target|accept)\b/i.test(varyHdr)) {
          const altProbes = [];
          if (/\brsc\b/i.test(varyHdr)) altProbes.push({ RSC: '1', Accept: 'text/x-component' });
          if (/\bhx-request\b/i.test(varyHdr)) altProbes.push({ 'HX-Request': 'true' });
          if (/\baccept\b/i.test(varyHdr)) altProbes.push({ Accept: 'application/json' });

          let hasDistinctVariant = false;
          for (const ah of altProbes) {
            try {
              const aRes = await fetchWithBackoff(`${targetOrigin}${p}`, { redirect: 'manual', headers: ah }, fetchCtx);
              if (aRes.status === 200) {
                const aBuf = Buffer.from(await aRes.arrayBuffer());
                const aCt = (aRes.headers.get('content-type') || '').toLowerCase();
                if (aCt !== ct || sha256Buffer(aBuf) !== baseSha) {
                  hasDistinctVariant = true;
                  const vh = extractVaryHeaders(ah, aRes.headers.get('vary') || varyHdr);
                  const key = `GET:${p}:${canonicalVaryKey(vh)}:`;
                  apiMocksMap.set(key, {
                    method: 'GET',
                    path: p,
                    pathname: p,
                    query: '',
                    pathWithQuery: p,
                    varyHeaders: vh,
                    bodyHash: '',
                    status: aRes.status,
                    headers: pickHeaders(aRes.headers),
                    responseBody: aBuf.toString('utf8'),
                    isNegotiated: true
                  });
                }
              }
            } catch {}
          }
          if (hasDistinctVariant) {
            const baseVh = extractVaryHeaders({ accept: 'text/html' }, varyHdr);
            const baseKey = `GET:${p}:${canonicalVaryKey(baseVh)}:`;
            apiMocksMap.set(baseKey, {
              method: 'GET',
              path: p,
              pathname: p,
              query: '',
              pathWithQuery: p,
              varyHeaders: baseVh,
              bodyHash: '',
              status: res.status,
              headers: pickHeaders(res.headers),
              responseBody: rewriteOriginUrls(buf.toString('utf8'), targetOrigin, opts.localOrigin),
              isNegotiated: true
            });
          }
        }

        if (ct.includes('text/html')) {
          const html = buf.toString('utf8');
          if (/id=["'](?:root|app|__next)["']/i.test(html) || /rel=["']manifest["']/i.test(html) || /serviceWorker/i.test(html)) {
            isSpaOrPwa = true;
          }
          const { pages, assets, forms, cdnUrls } = extractFromHtml(html, p, targetOrigin, targetHost, opts);
          for (const np of pages) if (!visitedPages.has(np)) pageQueue.push(np);
          for (const na of assets) if (!visitedAssets.has(na)) assetQueue.push(na);
          for (const nf of forms) formEndpoints.add(nf);
          for (const cu of cdnUrls) if (!visitedCdn.has(cu)) cdnQueue.push(cu);

          const outBuf = Buffer.from(rewriteOriginUrls(html, targetOrigin, opts.localOrigin), 'utf8');
          const { sha256 } = saveFileIfChanged(localFilePath(frontendDir, p), outBuf);
          assetHashes[p] = { sha256, bytes: outBuf.length };
          discovered200Routes.add(p);
          console.log('PAGE 200:', p);
        } else if (ct.includes('xml') || ct.includes('text/plain')) {
          const outBuf = Buffer.from(rewriteOriginUrls(buf.toString('utf8'), targetOrigin, opts.localOrigin), 'utf8');
          saveFileIfChanged(localFilePath(frontendDir, p), outBuf);
        } else {
          saveFileIfChanged(localFilePath(frontendDir, p), buf);
        }
      } catch (e) {
        console.warn('PAGE ERR:', p, e.message);
      }
    });
  }

  const assetDirs = new Set();
  while (assetQueue.length > 0) {
    const batch = [];
    while (assetQueue.length > 0 && batch.length < opts.concurrency) {
      const a = assetQueue.shift();
      if (!visitedAssets.has(a)) {
        visitedAssets.add(a);
        batch.push(a);
      }
    }
    if (!batch.length) break;

    await runPool(batch, opts.concurrency, async (a) => {
      const dirName = path.posix.dirname(a);
      if (dirName && dirName !== '/') assetDirs.add(dirName + '/');

      const dest = localFilePath(frontendDir, a);
      const prevInfo = assetHashes[a];
      if (opts.resume && prevInfo && fs.existsSync(dest)) {
        const diskHash = sha256Buffer(fs.readFileSync(dest));
        if (diskHash === prevInfo.sha256) {
          try {
            const headRes = await fetchWithBackoff(`${targetOrigin}${a}`, { method: 'HEAD' }, { ...fetchCtx, maxAttempts: 2 });
            const cl = Number(headRes.headers.get('content-length') || -1);
            const etag = headRes.headers.get('etag') || null;
            if ((etag && prevInfo.etag && etag === prevInfo.etag) || (cl > 0 && cl === prevInfo.bytes)) {
              skippedResume++;
              if (/\.(css|js|mjs|cjs)$/i.test(a)) {
                const { assets, cdnUrls } = extractFromCssOrJs(fs.readFileSync(dest, 'utf8'), a, targetOrigin, targetHost, opts);
                for (const na of assets) if (!visitedAssets.has(na)) assetQueue.push(na);
                for (const cu of cdnUrls) if (!visitedCdn.has(cu)) cdnQueue.push(cu);
              }
              return;
            }
          } catch {}
        }
      }

      try {
        const res = await fetchWithBackoff(`${targetOrigin}${a}`, {}, fetchCtx);
        if (!res.ok) return;
        const buf = Buffer.from(await res.arrayBuffer());
        const { sha256 } = saveFileIfChanged(dest, buf);
        assetHashes[a] = {
          sha256,
          bytes: buf.length,
          etag: res.headers.get('etag') || null,
          lastModified: res.headers.get('last-modified') || null
        };
        console.log('ASSET 200:', a, buf.length);

        if (/\.(css|js|mjs|cjs)$/i.test(a)) {
          const { assets, cdnUrls } = extractFromCssOrJs(buf.toString('utf8'), a, targetOrigin, targetHost, opts);
          for (const na of assets) if (!visitedAssets.has(na)) assetQueue.push(na);
          for (const cu of cdnUrls) if (!visitedCdn.has(cu)) cdnQueue.push(cu);
        } else if (/\.(webmanifest|json)$/i.test(a)) {
          try {
            const parsed = JSON.parse(buf.toString('utf8'));
            if (Array.isArray(parsed.icons)) {
              isSpaOrPwa = true;
              for (const ic of parsed.icons) {
                if (ic.src) {
                  const u = new URL(ic.src, targetOrigin + a);
                  if (u.hostname.toLowerCase() === targetHost && !visitedAssets.has(u.pathname)) {
                    assetQueue.push(u.pathname);
                  }
                }
              }
            }
          } catch {}
        }
      } catch (e) {
        console.warn('ASSET ERR:', a, e.message);
      }
    });
  }

  let runtimeCapture = { runtimeAssets: [], workerAssets: [], wsMocks: [], sseMocks: [], skipped: true };
  if (!opts.noBrowser) {
    runtimeCapture = await captureRuntimeWithPlaywright(
      opts,
      targetOrigin,
      targetHost,
      [...discovered200Routes],
      frontendDir,
      assetHashes,
      storageState,
      apiMocksMap,
      cdnAssetsMap
    );
    for (const ra of runtimeCapture.runtimeAssets) {
      visitedAssets.add(ra);
      const dirName = path.posix.dirname(ra);
      if (dirName && dirName !== '/') assetDirs.add(dirName + '/');
    }
    // Extract any references discovered inside runtime worker or CSS/JS files
    for (const ra of [...runtimeCapture.runtimeAssets, ...(runtimeCapture.workerAssets || [])]) {
      const f = localFilePath(frontendDir, ra);
      if (fs.existsSync(f) && /\.(css|js|mjs|cjs)$/i.test(f)) {
        const { assets, cdnUrls } = extractFromCssOrJs(fs.readFileSync(f, 'utf8'), ra, targetOrigin, targetHost, opts);
        for (const na of assets) if (!visitedAssets.has(na)) assetQueue.push(na);
        for (const cu of cdnUrls) if (!visitedCdn.has(cu)) cdnQueue.push(cu);
      }
    }
    while (assetQueue.length > 0) {
      const a = assetQueue.shift();
      if (visitedAssets.has(a)) continue;
      visitedAssets.add(a);
      const dirName = path.posix.dirname(a);
      if (dirName && dirName !== '/') assetDirs.add(dirName + '/');
      try {
        const res = await fetchWithBackoff(`${targetOrigin}${a}`, {}, fetchCtx);
        if (!res.ok) continue;
        const buf = Buffer.from(await res.arrayBuffer());
        const { sha256 } = saveFileIfChanged(localFilePath(frontendDir, a), buf);
        assetHashes[a] = { sha256, bytes: buf.length };
      } catch {}
    }
  }

  // Fetch any remaining static/transitive CDN assets when --mirror-cdn is enabled
  if (opts.mirrorCdn) {
    while (cdnQueue.length > 0) {
      const cu = cdnQueue.shift();
      if (visitedCdn.has(cu)) continue;
      visitedCdn.add(cu);
      try {
        const u = new URL(cu);
        if (!isCdnOriginAllowed(u.hostname, opts)) continue;
        if (!cdnAssetsMap.has(cu)) {
          const res = await fetchWithBackoff(cu, {}, { delayMs: opts.delayMs, userAgent: opts.userAgent });
          if (!res.ok) continue;
          const buf = Buffer.from(await res.arrayBuffer());
          const hostDir = cdnHostDir(u);
          const localPath = `/_ext/${hostDir}${u.pathname}`;
          const ct = (res.headers.get('content-type') || '').toLowerCase();
          cdnAssetsMap.set(cu, {
            originalUrl: cu,
            origin: u.origin,
            hostname: u.hostname.toLowerCase(),
            hostDir,
            pathname: u.pathname,
            localPath,
            contentType: ct,
            headers: pickHeaders(res.headers),
            buf
          });
        }
        const entry = cdnAssetsMap.get(cu);
        if (entry && (/\.(css|js|mjs|cjs)$/i.test(entry.pathname) || entry.contentType.includes('css') || entry.contentType.includes('javascript'))) {
          const { cdnUrls } = extractFromCssOrJs(entry.buf.toString('utf8'), entry.pathname, targetOrigin, targetHost, opts, entry.origin);
          for (const subCu of cdnUrls) if (!visitedCdn.has(subCu)) cdnQueue.push(subCu);
        }
      } catch {}
    }
  }

  // Save mirrored external CDN assets under ./frontend/_ext/<hostDir><pathname>
  const cdnMappings = [];
  const cdnPathSetsByHost = new Map();
  for (const entry of cdnAssetsMap.values()) {
    const dest = localFilePath(frontendDir, entry.localPath);
    const { sha256 } = saveFileIfChanged(dest, entry.buf);
    assetHashes[entry.localPath] = { sha256, bytes: entry.buf.length, headers: entry.headers };
    visitedAssets.add(entry.localPath);
    cdnMappings.push({
      originalUrl: entry.originalUrl,
      origin: entry.origin,
      hostname: entry.hostname,
      hostDir: entry.hostDir,
      pathname: entry.pathname,
      localPath: entry.localPath,
      headers: entry.headers
    });
    if (!cdnPathSetsByHost.has(entry.hostDir)) {
      cdnPathSetsByHost.set(entry.hostDir, { origin: entry.origin, paths: new Set() });
    }
    cdnPathSetsByHost.get(entry.hostDir).paths.add(entry.pathname);
    console.log('CDN 200:', entry.originalUrl, '->', entry.localPath);
  }

  // Rewrite origin + CDN URLs across all captured frontend text files & API mock responses
  if (fs.existsSync(frontendDir)) {
    const textExtRe = /\.(html?|css|js|mjs|cjs|svg|xml|txt|webmanifest)$/i;
    const extRoot = path.join(frontendDir, '_ext');
    function rewriteWalk(dir) {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, e.name);
        if (e.isDirectory()) {
          rewriteWalk(full);
          continue;
        }
        if (!e.isFile()) continue;
        const isExtAsset = full.startsWith(extRoot + path.sep);
        const rawCt = isExtAsset
          ? (cdnMappings.find(m => localFilePath(frontendDir, m.localPath) === full)?.headers?.['content-type'] || '')
          : '';
        if (!textExtRe.test(e.name) && !/(css|javascript|html|svg)/i.test(rawCt)) continue;
        const orig = fs.readFileSync(full, 'utf8');
        let next = rewriteOriginUrls(orig, targetOrigin, opts.localOrigin, cdnMappings);
        if (isExtAsset) {
          const relFromExt = path.relative(extRoot, full).replace(/\\/g, '/');
          const hostDir = relFromExt.split('/')[0];
          const hostMeta = cdnPathSetsByHost.get(hostDir);
          if (hostMeta) next = rewriteCdnRootRelativeRefs(next, hostMeta.origin, hostDir, hostMeta.paths);
        }
        if (next !== orig) {
          fs.writeFileSync(full, next, 'utf8');
        }
      }
    }
    rewriteWalk(frontendDir);
  }

  const allApiMocks = [...apiMocksMap.values()].map(m => ({
    ...m,
    responseBody: typeof m.responseBody === 'string'
      ? rewriteOriginUrls(m.responseBody, targetOrigin, opts.localOrigin, cdnMappings)
      : m.responseBody
  }));

  let apiMocksFile = null;
  if (allApiMocks.length > 0) {
    apiMocksFile = 'api_mocks.json';
    saveFileIfChanged(path.join(respDir, apiMocksFile), Buffer.from(JSON.stringify(allApiMocks, null, 2), 'utf8'));
    console.log(`API MOCKS SAVED: ${allApiMocks.length} recorded API/Negotiated entries -> ${apiMocksFile}`);
  }

  let wsMocksFile = null;
  if (runtimeCapture.wsMocks?.length > 0) {
    wsMocksFile = 'ws_mocks.json';
    saveFileIfChanged(path.join(respDir, wsMocksFile), Buffer.from(JSON.stringify(runtimeCapture.wsMocks, null, 2), 'utf8'));
    console.log(`WS MOCKS SAVED: ${runtimeCapture.wsMocks.length} WebSocket stream(s) -> ${wsMocksFile}`);
  }

  let sseMocksFile = null;
  if (runtimeCapture.sseMocks?.length > 0) {
    sseMocksFile = 'sse_mocks.json';
    saveFileIfChanged(path.join(respDir, sseMocksFile), Buffer.from(JSON.stringify(runtimeCapture.sseMocks, null, 2), 'utf8'));
    console.log(`SSE MOCKS SAVED: ${runtimeCapture.sseMocks.length} SSE stream(s) -> ${sseMocksFile}`);
  }

  const probeSet = [
    ...new Set([
      ...STANDARD_PROBES,
      ...discovered200Routes,
      ...[...discovered200Routes].filter(r => r.length > 1 && r.endsWith('/')).map(r => r.slice(0, -1)),
      ...assetDirs,
      ...formEndpoints
    ])
  ];

  let directory403 = null;
  let redirect301 = null;
  let custom404 = null;
  const methodNotAllowed = {};
  const specialOverrides = {};

  await runPool(probeSet, opts.concurrency, async (p) => {
    try {
      const res = await fetchWithBackoff(`${targetOrigin}${p}`, { redirect: 'manual', headers: { Accept: 'text/html,application/xhtml+xml,*/*;q=0.8' } }, fetchCtx);
      const hdrs = pickHeaders(res.headers);
      const txt = await res.text();
      probedEndpoints.push({
        path: p,
        status: res.status,
        location: hdrs.location || null,
        contentType: (hdrs['content-type'] || '').split(';')[0].trim().toLowerCase() || null,
        headers: hdrs
      });

      if ((res.status === 301 || res.status === 302) && !redirect301) {
        saveFileIfChanged(path.join(respDir, '301-template.html'), Buffer.from(rewriteOriginUrls(txt, targetOrigin, opts.localOrigin, cdnMappings), 'utf8'));
        redirect301 = { status: res.status, headers: hdrs, file: '301-template.html' };
      } else if (res.status === 403 && assetDirs.has(p) && !directory403) {
        saveFileIfChanged(path.join(respDir, '403.html'), Buffer.from(rewriteOriginUrls(txt, targetOrigin, opts.localOrigin, cdnMappings), 'utf8'));
        directory403 = { status: 403, headers: hdrs, file: '403.html' };
      } else if (res.status === 404 && !custom404) {
        const html404 = rewriteOriginUrls(txt, targetOrigin, opts.localOrigin, cdnMappings);
        saveFileIfChanged(path.join(frontendDir, '404.html'), Buffer.from(html404, 'utf8'));
        saveFileIfChanged(path.join(respDir, '404.html'), Buffer.from(html404, 'utf8'));
        custom404 = { status: 404, headers: hdrs, file: '404.html' };
      } else if (res.status === 405 || formEndpoints.has(p)) {
        const slug = p.replace(/^\/+/, '').replace(/[^a-z0-9]+/gi, '-') || 'form';
        const fname = `${res.status}-${slug}.html`;
        saveFileIfChanged(path.join(respDir, fname), Buffer.from(rewriteOriginUrls(txt, targetOrigin, opts.localOrigin, cdnMappings), 'utf8'));
        methodNotAllowed[p] = { status: res.status, headers: hdrs, file: fname };
      } else if ((res.status === 200 || res.status === 401 || res.status === 403) && STANDARD_PROBES.includes(p) && !discovered200Routes.has(p)) {
        const slug = p.replace(/^\/+/, '').replace(/[^a-z0-9]+/gi, '-') || 'root';
        const fname = `special-${res.status}-${slug}.html`;
        const bodyOut = /\.(webmanifest|json)$/i.test(p) ? txt : rewriteOriginUrls(txt, targetOrigin, opts.localOrigin, cdnMappings);
        saveFileIfChanged(path.join(respDir, fname), Buffer.from(bodyOut, 'utf8'));
        if (res.status === 200) saveFileIfChanged(localFilePath(frontendDir, p), Buffer.from(bodyOut, 'utf8'));
        specialOverrides[p] = { status: res.status, headers: hdrs, file: fname };
      }
    } catch {}
  });

  const trailingSlashRedirect = probedEndpoints.some(e => (e.status === 301 || e.status === 302) && e.location && e.location.endsWith(e.path + '/'));
  const nonExistentProbe = probedEndpoints.find(e => e.path === '/non-existent-mirror-probe/');
  const spaFallback = Boolean(isSpaOrPwa && nonExistentProbe && nonExistentProbe.status === 200);

  const negotiatedVariants = allApiMocks
    .filter(m => m.isNegotiated)
    .map(m => ({
      method: m.method,
      pathname: m.pathname || m.path,
      query: m.query || '',
      varyHeaders: m.varyHeaders || {},
      status: m.status,
      contentType: (m.headers?.['content-type'] || '').split(';')[0].trim().toLowerCase() || null
    }));

  const manifest = {
    targetType: isSpaOrPwa ? 'spa-pwa' : 'website',
    origin: targetOrigin,
    localOrigin: opts.localOrigin,
    crawledAt: new Date().toISOString(),
    trailingSlashRedirect,
    spaFallback,
    isolationHeaders: (() => {
      const iso = {};
      const homeProbe = probedEndpoints.find(e => e.path === '/') || probedEndpoints.find(e => e.status === 200);
      for (const hk of ['cross-origin-opener-policy', 'cross-origin-embedder-policy', 'cross-origin-resource-policy']) {
        if (homeProbe?.headers?.[hk]) iso[hk] = homeProbe.headers[hk];
      }
      if (opts.coopCoep) {
        if (!iso['cross-origin-opener-policy']) iso['cross-origin-opener-policy'] = 'same-origin';
        if (!iso['cross-origin-embedder-policy']) iso['cross-origin-embedder-policy'] = 'require-corp';
        if (!iso['cross-origin-resource-policy']) iso['cross-origin-resource-policy'] = 'same-origin';
      }
      return iso;
    })(),
    apiMocksFile,
    wsMocksFile,
    sseMocksFile,
    cdnMappings,
    negotiatedVariants,
    workerAssets: runtimeCapture.workerAssets || [],
    discovered200Routes: [...discovered200Routes],
    discoveredForms: [...formEndpoints],
    discoveredAssets: [...visitedAssets],
    runtimeCapturedAssets: runtimeCapture.runtimeAssets,
    skippedResumeCount: skippedResume,
    assetDirs: [...assetDirs],
    assetHashes,
    directory403,
    redirect301,
    custom404,
    methodNotAllowed,
    specialOverrides,
    probedEndpoints
  };

  saveFileIfChanged(manifestPath, Buffer.from(JSON.stringify(manifest, null, 2), 'utf8'));
  console.log(`\nWEB MIRROR DONE (${manifest.targetType}): ${discovered200Routes.size} pages, ${visitedAssets.size} assets (${runtimeCapture.runtimeAssets.length} runtime, ${cdnMappings.length} cdn), ${skippedResume} resumed, ${probedEndpoints.length} probes`);

  if (runtimeCapture.clientStorage && !runtimeCapture.skipped) {
    const analysisDir = path.resolve(opts.analysis);
    fs.mkdirSync(analysisDir, { recursive: true });
    fs.writeFileSync(
      path.join(analysisDir, 'client_storage_schema.json'),
      JSON.stringify({ capturedAt: new Date().toISOString(), ...runtimeCapture.clientStorage }, null, 2)
    );
  }

  if (opts.analyzeRea || opts.reaCli) {
    await analyzeRea({
      frontend: frontendDir,
      appMirror: opts.appOut,
      responses: respDir,
      analysis: opts.analysis,
      reaCli: opts.reaCli
    });
  }

  if (opts.synthesizeBackend) {
    await synthesizeBackend({
      responses: respDir,
      analysis: opts.analysis,
      out: opts.backendOut
    });
  }

  if (opts.exportEditable) {
    await exportEditable({ frontendDir, outDir: opts.editableOut, origin: targetOrigin });
  }
}

async function mirrorAppTarget(opts) {
  const srcRoot = path.resolve(opts.target);
  if (!fs.existsSync(srcRoot)) {
    console.error(`App target path does not exist: ${srcRoot}`);
    process.exit(1);
  }
  const appOut = path.resolve(opts.appOut);
  const respDir = path.resolve(opts.responses);
  fs.mkdirSync(appOut, { recursive: true });
  fs.mkdirSync(respDir, { recursive: true });

  const files = [];
  let appFramework = 'local-bundle';

  const stat = fs.statSync(srcRoot);
  if (stat.isFile()) {
    const buf = fs.readFileSync(srcRoot);
    const baseName = path.basename(srcRoot);
    const { sha256 } = saveFileIfChanged(path.join(appOut, baseName), buf);
    files.push({ relPath: baseName, bytes: buf.length, sha256 });

    if (/\.asar$/i.test(baseName)) {
      appFramework = 'electron-asar';
      const asarPkg = resolveOptionalPkg('@electron/asar') || resolveOptionalPkg('asar');
      if (asarPkg?.extractAll) {
        asarPkg.extractAll(srcRoot, path.join(appOut, '_extracted_asar'));
      }
    } else if (/\.(zip|apk)$/i.test(baseName)) {
      appFramework = /\.apk$/i.test(baseName) ? 'android-apk' : 'zip-bundle';
      const extractedDir = path.join(appOut, '_extracted');
      try {
        if (process.platform === 'win32') {
          execFileSync('powershell.exe', ['-NoProfile', '-Command', `Expand-Archive -LiteralPath '${srcRoot.replace(/'/g, "''")}' -DestinationPath '${extractedDir.replace(/'/g, "''")}' -Force`]);
        } else {
          execFileSync('unzip', ['-o', srcRoot, '-d', extractedDir]);
        }
      } catch {}
    }

    function walkExtracted(dir) {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, e.name);
        const rel = path.relative(appOut, full).replace(/\\/g, '/');
        if (e.isDirectory()) walkExtracted(full);
        else if (e.isFile() && rel !== baseName) {
          const eb = fs.readFileSync(full);
          files.push({ relPath: rel, bytes: eb.length, sha256: sha256Buffer(eb) });
        }
      }
    }
    walkExtracted(appOut);
  } else {
    function walkAndCopy(dir) {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const srcPath = path.join(dir, entry.name);
        const rel = path.relative(srcRoot, srcPath).replace(/\\/g, '/');
        const dstPath = path.join(appOut, rel);
        if (entry.isDirectory()) {
          fs.mkdirSync(dstPath, { recursive: true });
          walkAndCopy(srcPath);
        } else if (entry.isFile()) {
          const buf = fs.readFileSync(srcPath);
          const { sha256 } = saveFileIfChanged(dstPath, buf);
          files.push({ relPath: rel, bytes: buf.length, sha256 });

          if (entry.name === 'AndroidManifest.xml') appFramework = 'android-apk';
          else if (entry.name === 'tauri.conf.json') appFramework = 'tauri';
          else if (entry.name.startsWith('capacitor.config')) appFramework = 'capacitor';
          else if (entry.name === 'package.json') {
            try {
              const pkg = JSON.parse(buf.toString('utf8'));
              if (pkg.dependencies?.electron || pkg.devDependencies?.electron || pkg.main) {
                if (appFramework === 'local-bundle') appFramework = 'electron';
              }
            } catch {}
          }
        }
      }
    }
    walkAndCopy(srcRoot);
  }

  const manifest = {
    targetType: 'app-bundle',
    appFramework,
    sourceRoot: srcRoot,
    mirrorRoot: appOut,
    mirroredAt: new Date().toISOString(),
    fileCount: files.length,
    files
  };

  saveFileIfChanged(path.join(respDir, 'manifest.json'), Buffer.from(JSON.stringify(manifest, null, 2), 'utf8'));
  console.log(`\nAPP MIRROR DONE (${appFramework}): ${files.length} files copied verbatim with SHA-256 checksums`);

  if (opts.analyzeRea || opts.reaCli) {
    await analyzeRea({
      frontend: opts.frontend,
      appMirror: appOut,
      responses: respDir,
      analysis: opts.analysis,
      reaCli: opts.reaCli
    });
  }
}

async function main() {
  const opts = parseArgs(process.argv);
  if (/^https?:\/\//i.test(opts.target)) {
    await mirrorWebTarget(opts);
  } else {
    await mirrorAppTarget(opts);
  }
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
