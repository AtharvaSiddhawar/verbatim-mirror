#!/usr/bin/env node
/**
 * Hybrid Static + Playwright Network-Intercept Extractor for verbatim-mirror.
 * Supports:
 *   - Websites / SSR / MPA / SPA / PWA (--target https://example.com/)
 *   - App packages / bundles: Electron (.asar), Tauri, Capacitor, APK/ZIP, local dirs (--target ./path/to/app)
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';

const require = createRequire(import.meta.url);

function resolveOptionalPkg(name) {
  const candidates = [
    process.cwd(),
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
    localOrigin: 'http://localhost:3000',
    maxPages: 250,
    concurrency: 6,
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
    else if (k === '--local-origin' && v) { args.localOrigin = v.replace(/\/+$/, ''); i++; }
    else if (k === '--max-pages' && v) { args.maxPages = Number(v) || 250; i++; }
    else if (k === '--concurrency' && v) { args.concurrency = Math.max(1, Number(v) || 6); i++; }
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

const ASSET_EXT_RE = /\.(css|js|mjs|cjs|map|svg|png|jpe?g|webp|avif|gif|ico|woff2?|ttf|otf|eot|wasm|mp4|webm|pdf|json|xml|txt|webmanifest)$/i;

function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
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

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function rewriteOriginUrls(text, targetOrigin, localOrigin) {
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
  return out;
}

function localFilePath(outDir, urlPath) {
  const clean = urlPath.split('?')[0].split('#')[0];
  if (clean === '/' || clean === '') return path.join(outDir, 'index.html');
  if (clean.endsWith('/')) return path.join(outDir, clean.slice(1), 'index.html');
  return path.join(outDir, clean.slice(1));
}

async function fetchWithBackoff(url, opts = {}, maxAttempts = 4) {
  let lastErr;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    try {
      return await fetch(url, opts);
    } catch (err) {
      lastErr = err;
      if (attempt < maxAttempts - 1) {
        const delayMs = 350 * Math.pow(2, attempt) + Math.floor(Math.random() * 150);
        await new Promise(r => setTimeout(r, delayMs));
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

function classifyUrl(raw, currentPath, targetOrigin, targetHost, outPages, outAssets) {
  if (!raw || /^(data:|mailto:|tel:|javascript:|#)/i.test(raw.trim())) return;
  let u;
  try {
    u = new URL(raw.trim(), targetOrigin + currentPath);
  } catch {
    return;
  }
  const h = u.hostname.toLowerCase();
  if (h !== targetHost && h !== `www.${targetHost}` && `www.${h}` !== targetHost) return;
  const p = u.pathname;
  if (ASSET_EXT_RE.test(p)) outAssets.add(p);
  else outPages.add(p);
}

function extractFromHtml(html, currentPath, targetOrigin, targetHost) {
  const pages = new Set();
  const assets = new Set();
  const forms = new Set();

  for (const m of html.matchAll(/(?:href|src|poster|data-src|data-poster)=["']([^"']+)["']/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets);
  }
  for (const m of html.matchAll(/<form[^>]*action=["']([^"']+)["']/gi)) {
    try {
      const u = new URL(m[1].trim(), targetOrigin + currentPath);
      if (u.hostname.toLowerCase() === targetHost) forms.add(u.pathname);
    } catch {}
  }
  for (const m of html.matchAll(/srcset=["']([^"']+)["']/gi)) {
    for (const part of m[1].split(',')) {
      const u = part.trim().split(/\s+/)[0];
      if (u) classifyUrl(u, currentPath, targetOrigin, targetHost, pages, assets);
    }
  }
  for (const m of html.matchAll(/url\((?:'|"|)([^'")]+)(?:'|"|)\)/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets);
  }
  for (const m of html.matchAll(/["'](\/(?:assets|static|media|images|img|css|js|fonts|_next|build|dist)\/[^"'\s)]+)["']/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets);
  }
  for (const m of html.matchAll(/navigator\.serviceWorker\.register\(\s*["']([^"']+)["']/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets);
  }
  for (const m of html.matchAll(/import\(\s*["']([^"']+)["']\s*\)/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets);
  }
  return { pages: [...pages], assets: [...assets], forms: [...forms] };
}

function extractFromCssOrJs(text, currentPath, targetOrigin, targetHost) {
  const assets = new Set();
  const pages = new Set();
  for (const m of text.matchAll(/url\((?:'|"|)([^'")]+)(?:'|"|)\)/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets);
  }
  for (const m of text.matchAll(/@import\s+(?:url\()?["']([^"']+)["']\)?/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets);
  }
  for (const m of text.matchAll(/import\s*\(\s*["']([^"']+)["']\s*\)/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets);
  }
  // SW precache / asset literal lists
  for (const m of text.matchAll(/["'](\/[^"'\s)]+\.(?:js|mjs|css|woff2?|png|jpe?g|webp|svg|wasm|json|webmanifest))["']/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets);
  }
  for (const m of text.matchAll(/["'](\/(?:assets|static|media|images|img|css|js|fonts|_next|build|dist)\/[^"'\s)]+)["']/gi)) {
    classifyUrl(m[1], currentPath, targetOrigin, targetHost, pages, assets);
  }
  return { assets: [...assets] };
}

function pickHeaders(headers) {
  const keys = [
    'content-type',
    'location',
    'allow',
    'cache-control',
    'pragma',
    'x-content-type-options',
    'x-frame-options',
    'referrer-policy',
    'permissions-policy',
    'etag',
    'last-modified'
  ];
  const out = {};
  for (const k of keys) {
    const v = headers.get(k);
    if (v !== null) out[k] = v;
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

async function captureRuntimeWithPlaywright(opts, targetOrigin, targetHost, routes, frontendDir, existingAssetHashes) {
  const pw = resolveOptionalPkg('playwright-core');
  if (!pw) {
    console.log('[runtime-intercept] playwright-core unavailable; skipping runtime capture.');
    return { runtimeAssets: [], skipped: true };
  }
  const executablePath = findChromeExecutable(opts.chromePath);
  const browser = await pw.chromium.launch({
    executablePath,
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage']
  });

  const captured = new Map();
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();

  page.on('response', async (res) => {
    try {
      if (res.status() !== 200) return;
      const u = new URL(res.url());
      const h = u.hostname.toLowerCase();
      if (h !== targetHost && h !== `www.${targetHost}` && `www.${h}` !== targetHost) return;
      if (u.origin !== targetOrigin) return;
      const p = u.pathname;
      if (p.endsWith('/') || routes.includes(p)) return;
      if (captured.has(p)) return;
      const buf = await res.body();
      captured.set(p, { buf, contentType: (res.headers()['content-type'] || '').toLowerCase() });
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
      await page.waitForTimeout(800);
    } catch {}
  }

  await browser.close();

  const runtimeAssets = [];
  for (const [p, { buf, contentType }] of captured.entries()) {
    const dest = localFilePath(frontendDir, p);
    const isTextDoc = contentType.includes('text/html') || contentType.includes('xml');
    const outBuf = isTextDoc ? Buffer.from(rewriteOriginUrls(buf.toString('utf8'), targetOrigin, opts.localOrigin), 'utf8') : buf;
    const { written, sha256 } = saveFileIfChanged(dest, outBuf);
    existingAssetHashes[p] = { sha256, bytes: outBuf.length };
    runtimeAssets.push(p);
    if (written) console.log('RUNTIME INTERCEPT:', p, outBuf.length);
  }
  return { runtimeAssets, skipped: false };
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

  const prevManifest = (opts.resume && fs.existsSync(manifestPath))
    ? JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
    : null;
  const assetHashes = { ...(prevManifest?.assetHashes || {}) };
  let skippedResume = 0;

  const pageQueue = [startUrl.pathname || '/'];
  const assetQueue = [];
  const formEndpoints = new Set();
  const visitedPages = new Set();
  const visitedAssets = new Set();
  const discovered200Routes = new Set();
  const probedEndpoints = [];
  let isSpaOrPwa = false;

  try {
    const rRes = await fetchWithBackoff(`${targetOrigin}/robots.txt`);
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
      const sRes = await fetchWithBackoff(`${targetOrigin}${smPath}`);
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
        const res = await fetchWithBackoff(`${targetOrigin}${p}`, { redirect: 'manual' });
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
        if (ct.includes('text/html')) {
          const html = buf.toString('utf8');
          if (/id=["'](?:root|app|__next)["']/i.test(html) || /rel=["']manifest["']/i.test(html) || /serviceWorker/i.test(html)) {
            isSpaOrPwa = true;
          }
          const { pages, assets, forms } = extractFromHtml(html, p, targetOrigin, targetHost);
          for (const np of pages) if (!visitedPages.has(np)) pageQueue.push(np);
          for (const na of assets) if (!visitedAssets.has(na)) assetQueue.push(na);
          for (const nf of forms) formEndpoints.add(nf);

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
            const headRes = await fetchWithBackoff(`${targetOrigin}${a}`, { method: 'HEAD' }, 2);
            const cl = Number(headRes.headers.get('content-length') || -1);
            const etag = headRes.headers.get('etag') || null;
            if ((etag && prevInfo.etag && etag === prevInfo.etag) || (cl > 0 && cl === prevInfo.bytes)) {
              skippedResume++;
              if (/\.(css|js|mjs)$/i.test(a)) {
                const { assets } = extractFromCssOrJs(fs.readFileSync(dest, 'utf8'), a, targetOrigin, targetHost);
                for (const na of assets) if (!visitedAssets.has(na)) assetQueue.push(na);
              }
              return;
            }
          } catch {}
        }
      }

      try {
        const res = await fetchWithBackoff(`${targetOrigin}${a}`);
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

        if (/\.(css|js|mjs)$/i.test(a)) {
          const { assets } = extractFromCssOrJs(buf.toString('utf8'), a, targetOrigin, targetHost);
          for (const na of assets) if (!visitedAssets.has(na)) assetQueue.push(na);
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

  // Runtime Playwright network-intercept capture (captures lazy chunks, dynamic import(), font subsets, etc.)
  let runtimeCapture = { runtimeAssets: [], skipped: true };
  if (!opts.noBrowser) {
    runtimeCapture = await captureRuntimeWithPlaywright(
      opts,
      targetOrigin,
      targetHost,
      [...discovered200Routes],
      frontendDir,
      assetHashes
    );
    for (const ra of runtimeCapture.runtimeAssets) {
      visitedAssets.add(ra);
      const dirName = path.posix.dirname(ra);
      if (dirName && dirName !== '/') assetDirs.add(dirName + '/');
    }
  }

  // Probe standard paths, trailing-slash behavior, directory 403s, and GET on form actions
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
      const res = await fetchWithBackoff(`${targetOrigin}${p}`, { redirect: 'manual' });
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
        saveFileIfChanged(path.join(respDir, '301-template.html'), Buffer.from(rewriteOriginUrls(txt, targetOrigin, opts.localOrigin), 'utf8'));
        redirect301 = { status: res.status, headers: hdrs, file: '301-template.html' };
      } else if (res.status === 403 && assetDirs.has(p) && !directory403) {
        saveFileIfChanged(path.join(respDir, '403.html'), Buffer.from(rewriteOriginUrls(txt, targetOrigin, opts.localOrigin), 'utf8'));
        directory403 = { status: 403, headers: hdrs, file: '403.html' };
      } else if (res.status === 404 && !custom404) {
        const html404 = rewriteOriginUrls(txt, targetOrigin, opts.localOrigin);
        saveFileIfChanged(path.join(frontendDir, '404.html'), Buffer.from(html404, 'utf8'));
        saveFileIfChanged(path.join(respDir, '404.html'), Buffer.from(html404, 'utf8'));
        custom404 = { status: 404, headers: hdrs, file: '404.html' };
      } else if (res.status === 405 || formEndpoints.has(p)) {
        const slug = p.replace(/^\/+/, '').replace(/[^a-z0-9]+/gi, '-') || 'form';
        const fname = `${res.status}-${slug}.html`;
        saveFileIfChanged(path.join(respDir, fname), Buffer.from(rewriteOriginUrls(txt, targetOrigin, opts.localOrigin), 'utf8'));
        methodNotAllowed[p] = { status: res.status, headers: hdrs, file: fname };
      } else if ((res.status === 200 || res.status === 401 || res.status === 403) && STANDARD_PROBES.includes(p) && !discovered200Routes.has(p)) {
        const slug = p.replace(/^\/+/, '').replace(/[^a-z0-9]+/gi, '-') || 'root';
        const fname = `special-${res.status}-${slug}.html`;
        const bodyOut = /\.(webmanifest|json)$/i.test(p) ? txt : rewriteOriginUrls(txt, targetOrigin, opts.localOrigin);
        saveFileIfChanged(path.join(respDir, fname), Buffer.from(bodyOut, 'utf8'));
        if (res.status === 200) saveFileIfChanged(localFilePath(frontendDir, p), Buffer.from(bodyOut, 'utf8'));
        specialOverrides[p] = { status: res.status, headers: hdrs, file: fname };
      }
    } catch {}
  });

  const trailingSlashRedirect = probedEndpoints.some(e => (e.status === 301 || e.status === 302) && e.location && e.location.endsWith(e.path + '/'));
  const nonExistentProbe = probedEndpoints.find(e => e.path === '/non-existent-mirror-probe/');
  const spaFallback = Boolean(isSpaOrPwa && nonExistentProbe && nonExistentProbe.status === 200);

  const manifest = {
    targetType: isSpaOrPwa ? 'spa-pwa' : 'website',
    origin: targetOrigin,
    localOrigin: opts.localOrigin,
    crawledAt: new Date().toISOString(),
    trailingSlashRedirect,
    spaFallback,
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
  console.log(`\nWEB MIRROR DONE (${manifest.targetType}): ${discovered200Routes.size} pages, ${visitedAssets.size} assets (${runtimeCapture.runtimeAssets.length} runtime), ${skippedResume} resumed, ${probedEndpoints.length} probes`);
}

function mirrorAppTarget(opts) {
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

  // Support single-file archives (.asar, .zip, .apk) in addition to unpacked directories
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
        const extractedDir = path.join(appOut, '_extracted_asar');
        asarPkg.extractAll(srcRoot, extractedDir);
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

    // Index any extracted files inside appOut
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
}

async function main() {
  const opts = parseArgs(process.argv);
  if (/^https?:\/\//i.test(opts.target)) {
    await mirrorWebTarget(opts);
  } else {
    mirrorAppTarget(opts);
  }
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
