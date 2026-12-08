#!/usr/bin/env node
/**
 * Target auto-detector, prober, and verbatim extractor for verbatim-mirror.
 * Supports:
 *   - Websites / SSR / MPA / SPA / PWA (--target https://example.com/)
 *   - App packages / local bundles: Electron, Tauri, Capacitor, APK-unpacked, web bundles (--target ./path/to/app)
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

function parseArgs(argv) {
  const args = {
    target: '',
    frontend: './frontend',
    appOut: './app_mirror',
    responses: './backend/static_responses',
    localOrigin: 'http://localhost:3000',
    maxPages: 250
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
  }
  if (!args.target) {
    console.error('Usage: node detect_and_mirror.mjs --target <https://url | ./local_app_dir>');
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

const ASSET_EXT_RE = /\.(css|js|mjs|map|svg|png|jpe?g|webp|avif|gif|ico|woff2?|ttf|otf|eot|mp4|webm|pdf|json|xml|txt|webmanifest)$/i;

function saveFile(dest, buf) {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, buf);
}

function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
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
  out = out.replace(new RegExp(`${escapedOrigin}(?=["'<\\s])`, 'gi'), localOrigin);
  return out;
}

function localFilePath(outDir, urlPath) {
  const clean = urlPath.split('?')[0].split('#')[0];
  if (clean === '/' || clean === '') return path.join(outDir, 'index.html');
  if (clean.endsWith('/')) return path.join(outDir, clean.slice(1), 'index.html');
  return path.join(outDir, clean.slice(1));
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
  // Manifest / Service Worker references
  for (const m of html.matchAll(/navigator\.serviceWorker\.register\(\s*["']([^"']+)["']/gi)) {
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
    'permissions-policy'
  ];
  const out = {};
  for (const k of keys) {
    const v = headers.get(k);
    if (v !== null) out[k] = v;
  }
  return out;
}

async function mirrorWebTarget(opts) {
  const startUrl = new URL(opts.target);
  const targetOrigin = startUrl.origin;
  const targetHost = startUrl.hostname.toLowerCase();
  const frontendDir = path.resolve(opts.frontend);
  const respDir = path.resolve(opts.responses);
  fs.mkdirSync(frontendDir, { recursive: true });
  fs.mkdirSync(respDir, { recursive: true });

  const pageQueue = [startUrl.pathname || '/'];
  const assetQueue = [];
  const formEndpoints = new Set();
  const visitedPages = new Set();
  const visitedAssets = new Set();
  const discovered200Routes = new Set();
  const probedEndpoints = [];
  let isSpaOrPwa = false;

  // Seed from robots.txt and sitemaps
  try {
    const rRes = await fetch(`${targetOrigin}/robots.txt`);
    if (rRes.ok) {
      const rTxt = await rRes.text();
      saveFile(path.join(frontendDir, 'robots.txt'), Buffer.from(rewriteOriginUrls(rTxt, targetOrigin, opts.localOrigin), 'utf8'));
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
      const sRes = await fetch(`${targetOrigin}${smPath}`);
      if (sRes.ok) {
        const sTxt = await sRes.text();
        saveFile(localFilePath(frontendDir, smPath), Buffer.from(rewriteOriginUrls(sTxt, targetOrigin, opts.localOrigin), 'utf8'));
        for (const m of sTxt.matchAll(/<loc>([^<]+)<\/loc>/gi)) {
          try {
            const lu = new URL(m[1].trim());
            if (lu.hostname.toLowerCase() === targetHost) pageQueue.push(lu.pathname);
          } catch {}
        }
      }
    } catch {}
  }

  // Crawl pages
  while (pageQueue.length > 0 && visitedPages.size < opts.maxPages) {
    const p = pageQueue.shift();
    if (visitedPages.has(p)) continue;
    visitedPages.add(p);

    const res = await fetch(`${targetOrigin}${p}`, { redirect: 'manual' });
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
      continue;
    }
    if (res.status !== 200) continue;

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

      const rewritten = rewriteOriginUrls(html, targetOrigin, opts.localOrigin);
      saveFile(localFilePath(frontendDir, p), Buffer.from(rewritten, 'utf8'));
      discovered200Routes.add(p);
      console.log('PAGE 200:', p);
    } else if (ct.includes('xml') || ct.includes('text/plain')) {
      saveFile(localFilePath(frontendDir, p), Buffer.from(rewriteOriginUrls(buf.toString('utf8'), targetOrigin, opts.localOrigin), 'utf8'));
    } else {
      saveFile(localFilePath(frontendDir, p), buf);
    }
  }

  // Download assets recursively (including webmanifest icons and CSS fonts/images)
  const assetDirs = new Set();
  while (assetQueue.length > 0) {
    const a = assetQueue.shift();
    if (visitedAssets.has(a)) continue;
    visitedAssets.add(a);

    const dirName = path.posix.dirname(a);
    if (dirName && dirName !== '/') assetDirs.add(dirName + '/');

    try {
      const res = await fetch(`${targetOrigin}${a}`);
      if (!res.ok) continue;
      const buf = Buffer.from(await res.arrayBuffer());
      saveFile(localFilePath(frontendDir, a), buf);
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
  }

  // Probe standard paths, trailing-slash behavior, directory 403s, and GET on form actions
  const probeSet = new Set([
    ...STANDARD_PROBES,
    ...discovered200Routes,
    ...[...discovered200Routes].filter(r => r.length > 1 && r.endsWith('/')).map(r => r.slice(0, -1)),
    ...assetDirs,
    ...formEndpoints
  ]);

  let directory403 = null;
  let redirect301 = null;
  let custom404 = null;
  const methodNotAllowed = {};
  const specialOverrides = {};

  for (const p of probeSet) {
    try {
      const res = await fetch(`${targetOrigin}${p}`, { redirect: 'manual' });
      const hdrs = pickHeaders(res.headers);
      const txt = await res.text();
      probedEndpoints.push({
        path: p,
        status: res.status,
        location: hdrs.location || null,
        contentType: (hdrs['content-type'] || '').split(';')[0].trim().toLowerCase() || null,
        headers: hdrs
      });

      if (res.status === 301 && !redirect301) {
        saveFile(path.join(respDir, '301-template.html'), Buffer.from(rewriteOriginUrls(txt, targetOrigin, opts.localOrigin), 'utf8'));
        redirect301 = { status: 301, headers: hdrs, file: '301-template.html' };
      } else if (res.status === 403 && assetDirs.has(p) && !directory403) {
        saveFile(path.join(respDir, '403.html'), Buffer.from(rewriteOriginUrls(txt, targetOrigin, opts.localOrigin), 'utf8'));
        directory403 = { status: 403, headers: hdrs, file: '403.html' };
      } else if (res.status === 404 && !custom404) {
        const html404 = rewriteOriginUrls(txt, targetOrigin, opts.localOrigin);
        saveFile(path.join(frontendDir, '404.html'), Buffer.from(html404, 'utf8'));
        saveFile(path.join(respDir, '404.html'), Buffer.from(html404, 'utf8'));
        custom404 = { status: 404, headers: hdrs, file: '404.html' };
      } else if (res.status === 405 || formEndpoints.has(p)) {
        const slug = p.replace(/^\/+/, '').replace(/[^a-z0-9]+/gi, '-') || 'form';
        const fname = `${res.status}-${slug}.html`;
        saveFile(path.join(respDir, fname), Buffer.from(rewriteOriginUrls(txt, targetOrigin, opts.localOrigin), 'utf8'));
        methodNotAllowed[p] = { status: res.status, headers: hdrs, file: fname };
      } else if ((res.status === 200 || res.status === 401 || res.status === 403) && STANDARD_PROBES.includes(p) && !discovered200Routes.has(p)) {
        const slug = p.replace(/^\/+/, '').replace(/[^a-z0-9]+/gi, '-') || 'root';
        const fname = `special-${res.status}-${slug}.html`;
        const bodyOut = /\.(webmanifest|json)$/i.test(p) ? txt : rewriteOriginUrls(txt, targetOrigin, opts.localOrigin);
        saveFile(path.join(respDir, fname), Buffer.from(bodyOut, 'utf8'));
        if (res.status === 200) saveFile(localFilePath(frontendDir, p), Buffer.from(bodyOut, 'utf8'));
        specialOverrides[p] = { status: res.status, headers: hdrs, file: fname };
      }
    } catch {}
  }

  const trailingSlashRedirect = probedEndpoints.some(e => e.status === 301 && e.location && e.location.endsWith(e.path + '/'));
  const manifest = {
    targetType: isSpaOrPwa ? 'spa-pwa' : 'website',
    origin: targetOrigin,
    localOrigin: opts.localOrigin,
    crawledAt: new Date().toISOString(),
    trailingSlashRedirect,
    discovered200Routes: [...discovered200Routes],
    discoveredForms: [...formEndpoints],
    discoveredAssets: [...visitedAssets],
    assetDirs: [...assetDirs],
    directory403,
    redirect301,
    custom404,
    methodNotAllowed,
    specialOverrides,
    probedEndpoints
  };

  saveFile(path.join(respDir, 'manifest.json'), Buffer.from(JSON.stringify(manifest, null, 2), 'utf8'));
  console.log(`\nWEB MIRROR DONE (${manifest.targetType}): ${discovered200Routes.size} pages, ${visitedAssets.size} assets, ${probedEndpoints.length} probes`);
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
        saveFile(dstPath, buf);
        const hash = sha256Buffer(buf);
        files.push({ relPath: rel, bytes: buf.length, sha256: hash });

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

  const manifest = {
    targetType: 'app-bundle',
    appFramework,
    sourceRoot: srcRoot,
    mirrorRoot: appOut,
    mirroredAt: new Date().toISOString(),
    fileCount: files.length,
    files
  };

  saveFile(path.join(respDir, 'manifest.json'), Buffer.from(JSON.stringify(manifest, null, 2), 'utf8'));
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
