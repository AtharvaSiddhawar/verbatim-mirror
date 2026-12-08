#!/usr/bin/env node
/**
 * 100% Parity Verification Script for verbatim-mirror.
 * Supports:
 *   - Web / SPA / PWA mode: HTTP status/redirect/header parity, <head>/hidden/DOM/style/font/img parity, Playwright + pixelmatch diff.
 *   - App Bundle mode: SHA-256 checksum verification for every file, manifest/config parity, and local resource reference checks.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);

function resolvePkg(name) {
  const candidates = [
    process.cwd(),
    path.resolve(process.cwd(), '.verify'),
    path.resolve(process.cwd(), 'backend'),
    path.dirname(fileURLToPath(import.meta.url))
  ];
  for (const base of candidates) {
    try {
      const resolved = require.resolve(name, { paths: [base] });
      return require(resolved);
    } catch {}
  }
  return require(name);
}

function parseArgs(argv) {
  const args = {
    mode: 'auto',
    live: '',
    local: 'http://localhost:3000',
    source: '',
    mirror: './app_mirror',
    manifest: './backend/static_responses/manifest.json',
    out: './verify_artifacts',
    threshold: 0.1,
    maxDiffPct: 0.001,
    chromePath: process.env.CHROME_PATH || ''
  };
  for (let i = 2; i < argv.length; i++) {
    const k = argv[i];
    const v = argv[i + 1];
    if (k === '--mode' && v) { args.mode = v; i++; }
    else if (k === '--live' && v) { args.live = v.replace(/\/+$/, ''); i++; }
    else if (k === '--local' && v) { args.local = v.replace(/\/+$/, ''); i++; }
    else if (k === '--source' && v) { args.source = v; i++; }
    else if (k === '--mirror' && v) { args.mirror = v; i++; }
    else if (k === '--manifest' && v) { args.manifest = v; i++; }
    else if (k === '--out' && v) { args.out = v; i++; }
    else if (k === '--threshold' && v) { args.threshold = Number(v); i++; }
    else if (k === '--max-diff-pct' && v) { args.maxDiffPct = Number(v); i++; }
    else if (k === '--chrome' && v) { args.chromePath = v; i++; }
  }
  return args;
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

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function normUrlVal(val, liveOrigin, localOrigin) {
  const escLive = escapeRegExp(liveOrigin);
  const escLocal = escapeRegExp(localOrigin);
  return String(val ?? '')
    .replace(new RegExp(`^${escLive}/`, 'i'), '/')
    .replace(new RegExp(`^${escLocal}/`, 'i'), '/')
    .replace(new RegExp(`${escLive}/`, 'gi'), `${localOrigin}/`)
    .replace(new RegExp(`${escLive}(?=["'<\\s]|$)`, 'gi'), localOrigin);
}

async function fetchWithRetry(url, opts = {}, attempts = 4) {
  for (let i = 1; i <= attempts; i++) {
    try {
      return await fetch(url, opts);
    } catch (err) {
      if (i === attempts) throw err;
      await new Promise(r => setTimeout(r, 1500));
    }
  }
}

async function auditHttpParity(liveOrigin, localOrigin, probePaths) {
  const results = [];
  let mismatches = 0;

  for (const p of probePaths) {
    const [rLive, rLocal] = await Promise.all([
      fetchWithRetry(liveOrigin + p, { redirect: 'manual' }),
      fetchWithRetry(localOrigin + p, { redirect: 'manual' })
    ]);
    const liveLoc = rLive.headers.get('location')
      ? rLive.headers.get('location').replace(liveOrigin, localOrigin)
      : null;
    const localLoc = rLocal.headers.get('location');
    const liveCt = (rLive.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
    const localCt = (rLocal.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
    const liveAllow = rLive.headers.get('allow') || null;
    const localAllow = rLocal.headers.get('allow') || null;
    const liveXcto = rLive.headers.get('x-content-type-options') || null;
    const localXcto = rLocal.headers.get('x-content-type-options') || null;
    const liveXfo = rLive.headers.get('x-frame-options') || null;
    const localXfo = rLocal.headers.get('x-frame-options') || null;

    const ok =
      rLive.status === rLocal.status &&
      liveLoc === localLoc &&
      liveCt === localCt &&
      liveAllow === localAllow &&
      liveXcto === localXcto &&
      liveXfo === localXfo;

    if (!ok) mismatches++;
    results.push({
      path: p,
      ok,
      liveStatus: rLive.status,
      localStatus: rLocal.status,
      liveLoc,
      localLoc,
      liveCt,
      localCt,
      liveAllow,
      localAllow,
      liveXcto,
      localXcto,
      liveXfo,
      localXfo
    });
  }
  return { results, mismatches };
}

async function capturePage(browser, baseUrl, routeObj, vp, liveOrigin) {
  const context = await browser.newContext({
    viewport: { width: vp.width, height: vp.height },
    deviceScaleFactor: 1
  });
  const page = await context.newPage();

  const liveParsed = new URL(liveOrigin);
  const livePortPart = liveParsed.port ? `:${liveParsed.port}` : '';
  const liveHostPart = `(?:www\\.)?${escapeRegExp(liveParsed.hostname)}${escapeRegExp(livePortPart)}`;
  const liveHostRe = new RegExp(`^https?:\\/\\/${liveHostPart}(?:\\/|$)`, 'i');
  const consoleErrors = [];
  const pageErrors = [];
  const failedRequests = [];
  const unexpectedHttpErrors = [];
  const liveLeaks = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  page.on('pageerror', (err) => pageErrors.push(err.message));
  page.on('requestfailed', (req) => {
    const u = req.url();
    if (!u.includes('doubleclick.net')) {
      failedRequests.push({ url: u, type: req.resourceType(), err: req.failure()?.errorText });
    }
  });
  page.on('response', (res) => {
    const reqUrl = res.url();
    const isDoc = res.request().resourceType() === 'document' && reqUrl === baseUrl + routeObj.path;
    if (isDoc) return;
    if (res.status() >= 400) {
      unexpectedHttpErrors.push({ url: reqUrl, status: res.status(), type: res.request().resourceType() });
    }
  });
  if (baseUrl !== liveOrigin) {
    page.on('request', (req) => {
      if (liveHostRe.test(req.url())) {
        liveLeaks.push({ url: req.url(), type: req.resourceType() });
      }
    });
  }

  let navRes = null;
  for (let attempt = 1; attempt <= 4; attempt++) {
    try {
      consoleErrors.length = 0;
      pageErrors.length = 0;
      failedRequests.length = 0;
      unexpectedHttpErrors.length = 0;
      liveLeaks.length = 0;
      navRes = await page.goto(baseUrl + routeObj.path, { waitUntil: 'load', timeout: 75000 });
      break;
    } catch (err) {
      if (attempt === 4) throw err;
      await page.waitForTimeout(2500);
    }
  }
  const navStatus = navRes ? navRes.status() : 0;

  await page.evaluate(async () => {
    await document.fonts.ready;
    for (const f of Array.from(document.fonts)) {
      if (f.status === 'unloaded') {
        try { await f.load(); } catch {}
      }
    }
    await document.fonts.ready;
    for (const el of Array.from(document.querySelectorAll('.reveal'))) {
      el.scrollIntoView({ behavior: 'instant', block: 'center' });
      const deadline = Date.now() + 1500;
      while (!el.classList.contains('is-visible') && Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 50));
      }
    }
    for (const img of Array.from(document.images)) {
      img.scrollIntoView({ behavior: 'instant', block: 'center' });
      if (!img.complete || img.naturalWidth === 0) {
        await new Promise(res => {
          img.addEventListener('load', res, { once: true });
          img.addEventListener('error', res, { once: true });
          setTimeout(res, 8000);
        });
      }
      if (img.decode) {
        try { await img.decode(); } catch {}
      }
    }
    await new Promise(r => setTimeout(r, 900));
    window.scrollTo(0, 0);
    await new Promise(r => setTimeout(r, 400));
  });
  await page.waitForTimeout(400);

  const telemetry = await page.evaluate(() => {
    const attrsObj = (el) => {
      const out = {};
      for (const a of Array.from(el.attributes)) out[a.name] = a.value;
      return out;
    };
    const countComments = (root) => {
      const w = document.createTreeWalker(root, NodeFilter.SHOW_COMMENT);
      let c = 0;
      while (w.nextNode()) c++;
      return c;
    };
    const countDataAttrs = (root) => {
      let c = 0;
      for (const el of root.querySelectorAll('*')) {
        for (const a of el.attributes) if (a.name.startsWith('data-')) c++;
      }
      return c;
    };
    const imgs = Array.from(document.images).map(i => ({
      src: new URL(i.src, location.href).pathname,
      nw: i.naturalWidth,
      nh: i.naturalHeight
    }));
    const getStyle = (sel) => {
      const el = document.querySelector(sel);
      if (!el) return null;
      const cs = getComputedStyle(el);
      return {
        fontFamily: cs.fontFamily,
        fontSize: cs.fontSize,
        lineHeight: cs.lineHeight,
        color: cs.color,
        bg: cs.backgroundColor
      };
    };
    const fonts = [...new Set(
      Array.from(document.fonts)
        .filter(f => f.status === 'loaded')
        .map(f => `${f.family}:${f.weight}:${f.style}`)
        .sort()
    )];
    const head = document.head;
    return {
      headTags: {
        title: document.title,
        metas: Array.from(head.querySelectorAll('meta')).map(attrsObj),
        links: Array.from(head.querySelectorAll('link')).map(attrsObj),
        scripts: Array.from(head.querySelectorAll('script')).map(s => ({ attrs: attrsObj(s), text: s.textContent }))
      },
      hiddenStats: {
        hiddenAttr: document.querySelectorAll('[hidden]').length,
        hiddenInputs: document.querySelectorAll('input[type="hidden"]').length,
        noscript: document.querySelectorAll('noscript').length,
        template: document.querySelectorAll('template').length,
        ariaHidden: document.querySelectorAll('[aria-hidden="true"]').length,
        comments: countComments(document),
        dataAttrs: countDataAttrs(document)
      },
      domCounts: {
        all: document.querySelectorAll('*').length,
        head: document.head.querySelectorAll('*').length,
        body: document.body.querySelectorAll('*').length,
        h1: document.querySelectorAll('h1').length,
        img: document.images.length,
        brokenImgs: imgs.filter(i => i.nw === 0).length,
        iframe: document.querySelectorAll('iframe').length,
        form: document.querySelectorAll('form').length,
        bodyScripts: document.body.querySelectorAll('script').length
      },
      imgs,
      styles: {
        body: getStyle('body'),
        h1: getStyle('h1'),
        header: getStyle('header'),
        footer: getStyle('footer')
      },
      fonts
    };
  });

  const pngBuffer = await page.screenshot({ fullPage: true, animations: 'disabled' });
  await context.close();
  return { navStatus, telemetry, pngBuffer, consoleErrors, pageErrors, failedRequests, unexpectedHttpErrors, liveLeaks };
}

function normalizeHead(headTags, liveOrigin, localOrigin) {
  return {
    title: headTags.title,
    metas: headTags.metas.map(m => ({ ...m, ...(m.content ? { content: normUrlVal(m.content, liveOrigin, localOrigin) } : {}) })),
    links: headTags.links.map(l => ({ ...l, ...(l.href ? { href: normUrlVal(l.href, liveOrigin, localOrigin) } : {}) })),
    scripts: headTags.scripts.map(s => ({
      attrs: { ...s.attrs, ...(s.attrs.src ? { src: normUrlVal(s.attrs.src, liveOrigin, localOrigin) } : {}) },
      text: normUrlVal(s.text, liveOrigin, localOrigin)
    }))
  };
}

function comparePngs(bufA, bufB, diffPath, threshold, PNG, pixelmatch) {
  const imgA = PNG.sync.read(bufA);
  const imgB = PNG.sync.read(bufB);
  const width = Math.max(imgA.width, imgB.width);
  const height = Math.max(imgA.height, imgB.height);
  const sizeMatch = imgA.width === imgB.width && imgA.height === imgB.height;
  const pad = (src) => {
    if (src.width === width && src.height === height) return src.data;
    const out = Buffer.alloc(width * height * 4, 255);
    for (let y = 0; y < src.height; y++) {
      src.data.copy(out, y * width * 4, y * src.width * 4, (y + 1) * src.width * 4);
    }
    return out;
  };
  const diff = new PNG({ width, height });
  const mismatched = pixelmatch(pad(imgA), pad(imgB), diff.data, width, height, { threshold });
  const totalPixels = width * height;
  const mismatchPct = Number(((mismatched / totalPixels) * 100).toFixed(4));
  if (mismatched > 0) fs.writeFileSync(diffPath, PNG.sync.write(diff));
  return { liveSize: `${imgA.width}x${imgA.height}`, localSize: `${imgB.width}x${imgB.height}`, sizeMatch, mismatched, totalPixels, mismatchPct };
}

function verifyAppBundle(opts, manifest) {
  const mirrorRoot = path.resolve(opts.mirror || manifest?.mirrorRoot || './app_mirror');
  const sourceRoot = opts.source ? path.resolve(opts.source) : (manifest?.sourceRoot ? path.resolve(manifest.sourceRoot) : null);
  const expectedFiles = manifest?.files || [];
  const hashMismatches = [];
  const missingFiles = [];
  const brokenRefs = [];

  for (const f of expectedFiles) {
    const mirrorPath = path.join(mirrorRoot, f.relPath);
    if (!fs.existsSync(mirrorPath)) {
      missingFiles.push(f.relPath);
      continue;
    }
    const actualHash = sha256File(mirrorPath);
    if (actualHash !== f.sha256) {
      hashMismatches.push({ relPath: f.relPath, expected: f.sha256, actual: actualHash });
    }
    if (sourceRoot) {
      const srcPath = path.join(sourceRoot, f.relPath);
      if (!fs.existsSync(srcPath) || sha256File(srcPath) !== actualHash) {
        hashMismatches.push({ relPath: f.relPath, reason: 'Source/mirror hash divergence' });
      }
    }
    if (/\.html?$/i.test(f.relPath)) {
      const html = fs.readFileSync(mirrorPath, 'utf8');
      const dir = path.dirname(mirrorPath);
      for (const m of html.matchAll(/(?:href|src)=["']([^"'#?]+)["']/gi)) {
        const ref = m[1].trim();
        if (/^(https?:|data:|mailto:|tel:|javascript:)/i.test(ref)) continue;
        const resolved = ref.startsWith('/') ? path.join(mirrorRoot, ref.slice(1)) : path.join(dir, ref);
        if (!fs.existsSync(resolved)) brokenRefs.push({ file: f.relPath, ref });
      }
    }
  }

  const outDir = path.resolve(opts.out);
  fs.mkdirSync(outDir, { recursive: true });
  const report = {
    mode: 'app-bundle',
    checkedFiles: expectedFiles.length,
    missingFiles,
    hashMismatches,
    brokenRefs,
    passed: missingFiles.length === 0 && hashMismatches.length === 0 && brokenRefs.length === 0
  };
  fs.writeFileSync(path.join(outDir, 'verify_report.json'), JSON.stringify(report, null, 2));

  console.log('\n| Artifact | Checked Files | Hash Mismatches | Missing / Broken Refs | Status |');
  console.log('| :--- | :--- | :--- | :--- | :--- |');
  console.log(`| ${manifest?.appFramework || 'app-bundle'} | ${expectedFiles.length} | ${hashMismatches.length} | ${missingFiles.length + brokenRefs.length} | ${report.passed ? '100% PASS' : 'MISMATCH'} |`);
  process.exit(report.passed ? 0 : 1);
}

async function main() {
  const opts = parseArgs(process.argv);
  const manifest = fs.existsSync(opts.manifest) ? JSON.parse(fs.readFileSync(opts.manifest, 'utf8')) : null;
  const resolvedMode = opts.mode === 'auto'
    ? (manifest?.targetType === 'app-bundle' ? 'app' : 'web')
    : opts.mode;

  if (resolvedMode === 'app') {
    verifyAppBundle(opts, manifest);
    return;
  }

  if (!opts.live) {
    if (manifest?.origin) opts.live = manifest.origin;
    else {
      console.error('Missing --live URL for web verification.');
      process.exit(1);
    }
  }

  const { chromium } = resolvePkg('playwright-core');
  const pmMod = resolvePkg('pixelmatch');
  const pixelmatch = pmMod.default || pmMod;
  const { PNG } = resolvePkg('pngjs');

  const outDir = path.resolve(opts.out);
  fs.mkdirSync(outDir, { recursive: true });

  const probePaths = manifest?.probedEndpoints?.length
    ? [...new Set(manifest.probedEndpoints.map(e => e.path))]
    : ['/', '/robots.txt', '/sitemap.xml', '/admin/', '/non-existent-mirror-probe/'];

  const routes200 = manifest?.discovered200Routes?.length ? manifest.discovered200Routes : ['/'];
  const browserRoutes = [
    ...routes200.map(p => ({ path: p, expectedStatus: 200 })),
    { path: '/admin/', expectedStatus: (manifest?.probedEndpoints?.find(e => e.path === '/admin/')?.status) || 404 },
    { path: '/non-existent-mirror-probe/', expectedStatus: 404 }
  ];

  const httpAudit = await auditHttpParity(opts.live, opts.local, probePaths);
  console.log(`HTTP PARITY: ${httpAudit.results.length - httpAudit.mismatches}/${httpAudit.results.length} matches`);

  const browser = await chromium.launch({
    executablePath: findChromeExecutable(opts.chromePath),
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage']
  });

  const viewports = [
    { name: 'desktop', width: 1440, height: 900 },
    { name: 'mobile', width: 390, height: 844 }
  ];

  const routeReports = [];
  for (const routeObj of browserRoutes) {
    for (const vp of viewports) {
      const slug = (routeObj.path === '/' ? 'home' : routeObj.path.replace(/^\/|\/$/g, '').replace(/\//g, '_')) + '_' + vp.name;
      const live = await capturePage(browser, opts.live, routeObj, vp, opts.live);
      const local = await capturePage(browser, opts.local, routeObj, vp, opts.live);
      const px = comparePngs(live.pngBuffer, local.pngBuffer, path.join(outDir, `${slug}_diff.png`), opts.threshold, PNG, pixelmatch);

      const headMatch = JSON.stringify(normalizeHead(live.telemetry.headTags, opts.live, opts.local)) ===
        JSON.stringify(normalizeHead(local.telemetry.headTags, opts.live, opts.local));
      const hiddenMatch = JSON.stringify(live.telemetry.hiddenStats) === JSON.stringify(local.telemetry.hiddenStats);
      const domMatch = JSON.stringify(live.telemetry.domCounts) === JSON.stringify(local.telemetry.domCounts);
      const stylesMatch = JSON.stringify(live.telemetry.styles) === JSON.stringify(local.telemetry.styles);
      const fontsMatch = JSON.stringify(live.telemetry.fonts) === JSON.stringify(local.telemetry.fonts);
      const imgsMatch = live.telemetry.imgs.length === local.telemetry.imgs.length &&
        live.telemetry.imgs.every((li, i) => local.telemetry.imgs[i] && li.nw === local.telemetry.imgs[i].nw && li.nh === local.telemetry.imgs[i].nh);

      routeReports.push({
        route: routeObj.path,
        viewport: vp.name,
        localStatus: local.navStatus,
        liveStatus: live.navStatus,
        statusMatch: local.navStatus === routeObj.expectedStatus && live.navStatus === routeObj.expectedStatus,
        headMatch,
        hiddenMatch,
        domMatch,
        stylesMatch,
        fontsMatch,
        imgsMatch,
        px,
        brokenImgs: local.telemetry.domCounts.brokenImgs,
        unexpectedHttp: local.unexpectedHttpErrors,
        failedReqs: local.failedRequests,
        consoleErrors: local.consoleErrors,
        pageErrors: local.pageErrors,
        liveLeaks: local.liveLeaks
      });
    }
  }

  await browser.close();
  fs.writeFileSync(path.join(outDir, 'verify_report.json'), JSON.stringify({ httpAudit, routeReports }, null, 2));

  console.log('\n| Route | Status | DOM/Head/CSS/Fonts | Desktop Diff | Mobile Diff |');
  console.log('| :--- | :--- | :--- | :--- | :--- |');
  for (const routeObj of browserRoutes) {
    const d = routeReports.find(r => r.route === routeObj.path && r.viewport === 'desktop');
    const m = routeReports.find(r => r.route === routeObj.path && r.viewport === 'mobile');
    const metaOk = d.headMatch && d.hiddenMatch && d.domMatch && d.stylesMatch && d.fontsMatch && d.imgsMatch;
    console.log(`| ${routeObj.path} | ${d.localStatus}/${d.liveStatus} | ${metaOk ? '100% Match' : 'MISMATCH'} | ${d.px.mismatchPct}% (${d.px.mismatched}px) | ${m.px.mismatchPct}% (${m.px.mismatched}px) |`);
  }

  const failures = [];
  if (httpAudit.mismatches > 0) {
    failures.push(`HTTP mismatches: ${httpAudit.results.filter(r => !r.ok).map(r => r.path).join(', ')}`);
  }
  for (const r of routeReports) {
    const reasons = [];
    if (!r.statusMatch) reasons.push(`status ${r.localStatus}!=${r.liveStatus}`);
    if (!r.headMatch) reasons.push('headMatch=false');
    if (!r.hiddenMatch) reasons.push('hiddenMatch=false');
    if (!r.domMatch) reasons.push('domMatch=false');
    if (!r.stylesMatch) reasons.push('stylesMatch=false');
    if (!r.fontsMatch) reasons.push('fontsMatch=false');
    if (!r.imgsMatch) reasons.push('imgsMatch=false');
    if (!r.px.sizeMatch) reasons.push(`size ${r.px.localSize}!=${r.px.liveSize}`);
    if (r.px.mismatchPct > opts.maxDiffPct) reasons.push(`px=${r.px.mismatchPct}%`);
    if (r.brokenImgs > 0) reasons.push(`brokenImgs=${r.brokenImgs}`);
    if (r.unexpectedHttp.length) reasons.push(`unexpectedHttp=${JSON.stringify(r.unexpectedHttp)}`);
    if (r.failedReqs.length) reasons.push(`failedReqs=${JSON.stringify(r.failedReqs)}`);
    if (r.pageErrors.length) reasons.push(`pageErrors=${JSON.stringify(r.pageErrors)}`);
    if (r.liveLeaks.length) reasons.push(`liveLeaks=${JSON.stringify(r.liveLeaks)}`);
    if (r.localStatus === 200 && r.consoleErrors.length) reasons.push(`consoleErrors=${JSON.stringify(r.consoleErrors)}`);
    if (reasons.length) failures.push(`${r.route} (${r.viewport}): ${reasons.join('; ')}`);
  }

  if (failures.length) {
    console.error('\nFAILURES:\n' + failures.map(f => '- ' + f).join('\n'));
  }

  process.exit(failures.length === 0 ? 0 : 1);
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
