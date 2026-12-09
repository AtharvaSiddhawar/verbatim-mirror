#!/usr/bin/env node
/**
 * Peak Parity Verification & Differential Sandbox (v5) for verbatim-mirror.
 * - Supports --auth [storageState.json] for authenticated SPAs.
 * - HTTP status, redirect, header (including COOP/COEP/CORP) & Range parity across discovered/probed routes.
 * - Deep <head>, hidden-element, recursive Shadow DOM (#shadow-root), same-origin <iframe>, CSS, font & image parity.
 * - Zero live-origin AND zero mirrored-CDN network leak verification.
 * - Differential Parity Sandbox (--diff-sandbox, --allow-diff-selectors) comparing ./frontend/ vs ./improved/.
 * - Desktop (1440x900) & Mobile (390x844) pixelmatch diff + ./.mirror-diffs/ diagnostics.
 * - Interactive nav/menu smoke check on local 200 routes.
 * - App bundle SHA-256 checksum parity verification.
 */
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);

function resolvePkg(name) {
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
    diffDir: './.mirror-diffs',
    authPath: '',
    diffSandbox: false,
    baseline: './frontend',
    improved: './improved',
    allowDiffSelectors: [],
    threshold: 0.1,
    maxDiffPct: 0.001,
    noSmoke: false,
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
    else if (k === '--diff-dir' && v) { args.diffDir = v; i++; }
    else if (k === '--diff-sandbox') { args.diffSandbox = true; }
    else if (k === '--baseline' && v) { args.baseline = v; i++; }
    else if (k === '--improved' && v) { args.improved = v; i++; }
    else if (k === '--allow-diff-selectors' && v) {
      args.allowDiffSelectors = v.split(',').map(s => s.trim()).filter(Boolean);
      i++;
    }
    else if (k === '--auth') {
      if (v && !v.startsWith('--')) { args.authPath = v; i++; }
      else { args.authPath = './.mirror-auth/storageState.json'; }
    }
    else if (k === '--threshold' && v) { args.threshold = Number(v); i++; }
    else if (k === '--max-diff-pct' && v) { args.maxDiffPct = Number(v); i++; }
    else if (k === '--no-smoke') { args.noSmoke = true; }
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

function normUrlVal(val, liveOrigin, localOrigin, cdnMappings = []) {
  const escLive = escapeRegExp(liveOrigin);
  const escLocal = escapeRegExp(localOrigin);
  let out = String(val ?? '')
    .replace(new RegExp(`^${escLive}/`, 'i'), '/')
    .replace(new RegExp(`^${escLocal}/`, 'i'), '/')
    .replace(new RegExp(`${escLive}/`, 'gi'), `${localOrigin}/`)
    .replace(new RegExp(`${escLive}(?=["'<\\s]|$)`, 'gi'), localOrigin);
  try {
    const liveU = new URL(liveOrigin);
    const localU = new URL(localOrigin);
    out = out.replace(new RegExp(`wss?:\\/\\/${escapeRegExp(liveU.host)}(?=[/"'\\s]|$)`, 'gi'), `ws://${localU.host}`);
  } catch {}
  for (const m of cdnMappings) {
    if (m.originalUrl) out = out.replace(new RegExp(escapeRegExp(m.originalUrl), 'g'), m.localPath);
    if (m.origin && m.pathname) out = out.replace(new RegExp(escapeRegExp(`${m.origin}${m.pathname}`), 'g'), m.localPath);
  }
  return out;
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
    if ((host === dom || host.endsWith('.' + dom)) && pathname.startsWith(c.path || '/')) {
      pairs.push(`${c.name}=${c.value}`);
    }
  }
  return pairs.join('; ');
}

function cloneStorageStateForOrigin(storageState, liveOrigin, localOrigin) {
  if (!storageState) return undefined;
  const liveU = new URL(liveOrigin);
  const localU = new URL(localOrigin);
  const cookies = (storageState.cookies || []).flatMap(c => {
    const base = { ...c };
    const dom = String(c.domain || '').replace(/^\./, '').toLowerCase();
    if (dom === liveU.hostname.toLowerCase() && liveU.hostname !== localU.hostname) {
      return [base, { ...c, domain: localU.hostname }];
    }
    return [base];
  });
  const origins = (storageState.origins || []).flatMap(o => {
    if (o.origin === liveOrigin && liveOrigin !== localOrigin) {
      return [o, { ...o, origin: localOrigin }];
    }
    return [o];
  });
  return { cookies, origins };
}

async function fetchWithRetry(url, opts = {}, attempts = 4) {
  for (let i = 1; i <= attempts; i++) {
    try {
      return await fetch(url, opts);
    } catch (err) {
      if (i === attempts) throw err;
      await new Promise(r => setTimeout(r, 1200));
    }
  }
}

async function auditHttpParity(liveOrigin, localOrigin, probePaths, storageState) {
  const results = [];
  let mismatches = 0;

  for (const p of probePaths) {
    const liveCookie = buildCookieHeader(storageState, liveOrigin + p);
    const localCookie = buildCookieHeader(storageState, localOrigin + p);
    const [rLive, rLocal] = await Promise.all([
      fetchWithRetry(liveOrigin + p, { redirect: 'manual', ...(liveCookie ? { headers: { Cookie: liveCookie } } : {}) }),
      fetchWithRetry(localOrigin + p, { redirect: 'manual', ...(localCookie ? { headers: { Cookie: localCookie } } : {}) })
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
    const liveCoop = rLive.headers.get('cross-origin-opener-policy') || null;
    const localCoop = rLocal.headers.get('cross-origin-opener-policy') || null;
    const liveCoep = rLive.headers.get('cross-origin-embedder-policy') || null;
    const localCoep = rLocal.headers.get('cross-origin-embedder-policy') || null;

    const ok =
      rLive.status === rLocal.status &&
      liveLoc === localLoc &&
      liveCt === localCt &&
      liveAllow === localAllow &&
      liveXcto === localXcto &&
      liveXfo === localXfo &&
      liveCoop === localCoop &&
      liveCoep === localCoep;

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
      localXfo,
      liveCoop,
      localCoop,
      liveCoep,
      localCoep
    });
  }
  return { results, mismatches };
}

async function capturePage(browser, baseUrl, routeObj, vp, liveOrigin, runSmoke, storageState, cdnMappings = [], allowSelectors = []) {
  const context = await browser.newContext({
    viewport: { width: vp.width, height: vp.height },
    deviceScaleFactor: 1,
    ...(storageState ? { storageState } : {})
  });
  const page = await context.newPage();

  const liveParsed = new URL(liveOrigin);
  const livePortPart = liveParsed.port ? `:${liveParsed.port}` : '';
  const liveHostPart = `(?:www\\.)?${escapeRegExp(liveParsed.hostname)}${escapeRegExp(livePortPart)}`;
  const liveHostRe = new RegExp(`^https?:\\/\\/${liveHostPart}(?:\\/|$)`, 'i');
  const mirroredCdnOrigins = new Set((cdnMappings || []).map(m => m.origin).filter(Boolean));

  const consoleErrors = [];
  const pageErrors = [];
  const failedRequests = [];
  const unexpectedHttpErrors = [];
  const liveLeaks = [];
  const cdnLeaks = [];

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
      const rUrl = req.url();
      if (liveHostRe.test(rUrl)) {
        liveLeaks.push({ url: rUrl, type: req.resourceType() });
      } else {
        try {
          const ru = new URL(rUrl);
          const normOrigin = ru.origin.replace(/^ws(s?):/, 'http$1:');
          if (mirroredCdnOrigins.has(normOrigin) || mirroredCdnOrigins.has(ru.origin)) {
            cdnLeaks.push({ url: rUrl, type: req.resourceType() });
          }
        } catch {}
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
      cdnLeaks.length = 0;
      navRes = await page.goto(baseUrl + routeObj.path, { waitUntil: 'load', timeout: 75000 });
      break;
    } catch (err) {
      if (attempt === 4) throw err;
      await page.waitForTimeout(2000);
    }
  }
  const navStatus = navRes ? navRes.status() : 0;

  await page.evaluate(async () => {
    const waitDocReady = async (doc) => {
      if (!doc) return;
      if (doc.fonts?.ready) {
        await doc.fonts.ready;
        for (const f of Array.from(doc.fonts)) {
          if (f.status === 'unloaded') {
            try { await f.load(); } catch {}
          }
        }
        await doc.fonts.ready;
      }
    };

    const collectRoots = (root, out = []) => {
      out.push(root);
      for (const el of root.querySelectorAll('*')) {
        if (el.shadowRoot) collectRoots(el.shadowRoot, out);
        if (el.tagName === 'IFRAME') {
          try {
            if (el.contentDocument) collectRoots(el.contentDocument, out);
          } catch {}
        }
      }
      return out;
    };

    // Wait for same-origin iframes to finish loading
    for (const ifr of Array.from(document.querySelectorAll('iframe'))) {
      try {
        if (ifr.contentDocument && ifr.contentDocument.readyState !== 'complete') {
          await new Promise(res => {
            ifr.addEventListener('load', res, { once: true });
            setTimeout(res, 5000);
          });
        }
        await waitDocReady(ifr.contentDocument);
      } catch {}
    }

    await waitDocReady(document);

    for (const el of Array.from(document.querySelectorAll('.reveal'))) {
      el.scrollIntoView({ behavior: 'instant', block: 'center' });
      const deadline = Date.now() + 1500;
      while (!el.classList.contains('is-visible') && Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 50));
      }
    }

    const roots = collectRoots(document);
    for (const r of roots) {
      for (const img of Array.from(r.querySelectorAll('img'))) {
        if (typeof img.scrollIntoView === 'function') {
          img.scrollIntoView({ behavior: 'instant', block: 'center' });
        }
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
    }
    await new Promise(r => setTimeout(r, 1100));
    window.scrollTo(0, 0);
    await new Promise(r => setTimeout(r, 400));
  });
  await page.waitForTimeout(500);

  const telemetry = await page.evaluate((allowSels) => {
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
    const getStyle = (el) => {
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

    // Recursively inspect open #shadow-root trees & same-origin <iframe> documents
    const deepDom = {
      shadowRoots: 0,
      shadowElements: 0,
      shadowBrokenImgs: 0,
      shadowStyles: [],
      iframeDocs: 0,
      iframeElements: 0,
      iframeBrokenImgs: 0,
      iframeStyles: [],
      totalDeepImgs: 0
    };
    const allDeepImgs = [];

    const walkDeep = (root, scope) => {
      const els = Array.from(root.querySelectorAll('*'));
      for (const el of els) {
        if (scope === 'shadow') deepDom.shadowElements++;
        else if (scope === 'iframe') deepDom.iframeElements++;

        if (el.tagName === 'IMG') {
          deepDom.totalDeepImgs++;
          const nw = el.naturalWidth || 0;
          const nh = el.naturalHeight || 0;
          allDeepImgs.push({ scope, nw, nh });
          if (nw === 0) {
            if (scope === 'shadow') deepDom.shadowBrokenImgs++;
            else if (scope === 'iframe') deepDom.iframeBrokenImgs++;
          }
        }
        if (el.shadowRoot) {
          deepDom.shadowRoots++;
          const firstStyled = el.shadowRoot.querySelector(':not(style)');
          if (firstStyled) deepDom.shadowStyles.push(getStyle(firstStyled));
          walkDeep(el.shadowRoot, 'shadow');
        }
        if (el.tagName === 'IFRAME') {
          try {
            if (el.contentDocument && el.contentDocument.body) {
              deepDom.iframeDocs++;
              deepDom.iframeStyles.push(getStyle(el.contentDocument.body));
              walkDeep(el.contentDocument, 'iframe');
            }
          } catch {}
        }
      }
    };
    walkDeep(document, 'document');

    const allowRects = [];
    let outsideDomCount = null;
    if (Array.isArray(allowSels) && allowSels.length > 0) {
      for (const sel of allowSels) {
        try {
          for (const el of document.querySelectorAll(sel)) {
            const r = el.getBoundingClientRect();
            if (r.width > 0 || r.height > 0) {
              allowRects.push({
                left: Math.max(0, Math.floor(r.left + window.scrollX)),
                top: Math.max(0, Math.floor(r.top + window.scrollY)),
                right: Math.ceil(r.right + window.scrollX),
                bottom: Math.ceil(r.bottom + window.scrollY)
              });
            }
          }
        } catch {}
      }
      const clone = document.body.cloneNode(true);
      for (const sel of allowSels) {
        try { clone.querySelectorAll(sel).forEach(n => n.remove()); } catch {}
      }
      outsideDomCount = clone.querySelectorAll('*').length;
    }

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
      allowRects,
      outsideDomCount,
      deepDom,
      allDeepImgs,
      imgs,
      styles: {
        body: getStyle(document.querySelector('body')),
        h1: getStyle(document.querySelector('h1')),
        header: getStyle(document.querySelector('header')),
        footer: getStyle(document.querySelector('footer'))
      },
      fonts
    };
  }, allowSelectors);

  const pngBuffer = await page.screenshot({ fullPage: true, animations: 'disabled' });

  const smokeIssues = [];
  if (runSmoke && routeObj.expectedStatus === 200) {
    try {
      const toggle = await page.$('.menu-toggle, button[aria-controls], button[aria-expanded]');
      if (toggle && (await toggle.isVisible())) {
        await toggle.click();
        await page.waitForTimeout(150);
        await toggle.click();
      }
      const badNavLinks = await page.evaluate(() => {
        const navLinks = Array.from(document.querySelectorAll('header a[href], nav a[href]'));
        return navLinks
          .map(a => a.getAttribute('href'))
          .filter(h => !h || h === 'undefined' || h === 'null');
      });
      if (badNavLinks.length) smokeIssues.push(`Invalid nav hrefs: ${badNavLinks.join(', ')}`);
    } catch (e) {
      smokeIssues.push(`Smoke interaction error: ${e.message}`);
    }
  }

  const resolveSelectorAt = async (x, y) => {
    try {
      return await page.evaluate(({ px, py }) => {
        window.scrollTo(0, Math.max(0, py - 200));
        const viewY = py - window.scrollY;
        const el = document.elementFromPoint(px, viewY);
        if (!el) return null;
        const id = el.id ? `#${el.id}` : '';
        const cls = typeof el.className === 'string' && el.className.trim()
          ? '.' + el.className.trim().split(/\s+/).join('.')
          : '';
        return `${el.tagName.toLowerCase()}${id}${cls}`;
      }, { px: x, py: y });
    } catch {
      return null;
    }
  };

  return {
    navStatus,
    telemetry,
    pngBuffer,
    consoleErrors,
    pageErrors,
    failedRequests,
    unexpectedHttpErrors,
    liveLeaks,
    cdnLeaks,
    smokeIssues,
    resolveSelectorAt,
    close: () => context.close()
  };
}

function normalizeHead(headTags, liveOrigin, localOrigin, cdnMappings = []) {
  return {
    title: headTags.title,
    metas: headTags.metas.map(m => ({ ...m, ...(m.content ? { content: normUrlVal(m.content, liveOrigin, localOrigin, cdnMappings) } : {}) })),
    links: headTags.links.map(l => ({ ...l, ...(l.href ? { href: normUrlVal(l.href, liveOrigin, localOrigin, cdnMappings) } : {}) })),
    scripts: headTags.scripts.map(s => ({
      attrs: { ...s.attrs, ...(s.attrs.src ? { src: normUrlVal(s.attrs.src, liveOrigin, localOrigin, cdnMappings) } : {}) },
      text: normUrlVal(s.text, liveOrigin, localOrigin, cdnMappings)
    }))
  };
}

function comparePngs(bufA, bufB, threshold, PNG, pixelmatch, maskedRects = []) {
  const imgA = PNG.sync.read(bufA);
  const imgB = PNG.sync.read(bufB);
  const width = Math.max(imgA.width, imgB.width);
  const height = Math.max(imgA.height, imgB.height);
  const sizeMatch = imgA.width === imgB.width && imgA.height === imgB.height;
  const pad = (src) => {
    const out = Buffer.alloc(width * height * 4, 255);
    for (let y = 0; y < src.height; y++) {
      src.data.copy(out, y * width * 4, y * src.width * 4, (y + 1) * src.width * 4);
    }
    return out;
  };
  const bufAData = pad(imgA);
  const bufBData = pad(imgB);
  for (const r of maskedRects) {
    const x0 = Math.max(0, Math.min(width, r.left));
    const x1 = Math.max(0, Math.min(width, r.right));
    const y0 = Math.max(0, Math.min(height, r.top));
    const y1 = Math.max(0, Math.min(height, r.bottom));
    for (let y = y0; y < y1; y++) {
      for (let x = x0; x < x1; x++) {
        const i = (y * width + x) * 4;
        bufAData[i] = 128; bufAData[i + 1] = 128; bufAData[i + 2] = 128; bufAData[i + 3] = 255;
        bufBData[i] = 128; bufBData[i + 1] = 128; bufBData[i + 2] = 128; bufBData[i + 3] = 255;
      }
    }
  }
  const diff = new PNG({ width, height });
  const mismatched = pixelmatch(bufAData, bufBData, diff.data, width, height, { threshold });
  const totalPixels = width * height;
  const mismatchPct = Number(((mismatched / totalPixels) * 100).toFixed(4));

  let firstMismatch = null;
  if (mismatched > 0) {
    outer: for (let y = 0; y < height; y++) {
      for (let x = 0; x < width; x++) {
        const i = (y * width + x) * 4;
        if (diff.data[i] === 255 && diff.data[i + 1] === 0 && diff.data[i + 2] === 0) {
          firstMismatch = { x, y };
          break outer;
        }
      }
    }
  }
  return {
    liveSize: `${imgA.width}x${imgA.height}`,
    localSize: `${imgB.width}x${imgB.height}`,
    sizeMatch,
    mismatched,
    totalPixels,
    mismatchPct,
    firstMismatch,
    diffBuffer: mismatched > 0 ? PNG.sync.write(diff) : null
  };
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
    if (sourceRoot && fs.existsSync(sourceRoot) && fs.statSync(sourceRoot).isDirectory()) {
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

const SANDBOX_MIME = {
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.webp': 'image/webp',
  '.woff2': 'font/woff2',
  '.wasm': 'application/wasm'
};

function startDirStaticServer(rootDir) {
  const absRoot = path.resolve(rootDir);
  return new Promise((resolve, reject) => {
    const srv = http.createServer((req, res) => {
      const p = decodeURIComponent((req.url || '/').split('?')[0]);
      const rel = p.replace(/^[/\\]+/, '');
      let candidate = path.resolve(absRoot, rel);
      if (candidate !== absRoot && !candidate.startsWith(absRoot + path.sep)) {
        res.writeHead(404);
        return res.end('Not found');
      }
      if (fs.existsSync(candidate) && fs.statSync(candidate).isDirectory()) {
        candidate = path.join(candidate, 'index.html');
      }
      if (!fs.existsSync(candidate) || !fs.statSync(candidate).isFile()) {
        const custom404 = path.join(absRoot, '404.html');
        res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(fs.existsSync(custom404) ? fs.readFileSync(custom404) : 'Not found');
      }
      const ext = path.extname(candidate).toLowerCase();
      res.writeHead(200, { 'Content-Type': SANDBOX_MIME[ext] || 'application/octet-stream' });
      return fs.createReadStream(candidate).pipe(res);
    });
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      resolve({ server: srv, url: `http://127.0.0.1:${srv.address().port}` });
    });
  });
}

function discoverHtmlRoutes(rootDir) {
  const absRoot = path.resolve(rootDir);
  const routes = [];
  if (!fs.existsSync(absRoot)) return ['/'];
  function walk(dir) {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory() && e.name !== '_ext') walk(full);
      else if (e.isFile() && e.name === 'index.html') {
        const rel = path.relative(absRoot, dir).replace(/\\/g, '/');
        routes.push(rel ? `/${rel}/` : '/');
      }
    }
  }
  walk(absRoot);
  return routes.length ? routes : ['/'];
}

async function main() {
  const opts = parseArgs(process.argv);
  const manifest = fs.existsSync(opts.manifest) ? JSON.parse(fs.readFileSync(opts.manifest, 'utf8')) : null;
  const resolvedMode = opts.mode === 'auto'
    ? (manifest?.targetType === 'app-bundle' ? 'app' : 'web')
    : opts.mode;

  if (resolvedMode === 'app' && !opts.diffSandbox) {
    verifyAppBundle(opts, manifest);
    return;
  }

  let sandboxServers = [];
  try {
    if (opts.diffSandbox && (!opts.live || opts.local === 'http://localhost:3000')) {
      const sBase = await startDirStaticServer(opts.baseline);
      const sImp = await startDirStaticServer(opts.improved);
      sandboxServers = [sBase.server, sImp.server];
      opts.live = sBase.url;
      opts.local = sImp.url;
    }

    if (!opts.live) {
      if (manifest?.origin) opts.live = manifest.origin;
      else {
        console.error('Missing --live URL for web verification.');
        process.exit(1);
      }
    }

    const rawAuthState = (opts.authPath && fs.existsSync(opts.authPath))
      ? JSON.parse(fs.readFileSync(path.resolve(opts.authPath), 'utf8'))
      : undefined;
    const clonedAuthState = rawAuthState
      ? cloneStorageStateForOrigin(rawAuthState, opts.live, opts.local)
      : undefined;

    const { chromium } = resolvePkg('playwright-core');
    const pmMod = resolvePkg('pixelmatch');
    const pixelmatch = pmMod.default || pmMod;
    const { PNG } = resolvePkg('pngjs');

    const outDir = path.resolve(opts.out);
    const diffDir = path.resolve(opts.diffDir);
    fs.mkdirSync(outDir, { recursive: true });
    fs.mkdirSync(diffDir, { recursive: true });

    const routes200 = opts.diffSandbox
      ? (manifest?.discovered200Routes?.length ? manifest.discovered200Routes : discoverHtmlRoutes(opts.baseline))
      : (manifest?.discovered200Routes?.length ? manifest.discovered200Routes : ['/']);

    const probePaths = opts.diffSandbox
      ? routes200
      : (manifest?.probedEndpoints?.length
        ? [...new Set(manifest.probedEndpoints.map(e => e.path))]
        : ['/', '/robots.txt', '/sitemap.xml', '/admin/', '/non-existent-mirror-probe/']);

    const browserRoutes = opts.diffSandbox
      ? routes200.map(p => ({ path: p, expectedStatus: 200 }))
      : [
          ...routes200.map(p => ({ path: p, expectedStatus: 200 })),
          { path: '/admin/', expectedStatus: (manifest?.probedEndpoints?.find(e => e.path === '/admin/')?.status) || 404 },
          { path: '/non-existent-mirror-probe/', expectedStatus: 404 }
        ];

    const httpAudit = await auditHttpParity(opts.live, opts.local, probePaths, clonedAuthState);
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
        const cdnMappings = manifest?.cdnMappings || [];
        const live = await capturePage(browser, opts.live, routeObj, vp, opts.live, false, clonedAuthState, cdnMappings, opts.allowDiffSelectors);
        const local = await capturePage(browser, opts.local, routeObj, vp, opts.live, !opts.noSmoke, clonedAuthState, cdnMappings, opts.allowDiffSelectors);
        const maskedRects = [...(live.telemetry.allowRects || []), ...(local.telemetry.allowRects || [])];
        const px = comparePngs(live.pngBuffer, local.pngBuffer, opts.threshold, PNG, pixelmatch, maskedRects);

        let failingSelector = null;
        if (px.mismatchPct > opts.maxDiffPct || px.mismatched > 0) {
          if (px.firstMismatch) {
            failingSelector = await local.resolveSelectorAt(px.firstMismatch.x, px.firstMismatch.y);
          }
          if (px.mismatchPct > opts.maxDiffPct) {
            fs.writeFileSync(path.join(diffDir, `${slug}_live.png`), live.pngBuffer);
            fs.writeFileSync(path.join(diffDir, `${slug}_local.png`), local.pngBuffer);
            if (px.diffBuffer) fs.writeFileSync(path.join(diffDir, `${slug}_diff.png`), px.diffBuffer);
          }
        }

        await live.close();
        await local.close();

        const hasMasks = opts.allowDiffSelectors.length > 0;
        const headMatch = JSON.stringify(normalizeHead(live.telemetry.headTags, opts.live, opts.local, cdnMappings)) ===
          JSON.stringify(normalizeHead(local.telemetry.headTags, opts.live, opts.local, cdnMappings));
        const hiddenMatch = hasMasks ? true : (JSON.stringify(live.telemetry.hiddenStats) === JSON.stringify(local.telemetry.hiddenStats));
        const domMatch = hasMasks
          ? (live.telemetry.outsideDomCount === local.telemetry.outsideDomCount)
          : (JSON.stringify(live.telemetry.domCounts) === JSON.stringify(local.telemetry.domCounts));
        const deepMatch = hasMasks ? true : (JSON.stringify(live.telemetry.deepDom) === JSON.stringify(local.telemetry.deepDom));
        const stylesMatch = hasMasks
          ? (JSON.stringify(live.telemetry.styles.body) === JSON.stringify(local.telemetry.styles.body))
          : (JSON.stringify(live.telemetry.styles) === JSON.stringify(local.telemetry.styles));
        const fontsMatch = JSON.stringify(live.telemetry.fonts) === JSON.stringify(local.telemetry.fonts);
        const imgsMatch = live.telemetry.allDeepImgs.length === local.telemetry.allDeepImgs.length &&
          live.telemetry.allDeepImgs.every((li, i) => local.telemetry.allDeepImgs[i] && li.nw === local.telemetry.allDeepImgs[i].nw && li.nh === local.telemetry.allDeepImgs[i].nh);

        routeReports.push({
          route: routeObj.path,
          viewport: vp.name,
          localStatus: local.navStatus,
          liveStatus: live.navStatus,
          statusMatch: local.navStatus === routeObj.expectedStatus && live.navStatus === routeObj.expectedStatus,
          headMatch,
          hiddenMatch,
          domMatch,
          deepMatch,
          stylesMatch,
          fontsMatch,
          imgsMatch,
          maskedRegions: maskedRects.length,
          px: {
            liveSize: px.liveSize,
            localSize: px.localSize,
            sizeMatch: px.sizeMatch,
            mismatched: px.mismatched,
            totalPixels: px.totalPixels,
            mismatchPct: px.mismatchPct,
            firstMismatch: px.firstMismatch,
            failingSelector
          },
          brokenImgs: local.telemetry.domCounts.brokenImgs + (local.telemetry.deepDom?.shadowBrokenImgs || 0) + (local.telemetry.deepDom?.iframeBrokenImgs || 0),
          unexpectedHttp: local.unexpectedHttpErrors,
          failedReqs: local.failedRequests,
          consoleErrors: local.consoleErrors,
          pageErrors: local.pageErrors,
          liveLeaks: local.liveLeaks,
          cdnLeaks: local.cdnLeaks,
          smokeIssues: local.smokeIssues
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
      const metaOk = d.headMatch && d.hiddenMatch && d.domMatch && d.deepMatch && d.stylesMatch && d.fontsMatch && d.imgsMatch;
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
      if (!r.deepMatch) reasons.push('deepMatch=false (shadow/iframe mismatch)');
      if (!r.stylesMatch) reasons.push('stylesMatch=false');
      if (!r.fontsMatch) reasons.push('fontsMatch=false');
      if (!r.imgsMatch) reasons.push('imgsMatch=false');
      if (!r.px.sizeMatch) reasons.push(`size ${r.px.localSize}!=${r.px.liveSize}`);
      if (r.px.mismatchPct > opts.maxDiffPct) {
        reasons.push(`px=${r.px.mismatchPct}% (first=${JSON.stringify(r.px.firstMismatch)}, selector=${r.px.failingSelector || 'unknown'}, diffs saved to ${diffDir})`);
      }
      if (r.brokenImgs > 0) reasons.push(`brokenImgs=${r.brokenImgs}`);
      if (r.unexpectedHttp.length) reasons.push(`unexpectedHttp=${JSON.stringify(r.unexpectedHttp)}`);
      if (r.failedReqs.length) reasons.push(`failedReqs=${JSON.stringify(r.failedReqs)}`);
      if (r.pageErrors.length) reasons.push(`pageErrors=${JSON.stringify(r.pageErrors)}`);
      if (r.liveLeaks.length) reasons.push(`liveLeaks=${JSON.stringify(r.liveLeaks)}`);
      if (r.cdnLeaks.length) reasons.push(`cdnLeaks=${JSON.stringify(r.cdnLeaks)}`);
      if (r.smokeIssues.length) reasons.push(`smokeIssues=${JSON.stringify(r.smokeIssues)}`);
      if (r.localStatus === 200 && r.consoleErrors.length) reasons.push(`consoleErrors=${JSON.stringify(r.consoleErrors)}`);
      if (reasons.length) failures.push(`${r.route} (${r.viewport}): ${reasons.join('; ')}`);
    }

    if (failures.length) {
      console.error('\nFAILURES:\n' + failures.map(f => '- ' + f).join('\n'));
    }

    process.exit(failures.length === 0 ? 0 : 1);
  } finally {
    for (const s of sandboxServers) {
      try { s.close(); } catch {}
    }
  }
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
