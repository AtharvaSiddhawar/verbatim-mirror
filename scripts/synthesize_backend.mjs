#!/usr/bin/env node
/**
 * Behavioral Backend Synthesis & Local Verification Harness (v5) for verbatim-mirror.
 * Authorized / offline use ONLY:
 *   - Infers HTTP/CRUD contracts & validation rules strictly from locally recorded
 *     api_mocks.json / ws_mocks.json / sse_mocks.json -> ./analysis/api_contract.json.
 *   - Scaffolds a runnable Express + SQLite backend in ./improved/backend/server.mjs.
 *   - Runs deterministic trial-and-error verification (--verify) replaying golden traces
 *     against ./improved/backend/server.mjs with exact status/header/JSON-field diffs.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const SKILL_ROOT = path.resolve(SCRIPTS_DIR, '..');

function parseArgs(argv) {
  const args = {
    responses: './backend/static_responses',
    analysis: './analysis',
    out: './improved/backend',
    verify: false,
    force: false,
    port: 0,
    targetUrl: ''
  };
  for (let i = 2; i < argv.length; i++) {
    const k = argv[i];
    const v = argv[i + 1];
    if (k === '--responses' && v) { args.responses = v; i++; }
    else if (k === '--analysis' && v) { args.analysis = v; i++; }
    else if ((k === '--out' || k === '--backend-out') && v) { args.out = v; i++; }
    else if (k === '--verify') { args.verify = true; }
    else if (k === '--force') { args.force = true; }
    else if (k === '--port' && v) { args.port = Number(v) || 0; i++; }
    else if (k === '--url' && v) { args.targetUrl = v.replace(/\/+$/, ''); i++; }
  }
  return args;
}

function safeJsonParse(raw) {
  if (typeof raw !== 'string') return raw;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function inferSchema(val) {
  if (val === null) return { type: 'null' };
  if (Array.isArray(val)) {
    return { type: 'array', items: val.length > 0 ? inferSchema(val[0]) : { type: 'any' } };
  }
  if (typeof val === 'object') {
    const props = {};
    for (const [k, v] of Object.entries(val)) props[k] = inferSchema(v);
    return { type: 'object', properties: props };
  }
  return { type: typeof val };
}

function extractResourceBase(pathname) {
  const parts = pathname.split('/').filter(Boolean);
  if (parts.length >= 2 && (/^\d+$/.test(parts[parts.length - 1]) || /^[0-9a-f-]{8,}$/i.test(parts[parts.length - 1]))) {
    return '/' + parts.slice(0, -1).join('/');
  }
  return pathname;
}

function detectEnvelope(getJson) {
  if (Array.isArray(getJson)) return { kind: 'array', key: null, extra: {} };
  if (getJson && typeof getJson === 'object') {
    for (const [k, v] of Object.entries(getJson)) {
      if (Array.isArray(v)) {
        const extra = {};
        for (const [ek, ev] of Object.entries(getJson)) {
          if (ek !== k) extra[ek] = ev;
        }
        return { kind: 'object-array', key: k, extra };
      }
    }
  }
  return { kind: 'raw', key: null, extra: {} };
}

function detectPostEnvelope(postReqJson, postResJson) {
  if (!postResJson || typeof postResJson !== 'object' || Array.isArray(postResJson)) {
    return { kind: 'raw', itemKey: null, extra: {} };
  }
  if (postReqJson && typeof postReqJson === 'object') {
    for (const [k, v] of Object.entries(postResJson)) {
      if (v && typeof v === 'object' && !Array.isArray(v)) {
        const reqKeys = Object.keys(postReqJson);
        if (reqKeys.some(rk => rk in v)) {
          const extra = {};
          for (const [ek, ev] of Object.entries(postResJson)) if (ek !== k) extra[ek] = ev;
          return { kind: 'wrapped', itemKey: k, extra };
        }
      }
    }
  }
  return { kind: 'flat', itemKey: null, extra: {} };
}

export function inferApiContract({ respDir, analysisDir }) {
  fs.mkdirSync(analysisDir, { recursive: true });
  const apiMocksPath = path.join(respDir, 'api_mocks.json');
  const wsMocksPath = path.join(respDir, 'ws_mocks.json');
  const sseMocksPath = path.join(respDir, 'sse_mocks.json');

  const rawTraces = fs.existsSync(apiMocksPath) ? JSON.parse(fs.readFileSync(apiMocksPath, 'utf8')) : [];
  const wsMocks = fs.existsSync(wsMocksPath) ? JSON.parse(fs.readFileSync(wsMocksPath, 'utf8')) : [];
  const sseMocks = fs.existsSync(sseMocksPath) ? JSON.parse(fs.readFileSync(sseMocksPath, 'utf8')) : [];

  const traces = [...rawTraces].sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0));
  const byResource = new Map();

  for (const t of traces) {
    const pathname = t.pathname || t.path || '/';
    const base = extractResourceBase(pathname);
    if (!byResource.has(base)) byResource.set(base, []);
    byResource.get(base).push(t);
  }

  const endpoints = [];
  for (const [basePath, list] of byResource.entries()) {
    const methods = [...new Set(list.map(t => t.method))];
    const hasMutating = methods.some(m => ['POST', 'PUT', 'PATCH', 'DELETE'].includes(m));
    const hasCollectionGet = list.some(t => t.method === 'GET' && (t.pathname || t.path) === basePath && t.status < 400);
    const hasPost = list.some(t => t.method === 'POST' && (t.pathname || t.path) === basePath && t.status >= 200 && t.status < 300);

    const postSuccess = list.filter(t => t.method === 'POST' && t.status >= 200 && t.status < 300);
    const postErrors = list.filter(t => t.method === 'POST' && t.status >= 400 && t.status < 500);

    const isCrudCollection = Boolean(hasPost && (hasCollectionGet || list.some(t => /\/api\//i.test(basePath))) && !/graphql/i.test(basePath));

    let requiredFields = [];
    const fieldTypes = {};
    const serverDefaults = {};
    let postStatus = 201;
    let postErrorRule = null;
    let getEnvelope = { kind: 'array', key: null, extra: {} };
    let postEnvelope = { kind: 'flat', itemKey: null, extra: {} };
    let seedItems = [];

    if (postSuccess.length > 0) {
      postStatus = postSuccess[0].status;
      const reqKeysList = [];
      for (const ps of postSuccess) {
        const rq = safeJsonParse(ps.requestBody);
        const rs = safeJsonParse(ps.responseBody);
        if (rq && typeof rq === 'object' && !Array.isArray(rq)) {
          reqKeysList.push(new Set(Object.keys(rq)));
          for (const [k, v] of Object.entries(rq)) {
            if (!fieldTypes[k]) fieldTypes[k] = typeof v;
          }
          const env = detectPostEnvelope(rq, rs);
          postEnvelope = env;
          const itemObj = env.itemKey ? rs?.[env.itemKey] : rs;
          if (itemObj && typeof itemObj === 'object') {
            for (const [ik, iv] of Object.entries(itemObj)) {
              if (!(ik in rq) && ik !== 'id') serverDefaults[ik] = iv;
            }
          }
        }
      }
      if (reqKeysList.length > 0) {
        requiredFields = [...reqKeysList[0]].filter(k => reqKeysList.every(s => s.has(k)));
      }
      if (postErrors.length > 0) {
        const errTrace = postErrors[0];
        const errReq = safeJsonParse(errTrace.requestBody) || {};
        const invalidMissing = requiredFields.filter(f => errReq[f] === undefined || errReq[f] === null || errReq[f] === '');
        if (invalidMissing.length > 0) requiredFields = invalidMissing;
        postErrorRule = {
          status: errTrace.status,
          contentType: errTrace.headers?.['content-type'] || 'application/json; charset=utf-8',
          body: safeJsonParse(errTrace.responseBody) ?? errTrace.responseBody
        };
      }
    }

    const firstGet = list.find(t => t.method === 'GET' && (t.pathname || t.path) === basePath && t.status === 200);
    if (firstGet) {
      const gJson = safeJsonParse(firstGet.responseBody);
      getEnvelope = detectEnvelope(gJson);
      const firstPostIdx = traces.findIndex(t => t.method === 'POST' && (t.pathname || t.path) === basePath);
      const firstGetIdx = traces.indexOf(firstGet);
      if (firstPostIdx === -1 || firstGetIdx < firstPostIdx) {
        const arr = getEnvelope.kind === 'array' ? gJson : (getEnvelope.kind === 'object-array' ? gJson?.[getEnvelope.key] : []);
        if (Array.isArray(arr)) seedItems = arr;
      }
    }

    endpoints.push({
      basePath,
      methods,
      isCrudCollection,
      hasMutating,
      statuses: [...new Set(list.map(t => t.status))],
      requiredFields,
      fieldTypes,
      serverDefaults,
      postStatus,
      postErrorRule,
      getEnvelope,
      postEnvelope,
      seedItems,
      traces: list.map(t => ({
        seq: t.seq ?? null,
        method: t.method,
        pathname: t.pathname || t.path,
        query: t.query || '',
        pathWithQuery: t.pathWithQuery || t.pathname || t.path,
        varyHeaders: t.varyHeaders || {},
        requestBody: t.requestBody ?? null,
        bodyHash: t.bodyHash || '',
        status: t.status,
        headers: t.headers || {},
        requestSchema: inferSchema(safeJsonParse(t.requestBody)),
        responseSchema: inferSchema(safeJsonParse(t.responseBody)),
        responseBody: t.responseBody
      }))
    });
  }

  const contract = {
    generatedAt: new Date().toISOString(),
    sourceTraces: traces.length,
    endpoints,
    streams: {
      websockets: wsMocks.map(w => ({ pathname: w.pathname, frames: (w.frames || []).length })),
      sse: sseMocks.map(s => ({ pathname: s.pathname, events: (s.events || []).length }))
    }
  };
  fs.writeFileSync(path.join(analysisDir, 'api_contract.json'), JSON.stringify(contract, null, 2));
  return contract;
}

function generateServerSource({ contractPath, dbDefaultPath }) {
  return `#!/usr/bin/env node
/**
 * Synthesized Behavioral Express + SQLite Backend (generated by verbatim-mirror synthesize_backend.mjs).
 * Implements inferred CRUD transitions, validation errors & recorded golden endpoints locally.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const HERE = path.dirname(fileURLToPath(import.meta.url));
const SKILL_ROOT = ${JSON.stringify(SKILL_ROOT)};

function resolvePkg(name) {
  const candidates = [process.cwd(), HERE, path.resolve(HERE, '..', '..'), SKILL_ROOT];
  for (const base of candidates) {
    try {
      return require(require.resolve(name, { paths: [base] }));
    } catch {}
  }
  return require(name);
}

const express = resolvePkg('express');
const Database = resolvePkg('better-sqlite3');

const PORT = Number(process.env.SYNTH_PORT || process.env.PORT || 3002);
const CONTRACT_PATH = path.resolve(process.env.CONTRACT_PATH || ${JSON.stringify(contractPath)});
const DB_PATH = path.resolve(process.env.SYNTH_DB_PATH || ${JSON.stringify(dbDefaultPath)});

const contract = JSON.parse(fs.readFileSync(CONTRACT_PATH, 'utf8'));
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new Database(DB_PATH);
db.exec(\`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS synth_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    resource TEXT NOT NULL,
    data_json TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
\`);

function normalizeBodyHash(rawBody, contentType = '') {
  const s = String(rawBody || '').trim();
  if (!s) return '';
  if (contentType.includes('json') || s.startsWith('{') || s.startsWith('[')) {
    try {
      const parsed = JSON.parse(s);
      if (parsed && typeof parsed === 'object' && typeof parsed.query === 'string') {
        parsed.query = parsed.query.replace(/\\s+/g, ' ').trim();
      }
      const canonical = JSON.stringify(parsed, Object.keys(parsed || {}).sort());
      return crypto.createHash('sha256').update(Buffer.from(canonical, 'utf8')).digest('hex');
    } catch {}
  }
  return crypto.createHash('sha256').update(Buffer.from(s, 'utf8')).digest('hex');
}

// Seed initial collection state if recorded before first mutation
for (const ep of contract.endpoints || []) {
  if (!ep.isCrudCollection || !Array.isArray(ep.seedItems) || ep.seedItems.length === 0) continue;
  const existingCount = db.prepare('SELECT COUNT(*) AS c FROM synth_records WHERE resource = ?').get(ep.basePath).c;
  if (existingCount === 0) {
    const ins = db.prepare('INSERT INTO synth_records (resource, data_json) VALUES (?, ?)');
    for (const item of ep.seedItems) ins.run(ep.basePath, JSON.stringify(item));
  }
}

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: false, limit: '100kb' }));

app.get('/api/health', (_req, res) => res.json({ ok: true, synthesized: true }));

for (const ep of contract.endpoints || []) {
  if (ep.isCrudCollection) {
    const base = ep.basePath;

    app.get(base, (_req, res) => {
      const rows = db.prepare('SELECT id, data_json FROM synth_records WHERE resource = ? ORDER BY id ASC').all(base);
      const items = rows.map(r => ({ id: r.id, ...JSON.parse(r.data_json) }));
      if (ep.getEnvelope?.kind === 'object-array' && ep.getEnvelope.key) {
        return res.status(200).json({ ...(ep.getEnvelope.extra || {}), [ep.getEnvelope.key]: items });
      }
      return res.status(200).json(items);
    });

    app.post(base, (req, res) => {
      const body = req.body;
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        const rule = ep.postErrorRule || { status: 400, body: { error: 'Expected JSON object payload' } };
        return res.status(rule.status || 400).json(rule.body);
      }
      for (const reqField of ep.requiredFields || []) {
        const val = body[reqField];
        if (val === undefined || val === null || (typeof val === 'string' && val.trim() === '')) {
          const rule = ep.postErrorRule || { status: 400, body: { error: \`\${reqField} is required\` } };
          return res.status(rule.status || 400).json(rule.body);
        }
        const expectedType = ep.fieldTypes?.[reqField];
        if (expectedType && typeof val !== expectedType) {
          const rule = ep.postErrorRule || { status: 400, body: { error: \`\${reqField} must be \${expectedType}\` } };
          return res.status(rule.status || 400).json(rule.body);
        }
      }
      const recordData = { ...(ep.serverDefaults || {}), ...body };
      const info = db.prepare('INSERT INTO synth_records (resource, data_json) VALUES (?, ?)').run(base, JSON.stringify(recordData));
      const item = { id: Number(info.lastInsertRowid), ...recordData };
      const status = ep.postStatus || 201;
      if (ep.postEnvelope?.kind === 'wrapped' && ep.postEnvelope.itemKey) {
        return res.status(status).json({ ...(ep.postEnvelope.extra || {}), [ep.postEnvelope.itemKey]: item });
      }
      return res.status(status).json(item);
    });

    app.get(\`\${base}/:id\`, (req, res) => {
      const id = Number(req.params.id);
      const row = Number.isInteger(id) ? db.prepare('SELECT id, data_json FROM synth_records WHERE resource = ? AND id = ?').get(base, id) : null;
      if (!row) return res.status(404).json({ error: 'Not found' });
      return res.status(200).json({ id: row.id, ...JSON.parse(row.data_json) });
    });

    app.patch(\`\${base}/:id\`, (req, res) => {
      const id = Number(req.params.id);
      const row = Number.isInteger(id) ? db.prepare('SELECT id, data_json FROM synth_records WHERE resource = ? AND id = ?').get(base, id) : null;
      if (!row) return res.status(404).json({ error: 'Not found' });
      const merged = { ...JSON.parse(row.data_json), ...(req.body && typeof req.body === 'object' ? req.body : {}) };
      db.prepare('UPDATE synth_records SET data_json = ? WHERE id = ?').run(JSON.stringify(merged), id);
      return res.status(200).json({ id, ...merged });
    });

    app.put(\`\${base}/:id\`, (req, res) => {
      const id = Number(req.params.id);
      const row = Number.isInteger(id) ? db.prepare('SELECT id FROM synth_records WHERE resource = ? AND id = ?').get(base, id) : null;
      if (!row) return res.status(404).json({ error: 'Not found' });
      const data = req.body && typeof req.body === 'object' ? req.body : {};
      db.prepare('UPDATE synth_records SET data_json = ? WHERE id = ?').run(JSON.stringify(data), id);
      return res.status(200).json({ id, ...data });
    });

    app.delete(\`\${base}/:id\`, (req, res) => {
      const id = Number(req.params.id);
      const info = Number.isInteger(id) ? db.prepare('DELETE FROM synth_records WHERE resource = ? AND id = ?').run(base, id) : { changes: 0 };
      if (!info.changes) return res.status(404).json({ error: 'Not found' });
      return res.status(200).json({ deleted: true, id });
    });
  } else {
    for (const m of ep.methods) {
      app[m.toLowerCase()]?.(ep.basePath, (req, res) => {
        const raw = req.body && typeof req.body === 'object' && Object.keys(req.body).length > 0 ? JSON.stringify(req.body) : '';
        const bHash = m === 'GET' ? '' : normalizeBodyHash(raw, req.get('content-type') || '');
        const candidates = (ep.traces || []).filter(t => t.method === m);
        const hit = candidates.find(t => t.pathWithQuery === req.originalUrl && t.bodyHash === bHash)
          || candidates.find(t => t.bodyHash === bHash)
          || candidates[0];
        if (!hit) return res.status(404).json({ error: 'Trace not recorded' });
        if (hit.headers?.['content-type']) res.setHeader('Content-Type', hit.headers['content-type']);
        return res.status(hit.status || 200).send(hit.responseBody);
      });
    }
  }
}

app.use((err, _req, res, _next) => {
  if (err && err.type === 'entity.too.large') return res.status(413).json({ error: 'Payload too large' });
  if (err instanceof SyntaxError && err.status === 400 && 'body' in err) return res.status(400).json({ error: 'Malformed JSON' });
  return res.status(500).json({ error: 'Internal server error' });
});

app.listen(PORT, '127.0.0.1', () => {
  console.log(\`Synthesized behavioral backend listening on http://127.0.0.1:\${PORT}\`);
});
`;
}

function diffJson(expected, actual, jsonPath = '$') {
  const diffs = [];
  if (expected === actual) return diffs;
  if (expected === null || actual === null || typeof expected !== typeof actual || Array.isArray(expected) !== Array.isArray(actual)) {
    diffs.push({ fieldPath: jsonPath, expected, actual });
    return diffs;
  }
  if (Array.isArray(expected)) {
    if (expected.length !== actual.length) {
      diffs.push({ fieldPath: `${jsonPath}.length`, expected: expected.length, actual: actual.length });
    }
    const n = Math.min(expected.length, actual.length);
    for (let i = 0; i < n; i++) diffs.push(...diffJson(expected[i], actual[i], `${jsonPath}[${i}]`));
    return diffs;
  }
  if (typeof expected === 'object') {
    const keys = new Set([...Object.keys(expected), ...Object.keys(actual)]);
    for (const k of keys) {
      if (!(k in expected)) diffs.push({ fieldPath: `${jsonPath}.${k}`, expected: '<absent>', actual: actual[k] });
      else if (!(k in actual)) diffs.push({ fieldPath: `${jsonPath}.${k}`, expected: expected[k], actual: '<missing>' });
      else diffs.push(...diffJson(expected[k], actual[k], `${jsonPath}.${k}`));
    }
    return diffs;
  }
  diffs.push({ fieldPath: jsonPath, expected, actual });
  return diffs;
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

async function waitForHealth(baseUrl, timeoutMs = 45000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try {
      const r = await fetch(`${baseUrl}/api/health`);
      if (r.ok) return;
    } catch {}
    await new Promise(r => setTimeout(r, 120));
  }
  throw new Error(`Synthesized server timed out at ${baseUrl}`);
}

export async function verifySynthesizedBackend(opts) {
  const analysisDir = path.resolve(opts.analysis || './analysis');
  const outDir = path.resolve(opts.out || './improved/backend');
  const contractPath = path.join(analysisDir, 'api_contract.json');
  if (!fs.existsSync(contractPath)) {
    throw new Error(`Missing ${contractPath}. Run synthesize_backend without --verify first.`);
  }
  const contract = JSON.parse(fs.readFileSync(contractPath, 'utf8'));
  const serverPath = path.join(outDir, 'server.mjs');
  if (!fs.existsSync(serverPath)) {
    throw new Error(`Missing synthesized server: ${serverPath}`);
  }

  let proc = null;
  let tmpDbDir = null;
  let baseUrl = opts.targetUrl || (opts.port ? `http://127.0.0.1:${opts.port}` : '');

  try {
    if (!baseUrl) {
      const port = await getFreePort();
      baseUrl = `http://127.0.0.1:${port}`;
      tmpDbDir = fs.mkdtempSync(path.join(os.tmpdir(), 'synth-verify-'));
      const firstNp = fs.existsSync(path.join(SKILL_ROOT, 'node_modules'))
        ? ''
        : ([path.resolve(process.cwd(), 'backend', 'node_modules'), path.resolve(process.cwd(), 'node_modules')].find(p => fs.existsSync(p)) || '');
      let stderr = '';
      proc = spawn(process.execPath, [serverPath], {
        env: {
          ...process.env,
          ...(firstNp ? { NODE_PATH: firstNp } : {}),
          SYNTH_PORT: String(port),
          CONTRACT_PATH: contractPath,
          SYNTH_DB_PATH: path.join(tmpDbDir, 'verify.db')
        },
        stdio: ['ignore', 'ignore', 'pipe']
      });
      proc.stderr.on('data', d => { stderr += d.toString(); });
      try {
        await waitForHealth(baseUrl);
      } catch (e) {
        throw new Error(`${e.message}\n${stderr}`);
      }
    }

    const orderedTraces = contract.endpoints
      .flatMap(ep => ep.traces || [])
      .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0));

    const results = [];
    let mismatches = 0;

    for (let i = 0; i < orderedTraces.length; i++) {
      const tr = orderedTraces[i];
      const hdrs = { ...(tr.varyHeaders || {}) };
      const fetchOpts = { method: tr.method, headers: hdrs };
      if (!['GET', 'HEAD'].includes(tr.method) && tr.requestBody !== null && tr.requestBody !== undefined) {
        if (!hdrs['content-type']) hdrs['content-type'] = 'application/json';
        fetchOpts.body = typeof tr.requestBody === 'string' ? tr.requestBody : JSON.stringify(tr.requestBody);
      }
      const res = await fetch(`${baseUrl}${tr.pathWithQuery}`, fetchOpts);
      const actualText = await res.text();
      const expectedCt = String(tr.headers?.['content-type'] || '').split(';')[0].trim().toLowerCase();
      const actualCt = String(res.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();

      const expJson = safeJsonParse(tr.responseBody);
      const actJson = safeJsonParse(actualText);

      let fieldDiffs = [];
      if (expJson !== null && actJson !== null) {
        fieldDiffs = diffJson(expJson, actJson, '$');
      } else if (String(tr.responseBody ?? '') !== actualText) {
        fieldDiffs = [{ fieldPath: '$', expected: tr.responseBody, actual: actualText }];
      }

      const statusOk = res.status === tr.status;
      const ctOk = !expectedCt || expectedCt === actualCt;
      const bodyOk = fieldDiffs.length === 0;
      const ok = statusOk && ctOk && bodyOk;
      if (!ok) mismatches++;

      const expLen = Array.isArray(expJson) ? expJson.length : null;
      const actLen = Array.isArray(actJson) ? actJson.length : null;
      const stateDelta = (expLen !== null && actLen !== null) ? `arrayCount: expected=${expLen}, actual=${actLen}` : null;

      results.push({
        traceIndex: i,
        method: tr.method,
        path: tr.pathWithQuery,
        ok,
        expectedStatus: tr.status,
        actualStatus: res.status,
        expectedCt,
        actualCt,
        fieldDiffs,
        ...(stateDelta ? { stateDelta } : {})
      });
    }

    const report = {
      verifiedAt: new Date().toISOString(),
      totalTraces: orderedTraces.length,
      passedTraces: orderedTraces.length - mismatches,
      mismatches,
      results
    };
    fs.writeFileSync(path.join(analysisDir, 'synthesis_verify_report.json'), JSON.stringify(report, null, 2));

    console.log(`\nBEHAVIORAL SYNTHESIS VERIFY: ${report.passedTraces}/${report.totalTraces} traces matched`);
    for (const r of results) {
      if (r.ok) {
        console.log(`  [PASS] ${r.method} ${r.path} -> ${r.actualStatus} (${r.actualCt})`);
      } else {
        console.error(`  [FAIL] ${r.method} ${r.path}: expected=${r.expectedStatus} actual=${r.actualStatus} diffs=${JSON.stringify(r.fieldDiffs)} ${r.stateDelta || ''}`);
      }
    }
    return report;
  } finally {
    if (proc && !proc.killed) {
      await new Promise(resolve => {
        proc.once('close', resolve);
        proc.kill();
        setTimeout(resolve, 1500);
      });
    }
    if (tmpDbDir) {
      try { fs.rmSync(tmpDbDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 120 }); } catch {}
    }
  }
}

export async function synthesizeBackend(opts = {}) {
  const respDir = path.resolve(opts.responses || './backend/static_responses');
  const analysisDir = path.resolve(opts.analysis || './analysis');
  const outDir = path.resolve(opts.out || './improved/backend');

  if (opts.verify) {
    const report = await verifySynthesizedBackend(opts);
    if (report.mismatches > 0) process.exit(1);
    return report;
  }

  const contract = inferApiContract({ respDir, analysisDir });
  fs.mkdirSync(outDir, { recursive: true });
  const serverPath = path.join(outDir, 'server.mjs');
  const contractPath = path.join(analysisDir, 'api_contract.json');
  const dbDefaultPath = path.join(outDir, 'data', 'synthesized.db');

  if (!fs.existsSync(serverPath) || opts.force !== false) {
    fs.writeFileSync(serverPath, generateServerSource({ contractPath, dbDefaultPath }), 'utf8');
  }
  console.log(`SYNTHESIZE BACKEND DONE: ${contract.endpoints.length} endpoints (${contract.sourceTraces} traces) -> ${outDir}`);
  return { contract, serverPath };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  synthesizeBackend(parseArgs(process.argv)).catch(err => {
    console.error(err);
    process.exit(1);
  });
}
