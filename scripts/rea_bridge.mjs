#!/usr/bin/env node
/**
 * REA Analysis Bridge (v5) for verbatim-mirror.
 * Deterministic offline analyzer writing strictly to ./analysis/:
 *   1. WebAssembly (.wasm) binary section/export/import/memory parser -> wasm_report.json (+ optional wasm2wat/wasm-objdump).
 *   2. Native binary scanner (.exe/.dll/.node/.so/.dylib) invoking rea_cli.py inspect (when present) + Node PE/ELF/Mach-O fallback -> binary_report.json.
 *   3. Unified architecture specification merging WASM, native binaries, Workers/IPC, APIs & client storage -> architecture_spec.json.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const VALTYPE_NAMES = {
  0x7f: 'i32',
  0x7e: 'i64',
  0x7d: 'f32',
  0x7c: 'f64',
  0x7b: 'v128',
  0x70: 'funcref',
  0x6f: 'externref'
};

const EXTERNAL_KIND = ['func', 'table', 'memory', 'global'];

function parseArgs(argv) {
  const args = {
    frontend: './frontend',
    appMirror: './app_mirror',
    responses: './backend/static_responses',
    analysis: './analysis',
    reaCli: process.env.REA_CLI_PATH || ''
  };
  for (let i = 2; i < argv.length; i++) {
    const k = argv[i];
    const v = argv[i + 1];
    if (k === '--frontend' && v) { args.frontend = v; i++; }
    else if (k === '--app-mirror' && v) { args.appMirror = v; i++; }
    else if (k === '--responses' && v) { args.responses = v; i++; }
    else if ((k === '--analysis' || k === '--out') && v) { args.analysis = v; i++; }
    else if (k === '--rea-cli' && v) { args.reaCli = v; i++; }
  }
  return args;
}

function walkMatching(roots, matchRe) {
  const files = [];
  const skip = new Set(['node_modules', '.git', '.mirror-auth', '.mirror-diffs', 'verify_artifacts']);
  function walk(dir) {
    if (!fs.existsSync(dir)) return;
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (skip.has(e.name)) continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.isFile() && matchRe.test(e.name)) files.push(full);
    }
  }
  for (const r of roots) {
    if (r && fs.existsSync(r)) walk(r);
  }
  return [...new Set(files)];
}

export function parseWasmBuffer(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 8) {
    throw new Error('Buffer too small for WebAssembly binary');
  }
  if (buf[0] !== 0x00 || buf[1] !== 0x61 || buf[2] !== 0x73 || buf[3] !== 0x6d) {
    throw new Error('Invalid WebAssembly magic bytes');
  }
  const version = buf.readUInt32LE(4);
  let pos = 8;

  const readVarUint = () => {
    let result = 0;
    let shift = 0;
    while (pos < buf.length) {
      const b = buf[pos++];
      result |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) return result >>> 0;
      shift += 7;
    }
    return result >>> 0;
  };

  const skipVarLeb = () => {
    while (pos < buf.length) {
      const b = buf[pos++];
      if ((b & 0x80) === 0) break;
    }
  };

  const readName = () => {
    const len = readVarUint();
    const s = buf.subarray(pos, pos + len).toString('utf8');
    pos += len;
    return s;
  };

  const readLimits = () => {
    const flags = buf[pos++];
    const initial = readVarUint();
    const maximum = (flags & 0x01) ? readVarUint() : null;
    return { initial, maximum, shared: Boolean(flags & 0x02) };
  };

  const types = [];
  const imports = [];
  const funcTypeIndices = [];
  const memories = [];
  const globals = [];
  const exports = [];
  const customSections = [];
  const sectionCounts = {};

  while (pos < buf.length) {
    const id = buf[pos++];
    const size = readVarUint();
    const secStart = pos;
    const secEnd = Math.min(buf.length, secStart + size);
    const secNames = [
      'custom', 'type', 'import', 'function', 'table', 'memory',
      'global', 'export', 'start', 'element', 'code', 'data', 'datacount'
    ];
    const secLabel = secNames[id] || `section_${id}`;
    sectionCounts[secLabel] = (sectionCounts[secLabel] || 0) + 1;

    try {
      if (id === 0) {
        const name = readName();
        customSections.push({ name, payloadBytes: secEnd - pos });
      } else if (id === 1) {
        const count = readVarUint();
        for (let i = 0; i < count && pos < secEnd; i++) {
          const form = buf[pos++];
          const pCount = readVarUint();
          const params = [];
          for (let j = 0; j < pCount && pos < secEnd; j++) params.push(VALTYPE_NAMES[buf[pos++]] || `0x${buf[pos - 1].toString(16)}`);
          const rCount = readVarUint();
          const results = [];
          for (let j = 0; j < rCount && pos < secEnd; j++) results.push(VALTYPE_NAMES[buf[pos++]] || `0x${buf[pos - 1].toString(16)}`);
          types.push({ form: `0x${form.toString(16)}`, params, results });
        }
      } else if (id === 2) {
        const count = readVarUint();
        for (let i = 0; i < count && pos < secEnd; i++) {
          const mod = readName();
          const field = readName();
          const kindByte = buf[pos++];
          const kind = EXTERNAL_KIND[kindByte] || `kind_${kindByte}`;
          let detail = {};
          if (kindByte === 0) detail = { typeIndex: readVarUint() };
          else if (kindByte === 1) { pos++; detail = { limits: readLimits() }; }
          else if (kindByte === 2) detail = { limits: readLimits() };
          else if (kindByte === 3) { detail = { valType: VALTYPE_NAMES[buf[pos++]] || 'unknown', mutable: Boolean(buf[pos++]) }; }
          imports.push({ module: mod, field, kind, ...detail });
        }
      } else if (id === 3) {
        const count = readVarUint();
        for (let i = 0; i < count && pos < secEnd; i++) funcTypeIndices.push(readVarUint());
      } else if (id === 5) {
        const count = readVarUint();
        for (let i = 0; i < count && pos < secEnd; i++) memories.push(readLimits());
      } else if (id === 6) {
        const count = readVarUint();
        for (let i = 0; i < count && pos < secEnd; i++) {
          const valType = VALTYPE_NAMES[buf[pos++]] || 'unknown';
          const mutable = Boolean(buf[pos++]);
          while (pos < secEnd) {
            const op = buf[pos++];
            if (op === 0x0b) break;
            if (op === 0x41 || op === 0x42 || op === 0x23 || op === 0xd2) skipVarLeb();
            else if (op === 0x43) pos += 4;
            else if (op === 0x44) pos += 8;
            else if (op === 0xd0) pos += 1;
          }
          globals.push({ valType, mutable });
        }
      } else if (id === 7) {
        const count = readVarUint();
        for (let i = 0; i < count && pos < secEnd; i++) {
          const name = readName();
          const kindByte = buf[pos++];
          const index = readVarUint();
          const kind = EXTERNAL_KIND[kindByte] || `kind_${kindByte}`;
          let signature = null;
          if (kindByte === 0) {
            const importedFuncs = imports.filter(im => im.kind === 'func');
            let typeIdx;
            if (index < importedFuncs.length) typeIdx = importedFuncs[index].typeIndex;
            else typeIdx = funcTypeIndices[index - importedFuncs.length];
            if (typeIdx !== undefined && types[typeIdx]) signature = types[typeIdx];
          }
          exports.push({ name, kind, index, ...(signature ? { signature } : {}) });
        }
      }
    } catch {}

    pos = secEnd;
  }

  return {
    version,
    bytes: buf.length,
    sections: sectionCounts,
    customSections,
    types,
    imports,
    definedFunctionCount: funcTypeIndices.length,
    memories,
    globals,
    exports
  };
}

function tryWasmDisasm(wasmPath, outDir) {
  const candidates = ['wasm2wat', 'wasm-objdump'];
  for (const bin of candidates) {
    try {
      const cmd = process.platform === 'win32' ? 'where.exe' : 'which';
      execFileSync(cmd, [bin], { stdio: 'ignore', timeout: 2000 });
      const args = bin === 'wasm-objdump' ? ['-x', '-d', wasmPath] : [wasmPath];
      const out = execFileSync(bin, args, { encoding: 'utf8', timeout: 8000, maxBuffer: 4 * 1024 * 1024 });
      fs.mkdirSync(outDir, { recursive: true });
      const watName = path.basename(wasmPath, '.wasm') + (bin === 'wasm-objdump' ? '.objdump.txt' : '.wat');
      const watPath = path.join(outDir, watName);
      fs.writeFileSync(watPath, out.slice(0, 65536), 'utf8');
      return { tool: bin, snippetFile: path.basename(watPath) };
    } catch {}
  }
  return null;
}

export function parseNativeBinaryFallback(filePath) {
  const buf = fs.readFileSync(filePath);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const out = { bytes: buf.length, sha256, format: 'unknown', arch: 'unknown', bits: null, details: {} };

  // PE (MZ)
  if (buf.length >= 64 && buf[0] === 0x4d && buf[1] === 0x5a) {
    out.format = 'PE';
    const peOff = buf.readUInt32LE(0x3c);
    if (peOff + 24 <= buf.length && buf.toString('ascii', peOff, peOff + 4) === 'PE\0\0') {
      const machine = buf.readUInt16LE(peOff + 4);
      const secCount = buf.readUInt16LE(peOff + 6);
      const optSize = buf.readUInt16LE(peOff + 20);
      const archMap = { 0x8664: 'x86_64', 0x014c: 'x86', 0xaa64: 'arm64', 0x01c4: 'arm' };
      out.arch = archMap[machine] || `0x${machine.toString(16)}`;
      let optMagic = 0;
      if (optSize >= 2 && peOff + 26 <= buf.length) optMagic = buf.readUInt16LE(peOff + 24);
      out.bits = optMagic === 0x20b ? 64 : (optMagic === 0x10b ? 32 : null);
      const sections = [];
      let secPos = peOff + 24 + optSize;
      for (let i = 0; i < secCount && secPos + 40 <= buf.length; i++) {
        sections.push(buf.subarray(secPos, secPos + 8).toString('ascii').replace(/\0+$/, ''));
        secPos += 40;
      }
      out.details = { machine: `0x${machine.toString(16)}`, sectionCount: secCount, sections };
    }
    return out;
  }

  // ELF (\x7fELF)
  if (buf.length >= 52 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    out.format = 'ELF';
    const eiClass = buf[4];
    const eiData = buf[5];
    const le = eiData !== 2;
    out.bits = eiClass === 2 ? 64 : (eiClass === 1 ? 32 : null);
    const r16 = (off) => (le ? buf.readUInt16LE(off) : buf.readUInt16BE(off));
    const eType = r16(16);
    const eMachine = r16(18);
    const machMap = { 0x3e: 'x86_64', 0x03: 'x86', 0xb7: 'aarch64', 0x28: 'arm', 0xf3: 'riscv' };
    out.arch = machMap[eMachine] || `0x${eMachine.toString(16)}`;
    out.details = { endian: le ? 'little' : 'big', elfType: eType, machine: `0x${eMachine.toString(16)}` };
    return out;
  }

  // Mach-O (32/64 LE/BE or Fat)
  if (buf.length >= 28) {
    const magicBE = buf.readUInt32BE(0);
    const magicLE = buf.readUInt32LE(0);
    if ([0xfeedface, 0xfeedfacf].includes(magicBE) || [0xfeedface, 0xfeedfacf].includes(magicLE)) {
      out.format = 'Mach-O';
      const is64 = magicBE === 0xfeedfacf || magicLE === 0xfeedfacf;
      out.bits = is64 ? 64 : 32;
      const cpu = (magicBE === 0xfeedface || magicBE === 0xfeedfacf) ? buf.readUInt32BE(4) : buf.readUInt32LE(4);
      out.arch = cpu === 0x01000007 ? 'x86_64' : (cpu === 0x0100000c ? 'arm64' : `0x${cpu.toString(16)}`);
      return out;
    }
    if (magicBE === 0xcafebabe) {
      out.format = 'Mach-O-Fat';
      out.arch = 'universal';
      return out;
    }
  }

  return out;
}

function resolveReaCliPath(explicitPath) {
  const candidates = [
    explicitPath,
    process.env.REA_CLI_PATH,
    path.join(os.homedir(), '.gemini', 'config', 'skills', 'reverse-engineer-anything', 'scripts', 'rea_cli.py')
  ].filter(Boolean);
  for (const c of candidates) {
    const resolved = path.resolve(c);
    if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) return resolved;
  }
  return null;
}

function invokeReaInspect(reaCliPath, targetFile) {
  const ext = path.extname(reaCliPath).toLowerCase();
  const args = [reaCliPath, 'inspect', targetFile, '--json'];
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs') {
    const raw = execFileSync(process.execPath, args, { encoding: 'utf8', timeout: 15000, maxBuffer: 4 * 1024 * 1024 });
    return { engine: 'rea_cli(node)', data: JSON.parse(raw) };
  }
  const pyBins = process.platform === 'win32' ? ['python', 'py', 'python3'] : ['python3', 'python'];
  for (const py of pyBins) {
    try {
      const pyArgs = py === 'py' ? ['-3', ...args] : args;
      const raw = execFileSync(py, pyArgs, { encoding: 'utf8', timeout: 20000, maxBuffer: 4 * 1024 * 1024 });
      return { engine: `rea_cli(${py})`, data: JSON.parse(raw) };
    } catch {}
  }
  return null;
}

function scanWorkersAndIpc(roots) {
  const jsFiles = walkMatching(roots, /\.(?:js|mjs|cjs|html?)$/i);
  const ipcChannels = new Set();
  const workers = new Set();
  for (const f of jsFiles) {
    const txt = fs.readFileSync(f, 'utf8');
    for (const m of txt.matchAll(/(?:ipcMain|ipcRenderer|contextBridge)\.(?:handle|on|send|invoke|exposeInMainWorld)\(\s*["']([^"']+)["']/g)) {
      ipcChannels.add(m[1]);
    }
    for (const m of txt.matchAll(/new\s+(?:Shared)?Worker\(\s*["']([^"']+)["']/g)) {
      workers.add(m[1]);
    }
  }
  return { ipcChannels: [...ipcChannels], workerScripts: [...workers] };
}

export async function analyzeRea(opts = {}) {
  const frontendDir = path.resolve(opts.frontend || './frontend');
  const appMirrorDir = path.resolve(opts.appMirror || './app_mirror');
  const respDir = path.resolve(opts.responses || './backend/static_responses');
  const analysisDir = path.resolve(opts.analysis || './analysis');
  fs.mkdirSync(analysisDir, { recursive: true });

  const searchRoots = [frontendDir, appMirrorDir].filter(r => fs.existsSync(r));
  const baseRoot = fs.existsSync(frontendDir) ? frontendDir : appMirrorDir;

  // 1. WebAssembly Inspection
  const wasmFiles = walkMatching(searchRoots, /\.wasm$/i);
  const wasmModules = [];
  for (const wf of wasmFiles) {
    const rel = path.relative(process.cwd(), wf).replace(/\\/g, '/');
    try {
      const parsed = parseWasmBuffer(fs.readFileSync(wf));
      const disasm = tryWasmDisasm(wf, path.join(analysisDir, 'wasm_wat'));
      wasmModules.push({ file: rel, ...parsed, ...(disasm ? { disasm } : {}) });
    } catch (err) {
      wasmModules.push({ file: rel, error: err.message });
    }
  }
  const wasmReport = {
    analyzedAt: new Date().toISOString(),
    moduleCount: wasmModules.length,
    modules: wasmModules
  };
  fs.writeFileSync(path.join(analysisDir, 'wasm_report.json'), JSON.stringify(wasmReport, null, 2));

  // 2. Native Binary Inspection + rea_cli.py Handoff
  const reaCliPath = resolveReaCliPath(opts.reaCli);
  const binFiles = walkMatching(searchRoots, /\.(?:exe|dll|node|so|dylib)(?:\.\d+)*$/i);
  const binaries = [];
  for (const bf of binFiles) {
    const ownerRoot = bf.startsWith(appMirrorDir + path.sep) ? appMirrorDir : baseRoot;
    const rel = path.relative(ownerRoot, bf).replace(/\\/g, '/');
    const fallbackHeader = parseNativeBinaryFallback(bf);
    let reaInspect = null;
    if (reaCliPath) {
      try {
        reaInspect = invokeReaInspect(reaCliPath, bf);
      } catch (e) {
        reaInspect = { error: e.message };
      }
    }
    binaries.push({
      file: rel,
      fallbackHeader,
      ...(reaInspect ? { reaInspect } : {})
    });
  }
  const binaryReport = {
    analyzedAt: new Date().toISOString(),
    reaCliPath: reaCliPath || null,
    binaryCount: binaries.length,
    binaries
  };
  fs.writeFileSync(path.join(analysisDir, 'binary_report.json'), JSON.stringify(binaryReport, null, 2));

  // 3. Merge into Unified Architecture Spec
  const manifestPath = path.join(respDir, 'manifest.json');
  const manifest = fs.existsSync(manifestPath) ? JSON.parse(fs.readFileSync(manifestPath, 'utf8')) : null;
  const apiMocksPath = path.join(respDir, manifest?.apiMocksFile || 'api_mocks.json');
  const wsMocksPath = path.join(respDir, manifest?.wsMocksFile || 'ws_mocks.json');
  const sseMocksPath = path.join(respDir, manifest?.sseMocksFile || 'sse_mocks.json');
  const storageSchemaPath = path.join(analysisDir, 'client_storage_schema.json');

  const apiMocks = fs.existsSync(apiMocksPath) ? JSON.parse(fs.readFileSync(apiMocksPath, 'utf8')) : [];
  const wsMocks = fs.existsSync(wsMocksPath) ? JSON.parse(fs.readFileSync(wsMocksPath, 'utf8')) : [];
  const sseMocks = fs.existsSync(sseMocksPath) ? JSON.parse(fs.readFileSync(sseMocksPath, 'utf8')) : [];
  const clientStorage = fs.existsSync(storageSchemaPath) ? JSON.parse(fs.readFileSync(storageSchemaPath, 'utf8')) : null;

  const { ipcChannels, workerScripts } = scanWorkersAndIpc(searchRoots);

  const architectureSpec = {
    generatedAt: new Date().toISOString(),
    targetType: manifest?.targetType || 'unknown',
    isolationHeaders: manifest?.isolationHeaders || {},
    wasmSummary: {
      count: wasmModules.length,
      exports: wasmModules.flatMap(m => (m.exports || []).map(e => ({ file: m.file, name: e.name, kind: e.kind, signature: e.signature || null }))),
      usesSharedMemory: wasmModules.some(m => (m.memories || []).some(mem => mem.shared))
    },
    nativeBinaries: {
      count: binaries.length,
      items: binaries.map(b => ({ file: b.file, format: b.fallbackHeader.format, arch: b.fallbackHeader.arch, reaEngine: b.reaInspect?.engine || 'fallback' }))
    },
    workersAndIpc: {
      workerAssets: [...new Set([...(manifest?.workerAssets || []), ...workerScripts])],
      electronIpcChannels: ipcChannels
    },
    endpoints: {
      httpAndNegotiated: apiMocks.map(m => ({ method: m.method, pathname: m.pathname || m.path, varyHeaders: m.varyHeaders || {}, status: m.status })),
      websockets: wsMocks.map(w => ({ pathname: w.pathname, frameCount: (w.frames || []).length })),
      sseStreams: sseMocks.map(s => ({ pathname: s.pathname, eventCount: (s.events || []).length }))
    },
    clientStorage
  };

  fs.writeFileSync(path.join(analysisDir, 'architecture_spec.json'), JSON.stringify(architectureSpec, null, 2));
  console.log(`REA BRIDGE DONE: ${wasmModules.length} wasm, ${binaries.length} native binaries, ${ipcChannels.length} IPC channels -> ${analysisDir}`);
  return { wasmReport, binaryReport, architectureSpec };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  analyzeRea(parseArgs(process.argv)).catch(err => {
    console.error(err);
    process.exit(1);
  });
}
