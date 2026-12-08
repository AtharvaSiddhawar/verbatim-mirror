#!/usr/bin/env node
/**
 * Maintainability Mode Exporter (--export-editable) for verbatim-mirror.
 * Writes strictly to ./editable/ without modifying ./frontend/:
 *   1. Source-Map Recovery -> ./editable/src-recovered/
 *   2. Safe Formatting (Prettier if installed, else zero-dep formatter) -> ./editable/formatted/
 *   3. Design Token Extraction -> ./editable/design-tokens.json
 */
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);

function resolveOptionalPkg(name) {
  const skillRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const candidates = [process.cwd(), skillRoot, path.resolve(process.cwd(), 'backend')];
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
    frontend: './frontend',
    out: './editable',
    origin: ''
  };
  for (let i = 2; i < argv.length; i++) {
    const k = argv[i];
    const v = argv[i + 1];
    if (k === '--frontend' && v) { args.frontend = v; i++; }
    else if (k === '--out' && v) { args.out = v; i++; }
    else if (k === '--origin' && v) { args.origin = v.replace(/\/+$/, ''); i++; }
  }
  return args;
}

function walkDir(root) {
  const out = [];
  if (!fs.existsSync(root)) return out;
  function walk(dir) {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.isFile()) out.push(full);
    }
  }
  walk(root);
  return out;
}

function safeWrite(dest, content) {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, content, 'utf8');
}

function sanitizeSourcePath(rawSource) {
  let s = String(rawSource || 'unknown.js')
    .replace(/^[a-z]+:\/\/[^/]*/i, '')
    .replace(/^webpack:\/\/[^/]*\/?/i, '')
    .replace(/^\.\//, '')
    .replace(/\\/g, '/');
  const parts = s.split('/').filter(p => p && p !== '.' && p !== '..');
  return parts.length ? parts.join('/') : 'recovered.txt';
}

function formatCssFallback(css) {
  return css
    .replace(/\s*{\s*/g, ' {\n  ')
    .replace(/;\s*/g, ';\n  ')
    .replace(/\s*}\s*/g, '\n}\n\n')
    .replace(/\n  \n}/g, '\n}')
    .replace(/\n{3,}/g, '\n\n')
    .trim() + '\n';
}

function formatJsFallback(js) {
  // Lightweight readable indentation formatter preserving string/template literals
  let out = '';
  let indent = 0;
  let inStr = null;
  let esc = false;
  for (let i = 0; i < js.length; i++) {
    const ch = js[i];
    if (inStr) {
      out += ch;
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === inStr) inStr = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      inStr = ch;
      out += ch;
    } else if (ch === '{') {
      indent++;
      out += ' {\n' + '  '.repeat(indent);
    } else if (ch === '}') {
      indent = Math.max(0, indent - 1);
      out = out.replace(/[ \t]+$/, '') + '\n' + '  '.repeat(indent) + '}\n' + '  '.repeat(indent);
    } else if (ch === ';') {
      out += ';\n' + '  '.repeat(indent);
    } else {
      out += ch;
    }
  }
  return out.replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim() + '\n';
}

function formatHtmlFallback(html) {
  const voidTags = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
  const tokens = html.replace(/>\s*</g, '>\n<').split('\n');
  let indent = 0;
  const lines = [];
  for (let raw of tokens) {
    const line = raw.trim();
    if (!line) continue;
    const isClosing = /^<\/([a-z0-9-]+)/i.test(line);
    if (isClosing) indent = Math.max(0, indent - 1);
    lines.push('  '.repeat(indent) + line);
    const openMatch = line.match(/^<([a-z0-9-]+)(?:\s|>|$)/i);
    if (openMatch && !isClosing && !line.endsWith('/>') && !line.includes(`</${openMatch[1]}>`) && !voidTags.has(openMatch[1].toLowerCase())) {
      indent++;
    }
  }
  return lines.join('\n') + '\n';
}

async function formatContent(filePath, content, prettier) {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.json' || ext === '.webmanifest') {
    try {
      return JSON.stringify(JSON.parse(content), null, 2) + '\n';
    } catch {
      return content;
    }
  }
  if (prettier?.format) {
    const parserMap = { '.html': 'html', '.css': 'css', '.js': 'babel', '.mjs': 'babel', '.cjs': 'babel' };
    if (parserMap[ext]) {
      try {
        return await prettier.format(content, { parser: parserMap[ext] });
      } catch {}
    }
  }
  if (ext === '.css') return formatCssFallback(content);
  if (ext === '.html' || ext === '.htm') return formatHtmlFallback(content);
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs') return formatJsFallback(content);
  return content;
}

function extractDesignTokens(cssTexts) {
  const colors = new Set();
  const fonts = new Set();
  const cssVariables = {};
  const breakpoints = new Set();

  for (const css of cssTexts) {
    for (const m of css.matchAll(/#[0-9a-fA-F]{3,8}\b|rgba?\([^)]+\)|hsla?\([^)]+\)/gi)) {
      colors.add(m[0].trim());
    }
    for (const m of css.matchAll(/font-family\s*:\s*([^;}{]+)/gi)) {
      fonts.add(m[1].trim());
    }
    for (const m of css.matchAll(/(--[a-zA-Z0-9_-]+)\s*:\s*([^;}{]+)/g)) {
      cssVariables[m[1]] = m[2].trim();
    }
    for (const m of css.matchAll(/@media\s*([^{]+)\{/gi)) {
      breakpoints.add(m[1].trim());
    }
  }

  return {
    colors: [...colors].sort(),
    fontFamilies: [...fonts].sort(),
    cssVariables,
    breakpoints: [...breakpoints].sort()
  };
}

export async function exportEditable({ frontendDir, outDir, origin = '' }) {
  const srcRoot = path.resolve(frontendDir);
  const editableRoot = path.resolve(outDir);
  const formattedRoot = path.join(editableRoot, 'formatted');
  const recoveredRoot = path.join(editableRoot, 'src-recovered');
  fs.mkdirSync(formattedRoot, { recursive: true });
  fs.mkdirSync(recoveredRoot, { recursive: true });

  const prettier = resolveOptionalPkg('prettier');
  const allFiles = walkDir(srcRoot);
  const cssTexts = [];
  let recoveredCount = 0;
  let formattedCount = 0;

  for (const fullPath of allFiles) {
    const rel = path.relative(srcRoot, fullPath).replace(/\\/g, '/');
    const ext = path.extname(fullPath).toLowerCase();

    if (/\.(html?|css|js|mjs|cjs|json|webmanifest|svg)$/i.test(ext)) {
      const text = fs.readFileSync(fullPath, 'utf8');

      // 1. Formatted copy in ./editable/formatted/
      if (/\.(html?|css|js|mjs|cjs|json|webmanifest)$/i.test(ext)) {
        const formatted = await formatContent(fullPath, text, prettier);
        safeWrite(path.join(formattedRoot, rel), formatted);
        formattedCount++;
      }

      // 2. Design token CSS collection
      if (ext === '.css') cssTexts.push(text);
      else if (ext === '.html' || ext === '.htm') {
        for (const m of text.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/gi)) {
          cssTexts.push(m[1]);
        }
      }

      // 3. Source-map recovery
      if (ext === '.js' || ext === '.mjs' || ext === '.cjs' || ext === '.css') {
        const mapMatch = text.match(/(?:\/\/|\/\*)[#@]\s*sourceMappingURL=([^\s*]+)(?:\s*\*\/)?/i);
        if (mapMatch) {
          const mapRef = mapMatch[1].trim();
          let mapJson = null;
          try {
            if (mapRef.startsWith('data:')) {
              const b64 = mapRef.split(',')[1] || '';
              mapJson = JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
            } else {
              const localMapPath = mapRef.startsWith('/')
                ? path.join(srcRoot, mapRef.slice(1))
                : path.resolve(path.dirname(fullPath), mapRef);
              if (localMapPath.startsWith(srcRoot + path.sep) && fs.existsSync(localMapPath)) {
                mapJson = JSON.parse(fs.readFileSync(localMapPath, 'utf8'));
              } else if (origin) {
                const remoteUrl = new URL(mapRef, origin + '/' + rel).href;
                if (remoteUrl.startsWith(origin + '/')) {
                  const res = await fetch(remoteUrl);
                  if (res.ok) mapJson = await res.json();
                }
              }
            }
          } catch {}

          if (mapJson && Array.isArray(mapJson.sources) && Array.isArray(mapJson.sourcesContent)) {
            for (let i = 0; i < mapJson.sources.length; i++) {
              const srcContent = mapJson.sourcesContent[i];
              if (typeof srcContent !== 'string') continue;
              const safeRel = sanitizeSourcePath(mapJson.sources[i]);
              const dest = path.resolve(recoveredRoot, safeRel);
              if (dest.startsWith(recoveredRoot + path.sep)) {
                safeWrite(dest, srcContent);
                recoveredCount++;
              }
            }
          }
        }
      }
    }
  }

  const tokens = extractDesignTokens(cssTexts);
  safeWrite(path.join(editableRoot, 'design-tokens.json'), JSON.stringify(tokens, null, 2) + '\n');

  const summary = { formattedCount, recoveredCount, tokens };
  console.log(`EDITABLE EXPORT DONE: ${formattedCount} formatted files, ${recoveredCount} source-map files recovered, ${tokens.colors.length} colors / ${Object.keys(tokens.cssVariables).length} CSS vars extracted -> ${editableRoot}`);
  return summary;
}

const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirectRun) {
  const opts = parseArgs(process.argv);
  exportEditable({ frontendDir: opts.frontend, outDir: opts.out, origin: opts.origin }).catch(err => {
    console.error(err);
    process.exit(1);
  });
}
