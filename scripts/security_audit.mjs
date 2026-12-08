#!/usr/bin/env node
/**
 * Peak Automated Security & Vulnerability Scanner for verbatim-mirror.
 * Scans backend, mirrored frontend, app bundles, configs, and npm dependencies.
 * Outputs a severity-ranked Vulnerability Report and stops at the mandatory Permission Gate.
 */
import fs from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';

function parseArgs(argv) {
  const args = {
    backend: './backend',
    frontend: './frontend',
    appMirror: './app_mirror',
    responses: './backend/static_responses',
    out: './verify_artifacts/security_report.json',
    failOnFindings: false
  };
  for (let i = 2; i < argv.length; i++) {
    const k = argv[i];
    const v = argv[i + 1];
    if (k === '--backend' && v) { args.backend = v; i++; }
    else if (k === '--frontend' && v) { args.frontend = v; i++; }
    else if (k === '--app-mirror' && v) { args.appMirror = v; i++; }
    else if (k === '--responses' && v) { args.responses = v; i++; }
    else if (k === '--out' && v) { args.out = v; i++; }
    else if (k === '--fail-on-findings') { args.failOnFindings = true; }
  }
  return args;
}

function walkFiles(root, exts) {
  const out = [];
  if (!root || !fs.existsSync(root)) return out;
  const skip = new Set(['node_modules', '.git', 'data', 'shots', 'shots_v2', 'verify_artifacts', '.mirror-diffs']);
  function walk(dir) {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (skip.has(e.name)) continue;
      const p = path.join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (exts.test(e.name)) out.push(p);
    }
  }
  walk(root);
  return out;
}

function shannonEntropy(str) {
  const counts = {};
  for (const ch of str) counts[ch] = (counts[ch] || 0) + 1;
  let ent = 0;
  for (const c of Object.values(counts)) {
    const p = c / str.length;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function scanFileChecks(filePath, relPath, scope, findings) {
  const txt = fs.readFileSync(filePath, 'utf8');
  const isCode = /\.(mjs|cjs|js|ts|py)$/i.test(filePath);
  const isAdminUi = /admin/i.test(relPath) && /\.(html|js|mjs)$/i.test(filePath);
  const isServerCode = isCode && scope === 'backend' && !isAdminUi && /\b(?:express|createServer|requireAdmin|app\.listen|adminApp\.listen)\b/.test(txt);

  // 1. SQL Injection
  if (isCode) {
    const sqliRe = /\.(?:prepare|exec|query)\(\s*`[^`]*\$\{(?!where|clauses|meta\.table)[^}]+\}[^`]*`/gi;
    if (sqliRe.test(txt) || /\.(?:prepare|exec|query)\([^)]*\+\s*(?:req\.|body\.|params\.|query\.)/i.test(txt)) {
      findings.push({
        severity: 'CRITICAL',
        category: 'SQL Injection',
        location: relPath,
        risk: 'Dynamic user input interpolated into SQL query instead of parameterized bindings.',
        fix: 'Use parameterized placeholders (? or @param) for all query values.'
      });
    }
  }

  // 2. Command / Code Injection
  if (isCode) {
    if (/\b(?:eval|new\s+Function)\s*\(/.test(txt) || /\bexec(?:Sync)?\s*\(\s*`[^`]*\$\{/.test(txt) || /\bexec(?:Sync)?\s*\([^)]*(?:req\.|body\.|query\.|params\.)/.test(txt)) {
      findings.push({
        severity: 'CRITICAL',
        category: 'Command / Code Injection',
        location: relPath,
        risk: 'Dynamic code evaluation or user-controlled shell command execution detected.',
        fix: 'Remove eval()/new Function() and use execFile/spawn with static binaries and argument arrays.'
      });
    }
  }

  // 3. Stored/Reflected XSS in local/admin UI
  if (isAdminUi && /\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\(|document\.write\(/i.test(txt)) {
    findings.push({
      severity: 'HIGH',
      category: 'Stored / DOM XSS',
      location: relPath,
      risk: 'Admin/local UI renders HTML via innerHTML/document.write, risking script execution from stored form payloads.',
      fix: "Render all user-supplied fields using document.createElement() + .textContent and enforce script-src 'self' CSP."
    });
  }

  // 4. CSV Formula Injection
  if (isCode && /text\/csv/i.test(txt) && !/\^\[=?\+\\-@|\\t|\\r|\[=+\-@\]/.test(txt) && !/=+\-@/.test(txt)) {
    findings.push({
      severity: 'MEDIUM',
      category: 'CSV Formula Injection',
      location: relPath,
      risk: 'CSV export lacks formula-prefix neutralization (=, +, -, @, tab, CR).',
      fix: "Prefix cells starting with =, +, -, @, tab, or CR with a single quote (')."
    });
  }

  // 5. SSRF (user-controlled URLs passed to fetch/http/axios)
  if (isCode && /\b(?:fetch|axios(?:\.(?:get|post))?|http\.get|https\.get)\s*\(\s*(?:req\.(?:body|query|params)|`[^`]*\$\{req\.)/i.test(txt)) {
    findings.push({
      severity: 'HIGH',
      category: 'Server-Side Request Forgery (SSRF)',
      location: relPath,
      risk: 'User-controlled request parameter passed directly to outbound HTTP client.',
      fix: 'Validate target URL against an explicit host/scheme allowlist and block private/loopback IP ranges.'
    });
  }

  // 6. Prototype Pollution
  if (isCode && (
    /\bObject\.assign\s*\([^,]+,\s*req\.(?:body|query|params)\b/.test(txt) ||
    /\b(?:merge|deepMerge|extend)\s*\([^,]+,\s*req\.body\b/.test(txt) ||
    /\[(?:key|k|prop)\]\s*=\s*(?:val|value|src\[)/.test(txt) && !/__proto__|constructor|Object\.hasOwn/.test(txt)
  )) {
    findings.push({
      severity: 'HIGH',
      category: 'Prototype Pollution',
      location: relPath,
      risk: 'Unchecked object merge or dynamic property assignment from request input can pollute Object.prototype.',
      fix: 'Whitelist explicit fields or reject __proto__, constructor, and prototype keys.'
    });
  }

  // 7. Server Auth, Rate Limits, Admin Bind, CORS, Body Limits, Cookies, Open Redirect, Path Traversal
  if (isServerCode) {
    if (/x-admin-key/i.test(txt) && /ADMIN_KEY/.test(txt)) {
      if (!/timingSafeEqual/.test(txt)) {
        findings.push({
          severity: 'HIGH',
          category: 'Timing Attack / Weak Auth',
          location: relPath,
          risk: 'Admin key compared without crypto.timingSafeEqual.',
          fix: 'Hash provided and expected keys with SHA-256 and compare via crypto.timingSafeEqual.'
        });
      }
      if (/ADMIN_KEY\s*\|\|\s*['"][^'"]+['"]/.test(txt)) {
        findings.push({
          severity: 'CRITICAL',
          category: 'Hardcoded Auth Fallback',
          location: relPath,
          risk: 'Hardcoded fallback ADMIN_KEY present in server code.',
          fix: 'Remove fallback literal and fail closed at startup when ADMIN_KEY is missing or weak.'
        });
      }
    }
    if (/adminApp\.listen\([^)]*\)/.test(txt) && !/adminApp\.listen\([^,]+,\s*['"]127\.0\.0\.1['"]/.test(txt)) {
      findings.push({
        severity: 'HIGH',
        category: 'Exposed Admin Interface',
        location: relPath,
        risk: 'Admin console binds to all network interfaces instead of 127.0.0.1.',
        fix: "Pass '127.0.0.1' as the bind host to adminApp.listen(port, '127.0.0.1')."
      });
    }
    if (/cors\(\s*\{[^}]*origin\s*:\s*(?:['"]\*['"]|true)/i.test(txt)) {
      findings.push({
        severity: 'MEDIUM',
        category: 'Permissive CORS',
        location: relPath,
        risk: 'Wildcard or unrestricted CORS origin configured.',
        fix: 'Restrict CORS explicitly to http://localhost:3000.'
      });
    }
    if (/express\.json\(\s*\)/.test(txt)) {
      findings.push({
        severity: 'MEDIUM',
        category: 'Missing Body Size Limit',
        location: relPath,
        risk: 'express.json() configured without an explicit payload size limit.',
        fix: "Set express.json({ limit: '100kb' }) and handle entity.too.large with 413 JSON."
      });
    }
    if (/\/api\/admin/.test(txt) && !/rateLimit\s*\(/i.test(txt)) {
      findings.push({
        severity: 'HIGH',
        category: 'Missing Rate Limiting',
        location: relPath,
        risk: 'Admin/API endpoints lack per-IP rate limiting against brute-force attacks.',
        fix: 'Apply express-rate-limit to /api/admin/ and form submission routes.'
      });
    }
    if (/res\.cookie\s*\(/i.test(txt) && (!/httpOnly\s*:\s*true/i.test(txt) || !/sameSite/i.test(txt))) {
      findings.push({
        severity: 'MEDIUM',
        category: 'Insecure Cookie Flags',
        location: relPath,
        risk: 'Cookie set without httpOnly: true and sameSite attributes.',
        fix: "Set { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' } on cookies."
      });
    }
    if ((/req\.get\(\s*['"]host['"]\s*\)/i.test(txt) && /Location/i.test(txt) && !/127\\\.0\\\.0\\\.1|localhost/.test(txt)) ||
        /res\.redirect\s*\(\s*req\.(?:query|body|params)\./i.test(txt)) {
      findings.push({
        severity: 'HIGH',
        category: 'Open Redirect / Host Header Injection',
        location: relPath,
        risk: 'Redirect Location reflects unvalidated request host or user parameter.',
        fix: 'Allowlist Host header (localhost/127.0.0.1) and reject //, backslash, or off-origin redirects.'
      });
    }
    if (/path\.join\([^)]*\)/.test(txt) && !/startsWith\([^)]*path\.sep\)/.test(txt) && /mirror|static|FRONTEND_DIR/i.test(txt)) {
      findings.push({
        severity: 'HIGH',
        category: 'Path Traversal Risk',
        location: relPath,
        risk: 'Path resolution lacks strict path.sep boundary containment or double-decode/null-byte filtering.',
        fix: 'Reject .. segments, null bytes, and backslashes across multi-decoded paths, and verify path.sep containment.'
      });
    }
  }

  // 8. Secret & High-Entropy Token Scanning (skip untracked .env itself, scan code/bundles/configs)
  if (!/(?:^|\/)\.env(?:\.example)?$/i.test(relPath)) {
    const secretPatterns = [
      { name: 'Private Key Material', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
      { name: 'AWS Access Key', re: /\bAKIA[0-9A-Z]{16}\b/ },
      { name: 'Hardcoded API Token', re: /\b(?:sk_live_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/ },
      { name: 'JWT Token', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ }
    ];
    for (const sp of secretPatterns) {
      if (sp.re.test(txt)) {
        findings.push({
          severity: 'CRITICAL',
          category: 'Exposed Secret / Key',
          location: relPath,
          risk: `${sp.name} found inside workspace artifact.`,
          fix: 'Move credentials to untracked .env and rotate any exposed keys.'
        });
      }
    }

    // High-entropy literal assignment check (api_key/secret/token/password >= 20 chars & Shannon entropy >= 3.5)
    for (const m of txt.matchAll(/(?:api_?key|secret_?key|auth_?token|password|access_?token)\s*[:=]\s*["']([A-Za-z0-9+/=_-]{20,})["']/gi)) {
      const val = m[1];
      if (!/example|placeholder|replace-with|change-me/i.test(val) && shannonEntropy(val) >= 3.5) {
        findings.push({
          severity: 'HIGH',
          category: 'High-Entropy Hardcoded Secret',
          location: relPath,
          risk: 'High-entropy credential literal assigned directly in source/bundle.',
          fix: 'Move secret into untracked .env and load via environment variable.'
        });
        break;
      }
    }
  }

  // 9. App Manifest / Debug / Insecure Config Checks
  if (/AndroidManifest\.xml$/i.test(filePath)) {
    if (/android:debuggable\s*=\s*["']true["']/i.test(txt)) {
      findings.push({
        severity: 'HIGH',
        category: 'Insecure App Debug Flag',
        location: relPath,
        risk: 'AndroidManifest.xml has android:debuggable="true".',
        fix: 'Set android:debuggable="false" for release builds.'
      });
    }
    if (/android:usesCleartextTraffic\s*=\s*["']true["']/i.test(txt)) {
      findings.push({
        severity: 'MEDIUM',
        category: 'Cleartext App Traffic',
        location: relPath,
        risk: 'AndroidManifest.xml allows unencrypted HTTP traffic (usesCleartextTraffic="true").',
        fix: 'Disable usesCleartextTraffic and enforce HTTPS.'
      });
    }
  }
  if (isCode && scope === 'app' && (/nodeIntegration\s*:\s*true/i.test(txt) || /webSecurity\s*:\s*false/i.test(txt) || /contextIsolation\s*:\s*false/i.test(txt))) {
    findings.push({
      severity: 'HIGH',
      category: 'Insecure Electron WebPreferences',
      location: relPath,
      risk: 'Electron BrowserWindow disables contextIsolation/webSecurity or enables nodeIntegration.',
      fix: 'Enable contextIsolation: true, webSecurity: true, and disable nodeIntegration.'
    });
  }
}

function runNpmAudit(backendDir, findings) {
  const pkgPath = path.join(backendDir, 'package.json');
  const lockPath = path.join(backendDir, 'package-lock.json');
  if (!fs.existsSync(pkgPath) || !fs.existsSync(lockPath)) return;
  try {
    execSync('npm audit --json', { cwd: backendDir, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (err) {
    try {
      const parsed = JSON.parse(String(err.stdout || '{}'));
      const vulns = parsed.vulnerabilities || {};
      for (const [pkg, info] of Object.entries(vulns)) {
        const sev = String(info.severity || 'moderate').toUpperCase();
        findings.push({
          severity: sev === 'CRITICAL' || sev === 'HIGH' ? sev : 'MEDIUM',
          category: 'Dependency CVE (npm audit)',
          location: `backend/package.json (${pkg})`,
          risk: `Vulnerable dependency version (${info.range || 'installed'}).`,
          fix: 'Run npm audit fix or upgrade dependency to a patched version.'
        });
      }
    } catch {}
  }
}

function main() {
  const opts = parseArgs(process.argv);
  const findings = [];

  const backendRoot = path.resolve(opts.backend);
  const frontendRoot = path.resolve(opts.frontend);
  const appRoot = path.resolve(opts.appMirror);

  for (const f of walkFiles(backendRoot, /\.(mjs|cjs|js|ts|html|json|env)$/i)) {
    scanFileChecks(f, path.relative(process.cwd(), f).replace(/\\/g, '/'), 'backend', findings);
  }
  for (const f of walkFiles(frontendRoot, /\.(html|js|mjs|json|xml)$/i)) {
    scanFileChecks(f, path.relative(process.cwd(), f).replace(/\\/g, '/'), 'frontend', findings);
  }
  for (const f of walkFiles(appRoot, /\.(html|js|mjs|json|xml)$/i)) {
    scanFileChecks(f, path.relative(process.cwd(), f).replace(/\\/g, '/'), 'app', findings);
  }

  runNpmAudit(backendRoot, findings);

  if (fs.existsSync(path.join(backendRoot, '.env'))) {
    const candidates = [
      path.join(backendRoot, '.gitignore'),
      path.join(path.dirname(backendRoot), '.gitignore')
    ];
    let cur = path.dirname(backendRoot);
    while (cur && cur !== path.dirname(cur)) {
      if (fs.existsSync(path.join(cur, '.git'))) {
        candidates.push(path.join(cur, '.gitignore'));
        break;
      }
      cur = path.dirname(cur);
    }
    const existingGi = [...new Set(candidates)].find(p => fs.existsSync(p));
    const gi = existingGi ? fs.readFileSync(existingGi, 'utf8') : '';
    if (!/\.env/.test(gi)) {
      findings.push({
        severity: 'HIGH',
        category: 'Secret Exposure Risk',
        location: '.gitignore',
        risk: 'backend/.env exists but .gitignore does not exclude .env files.',
        fix: 'Add .env, backend/.env, *.db, and *.sqlite* to .gitignore.'
      });
    }
  }

  const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  findings.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));

  const outPath = path.resolve(opts.out);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify({ scannedAt: new Date().toISOString(), count: findings.length, findings }, null, 2));

  console.log('\n### Vulnerability Report');
  if (!findings.length) {
    console.log('No vulnerabilities detected across scanned backend, frontend, app mirror, and dependencies.');
  } else {
    console.log('| Severity | Category | Location | Risk | Proposed Fix |');
    console.log('| :--- | :--- | :--- | :--- | :--- |');
    for (const f of findings) {
      console.log(`| ${f.severity} | ${f.category} | ${f.location} | ${f.risk} | ${f.fix} |`);
    }
    console.log('\nPERMISSION GATE: Do you want me to apply these security fixes now?');
  }

  if (opts.failOnFindings && findings.length > 0) process.exit(2);
}

main();
