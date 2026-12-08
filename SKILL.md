---
name: verbatim-mirror
description: >-
  Create a strict, 100% byte-for-byte local mirror of any website (static, SSR,
  MPA), web app (SPA, PWA), or app package (Electron, Tauri, Capacitor, APK,
  or local bundle) using hybrid static + Playwright runtime interception,
  verify 100% parity in an automated Playwright + pixelmatch / SHA-256 loop, and
  run a full vulnerability scan with a mandatory user permission gate before
  applying security fixes.
---

# Verbatim Mirror

Create a strict, byte-for-byte local mirror of any web or app target, verify 100% parity across HTTP, DOM, runtime assets, and visual pixels, and run a full vulnerability scan with a mandatory permission gate before fixing anything.

## Non-Negotiable Invariants

- **Zero Invention:** Never invent, redesign, or hand-code frontend HTML, CSS, JS, fonts, icons, images, or app resources. Extract all files verbatim into `./frontend/` (or `./app_mirror/`) and `./backend/static_responses/`.
- **Origin-Only Rewrites:** Rewrite **only** absolute target origin URLs to local/relative paths. Preserve `<head>`, JSON-LD, comments, `data-*`, ARIA, hidden inputs, `<noscript>`, `<template>`, and inline SVGs untouched.
- **Port 3000 Strict Isolation:** Zero invented routes, zero unmirrored `helmet`/security headers, exact `200`/`301`/`302`/`403`/`404`/`405` status codes and bodies, and zero leaks to the live origin. Isolate any local SQLite API and Admin Console strictly on `127.0.0.1:3001`.
- **Mandatory Permission Gate:** Always run `security_audit.mjs`, present the severity-ranked report, and **STOP** to ask for explicit user approval before modifying any file.

## Workflow

### Phase 1: Hybrid Static + Runtime Extraction (`scripts/detect_and_mirror.mjs`)

```bash
# Website / SSR / MPA / SPA / PWA (with Playwright runtime chunk interception & --resume support):
node ./scripts/detect_and_mirror.mjs --target https://example.com/ --frontend ./frontend --responses ./backend/static_responses --resume

# App package or local bundle (Electron / Tauri / Capacitor / APK / ZIP / directory):
node ./scripts/detect_and_mirror.mjs --target ./path/to/app_bundle --app-out ./app_mirror --responses ./backend/static_responses
```

- Captures static routes/assets (`robots.txt`, `sitemap.xml`, `<a href>`, `<form action>`, CSS `url()`, `<picture>`/`srcset`, `manifest.json`/`site.webmanifest`, `sw.js` precache lists) with bounded concurrency, exponential backoff retries, and SHA-256 incremental resume.
- Runs Playwright response interception to capture runtime-loaded lazy JS chunks, dynamic `import()`, CSS `@font-face` subsets, `.wasm` binaries, and hydration JSON.
- Probes `/admin/`, `/login/`, `/wp-admin/`, `/api/`, asset directories (`403`), `GET` form endpoints (`405`), trailing-slash paths (`301`/`302`), and unknown paths (`404`), saving exact status codes, headers, and bodies into `./backend/static_responses/manifest.json`.
- For app bundles, copies every asset/binary verbatim into `./app_mirror/` (supporting `.asar` / `.zip` / `.apk` extraction when available) and records SHA-256 checksums for every file.

### Phase 2: Hardened Dual-Port Server (`scripts/server_template.mjs`)

```bash
node ./scripts/server_template.mjs --frontend ./frontend --responses ./backend/static_responses --port 3000 --admin-port 3001
```

- **Port 3000 (`mirrorApp`):** Replays exact mirrored headers, `301`/`302` redirects, `403` directory blocks, `405` on `GET` form endpoints (with optional `--handle-form-post` SQLite persistence on `POST`), and custom `404` HTML on unmatched routes (including `/admin/`). Blocks double-encoded path traversal, null bytes, dotfiles, and open redirects.
- **Port 3001 (`adminApp`, `127.0.0.1` only):** Isolated SQLite API + CSP-hardened Admin Console (`X-Admin-Key` verified with SHA-256 + `crypto.timingSafeEqual`, strict CORS, rate limits, `100kb` payload limits, CSV formula escaping, generic JSON error handler).

### Phase 3: Parity Verification & Self-Healing Loop (`scripts/verify_parity.mjs`)

```bash
node ./scripts/verify_parity.mjs --live https://example.com --local http://localhost:3000 --manifest ./backend/static_responses/manifest.json --out ./verify_artifacts --diff-dir ./.mirror-diffs
# App bundle verification:
node ./scripts/verify_parity.mjs --mode app --source ./path/to/app_bundle --mirror ./app_mirror --manifest ./backend/static_responses/manifest.json --out ./verify_artifacts
```

Do **not** proceed to Phase 4 until `verify_parity.mjs` exits `0`:
- Verifies 100% HTTP status/redirect/header parity, `<head>`/JSON-LD/hidden/`<body>` DOM parity, font/image parity, interactive nav/menu smoke checks, and `1440×900` + `390×844` `pixelmatch` parity (`<= 0.001%` diff).
- On any pixel mismatch, saves `_live.png`, `_local.png`, and `_diff.png` into `./.mirror-diffs/` and prints the exact failing selector/asset/network URL so missing assets or rewrite bugs can be fixed and re-verified immediately.

### Phase 4: Vulnerability Audit & Mandatory Permission Gate (`scripts/security_audit.mjs`)

```bash
node ./scripts/security_audit.mjs --backend ./backend --frontend ./frontend --app-mirror ./app_mirror --responses ./backend/static_responses
```

1. Output the severity-ranked **Vulnerability Report** (`Critical / High / Medium / Low`).
2. **STOP and ask explicitly:**
   `PERMISSION GATE: Do you want me to apply these security fixes now?`
3. Only after user approval: apply fixes without breaking Port `3000` parity, delete synthetic SQLite test rows (`DELETE FROM sqlite_sequence;`), and re-run `verify_parity.mjs` to confirm 100% parity.

## Self-Test & Cross-Agent Installation

- Self-test: `node ./scripts/test_skill.mjs`
- **Claude Code:** `~/.claude/skills/verbatim-mirror/`
- **Antigravity:** `~/.gemini/config/skills/verbatim-mirror/`
- **Codex:** `~/.codex/skills/verbatim-mirror/`
