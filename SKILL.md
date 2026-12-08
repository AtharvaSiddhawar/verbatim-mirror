---
name: verbatim-mirror
description: >-
  Create a strict, 100% byte-for-byte local mirror of any website (static, SSR,
  MPA), web app (SPA, PWA, auth-gated), or app package (Electron, Tauri,
  Capacitor, APK, or local bundle) with hybrid Playwright capture, offline
  API/GraphQL JSON replay, optional editable source-map/token export, 100%
  parity verification, and a vulnerability scan gated by user permission.
---

# Verbatim Mirror (v3)

Create a strict, byte-for-byte local mirror of any web or app target, verify 100% parity across HTTP, DOM, runtime assets, APIs, and visual pixels, and run a full vulnerability scan with a mandatory permission gate before fixing anything.

## Non-Negotiable Invariants

- **Zero Invention on `./frontend/`:** Never modify, beautify, or hand-code anything inside `./frontend/`. Write all editable/beautified exports strictly to `./editable/` via `--export-editable`.
- **Origin-Only Rewrites:** Rewrite **only** absolute target origin URLs to local/relative paths. Preserve `<head>`, JSON-LD, comments, `data-*`, ARIA, hidden inputs, `<noscript>`, `<template>`, and inline SVGs untouched.
- **Port 3000 Strict Isolation:** Exact `200`/`301`/`302`/`403`/`404`/`405` replay, zero invented UI routes, zero unmirrored `helmet` headers, and zero leaks to the live origin. Isolate any SQLite API and Admin Console strictly on `127.0.0.1:3001`.
- **Mandatory Permission Gate:** Always run `security_audit.mjs` after parity passes and **STOP** at `PERMISSION GATE: Do you want me to apply these security fixes now?` before modifying any file.

## Workflow

### Phase 1: Hybrid Static + Runtime Extraction (`scripts/detect_and_mirror.mjs`)

```bash
# Public or auth-gated website/SPA/PWA with runtime interception, API recording, polite crawling & editable export:
node ./scripts/detect_and_mirror.mjs \
  --target https://example.com/ \
  --frontend ./frontend \
  --responses ./backend/static_responses \
  --auth ./.mirror-auth/storageState.json \
  --delay-ms 100 \
  --user-agent "Mozilla/5.0 (compatible; VerbatimMirror/3.0)" \
  --resume \
  --export-editable

# App package or local bundle (Electron .asar / Tauri / Capacitor / APK / ZIP / directory):
node ./scripts/detect_and_mirror.mjs --target ./path/to/app_bundle --app-out ./app_mirror --responses ./backend/static_responses
```

- **Auth-Gated SPAs (`--auth`):** If `storageState.json` does not exist yet, opens a headed browser for interactive login, saves session state to `./.mirror-auth/storageState.json` (auto-added to `.gitignore`), and reuses it across static + Playwright extraction.
- **Offline API / GraphQL Capture:** Intercepts same-origin `GET`/`POST` JSON/GraphQL responses during Playwright capture and saves them to `./backend/static_responses/api_mocks.json`.
- **Polite Crawling & Resilience:** Bounded concurrency, `--delay-ms`, `--user-agent`, SHA-256 `--resume`, and `429`/`503` `Retry-After` backoff.
- **Maintainability Mode (`--export-editable` / [export_editable.mjs](./scripts/export_editable.mjs)):** Recovers source maps to `./editable/src-recovered/`, formats HTML/CSS/JS into `./editable/formatted/`, and writes `./editable/design-tokens.json` without touching `./frontend/`.

### Phase 2: Hardened Dual-Port Server (`scripts/server_template.mjs`)

```bash
node ./scripts/server_template.mjs \
  --frontend ./frontend \
  --responses ./backend/static_responses \
  --port 3000 \
  --admin-port 3001 \
  --replay-api-mocks
```

- **Port 3000 (`mirrorApp`):** Replays exact mirrored headers, `301`/`302` redirects, `403` directory blocks, `405` on `GET` form endpoints (optional `--handle-form-post` for `POST`), custom `404` HTML (including `/admin/`), and `--replay-api-mocks` for recorded JSON/GraphQL routes. Blocks double-encoded path traversal, null bytes, dotfiles, and open redirects.
- **Port 3001 (`adminApp`, `127.0.0.1` only):** Isolated SQLite API + CSP-hardened Admin Console (`X-Admin-Key` verified via SHA-256 + `crypto.timingSafeEqual`, strict CORS, rate limits, `100kb` limits, CSV formula escaping).

### Phase 3: Parity Verification & Self-Healing Loop (`scripts/verify_parity.mjs`)

```bash
node ./scripts/verify_parity.mjs --live https://example.com --local http://localhost:3000 --manifest ./backend/static_responses/manifest.json --auth ./.mirror-auth/storageState.json --out ./verify_artifacts --diff-dir ./.mirror-diffs
# App bundle verification:
node ./scripts/verify_parity.mjs --mode app --source ./path/to/app_bundle --mirror ./app_mirror --manifest ./backend/static_responses/manifest.json --out ./verify_artifacts
```

Do **not** proceed to Phase 4 until `verify_parity.mjs` exits `0` (`100%` HTTP/header, `<head>`/JSON-LD/hidden/`<body>` DOM, font/image, interactive smoke, and `<= 0.001%` `pixelmatch` parity, or `100%` app SHA-256 hash match). On any pixel mismatch, inspect `./.mirror-diffs/*_diff.png` and the logged failing selector/URL, fix the mirror, and re-run.

### Phase 4: Vulnerability Audit & Permission Gate (`scripts/security_audit.mjs`)

```bash
node ./scripts/security_audit.mjs --backend ./backend --frontend ./frontend --app-mirror ./app_mirror --responses ./backend/static_responses
```

1. Present the severity-ranked **Vulnerability Report** (`Critical / High / Medium / Low`).
2. **STOP** and ask: `PERMISSION GATE: Do you want me to apply these security fixes now?`
3. Only after user approval: apply fixes without breaking Port `3000` parity, delete synthetic SQLite test rows (`DELETE FROM sqlite_sequence;`), and re-run `verify_parity.mjs`.

## Self-Test & Cross-Agent Installation

- Self-test: `npm test` (or `node ./scripts/test_skill.mjs`)
- **Claude Code:** `~/.claude/skills/verbatim-mirror/`
- **Antigravity:** `~/.gemini/config/skills/verbatim-mirror/`
- **Codex:** `~/.codex/skills/verbatim-mirror/`
