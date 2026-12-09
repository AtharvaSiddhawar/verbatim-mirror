---
name: verbatim-mirror
description: >-
  Create a strict, 100% byte-for-byte local mirror of any website (static, SSR,
  MPA), enterprise web app (SPA, PWA, auth-gated, RSC/Vary, COOP/COEP, WASM,
  WebSockets/SSE, multi-origin CDNs, Shadow DOM/iframes/Workers), or app package
  (Electron, Tauri, Capacitor, APK, or local bundle) with offline replay, REA
  binary/WASM analysis, behavioral backend synthesis, differential sandbox
  verification, editable source-map/token export, and a permission-gated
  security scan.
---

# Verbatim Mirror (v5 — REA Bridge, Behavioral Backend & Improvement Sandbox)

Create a strict, byte-for-byte local mirror of any web or app target, analyze WASM/native binaries offline via the REA bridge, synthesize and verify local behavioral backends in `./improved/backend/`, validate UI upgrades safely in a differential parity sandbox, and run a full vulnerability scan with a mandatory permission gate before fixing anything.

## Non-Negotiable Invariants

- **Zero Invention on `./frontend/`:** Never modify, beautify, or patch anything inside `./frontend/`. Write analysis outputs strictly to `./analysis/`, editable exports strictly to `./editable/`, and upgraded frontend/backend artifacts strictly to `./improved/`.
- **Origin & CDN Rewrites Only:** Rewrite **only** absolute origin URLs to local/relative paths (`ws://`/`wss://` included) and mirrored third-party CDN URLs to `/_ext/<hostname>/...`. Preserve `<head>`, JSON-LD, comments, `data-*`, ARIA, hidden inputs, `<noscript>`, `<template>`, and inline SVGs untouched.
- **Port 3000 Strict Isolation:** Exact `200`/`206`/`301`/`302`/`403`/`404`/`405` replay, zero invented UI routes, zero unmirrored `helmet` headers, and zero external network leaks offline. Isolate any SQLite API and Admin Console strictly on `127.0.0.1:3001`.
- **Authorized / Offline Synthesis Only:** Behavioral backend replication operates strictly on locally recorded traces (`api_mocks.json`, `ws_mocks.json`, `sse_mocks.json`) and authorized test fixtures—never perform active brute-forcing, unauthorized probing, or DRM/entitlement bypass against live servers.
- **Mandatory Permission Gate:** Always run `security_audit.mjs` after parity passes and **STOP** at `PERMISSION GATE: Do you want me to apply these security fixes now?` before modifying any file.

## Workflow

### Phase 1: Hybrid Static + Runtime Extraction & Analysis (`scripts/detect_and_mirror.mjs`)

```bash
# Public or enterprise auth-gated SPA with CDN mirroring, COOP/COEP, REA analysis & backend synthesis:
node ./scripts/detect_and_mirror.mjs \
  --target https://example.com/ \
  --frontend ./frontend \
  --responses ./backend/static_responses \
  --analysis ./analysis \
  --mirror-cdn \
  --cdn-allowlist cdn.example.com,fonts.gstatic.com \
  --coop-coep \
  --auth ./.mirror-auth/storageState.json \
  --delay-ms 100 \
  --user-agent "Mozilla/5.0 (compatible; VerbatimMirror/5.0)" \
  --resume \
  --analyze-rea \
  --rea-cli ~/.gemini/config/skills/reverse-engineer-anything/scripts/rea_cli.py \
  --synthesize-backend \
  --export-editable

# App package or local bundle (Electron .asar / Tauri / Capacitor / APK / ZIP / directory):
node ./scripts/detect_and_mirror.mjs --target ./path/to/app_bundle --app-out ./app_mirror --responses ./backend/static_responses --analyze-rea
```

- **Heavy Client Runtimes (`--coop-coep`):** Preserves live `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, and `Cross-Origin-Resource-Policy` headers (or enables them with `--coop-coep` for multithreaded `.wasm` / `SharedArrayBuffer` / WebGPU apps) and writes safe `localStorage`/`sessionStorage`/`IndexedDB` key metadata (redacting tokens) to `./analysis/client_storage_schema.json`.
- **Multi-Origin CDN Mirroring (`--mirror-cdn`, `--cdn-allowlist`):** Captures third-party JS/CSS/fonts/images/`.wasm`/media verbatim into `./frontend/_ext/<hostname>/...` and rewrites HTML/CSS/JS references for air-gapped offline execution.
- **Header-Aware RSC, Real-Time Streams & Workers:** Keys `api_mocks.json` and routes by `(method, pathname, query, varyHeaders)` (`rsc`, `next-router-state-tree`, `hx-request`, `accept`), records sequential payloads/statuses for stateful synthesis, and captures WebSocket (`ws_mocks.json`), SSE (`sse_mocks.json`), and Web Worker/`importScripts()` assets.
- **REA Analysis Bridge (`--analyze-rea`, `--rea-cli` / [rea_bridge.mjs](./scripts/rea_bridge.mjs)):** Parses `.wasm` exports/types/imports/memory into `./analysis/wasm_report.json` (plus optional `wasm2wat`/`wasm-objdump`), analyzes `.exe`/`.dll`/`.node`/`.so`/`.dylib` binaries via `rea_cli.py inspect` (with zero-dependency Node PE/ELF/Mach-O fallback) into `./analysis/binary_report.json`, and merges IPC/Workers/APIs into `./analysis/architecture_spec.json`.

### Phase 2: Hardened Dual-Port Mirror & Behavioral Backend Synthesis

```bash
# Port 3000 strict verbatim mirror (+ optional Port 3001 isolated SQLite Admin Console):
node ./scripts/server_template.mjs \
  --frontend ./frontend \
  --responses ./backend/static_responses \
  --port 3000 \
  --admin-port 3001 \
  --replay-api-mocks \
  --replay-streams \
  --coop-coep

# Local behavioral backend synthesis & golden-trace trial-and-error verification ([synthesize_backend.mjs](./scripts/synthesize_backend.mjs)):
node ./scripts/synthesize_backend.mjs --responses ./backend/static_responses --analysis ./analysis --out ./improved/backend
node ./scripts/synthesize_backend.mjs --verify --analysis ./analysis --out ./improved/backend
```

- **Backend Synthesis Trial-and-Error Loop:**
  1. Run `synthesize_backend.mjs` to infer CRUD/validation contracts (`./analysis/api_contract.json`) and scaffold Express + SQLite in `./improved/backend/server.mjs`.
  2. Run `node ./scripts/synthesize_backend.mjs --verify`.
  3. Inspect each reported `(expected vs actual, fieldPath, stateDelta)` mismatch, patch `./improved/backend/server.mjs`, and loop until **100% of golden traces and stateful transitions pass**.

### Phase 3: Parity & Differential Improvement Sandbox (`scripts/verify_parity.mjs`)

```bash
# Strict live vs Port 3000 mirror parity:
node ./scripts/verify_parity.mjs --live https://example.com --local http://localhost:3000 --manifest ./backend/static_responses/manifest.json --auth ./.mirror-auth/storageState.json --out ./verify_artifacts --diff-dir ./.mirror-diffs

# Differential improvement sandbox (./frontend baseline vs ./improved build, allowing edits only in targeted selectors):
node ./scripts/verify_parity.mjs --diff-sandbox --baseline ./frontend --improved ./improved --allow-diff-selectors ".upgraded-banner" --out ./verify_artifacts --diff-dir ./.mirror-diffs

# App bundle SHA-256 verification:
node ./scripts/verify_parity.mjs --mode app --source ./path/to/app_bundle --mirror ./app_mirror --manifest ./backend/static_responses/manifest.json --out ./verify_artifacts
```

Do **not** proceed to Phase 4 until `verify_parity.mjs` exits `0` (`100%` HTTP/COOP/COEP/header, `<head>`/JSON-LD/hidden/recursive `#shadow-root`/same-origin `<iframe>` DOM, font/image, interactive smoke, zero live/CDN leak, and `<= 0.001%` `pixelmatch` parity, or `100%` app SHA-256 hash match). On any mismatch, inspect `./.mirror-diffs/*_diff.png` and logged failing selector/URL, fix the mirror, and re-run.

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
