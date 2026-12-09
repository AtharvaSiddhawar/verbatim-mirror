# verbatim-mirror

[![CI](https://github.com/AtharvaSiddhawar/verbatim-mirror/actions/workflows/test.yml/badge.svg)](https://github.com/AtharvaSiddhawar/verbatim-mirror/actions/workflows/test.yml)
[![Version](https://img.shields.io/badge/Version-5.0.0-informational.svg)](#repository-structure)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Agents](https://img.shields.io/badge/Agents-Claude%20Code%20%7C%20Antigravity%20%7C%20Codex-brightgreen.svg)](#installation)
[![Runtime](https://img.shields.io/badge/Node.js-18%2B-339933.svg)](#installation)

A cross-agent skill for **Claude Code**, **Antigravity**, and **Codex** that creates strict, **100% byte-for-byte local mirrors** of websites, complex SPAs/PWAs, and app bundles—paired with an automated Playwright/`pixelmatch` parity loop, an REA reverse-engineering bridge, behavioral backend synthesis, a differential improvement sandbox, and a 15-category security auditor.

---

## Core Guarantees

- **Zero Invention on `./frontend/`:** Never redesigns, beautifies, or patches frontend HTML, CSS, JS, fonts, icons, or app resources. Rewrites only origin/CDN URLs to local paths (`/_ext/<hostname>/...` for mirrored third-party assets). All analysis lives in `./analysis/`, editable exports in `./editable/`, and upgraded code/backends strictly in `./improved/`.
- **Strict Port Isolation:** Port `3000` serves the exact verbatim mirror with zero invented UI routes, zero unmirrored headers, and zero external network leaks; Port `3001` (`127.0.0.1` only) isolates any optional SQLite API and Admin Console.
- **Loop Until 100% Parity:** Automatically diagnoses visual, DOM, header, or asset mismatches and re-runs until 0px diff and 100% protocol parity are achieved.
- **Mandatory Security Permission Gate:** Audits the mirrored project and backend automatically, outputs a severity-ranked report, and **stops to ask for explicit approval** before modifying any file.

---

## Key Capabilities

### 1. Hybrid Static + Playwright Runtime Extractor (`detect_and_mirror.mjs`)
- **Websites, Complex SPAs & PWAs:** Combines static crawling (`robots.txt`, `sitemap.xml`, HTML/CSS/JS) with Playwright network interception to capture lazy-loaded JS chunks, dynamic `import()`, `@font-face` subsets, `.wasm` binaries, Web Workers, Service Workers, hydration JSON, and manifests.
- **Multi-Origin CDN Mirroring (`--mirror-cdn`):** Intercepts third-party CDN assets (JS, CSS, fonts, images, `.wasm`, media), saves them verbatim under `./frontend/_ext/<hostname>/<path>`, and rewrites references so the mirror runs **100% air-gapped offline**.
- **Header-Aware Caching (RSC / HTMX / Vary):** Keys `manifest.json` and `api_mocks.json` by `(method, pathname, query, varyHeaders)` so identical URLs serving different payloads (e.g., `Accept: text/html` vs `RSC: 1` `text/x-component` or `application/json`) replay verbatim.
- **Real-Time Streams & Storage Metadata:** Records WebSocket frames (`ws_mocks.json`), Server-Sent Events (`sse_mocks.json`), and non-sensitive client storage schemas (`./analysis/client_storage_schema.json`).
- **Auth-Gated SPAs (`--auth`):** Opens a headed Playwright browser for one-time manual login, saves cookies/storage to `./.mirror-auth/storageState.json` (gitignored), and reuses the session across capture and parity verification.
- **Polite Crawling & Resilience:** Supports `--delay-ms`, custom `--user-agent`, bounded concurrency (`--concurrency`), `--resume` checksum caching, and jittered exponential backoff honoring `429`/`503` `Retry-After` headers.
- **Protocol Fidelity & App Bundles:** Records exact `200`, `206`, `301`, `302`, `403`, `404`, and `405` bodies/headers, and supports verbatim SHA-256 extraction for Electron, Tauri, Capacitor, Android, `.asar`, `.zip`, and `.apk` bundles.

### 2. Hardened Dual-Port Server (`server_template.mjs`)
- **Port `3000` (Strict Mirror):** Replays exact mirrored headers, redirects, error pages, header-negotiated responses, SPA fallbacks (only when observed live), HTTP `Range` / `206 Partial Content` media streaming, recorded API/GraphQL mocks (`--replay-api-mocks`), and WebSocket/SSE streams (`--replay-streams`).
- **Heavy Client Runtime Support (`--coop-coep`):** Preserves and replays `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, and `Cross-Origin-Resource-Policy` headers so multithreaded WebAssembly (`SharedArrayBuffer`) and WebGPU apps boot cleanly offline.
- **Port `3001` (Isolated Admin/API):** Bound strictly to `127.0.0.1` with fail-closed `ADMIN_KEY`, `crypto.timingSafeEqual` auth, CSV formula-injection escaping, per-IP rate limiting, and optional `--handle-form-post` SQLite persistence on exact live form endpoints.
- **Hardened by Default:** Multi-pass decoding blocks double-encoded path traversal (`/%252e%252e/...`), null bytes, dotfiles, and `//evil.com` open redirects.

### 3. REA Analysis Bridge (`--analyze-rea` / `rea_bridge.mjs`)
Generates deterministic offline reverse-engineering artifacts inside `./analysis/`:
- **WebAssembly (`.wasm`) Inspector:** Parses captured `.wasm` binaries in Node (Type, Import, Function, Memory, Global, and Export sections) into `./analysis/wasm_report.json`, with optional `wasm-objdump`/`wasm2wat` disassembly into `./analysis/wasm_wat/`.
- **Native Binary Handoff (`--rea-cli`):** Scans mirrored app bundles for `.exe`, `.dll`, `.node`, `.so`, and `.dylib` binaries, handing them off to `rea_cli.py inspect` when available (with a zero-dependency Node PE/ELF/Mach-O header parser fallback) into `./analysis/binary_report.json`.
- **Unified Architecture Spec:** Merges WASM exports, native binary metadata, Web Worker / Electron IPC channels, and recorded API schemas into `./analysis/architecture_spec.json`.

### 4. Behavioral Backend Synthesis (`--synthesize-backend` / `synthesize_backend.mjs`)
Replicates observable remote server behavior locally inside `./improved/backend/` using recorded offline traces:
- **Contract & Schema Inference:** Infers endpoints, JSON schemas, status transitions, validation errors, and stateful CRUD patterns from `api_mocks.json`, `ws_mocks.json`, and `sse_mocks.json` into `./analysis/api_contract.json`.
- **Iterative Local Verification (`--verify`):** Scaffolds an Express + SQLite backend in `./improved/backend/server.mjs` and replays every golden trace against it, reporting exact `expected` vs `actual` diffs and state deltas so agents can iterate locally until 100% behavioral parity is achieved.

### 5. Maintainability Mode (`--export-editable` / `export_editable.mjs`)
Writes exclusively to `./editable/` while keeping `./frontend/` 100% byte-for-byte untouched:
- **Source-Map Recovery:** Recovers original unminified source trees from `.js.map` / `.css.map` into `./editable/src-recovered/`.
- **Safe Beautification:** Formats HTML, CSS, JS, and JSON copies into `./editable/formatted/`.
- **Design Token Extraction:** Emits `./editable/design-tokens.json` (colors, fonts, CSS custom properties, and breakpoints).

### 6. Parity Verification & Differential Sandbox (`verify_parity.mjs`)
- **Full-Spectrum Checks:** Verifies HTTP status/headers, `<head>`/JSON-LD/hidden/`<body>` DOM counts, open `#shadow-root` trees, same-origin `<iframe>` documents, fonts, images, network leaks, interactive nav/menu smoke checks, and full-page `pixelmatch` diffs across Desktop (`1440×900`) and Mobile (`390×844`).
- **Selector Pinpointing:** On visual mismatch, saves `_live.png`, `_local.png`, and `_diff.png` to `./.mirror-diffs/` and resolves the exact failing DOM selector at the mismatched `(x, y)` coordinate.
- **Differential Parity Sandbox (`--diff-sandbox`):** Compares `./frontend/` (verbatim baseline) against `./improved/` (upgraded build). Use `--allow-diff-selectors "<css-selectors>"` to permit intentional edits *only* inside upgraded components while enforcing **0px diff and 0 regressions** everywhere else.
- **App Bundles:** Verifies 100% SHA-256 hash parity and local resource references.

### 7. 15-Category Security Auditor (`security_audit.mjs`)
Scans backend, admin UI, frontend bundles, app manifests, and `npm audit` for:
- SQL Injection, Command/Code Injection, Stored & DOM XSS, CSV Formula Injection
- Path Traversal, Open Redirects, SSRF, Prototype Pollution
- High-Entropy Hardcoded Secrets (Shannon entropy `>= 3.5`), Weak Auth (`===` vs `timingSafeEqual`), Exposed Admin Binds, Permissive CORS, Missing Rate/Body Limits, Insecure Cookie Flags, and Insecure App/Electron Flags

---

## Repository Structure

```text
verbatim-mirror/
├── .github/
│   └── workflows/
│       └── test.yml              # Cross-platform CI (Ubuntu, macOS, Windows)
├── SKILL.md                      # Agent instructions, non-invention rules & permission gate
├── LICENSE                       # MIT License
├── package.json                  # Standalone runtime/test manifest (v5.0.0)
└── scripts/
    ├── detect_and_mirror.mjs     # Hybrid static + Playwright extractor, --mirror-cdn, --auth & polite crawling
    ├── export_editable.mjs       # Source-map recovery, beautification & design-token export
    ├── rea_bridge.mjs            # WASM section inspector, rea_cli.py binary handoff & architecture spec
    ├── synthesize_backend.mjs    # API contract inference, Express/SQLite scaffold & --verify loop
    ├── server_template.mjs       # Hardened dual-port server (RSC/Vary, 206 Range, COOP/COEP, WS/SSE replay)
    ├── verify_parity.mjs         # Playwright + pixelmatch, Shadow DOM/iframe, --diff-sandbox & SHA-256 verifier
    ├── security_audit.mjs        # 15-category vulnerability scanner + permission gate
    └── test_skill.mjs            # End-to-end self-test & complex-app benchmark harness
```

---

## Installation

### Windows (PowerShell)
```powershell
git clone [https://github.com/AtharvaSiddhawar/verbatim-mirror.git](https://github.com/AtharvaSiddhawar/verbatim-mirror.git)

$targets = @(
  "$HOME\.claude\skills\verbatim-mirror",
  "$HOME\.gemini\config\skills\verbatim-mirror",
  "$HOME\.codex\skills\verbatim-mirror"
)
foreach ($t in $targets) {
  New-Item -ItemType Directory -Force -Path $t | Out-Null
  Copy-Item -Recurse -Force ".\verbatim-mirror\*" $t
}
```

### macOS / Linux (Bash)
```bash
git clone [https://github.com/AtharvaSiddhawar/verbatim-mirror.git](https://github.com/AtharvaSiddhawar/verbatim-mirror.git)

# Claude Code
mkdir -p ~/.claude/skills/verbatim-mirror && cp -r ./verbatim-mirror/. ~/.claude/skills/verbatim-mirror/

# Antigravity
mkdir -p ~/.gemini/config/skills/verbatim-mirror && cp -r ./verbatim-mirror/. ~/.gemini/config/skills/verbatim-mirror/

# Codex
mkdir -p ~/.codex/skills/verbatim-mirror && cp -r ./verbatim-mirror/. ~/.codex/skills/verbatim-mirror/
```

---

## Usage

In a new **Claude Code**, **Antigravity**, or **Codex** session:

```text
Use the verbatim-mirror skill on [https://example.com/](https://example.com/)
```

Complex SPA / WASM web app with CDN mirroring, offline streams, REA analysis, and local backend synthesis:

```text
Use the verbatim-mirror skill on [https://app.example.com/](https://app.example.com/) with --auth --mirror-cdn --coop-coep --replay-api-mocks --replay-streams --analyze-rea --synthesize-backend --export-editable
```

Verify an upgraded build in `./improved/` against the verbatim `./frontend/` baseline:

```text
Run verify_parity.mjs with --diff-sandbox --allow-diff-selectors "#toolbar, .canvas-controls"
```

Or mirror and analyze a local app bundle / archive:

```text
Use the verbatim-mirror skill on ./path/to/app-bundle with --analyze-rea --rea-cli "$HOME/.gemini/config/skills/reverse-engineer-anything/rea_cli.py"
```

---

## Self-Test & Cross-Platform CI

Run the full self-test and complex-app benchmark suite locally (verified automatically on Ubuntu, macOS, and Windows via GitHub Actions):

```bash
node scripts/test_skill.mjs
```

---

## Legal Disclaimer & Authorized Use Only

`verbatim-mirror` is intended strictly for **authorized development, local archiving, regression testing, reverse-engineering research, and security auditing** on websites, web applications, and app bundles that you own or have explicit written permission to mirror and test.

- Do **not** mirror, redistribute, or publicly host copyrighted third-party websites or proprietary application bundles without authorization.
- Do **not** run automated probing, brute-forcing, DRM/entitlement bypass, or security scans against live systems without explicit permission from the system owner.
- Behavioral backend synthesis operates strictly offline against authorized recorded traces. Users are solely responsible for complying with applicable laws (including copyright law, computer misuse laws, and target Terms of Service).
