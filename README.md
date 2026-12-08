# verbatim-mirror

[![CI](https://github.com/AtharvaSiddhawar/verbatim-mirror/actions/workflows/test.yml/badge.svg)](https://github.com/AtharvaSiddhawar/verbatim-mirror/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Agents](https://img.shields.io/badge/Agents-Claude%20Code%20%7C%20Antigravity%20%7C%20Codex-brightgreen.svg)](#installation)
[![Runtime](https://img.shields.io/badge/Node.js-18%2B-339933.svg)](#installation)

A cross-agent skill for **Claude Code**, **Antigravity**, and **Codex** that creates strict, **100% byte-for-byte local mirrors** of websites, SPAs/PWAs, and app bundles—paired with an automated Playwright/`pixelmatch` parity loop, an optional editable export pipeline, and a 15-category security auditor.

---

## Core Guarantees

- **Zero Invention on `./frontend/`:** Never redesigns, beautifies, or hand-codes frontend HTML, CSS, JS, fonts, icons, or app resources. Rewrites only absolute origin URLs to local/relative paths.
- **Strict Port Isolation:** Port `3000` serves the exact verbatim mirror with zero invented UI routes or unmirrored headers; Port `3001` (`127.0.0.1` only) isolates any optional SQLite API and Admin Console.
- **Loop Until 100% Parity:** Automatically diagnoses visual, DOM, header, or asset mismatches and re-runs until 0px diff and 100% protocol parity are achieved.
- **Mandatory Security Permission Gate:** Audits the mirrored project and backend automatically, outputs a severity-ranked report, and **stops to ask for explicit approval** before modifying any file.

---

## Key Capabilities

### 1. Hybrid Static + Playwright Runtime Extractor (`detect_and_mirror.mjs`)
- **Websites & SPAs/PWAs:** Combines static crawling (`robots.txt`, `sitemap.xml`, HTML/CSS/JS) with Playwright network interception to capture lazy-loaded JS chunks, dynamic `import()`, `@font-face` subsets, `.wasm` binaries, hydration JSON, manifests, and service workers.
- **Auth-Gated SPA Support (`--auth`):** Opens a headed Playwright browser for one-time manual login, saves cookies/storage to `./.mirror-auth/storageState.json` (gitignored), and reuses the session across both crawling and parity verification.
- **Offline API & GraphQL Capture:** Intercepts same-origin `GET`/`POST` JSON responses (including GraphQL queries keyed by endpoint and request-body hash) into `./backend/static_responses/api_mocks.json`.
- **Polite Crawling & WAF Resilience:** Supports `--delay-ms`, custom `--user-agent`, bounded concurrency (`--concurrency`), `--resume` checksum caching, and jittered exponential backoff honoring `429`/`503` `Retry-After` headers.
- **Protocol-Level Fidelity & App Bundles:** Records exact `200`, `301`, `302`, `403`, `404`, and `405` bodies/headers into `manifest.json`, and supports verbatim SHA-256 extraction for Electron, Tauri, Capacitor, Android, `.asar`, `.zip`, and `.apk` bundles.

### 2. Hardened Dual-Port Server (`server_template.mjs`)
- **Port `3000` (Strict Mirror):** Replays exact mirrored headers, redirects, error pages, SPA fallbacks (only when observed live), and recorded offline API responses (`--replay-api-mocks`). Supports `--handle-form-post` to persist `POST` form submissions to SQLite on exact live endpoints while keeping `GET` returning `405`.
- **Port `3001` (Isolated Admin/API):** Bound strictly to `127.0.0.1` with fail-closed `ADMIN_KEY`, `crypto.timingSafeEqual` auth, CSV formula-injection escaping, and per-IP rate limiting.
- **Hardened by Default:** Multi-pass decoding blocks double-encoded path traversal (`/%252e%252e/...`), null bytes, dotfiles, and `//evil.com` open redirects.

### 3. Maintainability Mode (`--export-editable` / `export_editable.mjs`)
Writes exclusively to `./editable/` while keeping `./frontend/` 100% byte-for-byte untouched:
- **Source-Map Recovery:** Detects `.js.map` / `.css.map` references and reconstructs original unminified source trees into `./editable/src-recovered/`.
- **Safe Beautification:** Formats copies of HTML, CSS, and JS into `./editable/formatted/` for readable editing.
- **Design Token Extraction:** Parses mirrored CSS into `./editable/design-tokens.json` (colors, font families, CSS custom properties, and breakpoints).

### 4. Parity Verification & Visual Diff Diagnostics (`verify_parity.mjs`)
- **Full-Spectrum Checks:** Verifies HTTP status/headers, `<head>`/JSON-LD/hidden/`<body>` DOM counts, fonts, images, network leaks, interactive nav/menu smoke checks, and full-page `pixelmatch` diffs across Desktop (`1440×900`) and Mobile (`390×844`).
- **Selector Pinpointing:** On any visual mismatch, saves `_live.png`, `_local.png`, and `_diff.png` to `./.mirror-diffs/` and resolves the exact failing DOM selector at the mismatched `(x, y)` coordinate.
- **App Bundles:** Verifies 100% SHA-256 hash parity and local resource references.

### 5. 15-Category Security Auditor (`security_audit.mjs`)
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
├── package.json                  # Minimal standalone test/runtime dependencies
└── scripts/
    ├── detect_and_mirror.mjs     # Hybrid static + Playwright extractor, --auth & polite crawling
    ├── export_editable.mjs       # Source-map recovery, beautification & design-token export
    ├── server_template.mjs       # Hardened dual-port Express + SQLite + API replay server
    ├── verify_parity.mjs         # Playwright + pixelmatch, selector diagnostics & SHA-256 verifier
    ├── security_audit.mjs        # 15-category vulnerability scanner + permission gate
    └── test_skill.mjs            # End-to-end self-test harness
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

With optional v3 flags (auth-gated SPA, editable export, offline API replay, polite crawling):

```text
Use the verbatim-mirror skill on [https://app.example.com/](https://app.example.com/) with --auth --replay-api-mocks --export-editable --delay-ms 250
```

Or for a local app bundle / archive:

```text
Use the verbatim-mirror skill on ./path/to/app-bundle
```

---

## Self-Test & Cross-Platform CI

Run the full self-test suite locally (verified automatically on Ubuntu, macOS, and Windows via GitHub Actions):

```bash
node scripts/test_skill.mjs
```

---

## Legal Disclaimer & Authorized Use Only

`verbatim-mirror` is intended strictly for **authorized development, local archiving, regression testing, and security auditing** on websites, web applications, and app bundles that you own or have explicit written permission to mirror and test.

- Do **not** mirror, redistribute, or publicly host copyrighted third-party websites or proprietary application bundles without authorization.
- Do **not** run automated probing or security scans against live systems without explicit permission from the system owner.
- Users are solely responsible for complying with applicable laws (including copyright law, computer misuse laws, and target Terms of Service).
