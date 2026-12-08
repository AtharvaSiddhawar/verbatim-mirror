# verbatim-mirror

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Agents](https://img.shields.io/badge/Agents-Claude%20Code%20%7C%20Antigravity%20%7C%20Codex-brightgreen.svg)](#installation)
[![Runtime](https://img.shields.io/badge/Node.js-18%2B-339933.svg)](#installation)

A cross-agent skill for **Claude Code**, **Antigravity**, and **Codex** that creates strict, **100% byte-for-byte local mirrors** of websites, SPAs/PWAs, and app bundles—paired with an automated Playwright/`pixelmatch` parity loop and a 15-category security auditor.

---

## Core Guarantees

- **Zero Invention:** Never redesigns or hand-codes frontend HTML, CSS, JS, fonts, icons, or app resources. Rewrites only absolute origin URLs to local/relative paths.
- **Strict Port Isolation:** Port `3000` serves the exact verbatim mirror with zero invented routes or unmirrored headers; Port `3001` (`127.0.0.1` only) isolates any optional SQLite API and Admin Console.
- **Loop Until 100% Parity:** Automatically diagnoses visual, DOM, header, or asset mismatches and re-runs until 0px diff and 100% protocol parity are achieved.
- **Mandatory Security Permission Gate:** Audits the mirrored project and backend automatically, outputs a severity-ranked report, and **stops to ask for explicit approval** before modifying any file.

---

## Key Capabilities

### 1. Hybrid Static + Playwright Runtime Extractor (`detect_and_mirror.mjs`)
- **Websites & SPAs/PWAs:** Combines static crawling (`robots.txt`, `sitemap.xml`, HTML/CSS/JS) with Playwright network interception to capture lazy-loaded JS chunks, dynamic `import()`, `@font-face` subsets, `.wasm` binaries, hydration JSON, manifests, and service workers.
- **Protocol-Level Fidelity:** Records exact `200`, `301`, `302`, `403`, `404`, and `405` bodies and headers into `./backend/static_responses/manifest.json`.
- **Fast & Resumable:** Bounded concurrency (`--concurrency`), exponential backoff retries, and `--resume` mode using `ETag`, `Content-Length`, and SHA-256 disk checksums.
- **App Bundles:** Verbatim extraction + SHA-256 verification for unpacked Electron, Tauri, Capacitor, and Android directories, plus `.asar`, `.zip`, and `.apk` archives.

### 2. Hardened Dual-Port Server (`server_template.mjs`)
- **Port `3000` (Strict Mirror):** Replays exact mirrored headers, redirects, error pages, and SPA fallbacks (only when observed live). Supports `--handle-form-post` to persist `POST` submissions to SQLite on exact live endpoints while keeping `GET` returning `405`.
- **Port `3001` (Isolated Admin/API):** Bound strictly to `127.0.0.1` with fail-closed `ADMIN_KEY`, `crypto.timingSafeEqual` auth, CSV formula-injection escaping, and per-IP rate limiting.
- **Hardened by Default:** Multi-pass decoding blocks double-encoded path traversal (`/%252e%252e/...`), null bytes, dotfiles, and `//evil.com` open redirects.

### 3. Parity Verification & Visual Diff Diagnostics (`verify_parity.mjs`)
- **Web/SPA/PWA:** Verifies HTTP status/headers, `<head>`/JSON-LD/hidden/`<body>` DOM counts, fonts, images, network leaks, interactive nav/menu smoke checks, and full-page `pixelmatch` diffs across Desktop (`1440×900`) and Mobile (`390×844`).
- **Selector Pinpointing:** On any visual mismatch, saves `_live.png`, `_local.png`, and `_diff.png` to `./.mirror-diffs/` and resolves the exact failing DOM selector at the mismatched `(x, y)` coordinate.
- **App Bundles:** Verifies 100% SHA-256 hash parity and local resource references.

### 4. 15-Category Security Auditor (`security_audit.mjs`)
Scans backend, admin UI, frontend bundles, app manifests, and `npm audit` for:
- SQL Injection, Command/Code Injection, Stored & DOM XSS, CSV Formula Injection
- Path Traversal, Open Redirects, SSRF, Prototype Pollution
- High-Entropy Hardcoded Secrets (Shannon entropy `>= 3.5`), Weak Auth (`===` vs `timingSafeEqual`), Exposed Admin Binds, Permissive CORS, Missing Rate/Body Limits, Insecure Cookie Flags, and Insecure App/Electron Flags

---

## Repository Structure

```text
verbatim-mirror/
├── SKILL.md                      # Agent instructions, non-invention rules & permission gate
├── LICENSE                       # MIT License
└── scripts/
    ├── detect_and_mirror.mjs     # Hybrid static + Playwright extractor & app bundle mirror
    ├── server_template.mjs       # Hardened dual-port Express + SQLite server template
    ├── verify_parity.mjs         # Playwright + pixelmatch, selector diagnostics & SHA-256 verifier
    ├── security_audit.mjs        # 15-category vulnerability scanner + permission gate
    └── test_skill.mjs            # 9-check end-to-end self-test harness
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
  New-Item -ItemType Directory -Force -Path (Split-Path $t) | Out-Null
  Copy-Item -Recurse -Force .\verbatim-mirror $t
}
```

### macOS / Linux (Bash)
```bash
git clone [https://github.com/AtharvaSiddhawar/verbatim-mirror.git](https://github.com/AtharvaSiddhawar/verbatim-mirror.git)

# Claude Code
mkdir -p ~/.claude/skills && cp -r ./verbatim-mirror ~/.claude/skills/verbatim-mirror

# Antigravity
mkdir -p ~/.gemini/config/skills && cp -r ./verbatim-mirror ~/.gemini/config/skills/verbatim-mirror

# Codex
mkdir -p ~/.codex/skills && cp -r ./verbatim-mirror ~/.codex/skills/verbatim-mirror
```

---

## Usage

In a new **Claude Code**, **Antigravity**, or **Codex** session:

```text
Use the verbatim-mirror skill on [https://example.com/](https://example.com/)
```

Or for a local app bundle / archive:

```text
Use the verbatim-mirror skill on ./path/to/app-bundle
```

---

## Self-Test Suite

Run the built-in 9-check verification harness (syntax, hybrid runtime extraction, `--resume` mode, traversal/open-redirect defenses, 0px parity, intentional diff diagnostics, app SHA-256 parity, and 15-category security scanning):

```bash
node scripts/test_skill.mjs
```
