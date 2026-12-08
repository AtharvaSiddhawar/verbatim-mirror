---
name: verbatim-mirror
description: >-
  Create a strict, 100% byte-for-byte local mirror of any website (static, SSR,
  MPA), web app (SPA, PWA), or app package (Electron, Tauri, Capacitor, APK,
  or local bundle), verify 100% parity in an automated Playwright + pixelmatch /
  SHA-256 comparison loop, and run a full vulnerability scan with a mandatory
  user permission gate before applying security fixes.
---

# Verbatim Mirror

Create a strict, byte-for-byte local mirror of any web or app target, verify 100% parity in an automated loop, and perform a full security vulnerability audit before asking the user for permission to apply fixes.

## Strict Non-Invention Rule

- **Never** invent, redesign, or hand-code frontend HTML, CSS, JS, fonts, icons, images, or app resources.
- Extract all files verbatim into `./frontend/` (websites/SPAs/PWAs) or `./app_mirror/` (app bundles) and `./backend/static_responses/`.
- Rewrite **only** absolute origin URLs (`https://target.com`) to local/relative paths. Preserve `<head>`, JSON-LD, comments, `data-*`, ARIA, hidden inputs, `<noscript>`, `<template>`, and inline SVGs untouched.
- **Port 3000 Isolation:** Keep Port `3000` strictly identical to the live target (`x-powered-by` disabled, zero invented routes, zero unmirrored `helmet` headers). Isolate any local SQLite API and Admin Console strictly on Port `3001` (`127.0.0.1`).

## Workflow

### Phase 1: Target Detection, Probing & Verbatim Extraction

Run [detect_and_mirror.mjs](./scripts/detect_and_mirror.mjs):

```bash
# For a website, SPA, or PWA:
node ./scripts/detect_and_mirror.mjs --target https://example.com/ --frontend ./frontend --responses ./backend/static_responses

# For an app package or local bundle (Electron, Tauri, Capacitor, APK/unpacked bundle):
node ./scripts/detect_and_mirror.mjs --target ./path/to/app_bundle --app-out ./app_mirror --responses ./backend/static_responses
```

- **Web / SPA / PWA:** Crawls `robots.txt`, `sitemap.xml`, internal `<a href>`, `<form action>`, `manifest.json`/`site.webmanifest`, `sw.js`, CSS `url(...)`/`@import`, `srcset`, and JS bundles; probes `/admin/`, `/login/`, `/wp-admin/`, `/api/`, asset directories (`403`), `GET` form endpoints (`405`), trailing-slash redirects (`301`), and unknown paths (`404`). Saves exact bodies, status codes, and headers in `./backend/static_responses/manifest.json`.
- **App Bundles:** Copies every file verbatim into `./app_mirror/`, records SHA-256 checksums for every asset/binary, and extracts manifest/config metadata.

### Phase 2: Strict Dual-Port Server (Web / SPA / PWA)

Start [server_template.mjs](./scripts/server_template.mjs):

```bash
node ./scripts/server_template.mjs --frontend ./frontend --responses ./backend/static_responses --port 3000 --admin-port 3001
```

- **Port 3000 (`mirrorApp`):** Serves `./frontend/` with exact `301` trailing-slash redirects, `403` directory blocks, `405` on `GET` form endpoints, and custom `404` HTML on unmatched routes (including `/admin/`).
- **Port 3001 (`adminApp`, optional):** Starts only when forms exist (or `--with-backend` is passed). Runs SQLite form persistence and `/admin` UI strictly isolated from Port `3000`.

### Phase 3: Infinite 100% Parity Loop

Run [verify_parity.mjs](./scripts/verify_parity.mjs):

```bash
node ./scripts/verify_parity.mjs --live https://example.com --local http://localhost:3000 --manifest ./backend/static_responses/manifest.json --out ./verify_artifacts
# Or for app bundles:
node ./scripts/verify_parity.mjs --mode app --source ./path/to/app_bundle --mirror ./app_mirror --manifest ./backend/static_responses/manifest.json --out ./verify_artifacts
```

Do **not** proceed to Phase 4 until exit code is `0`:
- **Web / SPA / PWA:** 100% HTTP status/redirect/header parity, 100% `<head>`/JSON-LD/hidden-element/`<body>` DOM parity, 0 broken images, 0 console errors on `200` routes, 0 live-origin network leaks, and `0px` (or `<= 0.001%` subpixel anti-aliasing) pixel diff across `1440×900` and `390×844` (including `/admin/` `404`).
- **App Bundles:** 100% SHA-256 hash match across every asset/binary, manifest/config parity, and 0 missing local resource references.
- **Fix Loop:** On any failure, fetch the exact missing original file or fix the path rewrite/server rule and re-run `verify_parity.mjs` from the start.

### Phase 4: Automatic Vulnerability Analysis & Permission Gate

Once 100% parity is achieved, run [security_audit.mjs](./scripts/security_audit.mjs):

```bash
node ./scripts/security_audit.mjs --backend ./backend --frontend ./frontend --app-mirror ./app_mirror --responses ./backend/static_responses
```

1. Present the severity-ranked **Vulnerability Report** (`Severity | Category | Location | Risk | Proposed Fix`).
2. **MANDATORY PERMISSION GATE:** Ask explicitly:
   > *"Do you want me to apply these security fixes now?"*
   **STOP** and do not edit any mirrored or backend file until the user approves.
3. If the user approves:
   - Apply all fixes without altering Port `3000` visual/DOM/HTTP parity.
   - Delete synthetic test rows from SQLite and reset `sqlite_sequence` (`DELETE FROM sqlite_sequence;`).
   - Re-run `verify_parity.mjs` to confirm 100% parity remains intact.
4. Output a concise verification table (`Route / Artifact | Status | Parity Checks | Desktop Diff | Mobile Diff`).

## Self-Test

Validate the skill itself anytime with:

```bash
node ./scripts/test_skill.mjs
```

## Cross-Agent Installation

- **Claude Code:** Copy `verbatim-mirror/` to `~/.claude/skills/verbatim-mirror/` (or `.claude/skills/verbatim-mirror/`).
- **Antigravity:** Copy `verbatim-mirror/` to `~/.gemini/config/skills/verbatim-mirror/` (or `.agents/skills/verbatim-mirror/`).
- **Codex:** Copy `verbatim-mirror/` to `~/.codex/skills/verbatim-mirror/` (or `.agents/skills/verbatim-mirror/`).
