# verbatim-mirror

A reusable, cross-agent skill for **Claude Code**, **Antigravity**, and **Codex** that creates strict, **100% byte-for-byte local mirrors** of websites, web apps (SPA/PWA), and app bundles—paired with an automated Playwright/`pixelmatch` parity loop and a built-in security auditor.

## Key Features

- **Strict Non-Invention Rule:** Never redesigns or hand-codes frontend HTML, CSS, JS, fonts, icons, or assets. Rewrites only absolute origin URLs to local/relative paths.
- **Website, SPA/PWA & App Support:**
  - **Websites & Web Apps:** Crawls routes, assets, manifests, service workers, and form endpoints, capturing exact `200`, `301`, `403`, `404`, and `405` bodies and headers.
  - **App Bundles:** Verbatim extraction of Electron, Tauri, Capacitor, AndroidManifest, and local bundles with **SHA-256 checksum verification**.
- **Dual-Port Isolation:**
  - **Port `3000`:** Strict verbatim mirror with zero invented routes or unmirrored headers.
  - **Port `3001` (`127.0.0.1` only):** Optional isolated SQLite API and Admin Console for local form persistence.
- **Automated 100% Parity Loop:** Runs headless Chrome (`playwright-core` + `pixelmatch`) across Desktop (`1440×900`) and Mobile (`390×844`) viewports, checking HTTP status/headers, `<head>`/JSON-LD/hidden DOM parity, fonts, images, network leaks, and pixel diffs until 100% match is achieved.
- **Built-In Security Audit & Permission Gate:** Automatically scans for SQLi, XSS, CSV formula injection, path traversal, open redirects, weak auth, hardcoded secrets, CORS/rate-limit gaps, and `npm audit` CVEs—then **pauses for explicit user permission** before applying any fixes.

## Repository Structure

```text
verbatim-mirror/
├── SKILL.md                      # Agent instructions, non-invention rules & permission gate
└── scripts/
    ├── detect_and_mirror.mjs     # Target detection, verbatim extraction & HTTP probing
    ├── server_template.mjs       # Dual-port Express + SQLite server template
    ├── verify_parity.mjs         # Playwright + pixelmatch & SHA-256 parity verifier
    ├── security_audit.mjs        # Automated vulnerability scanner + permission gate
    └── test_skill.mjs            # End-to-end self-test harness
```

## Installation

Clone the repository and copy it into your agent's skills directory:

### Windows (PowerShell)
```powershell
git clone [https://github.com/AtharvaSiddhawar/verbatim-mirror.git](https://github.com/AtharvaSiddhawar/verbatim-mirror.git)

$targets = @(
  "$HOME\.claude\skills\verbatim-mirror",
  "$HOME\.gemini\config\skills\verbatim-mirror",
  "$HOME\.codex\skills\verbatim-mirror"
)
foreach ($t in$targets) {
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

## Usage

In a new **Claude Code**, **Antigravity**, or **Codex** session, prompt:

> `Use the verbatim-mirror skill on https://example.com/`

Or for a local app bundle:

> `Use the verbatim-mirror skill on ./path/to/app-bundle`

## Self-Test

Verify syntax, web/app parity checks, and the vulnerability scanner locally:

```bash
node scripts/test_skill.mjs
```
