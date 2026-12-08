# Changelog

All notable changes to **PnL Journal** are documented in this file.

<!--
RELEASE NOTE CONVENTION (DUAL-LAYER STANDARD):
Every `## [X.Y.Z] - YYYY-MM-DD` release section MUST contain two headings in this order:
  1. `### Friendly Summary` — 3 to 5 plain-English, trader-friendly bullets shown first in the in-app Update & What's New modal.
  2. `### Detailed Summary` — Complete technical breakdown rendered in the collapsible details pane and GitHub Release notes.
-->

## [2.1.1] - 2026-12-07

### Friendly Summary
- **One-Key First-Run Python Setup (`Launch_Journal.bat`):** On fresh Windows PCs without Python installed, `Launch_Journal.bat` now shows the exact official Windows `winget` command for Python 3.14 and asks `[Y/N]` — pressing `Y` installs Python per-user and immediately opens PnL Journal without needing a reboot or terminal restart (pressing `N` makes zero network calls).
- **Automatic Local Python Discovery (Even Off `PATH`):** Scans standard Windows per-user and system Python 3.9+ install folders (x64, ARM64, and x86) automatically so existing Python installs work even if *"Add python.exe to PATH"* was left unchecked.
- **Unextracted `.zip` Double-Click Guard:** Detects when `Launch_Journal.bat` is double-clicked directly inside an unextracted `.zip` preview window and prompts to run **"Extract All..."** first instead of failing mid-launch.

### Detailed Summary
- **Hardened Windows Launcher (`Launch_Journal.bat`):**
  - Enforced `setlocal EnableExtensions DisableDelayedExpansion`, pre-`cd` `%~dp0` capture, `%APP_DIR%journal_server.py` extraction verification, and `PYTHON_MANAGER_AUTOMATIC_INSTALL=0` / `PYMANAGER_NO_AUTO_INSTALL=1` probe guards so Windows Python Install Manager never auto-downloads runtimes prior to consent.
  - Added descending minor-version (`3.16..3.9`) local directory discovery across `%LocalAppData%\Programs\Python\Python3<M>[-arm64|-32]`, `%LocalAppData%\Python\pythoncore-3.<M>-<64|arm64>`, and `%ProgramFiles%\Python3<M>[-arm64]` using non-interactive `<nul >nul 2>nul` version verification (skipping Microsoft Store `WindowsApps\python.exe` aliases cleanly).
  - Added upfront `where winget` / `where choice` checks, lazy non-interactive `--stop` exit handling, single-variable verbatim `winget install --id Python.Python.3.14 -e --source winget --scope user --accept-package-agreements --accept-source-agreements` consent prompt with explicit `choice.exe` fall-through protection, post-install disk re-discovery, and EOF parenthesized `:found_py` OTA self-update block.

## [2.1.0] - 2026-12-07

### Friendly Summary
- **Standalone Open-Source Launch:** PnL Journal now runs completely standalone out of the box — drag and drop Thinkorswim or Webull CSVs right away with zero broker setup or warning banners, or try the included `sample_trades.csv` demo dataset in 10 seconds.
- **Tabbed `Settings` Modal for Optional 1-Click Sync:** Connect your own Schwab Developer App (with automatic 7-day background token refresh) or Webull OpenAPI keys locally in `~/pnl_journal_config.json`, while keeping optional read-only auto-detection if you also use PnL Enforcer.
- **Seamless Database Continuity:** Automatically keeps using an existing local `~/enforcer_journal.db` in-place so zero imported trades, settled fees, or session notes are ever lost, while new installs default to `~/pnl_journal.db`.
- **Privacy-First Opt-In Auto-Updater & Safe Bug Reporting:** Update checks and daily error summaries are strictly **off by default** (`0` background calls). Verified releases check SHA-256 checksums, test-boot in a sandbox, and save `.prev` rollback backups; sanitized bug reports use a preview-locked allowlist schema while keeping detailed local AI-sweep logs (`~/pnl_journal_diagnostics.jsonl`) strictly quarantined on disk.

### Detailed Summary
- **First-Launch CSV-Only UX & Tabbed `#settingsModal` (`journal_server.py`, `broker_sync.py`):**
  - `resolve_broker_mode()` cleanly separates `csv_only`, `standalone`, and `enforcer_readonly` modes, hiding sync controls and broker alerts until credentials are configured.
  - Added `Schwab Sync`, `Webull Sync`, and `General` settings panes (structured declaratively with `data-stab`/`data-spane` attributes and unknown-key config preservation for future `beta` extensions).
  - Standalone Schwab OAuth 2.0 flow (`~/pnl_journal_schwab_token.json` with `0600` creation permissions, `id_token` JWT PII stripping, scheme-less loopback omnibox paste normalization, proactive 300s `refresh_token` rotation, and mid-sync `401` retry).
  - Standalone Webull OpenAPI HMAC-SHA256 account discovery (`GET /trading/accounts/list`), canonical `WEBULL_<8hex>` account caching, and SQLite bucket-split prevention on key disconnect.
  - Hard zero-write/zero-delete isolation (`_assert_never_enforcer_path` + `409 enforcer_app_key_collision` guard) whenever `~/enforcer_config.json` is present, plus amber partial-sync status reporting when Enforcer's shared 30-minute Schwab token expires while Enforcer is closed.
- **Opt-In Verified GitHub Release Updater (`journal_server.py`, `Launch_Journal.bat`, `.github/workflows/release.yml`):**
  - Default `"auto_check_updates": false` makes zero outbound requests; passive opt-in checks cache for 6 hours and surface a quiet `Update vX.Y.Z` topbar pill rather than an intrusive startup modal.
  - Bare HTTPS-only `OpenerDirector` allowlisted strictly to GitHub release hosts (`<= 3` HTTPS redirects, no `Authorization` headers, wall-clock read deadlines, and strict `^v?X.Y.Z$` stable semver matching that ignores `beta`/`rc` pre-releases).
  - Allowlist-driven zip reader verifies archive & per-file SHA-256 digests against `SHA256SUMS.txt`, runs `journal_server.py --self-check` in an isolated staging folder before swapping, writes transactional `.update_state.json` + `.prev` backups with automatic startup rollback, and performs seamless port-8765 takeover restart.
- **Database, Launcher & Public Hygiene (`journal_db.py`, `LICENSE`, `DISCLAIMER.md`, `README.md`):**
  - Added `resolve_default_db_path()`, dual-signature `/api/ping` upgrade handoff from `v2.0.x`, one-shot `ej_* -> pj_*` browser storage migration, parenthesized `Launch_Journal.bat` execution block, `.gitattributes`, official GNU GPLv3 `LICENSE`, `DISCLAIMER.md`, `sample_trades.csv`, and offline `What's New` changelog viewer.

## [2.0.4] - Prior Internal Foundations

### Friendly Summary
- **Exact Equities & Options Round-Trip Accounting:** Built the core fixed-point `Decimal` FIFO matching engine supporting scale-ins, partial exits, shorts, position flips, and multi-day swing attribution.
- **Thinkorswim & Webull CSV Drag-and-Drop:** Added automatic format detection, duplicate suppression across overlapping date exports, and settled commission/fee upgrades.
- **Fast Local Dark-Mode Dashboard:** Shipped the Monthly Calendar (Mon–Fri workweek & 7-day views), Session Review with intraday P&L curve and auto-saving notes, and Detailed Stats & Breakdowns.

### Detailed Summary
- Deterministic `Decimal` FIFO engine with largest-remainder pro-rata fee conservation, multi-day `lot_matches` attribution, and fail-closed quarantine for orphan closes or unsupported instruments.
- Hardened `127.0.0.1` loopback HTTP server (`SO_EXCLUSIVEADDRUSE` on Windows, `Host`/`Origin`/`X-Journal-Token` CSRF guards, strict `default-src 'self'` CSP with zero external CDNs) and windowless single-instance background launcher.
