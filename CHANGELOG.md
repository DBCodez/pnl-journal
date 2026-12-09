# Changelog

All notable changes to **PnL Journal** are documented in this file.

<!--
RELEASE NOTE CONVENTION (DUAL-LAYER STANDARD):
Every `## [X.Y.Z] - YYYY-MM-DD` release section MUST contain two headings in this order:
  1. `### Friendly Summary` — 3 to 5 plain-English, trader-friendly bullets shown first in the in-app Update & What's New modal.
  2. `### Detailed Summary` — Complete technical breakdown rendered in the collapsible details pane and GitHub Release notes.
-->

## [2.4.2] - 2026-12-09

### Friendly Summary
- **Smarter Multi-Account Webull Sync & Clearer Status Feedback:** Always syncs your active trading account first (then accounts with existing history), paces `v2`/`v3` fallbacks cleanly, adds a safe 1-time retry on temporary Webull rate limits (`HTTP 429`) that respects Webull's `Retry-After` header and protects live PnL Enforcer, turns partial sync banners **amber** with the skipped account names and stale-account hints, shows **`Syncing...`** on the topbar button while in flight, and displays a clear notice whenever Webull auto-sync pauses while PnL Enforcer is open.
- **Expandable Inline Ticker Trades in Session Review:** Click any ticker row (or the new **`▸` / `▾`** toggle and **`Expand All` / `Collapse All`** button) inside **Tickers Traded** to drop open all round-trip trades on that symbol chronologically right in place — complete with a 1-click **`Fills ↓`** jump straight to each trade's raw broker executions, notes, and fee editor below.
- **Browser & Mouse Back/Forward Navigation:** Use your mouse **Back / Forward** buttons or browser arrows to move naturally across **Calendar**, **Session Review**, and **Detailed Stats** (with automatic scroll-position restoration, open-modal dismissal on Back, and unsaved session-note protection).

### Detailed Summary
- **Multi-Account Webull Sync Resilience, Pacing & Truthful Partial Sync UX (`broker_sync.py`, `journal_server.py`, `test_journal.py`):**
  - Added pure-stdlib RFC-7231 `_parse_retry_after_sec()` plumbed into `WebullSyncAdapter._http_get_signed()` `meta_out`, unified `next_wait` pacing gate (eliminating `0ms` `v2 -> v3` `404` fallback bursts and unpaced post-discovery requests without double-sleeping), sticky `confirmed_api_ver` once `v2` returns `200`, stable `(selected_id, in_db_accounts)` priority ordering in `sync_recent()`, and a capped 1-time `HTTP 429` retry (skipped when `Retry-After > 8s`, and restricted to priority Account #1 while PnL Enforcer is live).
  - Fixed truthful `succeeded_accounts`, `synced_accounts`, `skipped_accounts`, and bounded `partial_reasons` (including stale `400`/`404` Enforcer account hints), keyed `/api/sync-brokers` top-level `partial` on `partial_history` / `partial_*` statuses, added Tier-1 `adapter_partial_sync` diagnostics (keeping `429` partials out of Tier-2 `bug_buffer`), returned structured `skipped_brokers` for live-Enforcer auto-sync skips, scoped `/api/settings/preferences` cooldown clearing per toggled broker (preserving Webull cooldown while Enforcer is live), and updated `#syncBrokersBtn` (`"Syncing..."` + `aria-busy`) and `triggerBrokerSync()` auto-sync skip/error banners.
- **Session Review `Tickers Traded` Inline Expansion & Persistent Drawer State (`journal_server.py`, `test_journal.py`):**
  - Added client-side `O(T)` per-symbol chronological trade grouping (`tradesBySymbol`) in `loadDayDetail()` with zero extra API/SQLite queries, accessible `<button class="tk-exp-btn" aria-expanded aria-controls>` chevron toggles, `#dayTickersExpandAllBtn` (auto-hidden when `< 2` expandable tickers), recessed sticky-header `table.tk-sub-table` (`<= 1300px` `.tk-sub-col-hold` auto-hide), flex-column `.day-notes-card` height balancing, and per-ticker mixed-broker `fmtFeesCell()` status propagation.
  - Added one-time delegated click listeners, bounded 30-date `expandedDayTickersByDate` / `openDayFillsByDate` state caches (preserving open ticker and raw-fill drawers across Net/Gross toggles, syncs, history navigation, and armed `Delete Trade` confirmations), reduced-motion-aware `jumpToDayTradeFills()`, cross-table `.tr-note-dot` note sync, and attribute-safe `findElByAttr()` DOM lookups.
- **History API Dashboard Routing, Scroll Restoration & Strict `/api/day/*` Date Validation (`journal_server.py`, `test_journal.py`):**
  - Added `window.history.scrollRestoration = "manual"` and validated `#calendar/YYYY-MM`, `#day/YYYY-MM-DD`, and `#stats` History API state transitions (`mintNavSessionId()`, `commitNavHistory()`, `handlePopstate()`) with top-layer modal dismissal on Back, `replaceState` for `‹ Prev Session` / `Next Session ›` stepping, and popstate rollback (`revertPopstateToRendered()`) if flushing dirty session notes fails.
  - Hardened `/api/day/<date>` and `/api/day/<date>/notes` date parsing to validate real calendar dates (`2000..2100`), rejecting ISO week strings (`2026-W49-2`) and impossible dates (`2026-02-31`) with `400`.

## [2.4.1] - 2026-12-09

### Friendly Summary
- **Self-Diagnosing Webull 401/403 Auth Banners:** Stops falsely blaming `"OpenAPI signature"` when Webull returns an empty, gateway, or untagged 401 response — clearly distinguishing missing/unapproved **2FA `token.txt`**, **Webull Developer Portal IP Whitelist** blocks, **Windows system clock drift**, and **App Key / Secret** issues.
- **Instant Screenshot Context Footer (Zero Secrets Exposed):** Auth error banners now append a safe diagnostic tag (`[key ...ABCD | source ~/.pnl_enforcer/enforcer_config.json | 2FA token: missing | v2.4.1]`) so troubleshooting from a screenshot immediately shows the version, masked key tail, active config file, and 2FA cache state.
- **Live Server Clock-Skew & Dual-Config Divergence Checks:** Compares Webull's HTTP `Date` response header against your Windows clock to call out real clock drift (and drop clock warnings when your PC clock is already synced), and warns on auth failure if `~/.pnl_enforcer/enforcer_config.json` and legacy `~/enforcer_config.json` both exist with different Webull keys.
- **Copy-Paste Credential Hygiene Guard:** Automatically strips invisible zero-width, BOM, bidi, and non-breaking space paste artifacts from Webull App Keys and App Secrets while failing closed cleanly if internal spaces or non-ASCII characters are present.

### Detailed Summary
- **Paired Transport Metadata, Clock-Skew Evidence & Expanded Error Extraction (`broker_sync.py`):**
  - Added optional keyword-only `meta_out` transport sidecar on `WebullSyncAdapter._http_get_signed()` (preserving `Tuple[int, Any]`) capturing `body_shape` (`empty`, `non_json`, `json_dict`, `json_other`), `sent_access_token`, and RFC-7231 HTTP `Date` clock skew (`_measure_http_date_skew_sec()`), strictly paired per retry attempt in `_http_get_with_token_retry()`.
  - Expanded `_extract_webull_error_info()` across `error_code`, `err_code`, `errorCode`, `errCode`, `code`, `error` (and nested `error`/`detail`/`data` dicts) with non-numeric code precedence over HTTP `401`/`403` mirrors, word-bounded `_is_webull_ip_whitelist_error()` detection, tightened `"SIGNATURE"` / `"x-signature"` matching, and `extra_secrets`-redacted `_is_webull_invalid_token_401()` classification.
- **Unified Printable-ASCII Credential Sanitizer & Dual-Config Divergence Probe (`broker_sync.py`, `journal_server.py`):**
  - Added `sanitize_webull_credential()` and `is_valid_webull_credential()` (`\A[\x21-\x7e]{1,512}\Z` with strict `isinstance(..., str)` JSON type-confusion guards) applied uniformly across `_load_readonly_credentials()`, `_standalone_can_reuse_webull_sdk_token()`, `_parse_webull_token_details()`, `resolve_broker_mode()`, `resolve_webull_accounts_info()`, and `POST /api/settings/webull/save`.
  - Added strictly read-only `_probe_enforcer_webull_config_divergence()` across `~/.pnl_enforcer/enforcer_config.json` and legacy `~/enforcer_config.json` without altering `st_mtime_ns` file selection (retired keys are never resurrected).
- **Tier-1-Only Confidential `auth_diagnostics` & Browser Scrubbing (`broker_sync.py`, `journal_server.py`, `test_journal.py`):**
  - Added explicit allowlisted `_build_webull_auth_diagnostics()` recorded exclusively to local confidential `~/.pnl_journal/pnl_journal_diagnostics.jsonl` and stripped (`res.pop(...)`) in `POST /api/sync-brokers` before browser JSON serialization, while excluding `invalid_credentials_format` from Tier-2 `SanitizedBugBuffer`.

## [2.4.0] - 2026-12-08

### Friendly Summary
- **Multi-Account Sync Checkboxes & Sticky Account Picker:** Syncs all of your discovered Schwab and Webull accounts out of the box (no need to switch accounts inside PnL Enforcer first). Use the new **`Sync X/Y ▾`** checkbox menu beside the topbar Account selector or checkboxes in **Settings** to uncheck 401k/IRA accounts you don't want syncing, while remembering your active Account view across restarts.
- **Ignore Swings / Parked Tickers (`VOO`) & Sync-Proof Trade Delete:** Click **Ignore (Swing)** on any open or closed trade, click **Always Ignore `<TICKER>`**, turn on **Auto-ignore overnight / multi-day swing trades** in **Settings > General**, or **Delete Trade** (2-click confirm). Underlying fill IDs remain stored as silent dedup tombstones so hitting **Sync Now** never makes ignored or deleted trades reappear, and excluded trades stay out of Calendar P&L, Stats, and AI Coaching prompts.
- **Inline Commission & Fee Editing on Closed Trades:** Expand any closed trade in **Session Drill-Down** to edit **Comm ($)** and **Fees ($)** (allocated proportionally to the penny across multi-day exits and locked across future syncs), with 1-click **Reset Fees** to restore broker values anytime.
- **Instant AI Review Paste-Back Auto-Save & `ALL DATES` Visibility:** Pasting an external AI review (Claude, ChatGPT, Gemini) back into the **Thread Handoff** box now auto-saves immediately on paste, preserves drafts across background server restarts, and surfaces saved sub-account and date-range reviews cleanly under `ALL DATES`.

### Detailed Summary
- **Multi-Account Schwab & Webull Sync + Sticky View Filter (`broker_sync.py`, `journal_server.py`):**
  - Updated `SchwabSyncAdapter.sync_recent()` to sync all enabled discovered Schwab accounts by default (`disabled_sync_accounts: []` in `~/.pnl_journal/pnl_journal_config.json`) without writing to `enforcer_config.json`, matching `disabled_accounts` against both live canonical `SCHWAB_<3digits>` keys and cached label keys while guarding against duplicate 3-digit account suffixes.
  - Updated `WebullSyncAdapter.sync_recent()` with `disabled_accounts` filtering and pre-rekey `all_accounts_disabled` short-circuiting so disabled Webull accounts never rekey historical `WEBULL_DEFAULT` CSV fills.
  - Added `known_sync_account_keys_for_broker()` token-safety pre-checks across `/api/sync-brokers` and `/api/sync-schwab`, `discovered_accounts_cache` lifecycle clearing across mode switches/disconnects, Topbar `#syncAccountsMenuWrap` checkbox popover, Settings sync-chip checkboxes, atomic `toggle_sync_account` delta updates on `POST /api/settings/preferences`, and sticky `localStorage` (`pj_selected_account`) view persistence.
- **Sync-Proof Swing / Ticker Exclusions, Tombstones & 3-Tier Binder (`journal_db.py`, `journal_server.py`):**
  - Preserved `SCHEMA_VERSION = 2` for `.prev` rollback compatibility (`<db>.pre-v2_4.bak` verified pre-DDL backup + `_heal_overrides_on_startup()`), adding `trade_overrides`, `ignored_tickers`, `journal_meta`, and trailing `is_excluded` / `exclude_reason` columns while keeping `executions`, `exec_aliases`, and `tos_day_snapshots` untouched as dedup tombstones.
  - Implemented global 3-tier `_bind_records_3tier()` post-pass across both `OPEN` and `CLOSED` round-trips (exact `trade_id` -> exact `(account, symbol, side, entry_time_et)` -> strict unique 1:1 `±15s` + matching `entry_qty`), wall-clock-free `swing_rule` detection (`entry_date_et != close_date_et`), `GET/POST /api/swing-rules`, `POST /api/trades/<id>/override`, Day Drill-Down Open Positions & Untracked Swings drawers, and `WHERE is_excluded = 0` filtering across Calendar, Day Drill-Down, Detailed Stats, and AI Behavioral Digests (`1.00R` trailing loss benchmark, session lots, and range trades).
- **Manual Commission & Fee Overrides (`journal_db.py`, `journal_server.py`):**
  - Added `CLOSED`-only `custom_commissions` and `custom_fees` overrides (`409 trade_open` on `OPEN` trades) using column-isolated `allocate_pro_rata(..., FEE_QUANT)` (`fees_status = 'manual'`) so partial overrides preserve untouched multi-day broker regulatory fee lots and up to 4-decimal SEC/TAF precision (`step="0.0001"`), plus `reset_fees` restoration.
- **Thread Handoff AI Paste Auto-Save & Scope Widening (`journal_db.py`, `journal_server.py`):**
  - Added safe `insertFromPaste` auto-save on blank/whitespace-only or full-selection textareas (`40..100,000` chars with outgoing prompt-echo rejection), 180s server-side duplicate handoff paste dedupe, `sessionStorage` draft stashing (`pj_unsaved_ai_paste_drafts`) across stale-CSRF `403` reloads, and widened `list_ai_reviews(scope_type='range')` across `ALL`, `SCHWAB`, and `WEBULL` account filters with auto-expanding `0 for filter · N other saved` header counts.

## [2.3.0] - 2026-12-08

### Friendly Summary
- **Standalone 7-Day Shared Schwab Auto-Refresh (`Use PnL Enforcer Credentials`):** Launch PnL Journal anytime within Schwab's 7-day OAuth window — even while PnL Enforcer is closed — and silently refresh expired 30-minute tokens via Enforcer's `.lock` file (`RE-AUTH NEEDED` appears only when the 7-day login expires).
- **Clean `~/.pnl_journal/` Home Folder & Dual-Path Enforcer Link:** Automatically organizes your database, backups, config, and logs inside `~/.pnl_journal/` on first launch (with rollback-safe legacy `~/` preservation) and auto-detects PnL Enforcer across both `~/.pnl_enforcer/` and legacy `~/`.
- **Tradervue-Style Reports, Visual Charts & Cumulative P&L Curve:** Explore filter-reactive Cumulative P&L curves (`By Date` or `By Trade`) and rich SVG report charts across Time of Day, Day of Week, Ticker, Hold Duration, and Entry Price / Volume tiers in **Detailed Stats & Breakdowns**.
- **Read-Only Webull 2FA `token.txt` Sync & Hardened Wire Transport:** Supports read-only Webull 2FA session tokens (`~/.pnl_enforcer/conf/token.txt` and `~/conf/token.txt`) with automatic status diagnostics, anti-shadowing token ranking, gzip response decoding, and 1-day sync window fixes.

### Detailed Summary
- **Shared PnL Enforcer Schwab 30-Min Auto-Refresh (`broker_sync.py`, `journal_server.py`):**
  - Added dedicated schema- and structural-diff-validated shared `schwab_token.json` atomic writer coordinated via sibling `<token_path>.lock` (`1-byte msvcrt.locking` / `fcntl.flock`, `lstat`/`fstat` guard, monotonic `st_mtime_ns` advance) while keeping all other Enforcer files strictly read-only.
  - Implemented Check-Lock-Recheck OAuth refresh (`1.5s` Enforcer-first wait, legacy live-Enforcer no-`.lock` guard, in-lock re-read, crash-safe `.tmp` recovery, mid-sync `401` retry, and `RE-AUTH NEEDED` reserved strictly for 7-day `invalid_grant` expiry).
- **Dedicated `~/.pnl_journal/` Migration & Dual-Path Enforcer Link (`journal_db.py`, `broker_sync.py`, `journal_server.py`):**
  - Added two-phase rollback-safe user data migration from legacy `~/` into `~/.pnl_journal/` (`pnl_journal.db`, `backups/`, config, standalone Schwab token, and logs) with seamless `v2.2.0` port-8765 takeover and `.prev` rollback compatibility (`SCHEMA_VERSION = 2`).
  - Added dual-path PnL Enforcer discovery across `~/.pnl_enforcer/` and legacy `~/` with read-only path guards (`_assert_never_enforcer_path`) covering both locations.
- **Tradervue-Style Reports, SVG Charts & Cumulative P&L Curve (`journal_db.py`, `journal_server.py`):**
  - Added filter-reactive Cumulative Realized P&L equity curve (`By Date` and `By Trade` modes) and Tradervue-style SVG distribution charts across Detailed Stats & Breakdowns while keeping strict `default-src 'self'` CSP and zero external libraries.
- **Hardened Webull 2FA `token.txt` Discovery & `HTTPSConnection` Transport (`broker_sync.py`):**
  - Switched `WebullSyncAdapter._http_get_signed()` to stdlib `http.client.HTTPSConnection` for verbatim lowercase `x-access-token` / `signature` headers, bounded `gzip`/`deflate` decoding on 2xx and error payloads, and 1-day HTTP `417` date-window handling.
  - Added strictly read-only Webull 2FA `conf/token.txt` discovery across `~/.pnl_enforcer/` and `~/` with anti-shadowing scan-all ranking, SDK 3.1.2 3-line status diagnostics (`PENDING`/`EXPIRED`/`INVALID`), `PENDING -> NORMAL` promotion retry, and standalone App-Key isolation.

## [2.2.0] - 2026-12-08

### Friendly Summary
- **Optional Hybrid AI Coaching Review (`Settings > AI Review`, OFF by Default):** All AI drawers stay hidden with zero background calls until enabled; grades sessions and filtered date ranges against your personal **My Trading Rules** playbook.
- **Three Flexible AI Modes:** Zero-network **Thread Handoff** (1-click Copy Prompt + Paste & Save Markdown), **100% Local Loopback LLMs** (`127.0.0.1` Ollama & LM Studio with `Fetch Local Models`), or **BYOK Cloud APIs** (Gemini, Claude, OpenAI with `Fetch Available Models`).
- **Privacy-First Sanitization & `$`-Masking:** Automatically strips account numbers/suffixes, file paths, usernames, and secrets before preview, with optional **Mask Raw Dollar Amounts** (`R`-multiples & `%` ratios), per-prompt note exclusion, and preview-hash send confirmation.
- **Topbar `Quit Server` & `Launch_Journal.bat` Smart Reload:** Cleanly stop the background server from the topbar (with unsaved-draft protection and automatic tab wake-up on restart), plus automatic idle worker reload whenever local application files change.

### Detailed Summary
- **Hybrid AI Coaching Review Pass 1 — Prompt Engine, Sanitization & Persistence (`journal_db.py`, `journal_server.py`):**
  - Added strictly opt-in (`"enabled": false`) `ai_review` settings pane, `My Trading Rules` playbook (up to 8,000 chars), and `ai_reviews` SQLite table while preserving `SCHEMA_VERSION = 2` and `UPDATABLE_FILES` for clean `v2.1.1 -> v2.2.0` OTA upgrades and `.prev` rollbacks.
  - Built deterministic session & filtered-stats prompt builders (`POST /api/ai-review/prompt`) with automatic PII/account/path/secret redaction, optional `$`-masking (empirical `R`-multiples, `%` price moves, relative sizing, and note currency scrubbing), and per-prompt note exclusion.
  - Added Thread Handoff copy/paste workflow and a strict DOM-node Markdown viewer (zero `innerHTML`, zero clickable links/images) for saving, editing, and deleting coaching reviews across Session Review and Detailed Stats.
- **Hybrid AI Coaching Review Pass 2 — Local Loopback, BYOK Cloud & Live Model Discovery (`journal_server.py`):**
  - Added loopback-only (`127.0.0.1` / `localhost` with explicit port, zero redirects) Ollama and LM Studio / OpenAI-compatible inference engines with 1-click `Fetch Local Models` (`POST /api/ai-review/local-models`).
  - Added direct allowlisted-HTTPS BYOK Cloud adapters for Google Gemini, Anthropic Claude, and OpenAI (zero redirects, zero custom cloud URLs, zero automatic retries), preview-locked prompt hash confirmation, refreshed quick-pick presets, and live `Fetch Available Models` (`POST /api/ai-review/cloud-models`).
  - Added negative-only cross-provider API key prefix guards, plain-text local key storage inside `~/pnl_journal_config.json` (`0600` creation permissions, never echoed in API responses or logs), and an inline Google Gemini unpaid Free Tier privacy notice.
- **Topbar `Quit Server` & `Launch_Journal.bat` Smart Reload (`journal_server.py`):**
  - Added a 2-click armed `Quit Server` topbar button that flushes dirty session notes/rules before shutdown (with `Quit Anyway?` force fallback), marks `/api/ping` with `"closing": true` during teardown, and transitions tabs into a clean stopped state that wakes up automatically on restart.
  - Added `_BOOT_BUILD_ID` SHA-256 content fingerprinting across the three runtime Python modules so re-launching `Launch_Journal.bat` automatically reloads an idle same-version background worker when local files change while never interrupting active imports, syncs, or AI generations (`409`).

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
