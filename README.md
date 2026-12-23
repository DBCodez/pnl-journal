# PnL Journal

**Local-first, zero-dependency Python 3 trading journal for equities & options.**

Import Thinkorswim Account Statements and Webull Order Records via drag-and-drop, match complex scale-ins and partial exits with a deterministic `Decimal` FIFO engine, review intraday P&L curves and session notes, and explore Tradervue-grade performance breakdowns — running 100% locally on `127.0.0.1` using **only the Python 3.9+ Standard Library** (`0` `pip` packages, `0` cloud accounts, `0` external CDNs or telemetry).

> **Repository:** [github.com/DBCodez/pnl-journal](https://github.com/DBCodez/pnl-journal) · **License:** [GNU GPLv3](LICENSE) · **Important:** Read [DISCLAIMER.md](DISCLAIMER.md) before using (for personal review only; not financial or tax/1099-B advice).

---

## Screenshots

### Monthly P&L Calendar (Workweek & 7-Day Modes)
![PnL Journal — Monthly Calendar View](docs/screenshots/calendar.png)

### Session Review & Intraday Cumulative P&L Drill-Down
![PnL Journal — Session Review & Raw Fill Breakdown](docs/screenshots/session-review.png)

### Detailed Performance Statistics & Breakdowns
![PnL Journal — Detailed Stats & Time/Ticker Breakdowns](docs/screenshots/detailed-stats.png)

---

## 10-Second Quick Start (Try the Included Sample Dataset)

**Requirements:** Python **3.9+** (standard installation — no `virtualenv` or `pip install` needed).

### Demo Mode (Sandboxed Temporary Database)
Run PnL Journal against an isolated `demo.db` file so you can test-drive [`sample_trades.csv`](sample_trades.csv) without mixing demo trades into your personal journal:

```bash
python journal_server.py --db demo.db
```

1. Your browser opens `http://127.0.0.1:8765/` automatically.
2. Click **Import CSV / Folder**, drop [`sample_trades.csv`](sample_trades.csv) into the upload zone, and click **Import Now**.
3. Click any green/red calendar day to inspect intraday P&L curves, expandable execution legs, and session notes, or switch to **Detailed Stats & Breakdowns**.
4. Press `Ctrl+C` in the terminal (or run `python journal_server.py --db demo.db --stop`) and delete `demo.db*` when finished.

### Everyday Personal Use
- **Windows (Silent Background Launcher):** Double-click **`Launch_Journal.bat`**. It automatically locates Python 3.9+ (even if not on `PATH`, or offers a transparent `[Y/N]` official Windows `winget` per-user Python 3.14 install on fresh PCs), starts a windowless background server on `http://127.0.0.1:8765/` backed by `~/.pnl_journal/pnl_journal.db`, and opens your browser.
  - **Smart Reload:** Re-running `Launch_Journal.bat` after updating local code automatically reloads an idle background worker onto the latest files without interrupting active imports, broker syncs, or AI review generations.
  - **Stopping the Server:** Click the 2-click **Quit Server** button in the topbar (which flushes unsaved session notes/rules first and lets your open tab wake up automatically on restart), or run `Launch_Journal.bat --stop` / `python journal_server.py --stop` from a terminal.
- **macOS / Linux / Windows CLI:**
  ```bash
  python3 journal_server.py
  ```

---

## Core Features

- **Zero-Friction CSV Importer (Thinkorswim & Webull):**
  - Auto-detects **Thinkorswim Account Statement** `.csv` exports (Equities, Single Options, Multi-Leg Verticals/Spreads, and `RAD` option expirations) and **Webull Order Records** `.csv` exports (Equities + OCC Options).
  - Idempotent across overlapping date ranges: skips exact duplicates, reconciles collapsed "By-Order" exports against individual sub-fills, upgrades provisional fills once settled `Cash Balance` commissions/regulatory fees appear, and preserves attached trade notes across rebuilds.
- **Deterministic `Decimal` FIFO Round-Trip Engine:**
  - Exact fixed-point `Decimal` accounting across scale-ins, partial scale-outs, short sales, across-zero position flips, and multi-day holds (`lot_matches` attributes realized P&L to the exact closing session on the calendar).
  - Largest-remainder pro-rata commission and regulatory fee allocation conserves every cent without floating-point drift.
- **Crisp Dark-Mode Session Review & Tradervue-Grade Analytics:**
  - **Calendar View:** Mon–Fri workweek toggle (with automatic weekend trade indicator), weekly P&L totals, sticky multi-account view switcher, and session-note badges.
  - **Session Drill-Down:** Intraday cumulative realized P&L SVG curve, per-ticker session table, expandable round-trip trade rows showing every underlying fill, inline commission/fee editing on closed trades, sync-proof **Ignore (Swing)** / **Always Ignore `<TICKER>`** / 2-click **Delete Trade** tombstones (with separate Open Positions and Untracked Swings drawers), plus auto-saving daily session notes, tags, and mood/discipline tracking.
  - **Detailed Stats & Breakdowns:** Filter-reactive Cumulative Realized P&L curve (`By Date` or `By Trade`), Net vs. Gross P&L toggle, configurable scratch tolerance, Profit Factor, Win/Loss/Scratch rates, hold durations, chronological win/loss streaks, SQN, Kelly %, K-Ratio, one-tailed Student-t *Probability of Random Chance*, and Tradervue-style visual report charts across **Time of Day** (session buckets or 15-min bars), **Day of Week**, **Ticker**, **Hold Duration**, and **Entry Price / Volume Tiers**.
- **Optional Read-Only Broker Sync (`Settings` Modal & Topbar `Sync X/Y ▾`):**
  - Works 100% offline in CSV-only mode out of the box with zero token prompts.
  - Multi-account sync checkboxes in both the topbar **`Sync X/Y ▾`** menu and **Settings** let you choose which discovered Schwab and Webull accounts sync (all enabled by default; uncheck 401k/IRA accounts anytime).
  - Optional **PnL Enforcer Link (`Use PnL Enforcer Credentials`):** when local `~/.pnl_enforcer/enforcer_config.json` (or legacy `~/enforcer_config.json`) is detected, PnL Journal reads Enforcer's config and Webull `token.txt` strictly read-only, syncs all enabled accounts without switching Enforcer's active account, and silently refreshes expired 30-minute shared `schwab_token.json` sessions via Enforcer's sibling `.lock` file anytime within Schwab's 7-day OAuth window — with every other Enforcer file hard-blocked from writes.
  - Optional **Schwab Sync** tab: connect your own standalone Schwab Individual Developer App Key & Secret via 2-step loopback OAuth 2.0 (saved locally to `~/.pnl_journal/pnl_journal_schwab_token.json` with automatic 7-day access-token refresh).
  - Optional **Webull Sync** tab: connect your Webull OpenAPI App Key & Secret with pure-stdlib HMAC-SHA256 account discovery (saved locally to `~/.pnl_journal/pnl_journal_config.json`), plus read-only Webull 2FA `conf/token.txt` support when linked to PnL Enforcer. **1m execution charts** require both the `Market Data` key permission and free `Nasdaq Basic Non-Display` authorization — see [Webull OpenAPI Setup](#webull-openapi-setup-trade-sync--1m-execution-charts) below.
- **Optional Hybrid AI Coaching Review (`Settings > AI Review`, Strictly OFF by Default):**
  - Disabled out of the box (`0` background calls; all AI buttons and drawers remain hidden across Session Review and Detailed Stats until explicitly enabled).
  - Define your personal **My Trading Rules** playbook, review per-session or filtered date-range execution, and save/edit coaching reviews locally inside SQLite rendered through a strict DOM-only Markdown viewer (zero `innerHTML` or clickable external links).
  - **Three Execution Modes:**
    - **Thread Handoff (Zero Network):** 1-click **Preview & Copy Prompt** + instant auto-save on paste in **Paste & Save Review** for any external chat thread.
    - **100% Local Loopback LLMs:** Direct `127.0.0.1` / `localhost` integration with **Ollama** and **LM Studio / OpenAI-Compatible** servers, including 1-click **Fetch Local Models**.
    - **BYOK Cloud APIs:** Direct allowlisted-HTTPS adapters for **Google Gemini**, **Anthropic Claude**, and **OpenAI** (zero redirects, zero custom cloud URLs), with 1-click **Fetch Available Models**, quick-pick model presets, and preview-hash confirmation before sending.
  - **Built-In Privacy & `$`-Masking:** Automatically strips account numbers/suffixes, file paths, OS usernames, and broker secrets before preview, with an optional **Mask Raw Dollar Amounts** mode (replaces structured dollars with empirical `R`-multiples, `%` moves, and relative sizing, plus scrubs `$`/`USD` figures in notes) and per-prompt note exclusion.

### Webull OpenAPI Setup (Trade Sync & 1m Execution Charts)

To enable both Webull Trade Sync and interactive 1m execution candlesticks:

1. **`live` Console & API Key Permissions (`Access Credentials -> API Keys`):** Sign in at `webull.com/developer/center`, confirm the top-left console toggle is switched to **`live`** (not `paperTrade`), wait for your API Application to be approved, check **both `Trading` and `Market Data`** under **API Permissions**, and verify your IP Whitelist settings (leave unrestricted on dynamic residential IPs, or include your current public IP).
2. **Claim Free `Nasdaq Basic Non-Display` (`Overview -> Advanced Quotes -> Market Data`):** Open `webull.com/developer/center/mall?mode=openApi`, locate **`Nasdaq Basic Non-Display`**, and claim **`Free Authorized`**. *(Note: Webull Desktop/Mobile app quote subscriptions are separate from OpenAPI, so `Nasdaq Basic Non-Display` must be claimed specifically on this OpenAPI Advanced Quotes `?mode=openApi` page. Webull sets a 1-year free renewal cycle — re-claim annually if charts stop loading.)*
3. **Do Not Buy Paid Add-Ons (`OPRA` / `Totalview` Unneeded):** PnL Journal anchors equity and ETF option executions directly onto the **underlying** stock/ETF 1m candles (`Underlying: SPY`, etc.), so free `Nasdaq Basic Non-Display` covers both stocks/ETFs and equity/ETF options without paid add-ons like `OPRA Real-Time Non-Display` ($4.99/mo) or `Nasdaq Totalview Non-Display` ($135/mo). *(Cash-index candles like `$SPX` are not served by Webull's stock/ETF bar endpoint; connect Schwab sync or import a 1m CSV.)*
4. **Connect & Verify in PnL Journal (`Settings > Webull Sync`):** Paste your App Key & Secret, click **Save & Discover Accounts**, then click **Verify Chart Data (SPY)** to confirm both Trading account discovery and 1m Market Data are live.

---

## Privacy, Localhost Security & Opt-In Updates

- **100% Local Data Ownership:** All user files live strictly in your dedicated `~/.pnl_journal/` profile folder, outside the repository (existing legacy `~/` files auto-migrate cleanly on first launch without overwriting existing data):
  - `~/.pnl_journal/pnl_journal.db` — SQLite database in `WAL` mode (with verified upgrade backups stored in `~/.pnl_journal/backups/`).
  - `~/.pnl_journal/pnl_journal_config.json` — optional standalone broker, AI Review (including plain-text local BYOK API keys, never echoed in API responses or logs), & preference settings (`0600` creation permissions).
  - `~/.pnl_journal/pnl_journal_schwab_token.json` — optional standalone Schwab OAuth token.
  - `~/.pnl_journal/pnl_journal.log` — secret-redacted, size-capped (`256 KB`) local server log.
  - `~/.pnl_journal/pnl_journal_diagnostics.jsonl` — strictly confidential local-only structured diagnostic log (`512 KB` rolling cap) for local AI bug sweeps; physically fenced off so the outbound bug reporter never opens or transmits it.
  - `~/.pnl_journal/pnl_journal_bug_buffer.json` — optional 50-entry allowlisted error-signature buffer powering the preview-locked **Sanitized Bug Report** modal (1-click **Copy Sanitized JSON** & **GitHub Issues** out of the box, plus optional HTTPS relay support).
- **Hardened `127.0.0.1` Loopback Server:**
  - Binds exclusively to `127.0.0.1` with `SO_EXCLUSIVEADDRUSE` on Windows (never exposed on LAN/`0.0.0.0`).
  - Enforces strict `Host`, `Origin`, per-launch `X-Journal-Token` CSRF validation, and `Content-Security-Policy` headers (`default-src 'self'`, zero external fonts/scripts/images/CDNs).
- **Optional Private Remote Access (`allow_tailscale_serve`, Strictly OFF by Default):**
  - Even when you opt in to **Allow Tailscale Remote Access** (`Settings > General`) to reach the dashboard privately over `https://*.ts.net` via `tailscale serve --bg 8765`, PnL Journal still binds strictly to `127.0.0.1`, hard-blocks public `Tailscale Funnel` requests (`403`), and keeps host-only actions — backups (`.pnlbak`), broker API keys/credentials, OS folder browsing, OTA updates, and server shutdown — gated to `127.0.0.1`. Personal `.ts.net` hostnames are automatically redacted from logs, AI prompts, and Support Bundles.
- **Privacy-First Opt-In Auto-Updater (`Settings > General`):**
  - **Strictly OFF by default (`"auto_check_updates": false`):** PnL Journal makes **zero** outbound calls to GitHub unless you explicitly enable update checks or click **Check for Updates Now**.
  - **Trust & Rollback Model:** Update checks run server-side over HTTPS against `DBCodez/pnl-journal` GitHub Releases (never relaxing browser CSP). Installing an update verifies `SHA256SUMS.txt` digests against an explicit runtime file allowlist (never touching `*.db`, configs, or tokens), runs an isolated `--self-check` boot test before swapping, saves `.prev` backups with automatic startup rollback, and is automatically disabled inside `.git` developer checkouts so `git pull` workflows stay clean.
- **Optional BYOK AI Key Storage & Gemini Free Tier Privacy Note (`Settings > AI Review`):**
  - **Strictly OFF by default:** Zero AI network traffic occurs unless you opt in and explicitly click **Fetch Available Models** or **Generate AI Review**.
  - **Local Plain-Text Storage:** Optional BYOK Cloud API keys (Gemini, Anthropic, OpenAI) are saved in plain text inside `~/.pnl_journal/pnl_journal_config.json` in your OS user profile (`0600` creation permissions on POSIX) and are never returned in API responses or written to server logs.
  - **Gemini Free Tier Note:** Under Google's unpaid Gemini API Free Tier, prompts may be used to improve Google products and reviewed by humans. Use a Paid Tier API key, turn on **Mask Raw Dollar Amounts**, use **Thread Handoff**, or run **Local Ollama / LM Studio** (`127.0.0.1`) if privacy is critical.

---

## Project Layout & Verification

| File | Responsibility |
| :--- | :--- |
| `journal_db.py` | SQLite `WAL` schema, US Eastern DST engine, TOS & Webull CSV parsers, `Decimal` FIFO matcher, and statistical analytics. |
| `broker_sync.py` | Standalone `~/.pnl_journal/pnl_journal_config.json` manager, PnL Enforcer Link (`~/.pnl_enforcer/` + legacy `~/` with read-only config and `.lock`-coordinated shared `schwab_token.json` refresh), Schwab OAuth 2.0 + auto-refresh sync adapter, and pure-stdlib Webull HMAC-SHA256 sync adapter. |
| `journal_server.py` | Hardened `127.0.0.1` HTTP server, JSON API endpoints, opt-in release updater, background worker handoff, and embedded dark-mode HTML/CSS/SVG/JS dashboard. |
| `Launch_Journal.bat` | Windows launcher that starts the silent background server and opens the dashboard. |
| `sample_trades.csv` | Synthetic multi-day equities & options dataset for instant demoing. |
| `test_journal.py` | Automated sandboxed unit & integration test suite (never touches real `~/` files). |

Run the full automated verification suite anytime with:

```bash
python test_journal.py
```

---

## Support Free Development

PnL Journal is 100% free, local-first, and open source — with zero subscriptions, telemetry, ads, or remote tracking badges. If it saves you a monthly trading-journal subscription and you'd like to support continued development:

- **Buy Me a Coffee:** [https://buymeacoffee.com/dbcodez](https://buymeacoffee.com/dbcodez)
- **Also Check Out PnL Enforcer:** If you enjoy PnL Journal, check out my other free, local-first trading project — **PnL Enforcer:** [https://github.com/DBCodez/pnl-enforcer-beta](https://github.com/DBCodez/pnl-enforcer-beta)

---

## License, Disclaimer & Trademark Notice

- **License:** Source code is licensed under the [GNU General Public License v3.0](LICENSE) (`SPDX-License-Identifier: GPL-3.0-only`).
- **Disclaimer:** Please review [DISCLAIMER.md](DISCLAIMER.md) regarding non-financial/non-tax advice, local FIFO calculation limitations, and independent non-affiliation with Charles Schwab, Thinkorswim, or Webull.
- **Trademark Notice (GPLv3 §7(e)):** This license does not grant permission to use the **PnL Journal™** or **PnL Enforcer™** project names, logos, or branding for endorsement or redistribution of modified versions. Public forks or redistributed modified builds should use a distinct name and update `GITHUB_REPO_OWNER` in `journal_server.py` so their users do not receive upstream OTA updates; factual attribution to this repository is always welcome.
