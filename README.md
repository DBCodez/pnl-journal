# PnL Journal

**Local-first, zero-dependency Python 3 trading journal for equities, options (single-leg & multi-leg spreads), and MT5 Forex/CFDs.**

Import Thinkorswim Account Statements (`.csv`), Webull Order Records (`.csv`), and MetaTrader 5 Trade History Reports (`.xlsx` / `.html`) via drag-and-drop — or connect optional read-only **Schwab** & **Webull** API sync. Match complex scale-ins, partial exits, and multi-leg option spreads with a deterministic `Decimal` FIFO engine, inspect `1m` / `5m` / `15m` HTML5 Canvas execution charts backed by a permanent local SQLite bar cache, toggle globally between **`$ | R`** and **`ET | Local`**, grade daily execution with a manual **Process Scorecard**, and explore 42-tile analytics, **`Win vs. Loss Days`**, **`Session & Behavior`**, and **Process-vs-Outcome 2×2 Matrix** diagnostics — running 100% locally on `127.0.0.1` using **only the Python 3.9+ Standard Library** (`0` `pip` packages, `0` cloud accounts, `0` external CDNs or telemetry).

> **Repository:** [github.com/DBCodez/pnl-journal](https://github.com/DBCodez/pnl-journal) · **License:** [GNU GPLv3](LICENSE) · **Important:** Read [DISCLAIMER.md](DISCLAIMER.md) before using (for personal review only; not financial or tax/1099-B advice).

---

## Screenshots

### Monthly P&L Calendar (Workweek & 7-Day Modes)
![PnL Journal — Monthly Calendar View](docs/screenshots/calendar.png)

### Session Review & Intraday Cumulative P&L Drill-Down
![PnL Journal — Session Review & Raw Fill Breakdown](docs/screenshots/session-review.png)

### Detailed Performance Statistics & Breakdowns
![PnL Journal — Detailed Stats & Time/Ticker Breakdowns](docs/screenshots/detailed-stats.png)

### `Session & Behavior` Diagnostics & Regime-Stratified Position Sizing
![PnL Journal — Session & Behavior Diagnostic Cards and Position Sizing Tier Performance](docs/screenshots/session-behavior.png)

### `Win vs. Loss Days` Cohort Comparison & 1-Click `(show)` Deep-Links
![PnL Journal — Win vs. Loss Days Side-by-Side Comparison Report](docs/screenshots/win-loss-days.png)

### Interactive Intraday Execution Charts (`1m` / `5m` / `15m`, Zero-CDN Canvas)

| Full Chart Toolbar, 5-EMA + VWAP Ribbon & Permanent Offline Cache | Sub-Dollar 4-Decimal Precision & Multi-Fill Scale-In / Scale-Out |
| :---: | :---: |
| ![PnL Journal — MOBX 1m Execution Chart with Full Toolbar & Offline Cache](docs/screenshots/execution-chart-mobx.png) | ![PnL Journal — RMSG 1m Sub-Dollar Execution Chart](docs/screenshots/execution-chart-rmsg.png) |
| **Spotlighted Trade Callouts (`×2` Scale-Out), Rings & Dashed P&L Bridge** | **Pre-Market → RTH Breakout, Indicator Fan-Out & Scalp Condensation** |
| ![PnL Journal — CNEY 1m Spotlighted Trade Callout Pills & P&L Bridge](docs/screenshots/execution-chart-cney-spotlight.png) | ![PnL Journal — BZAI 1m Breakout Canvas Close-Up](docs/screenshots/execution-chart-bzai.png) |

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
  - **Stopping the Server & Auto-Stop Lifecycle:** Click the 2-click **Quit Server** button in the topbar (which flushes unsaved session notes/rules first and lets your open tab wake up automatically on restart), enable optional **Auto-Stop When Last Tab Closes** in `Settings > General` (immune to background tab sleep and deferred safely during active jobs), or run `Launch_Journal.bat --stop` / `python journal_server.py --stop` from a terminal.
- **macOS / Linux / Windows CLI:**
  ```bash
  python3 journal_server.py
  ```

---

## Core Features

- **Zero-Friction Importer (`Thinkorswim`, `Webull`, & `MetaTrader 5`):**
  - **Thinkorswim Account Statement (`.csv`):** Auto-detects Equities, Single-Leg Options, **Multi-Leg Option Spreads** (`Vertical`, `Iron Condor`, `Condor`, `Butterfly`, `Calendar`, `Double Calendar`, `Diagonal`, `Double Diagonal`, `Straddle`, `Strangle`, `Backratio`, `Collar`, and `Roll` packages — including an automatic one-time historical ToS spread upgrade that losslessly merges existing per-leg notes, tags, and `1R` values), and `RAD` option expirations.
  - **Webull Order Records (`.csv`):** Equities + OCC Options with multi-tier cross-source deduplication and settled fee reconciliation alongside Webull API sync.
  - **MetaTrader 5 (`MT5`) Trade History Reports (`.xlsx` & UTF-8/UTF-16 `.html`):** Forex, CFDs, Metals, Indices, and Crypto (`Positions` reports with hedging ticket support, commission + signed swap conservation, and pure-stdlib server-timezone reprojection across EU/US DST).
  - **Idempotent Across Overlapping Exports:** Skips exact duplicates, reconciles collapsed "By-Order" exports against individual sub-fills, upgrades provisional fills once settled commissions/regulatory fees appear, and preserves attached trade notes, tags, and `1R` risk across rebuilds.
- **Deterministic `Decimal` FIFO Engine, Spread Containers & Manual `$0.00` Option Expiry:**
  - Exact fixed-point `Decimal` accounting across scale-ins, partial scale-outs, short sales, across-zero position flips, multi-day holds (`lot_matches` attributes realized P&L to the exact closing session on the calendar), and grouped multi-leg spread containers (`DR`/`CR` net spread pricing with expandable per-leg contract fills).
  - Largest-remainder pro-rata commission and regulatory fee allocation conserves every cent without floating-point drift.
  - **All-Broker Manual `$0.00` Worthless Option Expiry:** Expire worthless single-leg options or multi-leg spreads (including expiring the front leg of a Calendar or Diagonal spread while keeping the back leg open) across both Schwab/ToS and Webull — complete with 1-click Undo and automatic superseding if official broker expiration records are imported later.
- **Planned Risk (`1R`), Global `[ $ | R ]` Mode & `[ ET | Local ]` Timezone Toggle:**
  - Define per-trade planned risk (`1R`) by dollar amount or stop price — featuring automatic 3-tier FX/CFD point-value derivation, a 1-click **`Defined Max Risk: $X`** chip on defined-risk option spreads (exact piecewise-linear worst-case expiry solver), and **`Batch Set 1R`** across filtered trades.
  - Switch the entire dashboard instantaneously between **`$`** and **`R`** (`[ Net | Gross ] × [ $ | R ]`) and between **`ET` (US Market Time)** and **`Local` (Browser Timezone)** across Calendar tiles, Session Review, intraday charts, equity curves, and Detailed Stats breakdowns.
- **Crisp Dark-Mode Calendar & Session Drill-Down:**
  - **Calendar View:** Mon–Fri workweek & 7-day modes (with automatic weekend trade indicator), automatic **NYSE Market Holiday** banners, custom **No-Trade Day** note headlines on flat sessions, weekly P&L totals, sticky multi-account & 13-tier Entry Price (`$0.01–$500+`) filters, and open-lot / session-note badges.
  - **Session Drill-Down:** Multi-regime green/red Intraday Cumulative Realized P&L SVG curve, expandable per-ticker session table with 1-click **Chart** drawers, expandable round-trip trade rows showing every underlying fill, inline `1R` & commission/fee editors on closed trades, sync-proof **Ignore (Swing)** / **Always Ignore `<TICKER>`** / 2-click **Delete Trade** tombstones (with separate Open Positions and Untracked Swings drawers), plus auto-saving **Bold-Markdown** daily session notes, tags, mood/discipline tracking, and a compact **`[ Notes | Scorecard ]`** manual **Daily Process Scorecard** (`Pass | Fail | N/A` across 7 customizable rules in `Settings > Scorecard` paired with read-only session-wide honesty-check telemetry chips).
- **42-Tile Performance Analytics, `Win vs. Loss Days`, `Session & Behavior` & `Process Scorecard`:**
  - **Overview & Breakdowns (42 KPI Tiles + Clickable Outlier Drill-Downs):** Filter-reactive Cumulative Realized P&L curve (`By Date` or `By Trade`), `[ Net | Gross ] × [ $ | R ]`, 13-tier Entry Price filter, topbar **`Process`** filter (plus optional `6/7` Calendar tile score pills), configurable scratch tolerance, Profit Factor, Payoff Ratio, Median & Avg Win/Loss, hold durations, chronological win/loss streaks, SQN, Kelly %, K-Ratio, one-tailed Student-t *Probability of Random Chance*, MAE/MFE, and clickable drill-down modals for **Tail Losses**, **Rapid Re-Entry**, **Tilt Streak**, **Ticker Churn**, **Best/Worst Ticker**, and **Oversized (`>1.5x` Regime Baseline)** trades (using prior-day trailing-30 regime baselines separating `<$1` / `$1–$5` / `$5+` equities, single-leg options, and spreads).
  - **6 Interactive Visual Report Tabs:** **Time of Day** (session buckets or `15m` / `30m` / `1h` bars), **Day of Week**, **Ticker**, **Hold Duration**, **Price / Volume Tiers**, and **`Session & Behavior`** — featuring 3 `$ | R`-reactive diagnostic cards (**Green Cushion & Giveback**, **Red-Hole Discipline & `R2G`**, and **First Print & Outlier Resilience**) plus 5 behavioral breakdowns (**Position Sizing Tiers**, **Execution Style** `1-Shot` / `Scale-In` / `Avg Down` / `Scale-Out` with `0..2s` ECN sweep coalescing, **Prior Loss Streak**, **Same-Ticker Losses**, and **Process Score Tiers**).
  - **`Win vs. Loss Days` & `Process Scorecard` Sub-Tabs:** Compare Winning Days vs. Losing Days side-by-side across 30 performance metrics + 3 intraday behavioral discipline sections (`All Closed Trades` vs. `Intraday Only`, plus a **Process Scorecard Discipline** comparison block and 1-click **`(show)`** deep-links), or switch to **`Process Scorecard`** for a lot-basis **Process-vs-Outcome 2×2 Matrix** (**Earned Wins**, **Toxic Wins** spotlight with 1-click session date chips, **Acceptable Losses**, and **Unforced Losses**) and per-criterion compliance / Pass-vs-Fail P&L deltas compared against an automated **Engine Honesty Mirror**.
- **Interactive Intraday Execution Charts (100% Local Zero-CDN HTML5 Canvas):**
  - **Timeframes, Dual-Anchor VWAP & 8 Configurable Indicator Slots (`⚙`):** Switch instantaneously between `1m`, `5m`, and `15m` candlesticks with volume histograms, pre-market / after-hours background shading, **Session VWAP** with **`Ext` vs. `RTH` (`09:30 ET`) anchor toggle**, and **8 customizable indicator slots** supporting **`EMA`**, **`SMA`**, **`WMA`**, **`RMA`**, and **`Bollinger Bands` (`BB`, configurable period & `σ` multiplier)** with custom color swatches. Automatically stitches up to **16 calendar days (`+14d context`)** of prior bars so morning `200`-period moving averages are warm from the first `09:30` candle.
  - **Zoom-Adaptive Fill Condensation, P&L Bridges & Trade Spotlighting:** Rapid hyper-scalps, `0..2s` ECN sweeps, and multi-leg option fills condense cleanly into ringed summary markers (`×N`) when zoomed out and separate smoothly into individual intra-bar arrows as you zoom in (up to `72px` candle width with zero chronological inversion). Click any marker (or **`(show)`** from Detailed Stats) to spotlight a trade's **dashed entry-to-exit P&L bridge** and callout pills, or cycle chronologically through multi-trade clusters.
  - **Options Underlying Anchoring, Multi-Leg Spreads & `1R` Stop Lines:** Single-leg options and grouped multi-leg spreads (`Vertical`, `Iron Condor`, `Butterfly`, `Calendar`, `Diagonal`, `Straddle`, `Strangle`, including `SPX`/`SPXW`) anchor directly onto the **underlying's `1m` candles** with `C` / `P` / `M` badges, optional **`Strike` reference line(s)**, **`Planned 1R Stop` line(s)**, and a **`This Contract` / `All <SYM> (N)`** toggle to overlay every contract and share traded on that underlying in one view.
  - **TradingView-Grade Viewport Controls & Touch Gestures:** Auto-framing **`Trades`** preset (with **`‹ 1/N ›`** cluster stepper across separated intraday bursts), **`RTH`**, **`Full`**, and **`3D`** (multi-session pan) presets, live **`ET` / `Local`** timezone toggle, mouse-wheel zoom, plot panning, X-axis & Y-axis gutter drag-scaling (with `Auto-Y` reset), resizable chart height (`320–760px` bottom grip), and 2-finger pinch-zoom + touch crosshair pinning on mobile/tablets.
  - **Compressed Permanent Offline Cache, Split Normalization & CSV / Zero-Bar Fallbacks:** Fetched bars persist locally inside SQLite as compressed `PNLBAR01` blobs (`Permanent offline cache` once settled, portable inside `.pnlbak` backups; `Partial cache` with 1-click **`Re-fetch 1m`** while in progress, plus automatic `5m`/`15m` fallback on older sessions). Automatically normalizes post-trade forward/reverse stock splits, accepts drag-and-drop **TradingView / Thinkorswim `1m` OHLCV `.csv`** imports (**`Import CSV`**), and renders an interactive **`EXECUTION TIMELINE`** with fill & stop-loss markers even completely offline with zero market data.

<details>
<summary><strong>Chart Controls, Data Sources & Shortcuts Cheat-Sheet</strong></summary>

| Action / Feature | How It Works |
| :--- | :--- |
| **Zoom & Pan** | Mouse-wheel (or `-` / `+`) zooms around your cursor; drag the candle canvas to pan across the session or left into cached prior days (`3D` / `+14d context`). On touch devices, use 2-finger pinch-zoom and 1-finger pan. |
| **Axis Scaling & Height** | Drag the **right price gutter** vertically to scale Y manually (click **`Auto-Y`** or double-tap the gutter to re-lock auto-fit); drag the **bottom time gutter** horizontally to stretch/compress X; drag the **bottom-center grip** to resize chart height (`320–760px`). |
| **Spotlight & Cluster Walk** | Click any buy/sell marker on a candle (or click a trade row below the chart) to spotlight its dashed entry-to-exit P&L bridge; clicking a condensed multi-trade marker cycles chronologically through each trade in its 6-row popover. Use **`‹ 1/N ›`** beside `Trades` when a session has multiple separated trading bursts. |
| **VWAP & Indicator Tray (`⚙`)** | Click **`VWAP`** to toggle Session VWAP, and click **`Ext` / `RTH`** right beside it to switch the VWAP anchor between Pre-Market (`04:00 ET`) and Regular Trading Hours (`09:30 ET`). Click **`⚙`** to configure up to **8 slots** (`EMA`, `SMA`, `WMA`, `RMA`, or `BB`) and custom colors. |
| **Market Data & Offline CSV** | Load `1m` bars free via **Schwab** OAuth sync, **Webull OpenAPI** (free `Nasdaq Basic Non-Display`), or **`Import CSV`** (TradingView & Thinkorswim OHLCV exports, with interactive post-trade split confirmation). Toggle **`Auto-Load`** anytime to pause automatic background bar fetches. |

</details>

- **Optional Read-Only Broker Sync (`Settings` Modal & Topbar `Sync X/Y ▾`):**
  - Works 100% offline in CSV-only mode out of the box with zero token prompts.
  - **Adaptive Watermark Sync & Quick Lookbacks (`Sync X/Y ▾`):** Multi-account sync checkboxes in both the topbar **`Sync X/Y ▾`** menu and **Settings** let you choose which discovered Schwab and Webull accounts sync (uncheck 401k/IRA accounts anytime), with adaptive watermark auto-sync and manual `1D` / `2D` / `7D` / `30D` / `58D` lookback options (plus sliding-window rate-limit pacing and targeted historical Webull fee backfill).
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
- **Portable Encrypted Backups (`.pnlbak`, `Settings > Data & Backup`):**
  - 1-click full snapshot export & staged restore of your SQLite database (including cached `PNLBAR01` `1m` chart bars, notes, `1R` targets, and AI reviews) plus sanitized preferences — optionally passphrase-encrypted, cross-machine path-scrubbed, and stripped of all broker tokens and API keys.
- **Hardened `127.0.0.1` Loopback Server:**
  - Binds exclusively to `127.0.0.1` with `SO_EXCLUSIVEADDRUSE` on Windows (never exposed on LAN/`0.0.0.0`).
  - Enforces strict `Host`, `Origin`, per-launch `X-Journal-Token` CSRF validation, and `Content-Security-Policy` headers (`default-src 'self'`, zero external fonts/scripts/images/CDNs).
- **Optional Private Remote Access & Mobile PWA (`allow_tailscale_serve`, Strictly OFF by Default):**
  - Even when you opt in to **Allow Tailscale Remote Access** (`Settings > General`) to reach the mobile-responsive dashboard or installable PWA privately on your phone/tablet over `https://*.ts.net` via `tailscale serve --bg 8765`, PnL Journal still binds strictly to `127.0.0.1`, hard-blocks public `Tailscale Funnel` requests (`403`), and keeps host-only actions — backups (`.pnlbak`), broker API keys/credentials, OS folder browsing, OTA updates, and server shutdown — gated to `127.0.0.1`. Personal `.ts.net` hostnames are automatically redacted from logs, AI prompts, and Support Bundles.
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
| `journal_db.py` | SQLite `WAL` schema, US/EU DST engines, ToS / Webull / MT5 (`.xlsx` & `.html`) parsers, `Decimal` FIFO & multi-leg spread container matcher, `PNLBAR01` compressed OHLCV cache, `.pnlbak` backup/restore, and statistical/behavioral analytics. |
| `broker_sync.py` | Standalone `~/.pnl_journal/pnl_journal_config.json` manager, PnL Enforcer Link (`~/.pnl_enforcer/` + legacy `~/` with read-only config and `.lock`-coordinated shared `schwab_token.json` refresh), Schwab OAuth 2.0 sync + `1m` market-data adapter, and pure-stdlib Webull HMAC-SHA256 sync + `1m` market-data adapter. |
| `journal_server.py` | Hardened `127.0.0.1` HTTP server, JSON API endpoints, opt-in release updater, tab-lease auto-stop & background worker handoff, pure-stdlib PWA icons, and embedded dark-mode HTML/CSS/SVG/Canvas/JS dashboard. |
| `Launch_Journal.bat` | Windows launcher that starts the silent background server and opens the dashboard. |
| `sample_trades.csv` | Synthetic multi-day equities & options dataset for instant demoing. |
| `test_journal.py` | Automated sandboxed unit & integration test suite (`--jobs auto` parallel runner; never touches real `~/` files). |

Run the full automated verification suite anytime with:

```bash
python test_journal.py --jobs auto --quiet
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
