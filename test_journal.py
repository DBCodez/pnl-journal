#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""
PnL Journal — Permanent Automated Verification Suite (`test_journal.py`).

Covers:
  1. Sandboxed SQLite WAL initialization, schema invariants & legacy DB path fallback
     (sandboxes USERPROFILE/HOME before imports so real ~/ files are never touched).
  2. US Eastern pure-stdlib DST transitions (2026 spring-forward & fall-back).
  3. Bulk TOS & Webull CSV parsing, overlapping 2-day file idempotency, unsettled -> settled
     Cash Balance fee upgrade commutativity (A->B == B->A), same-second partial fills,
     masked/unmasked banner normalization, RAD option expirations, and FUTURE row quarantining.
  4. Deterministic Decimal FIFO matching: scale-ins, partial exits, shorts, across-zero flips,
     pro-rata largest-remainder fee conservation, multi-day `lot_matches` Calendar reconciliation,
     and orphan `TO CLOSE` quarantine.
  5. Schwab & Webull sync adapters: zero-write Enforcer token safety, standalone OAuth 2.0
     code exchange & proactive 300s auto-refresh, standalone HMAC-SHA256 Webull account discovery,
     recursive bracket `childOrderStrategies`, and cross-source in-place merging with note preservation.
  6. Statistical formulas: SQN, Kelly %, K-Ratio, Profit Factor, streaks, hold times, Gross/Net
     toggle, and Student-t p-value table benchmarks.
  7. Hardened 127.0.0.1 HTTP server: zero external CDN URLs, CSP headers, Host/Origin/CSRF token
     enforcement on GET & POST, Settings modal APIs, single-instance port handoff, and public hygiene.
"""

from __future__ import annotations

import atexit
import base64
import copy
import datetime as dt
import errno
import gzip
import hashlib
import http.client
import json
import math
import os
import pathlib
import re
import shutil
import sqlite3
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request
import zlib

# CRITICAL SANDBOX GUARD: Capture the real OS user home FIRST, then point USERPROFILE & HOME
# to an isolated session temp directory BEFORE importing any application modules (inherited by
# all spawned `--background-worker` subprocesses as well).
_REAL_USER_HOME = os.path.abspath(os.path.expanduser("~"))
_SESSION_TEST_HOME_TMP = tempfile.TemporaryDirectory(prefix="pnl_journal_session_home_")
atexit.register(_SESSION_TEST_HOME_TMP.cleanup)
os.environ["USERPROFILE"] = _SESSION_TEST_HOME_TMP.name
os.environ["HOME"] = _SESSION_TEST_HOME_TMP.name
os.environ.pop("WEBULL_OPENAPI_TOKEN_DIR", None)

import broker_sync
from broker_sync import (
    SchwabSyncAdapter,
    WebullSyncAdapter,
    _SHARED_INMEM_FALLBACK_CACHE,
    _SHARED_REFRESH_INVALID_GRANT,
    _SHARED_STATE_GUARD,
    _SHARED_TOKEN_MINTED_AT,
    _TOKEN_BACKOFF_UNTIL,
    _assert_allowed_shared_enforcer_token_path,
    _assert_never_enforcer_path,
    _decode_http_body_bounded,
    _extract_webull_error_info,
    _format_webull_auth_error,
    _is_webull_invalid_token_401,
    _locate_schwab_token_dict,
    _measure_http_date_skew_sec,
    _merge_refreshed_schwab_token_envelope,
    _parse_retry_after_sec,
    _parse_webull_token_details,
    _parse_webull_token_text,
    _read_file_bytes_short_readonly,
    _read_webull_token_readonly,
    _redact_sensitive,
    _remove_file_guarded,
    _resolve_webull_token_candidates,
    _shared_schwab_token_lock,
    _standalone_can_reuse_webull_sdk_token,
    _validate_shared_schwab_token_schema,
    _write_json_atomic,
    _write_shared_enforcer_schwab_token_atomic,
    build_schwab_authorize_url,
    build_webull_signed_headers,
    exchange_schwab_oauth_token,
    is_protected_enforcer_path,
    is_valid_webull_credential,
    parse_schwab_redirect_input,
    resolve_broker_mode,
    resolve_enforcer_config_path,
    resolve_enforcer_schwab_token_path,
    resolve_journal_config_path,
    resolve_journal_schwab_token_path,
    resolve_webull_csv_target_account,
    sanitize_webull_credential,
    update_journal_config,
    validate_schwab_callback_url,
)

_ORIG_DEFAULT_SCHWAB_OAUTH_POST = broker_sync.default_schwab_oauth_post


def _schwab_oauth_network_tripwire(*args, **kwargs):
    raise AssertionError(
        "NETWORK SAFETY TRIPWIRE: Unmocked test attempted a real Schwab OAuth POST to api.schwabapi.com!"
    )


def setUpModule() -> None:
    broker_sync.default_schwab_oauth_post = _schwab_oauth_network_tripwire


def tearDownModule() -> None:
    broker_sync.default_schwab_oauth_post = _ORIG_DEFAULT_SCHWAB_OAUTH_POST
import journal_db
from journal_db import (
    BackupValidationError,
    DEFAULT_DB_PATH,
    Decimal,
    JOURNAL_BACKUPS_DIR_NAME,
    JOURNAL_DATA_DIR_NAME,
    JOURNAL_DB_FILENAME,
    JournalDB,
    JournalDBBusyError,
    MAX_PNLBAK_WIRE_BYTES,
    MIGRATION_MARKER_FILENAME,
    PNLBAK_INNER_MAGIC,
    PNLBAK_MAGIC,
    SCHEMA_VERSION,
    _MigrationFileLock,
    _decimate_trade_curve,
    _is_path_same_or_under_dir,
    _prices_match_ulp,
    allocate_pro_rata,
    apply_staged_db_restore,
    canonicalize_account,
    canonicalize_webull_account,
    classify_fill_price_span,
    classify_hold_bucket,
    classify_price_tier,
    classify_time_bucket_1h,
    classify_time_bucket_30m,
    classify_volume_tier,
    commit_legacy_migration,
    ensure_private_dir,
    et_naive_to_utc,
    et_str_to_utc_iso,
    format_home_relative_display_path,
    parse_pnlbak_outer_header,
    sanitize_and_merge_restored_config,
    sanitize_config_for_backup_export,
    stage_journal_backup_restore,
    sweep_orphan_pnlbak_staging_dirs,
    write_journal_backup_file,
    is_migration_lock_held,
    now_et_date_str,
    parse_iso_to_utc_and_et,
    parse_trade_csv_bytes,
    prepare_legacy_migration,
    resolve_default_db_path,
    resolve_journal_backups_dir,
    resolve_journal_data_dir,
    resolve_v22_legacy_db_path,
    sniff_csv_format,
    student_t_one_tailed_pvalue,
    to_decimal,
    utc_naive_to_et,
)
from journal_server import (
    ACCEPTED_APP_SIGNATURES,
    APP_SIGNATURE,
    APP_VERSION,
    ConfidentialDiagnosticsLogger,
    ExclusiveThreadingHTTPServer,
    FOLDER_PICKER_TIMEOUT_SEC,
    FolderPickerTimeout,
    FolderPickerUnavailable,
    KEEP_LOG_TAIL_BYTES,
    MAX_LOG_BYTES,
    UPDATABLE_FILES,
    _AIProviderError,
    _FOLDER_PICKER_CHILD_SCRIPT,
    _append_journal_log,
    _can_exclusively_bind_loopback,
    _compute_db_id,
    _compute_ollama_num_ctx,
    _ensure_safe_stdio,
    _extract_safe_app_location,
    _fetch_local_csrf_token,
    _format_display_path_privacy_safe,
    _is_public_global_ip,
    _normalize_and_validate_ai_model,
    _normalize_local_folder_input,
    _parse_any_semver_tag,
    _parse_strict_semver,
    _parse_version_tuple,
    _pick_folder_via_subprocess,
    _probe_journal_ping,
    _recover_interrupted_update_if_needed,
    _resolve_console_python_executable,
    _resolve_startup_port_and_handoff,
    _resolve_windowless_python_executable,
    _sanitize_ai_free_text,
    _sanitize_user_bug_note,
    _semver_sort_key,
    _spawn_detached_background_worker,
    _stop_running_journal_instances,
    _strip_local_think_prefix,
    _validate_ai_api_key_for_save,
    _validate_allowlisted_github_url,
    _validate_local_loopback_url,
    build_sanitized_ai_prompt,
    build_verified_release_bundle,
    create_journal_server,
    default_ai_cloud_https_post,
    default_ai_local_http_request,
    default_bug_report_https_post,
    main as journal_server_main,
    validate_bug_report_relay_url,
)

_PROTECTED_REAL_HOME_FILENAMES = (
    "enforcer_journal.db",
    "pnl_journal.db",
    "enforcer_config.json",
    "pnl_journal_config.json",
    "schwab_token.json",
    "pnl_journal_schwab_token.json",
    "enforcer_journal.log",
    "pnl_journal.log",
    "pnl_journal_diagnostics.jsonl",
    "pnl_journal_bug_buffer.json",
)


def _assert_sandboxed_path(path: str) -> None:
    cand_abs = os.path.normcase(os.path.abspath(path))
    cand_real = os.path.normcase(os.path.realpath(os.path.abspath(path)))
    for dname in (".pnl_journal", ".pnl_enforcer"):
        prot_dir = os.path.join(_REAL_USER_HOME, dname)
        if _is_path_same_or_under_dir(path, prot_dir):
            raise AssertionError(f"SAFETY VIOLATION: Test attempted to touch real user directory ~/{dname}!")
    for fname in _PROTECTED_REAL_HOME_FILENAMES:
        prot = os.path.join(_REAL_USER_HOME, fname)
        prot_abs = os.path.normcase(os.path.abspath(prot))
        prot_real = os.path.normcase(os.path.realpath(os.path.abspath(prot)))
        if cand_abs in (prot_abs, prot_real) or cand_real in (prot_abs, prot_real):
            raise AssertionError(f"SAFETY VIOLATION: Test attempted to touch real user file ~/{fname}!")


SAMPLE_TOS_HEADER_ATH = ",Exec Time,Spread,Side,Qty,Pos Effect,Symbol,Price,Exp,Strike,Type,Net Price,Order Type"
SAMPLE_TOS_HEADER_CB = "DATE,TIME,TYPE,REF #,DESCRIPTION,Misc Fees,Commissions & Fees,AMOUNT,BALANCE"


def _build_tos_csv(
    banner_acct: str,
    date_range: str,
    cb_rows: list[str],
    ath_rows_newest_first: list[str],
) -> str:
    parts = [
        f"Account Statement for {banner_acct} (DB) {date_range}",
        "",
        "Cash Balance",
        SAMPLE_TOS_HEADER_CB,
        *cb_rows,
        "",
        "Account Trade History",
        SAMPLE_TOS_HEADER_ATH,
        *ath_rows_newest_first,
        "",
    ]
    return "\n".join(parts)


class SandboxedJournalTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="pnl_journal_test_")
        self.tmp_path = pathlib.Path(self._tmpdir.name)
        self._prev_userprofile = os.environ.get("USERPROFILE")
        self._prev_home = os.environ.get("HOME")
        self._prev_wb_tok_dir = os.environ.get("WEBULL_OPENAPI_TOKEN_DIR")
        os.environ["USERPROFILE"] = str(self.tmp_path)
        os.environ["HOME"] = str(self.tmp_path)
        os.environ.pop("WEBULL_OPENAPI_TOKEN_DIR", None)
        _TOKEN_BACKOFF_UNTIL.clear()
        with _SHARED_STATE_GUARD:
            _SHARED_REFRESH_INVALID_GRANT.clear()
            _SHARED_TOKEN_MINTED_AT.clear()
            _SHARED_INMEM_FALLBACK_CACHE.clear()
        self.db_path = str(self.tmp_path / "test_journal.db")
        _assert_sandboxed_path(self.db_path)
        self.db = JournalDB(db_path=self.db_path)

    def tearDown(self) -> None:
        if self._prev_userprofile is None:
            os.environ.pop("USERPROFILE", None)
        else:
            os.environ["USERPROFILE"] = self._prev_userprofile
        if self._prev_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self._prev_home
        if self._prev_wb_tok_dir is None:
            os.environ.pop("WEBULL_OPENAPI_TOKEN_DIR", None)
        else:
            os.environ["WEBULL_OPENAPI_TOKEN_DIR"] = self._prev_wb_tok_dir
        self._tmpdir.cleanup()


class TestSQLiteWALAndTimezones(SandboxedJournalTestCase):
    def test_wal_mode_and_user_version(self) -> None:
        conn = self.db._connect()
        try:
            mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            ver = conn.execute("PRAGMA user_version;").fetchone()[0]
            self.assertEqual(str(mode).lower(), "wal")
            self.assertEqual(int(ver), 2)
        finally:
            conn.close()

    def test_us_eastern_dst_2026_transitions(self) -> None:
        # 2026 DST starts March 8, 2026 at 02:00 local; ends November 1, 2026 at 02:00 local
        self.assertEqual(et_str_to_utc_iso("2026-03-08 01:59:59"), "2026-03-08T06:59:59Z")
        with self.assertRaises(ValueError):
            et_naive_to_utc(dt.datetime(2026, 3, 8, 2, 30, 0))
        self.assertEqual(et_str_to_utc_iso("2026-03-08 03:00:00"), "2026-03-08T07:00:00Z")

        # Summer EDT (-04:00) vs Winter EST (-05:00)
        self.assertEqual(et_str_to_utc_iso("2026-06-17 09:30:05"), "2026-06-17T13:30:05Z")
        self.assertEqual(et_str_to_utc_iso("2026-11-20 09:30:05"), "2026-11-20T14:30:05Z")

        # Fall-back November 1, 2026: 05:30 UTC == 01:30 EDT; 06:30 UTC == 01:30 EST
        self.assertEqual(utc_naive_to_et(dt.datetime(2026, 11, 1, 5, 30, 0)), dt.datetime(2026, 11, 1, 1, 30, 0))
        self.assertEqual(utc_naive_to_et(dt.datetime(2026, 11, 1, 6, 30, 0)), dt.datetime(2026, 11, 1, 1, 30, 0))

        # Schwab +0000 ISO timestamp parsing
        utc_s, et_s, d_s = parse_iso_to_utc_and_et("2026-11-20T15:33:14+0000")
        self.assertEqual(utc_s, "2026-11-20T15:33:14Z")
        self.assertEqual(et_s, "2026-11-20 10:33:14")
        self.assertEqual(d_s, "2026-11-20")

    def test_account_canonicalization_hides_raw_digits_and_unifies_masks(self) -> None:
        a1 = canonicalize_account("*****101SCHW")
        a2 = canonicalize_account("998877101SCHW")
        a3 = canonicalize_account("998877101", "SCHWAB")
        self.assertEqual(a1, "SCHWAB_101")
        self.assertEqual(a1, a2)
        self.assertEqual(a2, a3)
        self.assertNotIn("998877", a2)


class TestTOSFolderImporterAndCommutativity(SandboxedJournalTestCase):
    def _create_overlapping_pair(self, folder: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
        # File A: Same-day unsettled export on 11/19/26 (0 Cash Balance TRD rows for 11/19,
        # includes two identical same-second partial fills + sub-dollar '.5514' + unmasked banner + 1 /MESZ26 future)
        file_a = folder / "2026-11-19-AccountStatement.csv"
        file_a.write_text(
            _build_tos_csv(
                "12345101SCHW",
                "since 11/19/26 through 11/19/26",
                cb_rows=[
                    '11/19/26,00:00:00,BAL,,Cash balance at the start of business day 19.11,,,,1000.00',
                ],
                ath_rows_newest_first=[
                    ',11/19/26 10:19:07,STOCK,SELL,-500,TO CLOSE,ACME,.5814,,,STOCK,.5814,MKT',
                    ',11/19/26 10:19:07,STOCK,SELL,-500,TO CLOSE,ACME,.5814,,,STOCK,.5814,MKT',
                    ',11/19/26 10:15:00,STOCK,BUY,+1000,TO OPEN,ACME,.5514,,,STOCK,.5514,MKT',
                    ',11/19/26 06:15:12,FUTURE,BUY,+1,TO OPEN,/MESZ26,7613.25,DEC 26,,FUTURE,7613.25,LMT',
                ],
            ),
            encoding="utf-8-sig",
        )

        # File B: Next-day overlapping export (11/19..11/20) with masked banner *****101SCHW,
        # settled Cash Balance TRD Misc Fees for 11/19, plus a new 11/20 trade!
        file_b = folder / "2026-11-20-AccountStatement.csv"
        file_b.write_text(
            _build_tos_csv(
                "*****101SCHW",
                "since 11/19/26 through 11/20/26",
                cb_rows=[
                    '11/19/26,10:15:00,TRD,="1001",BOT +1,000 ACME @.5514,,,-551.40,1000.00',
                    '11/19/26,10:19:07,TRD,="1002",SOLD -500 ACME @.5814,-0.08,,290.70,1000.00',
                    '11/19/26,10:19:07,TRD,="1003",SOLD -500 ACME @.5814,-0.08,,290.70,1000.00',
                    '11/20/26,09:35:00,TRD,="2001",BOT +200 BETA @2.00,,,-400.00,1000.00',
                    '11/20/26,09:40:00,TRD,="2002",SOLD -200 BETA @2.50,-0.10,,500.00,1000.00',
                ],
                ath_rows_newest_first=[
                    ',11/20/26 09:40:00,STOCK,SELL,-200,TO CLOSE,BETA,2.50,,,STOCK,2.50,MKT',
                    ',11/20/26 09:35:00,STOCK,BUY,+200,TO OPEN,BETA,2.00,,,STOCK,2.00,MKT',
                    ',11/19/26 10:19:07,STOCK,SELL,-500,TO CLOSE,ACME,.5814,,,STOCK,.5814,MKT',
                    ',11/19/26 10:19:07,STOCK,SELL,-500,TO CLOSE,ACME,.5814,,,STOCK,.5814,MKT',
                    ',11/19/26 10:15:00,STOCK,BUY,+1000,TO OPEN,ACME,.5514,,,STOCK,.5514,MKT',
                ],
            ),
            encoding="utf-8-sig",
        )
        # Also drop a non-TOS unrelated CSV to verify signature sniffing skips it cleanly
        (folder / "unrelated_notes.csv").write_text("col1,col2\nfoo,bar\n", encoding="utf-8")
        return file_a, file_b

    def test_overlapping_files_idempotency_and_fee_upgrade_commutativity(self) -> None:
        dir_ab = self.tmp_path / "ab"
        dir_ab.mkdir()
        fa, fb = self._create_overlapping_pair(dir_ab)

        # Order 1: Import A (provisional 11/19) then B (upgrades 11/19 fees + adds 11/20)
        db1 = JournalDB(str(self.tmp_path / "db1.db"))
        tmp_only_a = self.tmp_path / "only_a"
        tmp_only_a.mkdir()
        (tmp_only_a / fa.name).write_bytes(fa.read_bytes())
        r1_a = db1.import_tos_folder(str(tmp_only_a))
        self.assertEqual(r1_a["new_fills"], 3)  # 1000 BUY + two 500 SELLs (neither same-second fill dropped!)
        self.assertEqual(r1_a["quarantined_added"], 1)  # /MESZ26 future quarantined

        # Attach a trade note before File B upgrades fees -> note MUST survive!
        day_19_before = db1.get_day_detail("2026-11-19")
        self.assertEqual(len(day_19_before["trades"]), 1)
        tid_19 = day_19_before["trades"][0]["trade_id"]
        self.assertAlmostEqual(day_19_before["summary"]["net_pnl"], 30.00, places=2)
        db1.save_trade_annotation(tid_19, notes="Clean morning breakout", tags=["ORB"])

        r1_ab = db1.import_tos_folder(str(dir_ab))
        self.assertEqual(r1_ab["new_fills"], 2)       # 11/20 BETA buy + sell
        self.assertEqual(r1_ab["upgraded_fills"], 3)  # 11/19 ACME 3 fills upgraded provisional -> final!
        self.assertEqual(r1_ab["non_tos_skipped"], 1)

        # Re-importing same folder with force_rescan=True skips all 8 fills (3 in file_a + 5 in file_b)
        r1_noop = db1.import_tos_folder(str(dir_ab), force_rescan=True)
        self.assertEqual(r1_noop["new_fills"], 0)
        self.assertEqual(r1_noop["upgraded_fills"], 0)
        self.assertEqual(r1_noop["skipped_fills"], 8)

        # Order 2: Import B first, then A -> must converge to identical P&L, trade count, and final fees!
        db2 = JournalDB(str(self.tmp_path / "db2.db"))
        tmp_only_b = self.tmp_path / "only_b"
        tmp_only_b.mkdir()
        (tmp_only_b / fb.name).write_bytes(fb.read_bytes())
        db2.import_tos_folder(str(tmp_only_b))
        db2.import_tos_folder(str(tmp_only_a))

        s1 = db1.get_detailed_stats()
        s2 = db2.get_detailed_stats()
        self.assertEqual(s1["metrics"]["total_trades"], 2)
        self.assertEqual(s1["metrics"]["total_pnl"], s2["metrics"]["total_pnl"])
        self.assertEqual(s1["metrics"]["total_fees"], s2["metrics"]["total_fees"])
        # ACME gross +30.00 - 0.16 fees = +29.84; BETA gross +100.00 - 0.10 fees = +99.90 => +129.74
        self.assertAlmostEqual(s1["metrics"]["total_pnl"], 129.74, places=2)
        self.assertEqual(s1["metrics"]["provisional_fee_trades"], 0)

        # Verify trade note survived fee upgrade & rebuild
        day_19_after = db1.get_day_detail("2026-11-19")
        self.assertEqual(day_19_after["trades"][0]["trade_id"], tid_19)
        self.assertEqual(day_19_after["trades"][0]["notes"], "Clean morning breakout")
        self.assertEqual(day_19_after["trades"][0]["tags"], ["ORB"])

    def test_by_order_collapsed_vs_individual_fills_overlap_commutativity_and_note_relink(self) -> None:
        # Simulates real TOS quirk: Day 1 CSV exported "By Order" (collapsed VWAP 1000 @ .6825),
        # Day 2 overlapping CSV exported "Individual Fills" (300 @ .6800 + 700 @ .683571 = 1000 sh).
        f_collapsed = self.tmp_path / "collapsed"
        f_expanded = self.tmp_path / "expanded"
        f_collapsed.mkdir()
        f_expanded.mkdir()

        (f_collapsed / "2026-06-08-AccountStatement.csv").write_text(
            _build_tos_csv(
                "*****101SCHW",
                "since 6/8/26 through 6/8/26",
                cb_rows=[
                    '6/8/26,08:53:27,TRD,="1",BOT +1,000 GAMM @.6700,,,-670.00,1000.00',
                    '6/8/26,08:53:38,TRD,="2",SOLD -300 GAMM @.6800,-0.04,,204.00,1000.00',
                    '6/8/26,08:53:38,TRD,="2",SOLD -700 GAMM @.6850,-0.08,,479.50,1000.00',
                ],
                ath_rows_newest_first=[
                    ',6/8/26 08:53:38,STOCK,SELL,-1000,TO CLOSE,GAMM,.6835,,,STOCK,.6835,MKT',
                    ',6/8/26 08:53:27,STOCK,BUY,+1000,TO OPEN,GAMM,.6700,,,STOCK,.6700,MKT',
                ],
            ),
            encoding="utf-8-sig",
        )
        (f_expanded / "2026-06-09-AccountStatement.csv").write_text(
            _build_tos_csv(
                "*****101SCHW",
                "since 6/8/26 through 6/8/26",
                cb_rows=[
                    '6/8/26,08:53:27,TRD,="1",BOT +1,000 GAMM @.6700,,,-670.00,1000.00',
                    '6/8/26,08:53:38,TRD,="2",SOLD -300 GAMM @.6800,-0.04,,204.00,1000.00',
                    '6/8/26,08:53:38,TRD,="2",SOLD -700 GAMM @.6850,-0.08,,479.50,1000.00',
                ],
                ath_rows_newest_first=[
                    ',6/8/26 08:53:38,STOCK,SELL,-700,TO CLOSE,GAMM,.6850,,,STOCK,.6850,MKT',
                    ',6/8/26 08:53:38,STOCK,SELL,-300,TO CLOSE,GAMM,.6800,,,STOCK,.6800,MKT',
                    ',6/8/26 08:53:27,STOCK,BUY,+1000,TO OPEN,GAMM,.6700,,,STOCK,.6700,MKT',
                ],
            ),
            encoding="utf-8-sig",
        )

        # Path 1: Collapsed first -> attach note -> Expanded second
        db_ce = JournalDB(str(self.tmp_path / "db_ce.db"))
        db_ce.import_tos_folder(str(f_collapsed))
        d_c = db_ce.get_day_detail("2026-06-08")
        self.assertEqual(len(d_c["trades"]), 1)
        self.assertAlmostEqual(d_c["summary"]["net_pnl"], 13.38, places=2)  # +13.50 gross - 0.12 fees
        db_ce.save_trade_annotation(d_c["trades"][0]["trade_id"], notes="GAMM premarket scalp", tags=["PM"])

        db_ce.import_tos_folder(str(f_expanded))
        d_ce = db_ce.get_day_detail("2026-06-08")
        self.assertEqual(len(d_ce["trades"]), 1)
        self.assertEqual(len(d_ce["trades"][0]["executions"]), 3)  # Upgraded to 3 individual fills, zero double-count!
        self.assertAlmostEqual(d_ce["summary"]["net_pnl"], 13.38, places=2)
        self.assertEqual(d_ce["trades"][0]["notes"], "GAMM premarket scalp")

        # Path 2: Expanded first -> Collapsed second (must keep 3 individual fills!)
        db_ec = JournalDB(str(self.tmp_path / "db_ec.db"))
        db_ec.import_tos_folder(str(f_expanded))
        db_ec.import_tos_folder(str(f_collapsed))
        d_ec = db_ec.get_day_detail("2026-06-08")
        self.assertEqual(len(d_ec["trades"]), 1)
        self.assertEqual(len(d_ec["trades"][0]["executions"]), 3)
        self.assertAlmostEqual(d_ec["summary"]["net_pnl"], 13.38, places=2)


class TestFIFOEngineEdgeCases(SandboxedJournalTestCase):
    def test_scale_in_partial_exit_short_flip_multiday_and_orphan_quarantine(self) -> None:
        execs = [
            # 1. Orphan SELL TO CLOSE before any open -> MUST be quarantined, NOT open a phantom short!
            {
                "account": "SCHWAB_101",
                "exec_time_utc": "2026-11-16T14:31:00Z",
                "exec_time_et": "2026-11-16 09:31:00",
                "trade_date_et": "2026-11-16",
                "symbol": "AAPL",
                "underlying": "AAPL",
                "asset_type": "EQUITY",
                "multiplier": Decimal("1"),
                "side": "SELL",
                "pos_effect": "TO CLOSE",
                "qty": Decimal("100"),
                "price": Decimal("220.00"),
                "commission": Decimal("0"),
                "fees": Decimal("0.05"),
                "fees_status": "final",
                "source": "tos_csv",
                "source_key": "tos1|orphan_aapl",
            },
            # 2. Multi-day scale-in + partial exit across Nov 17 -> Nov 18 (tests Calendar lot_matches rollup!)
            {
                "account": "SCHWAB_101",
                "exec_time_utc": "2026-11-17T15:00:00Z",
                "exec_time_et": "2026-11-17 10:00:00",
                "trade_date_et": "2026-11-17",
                "symbol": "NVDA",
                "underlying": "NVDA",
                "asset_type": "EQUITY",
                "multiplier": Decimal("1"),
                "side": "BUY",
                "pos_effect": "TO OPEN",
                "qty": Decimal("100"),
                "price": Decimal("100.00"),
                "commission": Decimal("0"),
                "fees": Decimal("0"),
                "fees_status": "final",
                "source": "tos_csv",
                "source_key": "tos1|nvda_b1",
            },
            {
                "account": "SCHWAB_101",
                "exec_time_utc": "2026-11-17T15:05:00Z",
                "exec_time_et": "2026-11-17 10:05:00",
                "trade_date_et": "2026-11-17",
                "symbol": "NVDA",
                "underlying": "NVDA",
                "asset_type": "EQUITY",
                "multiplier": Decimal("1"),
                "side": "BUY",
                "pos_effect": "TO OPEN",
                "qty": Decimal("100"),
                "price": Decimal("102.00"),
                "commission": Decimal("0"),
                "fees": Decimal("0"),
                "fees_status": "final",
                "source": "tos_csv",
                "source_key": "tos1|nvda_b2",
            },
            # Partial exit of 100 sh on Nov 17 @ 105.00 -> matches FIFO first lot (100 @ 100.00 => +$500 on Nov 17!)
            {
                "account": "SCHWAB_101",
                "exec_time_utc": "2026-11-17T20:00:00Z",
                "exec_time_et": "2026-11-17 15:00:00",
                "trade_date_et": "2026-11-17",
                "symbol": "NVDA",
                "underlying": "NVDA",
                "asset_type": "EQUITY",
                "multiplier": Decimal("1"),
                "side": "SELL",
                "pos_effect": "TO CLOSE",
                "qty": Decimal("100"),
                "price": Decimal("105.00"),
                "commission": Decimal("0"),
                "fees": Decimal("0.10"),
                "fees_status": "final",
                "source": "tos_csv",
                "source_key": "tos1|nvda_s1",
            },
            # Final exit of remaining 100 sh on Nov 18 @ 106.00 -> matches second lot (100 @ 102.00 => +$400 on Nov 18!)
            {
                "account": "SCHWAB_101",
                "exec_time_utc": "2026-11-18T14:45:00Z",
                "exec_time_et": "2026-11-18 09:45:00",
                "trade_date_et": "2026-11-18",
                "symbol": "NVDA",
                "underlying": "NVDA",
                "asset_type": "EQUITY",
                "multiplier": Decimal("1"),
                "side": "SELL",
                "pos_effect": "TO CLOSE",
                "qty": Decimal("100"),
                "price": Decimal("106.00"),
                "commission": Decimal("0"),
                "fees": Decimal("0.10"),
                "fees_status": "final",
                "source": "tos_csv",
                "source_key": "tos1|nvda_s2",
            },
            # 3. Across-zero Long -> Short flip (BUY 100 @ 50 -> SELL 250 @ 52 AUTO -> BUY 150 @ 49 TO CLOSE)
            {
                "account": "SCHWAB_101",
                "exec_time_utc": "2026-11-19T14:35:00Z",
                "exec_time_et": "2026-11-19 09:35:00",
                "trade_date_et": "2026-11-19",
                "symbol": "TSLA",
                "underlying": "TSLA",
                "asset_type": "EQUITY",
                "multiplier": Decimal("1"),
                "side": "BUY",
                "pos_effect": "TO OPEN",
                "qty": Decimal("100"),
                "price": Decimal("50.00"),
                "commission": Decimal("0"),
                "fees": Decimal("0"),
                "fees_status": "final",
                "source": "tos_csv",
                "source_key": "tos1|tsla_1",
            },
            {
                "account": "SCHWAB_101",
                "exec_time_utc": "2026-11-19T14:40:00Z",
                "exec_time_et": "2026-11-19 09:40:00",
                "trade_date_et": "2026-11-19",
                "symbol": "TSLA",
                "underlying": "TSLA",
                "asset_type": "EQUITY",
                "multiplier": Decimal("1"),
                "side": "SELL",
                "pos_effect": "AUTO",
                "qty": Decimal("250"),
                "price": Decimal("52.00"),
                "commission": Decimal("0"),
                "fees": Decimal("0.25"),
                "fees_status": "final",
                "source": "tos_csv",
                "source_key": "tos1|tsla_flip",
            },
            {
                "account": "SCHWAB_101",
                "exec_time_utc": "2026-11-19T14:50:00Z",
                "exec_time_et": "2026-11-19 09:50:00",
                "trade_date_et": "2026-11-19",
                "symbol": "TSLA",
                "underlying": "TSLA",
                "asset_type": "EQUITY",
                "multiplier": Decimal("1"),
                "side": "BUY",
                "pos_effect": "TO CLOSE",
                "qty": Decimal("150"),
                "price": Decimal("49.00"),
                "commission": Decimal("0"),
                "fees": Decimal("0"),
                "fees_status": "final",
                "source": "tos_csv",
                "source_key": "tos1|tsla_cover",
            },
        ]

        res = self.db.ingest_executions(execs, source_label="tos_csv")
        self.assertEqual(res["orphan_closes"], 1)
        self.assertEqual(res["trades_built"], 3)  # 1 NVDA Long + 1 TSLA Long + 1 TSLA Short

        # Verify Calendar tiles sum realized P&L from `lot_matches` by `close_date_et`!
        cal = self.db.get_calendar_month(2026, 11, pnl_mode="gross")
        tile_by_date = {d["date"]: d for wk in cal["weeks"] for d in wk["days"] if d["in_month"]}
        self.assertIsNone(tile_by_date["2026-11-16"]["pnl"])  # Orphan close quarantined!
        self.assertAlmostEqual(tile_by_date["2026-11-17"]["pnl"], 500.00, places=2)
        self.assertAlmostEqual(tile_by_date["2026-11-18"]["pnl"], 400.00, places=2)
        self.assertAlmostEqual(tile_by_date["2026-11-19"]["pnl"], 650.00, places=2)  # +200 Long + +450 Short

        # Day Drill-Down on Nov 17 reconciles 100% with Calendar tile (+500 gross / +499.90 net)
        d17 = self.db.get_day_detail("2026-11-17", pnl_mode="net")
        self.assertAlmostEqual(d17["summary"]["day_pnl"], 499.90, places=2)
        self.assertTrue(d17["trades"][0]["is_partial_multiday"])

        # Largest-remainder pro-rata fee conservation check
        splits = allocate_pro_rata(Decimal("0.01"), [Decimal("1"), Decimal("1"), Decimal("1")], Decimal("0.0001"))
        self.assertEqual(sum(splits), Decimal("0.0100"))


class TestSchwabReadOnlySyncAndCrossSourceMerge(SandboxedJournalTestCase):
    def test_expired_token_is_strictly_readonly_and_non_blocking(self) -> None:
        tok_file = self.tmp_path / "schwab_token.json"
        cfg_file = self.tmp_path / "enforcer_config.json"
        tok_payload = {
            "creation_timestamp": 1700000000,
            "token": {
                "access_token": "expired_tok_value",
                "refresh_token": "ref_tok_value",
                "expires_at": int(time.time()) - 3600,
            },
        }
        tok_bytes_before = json.dumps(tok_payload, indent=2).encode("utf-8")
        tok_file.write_bytes(tok_bytes_before)
        cfg_file.write_text(json.dumps({"brokers": {"SCHWAB": {"selected_account_id": "HASH123"}}}), encoding="utf-8")

        http_calls = []

        def _forbidden_http(url: str, tok: str):
            http_calls.append(url)
            raise AssertionError("Should NEVER make HTTP calls when token is expired!")

        adapter = SchwabSyncAdapter(
            token_path=str(tok_file),
            config_path=str(cfg_file),
            http_get_fn=_forbidden_http,
            enforcer_running_fn=lambda: False,
        )
        res = adapter.sync_recent(self.db)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "token_expired")
        self.assertEqual(len(http_calls), 0)
        # Byte-for-byte unchanged token file!
        self.assertEqual(tok_file.read_bytes(), tok_bytes_before)

    def test_bracket_orders_to_transactions_to_tos_csv_inplace_merge_preserves_notes(self) -> None:
        tok_file = self.tmp_path / "schwab_token.json"
        cfg_file = self.tmp_path / "enforcer_config.json"
        tok_file.write_text(
            json.dumps({"token": {"access_token": "valid_tok", "expires_at": int(time.time()) + 1800}}),
            encoding="utf-8",
        )
        cfg_file.write_text(
            json.dumps({"brokers": {"SCHWAB": {"selected_account_id": "ACCTHASH999999999999"}}}),
            encoding="utf-8",
        )

        # Phase A: Intraday Schwab /orders has entry (partially filled CANCELED) + nested bracket child exit (provisional fees)
        orders_stage1 = [
            {
                "orderId": 501,
                "status": "CANCELED",
                "filledQuantity": 100,
                "orderLegCollection": [
                    {"legId": 1, "instruction": "BUY", "positionEffect": "OPENING", "instrument": {"assetType": "EQUITY", "symbol": "AMD"}}
                ],
                "orderActivityCollection": [
                    {"activityType": "EXECUTION", "activityId": 9001, "executionLegs": [{"legId": 1, "quantity": 100, "price": 140.00, "time": "2026-11-20T14:35:10+0000"}]}
                ],
                "childOrderStrategies": [
                    {
                        "orderId": 502,
                        "status": "FILLED",
                        "filledQuantity": 100,
                        "orderLegCollection": [
                            {"legId": 1, "instruction": "SELL", "positionEffect": "CLOSING", "instrument": {"assetType": "EQUITY", "symbol": "AMD"}}
                        ],
                        "orderActivityCollection": [
                            {"activityType": "EXECUTION", "activityId": 9002, "executionLegs": [{"legId": 1, "quantity": 100, "price": 142.50, "time": "2026-11-20T14:42:20+0000"}]}
                        ],
                    }
                ],
            }
        ]
        tx_stage1: list = []

        def _mock_http_stage1(url: str, tok: str):
            if "/accounts/accountNumbers" in url:
                return 200, [{"accountNumber": "88888101", "hashValue": "ACCTHASH999999999999"}]
            if "/transactions?" in url:
                return 200, tx_stage1
            if "/orders?" in url:
                return 200, orders_stage1
            return 404, None

        adapter1 = SchwabSyncAdapter(
            token_path=str(tok_file),
            config_path=str(cfg_file),
            http_get_fn=_mock_http_stage1,
            enforcer_running_fn=lambda: True,
        )
        r1 = adapter1.sync_recent(self.db, lookback_days=3)
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["new_fills"], 2)

        d1 = self.db.get_day_detail("2026-11-20")
        self.assertEqual(len(d1["trades"]), 1)
        tid_orig = d1["trades"][0]["trade_id"]
        self.assertEqual(d1["trades"][0]["fees_status"], "provisional")
        self.assertAlmostEqual(d1["summary"]["net_pnl"], 250.00, places=2)

        # User writes a trade note immediately after intraday sync!
        self.db.save_trade_annotation(tid_orig, notes="Held runner to R2 target", tags=["Bracket"])

        # Phase B: Schwab /transactions settles with $0.18 regulatory fee
        tx_stage1.extend(
            [
                {
                    "activityId": 77001,
                    "orderId": 501,
                    "type": "TRADE",
                    "time": "2026-11-20T14:35:10+0000",
                    "transferItems": [
                        {"instrument": {"assetType": "EQUITY", "symbol": "AMD"}, "amount": 100, "price": 140.00, "positionEffect": "OPENING"}
                    ],
                },
                {
                    "activityId": 77002,
                    "orderId": 502,
                    "type": "TRADE",
                    "time": "2026-11-20T14:42:20+0000",
                    "transferItems": [
                        {"feeType": "TAF_FEE", "instrument": {"assetType": "CURRENCY"}, "cost": -0.18},
                        {"instrument": {"assetType": "EQUITY", "symbol": "AMD"}, "amount": -100, "price": 142.50, "positionEffect": "CLOSING"},
                    ],
                },
            ]
        )
        r2 = adapter1.sync_recent(self.db, lookback_days=3)
        self.assertEqual(r2["new_fills"], 0)
        self.assertEqual(r2["upgraded_fills"], 2)

        # Phase C: Next week user ALSO scans TOS CSV folder containing 11/20 AMD fills (±1s skew!)
        tos_dir = self.tmp_path / "tos_overlap"
        tos_dir.mkdir()
        (tos_dir / "2026-11-20-AccountStatement.csv").write_text(
            _build_tos_csv(
                "*****101SCHW",
                "since 11/20/26 through 11/20/26",
                cb_rows=[
                    '11/20/26,09:35:11,TRD,="301",BOT +100 AMD @140.00,,,-14000.00,1000.00',
                    '11/20/26,09:42:21,TRD,="302",SOLD -100 AMD @142.50,-0.18,,14250.00,1000.00',
                ],
                ath_rows_newest_first=[
                    ',11/20/26 09:42:21,STOCK,SELL,-100,TO CLOSE,AMD,142.50,,,STOCK,142.50,LMT',
                    ',11/20/26 09:35:11,STOCK,BUY,+100,TO OPEN,AMD,140.00,,,STOCK,140.00,LMT',
                ],
            ),
            encoding="utf-8-sig",
        )
        r3 = self.db.import_tos_folder(str(tos_dir))
        self.assertEqual(r3["new_fills"], 0)
        self.assertEqual(r3["skipped_fills"], 2)

        d_final = self.db.get_day_detail("2026-11-20")
        self.assertEqual(len(d_final["trades"]), 1)
        self.assertEqual(d_final["trades"][0]["trade_id"], tid_orig)
        self.assertEqual(d_final["trades"][0]["fees_status"], "final")
        self.assertAlmostEqual(d_final["summary"]["net_pnl"], 249.82, places=2)
        self.assertEqual(d_final["trades"][0]["notes"], "Held runner to R2 target")

        # Also verify Webull adapter without config reports not_configured cleanly in sandbox
        wb = WebullSyncAdapter(config_path=str(self.tmp_path / "missing_wb_config.json"))
        self.assertFalse(wb.get_status()["ready"])


class TestStatisticalFormulas(SandboxedJournalTestCase):
    def test_student_t_table_benchmarks(self) -> None:
        # Standard t-distribution critical values for df = 10:
        # P(T_10 >= 1.81246) == 0.0500; P(T_10 >= 2.22814) == 0.0250
        self.assertAlmostEqual(student_t_one_tailed_pvalue(1.81246, 10), 0.05, places=4)
        self.assertAlmostEqual(student_t_one_tailed_pvalue(2.22814, 10), 0.025, places=4)
        self.assertAlmostEqual(student_t_one_tailed_pvalue(0.0, 10), 0.5, places=6)

    def test_sqn_kelly_kratio_pf_streaks_and_gross_net_toggle(self) -> None:
        # 4 closed trades with known net P&Ls: +100, +200, -50, +150 (comm/fees = $10 each => gross +110, +210, -40, +160)
        trade_specs = [
            ("2026-11-16", "09:35:00", "09:40:00", "10.00", "11.10"),  # gross +110, net +100 (hold 300s)
            ("2026-11-17", "10:05:00", "10:15:00", "20.00", "22.10"),  # gross +210, net +200 (hold 600s)
            ("2026-11-18", "12:00:00", "12:02:00", "30.00", "29.60"),  # gross -40,  net -50  (hold 120s)
            ("2026-11-19", "15:10:00", "15:25:00", "15.00", "16.60"),  # gross +160, net +150 (hold 900s)
        ]
        execs = []
        for idx, (d_s, t_in, t_out, p_in, p_out) in enumerate(trade_specs):
            execs.append(
                {
                    "account": "SCHWAB_101",
                    "exec_time_utc": et_str_to_utc_iso(f"{d_s} {t_in}"),
                    "exec_time_et": f"{d_s} {t_in}",
                    "trade_date_et": d_s,
                    "symbol": "SPY",
                    "underlying": "SPY",
                    "asset_type": "EQUITY",
                    "multiplier": Decimal("1"),
                    "side": "BUY",
                    "pos_effect": "TO OPEN",
                    "qty": Decimal("100"),
                    "price": Decimal(p_in),
                    "commission": Decimal("5.00"),
                    "fees": Decimal("0"),
                    "fees_status": "final",
                    "source": "tos_csv",
                    "source_key": f"tos1|stat_b_{idx}",
                }
            )
            execs.append(
                {
                    "account": "SCHWAB_101",
                    "exec_time_utc": et_str_to_utc_iso(f"{d_s} {t_out}"),
                    "exec_time_et": f"{d_s} {t_out}",
                    "trade_date_et": d_s,
                    "symbol": "SPY",
                    "underlying": "SPY",
                    "asset_type": "EQUITY",
                    "multiplier": Decimal("1"),
                    "side": "SELL",
                    "pos_effect": "TO CLOSE",
                    "qty": Decimal("100"),
                    "price": Decimal(p_out),
                    "commission": Decimal("0"),
                    "fees": Decimal("5.00"),
                    "fees_status": "final",
                    "source": "tos_csv",
                    "source_key": f"tos1|stat_s_{idx}",
                }
            )
        self.db.ingest_executions(execs)

        st_net = self.db.get_detailed_stats(pnl_mode="net")["metrics"]
        st_gross = self.db.get_detailed_stats(pnl_mode="gross")["metrics"]

        self.assertAlmostEqual(st_net["total_pnl"], 400.00, places=2)
        self.assertAlmostEqual(st_gross["total_pnl"], 440.00, places=2)
        self.assertAlmostEqual(st_net["profit_factor"], 450.0 / 50.0, places=2)  # 9.00
        self.assertEqual(st_net["max_consecutive_wins"], 2)
        self.assertEqual(st_net["max_consecutive_losses"], 1)
        self.assertEqual(st_net["avg_hold_win_seconds"], 600)
        self.assertEqual(st_net["avg_hold_loss_seconds"], 120)

        # Manual SQN check on [100, 200, -50, 150]: mean=100, sample var = ((0 + 10000 + 22500 + 2500)/3) = 35000/3 => s = 108.012345
        expected_s = math.sqrt(35000.0 / 3.0)
        expected_sqn = math.sqrt(4.0) * (100.0 / expected_s)
        self.assertAlmostEqual(st_net["trade_pnl_std_dev"], round(expected_s, 2), places=2)
        self.assertAlmostEqual(st_net["sqn"], round(expected_sqn, 2), places=2)

        # Manual Kelly %: W = 3/4 = 0.75, AvgWin = 150, AvgLoss = 50 => R = 3.0 => 0.75 - 0.25/3 = 2/3 = 66.67%
        self.assertAlmostEqual(st_net["kelly_pct"], 66.67, places=2)
        self.assertIsNotNone(st_net["k_ratio"])
        self.assertGreater(st_net["k_ratio"], 0.0)
        self.assertIsNone(st_net["avg_mae"])
        self.assertIsNone(st_net["avg_mfe"])


class TestLocalhostHTTPServerSecurityAndAPI(SandboxedJournalTestCase):
    def test_http_api_security_no_cdns_and_exclusive_bind(self) -> None:
        sandbox_cfg = str(self.tmp_path / "sandbox_enforcer_config.json")
        sandbox_tok = str(self.tmp_path / "sandbox_schwab_token.json")
        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            config_path=sandbox_cfg,
            token_path=sandbox_tok,
        )
        port = ctx.bound_port
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            # 1. Windows double-bind guard: attempting to bind a second server on the exact same port MUST fail!
            with self.assertRaises(RuntimeError):
                create_journal_server(
                    db_path=self.db_path,
                    port=port,
                    max_port_tries=1,
                    config_path=sandbox_cfg,
                    token_path=sandbox_tok,
                )

            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{port}"

            # 2. Root HTML contains zero external http(s) URLs & has strict CSP header
            with opener.open(f"{base}/", timeout=3.0) as resp:
                self.assertEqual(resp.status, 200)
                csp = resp.headers.get("Content-Security-Policy") or ""
                self.assertIn("default-src 'self'", csp)
                html = resp.read().decode("utf-8")
                ext_urls = re.findall(r"https?://[^\s\"'<>]+", html)
                self.assertEqual(ext_urls, [], f"External URLs found in dashboard HTML: {ext_urls}")

            # 3. Missing X-Journal-Token on /api/stats -> 403 Forbidden
            req_no_tok = urllib.request.Request(f"{base}/api/stats")
            with self.assertRaises(urllib.error.HTTPError) as cm1:
                opener.open(req_no_tok, timeout=3.0)
            self.assertEqual(cm1.exception.code, 403)
            cm1.exception.close()

            # 4. Spoofed Host header (DNS rebinding guard) -> 403 Forbidden
            req_bad_host = urllib.request.Request(
                f"{base}/api/ping",
                headers={"Host": "attacker.example.com"},
            )
            with self.assertRaises(urllib.error.HTTPError) as cm2:
                opener.open(req_bad_host, timeout=3.0)
            self.assertEqual(cm2.exception.code, 403)
            cm2.exception.close()

            # 5. Authenticated Daily Note POST & Day Drill-Down GET round-trip
            note_body = json.dumps(
                {"notes": "Stayed disciplined at 10:30 cutoff", "tags": ["A+", "Cutoff"], "mood_discipline": "Focused"}
            ).encode("utf-8")
            req_post = urllib.request.Request(
                f"{base}/api/day/2026-11-20/notes",
                data=note_body,
                method="POST",
                headers={
                    "X-Journal-Token": ctx.csrf_token,
                    "Content-Type": "application/json",
                },
            )
            with opener.open(req_post, timeout=3.0) as resp_p:
                self.assertEqual(resp_p.status, 200)
                saved_j = json.loads(resp_p.read().decode("utf-8"))
                self.assertTrue(saved_j["ok"])
                self.assertEqual(saved_j["daily_note"]["tags"], ["A+", "Cutoff"])

            req_day = urllib.request.Request(
                f"{base}/api/day/2026-11-20",
                headers={"X-Journal-Token": ctx.csrf_token},
            )
            with opener.open(req_day, timeout=3.0) as resp_d:
                day_j = json.loads(resp_d.read().decode("utf-8"))
                self.assertEqual(day_j["daily_note"]["notes"], "Stayed disciplined at 10:30 cutoff")
                self.assertEqual(day_j["daily_note"]["mood_discipline"], "Focused")
        finally:
            server.shutdown()
            server.server_close()


class TestAuditRegressionEdgeCases(SandboxedJournalTestCase):
    def test_multileg_option_spread_comma_price_and_comma_strike_rad_expiration(self) -> None:
        d = self.tmp_path / "spread_test"
        d.mkdir()
        (d / "2026-11-20-AccountStatement.csv").write_text(
            _build_tos_csv(
                "*****101SCHW",
                "since 11/20/26 through 11/20/26",
                cb_rows=[
                    '11/20/26,09:31:00,TRD,="11","BOT +10 NFLX @1,050.25 NASDAQ",,-0.50,"-10,502.50",1000.00',
                    '11/20/26,09:35:00,TRD,="12","SOLD -10 NFLX @1,055.25",-.15,-0.50,"10,552.50",1000.00',
                    '11/20/26,10:00:00,TRD,="13",BOT +1 VERTICAL SPX 100 20 NOV 26 6000/6005 CALL @1.40 CBOE,-0.04,-1.30,-140.00,1000.00',
                    '11/20/26,16:00:00,RAD,="14","REMOVAL OF OPTION DUE TO EXPIRATION -1.0 SPX 100 20 NOV 26 6,000 CALL",,,0.00,1000.00',
                    '11/20/26,16:00:00,RAD,="15","REMOVAL OF OPTION DUE TO EXPIRATION +1.0 SPX 100 20 NOV 26 6,005 CALL",,,0.00,1000.00',
                ],
                ath_rows_newest_first=[
                    ',11/20/26 10:00:00,VERTICAL,SELL,-1,TO OPEN,SPX,2.10,20 NOV 26,6005,CALL,1.40,LMT',
                    ',11/20/26 10:00:00,VERTICAL,BUY,+1,TO OPEN,SPX,3.50,20 NOV 26,6000,CALL,1.40,LMT',
                    ',11/20/26 09:35:00,STOCK,SELL,-10,TO CLOSE,NFLX,1055.25,,,STOCK,1055.25,LMT',
                    ',11/20/26 09:31:00,STOCK,BUY,+10,TO OPEN,NFLX,1050.25,,,STOCK,1050.25,LMT',
                ],
            ),
            encoding="utf-8-sig",
        )
        res = self.db.import_tos_folder(str(d))
        self.assertEqual(res["warnings_count"], 0)
        self.assertEqual(res["trades_built"], 3)  # NFLX + 2 expired SPX legs
        st = self.db.get_detailed_stats()["metrics"]
        # Commissions: 0.50 + 0.50 + 1.30 = 2.30; Reg fees: 0.15 + 0.04 = 0.19 => total 2.49
        self.assertAlmostEqual(st["total_commissions"], 2.30, places=2)
        self.assertAlmostEqual(st["total_fees"], 0.19, places=2)
        # Verify BOTH legs of the SPX vertical spread received equal pro-rata split ($0.65 comm + $0.02 fee each)
        day_detail = self.db.get_day_detail("2026-11-20")
        spx_legs = [t for t in day_detail["trades"] if t["symbol"].startswith("SPX ")]
        self.assertEqual(len(spx_legs), 2)
        for leg in spx_legs:
            self.assertAlmostEqual(leg["commissions"], 0.65, places=2)
            self.assertAlmostEqual(leg["fees"], 0.02, places=2)

    def test_ticker_filter_does_not_collide_with_prefix_siblings(self) -> None:
        execs = []
        for idx, (sym, asset_t, und, mult) in enumerate(
            [
                ("BA", "EQUITY", "BA", Decimal("1")),
                ("BABA", "EQUITY", "BABA", Decimal("1")),
                ("BAC", "EQUITY", "BAC", Decimal("1")),
                ("BA 261120C200", "OPTION", "BA", Decimal("100")),
            ]
        ):
            execs.append(
                {
                    "account": "SCHWAB_101",
                    "exec_time_utc": "2026-11-20T14:35:00Z",
                    "exec_time_et": "2026-11-20 09:35:00",
                    "trade_date_et": "2026-11-20",
                    "symbol": sym,
                    "underlying": und,
                    "asset_type": asset_t,
                    "multiplier": mult,
                    "side": "BUY",
                    "pos_effect": "TO OPEN",
                    "qty": Decimal("10"),
                    "price": Decimal("10.00"),
                    "commission": Decimal("0"),
                    "fees": Decimal("0"),
                    "fees_status": "final",
                    "source": "tos_csv",
                    "source_key": f"tos1|pref_b_{idx}",
                }
            )
            execs.append(
                {
                    "account": "SCHWAB_101",
                    "exec_time_utc": "2026-11-20T14:40:00Z",
                    "exec_time_et": "2026-11-20 09:40:00",
                    "trade_date_et": "2026-11-20",
                    "symbol": sym,
                    "underlying": und,
                    "asset_type": asset_t,
                    "multiplier": mult,
                    "side": "SELL",
                    "pos_effect": "TO CLOSE",
                    "qty": Decimal("10"),
                    "price": Decimal("11.00"),
                    "commission": Decimal("0"),
                    "fees": Decimal("0"),
                    "fees_status": "final",
                    "source": "tos_csv",
                    "source_key": f"tos1|pref_s_{idx}",
                }
            )
        self.db.ingest_executions(execs)
        ba_stats = self.db.get_detailed_stats(symbol="BA")
        self.assertEqual(ba_stats["metrics"]["total_trades"], 2)  # ONLY BA equity + BA 261120C200, NOT BABA or BAC!

    def test_schwab_subsecond_ordering_and_redacted_partial_endpoint_failure(self) -> None:
        tok_file = self.tmp_path / "schwab_token.json"
        cfg_file = self.tmp_path / "enforcer_config.json"
        secret_hash = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        tok_file.write_text(
            json.dumps({"token": {"access_token": "tok_live", "expires_at": int(time.time()) + 1800}}),
            encoding="utf-8",
        )
        cfg_file.write_text(
            json.dumps({"brokers": {"SCHWAB": {"selected_account_id": secret_hash}}}),
            encoding="utf-8",
        )

        # Same-second BUY (.120) with 11-digit orderId '10000000001' and SELL TO CLOSE (.850) with 10-digit orderId '9999999999'
        # Lexicographic sort on orderId would invert them; sub-second epoch_us keeps BUY before SELL!
        orders_payload = [
            {
                "orderId": 9999999999,
                "status": "FILLED",
                "filledQuantity": 100,
                "orderLegCollection": [{"legId": 1, "instruction": "SELL", "positionEffect": "CLOSING", "instrument": {"assetType": "EQUITY", "symbol": "MSFT"}}],
                "orderActivityCollection": [{"activityType": "EXECUTION", "activityId": 2, "executionLegs": [{"legId": 1, "quantity": 100, "price": 412.00, "time": "2026-11-20T14:31:05.850+0000"}]}],
            },
            {
                "orderId": 10000000001,
                "status": "FILLED",
                "filledQuantity": 100,
                "orderLegCollection": [{"legId": 1, "instruction": "BUY", "positionEffect": "OPENING", "instrument": {"assetType": "EQUITY", "symbol": "MSFT"}}],
                "orderActivityCollection": [{"activityType": "EXECUTION", "activityId": 1, "executionLegs": [{"legId": 1, "quantity": 100, "price": 410.00, "time": "2026-11-20T14:31:05.120+0000"}]}],
            },
        ]

        def _mock_http(url: str, tok: str):
            if "/accounts/accountNumbers" in url:
                return 200, [{"accountNumber": "88888101", "hashValue": secret_hash}]
            if "/transactions?" in url:
                raise OSError(f"Simulated timeout on {url}")
            if "/orders?" in url:
                return 200, orders_payload
            return 404, None

        adapter = SchwabSyncAdapter(
            token_path=str(tok_file),
            config_path=str(cfg_file),
            http_get_fn=_mock_http,
            enforcer_running_fn=lambda: True,
        )
        res = adapter.sync_recent(self.db)
        self.assertTrue(res["ok"])
        self.assertEqual(res["trades_built"], 1)
        self.assertEqual(res["orphan_closes"], 0)
        self.assertEqual(res["open_trades"], 0)
        self.assertEqual(res["warnings_count"], 1)
        self.assertNotIn(secret_hash, json.dumps(res))


SAMPLE_WEBULL_HEADER = "Name,Symbol,Side,Status,Filled,Total Qty,Price,Avg Price,Time-in-Force,Placed Time,Filled Time"


def _build_webull_csv(rows: list[str]) -> bytes:
    return ("\n".join([SAMPLE_WEBULL_HEADER, *rows, ""])).encode("utf-8")


class TestSchemaV2SelfHealAndAccountIdempotency(SandboxedJournalTestCase):
    def test_canonicalize_account_is_idempotent_on_webull_hex_keys(self) -> None:
        wb_key = canonicalize_webull_account("WB_RAW_ACCT_99887766")
        self.assertRegex(wb_key, r"^WEBULL_[0-9A-F]{8}$")
        self.assertEqual(canonicalize_account(wb_key), wb_key)
        self.assertEqual(canonicalize_account("WEBULL_DEFAULT"), "WEBULL_DEFAULT")
        self.assertEqual(canonicalize_account("SCHWAB_202"), "SCHWAB_202")

    def test_v1_to_v2_self_heal_purges_corrupt_sync_rows_fixes_neg_tos_and_preserves_backup(self) -> None:
        v1_path = str(self.tmp_path / "legacy_v1.db")
        # Seed a DB, then inject the 3 historical v1 anomalies and reset user_version = 1
        seed_db = JournalDB(v1_path)
        seed_db.ingest_executions(
            [
                # Clean TOS buy + negative-priced single-leg TOS sell (Aug 17 anomaly)
                {
                    "account": "SCHWAB_202",
                    "exec_time_utc": "2026-08-17T13:35:00Z",
                    "exec_time_et": "2026-08-17 09:35:00",
                    "trade_date_et": "2026-08-17",
                    "symbol": "ABCD",
                    "underlying": "ABCD",
                    "asset_type": "EQUITY",
                    "multiplier": Decimal("1"),
                    "side": "BUY",
                    "pos_effect": "TO OPEN",
                    "qty": Decimal("100"),
                    "price": Decimal("7.50"),
                    "commission": Decimal("0"),
                    "fees": Decimal("0"),
                    "fees_status": "final",
                    "source": "tos_csv",
                    "source_key": "tos1|SCHWAB_202|2026-08-17 09:35:00|ABCD|EQUITY|BUY|100|7.5|0",
                },
                # Mixed day Dec 3: clean TOS By-Order 200 sh + redundant Schwab API 200 sh + $0 canceled order leg
                {
                    "account": "SCHWAB_202",
                    "exec_time_utc": "2026-12-03T14:35:00Z",
                    "exec_time_et": "2026-12-03 09:35:00",
                    "trade_date_et": "2026-12-03",
                    "symbol": "XYZ",
                    "underlying": "XYZ",
                    "asset_type": "EQUITY",
                    "multiplier": Decimal("1"),
                    "side": "BUY",
                    "pos_effect": "TO OPEN",
                    "qty": Decimal("200"),
                    "price": Decimal("10.00"),
                    "commission": Decimal("0"),
                    "fees": Decimal("0"),
                    "fees_status": "final",
                    "source": "tos_csv",
                    "source_key": "tos1|SCHWAB_202|2026-12-03 09:35:00|XYZ|EQUITY|BUY|200|10|0",
                },
                {
                    "account": "SCHWAB_202",
                    "exec_time_utc": "2026-12-03T14:40:00Z",
                    "exec_time_et": "2026-12-03 09:40:00",
                    "trade_date_et": "2026-12-03",
                    "symbol": "XYZ",
                    "underlying": "XYZ",
                    "asset_type": "EQUITY",
                    "multiplier": Decimal("1"),
                    "side": "SELL",
                    "pos_effect": "TO CLOSE",
                    "qty": Decimal("200"),
                    "price": Decimal("11.00"),
                    "commission": Decimal("0"),
                    "fees": Decimal("0.10"),
                    "fees_status": "final",
                    "source": "tos_csv",
                    "source_key": "tos1|SCHWAB_202|2026-12-03 09:40:00|XYZ|EQUITY|SELL|200|11|0",
                },
            ]
        )
        seed_db.save_daily_note("2026-12-03", "Keep this note across v2 heal", ["V2Test"], "Calm")

        # Directly inject v1 corruption rows + stamp user_version = 1
        raw_conn = sqlite3.connect(v1_path)
        try:
            with raw_conn:
                # 1) Negative TOS single-leg sell on Aug 17
                raw_conn.execute(
                    """
                    INSERT INTO executions (
                        exec_id, account, exec_time_utc, exec_time_et, trade_date_et, source_seq,
                        symbol, underlying, asset_type, multiplier, side, pos_effect, qty, price,
                        commission, fees, fees_status, source, raw_ref
                    ) VALUES (
                        'neg_eid_1', 'SCHWAB_202', '2026-08-17T13:40:00Z', '2026-08-17 09:40:00', '2026-08-17', 2,
                        'ABCD', 'ABCD', 'EQUITY', '1', 'SELL', 'TO CLOSE', '100', '-7.80',
                        '0', '0.05', 'final', 'tos_csv', '2026-08-17.csv:L10'
                    )
                    """
                )
                raw_conn.execute(
                    """
                    INSERT INTO exec_aliases (source, source_key, exec_id, created_at_utc)
                    VALUES ('tos_csv', 'tos1|SCHWAB_202|2026-08-17 09:40:00|ABCD|EQUITY|SELL|100|-7.8|0', 'neg_eid_1', '2026-08-17T13:40:00Z')
                    """
                )
                # 2) Bogus $0.00 schwab_orders canceled leg
                raw_conn.execute(
                    """
                    INSERT INTO executions (
                        exec_id, account, exec_time_utc, exec_time_et, trade_date_et, source_seq,
                        symbol, underlying, asset_type, multiplier, side, pos_effect, qty, price,
                        commission, fees, fees_status, source, raw_ref
                    ) VALUES (
                        'zero_ord_1', 'SCHWAB_202', '2026-12-03T14:41:00Z', '2026-12-03 09:41:00', '2026-12-03', 3,
                        'XYZ', 'XYZ', 'EQUITY', '1', 'SELL', 'TO CLOSE', '200', '0',
                        NULL, NULL, 'provisional', 'schwab_orders', 'schwab_ord:...999'
                    )
                    """
                )
                raw_conn.execute(
                    "INSERT INTO exec_aliases (source, source_key, exec_id, created_at_utc) VALUES ('schwab_orders', 'sc_ord1|zero', 'zero_ord_1', '2026-12-03T14:41:00Z')"
                )
                # 3) Stacked duplicate schwab_tx sub-fill on Dec 3
                raw_conn.execute(
                    """
                    INSERT INTO executions (
                        exec_id, account, exec_time_utc, exec_time_et, trade_date_et, source_seq,
                        symbol, underlying, asset_type, multiplier, side, pos_effect, qty, price,
                        commission, fees, fees_status, source, raw_ref
                    ) VALUES (
                        'dup_api_1', 'SCHWAB_202', '2026-12-03T14:35:02Z', '2026-12-03 09:35:02', '2026-12-03', 4,
                        'XYZ', 'XYZ', 'EQUITY', '1', 'BUY', 'TO OPEN', '200', '10.00',
                        '0', '0', 'final', 'schwab_tx', 'schwab_tx:...111'
                    )
                    """
                )
                raw_conn.execute(
                    "INSERT INTO exec_aliases (source, source_key, exec_id, created_at_utc) VALUES ('schwab_tx', 'sc_tx1|dup', 'dup_api_1', '2026-12-03T14:35:02Z')"
                )
                raw_conn.execute("PRAGMA user_version = 1;")
        finally:
            raw_conn.close()

        # Re-open via JournalDB -> triggers automatic v1 -> v2 heal + backup inside backups/!
        healed_db = JournalDB(v1_path)
        bak_path = os.path.join(os.path.dirname(v1_path), JOURNAL_BACKUPS_DIR_NAME, os.path.basename(v1_path) + ".pre_v2.bak")
        self.assertTrue(os.path.isfile(bak_path))

        c_check = healed_db._connect()
        try:
            self.assertEqual(c_check.execute("PRAGMA user_version").fetchone()[0], 2)
            self.assertEqual(
                c_check.execute("SELECT COUNT(*) FROM executions WHERE exec_id IN ('zero_ord_1', 'dup_api_1')").fetchone()[0],
                0,
            )
            fixed_prc = c_check.execute("SELECT price FROM executions WHERE exec_id = 'neg_eid_1'").fetchone()[0]
            self.assertEqual(fixed_prc, "7.8")
        finally:
            c_check.close()

        # Aug 17 trade is now +$30.00 gross / +$29.95 net (instead of -$1,530!)
        aug17 = healed_db.get_day_detail("2026-08-17")
        self.assertAlmostEqual(aug17["summary"]["net_pnl"], 29.95, places=2)
        # Dec 3 trade is +$199.90 net with daily note intact and 0 open/orphan shares
        dec3 = healed_db.get_day_detail("2026-12-03")
        self.assertAlmostEqual(dec3["summary"]["net_pnl"], 199.90, places=2)
        self.assertEqual(dec3["daily_note"]["notes"], "Keep this note across v2 heal")

        # Re-importing the negative-price TOS CSV after heal skips cleanly via updated positive alias
        aug_csv = _build_tos_csv(
            "*****202SCHW",
            "since 8/17/26 through 8/17/26",
            cb_rows=[
                '8/17/26,09:35:00,TRD,="1",BOT +100 ABCD @7.50,,,-750.00,1000.00',
                '8/17/26,09:40:00,TRD,="2",SOLD -100 ABCD @7.80,-0.05,,780.00,1000.00',
            ],
            ath_rows_newest_first=[
                ',8/17/26 09:40:00,STOCK,SELL,-100,TO CLOSE,ABCD,-7.80,,,STOCK,-7.80,MKT',
                ',8/17/26 09:35:00,STOCK,BUY,+100,TO OPEN,ABCD,7.50,,,STOCK,7.50,MKT',
            ],
        ).encode("utf-8")
        reimp = healed_db.import_csv_files([("2026-08-17-AccountStatement.csv", aug_csv)], force_rescan=True)
        self.assertEqual(reimp["new_fills"], 0)
        self.assertEqual(reimp["skipped_fills"], 2)

        # Second open must NOT overwrite .pre_v2.bak
        sentinel_bytes = pathlib.Path(bak_path).read_bytes()
        _ = JournalDB(v1_path)
        self.assertEqual(pathlib.Path(bak_path).read_bytes(), sentinel_bytes)


class TestSchwabSyncFixesAndBidirectionalReconciler(SandboxedJournalTestCase):
    def test_ulp_subpenny_matcher_floor_and_canceled_zero_price_order_rejection(self) -> None:
        # 4-dp TOS vs 6-dp Schwab matches within 1 ULP, while 2-dp $10.50 vs $10.51 NEVER matches
        self.assertTrue(_prices_match_ulp("0.8036", "0.803596", min_scale=4))
        self.assertTrue(_prices_match_ulp("0.79896", "0.798956", min_scale=4))
        self.assertFalse(_prices_match_ulp("10.50", "10.51", min_scale=4))

        # Step 1: Import TOS CSV with 4-dp rounded price 0.8036
        tos_bytes = _build_tos_csv(
            "*****202SCHW",
            "since 12/1/26 through 12/1/26",
            cb_rows=[
                '12/1/26,09:31:00,TRD,="1","BOT +1,000 DELT @.7500",,,-750.00,1000.00',
                '12/1/26,09:35:00,TRD,="2","SOLD -1,000 DELT @.8036",-0.12,,803.60,1000.00',
            ],
            ath_rows_newest_first=[
                ',12/1/26 09:35:00,STOCK,SELL,-1000,TO CLOSE,DELT,.8036,,,STOCK,.8036,LMT',
                ',12/1/26 09:31:00,STOCK,BUY,+1000,TO OPEN,DELT,.7500,,,STOCK,.7500,LMT',
            ],
        ).encode("utf-8")
        self.db.import_csv_files([("2026-12-01-AccountStatement.csv", tos_bytes)])

        # Step 2: Run Sync Schwab with 6-dp 0.803596 in /transactions PLUS a CANCELED $0.00 leg in /orders
        tok_file = self.tmp_path / "schwab_token.json"
        cfg_file = self.tmp_path / "enforcer_config.json"
        tok_file.write_text(
            json.dumps({"token": {"access_token": "tok_ok", "expires_at": int(time.time()) + 1800}}),
            encoding="utf-8",
        )
        cfg_file.write_text(json.dumps({"brokers": {"SCHWAB": {"selected_account_id": "H202"}}}), encoding="utf-8")

        tx_payload = [
            {
                "activityId": 8801,
                "orderId": 701,
                "type": "TRADE",
                "time": "2026-12-01T14:31:00+0000",
                "transferItems": [{"instrument": {"assetType": "EQUITY", "symbol": "DELT"}, "amount": 1000, "price": 0.75, "positionEffect": "OPENING"}],
            },
            {
                "activityId": 8802,
                "orderId": 702,
                "type": "TRADE",
                "time": "2026-12-01T14:35:00+0000",
                "transferItems": [
                    {"feeType": "TAF_FEE", "instrument": {"assetType": "CURRENCY"}, "cost": -0.12},
                    {"instrument": {"assetType": "EQUITY", "symbol": "DELT"}, "amount": -1000, "price": 0.803596, "positionEffect": "CLOSING"},
                ],
            },
        ]
        ord_payload = [
            {
                "orderId": 799,
                "status": "CANCELED",
                "filledQuantity": 0,
                "orderLegCollection": [{"legId": 1, "instruction": "BUY", "positionEffect": "OPENING", "instrument": {"assetType": "EQUITY", "symbol": "DELT"}}],
                "orderActivityCollection": [
                    {
                        "activityType": "EXECUTION",
                        "executionType": "CANCELED",
                        "activityId": 999,
                        "executionLegs": [{"legId": 1, "quantity": 1000, "price": 0.0, "time": "2026-12-01T14:36:00+0000"}],
                    }
                ],
            }
        ]

        def _mock_http(url: str, tok: str):
            if "/accounts/accountNumbers" in url:
                return 200, [{"accountNumber": "99999202", "hashValue": "H202"}]
            if "/transactions?" in url:
                return 200, tx_payload
            if "/orders?" in url:
                return 200, ord_payload
            return 404, None

        adapter = SchwabSyncAdapter(
            token_path=str(tok_file),
            config_path=str(cfg_file),
            http_get_fn=_mock_http,
            enforcer_running_fn=lambda: False,
        )
        sync_res = adapter.sync_recent(self.db, lookback_days=14)
        self.assertTrue(sync_res["ok"])
        self.assertEqual(sync_res["new_fills"], 0)
        self.assertEqual(sync_res["skipped_fills"], 2)

        d_dec1 = self.db.get_day_detail("2026-12-01")
        self.assertEqual(d_dec1["summary"]["total_trades"], 1)
        self.assertAlmostEqual(d_dec1["summary"]["net_pnl"], 53.48, places=2)

    def test_cross_source_by_order_tos_vs_schwab_subfills_bidirectional_commutativity(self) -> None:
        by_order_tos = _build_tos_csv(
            "*****202SCHW",
            "since 12/3/26 through 12/3/26",
            cb_rows=[
                '12/3/26,09:31:00,TRD,="1",BOT +1,000 GAMM @1.00,,,-1000.00,1000.00',
                '12/3/26,09:35:00,TRD,="2",SOLD -400 GAMM @1.10,-0.04,,440.00,1000.00',
                '12/3/26,09:35:02,TRD,="3",SOLD -600 GAMM @1.20,-0.06,,720.00,1000.00',
            ],
            ath_rows_newest_first=[
                ',12/3/26 09:35:02,STOCK,SELL,-1000,TO CLOSE,GAMM,1.16,,,STOCK,1.16,LMT',
                ',12/3/26 09:31:00,STOCK,BUY,+1000,TO OPEN,GAMM,1.00,,,STOCK,1.00,LMT',
            ],
        ).encode("utf-8")

        tok_file = self.tmp_path / "tok.json"
        cfg_file = self.tmp_path / "cfg.json"
        tok_file.write_text(json.dumps({"token": {"access_token": "t", "expires_at": int(time.time()) + 1800}}), encoding="utf-8")
        cfg_file.write_text(json.dumps({"brokers": {"SCHWAB": {"selected_account_id": "H202"}}}), encoding="utf-8")

        tx_subfills = [
            {"activityId": 1, "orderId": 10, "type": "TRADE", "time": "2026-12-03T14:31:00+0000", "transferItems": [{"instrument": {"assetType": "EQUITY", "symbol": "GAMM"}, "amount": 1000, "price": 1.00, "positionEffect": "OPENING"}]},
            {"activityId": 2, "orderId": 11, "type": "TRADE", "time": "2026-12-03T14:35:00+0000", "transferItems": [{"feeType": "TAF_FEE", "instrument": {"assetType": "CURRENCY"}, "cost": -0.04}, {"instrument": {"assetType": "EQUITY", "symbol": "GAMM"}, "amount": -400, "price": 1.10, "positionEffect": "CLOSING"}]},
            {"activityId": 3, "orderId": 11, "type": "TRADE", "time": "2026-12-03T14:35:02+0000", "transferItems": [{"feeType": "TAF_FEE", "instrument": {"assetType": "CURRENCY"}, "cost": -0.06}, {"instrument": {"assetType": "EQUITY", "symbol": "GAMM"}, "amount": -600, "price": 1.20, "positionEffect": "CLOSING"}]},
        ]

        def _mock_http(url: str, tok: str):
            if "/accounts/accountNumbers" in url:
                return 200, [{"accountNumber": "99999202", "hashValue": "H202"}]
            if "/transactions?" in url:
                return 200, tx_subfills
            if "/orders?" in url:
                return 200, []
            return 404, None

        adapter = SchwabSyncAdapter(str(tok_file), str(cfg_file), _mock_http, lambda: False)

        # Direction A: TOS By-Order first -> Sync Schwab sub-fills second
        db_a = JournalDB(str(self.tmp_path / "dir_a.db"))
        db_a.import_csv_files([("tos_dec3.csv", by_order_tos)])
        adapter.sync_recent(db_a, lookback_days=14)

        # Direction B: Sync Schwab sub-fills first -> TOS By-Order second
        db_b = JournalDB(str(self.tmp_path / "dir_b.db"))
        adapter.sync_recent(db_b, lookback_days=14)
        db_b.import_csv_files([("tos_dec3.csv", by_order_tos)])

        da = db_a.get_day_detail("2026-12-03")
        db_res = db_b.get_day_detail("2026-12-03")
        self.assertEqual(da["summary"]["total_trades"], 1)
        self.assertEqual(db_res["summary"]["total_trades"], 1)
        self.assertEqual(len(da["trades"][0]["executions"]), 3)
        self.assertEqual(len(db_res["trades"][0]["executions"]), 3)
        self.assertAlmostEqual(da["summary"]["net_pnl"], 159.90, places=2)
        self.assertAlmostEqual(db_res["summary"]["net_pnl"], 159.90, places=2)


class TestWebullCSVImporterAndAccountUnification(SandboxedJournalTestCase):
    def test_webull_overlapping_csvs_cancelled_partials_options_quarantine_and_rekey(self) -> None:
        # Part 1: Sub-penny equity + Cancelled partial fill (Filled=150 of 300) + OCC option + active working partial + unknown combo
        part1 = _build_webull_csv(
            [
                # Equity round-trip using a Cancelled partial exit (with blank Filled Time fallback!) + remaining exit
                " Rocket Lab ,RKLB,Buy,Filled,300,300,4.15505,4.1550500000,DAY,08/25/2026 09:31:00 EDT,08/25/2026 09:31:01 EDT",
                "Rocket Lab USA,RKLB,Sell,Cancelled,150,300,@4.50,4.5050500000,DAY,08/25/2026 09:35:04 EDT,",
                "Rocket Lab USA,RKLB,Sell,Filled,150,150,4.60,4.6050500000,DAY,08/25/2026 09:36:00 EDT,08/25/2026 09:36:01 EDT",
                # OCC Option round-trip (2 contracts * 100x multiplier: buy @ 1.25, sell @ 1.75 => +$100.00)
                "TSLA 250C,TSLA261218C00250000,Buy,Filled,2,2,1.25,1.25,DAY,08/25/2026 10:00:00 EDT,08/25/2026 10:00:01 EDT",
                "TSLA 250C,TSLA261218C00250000,Sell,Filled,2,2,1.75,1.75,DAY,08/25/2026 10:05:00 EDT,08/25/2026 10:05:02 EDT",
                # Working active partial -> must defer to pending_partials, NOT ingest early!
                "Apple Inc,AAPL,Buy,Partial Filled,25,100,220.00,220.00,DAY,08/25/2026 10:10:00 EDT,08/25/2026 10:10:03 EDT",
                # Unrecognized / combo symbol -> fail-closed quarantine, NEVER 1x equity!
                "SPX Vertical Spread,SPX_VERT_6000_6005,Buy,Filled,1,1,1.40,1.40,DAY,08/25/2026 10:15:00 EDT,08/25/2026 10:15:01 EDT",
            ]
        )
        # Superset file with slightly different cosmetic Name column ("Rocket Lab Corp") + 1 new day trade
        superset = _build_webull_csv(
            [
                "Rocket Lab Corp,RKLB,Buy,Filled,300,300,4.15505,4.1550500000,DAY,08/25/2026 09:31:00 EDT,08/25/2026 09:31:01 EDT",
                "Rocket Lab Corp,RKLB,Sell,Cancelled,150,300,@4.50,4.5050500000,DAY,08/25/2026 09:35:04 EDT,",
                "Rocket Lab Corp,RKLB,Sell,Filled,150,150,4.60,4.6050500000,DAY,08/25/2026 09:36:00 EDT,08/25/2026 09:36:01 EDT",
                "TSLA 250C,TSLA261218C00250000,Buy,Filled,2,2,1.25,1.25,DAY,08/25/2026 10:00:00 EDT,08/25/2026 10:00:01 EDT",
                "TSLA 250C,TSLA261218C00250000,Sell,Filled,2,2,1.75,1.75,DAY,08/25/2026 10:05:00 EDT,08/25/2026 10:05:02 EDT",
                "NVIDIA,NVDA,Short,Filled,100,100,130.00,130.00,DAY,08/26/2026 09:35:00 EDT,08/26/2026 09:35:01 EDT",
                "NVIDIA,NVDA,Buy to Cover,Filled,100,100,128.50,128.50,DAY,08/26/2026 09:40:00 EDT,08/26/2026 09:40:01 EDT",
            ]
        )

        # 1. Import part1 under WEBULL_DEFAULT (0 accounts configured initially)
        r1 = self.db.import_csv_files([("wb_part1.csv", part1)], webull_account="WEBULL_DEFAULT")
        self.assertEqual(r1["new_fills"], 5)
        self.assertEqual(r1["pending_partials_count"], 1)
        self.assertEqual(r1["quarantined_added"], 1)
        self.assertEqual(r1["trades_built"], 2)  # RKLB (+120.00) + TSLA 250C (+100.00)

        d25 = self.db.get_day_detail("2026-08-25")
        self.assertAlmostEqual(d25["summary"]["day_pnl"], 220.00, places=2)
        for tr in d25["trades"]:
            self.assertEqual(tr["fees_status"], "unavailable")
        self.db.save_trade_annotation(d25["trades"][0]["trade_id"], notes="Webull RKLB scalp", tags=["WB"])

        # Calendar tile has_provisional_fees must be False for Webull 'unavailable' fees
        cal_aug = self.db.get_calendar_month(2026, 8)
        tile_25 = next(d for wk in cal_aug["weeks"] for d in wk["days"] if d["date"] == "2026-08-25")
        self.assertFalse(tile_25["has_provisional_fees"])
        self.assertTrue(tile_25["has_unavailable_fees"])

        # 2. User later configures 1 Webull account -> atomic rekey_account("WEBULL_DEFAULT", target_wb)
        target_wb = canonicalize_webull_account("WB_LIVE_777")
        rk = self.db.rekey_account("WEBULL_DEFAULT", target_wb)
        self.assertEqual(rk["moved_executions"], 5)

        # 3. Re-import overlapping superset under `target_wb` -> 5 existing skipped, 2 new NVDA short fills added, note preserved!
        r2 = self.db.import_csv_files([("wb_superset.csv", superset)], webull_account=target_wb)
        self.assertEqual(r2["new_fills"], 2)
        self.assertEqual(r2["skipped_fills"], 5)

        d25_after = self.db.get_day_detail("2026-08-25", account=target_wb)
        self.assertAlmostEqual(d25_after["summary"]["day_pnl"], 220.00, places=2)
        self.assertEqual(d25_after["trades"][0]["notes"], "Webull RKLB scalp")

    def test_webull_csv_rejects_excel_utf16_and_stripped_timestamps(self) -> None:
        utf16_bytes = "Name,Symbol,Side,Status,Filled,Total Qty,Price,Avg Price,Time-in-Force,Placed Time,Filled Time\n".encode("utf-16")
        with self.assertRaises(ValueError):
            parse_trade_csv_bytes(utf16_bytes, "excel_utf16.csv")

        excel_ts = _build_webull_csv(
            ["Apple,AAPL,Buy,Filled,10,10,220,220,DAY,8/25/2026 9:31,8/25/2026 9:31"]
        )
        with self.assertRaises(ValueError):
            parse_trade_csv_bytes(excel_ts, "excel_stripped.csv")
        imp_excel = self.db.import_csv_files([("excel_stripped.csv", excel_ts)])
        self.assertEqual(imp_excel["new_fills"], 0)
        self.assertGreaterEqual(imp_excel["warnings_count"], 1)


class TestWebullReadOnlySyncAdapter(SandboxedJournalTestCase):
    def test_stdlib_hmac_sha256_matches_webull_sdk_v3_test_vector(self) -> None:
        hdrs = build_webull_signed_headers(
            uri_path="/trading/orders/historical-orders/list",
            query_params={
                "account_id": "ACCT12345",
                "page_size": 100,
                "start_date": "2026-12-01",
                "end_date": "2026-12-07",
            },
            app_key="test_key_abc",
            app_secret="test_secret_xyz",
            api_version="v2",
            timestamp_iso="2026-12-07T15:30:00Z",
            nonce="11111111-2222-3333-4444-555555555555",
        )
        self.assertEqual(hdrs["x-version"], "v2")
        self.assertEqual(hdrs["x-signature"], "wIPFOldGtW3C2nIQOfiHmvqbSYLWJaItSxF5p0OGW4I=")

    def test_webull_live_sync_pacing_pagination_options_csv_price_upgrade_and_429_guard(self) -> None:
        cfg_file = self.tmp_path / "enforcer_config.json"
        raw_wb_id = "WB_SECRET_ACCOUNT_98765"
        canon_wb = canonicalize_webull_account(raw_wb_id)
        cfg_doc = {
            "brokers": {
                "WEBULL": {
                    "app_key": "WB_KEY_SECRET_12345",
                    "app_secret": "WB_SEC_SECRET_67890",
                    "selected_account_id": raw_wb_id,
                    "cached_accounts": [{"id": raw_wb_id, "label": "Webull Margin (...8765)"}],
                }
            }
        }
        cfg_bytes_orig = json.dumps(cfg_doc, indent=2).encode("utf-8")
        cfg_file.write_bytes(cfg_bytes_orig)

        # Verify single-account Webull CSV resolver picks `canon_wb` automatically!
        self.assertEqual(resolve_webull_csv_target_account(str(cfg_file)), canon_wb)

        # Pre-import a 4-dp Webull CSV fill (4.1551) so Webull API sync upgrades it to 6-dp (4.155052) in-place!
        pre_csv = _build_webull_csv(
            [
                "RKLB,RKLB,Buy,Filled,100,100,4.1551,4.1551,DAY,12/04/2026 09:31:00 EST,12/04/2026 09:31:01 EST",
                "RKLB,RKLB,Sell,Filled,100,100,4.50,4.50,DAY,12/04/2026 09:35:00 EST,12/04/2026 09:35:02 EST",
            ]
        )
        self.db.import_csv_files([("pre_wb.csv", pre_csv)], webull_account=canon_wb)

        sleeps: list[float] = []
        pages_called: list[Optional[str]] = []

        page1 = {
            "has_next": True,
            "last_client_order_id": "CURSOR_P1",
            "orders": [
                # Matches CSV buy within +-2s placed_time and upgrades 4.1551 -> 4.155052!
                {
                    "order_id": "WB_ORD_1",
                    "client_order_id": "CURSOR_P1",
                    "symbol": "RKLB",
                    "side": "BUY",
                    "status": "FILLED",
                    "filled_qty": "100",
                    "avg_fill_price": "4.155052",
                    "placed_time": "2026-12-04T14:31:00Z",
                    "filled_time": "2026-12-04T14:31:01Z",
                },
                {
                    "order_id": "WB_ORD_2",
                    "symbol": "RKLB",
                    "side": "SELL",
                    "status": "FILLED",
                    "filled_qty": "100",
                    "avg_fill_price": "4.50",
                    "placed_time": "2026-12-04T14:35:00Z",
                    "filled_time": "2026-12-04T14:35:02Z",
                },
            ],
        }
        page2 = {
            "has_next": False,
            "orders": [
                # Combo OTO container unwrapping + explicit option fields
                {
                    "order_id": "WB_CONTAINER",
                    "filled_qty": "0",
                    "orders": [
                        {
                            "order_id": "WB_OPT_BUY",
                            "symbol": "SPY",
                            "instrument_type": "OPTION",
                            "option_type": "CALL",
                            "option_expire_date": "2026-12-18",
                            "option_exercise_price": "600",
                            "side": "BUY",
                            "status": "FILLED",
                            "filled_qty": "1",
                            "filled_price": "2.10",
                            "placed_time": "2026-12-04T15:00:00Z",
                            "filled_time": "2026-12-04T15:00:01Z",
                        },
                        {
                            "order_id": "WB_OPT_SELL",
                            "symbol": "SPY261218C00600000",
                            "side": "SELL",
                            "status": "FILLED",
                            "filled_qty": "1",
                            "filled_price": "2.60",
                            "placed_time": "2026-12-04T15:05:00Z",
                            "filled_time": "2026-12-04T15:05:01Z",
                        },
                    ],
                },
                # Multi-leg spread WITHOUT per-leg fill prices -> must quarantine fail-closed!
                {
                    "order_id": "WB_SPREAD_NOPRICE",
                    "symbol": "QQQ",
                    "status": "FILLED",
                    "filled_qty": "1",
                    "filled_price": "0.85",
                    "filled_time": "2026-12-04T15:10:00Z",
                    "legs": [
                        {"leg_id": "1", "symbol": "QQQ261218C00500000", "side": "BUY", "filled_qty": "1"},
                        {"leg_id": "2", "symbol": "QQQ261218C00505000", "side": "SELL", "filled_qty": "1"},
                    ],
                },
            ],
        }

        def _mock_wb_get(uri: str, params: dict, headers: dict):
            self.assertEqual(uri, "/trading/orders/historical-orders/list")
            self.assertIn("x-signature", headers)
            cur = params.get("last_client_order_id")
            pages_called.append(cur)
            return (200, page2) if cur == "CURSOR_P1" else (200, page1)

        adapter = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=_mock_wb_get,
            enforcer_running_fn=lambda: True,
            sleep_fn=lambda s: sleeps.append(s),
        )
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            res = adapter.sync_recent(self.db, lookback_days=7)
        self.assertTrue(res["ok"])
        self.assertEqual(res["new_fills"], 2)  # 2 SPY option fills added; 2 RKLB CSV fills deduplicated!
        self.assertEqual(res["price_upgraded_fills"], 1)
        self.assertEqual(res["quarantined_added"], 1)
        self.assertTrue(any(s >= 1.0 for s in sleeps))  # >= 1.0s pacing while Enforcer mutex is live!
        self.assertEqual(cfg_file.read_bytes(), cfg_bytes_orig)  # Zero writes to enforcer_config.json!

        # Verify redactor strips raw secrets & account_id
        leaked = _redact_sensitive(
            f"err account_id={raw_wb_id} x-app-key: WB_KEY_SECRET_12345 secret=WB_SEC_SECRET_67890",
            extra_secrets=[raw_wb_id, "WB_KEY_SECRET_12345", "WB_SEC_SECRET_67890"],
        )
        self.assertNotIn(raw_wb_id, leaked)
        self.assertNotIn("WB_KEY_SECRET_12345", leaked)
        self.assertNotIn("WB_SEC_SECRET_67890", leaked)


class TestPhase2HTTPServerEndpointsFiltersAndWorkweek(SandboxedJournalTestCase):
    def test_csv_file_upload_api_account_filter_weekend_reconciliation_and_sync_cooldown(self) -> None:
        cfg_file = self.tmp_path / "sandbox_cfg.json"
        raw_wb_id = "WB_HTTP_ACCT_5555"
        canon_wb = canonicalize_webull_account(raw_wb_id)
        cfg_file.write_text(
            json.dumps(
                {
                    "brokers": {
                        "WEBULL": {
                            "app_key": "k_test",
                            "app_secret": "s_test",
                            "selected_account_id": raw_wb_id,
                            "cached_accounts": [{"id": raw_wb_id, "label": "Webull Cash (...5555)"}],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        tok_file = self.tmp_path / "sandbox_tok.json"
        mock_wb = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=lambda uri, params, hdrs: (200, {"has_next": False, "orders": []}),
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _: None,
        )
        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            webull_adapter=mock_wb,
            config_path=str(cfg_file),
            token_path=str(tok_file),
            sync_cooldown_sec=5.0,
        )
        port = ctx.bound_port
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{port}"
            auth_hdrs = {
                "X-Journal-Token": ctx.csrf_token,
                "Content-Type": "application/json",
            }

            # 1. Upload 1 TOS CSV (weekday trade on Fri 2026-12-04) + 1 Webull CSV (weekend trade on Sat 2026-12-05!)
            tos_b64 = base64.b64encode(
                _build_tos_csv(
                    "*****202SCHW",
                    "since 12/4/26 through 12/4/26",
                    cb_rows=[],
                    ath_rows_newest_first=[
                        ",12/4/26 09:40:00,STOCK,SELL,-100,TO CLOSE,MSFT,425.00,,,STOCK,425.00,LMT",
                        ",12/4/26 09:35:00,STOCK,BUY,+100,TO OPEN,MSFT,420.00,,,STOCK,420.00,LMT",
                    ],
                ).encode("utf-8")
            ).decode("ascii")
            wb_b64 = base64.b64encode(
                _build_webull_csv(
                    [
                        "Bitcoin ETF,IBIT,Buy,Filled,100,100,50.00,50.00,DAY,12/05/2026 10:00:00 EST,12/05/2026 10:00:01 EST",
                        "Bitcoin ETF,IBIT,Sell,Filled,100,100,51.50,51.50,DAY,12/05/2026 10:10:00 EST,12/05/2026 10:10:01 EST",
                    ]
                )
            ).decode("ascii")

            req_up = urllib.request.Request(
                f"{base}/api/import-csv-files",
                data=json.dumps(
                    {
                        "files": [
                            {"name": "2026-12-04-AccountStatement.csv", "content_b64": tos_b64},
                            {"name": "Webull_Orders_Records.csv", "content_b64": wb_b64},
                        ]
                    }
                ).encode("utf-8"),
                method="POST",
                headers=auth_hdrs,
            )
            with opener.open(req_up, timeout=5.0) as r_up:
                self.assertEqual(r_up.status, 202)

            # Wait for background job completion
            for _ in range(40):
                with opener.open(
                    urllib.request.Request(f"{base}/api/job-status", headers={"X-Journal-Token": ctx.csrf_token}),
                    timeout=3.0,
                ) as r_js:
                    js_doc = json.loads(r_js.read().decode("utf-8"))
                    if not js_doc["job"]["running"]:
                        self.assertTrue(js_doc["job"]["ok"])
                        break
                time.sleep(0.05)

            # 2. Non-.csv extension rejected cleanly with 400
            req_bad_ext = urllib.request.Request(
                f"{base}/api/import-csv-files",
                data=json.dumps({"files": [{"name": "evil.exe", "content_b64": tos_b64}]}).encode("utf-8"),
                method="POST",
                headers=auth_hdrs,
            )
            with self.assertRaises(urllib.error.HTTPError) as cm_ext:
                opener.open(req_bad_ext, timeout=3.0)
            self.assertEqual(cm_ext.exception.code, 400)
            cm_ext.exception.close()

            # 3. Verify Calendar weekend reconciliation + Account filtering (`ALL` vs `SCHWAB_202` vs `canon_wb`)
            with opener.open(
                urllib.request.Request(f"{base}/api/calendar?year=2026&month=12", headers={"X-Journal-Token": ctx.csrf_token}),
                timeout=3.0,
            ) as r_cal_all:
                cal_all = json.loads(r_cal_all.read().decode("utf-8"))
            self.assertAlmostEqual(cal_all["monthly_pnl"], 650.00, places=2)  # +500 MSFT + +150 IBIT
            self.assertEqual(cal_all["weekend_trades"], 1)
            self.assertAlmostEqual(cal_all["weekend_pnl"], 150.00, places=2)

            with opener.open(
                urllib.request.Request(
                    f"{base}/api/stats?account={canon_wb}",
                    headers={"X-Journal-Token": ctx.csrf_token},
                ),
                timeout=3.0,
            ) as r_st_wb:
                st_wb = json.loads(r_st_wb.read().decode("utf-8"))
            self.assertAlmostEqual(st_wb["metrics"]["total_pnl"], 150.00, places=2)
            self.assertEqual(st_wb["metrics"]["unavailable_fee_trades"], 1)
            dow_labels = [row["label"] for row in st_wb["breakdowns"]["day_of_week"]]
            self.assertIn("Saturday", dow_labels)

            with opener.open(
                urllib.request.Request(
                    f"{base}/api/stats?account=SCHWAB_202",
                    headers={"X-Journal-Token": ctx.csrf_token},
                ),
                timeout=3.0,
            ) as r_st_sc:
                st_sc = json.loads(r_st_sc.read().decode("utf-8"))
            self.assertAlmostEqual(st_sc["metrics"]["total_pnl"], 500.00, places=2)

            # 4. Verify `/api/sync-brokers` runs mocked Webull sync cleanly and enforces 429 cooldown on immediate repeat
            req_sync1 = urllib.request.Request(
                f"{base}/api/sync-brokers",
                data=json.dumps({"broker": "WEBULL", "lookback_days": 7}).encode("utf-8"),
                method="POST",
                headers=auth_hdrs,
            )
            with opener.open(req_sync1, timeout=3.0) as r_s1:
                self.assertEqual(r_s1.status, 202)
            for _ in range(40):
                with opener.open(
                    urllib.request.Request(f"{base}/api/job-status", headers={"X-Journal-Token": ctx.csrf_token}),
                    timeout=3.0,
                ) as r_js2:
                    if not json.loads(r_js2.read().decode("utf-8"))["job"]["running"]:
                        break
                time.sleep(0.05)

            req_sync2 = urllib.request.Request(
                f"{base}/api/sync-brokers",
                data=json.dumps({"broker": "WEBULL", "lookback_days": 7}).encode("utf-8"),
                method="POST",
                headers=auth_hdrs,
            )
            with self.assertRaises(urllib.error.HTTPError) as cm_cd:
                opener.open(req_sync2, timeout=3.0)
            self.assertEqual(cm_cd.exception.code, 429)
            cm_cd.exception.close()
        finally:
            server.shutdown()
            server.server_close()


class TestWebullV2LiveSchemaAndImportGate(SandboxedJournalTestCase):
    def test_to_decimal_containers_nonfinite_and_fail_closed_corrupt_csv_avg_price(self) -> None:
        self.assertEqual(to_decimal({}, Decimal("0")), Decimal("0"))
        self.assertIsNone(to_decimal([], None))
        self.assertIsNone(to_decimal(True, None))
        self.assertIsNone(to_decimal("NaN", None))
        self.assertEqual(to_decimal(Decimal("Infinity"), Decimal("0")), Decimal("0"))
        with self.assertRaises(ValueError):
            to_decimal("1.2.3")

        # Corrupted Avg Price ("1.2.3") MUST raise/reject rather than silently falling back to limit Price ("4.50")!
        corrupt_wb = _build_webull_csv(
            ["Rocket Lab,RKLB,Buy,Filled,100,100,@4.50,1.2.3,DAY,10/22/2026 12:35:50 EDT,10/22/2026 12:35:50 EDT"]
        )
        with self.assertRaises(ValueError):
            parse_trade_csv_bytes(corrupt_wb, "corrupt_avg.csv")

    def test_sniff_csv_format_large_tos_cash_balance_mixed_case_webull_and_bom(self) -> None:
        big_cb = [f'11/19/26,10:15:00,TRD,="{i}",BOT +100 AAPL @220.00,,,-22000.00,1000.00' for i in range(250)]
        tos_big = _build_tos_csv(
            "*****202SCHW",
            "since 11/19/26 through 11/19/26",
            cb_rows=big_cb,
            ath_rows_newest_first=[",11/19/26 10:15:00,STOCK,BUY,+100,TO OPEN,AAPL,220.00,,,STOCK,220.00,LMT"],
        ).encode("utf-8-sig")
        self.assertGreater(tos_big.index(b"Account Trade History"), 8192)
        self.assertEqual(sniff_csv_format(tos_big[:4096]), "tos_csv")

        wb_bom = (
            "\ufeffname,SYMBOL,Side,status,Filled,Total Qty,Price,avg price,Time-in-Force,Filled Time\n"
            "AAPL,AAPL,Buy,Filled,10,10,220,220,DAY,10/22/2026 12:35:50 EDT\n"
        ).encode("utf-8")
        self.assertEqual(sniff_csv_format(wb_bom[:4096]), "webull_csv")
        self.assertEqual(sniff_csv_format("a,b\n1,2\n".encode("utf-16")), "excel_utf16")
        self.assertEqual(sniff_csv_format(b"col1,col2\nx,y\n"), "unknown")

    def test_webull_v2_live_envelope_sec_fees_csv_upgrade_placed_2s_rank0_and_multi_account_isolation(self) -> None:
        cfg_file = self.tmp_path / "enforcer_config.json"
        margin_raw = "WB_MARGIN_1A2B"
        cash_raw = "WB_CASH_3C4D"
        canon_margin = canonicalize_webull_account(margin_raw)
        canon_cash = canonicalize_webull_account(cash_raw)
        cfg_file.write_text(
            json.dumps(
                {
                    "brokers": {
                        "WEBULL": {
                            "app_key": "k_live",
                            "app_secret": "s_live",
                            "selected_account_id": margin_raw,
                            "cached_accounts": [
                                {"id": margin_raw, "label": "Webull MARGIN (...1A2B)"},
                                {"id": cash_raw, "label": "Webull CASH (...3C4D)"},
                            ],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        # 1. Pre-import Webull CSV into MARGIN (fees unavailable) PLUS 1 misplaced fill into CASH (to test cross-account warning!)
        # Also include a Cancelled partial fill whose CSV Filled Time was 12:35:50 EDT (16:35:50Z) while API cancel/update time is 4 hours later!
        csv_margin = _build_webull_csv(
            [
                "SOXL,SOXL,Buy,Filled,100,100,30.00,30.00,DAY,10/22/2026 12:35:50 EDT,10/22/2026 12:35:50 EDT",
                "SOXL,SOXL,Sell,Cancelled,100,200,31.00,31.00,DAY,10/22/2026 12:40:00 EDT,10/22/2026 12:40:02 EDT",
            ]
        )
        self.db.import_csv_files([("wb_m.csv", csv_margin)], webull_account=canon_margin)
        d_pre = self.db.get_day_detail("2026-10-22", account=canon_margin)
        self.assertEqual(d_pre["trades"][0]["fees_status"], "unavailable")
        self.db.save_trade_annotation(d_pre["trades"][0]["trade_id"], notes="SOXL v2 upgrade note", tags=["V2"])

        # Misplaced duplicate in CASH account to trigger cross-account twin warning
        csv_dup_wrong = _build_webull_csv(
            ["NVDA,NVDA,Buy,Filled,50,50,120.00,120.00,DAY,10/22/2026 13:00:00 EDT,10/22/2026 13:00:00 EDT"]
        )
        self.db.import_csv_files([("wb_wrong.csv", csv_dup_wrong)], webull_account=canon_cash)

        # Exact live Webull v2 list-of-NORMAL-containers payload (including `commission: {}` + `fees: [{'type': 'SEC_FEE', ...}]`,
        # `place_time` epoch ms + `place_time_at` ISO, unknown commission dict shape, and `actual=0, receivable=0.02`!)
        v2_margin_payload = [
            {
                "client_order_id": "c1",
                "combo_type": "NORMAL",
                "combo_order_id": "co1",
                "orders": [
                    {
                        "order_id": "M_BUY_1",
                        "client_order_id": "c1",
                        "symbol": "SOXL",
                        "instrument_type": "EQUITY",
                        "side": "BUY",
                        "status": "FILLED",
                        "filled_quantity": "100",
                        "filled_price": "30.00",
                        "commission": {},
                        "fees": [],
                        "place_time": "1792686950586",       # 2026-10-22T16:35:50.586Z
                        "place_time_at": "2026-10-22T16:35:50.586Z",
                        "filled_time": "1792686950629",
                        "filled_time_at": "2026-10-22T16:35:50.629Z",
                    }
                ],
            },
            {
                "client_order_id": "c2",
                "combo_type": "NORMAL",
                "orders": [
                    {
                        "order_id": "M_SELL_1",
                        "client_order_id": "c2",
                        "symbol": "SOXL",
                        "instrument_type": "EQUITY",
                        "side": "SELL",
                        "status": "CANCELLED",
                        "filled_quantity": "100",
                        "filled_price": "31.00",
                        "commission": {},
                        "fees": [{"type": "SEC_FEE", "actual_value": "0.01", "receivable_value": "0.01"}],
                        # Placed at 16:40:00.200Z (+-1s of CSV 16:40:00Z), but update/filled_time 4 hours later at 20:40:00Z!
                        "place_time": "1792687200200",
                        "filled_time_at": "2026-10-22T20:40:00.000Z",
                    }
                ],
            },
            {
                "client_order_id": "c3",
                "combo_type": "NORMAL",
                "orders": [
                    # Matches misplaced NVDA fill in CASH -> triggers cross-account twin warning; also tests unknown commission dict keys!
                    {
                        "order_id": "M_NVDA_BUY",
                        "symbol": "NVDA",
                        "instrument_type": "EQUITY",
                        "side": "BUY",
                        "status": "FILLED",
                        "filled_quantity": "50",
                        "filled_price": "120.00",
                        "commission": {"unseen_fee_field": "0.99"},
                        "fees": [],
                        "place_time_at": "2026-10-22T17:00:00.000Z",
                        "filled_time_at": "2026-10-22T17:00:00.000Z",
                    },
                    {
                        "order_id": "M_NVDA_SELL",
                        "symbol": "NVDA",
                        "instrument_type": "EQUITY",
                        "side": "SELL",
                        "status": "FILLED",
                        "filled_quantity": "50",
                        "filled_price": "122.00",
                        "commission": {},
                        "fees": [{"type": "SEC_FEE", "actual_value": "0", "receivable_value": "0.02"}],
                        "place_time_at": "2026-10-22T17:05:00.000Z",
                        "filled_time_at": "2026-10-22T17:05:00.000Z",
                    },
                ],
            },
        ]

        called_accounts: list[str] = []

        def _mock_wb_http(uri: str, params: dict, hdrs: dict):
            aid = params.get("account_id")
            called_accounts.append(aid)
            if aid == cash_raw:
                # Simulate 401 on secondary Cash account -> Margin account MUST still ingest cleanly!
                return 401, {"msg": "cash account unauthorized"}
            if params.get("start_date") == "2026-10-11" or len([x for x in called_accounts if x == margin_raw]) == 1:
                return 200, v2_margin_payload
            return 200, []

        adapter = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=_mock_wb_http,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _: None,
        )
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            res = adapter.sync_recent(self.db, lookback_days=58)
        self.assertTrue(res["ok"])
        self.assertIn(margin_raw, called_accounts)
        self.assertIn(cash_raw, called_accounts)
        self.assertTrue(res["partial_history"])
        # SOXL buy + SOXL 4h-skewed cancelled partial both upgraded in-place to `final` ($0.01 SEC_FEE)!
        self.assertEqual(res["upgraded_fills"], 2)
        self.assertEqual(res["new_fills"], 2)  # NVDA buy + sell

        # Verify warnings include cross-account twin warning AND unknown commission key warning
        joined_warns = " | ".join(res["warnings"])
        self.assertIn("Cross-account duplicate warning", joined_warns)
        self.assertIn("unseen_fee_field", joined_warns)

        d_post = self.db.get_day_detail("2026-10-22", account=canon_margin)
        soxl_tr = next(t for t in d_post["trades"] if t["symbol"] == "SOXL")
        nvda_tr = next(t for t in d_post["trades"] if t["symbol"] == "NVDA")
        self.assertEqual(soxl_tr["fees_status"], "final")
        self.assertAlmostEqual(soxl_tr["fees"], 0.01, places=2)
        self.assertAlmostEqual(soxl_tr["net_pnl"], 99.99, places=2)
        self.assertEqual(soxl_tr["notes"], "SOXL v2 upgrade note")
        # NVDA had unknown commission dict on buy + actual=0/receivable=0.02 on sell -> stays provisional!
        self.assertEqual(nvda_tr["fees_status"], "provisional")
        self.assertAlmostEqual(nvda_tr["fees"], 0.02, places=2)

        # Re-importing CSV after API finalization must NOT downgrade `final` fees!
        re_csv = self.db.import_csv_files([("wb_m.csv", csv_margin)], force_rescan=True, webull_account=canon_margin)
        self.assertEqual(re_csv["new_fills"], 0)
        d_re = self.db.get_day_detail("2026-10-22", account=canon_margin)
        soxl_re = next(t for t in d_re["trades"] if t["symbol"] == "SOXL")
        self.assertEqual(soxl_re["fees_status"], "final")
        self.assertAlmostEqual(soxl_re["net_pnl"], 99.99, places=2)

    def test_multi_webull_account_server_409_gate_and_unc_inspect_guard(self) -> None:
        cfg_file = self.tmp_path / "multi_wb_cfg.json"
        tok_file = self.tmp_path / "sandbox_tok.json"
        m_id = "WB_M_1"
        c_id = "WB_C_2"
        canon_c = canonicalize_webull_account(c_id)
        cfg_file.write_text(
            json.dumps(
                {
                    "brokers": {
                        "WEBULL": {
                            "app_key": "k",
                            "app_secret": "s",
                            "selected_account_id": m_id,
                            "cached_accounts": [
                                {"id": m_id, "label": "Webull MARGIN (...1A2B)"},
                                {"id": c_id, "label": "Webull CASH (...3C4D)"},
                            ],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            config_path=str(cfg_file),
            token_path=str(tok_file),
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            tos_b64 = base64.b64encode(
                _build_tos_csv(
                    "*****202SCHW",
                    "since 12/4/26 through 12/4/26",
                    cb_rows=[],
                    ath_rows_newest_first=[
                        ",12/4/26 09:40:00,STOCK,SELL,-10,TO CLOSE,AAPL,221.00,,,STOCK,221.00,LMT",
                        ",12/4/26 09:35:00,STOCK,BUY,+10,TO OPEN,AAPL,220.00,,,STOCK,220.00,LMT",
                    ],
                ).encode("utf-8")
            ).decode("ascii")
            wb_b64 = base64.b64encode(
                _build_webull_csv(
                    [
                        "AAPL,AAPL,Buy,Filled,10,10,220,220,DAY,12/04/2026 09:35:00 EST,12/04/2026 09:35:01 EST",
                        "AAPL,AAPL,Sell,Filled,10,10,221,221,DAY,12/04/2026 09:40:00 EST,12/04/2026 09:40:01 EST",
                    ]
                )
            ).decode("ascii")

            # 1. TOS-only upload with `webull_account: null` succeeds in 1 click (202, NO 409 prompt!)
            req_tos = urllib.request.Request(
                f"{base}/api/import-csv-files",
                data=json.dumps({"files": [{"name": "tos.csv", "content_b64": tos_b64}], "webull_account": None}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_tos, timeout=3.0) as r_tos:
                self.assertEqual(r_tos.status, 202)
            for _ in range(40):
                with opener.open(urllib.request.Request(f"{base}/api/job-status", headers=hdrs), timeout=3.0) as rj:
                    if not json.loads(rj.read().decode("utf-8"))["job"]["running"]:
                        break
                time.sleep(0.03)

            # 2. Webull upload with `webull_account: null` MUST return 409 `webull_account_required`!
            req_wb_no_acct = urllib.request.Request(
                f"{base}/api/import-csv-files",
                data=json.dumps({"files": [{"name": "wb.csv", "content_b64": wb_b64}], "webull_account": None}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with self.assertRaises(urllib.error.HTTPError) as cm409:
                opener.open(req_wb_no_acct, timeout=3.0)
            self.assertEqual(cm409.exception.code, 409)
            err_doc = json.loads(cm409.exception.read().decode("utf-8"))
            cm409.exception.close()
            self.assertEqual(err_doc["code"], "webull_account_required")

            # 3. Selecting explicit `canon_c` (Cash account) succeeds cleanly and lands in `canon_c`!
            req_wb_cash = urllib.request.Request(
                f"{base}/api/import-csv-files",
                data=json.dumps({"files": [{"name": "wb.csv", "content_b64": wb_b64}], "webull_account": canon_c}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_wb_cash, timeout=3.0) as r_wc:
                self.assertEqual(r_wc.status, 202)
            for _ in range(40):
                with opener.open(urllib.request.Request(f"{base}/api/job-status", headers=hdrs), timeout=3.0) as rj2:
                    if not json.loads(rj2.read().decode("utf-8"))["job"]["running"]:
                        break
                time.sleep(0.03)
            self.assertIn(canon_c, self.db.list_accounts())

            # 4. `/api/inspect-csv-folder` refuses outbound SMB on UNC paths and returns `unc_skipped: True, truncated: True`
            req_unc = urllib.request.Request(
                f"{base}/api/inspect-csv-folder",
                data=json.dumps({"folder_path": r"\\192.0.2.99\share\trades"}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_unc, timeout=3.0) as r_unc:
                unc_doc = json.loads(r_unc.read().decode("utf-8"))
            self.assertTrue(unc_doc["unc_skipped"])
            self.assertTrue(unc_doc["truncated"])
        finally:
            server.shutdown()
            server.server_close()


def _find_consecutive_free_ports(count: int = 2) -> int:
    """Finds `count` consecutive free loopback ports for isolated handoff tests."""
    for base_p in range(28910, 29400, count + 1):
        if all(_can_exclusively_bind_loopback(base_p + offset) for offset in range(count)):
            return base_p
    raise RuntimeError("Could not locate consecutive free loopback ports for test")


class TestWindowlessShutdownAndSingleInstanceHandoff(SandboxedJournalTestCase):
    def test_shutdown_endpoint_security_job_busy_409_and_clean_port_reclaim(self) -> None:
        cfg_file = self.tmp_path / "empty_cfg.json"
        tok_file = self.tmp_path / "empty_tok.json"
        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            config_path=str(cfg_file),
            token_path=str(tok_file),
        )
        port = ctx.bound_port

        def _serve_and_close(srv: ExclusiveThreadingHTTPServer) -> None:
            try:
                srv.serve_forever()
            finally:
                srv.server_close()

        t = threading.Thread(target=_serve_and_close, args=(server,), daemon=True)
        t.start()
        server2 = None
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{port}"

            # 1. GET / exposes `<meta name="journal-csrf">`, `#offlineOverlay`, and topbar inline-confirm `#quitServerBtn` (no modal/window.confirm), and `/api/ping` exposes `db_id`, `build_id`, `closing`
            scraped_tok = _fetch_local_csrf_token(port)
            self.assertEqual(scraped_tok, ctx.csrf_token)
            with opener.open(f"{base}/", timeout=3.0) as r_html:
                html_txt = r_html.read().decode("utf-8")
            self.assertIn('id="appShell"', html_txt)
            self.assertIn('id="offlineOverlay"', html_txt)
            self.assertIn('id="openMismatchedDbBtn"', html_txt)
            self.assertIn('id="quitServerBtn"', html_txt)
            self.assertIn("Quit Server", html_txt)
            self.assertIn("this tab will wake up automatically once running", html_txt)
            self.assertIn('name="journal-csrf"', html_txt)
            for removed_ui in (
                "Stop Server",
                'id="quitModal"',
                'id="confirmQuitServerBtn"',
                'id="cancelQuitServerBtn"',
                'id="reconnectServerBtn"',
                'id="offlinePollStatus"',
                "window.confirm(",
            ):
                self.assertNotIn(removed_ui, html_txt)
            self.assertIsNone(re.search(r"__[A-Z0-9_]+__", html_txt))
            self.assertIn(f"const APP_SIGNATURE = {json.dumps(APP_SIGNATURE)};", html_txt)
            self.assertIn(f"const APP_VERSION = {json.dumps(APP_VERSION)};", html_txt)
            self.assertIn(f"const SERVER_DB_ID = {json.dumps(ctx.db_id)};", html_txt)

            ping = _probe_journal_ping(port)
            self.assertIsNotNone(ping)
            assert ping is not None
            self.assertEqual(ping["version"], APP_VERSION)
            self.assertEqual(ping["db_id"], _compute_db_id(self.db_path))
            self.assertRegex(str(ping.get("build_id") or ""), r"^[0-9a-f]{16}$")
            self.assertFalse(ping.get("closing"))

            # 2. Bad Host, foreign Origin, null Origin, and missing CSRF token MUST all return 403
            for bad_hdrs in (
                {"Host": f"evil.local:{port}", "X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"},
                {"Origin": "https://evil.example", "X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"},
                {"Origin": "null", "X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"},
                {"Content-Type": "application/json"},
                {"X-Journal-Token": "wrong_token", "Content-Type": "application/json"},
            ):
                req_bad = urllib.request.Request(
                    f"{base}/api/shutdown",
                    data=b"{}",
                    method="POST",
                    headers=bad_hdrs,
                )
                with self.assertRaises(urllib.error.HTTPError) as cm403:
                    opener.open(req_bad, timeout=3.0)
                self.assertEqual(cm403.exception.code, 403)
                cm403.exception.close()

            # 3. Active background job MUST block `/api/shutdown` with 409 `job_running`
            job_started_ev = threading.Event()
            release_job_ev = threading.Event()

            def _blocking_job():
                job_started_ev.set()
                release_job_ev.wait(3.0)
                return {"ok": True}

            started, _ = ctx.jobs.start_job("test_active_job", _blocking_job)
            self.assertTrue(started)
            self.assertTrue(job_started_ev.wait(2.0))
            try:
                req_busy = urllib.request.Request(
                    f"{base}/api/shutdown",
                    data=b"{}",
                    method="POST",
                    headers={"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"},
                )
                with self.assertRaises(urllib.error.HTTPError) as cm409:
                    opener.open(req_busy, timeout=3.0)
                self.assertEqual(cm409.exception.code, 409)
                busy_doc = json.loads(cm409.exception.read().decode("utf-8"))
                cm409.exception.close()
                self.assertEqual(busy_doc.get("code"), "job_running")
            finally:
                release_job_ev.set()

            for _ in range(40):
                if not ctx.jobs.get_state()["running"]:
                    break
                time.sleep(0.03)

            # 3b. Active OTA update (before mark_update_takeover_ready) MUST block `/api/shutdown` with 409 `update_in_progress`,
            #     while once `mark_update_takeover_ready()` is latched, `/api/shutdown` passes through cleanly (200)!
            upd_ok, _ = ctx.jobs.begin_update()
            self.assertTrue(upd_ok)
            try:
                req_upd409 = urllib.request.Request(
                    f"{base}/api/shutdown",
                    data=b"{}",
                    method="POST",
                    headers={"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"},
                )
                with self.assertRaises(urllib.error.HTTPError) as cm_u409:
                    opener.open(req_upd409, timeout=3.0)
                self.assertEqual(cm_u409.exception.code, 409)
                upd_doc = json.loads(cm_u409.exception.read().decode("utf-8"))
                cm_u409.exception.close()
                self.assertEqual(upd_doc.get("code"), "update_in_progress")
            finally:
                ctx.jobs.finish_update()

            # 4. Once idle (or after `mark_update_takeover_ready()`), `/api/shutdown` returns 200, locks out new jobs, and releases `port` cleanly
            upd_ok2, _ = ctx.jobs.begin_update()
            self.assertTrue(upd_ok2)
            ctx.jobs.mark_update_takeover_ready()
            req_ok = urllib.request.Request(
                f"{base}/api/shutdown",
                data=b"{}",
                method="POST",
                headers={"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"},
            )
            with opener.open(req_ok, timeout=3.0) as r_ok:
                self.assertEqual(r_ok.status, 200)
                ok_doc = json.loads(r_ok.read().decode("utf-8"))
            self.assertTrue(ok_doc["shutting_down"])
            self.assertTrue(ctx.jobs.is_closing())
            late_started, _ = ctx.jobs.start_job("after_closing", lambda: {"ok": True})
            self.assertFalse(late_started)

            t.join(timeout=3.0)
            self.assertFalse(t.is_alive())
            self.assertTrue(_can_exclusively_bind_loopback(port))

            # Immediate rebind on the exact canonical port succeeds cleanly
            server2, ctx2 = create_journal_server(
                db_path=self.db_path,
                port=port,
                max_port_tries=1,
                config_path=str(cfg_file),
                token_path=str(tok_file),
            )
            self.assertEqual(ctx2.bound_port, port)
        finally:
            if server2 is not None:
                server2.server_close()
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass

    def test_single_instance_handoff_matrix_reuse_upgrade_isolation_and_legacy_404(self) -> None:
        self.assertLess(_parse_version_tuple("2.0.1"), _parse_version_tuple("2.0.2"))
        self.assertGreater(_parse_version_tuple("2.0.10"), _parse_version_tuple("2.0.2"))

        p0 = _find_consecutive_free_ports(2)
        cfg_file = self.tmp_path / "handoff_cfg.json"
        tok_file = self.tmp_path / "handoff_tok.json"
        other_db = str(self.tmp_path / "other_isolated.db")

        server, _ = create_journal_server(
            db_path=self.db_path,
            port=p0,
            max_port_tries=1,
            config_path=str(cfg_file),
            token_path=str(tok_file),
        )

        def _serve_and_close(srv: ExclusiveThreadingHTTPServer) -> None:
            try:
                srv.serve_forever()
            finally:
                srv.server_close()

        t = threading.Thread(target=_serve_and_close, args=(server,), daemon=True)
        t.start()
        try:
            # A. Same version -> reuse `p0`
            plan_same = _resolve_startup_port_and_handoff(
                db_path=self.db_path,
                preferred_port=p0,
                max_port_tries=2,
                app_version=APP_VERSION,
            )
            self.assertEqual(plan_same["action"], "reuse")
            self.assertEqual(plan_same["port"], p0)

            # B. Older caller (`1.9.9`) against newer running server -> reuse `p0` (never downgrade!)
            plan_older_caller = _resolve_startup_port_and_handoff(
                db_path=self.db_path,
                preferred_port=p0,
                max_port_tries=2,
                app_version="1.9.9",
            )
            self.assertEqual(plan_older_caller["action"], "reuse")
            self.assertEqual(plan_older_caller["port"], p0)

            # C. Different `db_id` -> NEVER shuts down `p0`; selects `p0 + 1` instead!
            plan_diff_db = _resolve_startup_port_and_handoff(
                db_path=other_db,
                preferred_port=p0,
                max_port_tries=2,
                app_version="9.9.9",
            )
            self.assertEqual(plan_diff_db["action"], "bind")
            self.assertEqual(plan_diff_db["port"], p0 + 1)
            self.assertIsNotNone(_probe_journal_ping(p0))  # Original server untouched!

            # D. Newer version (`9.9.9`) on SAME `db_id` -> gracefully shuts down `p0` and reclaims `p0`!
            plan_upgrade = _resolve_startup_port_and_handoff(
                db_path=self.db_path,
                preferred_port=p0,
                max_port_tries=2,
                app_version="9.9.9",
            )
            self.assertEqual(plan_upgrade["action"], "bind")
            self.assertEqual(plan_upgrade["port"], p0)
            t.join(timeout=3.0)
            self.assertFalse(t.is_alive())
            self.assertTrue(_can_exclusively_bind_loopback(p0))
        finally:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass

        # E. Legacy `<= 2.0.1` server (no `db_id` in `/api/ping` and `404` on `/api/shutdown`)
        # MUST trigger `legacy_manual_close`, call `notify_user_fn`, and NOT stack onto `p_leg + 1`!
        p_leg = _find_consecutive_free_ports(2)
        target_db_id = _compute_db_id(self.db_path)

        class _Legacy201Handler(urllib.request.BaseHandler):
            pass

        import http.server as _hs

        class _MockLegacyHTTPHandler(_hs.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/api/ping":
                    raw = json.dumps({"ok": True, "app": APP_SIGNATURE, "version": "2.0.1", "db_id": target_db_id}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif self.path == "/":
                    raw = b'<html><script>const CSRF_TOKEN = "legacy_tok_123";</script></html>'
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

            def do_POST(self):
                raw = json.dumps({"ok": False, "error": "Unknown POST endpoint: /api/shutdown"}).encode("utf-8")
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        leg_srv = ExclusiveThreadingHTTPServer(("127.0.0.1", p_leg), _MockLegacyHTTPHandler)
        t_leg = threading.Thread(target=leg_srv.serve_forever, daemon=True)
        t_leg.start()
        try:
            notices: list[tuple[str, str]] = []
            popens: list[Any] = []
            rc = journal_server_main(
                argv=["--port", str(p_leg), "--db", self.db_path, "--detach", "--no-browser", "--log-file", ""],
                browser_open_fn=lambda u: None,
                notify_user_fn=lambda title, msg: notices.append((title, msg)),
                popen_fn=lambda *a, **kw: popens.append((a, kw)),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(len(notices), 1)
            self.assertIn(str(p_leg), notices[0][1])
            self.assertEqual(len(popens), 0)  # Zero background server stacked onto p_leg + 1!

            # Also verify `db_id is None` legacy ping against `default_db_path`
            class _NoDbIdHandler(_MockLegacyHTTPHandler):
                def do_GET(self):
                    if self.path == "/api/ping":
                        raw = json.dumps({"ok": True, "app": APP_SIGNATURE, "version": "2.0.0"}).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)

            leg_srv.RequestHandlerClass = _NoDbIdHandler
            plan_nodb = _resolve_startup_port_and_handoff(
                db_path=self.db_path,
                preferred_port=p_leg,
                max_port_tries=2,
                app_version=APP_VERSION,
                default_db_path=self.db_path,
            )
            self.assertEqual(plan_nodb["action"], "legacy_manual_close")
            self.assertEqual(plan_nodb["ports"], [p_leg])
        finally:
            leg_srv.shutdown()
            leg_srv.server_close()

    def test_smart_reload_build_id_fail_open_and_closing_ping(self) -> None:
        """Verifies `_compute_build_id`, same-version smart reload when code changes on disk
        (including pre-build_id servers), fail-open to `reuse` on reload hiccups, busy 409
        `reuse_busy`, never-downgrade when running version is newer, and `closing: true` ping wait."""
        from journal_server import _compute_build_id, _probe_existing_journal_instance

        # 1. `_compute_build_id` hashes all 3 runtime modules deterministically and fails safely to ""
        fake_app = self.tmp_path / "app_build_id"
        fake_app.mkdir()
        self.assertEqual(_compute_build_id(str(fake_app)), "")
        (fake_app / "journal_server.py").write_text("# s1\n", encoding="utf-8")
        (fake_app / "journal_db.py").write_text("# d1\n", encoding="utf-8")
        (fake_app / "broker_sync.py").write_text("# b1\n", encoding="utf-8")
        bid1 = _compute_build_id(str(fake_app))
        self.assertRegex(bid1, r"^[0-9a-f]{16}$")
        self.assertEqual(_compute_build_id(str(fake_app)), bid1)
        (fake_app / "journal_db.py").write_text("# d2\n", encoding="utf-8")
        bid2 = _compute_build_id(str(fake_app))
        self.assertNotEqual(bid1, bid2)

        def _serve_and_close(srv: ExclusiveThreadingHTTPServer) -> None:
            try:
                srv.serve_forever()
            finally:
                srv.server_close()

        # 2. Real server: matching build_id -> reuse; caller opt-out "" -> reuse; newer server -> reuse;
        #    busy 409 -> reuse_busy; mismatched build_id when idle -> smart reload (bind + reloaded=True)!
        p0 = _find_consecutive_free_ports(2)
        cfg_file = self.tmp_path / "sr_cfg.json"
        tok_file = self.tmp_path / "sr_tok.json"
        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=p0,
            max_port_tries=1,
            config_path=str(cfg_file),
            token_path=str(tok_file),
        )
        ctx.build_id = "aaaa1111bbbb2222"
        t = threading.Thread(target=_serve_and_close, args=(server,), daemon=True)
        t.start()
        try:
            r_match = _resolve_startup_port_and_handoff(
                db_path=self.db_path, preferred_port=p0, max_port_tries=2, app_version=APP_VERSION, build_id="aaaa1111bbbb2222"
            )
            self.assertEqual(r_match["action"], "reuse")
            self.assertEqual(r_match["port"], p0)

            r_optout = _resolve_startup_port_and_handoff(
                db_path=self.db_path, preferred_port=p0, max_port_tries=2, app_version=APP_VERSION, build_id=""
            )
            self.assertEqual(r_optout["action"], "reuse")

            r_nodown = _resolve_startup_port_and_handoff(
                db_path=self.db_path, preferred_port=p0, max_port_tries=2, app_version="1.9.9", build_id="cccc3333dddd4444"
            )
            self.assertEqual(r_nodown["action"], "reuse")
            self.assertIn("Quit Server", r_nodown.get("message", ""))

            j_ev = threading.Event()
            j_rel = threading.Event()
            started, _ = ctx.jobs.start_job("sr_busy", lambda: (j_ev.set(), j_rel.wait(3.0), {"ok": True})[2])
            self.assertTrue(started)
            self.assertTrue(j_ev.wait(2.0))
            try:
                r_busy = _resolve_startup_port_and_handoff(
                    db_path=self.db_path, preferred_port=p0, max_port_tries=2, app_version=APP_VERSION, build_id="cccc3333dddd4444"
                )
                self.assertEqual(r_busy["action"], "reuse_busy")
                self.assertEqual(r_busy["port"], p0)
            finally:
                j_rel.set()
            for _ in range(40):
                if not ctx.jobs.get_state()["running"]:
                    break
                time.sleep(0.03)

            r_reload = _resolve_startup_port_and_handoff(
                db_path=self.db_path, preferred_port=p0, max_port_tries=2, app_version=APP_VERSION, build_id="cccc3333dddd4444"
            )
            self.assertEqual(r_reload["action"], "bind")
            self.assertEqual(r_reload["port"], p0)
            self.assertTrue(r_reload.get("reloaded"))
            t.join(timeout=3.0)
            self.assertFalse(t.is_alive())
            self.assertTrue(_can_exclusively_bind_loopback(p0))
        finally:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass

        # 3. Pre-build_id same-version server (`build_id` omitted) -> smart reload succeeds cleanly!
        #    AND fail-open cases (missing CSRF, 404, 500) MUST return `reuse` (never `legacy_manual_close` or `error`)!
        import http.server as _hs
        target_db_id = _compute_db_id(self.db_path)

        for mode, exp_action in (
            ("pre_build_id_ok", "bind"),
            ("missing_csrf", "reuse"),
            ("shutdown_404", "reuse"),
            ("shutdown_500", "reuse"),
        ):
            pm = _find_consecutive_free_ports(2)
            mock_csrf = "sr_tok_9876"

            class _MockStaleHandler(_hs.BaseHTTPRequestHandler):
                def log_message(self, fmt, *args):
                    pass

                def do_GET(self):
                    if self.path == "/api/ping":
                        payload = {"ok": True, "app": APP_SIGNATURE, "version": APP_VERSION, "db_id": target_db_id}
                        if mode != "pre_build_id_ok":
                            payload["build_id"] = "old00000old00000"
                        raw = json.dumps(payload).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)
                    elif self.path == "/":
                        if mode == "missing_csrf":
                            raw = b"<html><body>no token</body></html>"
                        else:
                            raw = f'<html><head><meta name="journal-csrf" content="{mock_csrf}"></head></html>'.encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html")
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)

                def do_POST(self):
                    if self.path == "/api/shutdown":
                        if mode == "shutdown_404":
                            self.send_response(404)
                            self.end_headers()
                            return
                        if mode == "shutdown_500":
                            self.send_response(500)
                            self.end_headers()
                            return
                        raw = json.dumps({"ok": True, "shutting_down": True}).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)
                        threading.Thread(target=self.server.shutdown, daemon=True).start()

            msrv = ExclusiveThreadingHTTPServer(("127.0.0.1", pm), _MockStaleHandler)
            mt = threading.Thread(target=_serve_and_close, args=(msrv,), daemon=True)
            mt.start()
            try:
                plan_m = _resolve_startup_port_and_handoff(
                    db_path=self.db_path, preferred_port=pm, max_port_tries=2, app_version=APP_VERSION, build_id="new11111new11111"
                )
                self.assertEqual(plan_m["action"], exp_action, f"mode={mode}: {plan_m}")
                self.assertEqual(plan_m["port"], pm)
                if exp_action == "bind":
                    self.assertTrue(plan_m.get("reloaded"))
                    mt.join(timeout=3.0)
            finally:
                try:
                    msrv.shutdown()
                except Exception:
                    pass
                mt.join(timeout=2.0)

        # 4. `closing: true` on `/api/ping` -> `_probe_existing_journal_instance` & `_wait_for_matching_journal_ping`
        #    both ignore closing servers; different `db_id` binds `p + 1` immediately without waiting;
        #    matching `db_id` returns `error` on timeout, or waits cleanly for release and reclaims `p_cl`!
        from journal_server import _wait_for_matching_journal_ping

        p_cl = _find_consecutive_free_ports(2)
        closing_hit = threading.Event()
        other_db_path = str(self.tmp_path / "other_closing_db.db")

        class _MockClosingHandler(_hs.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/api/ping":
                    closing_hit.set()
                    raw = json.dumps(
                        {
                            "ok": True,
                            "app": APP_SIGNATURE,
                            "version": APP_VERSION,
                            "db_id": target_db_id,
                            "build_id": "same1111same1111",
                            "closing": True,
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

        clsrv = ExclusiveThreadingHTTPServer(("127.0.0.1", p_cl), _MockClosingHandler)
        clt = threading.Thread(target=_serve_and_close, args=(clsrv,), daemon=True)
        clt.start()
        try:
            self.assertFalse(_probe_existing_journal_instance(p_cl, db_path=self.db_path))
            ok_wait, _ = _wait_for_matching_journal_ping(
                port=p_cl, expected_db_id=target_db_id, min_version=APP_VERSION, timeout_sec=0.25
            )
            self.assertFalse(ok_wait)

            # Different db_id skips closing server and binds p_cl + 1 without waiting
            plan_other_cl = _resolve_startup_port_and_handoff(
                db_path=other_db_path, preferred_port=p_cl, max_port_tries=2, app_version=APP_VERSION, build_id="same1111same1111"
            )
            self.assertEqual(plan_other_cl["action"], "bind")
            self.assertEqual(plan_other_cl["port"], p_cl + 1)

            # Matching db_id when closing server refuses to release -> error on timeout
            plan_cl_to = _resolve_startup_port_and_handoff(
                db_path=self.db_path,
                preferred_port=p_cl,
                max_port_tries=2,
                app_version=APP_VERSION,
                build_id="same1111same1111",
                shutdown_wait_sec=0.25,
            )
            self.assertEqual(plan_cl_to["action"], "error")

            # Synchronized close: clear closing_hit first so _delayed_close only fires AFTER resolve probes p_cl!
            closing_hit.clear()

            def _delayed_close():
                if closing_hit.wait(timeout=2.0):
                    time.sleep(0.06)
                clsrv.shutdown()

            threading.Thread(target=_delayed_close, daemon=True).start()
            plan_cl = _resolve_startup_port_and_handoff(
                db_path=self.db_path, preferred_port=p_cl, max_port_tries=2, app_version=APP_VERSION, build_id="same1111same1111"
            )
            self.assertTrue(closing_hit.is_set())
            self.assertEqual(plan_cl["action"], "bind")
            self.assertEqual(plan_cl["port"], p_cl)
            clt.join(timeout=3.0)
        finally:
            try:
                clsrv.shutdown()
            except Exception:
                pass
            clt.join(timeout=2.0)

        # 5. Double-click race guard: if a sibling launcher already upgraded `build_id` on `sp` between
        #    the initial scan and `same_db_stale` re-probe, return `reuse` WITHOUT calling `/api/shutdown`!
        p_race = _find_consecutive_free_ports(2)
        race_state = {"pings": 0, "shutdowns": 0}

        class _MockSiblingRaceHandler(_hs.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/api/ping":
                    race_state["pings"] += 1
                    # First ping reports stale build_id; re-probe reports already-reloaded matching build_id
                    bid = "old00000old00000" if race_state["pings"] == 1 else "new11111new11111"
                    raw = json.dumps(
                        {"ok": True, "app": APP_SIGNATURE, "version": APP_VERSION, "db_id": target_db_id, "build_id": bid}
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

            def do_POST(self):
                if self.path == "/api/shutdown":
                    race_state["shutdowns"] += 1
                    self.send_response(200)
                    self.end_headers()

        rsrv = ExclusiveThreadingHTTPServer(("127.0.0.1", p_race), _MockSiblingRaceHandler)
        rt = threading.Thread(target=_serve_and_close, args=(rsrv,), daemon=True)
        rt.start()
        try:
            plan_race = _resolve_startup_port_and_handoff(
                db_path=self.db_path, preferred_port=p_race, max_port_tries=2, app_version=APP_VERSION, build_id="new11111new11111"
            )
            self.assertEqual(plan_race["action"], "reuse")
            self.assertEqual(plan_race["port"], p_race)
            self.assertEqual(race_state["shutdowns"], 0)
        finally:
            rsrv.shutdown()
            rt.join(timeout=2.0)

    def test_windowless_stdio_redacted_rolling_log_and_no_window_subprocess_flags(self) -> None:
        # 1. `sys.stdout = None` / `sys.stderr = None` safety (under `pythonw.exe`)
        orig_out, orig_err = sys.stdout, sys.stderr
        try:
            sys.stdout = None  # type: ignore[assignment]
            sys.stderr = None  # type: ignore[assignment]
            _ensure_safe_stdio()
            print("windowless stdout safe")
            print("windowless stderr safe", file=sys.stderr)
        finally:
            sys.stdout, sys.stderr = orig_out, orig_err

        # 2. Secret redaction + 256 KB -> 128 KB rolling truncation in `_append_journal_log`
        log_file = str(self.tmp_path / "sandbox_journal.log")
        secret_hash = "99887766554433221100FFEEDDCCBBAA99887766"
        _append_journal_log(
            f'Authorization: Bearer super_secret_oauth_tok account={secret_hash}',
            log_path=log_file,
        )
        txt1 = pathlib.Path(log_file).read_text(encoding="utf-8")
        self.assertNotIn("super_secret_oauth_tok", txt1)
        self.assertNotIn(secret_hash, txt1)

        chunk = "A" * 16000
        for i in range(20):
            _append_journal_log(f"line-{i}-{chunk}", log_path=log_file)
        final_size = os.path.getsize(log_file)
        self.assertLessEqual(final_size, MAX_LOG_BYTES)
        self.assertGreaterEqual(final_size, KEEP_LOG_TAIL_BYTES // 2)
        rolled_txt = pathlib.Path(log_file).read_text(encoding="utf-8")
        self.assertIn("rolled to recent 128 KB", rolled_txt)
        self.assertIn("line-19-", rolled_txt)

        # 3. Windows subprocess flags: `CREATE_NO_WINDOW` + sibling `python.exe` for folder picker,
        # and `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP` (NEVER `DETACHED_PROCESS`) + `DEVNULL` for detached worker!
        fake_dir = str(self.tmp_path / "py_install")
        os.makedirs(fake_dir, exist_ok=True)
        fake_py = os.path.join(fake_dir, "python.exe")
        fake_pyw = os.path.join(fake_dir, "pythonw.exe")
        pathlib.Path(fake_py).write_bytes(b"")
        pathlib.Path(fake_pyw).write_bytes(b"")

        if os.name == "nt":
            self.assertEqual(_resolve_console_python_executable(fake_pyw), fake_py)
            self.assertEqual(_resolve_windowless_python_executable(fake_py), fake_pyw)

        captured_run: dict[str, Any] = {}

        def _fake_picker_popen(cmd, **kwargs):
            captured_run["cmd"] = cmd
            captured_run["kwargs"] = kwargs
            proc = mock.Mock()
            proc.returncode = 0
            proc.communicate.return_value = (r"C:\Picked\Folder", "")
            proc.poll.return_value = 0
            return proc

        with mock.patch("journal_server.subprocess.Popen", side_effect=_fake_picker_popen), mock.patch.object(
            sys, "executable", fake_pyw
        ):
            picked = _pick_folder_via_subprocess("")
        self.assertEqual(picked, r"C:\Picked\Folder")
        self.assertEqual(captured_run["kwargs"].get("stderr"), subprocess.DEVNULL)
        if os.name == "nt":
            self.assertEqual(captured_run["cmd"][0], fake_py)
            expected_no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            self.assertEqual(captured_run["kwargs"].get("creationflags", 0) & expected_no_win, expected_no_win)

        captured_popen: dict[str, Any] = {}

        def _fake_popen(cmd, **kwargs):
            captured_popen["cmd"] = cmd
            captured_popen["kwargs"] = kwargs
            return mock.Mock()

        with mock.patch.object(sys, "executable", fake_py):
            _spawn_detached_background_worker(
                port=8765,
                db_path=self.db_path,
                log_path=log_file,
                popen_fn=_fake_popen,
            )
        self.assertIn("--background-worker", captured_popen["cmd"])
        self.assertEqual(captured_popen["kwargs"]["stdin"], subprocess.DEVNULL)
        self.assertEqual(captured_popen["kwargs"]["stdout"], subprocess.DEVNULL)
        self.assertEqual(captured_popen["kwargs"]["stderr"], subprocess.DEVNULL)
        if os.name == "nt":
            self.assertEqual(captured_popen["cmd"][0], fake_pyw)
            cflags = captured_popen["kwargs"]["creationflags"]
            self.assertTrue(bool(cflags & getattr(subprocess, "CREATE_NO_WINDOW", 0)))
            self.assertTrue(bool(cflags & getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)))
            self.assertFalse(bool(cflags & getattr(subprocess, "DETACHED_PROCESS", 0)))

    def test_end_to_end_detached_worker_boot_reuse_and_graceful_shutdown(self) -> None:
        p_det = _find_consecutive_free_ports(2)
        det_log = str(self.tmp_path / "e2e_detached.log")
        spawned_procs: list[Any] = []

        def _tracking_popen(*args, **kwargs):
            pr = subprocess.Popen(*args, **kwargs)
            spawned_procs.append(pr)
            return pr

        try:
            opened_urls: list[str] = []
            rc1 = journal_server_main(
                argv=["--port", str(p_det), "--db", self.db_path, "--detach", "--log-file", det_log],
                browser_open_fn=lambda u: opened_urls.append(u),
                popen_fn=_tracking_popen,
            )
            self.assertEqual(rc1, 0)
            self.assertEqual(opened_urls, [f"http://127.0.0.1:{p_det}/"])
            self.assertEqual(len(spawned_procs), 1)
            self.assertIsNone(spawned_procs[0].poll())

            # Second launch with same DB reuses `p_det` without spawning a second background worker
            rc2 = journal_server_main(
                argv=["--port", str(p_det), "--db", self.db_path, "--detach", "--log-file", det_log],
                browser_open_fn=lambda u: opened_urls.append(u),
                popen_fn=_tracking_popen,
            )
            self.assertEqual(rc2, 0)
            self.assertEqual(len(spawned_procs), 1)
            self.assertEqual(len(opened_urls), 2)

            # Shut down the real windowless worker via authenticated `POST /api/shutdown`
            tok = _fetch_local_csrf_token(p_det)
            self.assertIsNotNone(tok)
            assert tok is not None
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            req_stop = urllib.request.Request(
                f"http://127.0.0.1:{p_det}/api/shutdown",
                data=b"{}",
                method="POST",
                headers={"X-Journal-Token": tok, "Content-Type": "application/json"},
            )
            with opener.open(req_stop, timeout=3.0) as r_stop:
                self.assertEqual(r_stop.status, 200)

            spawned_procs[0].wait(timeout=4.0)
            self.assertEqual(spawned_procs[0].returncode, 0)
            self.assertTrue(_can_exclusively_bind_loopback(p_det))

            log_contents = pathlib.Path(det_log).read_text(encoding="utf-8")
            self.assertIn("Background worker started", log_contents)
            self.assertIn("Graceful shutdown requested", log_contents)
        finally:
            for pr in spawned_procs:
                if pr.poll() is None:
                    try:
                        pr.terminate()
                        pr.wait(timeout=2.0)
                    except Exception:
                        pass

    def test_v204_dashboard_js_syntax_dom_id_integrity_upgrade_and_cli_stop(self) -> None:
        self.assertGreaterEqual(_parse_version_tuple(APP_VERSION), (2, 0, 4))

        # 1. Verify embedded `<script>` syntax, static DOM ID integrity, & required v2.0.4 UX functions
        cfg_file = self.tmp_path / "js_check_cfg.json"
        tok_file = self.tmp_path / "js_check_tok.json"
        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            config_path=str(cfg_file),
            token_path=str(tok_file),
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(f"http://127.0.0.1:{ctx.bound_port}/", timeout=3.0) as resp:
                html_txt = resp.read().decode("utf-8")
        finally:
            server.shutdown()
            server.server_close()

        m_script = re.search(r"<script>([\s\S]*?)</script>", html_txt)
        self.assertIsNotNone(m_script)
        assert m_script is not None
        js_code = m_script.group(1)
        html_before_script = html_txt[: m_script.start()]

        # Every static `document.getElementById("X")` literal MUST exist in static HTML (except runtime SVG IDs)
        static_html_ids = set(re.findall(r'\bid="([^"]+)"', html_before_script))
        dynamic_runtime_ids = {"dayCurveSvg"}
        referenced_js_ids = set(re.findall(r'getElementById\(\s*"([^"]+)"\s*\)', js_code))
        missing_ids = referenced_js_ids - static_html_ids - dynamic_runtime_ids
        self.assertEqual(
            missing_ids,
            set(),
            msg=f"JS references getElementById(...) missing from static HTML: {sorted(missing_ids)}",
        )

        for required_sym in (
            "function syncAppInertState(",
            "function enterOfflineState(",
            "async function checkOfflineReconnect(",
            "async function flushDayNote(",
            "async function restoreStashedDayNoteDraftIfAny(",
            "async function runUiAction(",
            "this tab will wake up automatically once running",
            "pagehide",
        ):
            self.assertIn(required_sym, js_code)

        node_bin = shutil.which("node")
        if node_bin:
            js_file = self.tmp_path / "dashboard_check.js"
            js_file.write_text(js_code, encoding="utf-8")
            chk = subprocess.run(
                [node_bin, "--check", str(js_file)],
                capture_output=True,
                text=True,
                timeout=10.0,
            )
            self.assertEqual(chk.returncode, 0, msg=f"Embedded JS syntax error:\n{chk.stderr}")

        # 2. Verify an older background server (`v2.0.2`) is automatically shut down and upgraded
        p_202 = _find_consecutive_free_ports(2)
        target_db_id = _compute_db_id(self.db_path)
        mock_csrf = "v202_csrf_tok_abc"

        import http.server as _hs

        class _Mock202Handler(_hs.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/api/ping":
                    raw = json.dumps(
                        {"ok": True, "app": APP_SIGNATURE, "version": "2.0.2", "db_id": target_db_id}
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif self.path == "/":
                    raw = f'<html><head><meta name="journal-csrf" content="{mock_csrf}"></head></html>'.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

            def do_POST(self):
                if self.path == "/api/shutdown" and self.headers.get("X-Journal-Token") == mock_csrf:
                    raw = json.dumps({"ok": True, "shutting_down": True}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    srv_ref = self.server
                    threading.Thread(target=srv_ref.shutdown, daemon=True).start()
                    return
                self.send_response(403)
                self.end_headers()

        srv_202 = ExclusiveThreadingHTTPServer(("127.0.0.1", p_202), _Mock202Handler)

        def _run_202():
            try:
                srv_202.serve_forever()
            finally:
                srv_202.server_close()

        t_202 = threading.Thread(target=_run_202, daemon=True)
        t_202.start()
        try:
            plan = _resolve_startup_port_and_handoff(
                db_path=self.db_path,
                preferred_port=p_202,
                max_port_tries=2,
                app_version=APP_VERSION,
            )
            self.assertEqual(plan["action"], "bind")
            self.assertEqual(plan["port"], p_202)
            t_202.join(timeout=3.0)
            self.assertFalse(t_202.is_alive())
            self.assertTrue(_can_exclusively_bind_loopback(p_202))
        finally:
            try:
                srv_202.shutdown()
            except Exception:
                pass
            try:
                srv_202.server_close()
            except Exception:
                pass

        # 3. Verify `--stop` CLI flag: idempotent when stopped, exit 2 when job busy, ignores other DBs,
        # and stops matching DB cleanly even when combined with `--detach` (`Launch_Journal.bat --stop`).
        p_stop = _find_consecutive_free_ports(11)
        other_db = str(self.tmp_path / "other_cli_stop.db")
        opened_urls: list[str] = []
        popens: list[Any] = []

        # 3a. Nothing running -> exit 0
        rc_idle = journal_server_main(
            argv=["--stop", "--port", str(p_stop), "--db", self.db_path, "--log-file", ""],
            browser_open_fn=lambda u: opened_urls.append(u),
            popen_fn=lambda *a, **kw: popens.append((a, kw)),
        )
        self.assertEqual(rc_idle, 0)
        self.assertEqual(opened_urls, [])
        self.assertEqual(popens, [])

        # Spin up a sandboxed server on `p_stop + 1` (simulating fallback port within scan window)
        srv_stop, ctx_stop = create_journal_server(
            db_path=self.db_path,
            port=p_stop + 1,
            max_port_tries=1,
            config_path=str(cfg_file),
            token_path=str(tok_file),
        )

        def _serve_stop():
            try:
                srv_stop.serve_forever()
            finally:
                srv_stop.server_close()

        t_stop = threading.Thread(target=_serve_stop, daemon=True)
        t_stop.start()
        try:
            # 3b. Different `--db` -> exit 0, leaves `srv_stop` untouched!
            rc_other = journal_server_main(
                argv=["--stop", f"--port={p_stop}", "--db", other_db, "--log-file", ""],
                browser_open_fn=lambda u: opened_urls.append(u),
                popen_fn=lambda *a, **kw: popens.append((a, kw)),
            )
            self.assertEqual(rc_other, 0)
            self.assertIsNotNone(_probe_journal_ping(p_stop + 1))

            # 3c. Active job -> exit 2 (`409 job_running`), leaves `srv_stop` running!
            busy_started = threading.Event()
            release_busy = threading.Event()

            def _busy_work():
                busy_started.set()
                release_busy.wait(3.0)
                return {"ok": True}

            ok_job, _ = ctx_stop.jobs.start_job("cli_stop_busy_guard", _busy_work)
            self.assertTrue(ok_job)
            self.assertTrue(busy_started.wait(2.0))
            try:
                rc_busy = journal_server_main(
                    argv=["--stop", "--port", str(p_stop), "--db", self.db_path, "--log-file", ""],
                    browser_open_fn=lambda u: opened_urls.append(u),
                    popen_fn=lambda *a, **kw: popens.append((a, kw)),
                )
                self.assertEqual(rc_busy, 2)
                self.assertIsNotNone(_probe_journal_ping(p_stop + 1))
            finally:
                release_busy.set()

            for _ in range(40):
                if not ctx_stop.jobs.get_state()["running"]:
                    break
                time.sleep(0.03)

            # 3d. `--detach --stop` (`Launch_Journal.bat --stop` argv) -> stops `p_stop + 1` cleanly, 0 browser/popen!
            rc_stopped = journal_server_main(
                argv=["--detach", "--stop", f"--port={p_stop}", "--db", self.db_path, "--log-file", ""],
                browser_open_fn=lambda u: opened_urls.append(u),
                popen_fn=lambda *a, **kw: popens.append((a, kw)),
            )
            self.assertEqual(rc_stopped, 0)
            self.assertEqual(opened_urls, [])
            self.assertEqual(popens, [])
            t_stop.join(timeout=3.0)
            self.assertFalse(t_stop.is_alive())
            self.assertTrue(_can_exclusively_bind_loopback(p_stop + 1))
        finally:
            try:
                srv_stop.shutdown()
            except Exception:
                pass
            try:
                srv_stop.server_close()
            except Exception:
                pass


class TestPnLJournalV210StandaloneSettingsAndReleaseHygiene(SandboxedJournalTestCase):
    def test_resolve_default_db_path_backward_compatibility_with_enforcer_journal_db(self) -> None:
        home_box = self.tmp_path / "fake_home_db"
        home_box.mkdir()

        # 1. Canonical default path is always ~/.pnl_journal/pnl_journal.db (pure read-only helper)
        expected_new = str((home_box / ".pnl_journal" / "pnl_journal.db").resolve())
        self.assertEqual(os.path.abspath(resolve_default_db_path(str(home_box))), expected_new)
        self.assertIsNone(resolve_v22_legacy_db_path(str(home_box)))
        self.assertFalse((home_box / ".pnl_journal").exists())  # pure resolver never creates dirs

        # 2. Existing ~/enforcer_journal.db -> legacy resolver detects it without touching ~/.pnl_journal/
        legacy_file = home_box / "enforcer_journal.db"
        legacy_file.write_bytes(b"sqlite_placeholder")
        expected_leg = str(legacy_file.resolve())
        self.assertEqual(os.path.abspath(resolve_default_db_path(str(home_box))), expected_new)
        self.assertEqual(os.path.abspath(resolve_v22_legacy_db_path(str(home_box)) or ""), expected_leg)

        # 3. Both legacy files exist -> v2.2 legacy resolver prefers ~/pnl_journal.db
        legacy_pnl = home_box / "pnl_journal.db"
        legacy_pnl.write_bytes(b"new_placeholder")
        self.assertEqual(os.path.abspath(resolve_v22_legacy_db_path(str(home_box)) or ""), str(legacy_pnl.resolve()))
        self.assertEqual(os.path.abspath(resolve_default_db_path(str(home_box))), expected_new)

    def test_legacy_v204_enforcer_journal_signature_upgrade_handoff(self) -> None:
        self.assertEqual(APP_SIGNATURE, "pnl-journal")
        self.assertIn("enforcer-journal", ACCEPTED_APP_SIGNATURES)
        self.assertGreaterEqual(_parse_version_tuple(APP_VERSION), (2, 1, 0))

        p_204 = _find_consecutive_free_ports(2)
        target_db_id = _compute_db_id(self.db_path)
        mock_csrf = "v204_enforcer_csrf_xyz"

        import http.server as _hs

        class _Mock204EnforcerHandler(_hs.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/api/ping":
                    # Literal old `"enforcer-journal"` signature!
                    raw = json.dumps(
                        {"ok": True, "app": "enforcer-journal", "version": "2.0.4", "db_id": target_db_id}
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif self.path == "/":
                    raw = f'<html><head><meta name="journal-csrf" content="{mock_csrf}"></head></html>'.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

            def do_POST(self):
                if self.path == "/api/shutdown" and self.headers.get("X-Journal-Token") == mock_csrf:
                    raw = json.dumps({"ok": True, "shutting_down": True}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    srv_ref = self.server
                    threading.Thread(target=srv_ref.shutdown, daemon=True).start()
                    return
                self.send_response(403)
                self.end_headers()

        srv_204 = ExclusiveThreadingHTTPServer(("127.0.0.1", p_204), _Mock204EnforcerHandler)

        def _run_204() -> None:
            try:
                srv_204.serve_forever()
            finally:
                srv_204.server_close()

        t_204 = threading.Thread(target=_run_204, daemon=True)
        t_204.start()
        try:
            plan = _resolve_startup_port_and_handoff(
                db_path=self.db_path,
                preferred_port=p_204,
                max_port_tries=2,
                app_version=APP_VERSION,
            )
            self.assertEqual(plan["action"], "bind")
            self.assertEqual(plan["port"], p_204)
            t_204.join(timeout=3.0)
            srv_204.server_close()
            self.assertTrue(_can_exclusively_bind_loopback(p_204))
        finally:
            try:
                srv_204.shutdown()
            except Exception:
                pass
            try:
                srv_204.server_close()
            except Exception:
                pass

    def test_first_launch_csv_only_mode_and_settings_general_privacy_masking(self) -> None:
        dl_dir = self.tmp_path / "Downloads"
        dl_dir.mkdir()
        picked_initial_dirs: list[str] = []

        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
        )
        ctx.folder_picker_fn = lambda init_d: (picked_initial_dirs.append(init_d) or str(dl_dir))
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            # 1. Bootstrap reports clean CSV-only mode with zero pre-filled Downloads path
            with opener.open(urllib.request.Request(f"{base}/api/bootstrap", headers=hdrs), timeout=3.0) as rb:
                boot = json.loads(rb.read().decode("utf-8"))
            self.assertEqual(boot["broker_mode"], "csv_only")
            self.assertFalse(boot["enforcer_detected"])
            self.assertFalse(boot["use_enforcer_credentials"])
            self.assertFalse(boot["broker_sync_configured"])
            self.assertEqual(boot["default_tos_folder"], "")
            self.assertNotIn("PnL Enforcer", boot["schwab"]["message"])
            self.assertNotIn("PnL Enforcer", boot["webull"]["message"])

            # 2. Native folder picker opens at ~/Downloads when initial_dir is empty
            req_pick = urllib.request.Request(
                f"{base}/api/pick-folder",
                data=b"{}",
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_pick, timeout=3.0) as rp:
                pick_doc = json.loads(rp.read().decode("utf-8"))
            self.assertEqual(pick_doc["folder_path"], str(dl_dir))
            self.assertEqual(os.path.abspath(picked_initial_dirs[0]), str(dl_dir.resolve()))

            # 3. GET /api/settings returns tilde-masked DB path (zero OS username leak) & default callback URL
            with opener.open(urllib.request.Request(f"{base}/api/settings", headers=hdrs), timeout=3.0) as rs:
                s_doc = json.loads(rs.read().decode("utf-8"))["settings"]
            self.assertEqual(s_doc["mode"], "csv_only")
            self.assertFalse(s_doc["enforcer_detected"])
            self.assertEqual(s_doc["database"]["display_path"], "~/test_journal.db")
            self.assertEqual(s_doc["schwab"]["callback_url"], "https://127.0.0.1:8182")

            # 4. Cannot enable `use_enforcer_credentials` when enforcer_config.json does not exist
            req_mode = urllib.request.Request(
                f"{base}/api/settings/mode",
                data=json.dumps({"use_enforcer_credentials": True}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with self.assertRaises(urllib.error.HTTPError) as cm400:
                opener.open(req_mode, timeout=3.0)
            self.assertEqual(cm400.exception.code, 400)
            cm400.exception.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_standalone_schwab_oauth_flow_job_exempt_exchange_auto_refresh_401_retry_and_config_merge(self) -> None:
        # 1. Validate callback URL & redirect input edge cases (`%40` -> `@`, state mismatch, trailing slash)
        self.assertEqual(validate_schwab_callback_url("https://127.0.0.1:8182/"), "https://127.0.0.1:8182/")
        for bad_cb in (
            "http://127.0.0.1:8182",
            "https://evil.example.com:8182",
            "https://127.0.0.1:99999",
            "https://127.0.0.1:8182?foo=1",
        ):
            with self.assertRaises(ValueError):
                validate_schwab_callback_url(bad_cb)

        decoded_code = parse_schwab_redirect_input(
            "https://127.0.0.1:8182/?code=C0.auth_tok_abc%40&session=sess123&state=st_good",
            "https://127.0.0.1:8182",
            expected_state="st_good",
        )
        self.assertEqual(decoded_code, "C0.auth_tok_abc@")
        with self.assertRaises(ValueError):
            parse_schwab_redirect_input(
                "https://127.0.0.1:8182/?code=C0.auth_tok_abc%40&state=WRONG",
                "https://127.0.0.1:8182",
                expected_state="st_good",
            )
        with self.assertRaises(ValueError):
            parse_schwab_redirect_input(
                "https://127.0.0.1:8182/?error=access_denied",
                "https://127.0.0.1:8182",
                expected_state="st_good",
            )
        self.assertEqual(
            parse_schwab_redirect_input("C0.raw_only_code%40", "https://127.0.0.1:8182", expected_state=None),
            "C0.raw_only_code@",
        )
        # Scheme-less Chrome/Edge omnibox copy (`127.0.0.1:8182/?code=...` without `https://`)
        self.assertEqual(
            parse_schwab_redirect_input(
                "127.0.0.1:8182/?code=C0.omnibox_tok%40&session=s1&state=st_good",
                "https://127.0.0.1:8182",
                expected_state="st_good",
            ),
            "C0.omnibox_tok@",
        )
        # Non-ASCII state nonce raises clean ValueError (not compare_digest TypeError)
        with self.assertRaises(ValueError):
            parse_schwab_redirect_input(
                "https://127.0.0.1:8182/?code=C0.auth_tok_abc%40&state=st_\u200b",
                "https://127.0.0.1:8182",
                expected_state="st_good",
            )
        # Fallback JSON/dict key-value secret redaction without extra_secrets
        redacted_json = _redact_sensitive(
            '{"access_token": "secret_json_tok_999", "refresh_token": "secret_ref_888", \'app_secret\': \'sec_777\'}'
        )
        self.assertNotIn("secret_json_tok_999", redacted_json)
        self.assertNotIn("secret_ref_888", redacted_json)
        self.assertNotIn("sec_777", redacted_json)

        # 2. Pre-seed `pnl_journal_config.json` with a future `ai_review` section to prove updates preserve it!
        j_cfg = self.tmp_path / "pnl_journal_config.json"
        j_tok = self.tmp_path / "pnl_journal_schwab_token.json"
        j_cfg.write_text(
            json.dumps({"schema_version": 1, "ai_review": {"provider": "future_beta", "enabled": True}}),
            encoding="utf-8",
        )

        oauth_calls: list[tuple[str, dict, dict]] = []
        sc_get_calls: list[tuple[str, str]] = []
        opened_auth_urls: list[str] = []

        def _mock_oauth_post(url: str, headers: dict, form: dict):
            oauth_calls.append((url, headers, form))
            if form.get("grant_type") == "authorization_code":
                self.assertEqual(form["code"], "C0.live_code_777@")
                self.assertEqual(form["redirect_uri"], "https://127.0.0.1:8184")
                return 200, {
                    "access_token": "sc_access_initial_11111",
                    "refresh_token": "sc_refresh_initial_22222",
                    "id_token": "SHOULD_NEVER_BE_SAVED_JWT",
                    "token_type": "Bearer",
                    "expires_in": 1800,
                }
            if form.get("grant_type") == "refresh_token":
                return 200, {
                    "access_token": f"sc_access_refreshed_{len(oauth_calls)}",
                    "refresh_token": "sc_refresh_rotated_33333",
                    "token_type": "Bearer",
                    "expires_in": 1800,
                }
            return 400, {"error": "unsupported_grant_type"}

        fail_first_401 = {"armed": False}

        def _mock_sc_get(url: str, access_tok: str):
            sc_get_calls.append((url, access_tok))
            if fail_first_401["armed"] and "/accounts/accountNumbers" in url:
                fail_first_401["armed"] = False
                return 401, None
            if "/accounts/accountNumbers" in url:
                return 200, [{"accountNumber": "77777303", "hashValue": "SCHASH_SECRET_3030303030"}]
            if "/transactions?" in url:
                return 200, [
                    {
                        "activityId": 9101,
                        "orderId": 401,
                        "type": "TRADE",
                        "time": "2026-12-04T14:35:00+0000",
                        "transferItems": [
                            {"instrument": {"assetType": "EQUITY", "symbol": "AAPL"}, "amount": 50, "price": 220.00, "positionEffect": "OPENING"}
                        ],
                    },
                    {
                        "activityId": 9102,
                        "orderId": 402,
                        "type": "TRADE",
                        "time": "2026-12-04T14:45:00+0000",
                        "transferItems": [
                            {"feeType": "TAF_FEE", "instrument": {"assetType": "CURRENCY"}, "cost": -0.08},
                            {"instrument": {"assetType": "EQUITY", "symbol": "AAPL"}, "amount": -50, "price": 222.00, "positionEffect": "CLOSING"},
                        ],
                    },
                ]
            if "/orders?" in url:
                return 200, []
            return 404, None

        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(j_cfg),
            journal_token_path=str(j_tok),
            schwab_http_get_fn=_mock_sc_get,
            schwab_oauth_post_fn=_mock_oauth_post,
            enforcer_running_fn=lambda: False,
            browser_open_fn=lambda u: (opened_auth_urls.append(u) or True),
            sync_cooldown_sec=0.0,
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            # Guard check: non-ASCII CSRF header (`\xe9`) returns clean 403 (never compare_digest TypeError)
            req_non_ascii_csrf = urllib.request.Request(
                f"{base}/api/settings",
                headers={"X-Journal-Token": "bad_tok_\xe9"},
            )
            with self.assertRaises(urllib.error.HTTPError) as cm_csrf:
                opener.open(req_non_ascii_csrf, timeout=3.0)
            self.assertEqual(cm_csrf.exception.code, 403)
            cm_csrf.exception.close()

            # Guard check: non-ASCII paste artifact (`\u200b`) in app_key returns clean 400
            req_non_ascii_key = urllib.request.Request(
                f"{base}/api/settings/schwab/save",
                data=json.dumps(
                    {"app_key": "SC_KEY_\u200b", "app_secret": "SC_SECRET_1234", "callback_url": "https://127.0.0.1:8184"}
                ).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with self.assertRaises(urllib.error.HTTPError) as cm_ascii:
                opener.open(req_non_ascii_key, timeout=3.0)
            self.assertEqual(cm_ascii.exception.code, 400)
            cm_ascii.exception.close()

            # Step A: Start OAuth login (`/api/settings/schwab/auth-url`)
            req_auth = urllib.request.Request(
                f"{base}/api/settings/schwab/auth-url",
                data=json.dumps(
                    {
                        "app_key": "SC_STANDALONE_KEY_9876",
                        "app_secret": "SC_STANDALONE_SECRET_5432",
                        "callback_url": "https://127.0.0.1:8184",
                        "open_browser": True,
                    }
                ).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_auth, timeout=3.0) as ra:
                auth_doc = json.loads(ra.read().decode("utf-8"))
            self.assertTrue(auth_doc["ok"])
            self.assertEqual(len(opened_auth_urls), 1)
            q_auth = urllib.parse.parse_qs(urllib.parse.urlparse(auth_doc["auth_url"]).query)
            state_nonce = q_auth["state"][0]

            # Step B: Verify Auto-Sync is paused while OAuth login is pending!
            req_autosync = urllib.request.Request(
                f"{base}/api/sync-brokers",
                data=json.dumps({"broker": "ALL", "auto": True}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_autosync, timeout=3.0) as ras:
                as_doc = json.loads(ras.read().decode("utf-8"))
            self.assertTrue(as_doc["skipped"])
            self.assertIn("OAuth", as_doc["message"])

            # Step C: Start a background job, and verify `/api/settings/schwab/exchange` is NOT blocked by 409!
            job_ev = threading.Event()
            rel_ev = threading.Event()
            ctx.jobs.start_job("simulated_bg_import", lambda: (job_ev.set() or rel_ev.wait(3.0) or {"ok": True}))
            self.assertTrue(job_ev.wait(2.0))
            try:
                req_ex = urllib.request.Request(
                    f"{base}/api/settings/schwab/exchange",
                    data=json.dumps(
                        {
                            "redirect_url": f"https://127.0.0.1:8184/?code=C0.live_code_777%40&session=s1&state={urllib.parse.quote(state_nonce)}"
                        }
                    ).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                )
                with opener.open(req_ex, timeout=3.0) as rex:
                    self.assertEqual(rex.status, 200)
                    ex_doc = json.loads(rex.read().decode("utf-8"))
                self.assertTrue(ex_doc["ok"])
            finally:
                rel_ev.set()
            for _ in range(40):
                if not ctx.jobs.get_state()["running"]:
                    break
                time.sleep(0.03)

            # Verify no secrets leaked in GET /api/settings AND `id_token` stripped from disk AND `ai_review` survived!
            with opener.open(urllib.request.Request(f"{base}/api/settings", headers=hdrs), timeout=3.0) as rs2:
                raw_settings_txt = rs2.read().decode("utf-8")
            for secret_val in (
                "SC_STANDALONE_SECRET_5432",
                "SC_STANDALONE_KEY_9876",
                "sc_access_initial_11111",
                "sc_refresh_initial_22222",
                "SCHASH_SECRET_3030303030",
            ):
                self.assertNotIn(secret_val, raw_settings_txt)
            s_parsed = json.loads(raw_settings_txt)["settings"]
            self.assertEqual(s_parsed["schwab"]["app_key_masked"], "...9876")
            self.assertTrue(s_parsed["schwab"]["has_app_secret"])
            self.assertEqual(s_parsed["schwab"]["accounts"][0]["account"], "SCHWAB_303")

            disk_tok = json.loads(j_tok.read_text(encoding="utf-8"))
            self.assertNotIn("id_token", json.dumps(disk_tok))
            orig_refresh_exp = disk_tok["refresh_expires_at"]

            disk_cfg = json.loads(j_cfg.read_text(encoding="utf-8"))
            self.assertEqual(disk_cfg.get("ai_review"), {"provider": "future_beta", "enabled": True})

            # Step D: Expire `expires_at` within <300s -> `get_status()` reports `ready_auto_refresh` (zero network I/O!)
            # and `sync_recent()` proactively refreshes without extending `refresh_expires_at`!
            disk_tok["token"]["expires_at"] = int(time.time()) - 10
            j_tok.write_text(json.dumps(disk_tok, indent=2), encoding="utf-8")
            oauth_count_before_status = len(oauth_calls)
            st_check = ctx.schwab_adapter.get_status()
            self.assertTrue(st_check["ready"])
            self.assertEqual(st_check["status"], "ready_auto_refresh")
            self.assertEqual(len(oauth_calls), oauth_count_before_status)  # Zero network I/O in get_status()!

            sync1 = ctx.schwab_adapter.sync_recent(self.db, lookback_days=7)
            self.assertTrue(sync1["ok"])
            self.assertEqual(sync1["new_fills"], 2)
            refreshed_disk_tok = json.loads(j_tok.read_text(encoding="utf-8"))
            self.assertEqual(refreshed_disk_tok["refresh_expires_at"], orig_refresh_exp)
            self.assertTrue(refreshed_disk_tok["token"]["access_token"].startswith("sc_access_refreshed_"))

            # Step E: Arm a mid-sync HTTP 401 on an apparently unexpired token -> adapter refreshes once & succeeds!
            fail_first_401["armed"] = True
            oauth_before_401 = len(oauth_calls)
            sync2 = ctx.schwab_adapter.sync_recent(self.db, lookback_days=7)
            self.assertTrue(sync2["ok"])
            self.assertEqual(len(oauth_calls), oauth_before_401 + 1)

            # Step F: Disconnect standalone Schwab removes token file cleanly
            req_disc = urllib.request.Request(
                f"{base}/api/settings/schwab/disconnect",
                data=json.dumps({"clear_keys": True}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_disc, timeout=3.0) as rdisc:
                self.assertEqual(rdisc.status, 200)
            self.assertFalse(j_tok.exists())
        finally:
            server.shutdown()
            server.server_close()

    def test_enforcer_readonly_toggle_app_key_collision_guard_and_zero_write_delete_protection(self) -> None:
        enf_cfg = self.tmp_path / "enforcer_config.json"
        enf_tok = self.tmp_path / "schwab_token.json"
        j_cfg = self.tmp_path / "pnl_journal_config.json"
        j_tok = self.tmp_path / "pnl_journal_schwab_token.json"

        enf_cfg_bytes = json.dumps(
            {
                "brokers": {
                    "SCHWAB": {
                        "app_key": "ENFORCER_SHARED_SC_APP_KEY",
                        "selected_account_id": "ENF_HASH_1",
                    }
                }
            },
            indent=2,
        ).encode("utf-8")
        enf_tok_bytes = json.dumps(
            {"token": {"access_token": "enf_ro_tok", "expires_at": int(time.time()) + 1800}},
            indent=2,
        ).encode("utf-8")
        enf_cfg.write_bytes(enf_cfg_bytes)
        enf_tok.write_bytes(enf_tok_bytes)

        # Direct low-level write/delete/adapter guards MUST reject Enforcer files with PermissionError!
        with self.assertRaises(PermissionError):
            _write_json_atomic(str(enf_cfg), {"hack": 1})
        with self.assertRaises(PermissionError):
            _remove_file_guarded(str(enf_tok))
        with self.assertRaises(PermissionError):
            SchwabSyncAdapter(token_path=str(enf_tok), config_path=str(j_cfg), owns_token=True)

        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            config_path=str(enf_cfg),
            token_path=str(enf_tok),
            journal_config_path=str(j_cfg),
            journal_token_path=str(j_tok),
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            # 1. Auto-detects Enforcer config and defaults `use_enforcer_credentials` ON
            with opener.open(urllib.request.Request(f"{base}/api/settings", headers=hdrs), timeout=3.0) as rs:
                snap1 = json.loads(rs.read().decode("utf-8"))["settings"]
            self.assertTrue(snap1["enforcer_detected"])
            self.assertTrue(snap1["use_enforcer_credentials"])
            self.assertEqual(snap1["mode"], "enforcer_readonly")

            # 2. Saving standalone keys while linked to Enforcer is rejected with 409
            req_blocked = urllib.request.Request(
                f"{base}/api/settings/schwab/save",
                data=json.dumps({"app_key": "OTHER_KEY", "app_secret": "OTHER_SEC"}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with self.assertRaises(urllib.error.HTTPError) as cm_link:
                opener.open(req_blocked, timeout=3.0)
            self.assertEqual(cm_link.exception.code, 409)
            cm_link.exception.close()

            # 3. Toggle `use_enforcer_credentials` OFF -> entering Enforcer's exact Schwab `app_key` is blocked (409 collision guard)!
            req_off = urllib.request.Request(
                f"{base}/api/settings/mode",
                data=json.dumps({"use_enforcer_credentials": False}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_off, timeout=3.0) as roff:
                self.assertEqual(roff.status, 200)

            req_dup_key = urllib.request.Request(
                f"{base}/api/settings/schwab/save",
                data=json.dumps(
                    {"app_key": "ENFORCER_SHARED_SC_APP_KEY", "app_secret": "ANY_SECRET"}
                ).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with self.assertRaises(urllib.error.HTTPError) as cm_dup:
                opener.open(req_dup_key, timeout=3.0)
            self.assertEqual(cm_dup.exception.code, 409)
            dup_err = json.loads(cm_dup.exception.read().decode("utf-8"))
            cm_dup.exception.close()
            self.assertEqual(dup_err["code"], "enforcer_app_key_collision")

            # Byte-for-byte zero mutation of Enforcer files!
            self.assertEqual(enf_cfg.read_bytes(), enf_cfg_bytes)
            self.assertEqual(enf_tok.read_bytes(), enf_tok_bytes)
        finally:
            server.shutdown()
            server.server_close()

    def test_standalone_webull_discovery_and_db_bucket_split_fallback(self) -> None:
        j_cfg = self.tmp_path / "pnl_journal_config.json"
        j_tok = self.tmp_path / "pnl_journal_schwab_token.json"
        raw_wb_1 = "WB_STANDALONE_ACCT_4444"
        canon_wb_1 = canonicalize_webull_account(raw_wb_1)

        # Pre-import 1 Webull CSV under WEBULL_DEFAULT before configuring standalone Webull keys
        wb_csv_1 = _build_webull_csv(
            [
                "AAPL,AAPL,Buy,Filled,20,20,220.00,220.00,DAY,12/02/2026 09:35:00 EST,12/02/2026 09:35:01 EST",
                "AAPL,AAPL,Sell,Filled,20,20,222.00,222.00,DAY,12/02/2026 09:40:00 EST,12/02/2026 09:40:01 EST",
            ]
        )
        self.db.import_csv_files([("wb1.csv", wb_csv_1)], webull_account="WEBULL_DEFAULT")
        self.assertEqual(self.db.list_accounts(), ["WEBULL_DEFAULT"])

        def _mock_wb_http(uri: str, params: dict, hdrs: dict):
            self.assertIn("x-signature", hdrs)
            if uri == "/trading/accounts/list":
                return 200, {"data": [{"account_id": raw_wb_1, "account_type": "MARGIN"}]}
            return 200, []

        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(j_cfg),
            journal_token_path=str(j_tok),
            webull_http_get_fn=_mock_wb_http,
            enforcer_running_fn=lambda: False,
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            # 1. Save Webull keys & discover account -> automatically rekeys WEBULL_DEFAULT -> canon_wb_1!
            req_wb_save = urllib.request.Request(
                f"{base}/api/settings/webull/save",
                data=json.dumps({"app_key": "WB_ST_KEY_1111", "app_secret": "WB_ST_SEC_2222"}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_wb_save, timeout=3.0) as rws:
                wb_res = json.loads(rws.read().decode("utf-8"))
            self.assertTrue(wb_res["ok"])
            self.assertEqual(self.db.list_accounts(), [canon_wb_1])

            # 2. Disconnect standalone Webull (so config now has 0 Webull accounts, while DB has `canon_wb_1`)
            req_wb_disc = urllib.request.Request(
                f"{base}/api/settings/webull/disconnect",
                data=b"{}",
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_wb_disc, timeout=3.0) as rwd:
                self.assertEqual(rwd.status, 200)

            # 3. Upload a new Webull CSV with `webull_account: null` -> DB fallback targets `canon_wb_1` (NO split to WEBULL_DEFAULT!)
            wb_csv_2 = base64.b64encode(
                _build_webull_csv(
                    [
                        "NVDA,NVDA,Buy,Filled,10,10,135.00,135.00,DAY,12/03/2026 09:35:00 EST,12/03/2026 09:35:01 EST",
                        "NVDA,NVDA,Sell,Filled,10,10,137.00,137.00,DAY,12/03/2026 09:40:00 EST,12/03/2026 09:40:01 EST",
                    ]
                )
            ).decode("ascii")
            req_imp = urllib.request.Request(
                f"{base}/api/import-csv-files",
                data=json.dumps({"files": [{"name": "wb2.csv", "content_b64": wb_csv_2}], "webull_account": None}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_imp, timeout=3.0) as rimp:
                self.assertEqual(rimp.status, 202)
            for _ in range(40):
                with opener.open(urllib.request.Request(f"{base}/api/job-status", headers=hdrs), timeout=3.0) as rj:
                    if not json.loads(rj.read().decode("utf-8"))["job"]["running"]:
                        break
                time.sleep(0.03)
            self.assertEqual(self.db.list_accounts(), [canon_wb_1])
        finally:
            server.shutdown()
            server.server_close()

    def test_public_release_files_gplv3_gitignore_sample_csv_and_hygiene(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parent

        # 1. Official unmodified GNU GPLv3 LICENSE exact SHA-256 verification
        lic_path = repo_root / "LICENSE"
        self.assertTrue(lic_path.is_file(), "Missing LICENSE file")
        lic_sha = hashlib.sha256(lic_path.read_bytes()).hexdigest()
        self.assertEqual(
            lic_sha,
            "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986",
            "LICENSE does not match exact unmodified FSF GNU GPLv3 text!",
        )

        # 2. DISCLAIMER.md, README.md, CHANGELOG.md, sample_trades.csv, .gitattributes, FUNDING.yml, release.yml
        for req_name in (
            "DISCLAIMER.md",
            "README.md",
            "CHANGELOG.md",
            "sample_trades.csv",
            ".gitattributes",
            ".github/FUNDING.yml",
            ".github/workflows/release.yml",
        ):
            self.assertTrue((repo_root / req_name).is_file(), f"Missing {req_name}")

        funding_txt = (repo_root / ".github/FUNDING.yml").read_text(encoding="utf-8")
        self.assertIn("buy_me_a_coffee: dbcodez", funding_txt)

        rel_wf_txt = (repo_root / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertIn("--prerelease --latest=false", rel_wf_txt)
        self.assertIn("--build-release-bundle", rel_wf_txt)

        changelog_txt = (repo_root / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("### Friendly Summary", changelog_txt)
        self.assertIn("### Detailed Summary", changelog_txt)

        readme_txt = (repo_root / "README.md").read_text(encoding="utf-8")
        self.assertIn("LICENSE", readme_txt)
        self.assertIn("DISCLAIMER.md", readme_txt)
        self.assertIn("sample_trades.csv", readme_txt)
        self.assertIn("https://github.com/DBCodez/pnl-journal", readme_txt)
        self.assertIn("https://buymeacoffee.com/dbcodez", readme_txt)
        self.assertIn("PnL Journal™", readme_txt)
        self.assertIn("PnL Enforcer™", readme_txt)
        self.assertIn("docs/screenshots/calendar.png", readme_txt)
        self.assertIn("docs/screenshots/session-review.png", readme_txt)
        self.assertIn("docs/screenshots/detailed-stats.png", readme_txt)

        # 3. `sample_trades.csv` imports cleanly with 0 warnings, 0 quarantined rows, and settled fees
        sample_bytes = (repo_root / "sample_trades.csv").read_bytes()
        demo_db = JournalDB(str(self.tmp_path / "sample_demo.db"))
        imp = demo_db.import_csv_files([("sample_trades.csv", sample_bytes)])
        self.assertEqual(imp["warnings_count"], 0, f"sample_trades.csv warnings: {imp.get('warnings')}")
        self.assertEqual(imp["quarantined_added"], 0)
        self.assertGreaterEqual(imp["trades_built"], 10)
        st = demo_db.get_detailed_stats()["metrics"]
        self.assertEqual(st["provisional_fee_trades"], 0)
        self.assertGreater(st["total_commissions"], 0.0)
        self.assertGreater(st["total_fees"], 0.0)

        # 4. Public file scrub check (zero legacy personal subfolder defaults or personal account suffixes)
        public_files = (
            "journal_db.py",
            "broker_sync.py",
            "journal_server.py",
            "test_journal.py",
            "Launch_Journal.bat",
            "README.md",
            "DISCLAIMER.md",
            "CHANGELOG.md",
            "sample_trades.csv",
            ".gitattributes",
            ".github/FUNDING.yml",
            ".github/workflows/release.yml",
        )
        forbidden_tokens = ("TOS" + " Trades", "647" + "SCHW", "470" + "SCHW", "8EH" + "9", "TEL" + "4")
        generic_ci_usernames = {
            "runner",
            "runneradmin",
            "root",
            "user",
            "admin",
            "administrator",
            "ubuntu",
            "vscode",
            "codespace",
            "docker",
            "guest",
            "default",
            "test",
        }
        in_ci = bool(os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"))
        real_os_user = os.path.basename(_REAL_USER_HOME).strip()
        check_real_user_re = (
            re.compile(rf"\b{re.escape(real_os_user)}\b")
            if (not in_ci and len(real_os_user) >= 3 and real_os_user.lower() not in generic_ci_usernames)
            else None
        )
        real_home_fwd = _REAL_USER_HOME.replace("\\", "/")

        for pf in public_files:
            txt = (repo_root / pf).read_text(encoding="utf-8")
            for tok in forbidden_tokens:
                self.assertNotIn(tok, txt, f"Found un-scrubbed token {tok!r} in {pf}")
            if not in_ci and len(_REAL_USER_HOME) >= 5:
                self.assertNotIn(_REAL_USER_HOME, txt, f"Found real OS home path in {pf}")
                self.assertNotIn(real_home_fwd, txt, f"Found forward-slash real OS home path in {pf}")
            if check_real_user_re is not None:
                self.assertIsNone(
                    check_real_user_re.search(txt),
                    f"Found un-scrubbed local OS username in public file {pf}",
                )

        # 5. `.gitignore` rules verification via `git check-ignore`
        git_bin = shutil.which("git")
        if git_bin and (repo_root / ".git").exists():
            must_ignore = (
                "AGENTS.md",
                "GEMINI.md",
                "ask_claude.py",
                ".claude_debate_prompt.txt",
                "pnl_journal_config.json",
                "enforcer_config.json",
                "pnl_journal_schwab_token.json",
                "schwab_token.json",
                "demo.db",
                "demo.db-wal",
                "pnl_journal.log",
                "pnl_journal_diagnostics.jsonl",
                "pnl_journal_bug_buffer.json",
                "journal_server.py.prev",
                ".update_state.json",
                "private_statement.csv",
                "journal_backup.pnlbak",
            )
            for ign_target in must_ignore:
                res_ign = subprocess.run(
                    [git_bin, "check-ignore", "-q", ign_target],
                    cwd=str(repo_root),
                    capture_output=True,
                    timeout=5.0,
                )
                self.assertEqual(res_ign.returncode, 0, f"Expected .gitignore to ignore {ign_target!r}")

            for must_track in ("sample_trades.csv", ".gitattributes", ".github/FUNDING.yml", ".github/workflows/release.yml"):
                res_trk = subprocess.run(
                    [git_bin, "check-ignore", "-q", must_track],
                    cwd=str(repo_root),
                    capture_output=True,
                    timeout=5.0,
                )
                self.assertNotEqual(res_trk.returncode, 0, f"{must_track} MUST NOT be git-ignored!")

    def test_strict_semver_github_url_allowlist_and_optin_zero_network_default(self) -> None:
        # 1. Strict 3-part ASCII semver parser (`v2.1.1` valid; beta/rc, partial, Unicode digits rejected)
        self.assertEqual(_parse_strict_semver("v2.1.1"), (2, 1, 1))
        self.assertEqual(_parse_strict_semver("2.10.0"), (2, 10, 0))
        self.assertEqual(_parse_version_tuple("v2.1.1"), (2, 1, 1))
        for bad_ver in ("v2.1.0-beta.1", "2.2.0-rc1", "2.1", "v02.1.0", "2.1.1\u200b", "٢.١.٠", ""):
            self.assertIsNone(_parse_strict_semver(bad_ver), f"Expected strict semver rejection for {bad_ver!r}")

        # 2. GitHub HTTPS URL allowlist (initial vs. redirect)
        _validate_allowlisted_github_url("https://api.github.com/repos/DBCodez/pnl-journal/releases/latest")
        _validate_allowlisted_github_url(
            "https://github.com/DBCodez/pnl-journal/releases/download/v2.1.1/SHA256SUMS.txt"
        )
        _validate_allowlisted_github_url(
            "https://objects.githubusercontent.com/github-production-release-asset/asset.zip",
            is_redirect=True,
        )
        for bad_gh_url in (
            "http://api.github.com/repos/DBCodez/pnl-journal/releases/latest",
            "https://api.github.com:8443/repos/DBCodez/pnl-journal/releases/latest",
            "https://user:pass@api.github.com/repos/DBCodez/pnl-journal/releases/latest",
            "https://api.github.com/repos/Attacker/pnl-journal/releases/latest",
            "https://objects.githubusercontent.com/asset.zip",  # Forbidden as INITIAL URL
            "https://evil.example.com/repos/DBCodez/pnl-journal/releases/latest",
        ):
            with self.assertRaises(ValueError):
                _validate_allowlisted_github_url(bad_gh_url, is_redirect=False)

        # 3. Default `auto_check_updates: false` makes ZERO network calls and never creates config on disk!
        j_cfg = self.tmp_path / "pnl_journal_config.json"
        git_app_dir = self.tmp_path / "git_checkout_sim"
        git_app_dir.mkdir()
        (git_app_dir / ".git").mkdir()
        shutil.copy2(pathlib.Path(__file__).resolve().parent / "CHANGELOG.md", git_app_dir / "CHANGELOG.md")

        cur_any = _parse_any_semver_tag(APP_VERSION)
        self.assertIsNotNone(cur_any)
        assert cur_any is not None
        cur_semver = cur_any[0]
        next_ver = f"{cur_semver[0]}.{cur_semver[1]}.{cur_semver[2] + 1}"
        fetch_calls: list[str] = []

        def _mock_fetch(url: str, max_b: int, timeout_s: float):
            fetch_calls.append(url)
            rel_payload = {
                "tag_name": f"v{next_ver}",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-08T12:00:00Z",
                "body": "### Friendly Summary\n- Faster sync\n\n### Detailed Summary\n- Technical detail",
                "assets": [
                    {"name": f"pnl-journal-v{next_ver}.zip"},
                    {"name": "SHA256SUMS.txt"},
                ],
            }
            return 200, json.dumps(rel_payload).encode("utf-8")

        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(j_cfg),
            app_dir=str(git_app_dir),
            update_fetch_fn=_mock_fetch,
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            with opener.open(urllib.request.Request(f"{base}/api/bootstrap", headers=hdrs), timeout=3.0) as rb:
                boot = json.loads(rb.read().decode("utf-8"))
            self.assertFalse(boot["auto_check_updates"])
            self.assertEqual(fetch_calls, [])
            self.assertFalse(j_cfg.exists())

            # Auto-check POST while disabled -> skipped with 0 network calls!
            req_auto = urllib.request.Request(
                f"{base}/api/update/check",
                data=json.dumps({"auto": True}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_auto, timeout=3.0) as r_auto:
                auto_doc = json.loads(r_auto.read().decode("utf-8"))
            self.assertTrue(auto_doc["skipped"])
            self.assertEqual(fetch_calls, [])
            self.assertFalse(j_cfg.exists())

            # Offline What's New endpoint (`/api/changelog`) works with 0 network calls!
            with opener.open(urllib.request.Request(f"{base}/api/changelog", headers=hdrs), timeout=3.0) as rcl:
                cl_doc = json.loads(rcl.read().decode("utf-8"))
            self.assertTrue(cl_doc["ok"])
            self.assertGreaterEqual(len(cl_doc["friendly_summary"]), 3)
            self.assertEqual(fetch_calls, [])

            # Manual check (`auto: false`) queries once, and `.git` guard hard-disables `can_auto_install`!
            req_man = urllib.request.Request(
                f"{base}/api/update/check",
                data=json.dumps({"auto": False}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_man, timeout=3.0) as r_man:
                man_doc = json.loads(r_man.read().decode("utf-8"))
            self.assertEqual(len(fetch_calls), 1)
            self.assertTrue(man_doc["update_available"])
            self.assertEqual(man_doc["latest_version"], next_ver)
            self.assertFalse(man_doc["can_auto_install"])
            self.assertTrue(man_doc["git_checkout_detected"])

            # Attempting `/api/update/apply` inside a `.git` checkout is hard-blocked with 409!
            req_app_git = urllib.request.Request(
                f"{base}/api/update/apply",
                data=json.dumps({"version": next_ver}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with self.assertRaises(urllib.error.HTTPError) as cm_git:
                opener.open(req_app_git, timeout=3.0)
            self.assertEqual(cm_git.exception.code, 409)
            cm_git.exception.close()

            # Preference endpoint: strict boolean check (`"false"` string rejected with 400) & permanent support dismiss
            req_bad_bool = urllib.request.Request(
                f"{base}/api/settings/preferences",
                data=json.dumps({"hide_support_prompt": "true"}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with self.assertRaises(urllib.error.HTTPError) as cm_bool:
                opener.open(req_bad_bool, timeout=3.0)
            self.assertEqual(cm_bool.exception.code, 400)
            cm_bool.exception.close()

            req_hide = urllib.request.Request(
                f"{base}/api/settings/preferences",
                data=json.dumps({"hide_support_prompt": True}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_hide, timeout=3.0) as rh:
                h_doc = json.loads(rh.read().decode("utf-8"))
            self.assertTrue(h_doc["preferences"]["hide_support_prompt"])
        finally:
            server.shutdown()
            server.server_close()

    def test_verified_ota_update_sha256_tamper_abort_staged_self_check_prev_swap_and_preamble_rollback(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parent
        live_app_dir = self.tmp_path / "standalone_install"
        build_src_good = self.tmp_path / "src_v211_good"
        build_src_crash = self.tmp_path / "src_v211_crash"
        dist_good = self.tmp_path / "dist_good"
        dist_crash = self.tmp_path / "dist_crash"
        for d in (live_app_dir, build_src_good, build_src_crash):
            d.mkdir()
            for fn in UPDATABLE_FILES:
                shutil.copy2(repo_root / fn, d / fn)

        cur_any = _parse_any_semver_tag(APP_VERSION)
        self.assertIsNotNone(cur_any)
        assert cur_any is not None
        cur_semver = cur_any[0]
        cur_ver = APP_VERSION
        next_ver = f"{cur_semver[0]}.{cur_semver[1]}.{cur_semver[2] + 1}"

        # Bump synthetic good release to `next_ver` and also update `Launch_Journal.bat` (leaving `LICENSE` byte-identical!)
        srv_txt_cur = (repo_root / "journal_server.py").read_text(encoding="utf-8")
        srv_txt_next = srv_txt_cur.replace(f'APP_VERSION = "{cur_ver}"', f'APP_VERSION = "{next_ver}"', 1)
        self.assertNotEqual(srv_txt_next, srv_txt_cur)
        (build_src_good / "journal_server.py").write_text(srv_txt_next, encoding="utf-8")
        orig_bat_bytes = (repo_root / "Launch_Journal.bat").read_bytes()
        updated_bat_bytes = orig_bat_bytes + b"\r\n:: synthetic launcher update marker\r\n"
        (build_src_good / "Launch_Journal.bat").write_bytes(updated_bat_bytes)
        good_bundle = build_verified_release_bundle(
            str(build_src_good), str(dist_good), release_tag=f"v{next_ver}", expected_app_version=next_ver
        )
        good_zip_bytes = pathlib.Path(good_bundle["zip_path"]).read_bytes()
        good_sums_bytes = pathlib.Path(good_bundle["sums_path"]).read_bytes()

        # Build a syntactically valid (`compile()` passes!) `next_ver` bundle that crashes inside `--self-check`!
        srv_txt_crash = srv_txt_next.replace(
            "def _execute_isolated_self_check() -> int:",
            "def _execute_isolated_self_check() -> int:\n    raise RuntimeError('Simulated post-import self-check crash!')",
            1,
        )
        (build_src_crash / "journal_server.py").write_text(srv_txt_crash, encoding="utf-8")
        crash_bundle = build_verified_release_bundle(
            str(build_src_crash), str(dist_crash), release_tag=f"v{next_ver}", expected_app_version=next_ver
        )
        crash_zip_bytes = pathlib.Path(crash_bundle["zip_path"]).read_bytes()
        crash_sums_bytes = pathlib.Path(crash_bundle["sums_path"]).read_bytes()

        active_assets = {"zip": good_zip_bytes, "sums": good_sums_bytes}
        spawn_calls: list[tuple] = []

        class _DummyCompletedTakeoverProc:
            def poll(self):
                return 0

        def _mock_fetch(url: str, max_b: int, timeout_s: float):
            if url.endswith("/releases/latest"):
                rel = {
                    "tag_name": f"v{next_ver}",
                    "draft": False,
                    "prerelease": False,
                    "body": f"### Friendly Summary\n- Verified v{next_ver} update\n\n### Detailed Summary\n- Checksum & self-check verified",
                    "assets": [
                        {
                            "name": f"pnl-journal-v{next_ver}.zip",
                            "digest": f"sha256:{hashlib.sha256(active_assets['zip']).hexdigest()}",
                        },
                        {
                            "name": "SHA256SUMS.txt",
                            "digest": f"sha256:{hashlib.sha256(active_assets['sums']).hexdigest()}",
                        },
                    ],
                }
                return 200, json.dumps(rel).encode("utf-8")
            if url.endswith("/SHA256SUMS.txt"):
                return 200, active_assets["sums"]
            if url.endswith(f"/pnl-journal-v{next_ver}.zip"):
                return 200, active_assets["zip"]
            return 404, b""

        def _mock_spawn(port: int, db_p: str, log_p: str, app_d: str):
            spawn_calls.append((port, db_p, app_d))
            # Simulate clean port takeover shutting down old server
            ctx.jobs.begin_shutdown()
            return _DummyCompletedTakeoverProc()

        j_cfg = self.tmp_path / "pnl_journal_config.json"
        j_cfg.write_text(json.dumps({"schema_version": 1, "custom_keep": True}), encoding="utf-8")
        j_cfg_before = j_cfg.read_bytes()

        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(j_cfg),
            app_dir=str(live_app_dir),
            update_fetch_fn=_mock_fetch,
            update_spawn_fn=_mock_spawn,
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            # 1. Check update -> discovers v2.1.1 with `can_auto_install: True`
            with opener.open(
                urllib.request.Request(f"{base}/api/update/check", data=b'{"auto": false}', method="POST", headers=hdrs),
                timeout=3.0,
            ) as rc1:
                chk1 = json.loads(rc1.read().decode("utf-8"))
            self.assertTrue(chk1["can_auto_install"])

            # 2. Tamper 1 byte of `.zip` -> `/api/update/apply` aborts safely before modifying live files!
            active_assets["zip"] = good_zip_bytes[:-4] + b"\x00\x00\x00\x00"
            with opener.open(
                urllib.request.Request(
                    f"{base}/api/update/apply",
                    data=json.dumps({"version": next_ver}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=3.0,
            ) as ra1:
                self.assertEqual(ra1.status, 202)
            for _ in range(60):
                st1 = ctx.get_update_status_snapshot()["progress"]
                if not st1["running"]:
                    break
                time.sleep(0.05)
            self.assertEqual(st1["stage"], "error")
            self.assertIn("SHA-256", st1["error"])
            self.assertIn(f'APP_VERSION = "{cur_ver}"', (live_app_dir / "journal_server.py").read_text(encoding="utf-8"))
            self.assertEqual(spawn_calls, [])

            # 3. Valid SHA-256 bundle that crashes `--self-check` -> aborts before swapping any live file!
            active_assets["zip"] = crash_zip_bytes
            active_assets["sums"] = crash_sums_bytes
            ctx._last_update_check_mono = 0.0
            with opener.open(
                urllib.request.Request(f"{base}/api/update/check", data=b'{"auto": false}', method="POST", headers=hdrs),
                timeout=3.0,
            ):
                pass
            with opener.open(
                urllib.request.Request(
                    f"{base}/api/update/apply",
                    data=json.dumps({"version": next_ver}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=3.0,
            ):
                pass
            for _ in range(120):
                st2 = ctx.get_update_status_snapshot()["progress"]
                if not st2["running"]:
                    break
                time.sleep(0.08)
            self.assertEqual(st2["stage"], "error")
            self.assertIn("self-check", st2["error"].lower())
            self.assertIn(f'APP_VERSION = "{cur_ver}"', (live_app_dir / "journal_server.py").read_text(encoding="utf-8"))
            self.assertFalse((live_app_dir / "journal_server.py.prev").exists())
            self.assertEqual(spawn_calls, [])

            # 4. Valid `next_ver` bundle -> passes SHA-256 + `--self-check`, saves `.prev` (including `.bat.prev`), skips unchanged `LICENSE`!
            active_assets["zip"] = good_zip_bytes
            active_assets["sums"] = good_sums_bytes
            ctx._last_update_check_mono = 0.0
            with opener.open(
                urllib.request.Request(f"{base}/api/update/check", data=b'{"auto": false}', method="POST", headers=hdrs),
                timeout=3.0,
            ):
                pass
            with opener.open(
                urllib.request.Request(
                    f"{base}/api/update/apply",
                    data=json.dumps({"version": next_ver}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=3.0,
            ):
                pass
            for _ in range(150):
                st3 = ctx.get_update_status_snapshot()["progress"]
                if st3["restarting"] or not st3["running"]:
                    break
                time.sleep(0.08)
            self.assertTrue(st3["restarting"], f"Expected restarting stage, got: {st3}")
            self.assertEqual(len(spawn_calls), 1)
            self.assertIn(f'APP_VERSION = "{next_ver}"', (live_app_dir / "journal_server.py").read_text(encoding="utf-8"))
            self.assertIn(f'APP_VERSION = "{cur_ver}"', (live_app_dir / "journal_server.py.prev").read_text(encoding="utf-8"))
            self.assertTrue((live_app_dir / "Launch_Journal.bat.prev").is_file())
            self.assertEqual((live_app_dir / "Launch_Journal.bat").read_bytes(), updated_bat_bytes)
            self.assertFalse((live_app_dir / "LICENSE.prev").exists())  # Byte-identical file skipped!
            self.assertEqual(j_cfg.read_bytes(), j_cfg_before)  # Config untouched!

            # 5. Simulate interrupted `"applying"` state -> stdlib preamble auto-restores `.prev` (including `.bat.prev`)!
            st_file = live_app_dir / ".update_state.json"
            st_doc = json.loads(st_file.read_text(encoding="utf-8"))
            st_doc["status"] = "applying"
            st_file.write_text(json.dumps(st_doc), encoding="utf-8")
            self.assertTrue(_recover_interrupted_update_if_needed(str(live_app_dir)))
            self.assertIn(f'APP_VERSION = "{cur_ver}"', (live_app_dir / "journal_server.py").read_text(encoding="utf-8"))
            self.assertEqual((live_app_dir / "Launch_Journal.bat").read_bytes(), orig_bat_bytes)
            self.assertFalse(st_file.exists())
            self.assertTrue((live_app_dir / ".last_update_rollback.json").is_file())
        finally:
            server.shutdown()
            server.server_close()

    def test_two_tier_confidential_jsonl_canary_fence_preview_hash_lock_note_word_boundary_and_ssrf_guard(self) -> None:
        # 1. Word-boundary `\b` username redaction preserves "annual"/"channel"/"cannot"/"scanned" while scrubbing "Ann" & home path!
        scrubbed_note, red_cnt = _sanitize_user_bug_note(
            "Checked annual channel stats (cannot fail, scanned clean) for Ann at C:/Users/Ann/Desktop/trades.csv sold at 187.42 ($1,250.00)",
            known_home_dir="C:\\Users\\Ann",
            known_username="Ann",
            known_hostname="TRADERBOX",
        )
        for keep_word in ("annual", "channel", "cannot", "scanned"):
            self.assertIn(keep_word, scrubbed_note)
        self.assertNotIn("Ann", scrubbed_note)
        self.assertNotIn("187.42", scrubbed_note)
        self.assertNotIn("1,250.00", scrubbed_note)
        self.assertGreaterEqual(red_cnt, 4)

        # 2. Global IP & post-connect peer-IP DNS-rebinding SSRF guard
        self.assertTrue(_is_public_global_ip("1.1.1.1"))
        for non_public_ip in (
            "127.0.0.1",
            "10.0.0.5",
            "172.20.1.1",
            "192.168.1.50",
            "169.254.169.254",
            "100.64.12.34",
            "::1",
            "::ffff:127.0.0.1",
            "fe80::1",
        ):
            self.assertFalse(_is_public_global_ip(non_public_ip), f"Expected non-public rejection for {non_public_ip}")
        for bad_relay in (
            "http://relay.example.com/v1/bugs",
            "https://127.0.0.1/v1/bugs",
            "https://localhost/v1/bugs",
            "https://box.local/v1/bugs",
            "https://relay.example.com:8443/v1/bugs",
        ):
            with self.assertRaises(ValueError):
                validate_bug_report_relay_url(bad_relay)

        sent_requests: list[tuple] = []

        class _MockReboundSocket:
            def getpeername(self):
                return ("127.0.0.1", 443)

        class _MockReboundHTTPSConn:
            def __init__(self, host, port=443, timeout=10.0, context=None):
                self.sock = None

            def connect(self):
                self.sock = _MockReboundSocket()

            def request(self, *args, **kwargs):
                sent_requests.append((args, kwargs))

            def close(self):
                self.sock = None

        with mock.patch("journal_server.http.client.HTTPSConnection", _MockReboundHTTPSConn):
            with self.assertRaises(PermissionError):
                default_bug_report_https_post("https://rebind.example.com/v1/report", b'{"test":1}')
        self.assertEqual(sent_requests, [])  # Blocked BEFORE writing 1 byte to socket!

        # 3. Tier-1 valid JSONL header + 512KB->256KB roll integrity
        diag_file = self.tmp_path / "pnl_journal_diagnostics.jsonl"
        bug_buf_file = self.tmp_path / "pnl_journal_bug_buffer.json"
        log_file = self.tmp_path / "pnl_journal.log"
        j_cfg = self.tmp_path / "pnl_journal_config.json"
        enf_cfg = self.tmp_path / "enforcer_config.json"
        enf_tok = self.tmp_path / "schwab_token.json"

        # Seed confidential canaries into SQLite, pnl_journal.log, and Tier-1 diagnostics JSONL!
        _append_journal_log("CANARY_LOG_SECRET_NOTE_999", log_path=str(log_file))
        self.db.save_daily_note("2026-12-04", "CANARY_DAILY_NOTE_PROFIT_8888", ["CANARY_TAG"], "Calm")

        # Configure Enforcer closed (expired 30m Schwab token) + working Webull to also verify partial-sync amber warning!
        enf_cfg.write_text(
            json.dumps(
                {
                    "brokers": {
                        "SCHWAB": {"selected_account_id": "H1"},
                        "WEBULL": {
                            "app_key": "wb_k",
                            "app_secret": "wb_s",
                            "selected_account_id": "WB_1",
                            "cached_accounts": [{"id": "WB_1", "label": "Webull (...1111)"}],
                        },
                    }
                }
            ),
            encoding="utf-8",
        )
        enf_tok.write_text(
            json.dumps({"token": {"access_token": "exp_sc", "expires_at": int(time.time()) - 3600}}),
            encoding="utf-8",
        )
        j_cfg.write_text(
            json.dumps({"use_enforcer_credentials": True, "bug_report_url": "https://bugs.example.com/v1/intake"}),
            encoding="utf-8",
        )

        transmitted_payloads: list[bytes] = []
        inject_mid_send_event = {"armed": True}

        def _mock_bug_post(url: str, raw_b: bytes) -> int:
            self.assertEqual(url, "https://bugs.example.com/v1/intake")
            transmitted_payloads.append(raw_b)
            if inject_mid_send_event["armed"]:
                inject_mid_send_event["armed"] = False
                ctx.bug_buffer.record_bug_signature(
                    "sqlite_error", "OperationalError", "journal_db.py:init_schema:10", "internal"
                )
            return 200

        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            config_path=str(enf_cfg),
            token_path=str(enf_tok),
            journal_config_path=str(j_cfg),
            diagnostics_path=str(diag_file),
            bug_buffer_path=str(bug_buf_file),
            webull_http_get_fn=lambda u, p, h: (200, {"has_next": False, "orders": []}),
            enforcer_running_fn=lambda: False,
            bug_report_post_fn=_mock_bug_post,
            sync_cooldown_sec=0.0,
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            # Force >512 KB into Tier-1 diagnostics to verify rolling truncation keeps EVERY line valid JSONL + Line-1 _notice!
            for idx_r in range(95):
                ctx.diagnostics.record(
                    "WARN",
                    "stress_roll",
                    "canary_local_event",
                    {"idx": idx_r, "canary": "CANARY_TIER1_TICKER_ZZZZ_" + ("X" * 6500)},
                )
            self.assertTrue(diag_file.is_file())
            self.assertLessEqual(diag_file.stat().st_size, 524_288)
            diag_lines = diag_file.read_text(encoding="utf-8").splitlines()
            first_obj = json.loads(diag_lines[0])
            self.assertEqual(first_obj["_notice"], "CONFIDENTIAL_LOCAL_ONLY_DO_NOT_TRANSMIT")
            for ln in diag_lines:
                json.loads(ln)  # Every single line must be 100% valid JSON!

            # Raise an exception containing canary ticker, price, and OS path through our capture boundary
            try:
                raise ValueError("CANARY_EXC_TICKER sold 300 at $4,533.69 in C:\\Users\\CanarySecret\\x.csv")
            except ValueError as canary_exc:
                ctx.diagnostics.record("ERROR", "test", "canary_exc", {"err": str(canary_exc)})
                ctx.bug_buffer.record_bug_signature(
                    "job_crash",
                    type(canary_exc).__name__,
                    _extract_safe_app_location(canary_exc.__traceback__),
                    "/api/import-csv-files",
                    flush_now=True,
                )
            # Attempt to sneak dynamic canary prose into `record_bug_signature` -> MUST be dropped!
            self.assertFalse(
                ctx.bug_buffer.record_bug_signature("job_crash", "bad code with spaces CANARY", "journal_db.py:f:1")
            )

            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            # Verify partial multi-broker sync returns `partial: True` and updated Enforcer-closed companion hint!
            with opener.open(
                urllib.request.Request(
                    f"{base}/api/sync-brokers",
                    data=json.dumps({"broker": "ALL", "auto": False}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=3.0,
            ) as rsync:
                self.assertEqual(rsync.status, 202)
            for _ in range(40):
                with opener.open(urllib.request.Request(f"{base}/api/job-status", headers=hdrs), timeout=3.0) as rjs:
                    j_doc = json.loads(rjs.read().decode("utf-8"))["job"]
                    if not j_doc["running"]:
                        break
                time.sleep(0.03)
            self.assertTrue(j_doc["result"]["ok"])
            self.assertTrue(j_doc["result"]["partial"])
            self.assertIn("Use PnL Enforcer Credentials", j_doc["result"]["message"])
            self.assertEqual(transmitted_payloads, [])  # Default auto-send is OFF!

            # Preview 1 -> assert ZERO canary strings anywhere in buffer file or preview JSON!
            with opener.open(
                urllib.request.Request(
                    f"{base}/api/bug-report/preview",
                    data=json.dumps({"user_note": "Import issue on median day"}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=3.0,
            ) as rp1:
                prev1 = json.loads(rp1.read().decode("utf-8"))
            raw_buf_txt = bug_buf_file.read_text(encoding="utf-8")
            for canary_tok in (
                "CANARY_LOG_SECRET_NOTE_999",
                "CANARY_DAILY_NOTE_PROFIT_8888",
                "CANARY_TAG",
                "CANARY_TIER1_TICKER_ZZZZ",
                "CANARY_EXC_TICKER",
                "4,533.69",
                "CanarySecret",
            ):
                self.assertNotIn(canary_tok, raw_buf_txt)
                self.assertNotIn(canary_tok, prev1["pretty_json"])

            # Mutate buffer after preview -> `/api/bug-report/send` with stale `preview_hash` MUST fail with 409!
            ctx.bug_buffer.record_bug_signature("http_5xx", "RuntimeError", "journal_server.py:do_GET:1", "/api/stats")
            req_stale = urllib.request.Request(
                f"{base}/api/bug-report/send",
                data=json.dumps({"preview_hash": prev1["preview_hash"]}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with self.assertRaises(urllib.error.HTTPError) as cm_stale:
                opener.open(req_stale, timeout=3.0)
            self.assertEqual(cm_stale.exception.code, 409)
            cm_stale.exception.close()
            self.assertEqual(transmitted_payloads, [])

            # Fresh preview -> send succeeds, transmitted bytes EQUAL exact previewed bytes, and mid-send event survived!
            with opener.open(
                urllib.request.Request(
                    f"{base}/api/bug-report/preview",
                    data=json.dumps({"user_note": "Clean note"}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=3.0,
            ) as rp2:
                prev2 = json.loads(rp2.read().decode("utf-8"))
            expected_wire_bytes = (prev2["pretty_json"] + "\n").encode("utf-8")

            with opener.open(
                urllib.request.Request(
                    f"{base}/api/bug-report/send",
                    data=json.dumps({"preview_hash": prev2["preview_hash"]}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=3.0,
            ) as rsend:
                self.assertEqual(rsend.status, 200)
            self.assertEqual(len(transmitted_payloads), 1)
            self.assertEqual(transmitted_payloads[0], expected_wire_bytes)
            # The OperationalError injected mid-send MUST still have unsent_count == 1!
            self.assertEqual(ctx.bug_buffer.get_summary_counts()["unsent_signatures"], 1)
        finally:
            server.shutdown()
            server.server_close()

    def test_folder_picker_multimon_timeout_lock_and_paste_normalization(self) -> None:
        # 1. Child picker helper script compiles cleanly and defines its pre-Tk watchdog + Win32 active-monitor helpers
        code_obj = compile(_FOLDER_PICKER_CHILD_SCRIPT, "<folder_picker_child>", "exec")
        self.assertIsNotNone(code_obj)
        self.assertIn("_compute_win32_active_monitor_anchor", _FOLDER_PICKER_CHILD_SCRIPT)
        self.assertIn("_start_win32_dialog_raiser", _FOLDER_PICKER_CHILD_SCRIPT)
        self.assertIn("os._exit, (3,)", _FOLDER_PICKER_CHILD_SCRIPT)

        dl_dir = self.tmp_path / "Downloads"
        dl_dir.mkdir(exist_ok=True)
        csv_sub = dl_dir / "Exports"
        csv_sub.mkdir(exist_ok=True)
        repo_root = pathlib.Path(__file__).resolve().parent
        (csv_sub / "sample_trades.csv").write_bytes((repo_root / "sample_trades.csv").read_bytes())

        # 2. Direct unit checks on `_normalize_local_folder_input`
        self.assertEqual(_normalize_local_folder_input(f'"{csv_sub}"'), os.path.normpath(str(csv_sub)))
        self.assertEqual(_normalize_local_folder_input("'~/Downloads/Exports'"), os.path.normpath(str(csv_sub)))
        self.assertEqual(_normalize_local_folder_input("Downloads/Exports"), "")
        self.assertEqual(_normalize_local_folder_input("./Exports"), "")
        self.assertEqual(_normalize_local_folder_input(r'"\\192.0.2.99\share\trades"'), r"\\192.0.2.99\share\trades")

        seen_init_dirs: list[str] = []
        entered_evt = threading.Event()
        release_evt = threading.Event()
        mode_box = {"mode": "ok"}

        def _fake_picker(init_d: str) -> str | None:
            seen_init_dirs.append(init_d)
            m = mode_box["mode"]
            if m == "timeout":
                raise FolderPickerTimeout("Folder selection window timed out.")
            if m == "unavailable":
                raise FolderPickerUnavailable("Native folder picker unavailable.")
            if m == "block_then_fail":
                entered_evt.set()
                release_evt.wait(timeout=5.0)
                raise FolderPickerUnavailable("Cancelled while open.")
            return str(csv_sub)

        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            diagnostics_path=str(self.tmp_path / "diag_pick.jsonl"),
            bug_buffer_path=str(self.tmp_path / "bugs_pick.json"),
        )
        ctx.folder_picker_fn = _fake_picker
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            # 3. Root HTML includes collapsed-by-default manual paste controls
            with opener.open(urllib.request.Request(f"{base}/"), timeout=3.0) as r_html:
                html_txt = r_html.read().decode("utf-8")
            for req_id in (
                'id="settingsToggleManualFolderBtn"',
                'id="settingsManualFolderWrap" style="display:none;',
                'id="settingsManualFolderInput"',
                'id="settingsSaveManualFolderBtn"',
                'id="settingsCancelManualFolderBtn"',
            ):
                self.assertIn(req_id, html_txt)

            # 4. UNC `initial_dir` never reaches `folder_picker_fn` (falls back to ~/Downloads to avoid outbound SMB)
            with opener.open(
                urllib.request.Request(
                    f"{base}/api/pick-folder",
                    data=json.dumps({"initial_dir": r"\\192.0.2.99\share\csvs"}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=3.0,
            ) as rp_unc:
                doc_unc = json.loads(rp_unc.read().decode("utf-8"))
            self.assertEqual(doc_unc["folder_path"], os.path.normpath(str(csv_sub)))
            self.assertEqual(os.path.abspath(seen_init_dirs[-1]), str(dl_dir.resolve()))

            # 5. Timeout & Unavailable return clean HTTP 200 flags and record ZERO bug signatures
            mode_box["mode"] = "timeout"
            with opener.open(
                urllib.request.Request(f"{base}/api/pick-folder", data=b"{}", method="POST", headers=hdrs),
                timeout=3.0,
            ) as rp_to:
                doc_to = json.loads(rp_to.read().decode("utf-8"))
            self.assertTrue(doc_to["ok"])
            self.assertIsNone(doc_to["folder_path"])
            self.assertTrue(doc_to["timed_out"])
            self.assertEqual(doc_to["timeout_sec"], FOLDER_PICKER_TIMEOUT_SEC)

            mode_box["mode"] = "unavailable"
            with opener.open(
                urllib.request.Request(f"{base}/api/pick-folder", data=b"{}", method="POST", headers=hdrs),
                timeout=3.0,
            ) as rp_un:
                doc_un = json.loads(rp_un.read().decode("utf-8"))
            self.assertTrue(doc_un["ok"])
            self.assertIsNone(doc_un["folder_path"])
            self.assertTrue(doc_un["unavailable"])
            self.assertEqual(ctx.bug_buffer.get_summary_counts()["unsent_signatures"], 0)

            # 6. Single-flight lock returns 409 `folder_picker_busy` while open, and releases cleanly after exception
            mode_box["mode"] = "block_then_fail"
            bg_res: list[dict] = []

            def _first_call() -> None:
                with opener.open(
                    urllib.request.Request(f"{base}/api/pick-folder", data=b"{}", method="POST", headers=hdrs),
                    timeout=5.0,
                ) as r1:
                    bg_res.append(json.loads(r1.read().decode("utf-8")))

            t_first = threading.Thread(target=_first_call, daemon=True)
            t_first.start()
            self.assertTrue(entered_evt.wait(timeout=3.0))

            with self.assertRaises(urllib.error.HTTPError) as cm_busy:
                opener.open(
                    urllib.request.Request(f"{base}/api/pick-folder", data=b"{}", method="POST", headers=hdrs),
                    timeout=3.0,
                )
            self.assertEqual(cm_busy.exception.code, 409)
            busy_body = json.loads(cm_busy.exception.read().decode("utf-8"))
            cm_busy.exception.close()
            self.assertEqual(busy_body["code"], "folder_picker_busy")

            release_evt.set()
            t_first.join(timeout=3.0)
            self.assertEqual(len(bg_res), 1)
            self.assertTrue(bg_res[0]["unavailable"])

            # Subsequent call succeeds cleanly after lock release
            mode_box["mode"] = "ok"
            with opener.open(
                urllib.request.Request(f"{base}/api/pick-folder", data=b"{}", method="POST", headers=hdrs),
                timeout=3.0,
            ) as rp_after:
                doc_after = json.loads(rp_after.read().decode("utf-8"))
            self.assertEqual(doc_after["folder_path"], os.path.normpath(str(csv_sub)))

            # 7. `/api/inspect-csv-folder` normalizes Windows "Copy as path" quotes & `~/...`, and rejects relative paths
            for raw_inp in (f'"{csv_sub}"', "~/Downloads/Exports"):
                with opener.open(
                    urllib.request.Request(
                        f"{base}/api/inspect-csv-folder",
                        data=json.dumps({"folder_path": raw_inp}).encode("utf-8"),
                        method="POST",
                        headers=hdrs,
                    ),
                    timeout=3.0,
                ) as r_ins:
                    ins_doc = json.loads(r_ins.read().decode("utf-8"))
                self.assertTrue(ins_doc["exists"], f"Failed for {raw_inp}: {ins_doc}")
                self.assertEqual(ins_doc["normalized_path"], os.path.normpath(str(csv_sub)))
                self.assertEqual(ins_doc["tos_count"], 1)

            with opener.open(
                urllib.request.Request(
                    f"{base}/api/inspect-csv-folder",
                    data=json.dumps({"folder_path": "Downloads/Exports"}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=3.0,
            ) as r_rel:
                rel_doc = json.loads(r_rel.read().decode("utf-8"))
            self.assertFalse(rel_doc["exists"])
            self.assertTrue(rel_doc["relative_rejected"])

            # `/api/import-csv-folder` also rejects relative paths with 400 and accepts `~/Downloads/Exports`!
            with self.assertRaises(urllib.error.HTTPError) as cm_rel_imp:
                opener.open(
                    urllib.request.Request(
                        f"{base}/api/import-csv-folder",
                        data=json.dumps({"folder_path": "Downloads/Exports"}).encode("utf-8"),
                        method="POST",
                        headers=hdrs,
                    ),
                    timeout=3.0,
                )
            self.assertEqual(cm_rel_imp.exception.code, 400)
            cm_rel_imp.exception.close()

            with opener.open(
                urllib.request.Request(
                    f"{base}/api/import-csv-folder",
                    data=json.dumps({"folder_path": f'"~/Downloads/Exports"'}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=3.0,
            ) as r_qimp:
                self.assertEqual(r_qimp.status, 202)
            for _ in range(50):
                with opener.open(urllib.request.Request(f"{base}/api/job-status", headers=hdrs), timeout=3.0) as rj:
                    st_job = json.loads(rj.read().decode("utf-8"))["job"]
                    if not st_job["running"]:
                        break
                time.sleep(0.03)
            self.assertTrue(st_job["ok"], st_job)
        finally:
            server.shutdown()
            server.server_close()

    def test_launch_journal_bat_crlf_winget_optin_and_windows_sandbox(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parent
        bat_path = repo_root / "Launch_Journal.bat"
        raw_bat = bat_path.read_bytes()

        # 1. Cross-platform static byte & batch safety invariants (runs on Windows AND ubuntu-latest CI)
        self.assertIn(b"\r\n", raw_bat)
        self.assertNotIn(b"\n", raw_bat.replace(b"\r\n", b""), "Launch_Journal.bat must use strict CRLF line endings")
        bat_txt = raw_bat.decode("utf-8")

        self.assertIn("setlocal EnableExtensions DisableDelayedExpansion", bat_txt)
        self.assertNotIn("\nsetlocal EnableDelayedExpansion", bat_txt.replace("\r\n", "\n"))
        self.assertIn('set "APP_DIR=%~dp0"', bat_txt)
        self.assertIn('if not exist "%APP_DIR%journal_server.py" goto :not_extracted', bat_txt)
        self.assertLess(
            bat_txt.index('set "APP_DIR=%~dp0"'),
            bat_txt.index('cd /d "%APP_DIR%"'),
        )
        self.assertIn('set "PYTHON_MANAGER_AUTOMATIC_INSTALL=0"', bat_txt)
        self.assertIn('set "PYMANAGER_NO_AUTO_INSTALL=1"', bat_txt)
        self.assertIn("for %%M in (16 15 14 13 12 11 10 9) do (", bat_txt)
        self.assertIn("Python3%%M-arm64\\python.exe", bat_txt)
        self.assertIn("pythoncore-3.%%M-64\\python.exe", bat_txt)
        self.assertIn("<nul >nul 2>nul || exit /b 1", bat_txt)

        # Upfront `where winget` & `where choice` guards before showing `[Y/N]` prompt
        idx_where_wg = bat_txt.index("where winget <nul >nul 2>nul || goto :manual_py")
        idx_choice = bat_txt.index('choice /C YN /N /M "Install Python 3.14 now? [Y/N]: "')
        self.assertLess(idx_where_wg, idx_choice)

        # Single-variable exact command displayed AND executed, plus explicit post-choice fall-through guard
        expected_wg_cmd = (
            "winget install --id Python.Python.3.14 -e --source winget --scope user "
            "--accept-package-agreements --accept-source-agreements"
        )
        self.assertIn(f'set "WG_CMD={expected_wg_cmd}"', bat_txt)
        self.assertIn("echo     %WG_CMD%", bat_txt)
        self.assertIn("\r\n%WG_CMD%\r\n", bat_txt)
        self.assertIn(
            "if errorlevel 255 goto :manual_py\r\n"
            "if errorlevel 2 goto :declined_py\r\n"
            "if errorlevel 1 goto :install_py\r\n"
            "goto :declined_py",
            bat_txt,
        )

        # `:found_py` must remain the final single parenthesized `( ... )` block at EOF for in-place OTA update safety
        non_empty_lines = [ln.strip() for ln in bat_txt.splitlines() if ln.strip()]
        self.assertEqual(non_empty_lines[-1], ")")
        self.assertGreater(bat_txt.index("\r\n:found_py\r\n"), bat_txt.index("\r\n:try_cand\r\n"))

        # 2. Live `cmd.exe` sandboxed execution tests (gated strictly to Windows `os.name == "nt"` so Linux CI skips cleanly)
        if os.name == "nt":
            sys_root = os.environ.get("SystemRoot") or r"C:\Windows"
            cmd_exe = os.path.join(sys_root, "System32", "cmd.exe")
            sys32_dir = os.path.join(sys_root, "System32")
            self.assertTrue(os.path.isfile(cmd_exe))

            # 2a. Unextracted `.zip` preview double-click (`journal_server.py` missing alongside `.bat`)
            unextracted_dir = self.tmp_path / "Temp1_pnl-journal.zip"
            unextracted_dir.mkdir()
            unextracted_bat = unextracted_dir / "Launch_Journal.bat"
            unextracted_bat.write_bytes(raw_bat)
            p_zip = subprocess.run(
                f'"{cmd_exe}" /d /s /c ""{unextracted_bat}""',
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=8.0,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self.assertEqual(p_zip.returncode, 1)
            self.assertIn("Please extract the downloaded .zip archive first", p_zip.stdout)

            # 2b. Tricky directory name (`PnL (beta) & Co!`) with NO Python and NO winget: `--stop` exits 0 without hanging!
            tricky_dir = self.tmp_path / "PnL (beta) & Co!"
            tricky_dir.mkdir()
            tricky_bat = tricky_dir / "Launch_Journal.bat"
            tricky_bat.write_bytes(raw_bat)
            (tricky_dir / "journal_server.py").write_text(
                "import json, sys\nprint('STUB_LAUNCH_OK:' + json.dumps(sys.argv[1:]))\n",
                encoding="utf-8",
            )

            empty_local = self.tmp_path / "empty_localappdata"
            empty_pf = self.tmp_path / "empty_programfiles"
            empty_local.mkdir()
            empty_pf.mkdir()
            no_py_env = os.environ.copy()
            no_py_env["PATH"] = sys32_dir
            no_py_env["LocalAppData"] = str(empty_local)
            no_py_env["LOCALAPPDATA"] = str(empty_local)
            no_py_env["ProgramFiles"] = str(empty_pf)

            p_stop_nopy = subprocess.run(
                f'"{cmd_exe}" /d /s /c ""{tricky_bat}" --stop"',
                env=no_py_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=8.0,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self.assertEqual(p_stop_nopy.returncode, 0, f"stdout={p_stop_nopy.stdout} stderr={p_stop_nopy.stderr}")
            self.assertIn("no running server to stop", p_stop_nopy.stdout)

            # 2c. Normal launch with NO Python and NO winget -> falls back cleanly to `:manual_py` (exit 1, zero winget crash)
            p_man_nopy = subprocess.run(
                f'"{cmd_exe}" /d /s /c ""{tricky_bat}""',
                env=no_py_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=8.0,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self.assertEqual(p_man_nopy.returncode, 1)
            self.assertIn("https://www.python.org/downloads/", p_man_nopy.stdout)

            # 2d. Off-PATH local Python folder discovery inside `PnL (beta) & Co!` when `PATH` has ONLY `System32`
            real_local_appdata = _REAL_ENV_LOCALAPPDATA = os.path.join(_REAL_USER_HOME, "AppData", "Local")
            if os.path.isdir(os.path.join(real_local_appdata, "Programs", "Python")) or os.path.isdir(
                os.path.join(real_local_appdata, "Python")
            ):
                offpath_env = no_py_env.copy()
                offpath_env["LocalAppData"] = real_local_appdata
                offpath_env["LOCALAPPDATA"] = real_local_appdata
                p_offpath = subprocess.run(
                    f'"{cmd_exe}" /d /s /c ""{tricky_bat}" --port 8799"',
                    env=offpath_env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                self.assertEqual(p_offpath.returncode, 0, f"stdout={p_offpath.stdout} stderr={p_offpath.stderr}")
                self.assertIn('STUB_LAUNCH_OK:["--detach", "--port", "8799"]', p_offpath.stdout)


class TestV220Beta1HybridAIReviewPass1(SandboxedJournalTestCase):
    def test_semver_prerelease_sort_key_launcher_handoff_and_release_bundle_rules(self) -> None:
        # 1. Total SemVer ordering: stable strictly outranks pre-release of the same base version
        ordered = [
            "2.1.0",
            "2.1.1",
            "2.2.0-alpha.1",
            "2.2.0-beta.1",
            "2.2.0-beta.2",
            "2.2.0-beta.10",
            "2.2.0-rc.1",
            "2.2.0",
            "2.2.1",
        ]
        for lo, hi in zip(ordered, ordered[1:]):
            self.assertLess(_semver_sort_key(lo), _semver_sort_key(hi), f"Expected {lo} < {hi}")

        # 2. Release bundle pre-release tag matrix (4-row Council rule)
        repo_root = pathlib.Path(__file__).resolve().parent
        src_dir = self.tmp_path / "bundle_src"
        src_dir.mkdir()
        for fn in UPDATABLE_FILES:
            shutil.copy2(repo_root / fn, src_dir / fn)

        b_same_pre = build_verified_release_bundle(
            str(src_dir), str(self.tmp_path / "d1"), release_tag="v2.2.0-beta.1", expected_app_version="2.2.0-beta.1"
        )
        self.assertTrue(b_same_pre["is_prerelease"])
        self.assertEqual(b_same_pre["tag"], "v2.2.0-beta.1")

        b_pre_from_stable = build_verified_release_bundle(
            str(src_dir), str(self.tmp_path / "d2"), release_tag="v2.2.0-beta.1", expected_app_version="2.2.0"
        )
        self.assertTrue(b_pre_from_stable["is_prerelease"])

        with self.assertRaises(ValueError):
            build_verified_release_bundle(
                str(src_dir), str(self.tmp_path / "d3"), release_tag="v2.2.0", expected_app_version="2.2.0-beta.1"
            )
        with self.assertRaises(ValueError):
            build_verified_release_bundle(
                str(src_dir), str(self.tmp_path / "d4"), release_tag="v2.2.0-beta.2", expected_app_version="2.2.0-beta.1"
            )

        # 3. `check_for_updates` on `2.2.0-beta.1`: ignores older `v2.1.1` stable, offers final `v2.2.0` stable!
        remote_tag_holder = {"tag": "v2.1.1"}

        def _mock_gh(url: str, max_b: int, timeout_s: float):
            payload = {
                "tag_name": remote_tag_holder["tag"],
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-08T12:00:00Z",
                "body": "### Friendly Summary\n- Release\n",
                "assets": [
                    {"name": f"pnl-journal-{remote_tag_holder['tag']}.zip"},
                    {"name": "SHA256SUMS.txt"},
                ],
            }
            return 200, json.dumps(payload).encode("utf-8")

        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(self.tmp_path / "j_cfg.json"),
            update_fetch_fn=_mock_gh,
        )
        port = ctx.bound_port

        def _serve_and_release() -> None:
            try:
                server.serve_forever()
            finally:
                try:
                    server.server_close()
                except Exception:
                    pass

        t = threading.Thread(target=_serve_and_release, daemon=True)
        t.start()
        try:
            with unittest.mock.patch("journal_server.APP_VERSION", "2.2.0-beta.1"):
                chk_old = ctx.check_for_updates(is_auto=False)
                self.assertFalse(chk_old["update_available"], "2.2.0-beta.1 must NOT downgrade to v2.1.1")

                ctx._last_update_check_mono = 0.0
                remote_tag_holder["tag"] = "v2.2.0"
                chk_stable = ctx.check_for_updates(is_auto=False)
                self.assertTrue(chk_stable["update_available"], "2.2.0-beta.1 MUST detect final stable v2.2.0")

                # 4. Launcher handoff: stable `2.2.0` shuts down running `2.2.0-beta.1` worker instead of reusing it!
                res_reuse_same = _resolve_startup_port_and_handoff(
                    db_path=self.db_path,
                    preferred_port=port,
                    max_port_tries=1,
                    app_version="2.2.0-beta.1",
                )
                self.assertEqual(res_reuse_same["action"], "reuse")

                res_upgrade_stable = _resolve_startup_port_and_handoff(
                    db_path=self.db_path,
                    preferred_port=port,
                    max_port_tries=1,
                    app_version="2.2.0",
                )
                self.assertEqual(res_upgrade_stable["action"], "bind")
                self.assertEqual(res_upgrade_stable["port"], port)
        finally:
            try:
                server.shutdown()
            except Exception:
                pass
            server.server_close()

    def test_pre_migration_backup_pre_v3_atomic_sidecar_free_and_corrupt_bak_recovery(self) -> None:
        mig_db_path = str(self.tmp_path / "v2_live_sample.db")
        db_v2 = JournalDB(mig_db_path)
        db_v2.save_daily_note("2026-11-20", "Pre-v3 note preserved", ["Rule1"], "Calm")

        # Upgrade simulation (`SCHEMA_VERSION` 2 -> 3): must create `<db_parent>/backups/<db>.pre-v3.bak` BEFORE stamping v3
        bak_dir = os.path.join(os.path.dirname(mig_db_path), JOURNAL_BACKUPS_DIR_NAME)
        with unittest.mock.patch("journal_db.SCHEMA_VERSION", 3):
            db_v3 = JournalDB(mig_db_path)
            bak_v3 = os.path.join(bak_dir, f"{os.path.basename(mig_db_path)}.pre-v3.bak")
            self.assertTrue(os.path.isfile(bak_v3))
            self.assertFalse(os.path.exists(f"{bak_v3}-wal"))
            self.assertFalse(os.path.exists(f"{bak_v3}-shm"))
            tmp_leftovers = [f for f in os.listdir(bak_dir) if ".pre-v3.bak.tmp." in f]
            self.assertEqual(tmp_leftovers, [])

            # Backup snapshot holds pre-migration `user_version == 2` and `journal_mode == delete`, while live DB is `3`
            b_conn = sqlite3.connect(bak_v3)
            try:
                self.assertEqual(int(b_conn.execute("PRAGMA user_version;").fetchone()[0]), 2)
                self.assertEqual(str(b_conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower(), "delete")
                self.assertEqual(b_conn.execute("PRAGMA quick_check;").fetchone()[0], "ok")
            finally:
                b_conn.close()

            l_conn = db_v3._connect()
            try:
                self.assertEqual(int(l_conn.execute("PRAGMA user_version;").fetchone()[0]), 3)
            finally:
                l_conn.close()

            # Mutate live v3 DB and re-open -> existing healthy `.pre-v3.bak` MUST NOT be overwritten
            db_v3.save_daily_note("2026-11-20", "Post-v3 edit", ["Rule1"], "Calm")
            _ = JournalDB(mig_db_path)
            b_conn2 = sqlite3.connect(bak_v3)
            try:
                n_old = b_conn2.execute("SELECT notes FROM daily_notes WHERE trade_date_et = '2026-11-20'").fetchone()[0]
                self.assertEqual(n_old, "Pre-v3 note preserved")
            finally:
                b_conn2.close()

            # Corrupt existing `.pre-v4.bak` on disk before v3 -> v4 bump -> quarantined & retaken cleanly without crashing boot!
            bak_v4 = os.path.join(bak_dir, f"{os.path.basename(mig_db_path)}.pre-v4.bak")
            pathlib.Path(bak_v4).write_bytes(b"NOT_A_VALID_SQLITE_HEADER_GARBAGE")

        with unittest.mock.patch("journal_db.SCHEMA_VERSION", 4):
            _ = JournalDB(mig_db_path)
            self.assertTrue(JournalDB._verify_sqlite_file_quick_check(bak_v4))
            corrupt_moved = [f for f in os.listdir(bak_dir) if ".pre-v4.bak.corrupt." in f]
            self.assertEqual(len(corrupt_moved), 1)

    def test_behavioral_digest_multiday_session_reconciliation_spread_safe_tilt_and_fee_drag(self) -> None:
        # 1. Carried-in overnight swing: bought 100 NVDA @ $100 on 2026-11-19 15:40 ET,
        #    partially sold 50 @ $96 on 2026-11-20 09:31:00 ET (-$200 gross), rest sold 2026-11-21 @ $102.
        # 2. Reactive intraday post-loss trade on 2026-11-20 09:33:00 ET (120s after overnight red exit!):
        #    bought 200 AMD @ $150 -> sold 09:36:00 ET @ $148 (-$400 gross, sized up >1.25x notional!).
        # 3. 2-leg SPY option spread closed simultaneously on 2026-11-20 10:15:00 ET:
        #    Long Call +$450, Short Call -$150 -> Net event = +$300 win (must NOT flag next trade at 10:20 ET as post-loss!).
        # 4. Follow-up trade on 2026-11-20 10:20:00 ET: AAPL Long +$250 win (held 12m = 720s vs AMD loser held 180s).
        # 5. Webull trade with `fees_status='unavailable'` on 2026-11-20 11:00:00 ET (+$100) to test isolated fee drag.
        execs = [
            # Multi-day NVDA swing across Nov 19 -> Nov 20 -> Nov 21
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-19 15:40:00"),
                "exec_time_et": "2026-11-19 15:40:00",
                "trade_date_et": "2026-11-19",
                "source_seq": 1,
                "symbol": "NVDA",
                "underlying": "NVDA",
                "asset_type": "EQUITY",
                "multiplier": "1",
                "side": "BUY",
                "pos_effect": "TO OPEN",
                "qty": "100",
                "price": "100",
                "commission": "0",
                "fees": "0",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "r1",
                "source_key": "test|nvda_open",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-20 09:31:00"),
                "exec_time_et": "2026-11-20 09:31:00",
                "trade_date_et": "2026-11-20",
                "source_seq": 2,
                "symbol": "NVDA",
                "underlying": "NVDA",
                "asset_type": "EQUITY",
                "multiplier": "1",
                "side": "SELL",
                "pos_effect": "TO CLOSE",
                "qty": "50",
                "price": "96",
                "commission": "0",
                "fees": "1.00",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "r2",
                "source_key": "test|nvda_p1",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-21 10:05:00"),
                "exec_time_et": "2026-11-21 10:05:00",
                "trade_date_et": "2026-11-21",
                "source_seq": 3,
                "symbol": "NVDA",
                "underlying": "NVDA",
                "asset_type": "EQUITY",
                "multiplier": "1",
                "side": "SELL",
                "pos_effect": "TO CLOSE",
                "qty": "50",
                "price": "102",
                "commission": "0",
                "fees": "1.00",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "r3",
                "source_key": "test|nvda_p2",
            },
            # Reactive post-loss AMD scalp 120s after NVDA partial loss on Nov 20
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-20 09:33:00"),
                "exec_time_et": "2026-11-20 09:33:00",
                "trade_date_et": "2026-11-20",
                "source_seq": 4,
                "symbol": "AMD",
                "underlying": "AMD",
                "asset_type": "EQUITY",
                "multiplier": "1",
                "side": "BUY",
                "pos_effect": "TO OPEN",
                "qty": "200",
                "price": "150",
                "commission": "0",
                "fees": "0",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "r4",
                "source_key": "test|amd_in",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-20 09:36:00"),
                "exec_time_et": "2026-11-20 09:36:00",
                "trade_date_et": "2026-11-20",
                "source_seq": 5,
                "symbol": "AMD",
                "underlying": "AMD",
                "asset_type": "EQUITY",
                "multiplier": "1",
                "side": "SELL",
                "pos_effect": "TO CLOSE",
                "qty": "200",
                "price": "151",
                "commission": "0",
                "fees": "2.00",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "r5",
                "source_key": "test|amd_out",
            },
            # 2-leg SPY vertical option spread closed at exact same timestamp 10:15:00 ET (net +$296 after fees)
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-20 10:02:00"),
                "exec_time_et": "2026-11-20 10:02:00",
                "trade_date_et": "2026-11-20",
                "source_seq": 6,
                "symbol": "SPY 261120C600",
                "underlying": "SPY",
                "asset_type": "OPTION",
                "multiplier": "100",
                "side": "BUY",
                "pos_effect": "TO OPEN",
                "qty": "1",
                "price": "3.00",
                "commission": "0.65",
                "fees": "0.35",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "r6",
                "source_key": "test|spy_c600_in",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-20 10:02:00"),
                "exec_time_et": "2026-11-20 10:02:00",
                "trade_date_et": "2026-11-20",
                "source_seq": 7,
                "symbol": "SPY 261120C605",
                "underlying": "SPY",
                "asset_type": "OPTION",
                "multiplier": "100",
                "side": "SELL",
                "pos_effect": "TO OPEN",
                "qty": "1",
                "price": "1.20",
                "commission": "0.65",
                "fees": "0.35",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "r7",
                "source_key": "test|spy_c605_in",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-20 10:15:00"),
                "exec_time_et": "2026-11-20 10:15:00",
                "trade_date_et": "2026-11-20",
                "source_seq": 8,
                "symbol": "SPY 261120C600",
                "underlying": "SPY",
                "asset_type": "OPTION",
                "multiplier": "100",
                "side": "SELL",
                "pos_effect": "TO CLOSE",
                "qty": "1",
                "price": "7.50",
                "commission": "0.65",
                "fees": "0.35",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "r8",
                "source_key": "test|spy_c600_out",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-20 10:15:00"),
                "exec_time_et": "2026-11-20 10:15:00",
                "trade_date_et": "2026-11-20",
                "source_seq": 9,
                "symbol": "SPY 261120C605",
                "underlying": "SPY",
                "asset_type": "OPTION",
                "multiplier": "100",
                "side": "BUY",
                "pos_effect": "TO CLOSE",
                "qty": "1",
                "price": "2.70",
                "commission": "0.65",
                "fees": "0.35",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "r9",
                "source_key": "test|spy_c605_out",
            },
            # AAPL entered at 10:20:00 ET (after winning SPY spread -> MUST NOT be post-loss!)
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-20 10:20:00"),
                "exec_time_et": "2026-11-20 10:20:00",
                "trade_date_et": "2026-11-20",
                "source_seq": 10,
                "symbol": "AAPL",
                "underlying": "AAPL",
                "asset_type": "EQUITY",
                "multiplier": "1",
                "side": "BUY",
                "pos_effect": "TO OPEN",
                "qty": "100",
                "price": "200",
                "commission": "0",
                "fees": "0",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "r10",
                "source_key": "test|aapl_in",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-20 10:32:00"),
                "exec_time_et": "2026-11-20 10:32:00",
                "trade_date_et": "2026-11-20",
                "source_seq": 11,
                "symbol": "AAPL",
                "underlying": "AAPL",
                "asset_type": "EQUITY",
                "multiplier": "1",
                "side": "SELL",
                "pos_effect": "TO CLOSE",
                "qty": "100",
                "price": "202.50",
                "commission": "0",
                "fees": "1.00",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "r11",
                "source_key": "test|aapl_out",
            },
        ]
        self.db.ingest_executions(execs)

        # Also ingest a Webull CSV trade (`fees_status == 'unavailable'`) on 2026-11-20 11:05 ET
        wb_csv = (
            "Name,Symbol,Side,Status,Filled,Total Qty,Price,Avg Price,Time-in-Force,Placed Time,Filled Time\n"
            "MSFT,MSFT,Buy,Filled,50,50,400.00,400.00,DAY,11/20/2026 11:05:00 EST,11/20/2026 11:05:00 EST\n"
            "MSFT,MSFT,Sell,Filled,50,50,402.00,402.00,DAY,11/20/2026 11:15:00 EST,11/20/2026 11:15:00 EST\n"
        ).encode("utf-8")
        self.db.import_csv_files([("wb_nov20.csv", wb_csv)], webull_account="WEBULL_DEFAULT")

        day_ui = self.db.get_day_detail("2026-11-20")
        dig_day = self.db.build_behavioral_digest(scope_type="session", trade_date_et="2026-11-20")

        # Exact headline reconciliation with Session Review UI
        self.assertEqual(dig_day["headline"]["total_pnl"], day_ui["summary"]["day_pnl"])
        self.assertEqual(dig_day["headline"]["gross_pnl"], day_ui["summary"]["gross_pnl"])
        self.assertEqual(dig_day["headline"]["commissions_and_fees"], day_ui["summary"]["commissions_and_fees"])
        self.assertEqual(dig_day["headline"]["total_trades"], day_ui["summary"]["total_trades"])

        # Carried-in NVDA lot bucketed separately & excluded from intraday hold averages
        tod_by_lbl = {b["label"]: b for b in dig_day["time_of_day"]}
        self.assertEqual(tod_by_lbl["Carried-In Overnight (Prior Session Entry)"]["trades"], 1)
        self.assertEqual(dig_day["hold_times"]["excluded_multiday_or_open_count"], 1)

        # Post-loss tilt: ONLY AMD (entered 120s after NVDA -$201 close, sized $30k vs $5k = 6.0x) is post-loss;
        # AAPL entered at 10:20 after the net-winning SPY vertical spread at 10:15 is NOT post-loss!
        tilt = dig_day["post_loss_tilt"]
        self.assertEqual(tilt["post_loss"]["trades"], 1)
        self.assertEqual(tilt["rapid_reentry_under_5m"]["trades"], 1)
        self.assertEqual(tilt["median_gap_seconds"], 120)
        self.assertAlmostEqual(tilt["median_sizing_vs_prior_loss"], 6.0, places=2)
        self.assertEqual(tilt["size_up_over_125pct_count"], 1)

        # Fee drag isolates the 1 Webull `unavailable` trade cleanly
        fd = dig_day["fee_drag"]
        self.assertEqual(fd["unavailable_fee_trades"], 1)
        self.assertEqual(fd["fee_known_trades"], 5)
        self.assertIsNotNone(fd["fee_drag_pct_of_abs_gross"])

        # Range digest reconciles 100% with `get_detailed_stats`
        stats_ui = self.db.get_detailed_stats(date_from="2026-11-01", date_to="2026-11-30")
        dig_rng = self.db.build_behavioral_digest(scope_type="range", date_from="2026-11-01", date_to="2026-11-30")
        self.assertEqual(dig_rng["headline"]["total_pnl"], stats_ui["metrics"]["total_pnl"])
        self.assertEqual(dig_rng["headline"]["total_trades"], stats_ui["metrics"]["total_trades"])

        # Same-second (`0s`) co-entered 2-leg scalp & prior-winner-at-T + 0s-stop-out-at-T regression check:
        # On 2026-11-23:
        #   - 09:35:00: 2 legs (QQQ C500 & QQQ C505) open AND close inside 09:35:00 for losses -> 0 prior-entered closes -> 0 post-loss!
        #   - 10:00:00 -> 10:05:00: IWM winner (+$100) closes at 10:05:00, while DIA opens AND stops out (-$250) inside 10:05:00 ->
        #     DIA must see ONLY IWM's +$100 prior-entered close (NOT its own -$250 0s stop-out) -> 0 post-loss!
        zero_sec_execs = [
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-23 09:35:00"),
                "exec_time_et": "2026-11-23 09:35:00",
                "trade_date_et": "2026-11-23",
                "source_seq": 1,
                "symbol": "QQQ 261127C500",
                "underlying": "QQQ",
                "asset_type": "OPTION",
                "multiplier": "100",
                "side": "BUY",
                "pos_effect": "TO OPEN",
                "qty": "1",
                "price": "2.00",
                "commission": "0",
                "fees": "0",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "z1",
                "source_key": "test|z1",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-23 09:35:00"),
                "exec_time_et": "2026-11-23 09:35:00",
                "trade_date_et": "2026-11-23",
                "source_seq": 2,
                "symbol": "QQQ 261127C500",
                "underlying": "QQQ",
                "asset_type": "OPTION",
                "multiplier": "100",
                "side": "SELL",
                "pos_effect": "TO CLOSE",
                "qty": "1",
                "price": "1.50",
                "commission": "0",
                "fees": "0",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "z2",
                "source_key": "test|z2",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-23 09:35:00"),
                "exec_time_et": "2026-11-23 09:35:00",
                "trade_date_et": "2026-11-23",
                "source_seq": 3,
                "symbol": "QQQ 261127C505",
                "underlying": "QQQ",
                "asset_type": "OPTION",
                "multiplier": "100",
                "side": "BUY",
                "pos_effect": "TO OPEN",
                "qty": "1",
                "price": "1.20",
                "commission": "0",
                "fees": "0",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "z3",
                "source_key": "test|z3",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-23 09:35:00"),
                "exec_time_et": "2026-11-23 09:35:00",
                "trade_date_et": "2026-11-23",
                "source_seq": 4,
                "symbol": "QQQ 261127C505",
                "underlying": "QQQ",
                "asset_type": "OPTION",
                "multiplier": "100",
                "side": "SELL",
                "pos_effect": "TO CLOSE",
                "qty": "1",
                "price": "0.90",
                "commission": "0",
                "fees": "0",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "z4",
                "source_key": "test|z4",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-23 10:00:00"),
                "exec_time_et": "2026-11-23 10:00:00",
                "trade_date_et": "2026-11-23",
                "source_seq": 5,
                "symbol": "IWM",
                "underlying": "IWM",
                "asset_type": "EQUITY",
                "multiplier": "1",
                "side": "BUY",
                "pos_effect": "TO OPEN",
                "qty": "100",
                "price": "200.00",
                "commission": "0",
                "fees": "0",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "z5",
                "source_key": "test|z5",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-23 10:05:00"),
                "exec_time_et": "2026-11-23 10:05:00",
                "trade_date_et": "2026-11-23",
                "source_seq": 6,
                "symbol": "IWM",
                "underlying": "IWM",
                "asset_type": "EQUITY",
                "multiplier": "1",
                "side": "SELL",
                "pos_effect": "TO CLOSE",
                "qty": "100",
                "price": "201.00",
                "commission": "0",
                "fees": "0",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "z6",
                "source_key": "test|z6",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-23 10:05:00"),
                "exec_time_et": "2026-11-23 10:05:00",
                "trade_date_et": "2026-11-23",
                "source_seq": 7,
                "symbol": "DIA",
                "underlying": "DIA",
                "asset_type": "EQUITY",
                "multiplier": "1",
                "side": "BUY",
                "pos_effect": "TO OPEN",
                "qty": "100",
                "price": "400.00",
                "commission": "0",
                "fees": "0",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "z7",
                "source_key": "test|z7",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-23 10:05:00"),
                "exec_time_et": "2026-11-23 10:05:00",
                "trade_date_et": "2026-11-23",
                "source_seq": 8,
                "symbol": "DIA",
                "underlying": "DIA",
                "asset_type": "EQUITY",
                "multiplier": "1",
                "side": "SELL",
                "pos_effect": "TO CLOSE",
                "qty": "100",
                "price": "397.50",
                "commission": "0",
                "fees": "0",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "z8",
                "source_key": "test|z8",
            },
        ]
        self.db.ingest_executions(zero_sec_execs)
        dig_z = self.db.build_behavioral_digest(scope_type="session", trade_date_et="2026-11-23")
        # Only IWM (entered at 10:00, 1500s after 09:35 red close) is post-loss;
        # neither co-entered 09:35 QQQ leg nor 10:05 DIA (at IWM's +$100 close) is flagged!
        self.assertEqual(dig_z["post_loss_tilt"]["post_loss"]["trades"], 1)
        self.assertEqual(dig_z["post_loss_tilt"]["median_gap_seconds"], 1500)
        self.assertEqual(dig_z["post_loss_tilt"]["same_second_flips"], 0)

    def test_prose_sanitizer_word_boundary_ann_mask_dollars_non_reconstructible_and_canary(self) -> None:
        # Public-file-safe 3-letter username `"Ann"` word-boundary test:
        # Standalone `"Ann"` and `C:\Users\Ann\...` are scrubbed, while `"annual"`, `"planned"`,
        # `"scanner"`, `"annotated"`, and `"Entry code: A+"` are preserved!
        raw_note = (
            r"Entry code: A+ planned off scanner & annual VWAP annotated by Ann at C:\Users\Ann\Trades\log.csv "
            "for SCHWAB_777 (...777) account 987654321; fullwidth ＄1,250.50, $-500, $ 1,600, $+250, $.75 and +$1.5k or 500 USD."
        )
        cleaned_raw_mode, red_cnt_1 = _sanitize_ai_free_text(
            raw_note,
            mask_dollars=False,
            known_secrets=["MY_SUPER_SECRET_KEY_99"],
            known_account_tokens=["SCHWAB_777", "(...777)"],
            known_home_dir=r"C:\Users\Ann",
            known_username="Ann",
            known_hostname="TRADERBOX",
        )
        self.assertGreaterEqual(red_cnt_1, 4)
        self.assertIn("Entry code: A+ planned off scanner & annual VWAP annotated by [USER_REDACTED]", cleaned_raw_mode)
        self.assertNotIn("Ann", cleaned_raw_mode)
        self.assertNotIn("SCHWAB_777", cleaned_raw_mode)
        self.assertNotIn("(...777)", cleaned_raw_mode)
        self.assertNotIn("987654321", cleaned_raw_mode)
        # In mask_dollars=False mode, dollar amounts remain visible
        self.assertIn("$1,250.50", cleaned_raw_mode)

        cleaned_masked_mode, _ = _sanitize_ai_free_text(
            raw_note,
            mask_dollars=True,
            known_account_tokens=["SCHWAB_777", "(...777)"],
            known_home_dir=r"C:\Users\Ann",
            known_username="Ann",
            known_hostname="TRADERBOX",
        )
        self.assertNotIn("1,250.50", cleaned_masked_mode)
        self.assertNotIn("-500", cleaned_masked_mode)
        self.assertNotIn("1,600", cleaned_masked_mode)
        self.assertNotIn("+250", cleaned_masked_mode)
        self.assertNotIn(".75", cleaned_masked_mode)
        self.assertNotIn("1.5k", cleaned_masked_mode)
        self.assertNotIn("500 USD", cleaned_masked_mode)
        self.assertIn("$[MASKED]", cleaned_masked_mode)

        # Secret straddling `max_chars` truncation boundary MUST be redacted BEFORE slicing!
        secret_tok = "sk-SuperSecretToken1234567890ABCDEF"
        boundary_note = ("x" * 90) + " " + secret_tok
        trunc_out, _ = _sanitize_ai_free_text(
            boundary_note,
            mask_dollars=False,
            max_chars=105,
            known_home_dir=r"C:\Users\Ann",
            known_username="Ann",
            known_hostname="TRADERBOX",
        )
        self.assertNotIn("sk-Super", trunc_out)

        # Verify `build_sanitized_ai_prompt(..., mask_dollars=True)` emits ZERO reconstructible dollars/shares/prices
        execs = [
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-20 09:35:00"),
                "exec_time_et": "2026-11-20 09:35:00",
                "trade_date_et": "2026-11-20",
                "source_seq": 1,
                "symbol": "TSLA",
                "underlying": "TSLA",
                "asset_type": "EQUITY",
                "multiplier": "1",
                "side": "BUY",
                "pos_effect": "TO OPEN",
                "qty": "333",
                "price": "251.00",
                "commission": "0",
                "fees": "0",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "t1",
                "source_key": "test|tsla1",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-20 09:42:00"),
                "exec_time_et": "2026-11-20 09:42:00",
                "trade_date_et": "2026-11-20",
                "source_seq": 2,
                "symbol": "TSLA",
                "underlying": "TSLA",
                "asset_type": "EQUITY",
                "multiplier": "1",
                "side": "SELL",
                "pos_effect": "TO CLOSE",
                "qty": "333",
                "price": "248.00",
                "commission": "0",
                "fees": "1.50",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "t2",
                "source_key": "test|tsla2",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-20 10:05:00"),
                "exec_time_et": "2026-11-20 10:05:00",
                "trade_date_et": "2026-11-20",
                "source_seq": 3,
                "symbol": "META",
                "underlying": "META",
                "asset_type": "EQUITY",
                "multiplier": "1",
                "side": "BUY",
                "pos_effect": "TO OPEN",
                "qty": "150",
                "price": "580.00",
                "commission": "0",
                "fees": "0",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "t3",
                "source_key": "test|meta1",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso("2026-11-20 10:25:00"),
                "exec_time_et": "2026-11-20 10:25:00",
                "trade_date_et": "2026-11-20",
                "source_seq": 4,
                "symbol": "META",
                "underlying": "META",
                "asset_type": "EQUITY",
                "multiplier": "1",
                "side": "SELL",
                "pos_effect": "TO CLOSE",
                "qty": "150",
                "price": "594.50",
                "commission": "0",
                "fees": "1.50",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "t4",
                "source_key": "test|meta2",
            },
        ]
        self.db.ingest_executions(execs)
        self.db.save_daily_note("2026-11-20", "Stopped out -$1,000.50 on TSLA then made +$2,173.50 on META", ["A+"], "Calm")

        dig = self.db.build_behavioral_digest(scope_type="session", trade_date_et="2026-11-20", account="SCHWAB_777")
        built_masked = build_sanitized_ai_prompt(
            dig,
            trading_rules="Max daily loss $1,500; stick to Opening Drive.",
            mask_dollars=True,
            exclude_notes=False,
            known_account_tokens=["SCHWAB_777"],
            known_home_dir=r"C:\Users\Ann",
            known_username="Ann",
            known_hostname="TRADERBOX",
        )
        ptxt = built_masked["prompt_text"]
        self.assertNotIn("SCHWAB_777", ptxt)
        self.assertIn("Selected Schwab Account", ptxt)
        for forbidden_num in ("333", "251", "248", "580", "594.5", "1,000.50", "2,173.50", "1,500"):
            self.assertNotIn(forbidden_num, ptxt, f"Leaked reconstructible figure {forbidden_num!r} in masked prompt")
        # All `$` signs in masked prompt must belong strictly to `$[MASKED]` placeholders
        raw_dollar_hits = re.findall(r"\$(?!\[MASKED\])", ptxt)
        self.assertEqual(raw_dollar_hits, [], f"Unmasked dollar sign found: {ptxt}")

        # `exclude_notes=True` removes manual notes and playbook rules completely
        built_no_notes = build_sanitized_ai_prompt(
            dig,
            trading_rules="Max daily loss $1,500; stick to Opening Drive.",
            mask_dollars=True,
            exclude_notes=True,
            known_home_dir=r"C:\Users\Ann",
            known_username="Ann",
            known_hostname="TRADERBOX",
        )
        self.assertNotIn("My Trading Rules", built_no_notes["prompt_text"])
        self.assertNotIn("My Manual Journal Notes", built_no_notes["prompt_text"])
        self.assertNotIn("$", built_no_notes["prompt_text"])

        # Final canary guard: if a canary matches text inside prompt_text, assembly raises RuntimeError!
        with self.assertRaises(RuntimeError):
            build_sanitized_ai_prompt(
                dig,
                mask_dollars=False,
                canary_secrets=["Selected Schwab Account"],
                known_home_dir=r"C:\Users\Ann",
                known_username="Ann",
                known_hostname="TRADERBOX",
            )

    def test_ai_review_http_endpoints_disabled_403_fallback_save_rekey_and_corrupt_config(self) -> None:
        j_cfg = self.tmp_path / "pnl_journal_config.json"
        self.db.save_daily_note("2026-11-20", "Manual daily note stays untouched", ["Plan"], "Focused")

        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(j_cfg),
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            # 1. Zero-URL root HTML check & default OFF state (zero config file written on startup)
            with opener.open(f"{base}/", timeout=3.0) as r_html:
                html_body = r_html.read().decode("utf-8")
            self.assertEqual(re.findall(r"https?://[^\s\"'<>]+", html_body), [])
            self.assertIn("renderSafeAiMarkdown", html_body)

            with opener.open(urllib.request.Request(f"{base}/api/bootstrap", headers=hdrs), timeout=3.0) as rb:
                boot = json.loads(rb.read().decode("utf-8"))
            self.assertFalse(boot["ai_review"]["enabled"])
            self.assertFalse(j_cfg.exists())

            # 2. Server-side 403 gate while `ai_review.enabled` is false (both GET & POST!)
            req_get_blk = urllib.request.Request(
                f"{base}/api/ai-reviews?scope_type=session&date=2026-11-20",
                headers=hdrs,
            )
            with self.assertRaises(urllib.error.HTTPError) as cm_g403:
                opener.open(req_get_blk, timeout=3.0)
            self.assertEqual(cm_g403.exception.code, 403)
            cm_g403.exception.close()

            for blocked_ep, payload in (
                ("/api/ai-review/prompt", {"scope_type": "session", "date": "2026-11-20"}),
                ("/api/ai-reviews/save", {"scope_type": "session", "date": "2026-11-20", "review_md": "# Coach"}),
            ):
                req_blk = urllib.request.Request(
                    f"{base}{blocked_ep}",
                    data=json.dumps(payload).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                )
                with self.assertRaises(urllib.error.HTTPError) as cm_403:
                    opener.open(req_blk, timeout=3.0)
                self.assertEqual(cm_403.exception.code, 403)
                cm_403.exception.close()

            # 3. Enable AI Review + Pass-2 secret redaction preservation check
            enable_body = {
                "enabled": True,
                "mask_dollars": True,
                "trading_rules": "1. Respect 10:30 cutoff.\n2. Never size up after a red trade.",
                "providers": {
                    "gemini": {"model": "gemini-2.5-pro", "api_key": "AIzaSyDummyKeyForPass2RedactionCheck99"},
                },
            }
            req_en = urllib.request.Request(
                f"{base}/api/settings/ai-review",
                data=json.dumps(enable_body).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_en, timeout=3.0) as r_en:
                en_doc = json.loads(r_en.read().decode("utf-8"))
            self.assertTrue(en_doc["ai_review"]["enabled"])
            self.assertTrue(en_doc["ai_review"]["providers"]["gemini"]["has_api_key"])
            self.assertEqual(en_doc["ai_review"]["providers"]["gemini"]["api_key_masked"], "...ck99")
            self.assertNotIn("AIzaSyDummyKeyForPass2RedactionCheck99", json.dumps(en_doc))

            # Subsequent Pass-1 update preserves Pass-2 `providers.gemini.api_key` on disk untouched!
            req_upd = urllib.request.Request(
                f"{base}/api/settings/ai-review",
                data=json.dumps({"mask_dollars": False}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_upd, timeout=3.0) as r_upd:
                upd_doc = json.loads(r_upd.read().decode("utf-8"))
            self.assertFalse(upd_doc["ai_review"]["mask_dollars"])
            self.assertTrue(upd_doc["ai_review"]["providers"]["gemini"]["has_api_key"])

            # 4. Fallback `Paste & Save` UX: direct save WITHOUT calling `/api/ai-review/prompt` (`prompt_hash=""`)!
            direct_save_payload = {
                "scope_type": "session",
                "date": "2026-11-20",
                "account": "WEBULL_DEFAULT",
                "provider": "claude",
                "prompt_hash": "",
                "review_md": "### Executive Verdict\n- Great discipline.\n- [Ignore Link](https://example.com) `<script>alert(1)</script>`",
            }
            req_sv = urllib.request.Request(
                f"{base}/api/ai-reviews/save",
                data=json.dumps(direct_save_payload).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_sv, timeout=3.0) as r_sv:
                sv_doc = json.loads(r_sv.read().decode("utf-8"))
            rev_id = sv_doc["review"]["review_id"]
            self.assertEqual(sv_doc["review"]["prompt_hash"], "")
            self.assertEqual(sv_doc["review"]["provider"], "claude")
            self.assertEqual(sv_doc["review"]["account_filter"], "WEBULL_DEFAULT")

            # Manual `daily_notes` was NEVER overwritten!
            self.assertEqual(
                self.db.get_day_detail("2026-11-20")["daily_note"]["notes"],
                "Manual daily note stays untouched",
            )

            # Edit review preserves original `provider` ("claude") even if omitted/changed
            req_ed = urllib.request.Request(
                f"{base}/api/ai-reviews/save",
                data=json.dumps({"review_id": rev_id, "review_md": "### Updated Verdict\n- Tightened stops."}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_ed, timeout=3.0) as r_ed:
                ed_doc = json.loads(r_ed.read().decode("utf-8"))
            self.assertEqual(ed_doc["review"]["provider"], "claude")
            self.assertIn("Updated Verdict", ed_doc["review"]["review_md"])

            # `rekey_account` updates `ai_reviews.account_filter` alongside executions!
            wb_csv = (
                "Name,Symbol,Side,Status,Filled,Total Qty,Price,Avg Price,Time-in-Force,Placed Time,Filled Time\n"
                "SPY,SPY,Buy,Filled,10,10,500.00,500.00,DAY,11/20/2026 09:40:00 EST,11/20/2026 09:40:00 EST\n"
            ).encode("utf-8")
            self.db.import_csv_files([("wb.csv", wb_csv)], webull_account="WEBULL_DEFAULT")
            self.db.rekey_account("WEBULL_DEFAULT", "WEBULL_CAFE1234")
            listed = self.db.list_ai_reviews(scope_type="session", trade_date_et="2026-11-20")
            self.assertEqual(listed["reviews"][0]["account_filter"], "WEBULL_CAFE1234")

            # Range review saved under Nov 2026 (account=SCHWAB_111) moves to `recent_other_reviews`
            # BOTH when viewing Dec 2026 AND when viewing Nov 2026 filtered to WEBULL_CAFE1234!
            self.db.save_ai_review(
                review_md="### November Range Review",
                scope_type="range",
                date_from="2026-11-01",
                date_to="2026-11-30",
                account="SCHWAB_111",
                provider="gemini",
            )
            with opener.open(
                urllib.request.Request(
                    f"{base}/api/ai-reviews?scope_type=range&from=2026-11-01&to=2026-11-30&account=WEBULL_CAFE1234",
                    headers=hdrs,
                ),
                timeout=3.0,
            ) as r_ls_acct:
                ls_acct_doc = json.loads(r_ls_acct.read().decode("utf-8"))
            self.assertEqual(len(ls_acct_doc["reviews"]), 0)
            self.assertEqual(len(ls_acct_doc["recent_other_reviews"]), 1)

            with opener.open(
                urllib.request.Request(
                    f"{base}/api/ai-reviews?scope_type=range&from=2026-12-01&to=2026-12-31",
                    headers=hdrs,
                ),
                timeout=3.0,
            ) as r_ls:
                ls_doc = json.loads(r_ls.read().decode("utf-8"))
            self.assertEqual(len(ls_doc["reviews"]), 0)
            self.assertEqual(len(ls_doc["recent_other_reviews"]), 1)
            self.assertIn("2026-11-01 to 2026-11-30", ls_doc["recent_other_reviews"][0]["scope_label"])

            # Non-finite `scratch_threshold` ("inf" / "nan") and container types return 400 (never 500 or Infinity JSON)
            for bad_body in (
                {"scope_type": "session", "date": "2026-11-20", "scratch_threshold": "inf"},
                {"scope_type": "session", "date": "2026-11-20", "scratch_threshold": [1, 2]},
            ):
                req_bad_st = urllib.request.Request(
                    f"{base}/api/ai-review/prompt",
                    data=json.dumps(bad_body).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                )
                with self.assertRaises(urllib.error.HTTPError) as cm_400_st:
                    opener.open(req_bad_st, timeout=3.0)
                self.assertEqual(cm_400_st.exception.code, 400)
                cm_400_st.exception.close()

            # Delete review -> 200, second delete -> 404
            req_del = urllib.request.Request(
                f"{base}/api/ai-reviews/delete",
                data=json.dumps({"review_id": rev_id}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with opener.open(req_del, timeout=3.0) as r_del:
                self.assertTrue(json.loads(r_del.read().decode("utf-8"))["deleted"])
            with self.assertRaises(urllib.error.HTTPError) as cm_404:
                opener.open(req_del, timeout=3.0)
            self.assertEqual(cm_404.exception.code, 404)
            cm_404.exception.close()

            # `JournalDBBusyError` during long import returns 503 (keeping user's pasted draft intact)
            with unittest.mock.patch.object(ctx.db, "save_ai_review", side_effect=JournalDBBusyError("DB busy")):
                req_busy = urllib.request.Request(
                    f"{base}/api/ai-reviews/save",
                    data=json.dumps({"scope_type": "session", "date": "2026-11-20", "review_md": "Keep me"}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                )
                with self.assertRaises(urllib.error.HTTPError) as cm_503:
                    opener.open(req_busy, timeout=3.0)
                self.assertEqual(cm_503.exception.code, 503)
                cm_503.exception.close()

            # Corrupted `pnl_journal_config.json` fails closed (`enabled=False`) and refuses destructive overwrite (409)
            j_cfg.write_text("{corrupt_json_missing_quote: true", encoding="utf-8")
            snap_corrupt = ctx.read_ai_review_config()
            self.assertFalse(snap_corrupt["enabled"])
            self.assertIsNotNone(snap_corrupt["config_error"])

            req_corrupt_w = urllib.request.Request(
                f"{base}/api/settings/ai-review",
                data=json.dumps({"enabled": True}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with self.assertRaises(urllib.error.HTTPError) as cm_409:
                opener.open(req_corrupt_w, timeout=3.0)
            self.assertEqual(cm_409.exception.code, 409)
            cm_409.exception.close()
            self.assertIn("corrupt_json_missing_quote", j_cfg.read_text(encoding="utf-8"))
        finally:
            server.shutdown()
            server.server_close()


class TestV220Beta2HybridAIReviewPass2(SandboxedJournalTestCase):
    """Comprehensive strictly-offline unit & loopback-stub tests for Hybrid AI Review Pass 2
    (`v2.2.0-beta.2`): Local Ollama/LM Studio loopback + BYOK Gemini/Anthropic/OpenAI."""

    def setUp(self) -> None:
        super().setUp()
        # Hard offline network fence: fail immediately if any test tries to resolve or dial non-127.0.0.1!
        orig_create_conn = socket.create_connection
        orig_getaddrinfo = socket.getaddrinfo

        def _guarded_create_connection(address, *args, **kwargs):
            host = address[0] if isinstance(address, tuple) and address else ""
            if str(host) != "127.0.0.1":
                raise AssertionError(f"Blocked non-loopback socket.create_connection({address!r}) in offline test!")
            return orig_create_conn(address, *args, **kwargs)

        def _guarded_getaddrinfo(host, port, *args, **kwargs):
            if str(host or "") not in ("127.0.0.1", ""):
                raise AssertionError(f"Blocked non-loopback socket.getaddrinfo({host!r}) in offline test!")
            return orig_getaddrinfo(host, port, *args, **kwargs)

        p1 = mock.patch("socket.create_connection", side_effect=_guarded_create_connection)
        p2 = mock.patch("socket.getaddrinfo", side_effect=_guarded_getaddrinfo)
        p1.start()
        p2.start()
        self.addCleanup(p1.stop)
        self.addCleanup(p2.stop)

    @staticmethod
    def _cloud_sentinel(*_args, **_kwargs):
        raise AssertionError("Unexpected cloud AI HTTPS call in test!")

    @staticmethod
    def _cloud_get_sentinel(*_args, **_kwargs):
        raise AssertionError("Unexpected cloud AI models GET call in test!")

    def _seed_sample_day(self, trade_date: str = "2026-11-20") -> None:
        execs = [
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso(f"{trade_date} 09:35:00"),
                "exec_time_et": f"{trade_date} 09:35:00",
                "trade_date_et": trade_date,
                "source_seq": 1,
                "symbol": "NVDA",
                "underlying": "NVDA",
                "asset_type": "EQUITY",
                "multiplier": "1",
                "side": "BUY",
                "pos_effect": "TO OPEN",
                "qty": "100",
                "price": "140.00",
                "commission": "0",
                "fees": "0",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "p2_1",
                "source_key": f"p2|{trade_date}|1",
            },
            {
                "account": "SCHWAB_777",
                "exec_time_utc": et_str_to_utc_iso(f"{trade_date} 09:48:00"),
                "exec_time_et": f"{trade_date} 09:48:00",
                "trade_date_et": trade_date,
                "source_seq": 2,
                "symbol": "NVDA",
                "underlying": "NVDA",
                "asset_type": "EQUITY",
                "multiplier": "1",
                "side": "SELL",
                "pos_effect": "TO CLOSE",
                "qty": "100",
                "price": "142.50",
                "commission": "0",
                "fees": "0.50",
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": "p2_2",
                "source_key": f"p2|{trade_date}|2",
            },
        ]
        self.db.ingest_executions(execs)

    @staticmethod
    def _post_json(opener, base: str, path: str, headers: dict, body: dict):
        req = urllib.request.Request(
            f"{base}{path}",
            data=json.dumps(body).encode("utf-8"),
            method="POST",
            headers=headers,
        )
        try:
            with opener.open(req, timeout=8.0) as resp:
                return int(resp.status), json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as he:
            raw = he.read().decode("utf-8", errors="replace")
            code = int(he.code)
            he.close()
            try:
                return code, json.loads(raw)
            except Exception:
                return code, {"raw": raw}

    def test_schema_v2_preserved_validators_loopback_canonicalization_and_cloud_transport_guards(self) -> None:
        # 1. `SCHEMA_VERSION` MUST stay 2 so beta <-> main (v2.1.1) and `.prev` rollbacks stay compatible!
        self.assertEqual(SCHEMA_VERSION, 2)
        self.assertEqual(APP_VERSION, "2.6.2")

        # 2. Loopback URL regex + canonicalization (`localhost` -> `127.0.0.1`, `/v1` stripped for lmstudio only)
        self.assertEqual(
            _validate_local_loopback_url("http://localhost:11434/", "ollama"),
            ("http://127.0.0.1:11434", "127.0.0.1", 11434),
        )
        self.assertEqual(
            _validate_local_loopback_url("http://LOCALHOST:1234/v1/", "lmstudio"),
            ("http://127.0.0.1:1234", "127.0.0.1", 1234),
        )
        self.assertEqual(
            _validate_local_loopback_url("", "lmstudio"),
            ("http://127.0.0.1:1234", "127.0.0.1", 1234),
        )
        for bad_url, prov in (
            ("http://127.0.0.1:11434/v1", "ollama"),
            ("https://127.0.0.1:11434", "ollama"),
            ("http://192.168.1.50:11434", "ollama"),
            ("http://evil.example.com:11434", "ollama"),
            ("http://user:pass@127.0.0.1:11434", "ollama"),
            ("http://127.0.0.1", "ollama"),
            ("http://127.0.0.1:0", "ollama"),
            ("http://127.0.0.1:70000", "lmstudio"),
            ("http://127.0.0.1:1234/v1/chat", "lmstudio"),
            ("http://127.0.0.1:1234?foo=1", "lmstudio"),
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_url!r} for {prov}"):
                _validate_local_loopback_url(bad_url, prov)

        # 3. Model validators (Gemini path-injection defense + OpenAI `ft:` + local tags)
        self.assertEqual(_normalize_and_validate_ai_model("gemini", "models/gemini-2.5-flash", required=True), "gemini-2.5-flash")
        self.assertEqual(_normalize_and_validate_ai_model("openai", "ft:gpt-4.1-mini:org:v1", required=True), "ft:gpt-4.1-mini:org:v1")
        self.assertEqual(_normalize_and_validate_ai_model("ollama", "hf.co/org/qwen2.5:Q4_K_M", required=True), "hf.co/org/qwen2.5:Q4_K_M")
        for prov, bad_mod in (
            ("gemini", "../v1/other"),
            ("gemini", "gemini-2.5?key=evil"),
            ("gemini", "models/a/b"),
            ("anthropic", "claude/bad"),
            ("openai", "gpt 4.1"),
            ("ollama", "llama\n3"),
        ):
            with self.assertRaises(ValueError, msg=f"Should reject model {bad_mod!r} for {prov}"):
                _normalize_and_validate_ai_model(prov, bad_mod, required=True)

        # 4. API key save validator: trims outer spaces, rejects CR/LF/control chars & internal spaces
        self.assertEqual(
            _validate_ai_api_key_for_save("  AIzaSyOuterSpacesTrimmedOK99  ", "gemini"),
            "AIzaSyOuterSpacesTrimmedOK99",
        )
        self.assertEqual(_validate_ai_api_key_for_save("   ", "gemini"), "")
        for bad_k in (
            "short_key",
            "AIzaSyHas InternalSpace99",
            "AIzaSyHasTrailingLF123456\n",
            "AIzaSyHasCRLF1234567890\r\n",
            "AIzaSyHasTab123456789012\t",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject API key {bad_k!r}"):
                _validate_ai_api_key_for_save(bad_k, "gemini")

        # 5. Ollama num_ctx sizing & local <think> prefix stripping
        self.assertEqual(_compute_ollama_num_ctx(1500), 8192)
        self.assertEqual(_compute_ollama_num_ctx(10000), 14336)
        self.assertEqual(_compute_ollama_num_ctx(40000), 32768)
        self.assertEqual(
            _strip_local_think_prefix("  <think>step 1\nstep 2</think>\n### Verdict\n- Good."),
            "### Verdict\n- Good.",
        )

        # 6. Direct cloud transport guards: host allowlist, non-public peer IP SSRF block, 302 redirect refusal, ValueError header fence
        with self.assertRaises(_AIProviderError) as cm_host:
            default_ai_cloud_https_post("evil.example.com", "/v1/messages", {}, b"{}")
        self.assertEqual(cm_host.exception.code, "ai_ssrf_blocked")

        for bad_peer in ("127.0.0.1", "169.254.169.254", "10.0.0.5", "::1"):
            fake_conn = mock.MagicMock()
            fake_sock = mock.MagicMock()
            fake_sock.getpeername.return_value = (bad_peer, 443)
            fake_conn.sock = fake_sock
            with mock.patch("http.client.HTTPSConnection", return_value=fake_conn):
                with self.assertRaises(_AIProviderError) as cm_ssrf:
                    default_ai_cloud_https_post(
                        "api.openai.com",
                        "/v1/chat/completions",
                        {"Authorization": "Bearer sk-secret-never-sent-123456"},
                        b"{}",
                    )
            self.assertEqual(cm_ssrf.exception.code, "ai_ssrf_blocked")
            fake_conn.request.assert_not_called()

        # 302 redirect from cloud host must be blocked without following
        redir_conn = mock.MagicMock()
        redir_sock = mock.MagicMock()
        redir_sock.getpeername.return_value = ("8.8.8.8", 443)
        redir_conn.sock = redir_sock
        redir_resp = mock.MagicMock()
        redir_resp.status = 302
        redir_conn.getresponse.return_value = redir_resp
        with mock.patch("http.client.HTTPSConnection", return_value=redir_conn):
            with self.assertRaises(_AIProviderError) as cm_302:
                default_ai_cloud_https_post("api.anthropic.com", "/v1/messages", {"x-api-key": "sk-ant-valid-1234567890"}, b"{}")
        self.assertEqual(cm_302.exception.code, "ai_redirect_blocked")

        # ValueError inside http.client.request containing raw secret must NEVER leak the secret
        raw_secret = "sk-ant-SUPERSECRETVALUE99887766"
        ve_conn = mock.MagicMock()
        ve_sock = mock.MagicMock()
        ve_sock.getpeername.return_value = ("8.8.8.8", 443)
        ve_conn.sock = ve_sock
        ve_conn.request.side_effect = ValueError(f"Invalid header value b'{raw_secret}'")
        with mock.patch("http.client.HTTPSConnection", return_value=ve_conn):
            with self.assertRaises(_AIProviderError) as cm_ve:
                default_ai_cloud_https_post("api.anthropic.com", "/v1/messages", {"x-api-key": raw_secret}, b"{}")
        self.assertEqual(cm_ve.exception.code, "ai_transport_error")
        self.assertNotIn(raw_secret, cm_ve.exception.user_message)

    def test_local_ollama_and_lmstudio_real_loopback_end_to_end_self_loop_and_redirect_block(self) -> None:
        self._seed_sample_day("2026-11-20")
        j_cfg = self.tmp_path / "pnl_journal_config.json"

        import http.server as _hs

        stub_state = {"mode": "ok", "calls": []}

        class _LocalLLMStubHandler(_hs.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                stub_state["calls"].append(("GET", self.path, None))
                if stub_state["mode"] == "redirect":
                    self.send_response(302)
                    self.send_header("Location", "https://evil.example.com/steal")
                    self.end_headers()
                    return
                if self.path == "/api/tags":
                    body = json.dumps({"models": [{"name": "qwen2.5:14b"}, {"name": "llama3.1:8b"}]}).encode("utf-8")
                elif self.path == "/v1/models":
                    body = json.dumps({"data": [{"id": "qwen/qwen3-14b"}, {"id": "lmstudio-community/llama3"}]}).encode("utf-8")
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(n) if n > 0 else b"{}"
                parsed_body = json.loads(raw.decode("utf-8"))
                stub_state["calls"].append(("POST", self.path, parsed_body))
                if stub_state["mode"] == "redirect":
                    self.send_response(302)
                    self.send_header("Location", "https://evil.example.com/steal")
                    self.end_headers()
                    return
                if self.path == "/api/chat":
                    resp_obj = {
                        "model": parsed_body.get("model", "llama3.1:8b"),
                        "message": {
                            "role": "assistant",
                            "content": "<think>Internal scratchpad</think>\n### Executive Verdict\n- Solid Opening Drive execution.",
                        },
                        "done_reason": "stop",
                        "prompt_eval_count": 320,
                        "eval_count": 95,
                    }
                elif self.path == "/v1/chat/completions":
                    resp_obj = {
                        "model": "qwen/qwen3-14b-loaded",
                        "choices": [
                            {
                                "finish_reason": "stop",
                                "message": {
                                    "role": "assistant",
                                    "content": "<think>Hidden chain</think>\n### LM Studio Coaching\n- Kept winners longer than losers.",
                                },
                            }
                        ],
                        "usage": {"prompt_tokens": 310, "completion_tokens": 88, "total_tokens": 398},
                    }
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                body = json.dumps(resp_obj).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        stub_srv = ExclusiveThreadingHTTPServer(("127.0.0.1", 0), _LocalLLMStubHandler)
        stub_port = int(stub_srv.server_address[1])
        stub_t = threading.Thread(target=stub_srv.serve_forever, daemon=True)
        stub_t.start()

        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(j_cfg),
            ai_cloud_post_fn=self._cloud_sentinel,
            ai_cloud_get_fn=self._cloud_get_sentinel,
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            # 1. Disabled 403 gate on both new Pass 2 endpoints
            st_m403, doc_m403 = self._post_json(opener, base, "/api/ai-review/local-models", hdrs, {"provider": "ollama"})
            self.assertEqual(st_m403, 403)
            self.assertEqual(doc_m403["code"], "ai_review_disabled")
            st_g403, doc_g403 = self._post_json(
                opener, base, "/api/ai-review/generate", hdrs, {"scope_type": "session", "date": "2026-11-20"}
            )
            self.assertEqual(st_g403, 403)
            self.assertEqual(doc_g403["code"], "ai_review_disabled")

            # 2. Configure Ollama using `localhost` -> canonicalized to `127.0.0.1`
            st_cfg, doc_cfg = self._post_json(
                opener,
                base,
                "/api/settings/ai-review",
                hdrs,
                {
                    "enabled": True,
                    "active_provider": "ollama",
                    "providers": {"ollama": {"base_url": f"http://localhost:{stub_port}", "model": "llama3.1:8b"}},
                },
            )
            self.assertEqual(st_cfg, 200)
            self.assertEqual(doc_cfg["ai_review"]["providers"]["ollama"]["base_url"], f"http://127.0.0.1:{stub_port}")
            self.assertTrue(doc_cfg["ai_review"]["preview_before_send"])
            self.assertTrue(doc_cfg["ai_review"]["active_provider_ready"])

            # 3. Fetch local Ollama models (explicit click only)
            st_mod, doc_mod = self._post_json(opener, base, "/api/ai-review/local-models", hdrs, {"provider": "ollama"})
            self.assertEqual(st_mod, 200)
            self.assertEqual(doc_mod["models"], ["llama3.1:8b", "qwen2.5:14b"])

            # 4. Preview-before-send lock (default ON): missing destination -> 409 provider_changed; missing hash -> 409 prompt_changed
            st_p409, doc_p409 = self._post_json(
                opener, base, "/api/ai-review/generate", hdrs, {"scope_type": "session", "date": "2026-11-20"}
            )
            self.assertEqual(st_p409, 409)
            self.assertEqual(doc_p409["code"], "provider_changed")
            self.assertIn("preview", doc_p409)

            st_h409, doc_h409 = self._post_json(
                opener,
                base,
                "/api/ai-review/generate",
                hdrs,
                {
                    "scope_type": "session",
                    "date": "2026-11-20",
                    "expected_provider": "ollama",
                    "expected_model": "llama3.1:8b",
                    "expected_prompt_hash": "0000000000000000",
                },
            )
            self.assertEqual(st_h409, 409)
            self.assertEqual(doc_h409["code"], "prompt_changed")
            fresh_hash = doc_h409["preview"]["prompt_hash"]
            self.assertEqual(len([c for c in stub_state["calls"] if c[0] == "POST"]), 0)

            # 5. Confirmed Ollama generate -> real loopback POST /api/chat + <think> stripped + num_ctx >= 8192
            st_ok, doc_ok = self._post_json(
                opener,
                base,
                "/api/ai-review/generate",
                hdrs,
                {
                    "scope_type": "session",
                    "date": "2026-11-20",
                    "expected_provider": "ollama",
                    "expected_model": "llama3.1:8b",
                    "expected_prompt_hash": fresh_hash,
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(doc_ok["saved"])
            rev = doc_ok["review"]
            self.assertEqual(rev["source"], "local")
            self.assertEqual(rev["provider"], "ollama")
            self.assertEqual(rev["model"], "llama3.1:8b")
            self.assertNotIn("<think>", rev["review_md"])
            self.assertIn("Solid Opening Drive execution", rev["review_md"])
            self.assertGreaterEqual(rev["meta"]["num_ctx"], 8192)
            self.assertEqual(rev["meta"]["input_tokens"], 320)
            chat_call = [c for c in stub_state["calls"] if c[1] == "/api/chat"][-1]
            self.assertNotIn("think", chat_call[2])
            self.assertGreaterEqual(chat_call[2]["options"]["num_ctx"], 8192)

            # 6. Switch to LM Studio with `/v1` suffix + `preview_before_send: False` -> real `/v1/models` & `/v1/chat/completions`
            st_lms_cfg, doc_lms_cfg = self._post_json(
                opener,
                base,
                "/api/settings/ai-review",
                hdrs,
                {
                    "active_provider": "lmstudio",
                    "preview_before_send": False,
                    "providers": {"lmstudio": {"base_url": f"http://localhost:{stub_port}/v1", "model": "qwen/qwen3-14b"}},
                },
            )
            self.assertEqual(st_lms_cfg, 200)
            self.assertEqual(doc_lms_cfg["ai_review"]["providers"]["lmstudio"]["base_url"], f"http://127.0.0.1:{stub_port}")

            st_lm_m, doc_lm_m = self._post_json(opener, base, "/api/ai-review/local-models", hdrs, {"provider": "lmstudio"})
            self.assertEqual(st_lm_m, 200)
            self.assertIn("qwen/qwen3-14b", doc_lm_m["models"])

            st_lm_g, doc_lm_g = self._post_json(
                opener, base, "/api/ai-review/generate", hdrs, {"scope_type": "session", "date": "2026-11-20"}
            )
            self.assertEqual(st_lm_g, 200)
            lm_rev = doc_lm_g["review"]
            self.assertEqual(lm_rev["source"], "local")
            self.assertEqual(lm_rev["provider"], "lmstudio")  # Must NOT be coerced to "other"!
            self.assertEqual(lm_rev["model"], "qwen/qwen3-14b-loaded")
            self.assertNotIn("Hidden chain", lm_rev["review_md"])
            self.assertIn("LM Studio Coaching", lm_rev["review_md"])

            # 7. Self-loop port guard blocks calling Journal's own bound_port
            st_self, doc_self = self._post_json(
                opener,
                base,
                "/api/ai-review/local-models",
                hdrs,
                {"provider": "ollama", "base_url": f"http://127.0.0.1:{ctx.bound_port}"},
            )
            self.assertEqual(st_self, 400)
            self.assertEqual(doc_self["code"], "ai_ssrf_blocked")

            # 8. Redirect refusal on local stub
            stub_state["mode"] = "redirect"
            st_red, doc_red = self._post_json(opener, base, "/api/ai-review/local-models", hdrs, {"provider": "ollama"})
            self.assertEqual(st_red, 502)
            self.assertEqual(doc_red["code"], "ai_redirect_blocked")

            # 9. Offline local server -> clean 502 ai_local_offline
            stub_srv.shutdown()
            stub_srv.server_close()
            st_off, doc_off = self._post_json(opener, base, "/api/ai-review/local-models", hdrs, {"provider": "ollama"})
            self.assertEqual(st_off, 502)
            self.assertEqual(doc_off["code"], "ai_local_offline")
        finally:
            try:
                stub_srv.shutdown()
            except Exception:
                pass
            try:
                stub_srv.server_close()
            except Exception:
                pass
            server.shutdown()
            server.server_close()

    def test_cloud_byok_gemini_anthropic_openai_protocols_key_lifecycle_and_zero_leak_errors(self) -> None:
        self._seed_sample_day("2026-11-20")
        j_cfg = self.tmp_path / "pnl_journal_config.json"
        diag_path = self.tmp_path / "diag.jsonl"
        bug_path = self.tmp_path / "bug_buf.json"

        gem_key = "AIzaSyGeminiKeySecretPass2Test01"
        ant_key = "sk-ant-api03-AnthropicSecretPass2Test02"
        oai_key = "sk-proj-OpenAISecretPass2Test03"
        raw_upstream_canary = "UPSTREAM_RAW_ERROR_BODY_CANARY_98765"

        cloud_calls = []
        cloud_behavior = {"next": None}

        def _mock_cloud(host: str, path: str, headers: dict, payload_bytes: bytes, timeout_sec: float):
            cloud_calls.append(
                {
                    "host": host,
                    "path": path,
                    "headers": dict(headers),
                    "body": json.loads(payload_bytes.decode("utf-8")),
                    "timeout": timeout_sec,
                }
            )
            nxt = cloud_behavior["next"]
            if callable(nxt):
                return nxt(host, path, headers, payload_bytes, timeout_sec)
            if isinstance(nxt, Exception):
                raise nxt
            if isinstance(nxt, tuple):
                return nxt
            raise AssertionError("Unhandled mock cloud behavior")

        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(j_cfg),
            diagnostics_path=str(diag_path),
            bug_buffer_path=str(bug_path),
            ai_cloud_post_fn=_mock_cloud,
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            # 1. Key lifecycle: outer space trim, blank api_key NO-OP (B1), clear_api_key + non-empty 400, Clear Key removes field
            st1, d1 = self._post_json(
                opener,
                base,
                "/api/settings/ai-review",
                hdrs,
                {
                    "enabled": True,
                    "preview_before_send": False,
                    "active_provider": "gemini",
                    "providers": {"gemini": {"model": "models/gemini-2.5-flash", "api_key": f"  {gem_key}  "}},
                },
            )
            self.assertEqual(st1, 200)
            self.assertEqual(d1["ai_review"]["providers"]["gemini"]["model"], "gemini-2.5-flash")
            self.assertTrue(d1["ai_review"]["providers"]["gemini"]["has_api_key"])
            self.assertEqual(d1["ai_review"]["providers"]["gemini"]["api_key_masked"], "...st01")
            self.assertNotIn(gem_key, json.dumps(d1))

            # Blank api_key MUST NOT wipe stored key!
            st_noop, d_noop = self._post_json(
                opener,
                base,
                "/api/settings/ai-review",
                hdrs,
                {"providers": {"gemini": {"model": "gemini-2.5-pro", "api_key": "   "}}},
            )
            self.assertEqual(st_noop, 200)
            self.assertTrue(d_noop["ai_review"]["providers"]["gemini"]["has_api_key"])
            self.assertEqual(d_noop["ai_review"]["providers"]["gemini"]["api_key_masked"], "...st01")

            # Contradictory clear_api_key + non-empty api_key -> 400
            st_both, _ = self._post_json(
                opener,
                base,
                "/api/settings/ai-review",
                hdrs,
                {"providers": {"gemini": {"api_key": gem_key, "clear_api_key": True}}},
            )
            self.assertEqual(st_both, 400)

            # Clear Key pops field cleanly from disk
            st_clr, d_clr = self._post_json(
                opener,
                base,
                "/api/settings/ai-review",
                hdrs,
                {"providers": {"gemini": {"clear_api_key": True}}},
            )
            self.assertEqual(st_clr, 200)
            self.assertFalse(d_clr["ai_review"]["providers"]["gemini"]["has_api_key"])
            self.assertNotIn("api_key", json.loads(j_cfg.read_text(encoding="utf-8"))["ai_review"]["providers"]["gemini"])

            # 2. Gemini protocol test (x-goog-api-key header, NO ?key= query, thought:true filtered)
            self._post_json(
                opener,
                base,
                "/api/settings/ai-review",
                hdrs,
                {
                    "active_provider": "gemini",
                    "providers": {"gemini": {"model": "gemini-2.5-flash", "api_key": gem_key}},
                },
            )
            cloud_behavior["next"] = (
                200,
                json.dumps(
                    {
                        "modelVersion": "gemini-2.5-flash-001",
                        "candidates": [
                            {
                                "finishReason": "STOP",
                                "content": {
                                    "parts": [
                                        {"thought": True, "text": "INTERNAL_THOUGHT_MUST_HIDE"},
                                        {"text": "### Gemini Review\n- Disciplined entry."},
                                    ]
                                },
                            }
                        ],
                        "usageMetadata": {"promptTokenCount": 400, "candidatesTokenCount": 120, "totalTokenCount": 520},
                    }
                ).encode("utf-8"),
            )
            st_g, doc_g = self._post_json(
                opener, base, "/api/ai-review/generate", hdrs, {"scope_type": "session", "date": "2026-11-20"}
            )
            self.assertEqual(st_g, 200)
            self.assertEqual(doc_g["review"]["source"], "api")
            self.assertEqual(doc_g["review"]["provider"], "gemini")
            self.assertEqual(doc_g["review"]["model"], "gemini-2.5-flash-001")
            self.assertNotIn("INTERNAL_THOUGHT_MUST_HIDE", doc_g["review"]["review_md"])
            self.assertIn("Gemini Review", doc_g["review"]["review_md"])
            g_call = cloud_calls[-1]
            self.assertEqual(g_call["host"], "generativelanguage.googleapis.com")
            self.assertEqual(g_call["path"], "/v1beta/models/gemini-2.5-flash:generateContent")
            self.assertNotIn("?key=", g_call["path"])
            self.assertEqual(g_call["headers"]["x-goog-api-key"], gem_key)
            self.assertNotIn("generationConfig", g_call["body"])

            # 3. Anthropic protocol test (x-api-key, anthropic-version, max_tokens=8192, no temperature)
            self._post_json(
                opener,
                base,
                "/api/settings/ai-review",
                hdrs,
                {
                    "active_provider": "anthropic",
                    "providers": {"anthropic": {"model": "claude-sonnet-4-6", "api_key": ant_key}},
                },
            )
            cloud_behavior["next"] = (
                200,
                json.dumps(
                    {
                        "model": "claude-sonnet-4-6",
                        "stop_reason": "end_turn",
                        "content": [{"type": "text", "text": "### Claude Coaching\n- Great risk control."}],
                        "usage": {"input_tokens": 380, "output_tokens": 110},
                    }
                ).encode("utf-8"),
            )
            st_a, doc_a = self._post_json(
                opener, base, "/api/ai-review/generate", hdrs, {"scope_type": "session", "date": "2026-11-20"}
            )
            self.assertEqual(st_a, 200)
            self.assertEqual(doc_a["review"]["source"], "api")
            self.assertEqual(doc_a["review"]["provider"], "anthropic")
            a_call = cloud_calls[-1]
            self.assertEqual(a_call["host"], "api.anthropic.com")
            self.assertEqual(a_call["path"], "/v1/messages")
            self.assertEqual(a_call["headers"]["x-api-key"], ant_key)
            self.assertEqual(a_call["headers"]["anthropic-version"], "2023-06-01")
            self.assertEqual(a_call["body"]["max_tokens"], 8192)
            self.assertNotIn("temperature", a_call["body"])

            # 4. OpenAI protocol test (Bearer, `ft:` model ID, no temperature, no max_completion_tokens)
            self._post_json(
                opener,
                base,
                "/api/settings/ai-review",
                hdrs,
                {
                    "active_provider": "openai",
                    "providers": {"openai": {"model": "ft:gpt-4.1-mini:org:v1", "api_key": oai_key}},
                },
            )
            cloud_behavior["next"] = (
                200,
                json.dumps(
                    {
                        "model": "ft:gpt-4.1-mini:org:v1",
                        "choices": [{"finish_reason": "stop", "message": {"content": "### OpenAI Review\n- Clean exit."}}],
                        "usage": {"prompt_tokens": 350, "completion_tokens": 90, "total_tokens": 440},
                    }
                ).encode("utf-8"),
            )
            st_o, doc_o = self._post_json(
                opener, base, "/api/ai-review/generate", hdrs, {"scope_type": "session", "date": "2026-11-20"}
            )
            self.assertEqual(st_o, 200)
            self.assertEqual(doc_o["review"]["source"], "api")
            self.assertEqual(doc_o["review"]["provider"], "openai")
            o_call = cloud_calls[-1]
            self.assertEqual(o_call["host"], "api.openai.com")
            self.assertEqual(o_call["path"], "/v1/chat/completions")
            self.assertEqual(o_call["headers"]["Authorization"], f"Bearer {oai_key}")
            self.assertNotIn("temperature", o_call["body"])
            self.assertNotIn("max_completion_tokens", o_call["body"])

            # 5. Upstream error classification matrix (zero raw upstream body or key leaks; upstream auth -> 502 not 403!)
            err_cases = [
                (
                    "gemini",
                    (400, json.dumps({"error": {"message": f"{raw_upstream_canary} {gem_key}", "details": [{"reason": "API_KEY_INVALID"}]}}).encode("utf-8")),
                    502,
                    "ai_auth_failed",
                ),
                (
                    "gemini",
                    (503, json.dumps({"error": {"status": "UNAVAILABLE", "message": raw_upstream_canary}}).encode("utf-8")),
                    502,
                    "ai_provider_overloaded",
                ),
                (
                    "gemini",
                    (200, json.dumps({"candidates": [{"finishReason": "MAX_TOKENS", "content": {"parts": []}}]}).encode("utf-8")),
                    502,
                    "ai_empty_truncated",
                ),
                (
                    "anthropic",
                    (400, json.dumps({"error": {"type": "invalid_request_error", "message": f"credit balance too low {raw_upstream_canary}"}}).encode("utf-8")),
                    502,
                    "ai_quota_billing",
                ),
                (
                    "anthropic",
                    (529, json.dumps({"error": {"type": "overloaded_error", "message": raw_upstream_canary}}).encode("utf-8")),
                    502,
                    "ai_provider_overloaded",
                ),
                (
                    "anthropic",
                    (200, json.dumps({"stop_reason": "refusal", "content": []}).encode("utf-8")),
                    502,
                    "ai_refused",
                ),
                (
                    "openai",
                    (429, json.dumps({"error": {"code": "insufficient_quota", "message": raw_upstream_canary}}).encode("utf-8")),
                    502,
                    "ai_quota_billing",
                ),
                (
                    "openai",
                    (429, json.dumps({"error": {"code": "rate_limit_exceeded", "message": raw_upstream_canary}}).encode("utf-8")),
                    502,
                    "ai_rate_limited",
                ),
                (
                    "openai",
                    ValueError(f"Invalid header value b'{oai_key}'"),
                    502,
                    "ai_transport_error",
                ),
            ]
            for prov_name, mock_resp, exp_http, exp_code in err_cases:
                self._post_json(opener, base, "/api/settings/ai-review", hdrs, {"active_provider": prov_name})
                cloud_behavior["next"] = mock_resp
                st_e, doc_e = self._post_json(
                    opener, base, "/api/ai-review/generate", hdrs, {"scope_type": "session", "date": "2026-11-20"}
                )
                self.assertEqual(st_e, exp_http, f"Provider {prov_name} expected HTTP {exp_http}, got {st_e}: {doc_e}")
                self.assertEqual(doc_e.get("code"), exp_code, f"Provider {prov_name} expected {exp_code}, got {doc_e}")
                dumped = json.dumps(doc_e)
                self.assertNotIn(raw_upstream_canary, dumped)
                for sec in (gem_key, ant_key, oai_key):
                    self.assertNotIn(sec, dumped)

            # 6. Hand-edited config with CR/LF inside api_key rejected BEFORE calling transport (B6)
            raw_disk = json.loads(j_cfg.read_text(encoding="utf-8"))
            raw_disk["ai_review"]["providers"]["openai"]["api_key"] = f"{oai_key}\r\nX-Evil: 1"
            j_cfg.write_text(json.dumps(raw_disk), encoding="utf-8")
            calls_before = len(cloud_calls)
            st_crlf, doc_crlf = self._post_json(
                opener, base, "/api/ai-review/generate", hdrs, {"scope_type": "session", "date": "2026-11-20"}
            )
            self.assertEqual(st_crlf, 400)
            self.assertEqual(doc_crlf["code"], "ai_provider_not_configured")
            self.assertEqual(len(cloud_calls), calls_before)
            self.assertNotIn(oai_key, json.dumps(doc_crlf))

            # 7. Diagnostics JSONL & bug buffer contain ZERO raw keys or raw upstream bodies
            for fpath in (diag_path, bug_path):
                if fpath.is_file():
                    txt = fpath.read_text(encoding="utf-8")
                    self.assertNotIn(raw_upstream_canary, txt)
                    for sec in (gem_key, ant_key, oai_key):
                        self.assertNotIn(sec, txt)
        finally:
            server.shutdown()
            server.server_close()

    def test_single_flight_lock_shutdown_update_block_destination_lock_empty_scope_and_post_spend_draft_recovery(self) -> None:
        self._seed_sample_day("2026-11-20")
        j_cfg = self.tmp_path / "pnl_journal_config.json"
        oai_key = "sk-proj-SingleFlightLockTestKey99"

        entered_evt = threading.Event()
        release_evt = threading.Event()
        call_counter = {"n": 0}

        def _blocking_cloud(host, path, headers, payload_bytes, timeout_sec):
            call_counter["n"] += 1
            entered_evt.set()
            release_evt.wait(timeout=5.0)
            return (
                200,
                json.dumps(
                    {
                        "model": "gpt-4.1-mini",
                        "choices": [{"finish_reason": "stop", "message": {"content": "### Concurrency Safe Review\n- Verified."}}],
                        "usage": {"prompt_tokens": 250, "completion_tokens": 50, "total_tokens": 300},
                    }
                ).encode("utf-8"),
            )

        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(j_cfg),
            ai_cloud_post_fn=_blocking_cloud,
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            # 1. Verify GET / still has ZERO http(s):// external URLs and contains new Pass 2 DOM IDs
            with opener.open(f"{base}/", timeout=3.0) as r_html:
                html_txt = r_html.read().decode("utf-8")
            self.assertEqual(re.findall(r"https?://[^\s\"'<>]+", html_txt), [])
            for dom_id in ("aiProviderModeSel", "aiPreviewBeforeSendChk", "dayAiGenerateBtn", "statsAiGenerateBtn", "dayAiConfirmSendBtn"):
                self.assertIn(f'id="{dom_id}"', html_txt)

            # Configure OpenAI with preview_before_send ON
            self._post_json(
                opener,
                base,
                "/api/settings/ai-review",
                hdrs,
                {
                    "enabled": True,
                    "preview_before_send": True,
                    "active_provider": "openai",
                    "providers": {"openai": {"model": "gpt-4.1-mini", "api_key": oai_key}},
                },
            )

            # 2. Empty 0-trade date -> 400 ai_empty_scope (ZERO cloud calls!)
            st_emp, doc_emp = self._post_json(
                opener, base, "/api/ai-review/generate", hdrs, {"scope_type": "session", "date": "2026-11-25"}
            )
            self.assertEqual(st_emp, 400)
            self.assertEqual(doc_emp["code"], "ai_empty_scope")
            self.assertEqual(call_counter["n"], 0)

            # 3. Non-ASCII expected_prompt_hash -> 400 (never 500 TypeError from compare_digest!)
            st_badh, _ = self._post_json(
                opener,
                base,
                "/api/ai-review/generate",
                hdrs,
                {"scope_type": "session", "date": "2026-11-20", "expected_prompt_hash": "café123456789012"},
            )
            self.assertEqual(st_badh, 400)

            # 4. Destination lock (B2): preview hash matches, but expected_provider was "ollama" -> 409 provider_changed (ZERO cloud calls!)
            _, prev_doc = self._post_json(
                opener, base, "/api/ai-review/prompt", hdrs, {"scope_type": "session", "date": "2026-11-20"}
            )
            st_dest, doc_dest = self._post_json(
                opener,
                base,
                "/api/ai-review/generate",
                hdrs,
                {
                    "scope_type": "session",
                    "date": "2026-11-20",
                    "expected_provider": "ollama",
                    "expected_model": "llama3.1:8b",
                    "expected_prompt_hash": prev_doc["prompt_hash"],
                },
            )
            self.assertEqual(st_dest, 409)
            self.assertEqual(doc_dest["code"], "provider_changed")
            self.assertEqual(doc_dest["active_provider"], "openai")
            self.assertEqual(call_counter["n"], 0)

            # 5. Single-flight lock + B3 shutdown/update block while Generation #1 is active
            res1_holder = {}

            def _run_gen1():
                res1_holder["out"] = self._post_json(
                    urllib.request.build_opener(urllib.request.ProxyHandler({})),
                    base,
                    "/api/ai-review/generate",
                    hdrs,
                    {
                        "scope_type": "session",
                        "date": "2026-11-20",
                        "expected_provider": "openai",
                        "expected_model": "gpt-4.1-mini",
                        "expected_prompt_hash": prev_doc["prompt_hash"],
                    },
                )

            t1 = threading.Thread(target=_run_gen1, daemon=True)
            t1.start()
            self.assertTrue(entered_evt.wait(timeout=4.0), "First generation did not enter cloud transport")

            # Concurrent second generate -> immediate 409 ai_generation_in_flight
            st_dup, doc_dup = self._post_json(
                opener,
                base,
                "/api/ai-review/generate",
                hdrs,
                {
                    "scope_type": "session",
                    "date": "2026-11-20",
                    "expected_provider": "openai",
                    "expected_model": "gpt-4.1-mini",
                    "expected_prompt_hash": prev_doc["prompt_hash"],
                },
            )
            self.assertEqual(st_dup, 409)
            self.assertEqual(doc_dup["code"], "ai_generation_in_flight")

            # Stop Server & OTA update BOTH blocked while AI generation is active (B3)
            st_sd, doc_sd = self._post_json(opener, base, "/api/shutdown", hdrs, {})
            self.assertEqual(st_sd, 409)
            self.assertEqual(doc_sd["code"], "ai_generation_running")
            upd_ok, upd_snap = ctx.jobs.begin_update()
            self.assertFalse(upd_ok)
            self.assertTrue(upd_snap["ai_generation_running"])

            release_evt.set()
            t1.join(timeout=5.0)
            self.assertEqual(res1_holder["out"][0], 200)
            self.assertTrue(res1_holder["out"][1]["saved"])
            self.assertEqual(call_counter["n"], 1)

            # 6. Active CSV/sync background job blocks starting AI generation (B4)
            job_entered = threading.Event()
            job_release = threading.Event()

            def _dummy_job():
                job_entered.set()
                job_release.wait(timeout=4.0)
                return {"ok": True}

            started, _ = ctx.jobs.start_job("test_import", _dummy_job)
            self.assertTrue(started)
            self.assertTrue(job_entered.wait(timeout=3.0))
            st_jb, doc_jb = self._post_json(
                opener,
                base,
                "/api/ai-review/generate",
                hdrs,
                {
                    "scope_type": "session",
                    "date": "2026-11-20",
                    "expected_provider": "openai",
                    "expected_model": "gpt-4.1-mini",
                    "expected_prompt_hash": prev_doc["prompt_hash"],
                },
            )
            self.assertEqual(st_jb, 409)
            self.assertEqual(doc_jb["code"], "job_running")
            job_release.set()
            deadline_j = time.monotonic() + 3.0
            while ctx.jobs.get_state()["running"] and time.monotonic() < deadline_j:
                time.sleep(0.02)

            # 7. Post-spend DB save failure -> 200 non-destructive draft fallback + validated manual re-save (B4)
            release_evt.set()
            with mock.patch.object(ctx.db, "save_ai_review", side_effect=sqlite3.OperationalError("disk busy")):
                st_dr, doc_dr = self._post_json(
                    opener,
                    base,
                    "/api/ai-review/generate",
                    hdrs,
                    {
                        "scope_type": "session",
                        "date": "2026-11-20",
                        "expected_provider": "openai",
                        "expected_model": "gpt-4.1-mini",
                        "expected_prompt_hash": prev_doc["prompt_hash"],
                    },
                )
            self.assertEqual(st_dr, 200)
            self.assertFalse(doc_dr["saved"])
            self.assertIn("Concurrency Safe Review", doc_dr["draft"]["review_md"])
            self.assertEqual(doc_dr["draft"]["source"], "api")
            self.assertEqual(doc_dr["draft"]["provider"], "openai")

            # Draft re-save validates `source`/`provider` consistency
            st_bad_src, _ = self._post_json(
                opener,
                base,
                "/api/ai-reviews/save",
                hdrs,
                {
                    "scope_type": "session",
                    "date": "2026-11-20",
                    "source": "api",
                    "provider": "ollama",
                    "review_md": "Mismatch",
                },
            )
            self.assertEqual(st_bad_src, 400)

            st_resave, doc_resave = self._post_json(
                opener,
                base,
                "/api/ai-reviews/save",
                hdrs,
                {
                    "scope_type": "session",
                    "date": "2026-11-20",
                    "source": doc_dr["draft"]["source"],
                    "provider": doc_dr["draft"]["provider"],
                    "model": doc_dr["draft"]["model"],
                    "prompt_hash": doc_dr["draft"]["prompt_hash"],
                    "meta": {**doc_dr["draft"]["meta"], "untrusted_note": "drop_me"},
                    "review_md": doc_dr["draft"]["review_md"],
                },
            )
            self.assertEqual(st_resave, 200)
            self.assertEqual(doc_resave["review"]["source"], "api")
            self.assertEqual(doc_resave["review"]["provider"], "openai")
            self.assertEqual(doc_resave["review"]["model"], "gpt-4.1-mini")
            self.assertEqual(doc_resave["review"]["meta"].get("input_tokens"), 250)
            self.assertNotIn("untrusted_note", doc_resave["review"]["meta"])
        finally:
            release_evt.set()
            server.shutdown()
            server.server_close()

    def test_range_year_generation_corrupt_config_note_key_redaction_context_warning_unclosed_think_and_inflight_models(self) -> None:
        self._seed_sample_day("2026-11-20")
        j_cfg = self.tmp_path / "pnl_journal_config.json"
        cloud_secret = "sk-proj-PastedByAccidentIntoNoteKey77"
        # Paste the saved API key AND long text into a session note to verify redaction + Ollama context_warning
        self.db.save_daily_note(
            "2026-11-20",
            f"Accidentally pasted key {cloud_secret} here. " + ("Stayed disciplined on opening drive setups. " * 220),
            ["A+"],
            "Focused",
        )

        sent_prompts = []

        def _mock_cloud(host, path, headers, payload_bytes, timeout_sec):
            body = json.loads(payload_bytes.decode("utf-8"))
            sent_prompts.append(body["messages"][0]["content"])
            return (
                200,
                json.dumps(
                    {
                        "model": "gpt-4.1-mini",
                        "choices": [{"finish_reason": "stop", "message": {"content": "### 2026 Range Coaching\n- Consistent edge."}}],
                        "usage": {"prompt_tokens": 900, "completion_tokens": 80, "total_tokens": 980},
                    }
                ).encode("utf-8"),
            )

        local_mode = {"kind": "context_warn"}
        models_entered = threading.Event()
        models_release = threading.Event()

        def _mock_local(host, port, method, path, payload_bytes, timeout_sec, max_bytes, forbidden_port):
            if method == "GET" and path == "/api/tags":
                models_entered.set()
                models_release.wait(timeout=4.0)
                return 200, json.dumps({"models": [{"name": "llama3.1:8b"}, {"name": "bad..model"}]}).encode("utf-8")
            if local_mode["kind"] == "context_warn":
                return (
                    200,
                    json.dumps(
                        {
                            "model": "llama3.1:8b",
                            "message": {"content": "### Short Context Review\n- Looks ok."},
                            "done_reason": "stop",
                            "prompt_eval_count": 200,  # Far below ~2,500+ approx_tokens -> triggers context_warning!
                            "eval_count": 40,
                        }
                    ).encode("utf-8"),
                )
            if local_mode["kind"] == "unclosed_think":
                return (
                    200,
                    json.dumps(
                        {
                            "model": "deepseek-r1:14b",
                            "message": {"content": "<think>Reasoning cut off before closing tag..."},
                            "done_reason": "length",
                            "prompt_eval_count": 2200,
                            "eval_count": 512,
                        }
                    ).encode("utf-8"),
                )
            raise AssertionError(f"Unexpected local_mode {local_mode}")

        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(j_cfg),
            ai_cloud_post_fn=_mock_cloud,
            ai_local_request_fn=_mock_local,
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            # 1. Self-port loopback base_url rejected right at Settings save time (400)
            st_sp, _ = self._post_json(
                opener,
                base,
                "/api/settings/ai-review",
                hdrs,
                {"enabled": True, "providers": {"ollama": {"base_url": f"http://127.0.0.1:{ctx.bound_port}"}}},
            )
            self.assertEqual(st_sp, 400)

            # 2. Configure OpenAI in 1-click mode (`preview_before_send: False`) + generate for `scope_type="range", year="2026"`
            long_rules = ("Rule: Wait for clean VWAP reclaim confirmation and respect stop rules.\n" * 110).strip()
            st_set, _ = self._post_json(
                opener,
                base,
                "/api/settings/ai-review",
                hdrs,
                {
                    "enabled": True,
                    "preview_before_send": False,
                    "trading_rules": long_rules,
                    "active_provider": "openai",
                    "providers": {"openai": {"model": "gpt-4.1-mini", "api_key": cloud_secret}},
                },
            )
            self.assertEqual(st_set, 200)

            # 1-click cross-tab destination guard: if UI still thinks `ollama`, server rejects with 409 provider_changed!
            st_xtab, doc_xtab = self._post_json(
                opener,
                base,
                "/api/ai-review/generate",
                hdrs,
                {
                    "scope_type": "range",
                    "year": "2026",
                    "expected_provider": "ollama",
                    "expected_model": "llama3.1:8b",
                },
            )
            self.assertEqual(st_xtab, 409)
            self.assertEqual(doc_xtab["code"], "provider_changed")
            self.assertEqual(len(sent_prompts), 0)

            # Matching 1-click range generation succeeds AND scrubbed the saved API key pasted in the note!
            st_rng, doc_rng = self._post_json(
                opener,
                base,
                "/api/ai-review/generate",
                hdrs,
                {
                    "scope_type": "range",
                    "year": "2026",
                    "expected_provider": "openai",
                    "expected_model": "gpt-4.1-mini",
                },
            )
            self.assertEqual(st_rng, 200)
            self.assertEqual(doc_rng["review"]["scope_type"], "range")
            self.assertEqual(len(sent_prompts), 1)
            self.assertNotIn(cloud_secret, sent_prompts[0])

            # 3. Ollama `context_warning` + unclosed `<think>` truncation -> `ai_empty_truncated`
            self._post_json(
                opener,
                base,
                "/api/settings/ai-review",
                hdrs,
                {
                    "active_provider": "ollama",
                    "providers": {"ollama": {"base_url": "http://127.0.0.1:11434", "model": "llama3.1:8b"}},
                },
            )
            st_cw, doc_cw = self._post_json(
                opener,
                base,
                "/api/ai-review/generate",
                hdrs,
                {"scope_type": "session", "date": "2026-11-20", "expected_provider": "ollama", "expected_model": "llama3.1:8b"},
            )
            self.assertEqual(st_cw, 200)
            self.assertTrue(doc_cw["review"]["meta"].get("context_warning"))

            local_mode["kind"] = "unclosed_think"
            st_ut, doc_ut = self._post_json(
                opener,
                base,
                "/api/ai-review/generate",
                hdrs,
                {"scope_type": "session", "date": "2026-11-20", "expected_provider": "ollama", "expected_model": "llama3.1:8b"},
            )
            self.assertEqual(st_ut, 502)
            self.assertEqual(doc_ut["code"], "ai_empty_truncated")

            # 4. Concurrent `/api/ai-review/local-models` returns 409 `ai_models_fetch_in_flight` + filters `..` model names
            m1_out = {}

            def _run_m1():
                m1_out["res"] = self._post_json(
                    urllib.request.build_opener(urllib.request.ProxyHandler({})),
                    base,
                    "/api/ai-review/local-models",
                    hdrs,
                    {"provider": "ollama"},
                )

            tm = threading.Thread(target=_run_m1, daemon=True)
            tm.start()
            self.assertTrue(models_entered.wait(timeout=3.0))
            st_m2, doc_m2 = self._post_json(opener, base, "/api/ai-review/local-models", hdrs, {"provider": "ollama"})
            self.assertEqual(st_m2, 409)
            self.assertEqual(doc_m2["code"], "ai_models_fetch_in_flight")
            models_release.set()
            tm.join(timeout=4.0)
            self.assertEqual(m1_out["res"][0], 200)
            self.assertEqual(m1_out["res"][1]["models"], ["llama3.1:8b"])

            # 5. Corrupt config (both invalid JSON and JSON array `[]`) -> 409 `corrupt_config` on generate!
            for corrupt_txt in ("{broken_json", "[]"):
                j_cfg.write_text(corrupt_txt, encoding="utf-8")
                st_cc, doc_cc = self._post_json(
                    opener, base, "/api/ai-review/generate", hdrs, {"scope_type": "session", "date": "2026-11-20"}
                )
                self.assertEqual(st_cc, 409)
                self.assertEqual(doc_cc["code"], "corrupt_config")
        finally:
            models_release.set()
            server.shutdown()
            server.server_close()

    def test_cloud_models_fetch_presets_filters_locks_and_security(self) -> None:
        """Offline verification for explicit-click cloud Fetch Available Models, updated Gemini 4 /
        Claude 5.5 / GPT-6.2 presets, cross-provider key prefix guards, total parsing/filtering,
        per-provider locks, key-echo zero-leak, and default_ai_cloud_https_get transport guards."""
        from journal_server import (
            _AIProviderError,
            _normalize_and_validate_ai_model,
            _validate_ai_api_key_for_save,
            default_ai_cloud_https_get,
            ANTHROPIC_MAX_TOKENS,
        )

        self.assertEqual(ANTHROPIC_MAX_TOKENS, 8192)
        self._seed_sample_day("2026-11-20")
        j_cfg = self.tmp_path / "pnl_journal_config.json"
        diag_path = self.tmp_path / "diag.jsonl"
        bug_path = self.tmp_path / "bugs.json"

        # 1. Cross-provider key prefix negative guard (never requires prefix, never leaks key)
        for bad_prov, bad_key in (
            ("gemini", "sk-ant-api03-WrongProviderKey12345"),
            ("openai", "sk-ant-api03-WrongProviderKey12345"),
            ("anthropic", "AIzaSyWrongProviderGeminiKey12345"),
            ("openai", "AIzaSyWrongProviderGeminiKey12345"),
            ("gemini", "sk-proj-WrongProviderOpenAIKey1234"),
            ("anthropic", "sk-proj-WrongProviderOpenAIKey1234"),
        ):
            with self.assertRaises(ValueError) as cm_mm:
                _validate_ai_api_key_for_save(bad_key, bad_prov)
            self.assertNotIn(bad_key, str(cm_mm.exception))
        # Future/unprefixed keys still pass freely
        self.assertEqual(
            _validate_ai_api_key_for_save("future_key_format_0123456789", "gemini"),
            "future_key_format_0123456789",
        )

        # 2. Direct default_ai_cloud_https_get transport guards (host, path, non-public IP, 302, tiny max_bytes, timeout copy)
        with self.assertRaises(_AIProviderError) as cm_h:
            default_ai_cloud_https_get("evil.example.com", "/v1/models", {})
        self.assertEqual(cm_h.exception.code, "ai_ssrf_blocked")

        for bad_path in ("/v1/models\x7f", "/v1/models\u00e9", "v1/models", "/v1/models bad"):
            with self.assertRaises(_AIProviderError) as cm_p:
                default_ai_cloud_https_get("api.openai.com", bad_path, {})
            self.assertEqual(cm_p.exception.code, "ai_bad_request")

        ip_conn = mock.MagicMock()
        ip_sock = mock.MagicMock()
        ip_sock.getpeername.return_value = ("127.0.0.1", 443)
        ip_conn.sock = ip_sock
        with mock.patch("http.client.HTTPSConnection", return_value=ip_conn):
            with self.assertRaises(_AIProviderError) as cm_ip:
                default_ai_cloud_https_get("api.openai.com", "/v1/models", {"Authorization": "Bearer sk-proj-NeverSentKey123456"})
        self.assertEqual(cm_ip.exception.code, "ai_ssrf_blocked")
        ip_conn.request.assert_not_called()

        r302_conn = mock.MagicMock()
        r302_sock = mock.MagicMock()
        r302_sock.getpeername.return_value = ("8.8.8.8", 443)
        r302_conn.sock = r302_sock
        r302_resp = mock.MagicMock()
        r302_resp.status = 302
        r302_conn.getresponse.return_value = r302_resp
        with mock.patch("http.client.HTTPSConnection", return_value=r302_conn):
            with self.assertRaises(_AIProviderError) as cm_302:
                default_ai_cloud_https_get("api.anthropic.com", "/v1/models?limit=1000", {"x-api-key": "sk-ant-valid-1234567890"})
        self.assertEqual(cm_302.exception.code, "ai_redirect_blocked")

        # Tiny max_bytes cap wiring check
        cap_conn = mock.MagicMock()
        cap_sock = mock.MagicMock()
        cap_sock.getpeername.return_value = ("8.8.8.8", 443)
        cap_conn.sock = cap_sock
        cap_resp = mock.MagicMock()
        cap_resp.status = 200
        cap_resp.read.side_effect = [b"x" * 64, b""]
        cap_conn.getresponse.return_value = cap_resp
        with mock.patch("http.client.HTTPSConnection", return_value=cap_conn):
            with self.assertRaises(_AIProviderError) as cm_cap:
                default_ai_cloud_https_get("api.openai.com", "/v1/models", {}, timeout_sec=5.0, max_bytes=32)
        self.assertEqual(cm_cap.exception.code, "ai_parse_error")

        # Model-list timeout message must not suggest "try a faster model"
        to_conn = mock.MagicMock()
        to_conn.connect.side_effect = socket.timeout("timed out")
        with mock.patch("http.client.HTTPSConnection", return_value=to_conn):
            with self.assertRaises(_AIProviderError) as cm_to:
                default_ai_cloud_https_get("api.openai.com", "/v1/models", {}, timeout_sec=5.0)
        self.assertEqual(cm_to.exception.code, "ai_timeout")
        self.assertIn("Model list request timed out", cm_to.exception.user_message)
        self.assertNotIn("faster model", cm_to.exception.user_message)

        # GET request omits Content-Type/Content-Length headers and rejects CR/LF header injection without leaking secret
        ok_conn = mock.MagicMock()
        ok_sock = mock.MagicMock()
        ok_sock.getpeername.return_value = ("8.8.8.8", 443)
        ok_conn.sock = ok_sock
        ok_resp = mock.MagicMock()
        ok_resp.status = 200
        ok_resp.read.side_effect = [b'{"data":[]}', b""]
        ok_conn.getresponse.return_value = ok_resp
        with mock.patch("http.client.HTTPSConnection", return_value=ok_conn):
            st_okg, body_okg = default_ai_cloud_https_get(
                "api.openai.com", "/v1/models", {"Authorization": "Bearer sk-proj-ValidGetHeader1234"}
            )
        self.assertEqual(st_okg, 200)
        self.assertEqual(body_okg, b'{"data":[]}')
        ok_conn.request.assert_called_once()
        req_args, req_kwargs = ok_conn.request.call_args
        self.assertEqual(req_args[0], "GET")
        self.assertEqual(req_args[1], "/v1/models")
        sent_hdrs = req_kwargs.get("headers") or {}
        self.assertNotIn("Content-Type", sent_hdrs)
        self.assertNotIn("Content-Length", sent_hdrs)
        self.assertEqual(sent_hdrs.get("Authorization"), "Bearer sk-proj-ValidGetHeader1234")

        bad_hdr_secret = "sk-proj-HeaderInjectSecret1234\r\nX-Evil: 1"
        with self.assertRaises(_AIProviderError) as cm_hi:
            default_ai_cloud_https_get("api.openai.com", "/v1/models", {"Authorization": f"Bearer {bad_hdr_secret}"})
        self.assertEqual(cm_hi.exception.code, "ai_bad_request")
        self.assertNotIn("HeaderInjectSecret1234", cm_hi.exception.user_message)

        # 3. End-to-end server test with mocked ai_cloud_get_fn + ai_cloud_post_fn + local 404 fix
        get_calls: list[dict] = []
        get_handlers: dict[str, object] = {}
        post_behavior: dict[str, object] = {"resp": (200, b"{}")}
        local_404_mode = {"status": 404}

        def _mock_cloud_get(host: str, path: str, headers: dict, timeout_sec: float, max_bytes: int):
            get_calls.append({"host": host, "path": path, "headers": dict(headers), "timeout_sec": timeout_sec, "max_bytes": max_bytes})
            fn = get_handlers.get(host)
            if callable(fn):
                return fn(host, path, headers)
            return fn

        def _mock_cloud_post(host: str, path: str, headers: dict, payload_bytes: bytes, timeout_sec: float):
            return post_behavior["resp"]

        def _mock_local_req(host, port, method, path, payload_bytes, timeout_sec, max_bytes, forbidden_port=0):
            return local_404_mode["status"], b'{"error":"not found"}'

        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(j_cfg),
            diagnostics_path=str(diag_path),
            bug_buffer_path=str(bug_path),
            ai_cloud_post_fn=_mock_cloud_post,
            ai_cloud_get_fn=_mock_cloud_get,
            ai_local_request_fn=_mock_local_req,
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            # 3a. Verify GET / has zero external URLs, updated presets, and every preset passes server validator
            with opener.open(f"{base}/", timeout=5) as resp:
                html = resp.read().decode("utf-8")
            self.assertEqual(re.findall(r"https?://[^\s\"'<>]+", html), [])
            m_presets = re.search(r"const AI_CLOUD_MODEL_PRESETS = (\{[\s\S]*?\});", html)
            self.assertIsNotNone(m_presets)
            # Extract quoted arrays for each provider and validate every preset ID
            js_block = m_presets.group(1)
            for prov_k, expected_first in (
                ("gemini", "gemini-4-hydrogen"),
                ("anthropic", "claude-sonnet-5-5"),
                ("openai", "gpt-6.2-sol"),
            ):
                m_arr = re.search(rf"{prov_k}:\s*\[([^\]]+)\]", js_block)
                self.assertIsNotNone(m_arr, f"Missing preset array for {prov_k}")
                ids = re.findall(r'"([^"]+)"', m_arr.group(1))
                self.assertGreaterEqual(len(ids), 3)
                self.assertEqual(ids[0], expected_first)
                for mid in ids:
                    self.assertEqual(_normalize_and_validate_ai_model(prov_k, mid, required=True), mid)
            self.assertIn("gemini-4-neon", js_block)
            self.assertIn("gemini-4-carbon", js_block)
            self.assertIn("gemini-3.8-flash", js_block)
            self.assertIn("claude-fable-5-2", js_block)
            # Confirm zero cloud GET calls on GET /, /api/settings, and disabled gate
            s_req = urllib.request.Request(f"{base}/api/settings", headers={"X-Journal-Token": ctx.csrf_token})
            with opener.open(s_req, timeout=5) as s_resp:
                self.assertEqual(s_resp.status, 200)
            self.assertEqual(len(get_calls), 0)

            st_dis, doc_dis = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "gemini"})
            self.assertEqual(st_dis, 403)
            self.assertEqual(doc_dis["code"], "ai_review_disabled")
            self.assertEqual(len(get_calls), 0)

            # Enable AI review & verify cross-provider key rejection on save (still 0 GET calls)
            gem_saved_key = "AIzaSySavedGeminiKeyForCloudFetch01"
            ant_saved_key = "sk-ant-api03-SavedAnthropicKeyFetch02"
            oai_saved_key = "sk-proj-SavedOpenAIKeyForCloudFetch03"
            st_mm, doc_mm = self._post_json(
                opener,
                base,
                "/api/settings/ai-review",
                hdrs,
                {"enabled": True, "providers": {"gemini": {"api_key": ant_saved_key}}},
            )
            self.assertEqual(st_mm, 400)
            self.assertNotIn(ant_saved_key, json.dumps(doc_mm))

            st_en, _ = self._post_json(
                opener,
                base,
                "/api/settings/ai-review",
                hdrs,
                {
                    "enabled": True,
                    "active_provider": "gemini",
                    "providers": {
                        "gemini": {"model": "gemini-4-hydrogen", "api_key": gem_saved_key},
                        "anthropic": {"model": "claude-sonnet-5-5", "api_key": ant_saved_key},
                        "openai": {"model": "gpt-6.2-sol", "api_key": oai_saved_key},
                    },
                },
            )
            self.assertEqual(st_en, 200)
            self.assertEqual(len(get_calls), 0)

            # 3b. Local models 404 uses dedicated list error classifier (no "for ''" artifact)
            st_l404, doc_l404 = self._post_json(
                opener, base, "/api/ai-review/local-models", hdrs, {"provider": "ollama"}
            )
            self.assertEqual(st_l404, 502)
            self.assertEqual(doc_l404["code"], "ai_models_list_failed")
            self.assertNotIn("for ''", doc_l404["error"])

            # 3c. Gemini live model fetch: header-only auth, generateContent filter, nano-banana/image/tts/deep-research excluded,
            #     bad IDs skipped without failing, numeric version sort (4 > 3.10 > 3.8 > preview > latest > learnlm > gemma)
            get_handlers["generativelanguage.googleapis.com"] = (
                200,
                json.dumps(
                    {
                        "models": [
                            {"name": "models/gemini-3.8-flash", "displayName": "Gemini 3.8 Flash", "supportedGenerationMethods": ["generateContent"]},
                            {"name": "models/gemini-3.10-flash", "displayName": "Gemini 3.10 Flash", "supportedGenerationMethods": ["generateContent"]},
                            {"name": "models/gemini-4-hydrogen", "displayName": "Gemini 4 Hydrogen", "supportedGenerationMethods": ["generateContent", "countTokens"]},
                            {"name": "models/gemini-4-neon", "displayName": "Gemini 4 Neon", "supportedGenerationMethods": ["generateContent"]},
                            {"name": "models/gemini-2.5-flash-preview-09-2025", "displayName": "2.5 Preview", "supportedGenerationMethods": ["generateContent"]},
                            {"name": "models/gemini-flash-latest", "displayName": "Flash Latest", "supportedGenerationMethods": ["generateContent"]},
                            {"name": "models/learnlm-2.0-flash-experimental", "displayName": "LearnLM", "supportedGenerationMethods": ["generateContent"]},
                            {"name": "models/gemma-3-27b-it", "displayName": "Gemma 3 27B", "supportedGenerationMethods": ["generateContent"]},
                            # Must be excluded:
                            {"name": "models/gemini-nano-banana-2.1", "displayName": "Nano Banana", "supportedGenerationMethods": ["generateContent"]},
                            {"name": "models/gemini-3.8-flash-tts", "supportedGenerationMethods": ["generateContent"]},
                            {"name": "models/gemini-2.5-flash-image", "supportedGenerationMethods": ["generateContent"]},
                            {"name": "models/gemini-3.1-flash-live-preview", "supportedGenerationMethods": ["generateContent"]},
                            {"name": "models/gemini-deep-research-1", "supportedGenerationMethods": ["generateContent"]},
                            {"name": "models/text-embedding-004", "supportedGenerationMethods": ["embedContent"]},
                            {"name": "models/gemini-wrong-case", "supportedGenerationMethods": ["generatecontent"]},
                            {"baseModelId": "gemini-only-base-id", "supportedGenerationMethods": ["generateContent"]},
                            {"name": "models/bad..traversal/id", "supportedGenerationMethods": ["generateContent"]},
                        ],
                        "nextPageToken": "tok_more",
                    }
                ).encode("utf-8"),
            )
            st_gm, doc_gm = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "gemini"})
            self.assertEqual(st_gm, 200)
            self.assertEqual(doc_gm["key_source"], "saved")
            self.assertTrue(doc_gm["truncated_catalog"])
            self.assertEqual(doc_gm["upstream_count"], 17)
            gm_ids = [m["id"] for m in doc_gm["models"]]
            self.assertEqual(
                gm_ids,
                [
                    "gemini-4-hydrogen",
                    "gemini-4-neon",
                    "gemini-3.10-flash",
                    "gemini-3.8-flash",
                    "gemini-2.5-flash-preview-09-2025",
                    "gemini-flash-latest",
                    "learnlm-2.0-flash-experimental",
                    "gemma-3-27b-it",
                ],
            )
            last_g = get_calls[-1]
            self.assertEqual(last_g["path"], "/v1beta/models?pageSize=1000")
            self.assertNotIn("key=", last_g["path"])
            self.assertEqual(last_g["headers"]["x-goog-api-key"], gem_saved_key)

            # 3d. Ephemeral unsaved key (`key_source="request"`) works in-memory and NEVER overwrites saved key on disk
            ephem_gem_key = "AIzaSyEphemeralUnsavedGeminiKey9999"
            st_ep, doc_ep = self._post_json(
                opener,
                base,
                "/api/ai-review/cloud-models",
                hdrs,
                {"provider": "gemini", "api_key": f"  {ephem_gem_key}  "},
            )
            self.assertEqual(st_ep, 200)
            self.assertEqual(doc_ep["key_source"], "request")
            self.assertEqual(get_calls[-1]["headers"]["x-goog-api-key"], ephem_gem_key)
            disk_cfg = json.loads(j_cfg.read_text(encoding="utf-8"))
            self.assertEqual(disk_cfg["ai_review"]["providers"]["gemini"]["api_key"], gem_saved_key)
            self.assertNotIn(ephem_gem_key, j_cfg.read_text(encoding="utf-8"))

            # 3e. Anthropic live model fetch: preserves newest-first order, skips retired & malformed IDs
            get_handlers["api.anthropic.com"] = (
                200,
                json.dumps(
                    {
                        "data": [
                            {"id": "claude-opus-5-5", "display_name": "Claude Opus 5.5", "lifecycle": "active"},
                            {"id": "claude-sonnet-5-5", "display_name": "Claude Sonnet 5.5", "lifecycle": "active"},
                            {"id": "claude-opus-5-5", "display_name": "Dup", "lifecycle": "active"},
                            {"id": "claude-2.1", "display_name": "Retired", "lifecycle": "retired"},
                            {"id": "bad model with spaces", "display_name": "Bad"},
                            {"id": "claude-haiku-5-5", "display_name": "Claude Haiku 5.5"},
                        ],
                        "has_more": False,
                    }
                ).encode("utf-8"),
            )
            st_am, doc_am = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "anthropic"})
            self.assertEqual(st_am, 200)
            self.assertFalse(doc_am["truncated_catalog"])
            self.assertEqual([m["id"] for m in doc_am["models"]], ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"])
            last_a = get_calls[-1]
            self.assertEqual(last_a["path"], "/v1/models?limit=1000")
            self.assertEqual(last_a["headers"]["x-api-key"], ant_saved_key)
            self.assertEqual(last_a["headers"]["anthropic-version"], "2023-06-01")

            # 3f. OpenAI live model fetch: token exclusions, base-before-ft sorting, non-int created safety,
            #     `adaptive` kept, `ft:` base-segment check only, zero fallback when all filtered out
            get_handlers["api.openai.com"] = (
                200,
                json.dumps(
                    {
                        "object": "list",
                        "data": [
                            {"id": "gpt-6.2-sol", "created": 1790000200},
                            {"id": "gpt-6.2-astra", "created": 1790000300},
                            {"id": "gpt-adaptive-1", "created": "not_an_int"},
                            {"id": "ft:gpt-4.1-mini:my-pro-org:audio-v1:abc123", "created": 1799999999},
                            # Must be excluded:
                            {"id": "ft:gpt-5-pro:my-org:v1:xyz", "created": 1799999999},
                            {"id": "gpt-5-pro", "created": 1790000500},
                            {"id": "gpt-5-codex", "created": 1790000400},
                            {"id": "whisper-1", "created": 1700000000},
                            {"id": "tts-1-hd", "created": 1700000000},
                            {"id": "dall-e-3", "created": 1700000000},
                            {"id": "text-embedding-3-large", "created": 1700000000},
                            {"id": "omni-moderation-latest", "created": 1700000000},
                            {"id": "sora-2", "created": 1700000000},
                            {"id": "gpt-4o-audio-preview", "created": 1700000000},
                            {"id": "gpt-4o-realtime-preview", "created": 1700000000},
                            {"id": "gpt-4o-search-preview", "created": 1700000000},
                            {"id": "gpt-image-1", "created": 1700000000},
                            {"id": "gpt-3.5-turbo-instruct", "created": 1700000000},
                            {"id": "o3-deep-research", "created": 1700000000},
                            {"id": "computer-use-preview", "created": 1700000000},
                            {"id": "bad/openai..id", "created": 1790000900},
                        ],
                    }
                ).encode("utf-8"),
            )
            st_om, doc_om = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "openai"})
            self.assertEqual(st_om, 200)
            self.assertEqual(
                [m["id"] for m in doc_om["models"]],
                [
                    "gpt-6.2-astra",
                    "gpt-6.2-sol",
                    "gpt-adaptive-1",
                    "ft:gpt-4.1-mini:my-pro-org:audio-v1:abc123",
                ],
            )
            self.assertEqual(get_calls[-1]["path"], "/v1/models")
            self.assertEqual(get_calls[-1]["headers"]["Authorization"], f"Bearer {oai_saved_key}")

            # When OpenAI returns only excluded models, return empty models[] (never fall back to unfiltered!)
            get_handlers["api.openai.com"] = (
                200,
                json.dumps({"object": "list", "data": [{"id": "whisper-1", "created": 1700000000}]}).encode("utf-8"),
            )
            st_oe, doc_oe = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "openai"})
            self.assertEqual(st_oe, 200)
            self.assertEqual(doc_oe["models"], [])
            self.assertEqual(doc_oe["upstream_count"], 1)

            # 3g. 401 echoing unsaved key -> 502 ai_auth_failed + ZERO leak in response, diagnostics, or bug buffer
            echo_secret = "sk-proj-UnsavedSecretEchoCheck998877"
            get_handlers["api.openai.com"] = (
                401,
                json.dumps({"error": {"code": "invalid_api_key", "message": f"Incorrect API key provided: {echo_secret}"}}).encode("utf-8"),
            )
            st_401, doc_401 = self._post_json(
                opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "openai", "api_key": echo_secret}
            )
            self.assertEqual(st_401, 502)
            self.assertEqual(doc_401["code"], "ai_auth_failed")
            self.assertNotIn(echo_secret, json.dumps(doc_401))
            if diag_path.exists():
                self.assertNotIn(echo_secret, diag_path.read_text(encoding="utf-8"))
            if bug_path.exists():
                self.assertNotIn(echo_secret, bug_path.read_text(encoding="utf-8"))

            # 3h. Restricted-key 403 AND OpenAI restricted-key 401 (insufficient_permissions / Missing scopes) -> ai_models_list_forbidden
            get_handlers["api.openai.com"] = (
                403,
                json.dumps({"error": {"message": "Insufficient permissions for /v1/models"}}).encode("utf-8"),
            )
            st_403, doc_403 = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "openai"})
            self.assertEqual(st_403, 502)
            self.assertEqual(doc_403["code"], "ai_models_list_forbidden")
            self.assertIn("type a model ID manually", doc_403["error"])

            get_handlers["api.openai.com"] = (
                401,
                json.dumps(
                    {
                        "error": {
                            "type": "insufficient_permissions",
                            "message": "You have insufficient permissions for this operation. Missing scopes: api.model.read.",
                        }
                    }
                ).encode("utf-8"),
            )
            st_401_scope, doc_401_scope = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "openai"})
            self.assertEqual(st_401_scope, 502)
            self.assertEqual(doc_401_scope["code"], "ai_models_list_forbidden")

            # Gemini 400 API_KEY_INVALID -> ai_auth_failed vs Gemini 403 -> ai_models_list_forbidden
            get_handlers["generativelanguage.googleapis.com"] = (
                400,
                json.dumps({"error": {"status": "INVALID_ARGUMENT", "message": "API key not valid.", "details": [{"reason": "API_KEY_INVALID"}]}}).encode("utf-8"),
            )
            st_g400, doc_g400 = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "gemini"})
            self.assertEqual(st_g400, 502)
            self.assertEqual(doc_g400["code"], "ai_auth_failed")

            get_handlers["generativelanguage.googleapis.com"] = (
                403,
                json.dumps({"error": {"status": "PERMISSION_DENIED", "message": "Caller does not have permission"}}).encode("utf-8"),
            )
            st_g403, doc_g403 = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "gemini"})
            self.assertEqual(st_g403, 502)
            self.assertEqual(doc_g403["code"], "ai_models_list_forbidden")

            # Upstream malformed JSON & wrong root schema -> 502 ai_parse_error (never 400 or 500)
            for bad_payload in (b"not-json{{{", b'{"models": "not-a-list"}', b'["root-array"]'):
                get_handlers["generativelanguage.googleapis.com"] = (200, bad_payload)
                st_bp, doc_bp = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "gemini"})
                self.assertEqual(st_bp, 502)
                self.assertEqual(doc_bp["code"], "ai_parse_error")

            # Local >100-item cap flags truncated_catalog=True cleanly for OpenAI & Anthropic (exact 100 stays False)
            get_handlers["api.openai.com"] = (
                200,
                json.dumps({"data": [{"id": f"gpt-6.{i}", "created": 1790000000 + i} for i in range(105)]}).encode("utf-8"),
            )
            st_ocap, doc_ocap = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "openai"})
            self.assertEqual(st_ocap, 200)
            self.assertEqual(len(doc_ocap["models"]), 100)
            self.assertTrue(doc_ocap["truncated_catalog"])

            get_handlers["api.anthropic.com"] = (
                200,
                json.dumps({"data": [{"id": f"claude-sonnet-5-{i}"} for i in range(100)], "has_more": False}).encode("utf-8"),
            )
            st_a100, doc_a100 = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "anthropic"})
            self.assertEqual(st_a100, 200)
            self.assertEqual(len(doc_a100["models"]), 100)
            self.assertFalse(doc_a100["truncated_catalog"])

            get_handlers["api.anthropic.com"] = (
                200,
                json.dumps({"data": [{"id": f"claude-sonnet-5-{i}"} for i in range(101)], "has_more": False}).encode("utf-8"),
            )
            st_a101, doc_a101 = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "anthropic"})
            self.assertEqual(st_a101, 200)
            self.assertEqual(len(doc_a101["models"]), 100)
            self.assertTrue(doc_a101["truncated_catalog"])

            # Unexpected exception in ai_cloud_get_fn containing unsaved key -> 500 with zero leak + lock released
            boom_secret = "sk-proj-CrashBoomSecretNeverLeak7788"

            def _boom_get(_h, _p, _hdrs):
                raise RuntimeError(f"boom with {boom_secret}")

            get_handlers["api.openai.com"] = _boom_get
            st_500, doc_500 = self._post_json(
                opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "openai", "api_key": boom_secret}
            )
            self.assertEqual(st_500, 500)
            self.assertNotIn(boom_secret, json.dumps(doc_500))
            self.assertNotIn("No user data was transmitted", doc_500["error"])
            if diag_path.exists():
                self.assertNotIn(boom_secret, diag_path.read_text(encoding="utf-8"))
            if bug_path.exists():
                self.assertNotIn(boom_secret, bug_path.read_text(encoding="utf-8"))
            # Verify lock was released by immediately succeeding on follow-up call
            get_handlers["api.openai.com"] = (200, json.dumps({"data": [{"id": "gpt-6.2-sol", "created": 1790000200}]}).encode("utf-8"))
            st_after500, _ = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "openai"})
            self.assertEqual(st_after500, 200)

            # Non-cloud provider -> 400; cleared/missing key + omitted ephemeral key -> 400 ai_provider_not_configured
            st_noncloud, _ = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "ollama"})
            self.assertEqual(st_noncloud, 400)
            self._post_json(opener, base, "/api/settings/ai-review", hdrs, {"providers": {"anthropic": {"clear_api_key": True}}})
            st_nokey, doc_nokey = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "anthropic"})
            self.assertEqual(st_nokey, 400)
            self.assertEqual(doc_nokey["code"], "ai_provider_not_configured")

            # Hand-edited cross-provider key in config -> GET /api/settings reports api_key_valid=False & active_provider_ready=False
            raw_c = json.loads(j_cfg.read_text(encoding="utf-8"))
            raw_c["ai_review"]["active_provider"] = "gemini"
            raw_c["ai_review"]["providers"]["gemini"]["api_key"] = ant_saved_key
            j_cfg.write_text(json.dumps(raw_c), encoding="utf-8")
            s_req2 = urllib.request.Request(f"{base}/api/settings", headers={"X-Journal-Token": ctx.csrf_token})
            with opener.open(s_req2, timeout=5) as sr2:
                s_doc2 = json.loads(sr2.read().decode("utf-8"))
            self.assertFalse(s_doc2["settings"]["ai_review"]["providers"]["gemini"]["api_key_valid"])
            self.assertFalse(s_doc2["settings"]["ai_review"]["active_provider_ready"])
            # Restore valid Gemini key before subsequent tests
            self._post_json(opener, base, "/api/settings/ai-review", hdrs, {"providers": {"gemini": {"api_key": gem_saved_key}}})

            # 3i. OpenAI wrong-endpoint backstop during generation (`v1/responses` -> ai_model_wrong_endpoint)
            self._post_json(
                opener,
                base,
                "/api/settings/ai-review",
                hdrs,
                {"preview_before_send": False, "active_provider": "openai", "providers": {"openai": {"model": "gpt-5-pro"}}},
            )
            post_behavior["resp"] = (
                404,
                json.dumps({"error": {"code": "model_not_found", "message": "This model is only supported in v1/responses and not in v1/chat/completions."}}).encode("utf-8"),
            )
            st_we, doc_we = self._post_json(
                opener,
                base,
                "/api/ai-review/generate",
                hdrs,
                {"scope_type": "session", "date": "2026-11-20", "expected_provider": "openai", "expected_model": "gpt-5-pro"},
            )
            self.assertEqual(st_we, 502)
            self.assertEqual(doc_we["code"], "ai_model_wrong_endpoint")

            # 3j. Per-provider locks: concurrent Gemini + Gemini -> 409, while concurrent Gemini + OpenAI BOTH succeed!
            gem_entered = threading.Event()
            gem_release = threading.Event()

            def _slow_gem(_h, _p, _hdrs):
                gem_entered.set()
                gem_release.wait(timeout=5.0)
                return 200, json.dumps({"models": [{"name": "models/gemini-4-hydrogen", "supportedGenerationMethods": ["generateContent"]}]}).encode("utf-8")

            get_handlers["generativelanguage.googleapis.com"] = _slow_gem
            get_handlers["api.openai.com"] = (
                200,
                json.dumps({"object": "list", "data": [{"id": "gpt-6.2-sol", "created": 1790000200}]}).encode("utf-8"),
            )
            g1_out = {}

            def _run_g1():
                op1 = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                g1_out["res"] = self._post_json(op1, base, "/api/ai-review/cloud-models", hdrs, {"provider": "gemini"})

            tg1 = threading.Thread(target=_run_g1, daemon=True)
            tg1.start()
            self.assertTrue(gem_entered.wait(timeout=3.0))
            # Same provider -> 409
            st_g2, doc_g2 = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "gemini"})
            self.assertEqual(st_g2, 409)
            self.assertEqual(doc_g2["code"], "ai_models_fetch_in_flight")
            # Different provider -> 200 (not blocked by Gemini lock!)
            st_o2, doc_o2 = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "openai"})
            self.assertEqual(st_o2, 200)
            self.assertEqual([m["id"] for m in doc_o2["models"]], ["gpt-6.2-sol"])
            gem_release.set()
            tg1.join(timeout=5.0)
            self.assertEqual(g1_out["res"][0], 200)

            # 3k. Corrupt config -> 409 corrupt_config (not 403 ai_review_disabled!)
            j_cfg.write_text("{corrupt", encoding="utf-8")
            st_cc, doc_cc = self._post_json(opener, base, "/api/ai-review/cloud-models", hdrs, {"provider": "gemini"})
            self.assertEqual(st_cc, 409)
            self.assertEqual(doc_cc["code"], "corrupt_config")
        finally:
            server.shutdown()
            server.server_close()


class TestTradervueReportsAndEquityCurve(SandboxedJournalTestCase):
    """Verifies Tradervue-style report breakdowns, exact Decimal bucket boundaries,
    closed-trade cumulative P&L & drawdown reconciliation, decimation invariants,
    lot_basis_diff reporting, and zero-external-URL HTTP rendering."""

    def _exec(
        self,
        exec_id: str,
        et_time: str,
        symbol: str,
        side: str,
        qty: str,
        price: str,
        *,
        asset_type: str = "EQUITY",
        multiplier: str = "1",
        account: str = "SCHWAB_101",
        comm: str = "0",
        fees: str = "0",
        seq: int = 1,
    ) -> dict:
        return {
            "exec_id": exec_id,
            "account": account,
            "exec_time_utc": et_str_to_utc_iso(et_time),
            "exec_time_et": et_time,
            "trade_date_et": et_time[:10],
            "source_seq": seq,
            "symbol": symbol,
            "underlying": symbol.split()[0],
            "asset_type": asset_type,
            "multiplier": multiplier,
            "side": side,
            "pos_effect": "AUTO",
            "qty": qty,
            "price": price,
            "commission": comm,
            "fees": fees,
            "fees_status": "final",
            "source": "tos_csv",
            "source_key": f"test_reports|{exec_id}",
            "raw_ref": f"test:{exec_id}",
        }

    def test_bucket_boundary_pins(self) -> None:
        # Hold duration boundaries (10 Tradervue buckets + Multi-day)
        self.assertEqual(classify_hold_bucket(0), "< 1:00")
        self.assertEqual(classify_hold_bucket(59), "< 1:00")
        self.assertEqual(classify_hold_bucket(60), "1:00 - 1:59")
        self.assertEqual(classify_hold_bucket(119), "1:00 - 1:59")
        self.assertEqual(classify_hold_bucket(120), "2:00 - 4:59")
        self.assertEqual(classify_hold_bucket(14399), "2:00:00 - 3:59:59")
        self.assertEqual(classify_hold_bucket(14400), "4:00:00 >")
        self.assertEqual(classify_hold_bucket(30, is_multiday=True), "Multi-day")

        # Price tiers (split < $1.00 and $1.00 - $1.99 + Tradervue rungs + $500+)
        self.assertEqual(classify_price_tier(Decimal("0.9999")), "< $1.00")
        self.assertEqual(classify_price_tier(Decimal("1.00")), "$1.00 - $1.99")
        self.assertEqual(classify_price_tier(Decimal("1.9999")), "$1.00 - $1.99")
        self.assertEqual(classify_price_tier(Decimal("2.00")), "$2 - $4.99")
        self.assertEqual(classify_price_tier(Decimal("499.99")), "$200 - $499.99")
        self.assertEqual(classify_price_tier(Decimal("500.00")), "$500+")

        # Volume traded (2x round-trip shares/contracts, non-overlapping)
        self.assertEqual(classify_volume_tier(19), "< 20")
        self.assertEqual(classify_volume_tier(20), "20 - 49")
        self.assertEqual(classify_volume_tier(499), "100 - 499")
        self.assertEqual(classify_volume_tier(500), "500 - 999")
        self.assertEqual(classify_volume_tier(2000), "2,000 - 2,999")
        self.assertEqual(classify_volume_tier(20000), "20,000 >")

        # Fill price span (exact Decimal boundary: 0.29 - 0.19 == 0.10)
        self.assertEqual(classify_fill_price_span(Decimal("0.0999")), "$0.00 - $0.09")
        self.assertEqual(classify_fill_price_span(Decimal("0.29") - Decimal("0.19")), "$0.10 - $0.24")
        self.assertEqual(classify_fill_price_span(Decimal("0.25")), "$0.25 - $0.49")
        self.assertEqual(classify_fill_price_span(Decimal("9.99")), "$5 - $9.99")
        self.assertEqual(classify_fill_price_span(Decimal("10.00")), "$10+")

        # 1h & 30m time buckets
        self.assertEqual(classify_time_bucket_1h("2026-06-03 04:15:00"), "04:00")
        self.assertEqual(classify_time_bucket_30m("2026-06-03 09:29:59"), "09:00")
        self.assertEqual(classify_time_bucket_30m("2026-06-03 09:30:00"), "09:30")
        self.assertEqual(classify_time_bucket_30m("2026-06-03 20:05:00"), "20:00")

    def test_json_serialization_empty_all_wins_all_losses(self) -> None:
        # 1. Empty DB
        s_empty = self.db.get_detailed_stats()
        json.dumps(s_empty, allow_nan=False)
        self.assertEqual(s_empty["metrics"]["total_trades"], 0)
        self.assertIsNone(s_empty["metrics"]["payoff_ratio"])
        self.assertEqual(s_empty["metrics"]["max_drawdown"], 0.0)
        self.assertEqual(s_empty["equity_curve"]["daily"], [])
        self.assertEqual(s_empty["equity_curve"]["by_trade"], [])

        # 2. All-wins DB
        self.db.ingest_executions([
            self._exec("w1e", "2026-06-02 09:35:00", "AAA", "BUY", "100", "10.00", seq=1),
            self._exec("w1x", "2026-06-02 09:36:30", "AAA", "SELL", "100", "11.00", seq=2),
        ])
        self.db.rebuild_trades()
        s_wins = self.db.get_detailed_stats()
        json.dumps(s_wins, allow_nan=False)
        self.assertIsNone(s_wins["metrics"]["payoff_ratio"])
        self.assertTrue(s_wins["metrics"]["profit_factor_infinite"])
        self.assertEqual(s_wins["metrics"]["total_winning_pnl"], 100.0)
        self.assertEqual(s_wins["metrics"]["total_losing_pnl"], 0.0)
        self.assertEqual(s_wins["metrics"]["max_drawdown"], 0.0)

        # 3. All-losses DB (fresh sandboxed DB)
        db_l = JournalDB(str(self.tmp_path / "all_losses.db"))
        db_l.init_schema()
        db_l.ingest_executions([
            self._exec("l1e", "2026-06-02 10:00:00", "BBB", "BUY", "100", "10.00", seq=1),
            self._exec("l1x", "2026-06-02 10:01:00", "BBB", "SELL", "100", "8.50", seq=2),
        ])
        db_l.rebuild_trades()
        s_loss = db_l.get_detailed_stats()
        json.dumps(s_loss, allow_nan=False)
        self.assertIsNone(s_loss["metrics"]["payoff_ratio"])
        self.assertEqual(s_loss["metrics"]["profit_factor"], 0.0)
        self.assertEqual(s_loss["metrics"]["total_winning_pnl"], 0.0)
        self.assertEqual(s_loss["metrics"]["total_losing_pnl"], -150.0)
        self.assertEqual(s_loss["metrics"]["max_drawdown"], -150.0)

    def test_reconciliation_breakdowns_equity_curve_and_synthetic_future(self) -> None:
        execs = [
            # Trade 1 (premarket 04:30, 1,000-share equity round trip -> 2,000 rt_vol -> '2,000 - 2,999', +$200)
            self._exec("t1e", "2026-06-01 04:30:00", "AAPL", "BUY", "1000", "1.50", seq=1),
            self._exec("t1x", "2026-06-01 04:30:59", "AAPL", "SELL", "1000", "1.70", seq=2),
            # Trade 2 (scaled fill prices: 5.00, 5.20, 5.60 -> span $0.60 -> '$0.50 - $0.99'; +$50)
            self._exec("t2e1", "2026-06-01 09:35:00", "NVDA", "BUY", "100", "5.00", seq=1),
            self._exec("t2e2", "2026-06-01 09:36:00", "NVDA", "BUY", "100", "5.20", seq=2),
            self._exec("t2x1", "2026-06-01 09:37:00", "NVDA", "SELL", "100", "5.60", seq=3),
            self._exec("t2x2", "2026-06-01 09:38:00", "NVDA", "SELL", "100", "5.10", seq=4),
            # Trade 3 & 4 (same-second exits on 2026-06-02; short loss -$300 + option win +$150)
            self._exec("t3e", "2026-06-02 10:00:00", "TSLA", "SELL", "100", "10.00", seq=1),
            self._exec("t3x", "2026-06-02 10:05:00", "TSLA", "BUY", "100", "13.00", seq=2),
            self._exec("t4e", "2026-06-02 10:02:00", "SPY 260605C500", "BUY", "3", "1.00", asset_type="OPTION", multiplier="100", seq=1),
            self._exec("t4x", "2026-06-02 10:05:00", "SPY 260605C500", "SELL", "3", "1.50", asset_type="OPTION", multiplier="100", seq=2),
            # Trade 5 (after-hours entry 19:45, multi-day hold closing next day, +$20 small win for scratch test)
            self._exec("t5e", "2026-06-02 19:45:00", "AMD", "BUY", "20", "0.80", seq=1),
            self._exec("t5x", "2026-06-03 09:35:00", "AMD", "SELL", "20", "1.80", seq=2),
        ]
        self.db.ingest_executions(execs)
        self.db.rebuild_trades()

        # Insert a synthetic closed FUTURE row directly into `trades` to ensure dynamic asset_type reconciliation
        conn = self.db._connect()
        try:
            conn.execute(
                """
                INSERT INTO trades (
                    trade_id, account, symbol, underlying, asset_type, multiplier, status, side,
                    entry_time_utc, exit_time_utc, entry_time_et, exit_time_et,
                    entry_date_et, trade_date_et, hold_seconds, total_shares, open_shares,
                    avg_entry, avg_exit, gross_pnl, commissions, fees, net_pnl, fees_status,
                    is_scratch, mae, mfe, entry_bucket_et, tags_json, notes
                ) VALUES (
                    'syn_future_1', 'SCHWAB_101', '/MES', '/MES', 'FUTURE', 5.0, 'CLOSED', 'Long',
                    ?, ?, '2026-06-03 11:00:00', '2026-06-03 11:10:00',
                    '2026-06-03', '2026-06-03', 600, 1.0, 0.0,
                    5500.0, 5502.0, 10.0, 0.0, 0.0, 10.0, 'final',
                    0, NULL, NULL, '10:30–11:30', '[]', ''
                )
                """,
                (et_str_to_utc_iso("2026-06-03 11:00:00"), et_str_to_utc_iso("2026-06-03 11:10:00")),
            )
        finally:
            conn.close()

        st = self.db.get_detailed_stats()
        json.dumps(st, allow_nan=False)
        m = st["metrics"]
        bds = st["breakdowns"]
        eq = st["equity_curve"]

        self.assertEqual(m["total_trades"], 6)
        self.assertEqual(m["non_equity_trades"], 2)  # 1 OPTION + 1 FUTURE
        self.assertEqual(eq["basis"], "trade_close")
        self.assertEqual(eq["daily"][-1]["cum_pnl"], m["total_pnl"])
        self.assertEqual(eq["by_trade"][-1]["cum_pnl"], m["total_pnl"])
        self.assertGreaterEqual(abs(m["max_drawdown"]), abs(m["max_drawdown_daily"]))

        # Deterministic ordering on same-second exits (2026-06-02 10:05:00)
        st_repeat = self.db.get_detailed_stats()
        self.assertEqual(eq["by_trade"], st_repeat["equity_curve"]["by_trade"])
        self.assertEqual(m["max_drawdown"], st_repeat["metrics"]["max_drawdown"])

        # Every breakdown must sum to total_trades and total_pnl
        for key, rows in bds.items():
            self.assertEqual(sum(r["trades"] for r in rows), m["total_trades"], f"trades mismatch in {key}")
            self.assertAlmostEqual(sum(r["pnl"] for r in rows), m["total_pnl"], places=2, msg=f"pnl mismatch in {key}")

        # Verify specific buckets
        vol_map = {r["label"]: r for r in bds["volume_tiers"]}
        self.assertEqual(vol_map["2,000 - 2,999"]["trades"], 1)  # 1,000-share AAPL round trip -> 2,000
        hold_map = {r["label"]: r for r in bds["hold_duration"]}
        self.assertEqual(hold_map["< 1:00"]["trades"], 1)       # 59s AAPL
        self.assertEqual(hold_map["Multi-day"]["trades"], 1)    # AMD overnight
        span_map = {r["label"]: r for r in bds["fill_price_span"]}
        self.assertGreaterEqual(span_map["$0.50 - $0.99"]["trades"], 1)  # NVDA 5.60 - 5.00 = 0.60
        asset_labels = [r["label"] for r in bds["asset_type"]]
        self.assertIn("Future", asset_labels)

        # Contiguous RTH-extended 1h (04:00..19:00) and 30m (04:30..19:30)
        h1_labels = [r["label"] for r in bds["time_of_day_1h"]]
        self.assertEqual(h1_labels[0], "04:00")
        self.assertEqual(h1_labels[-1], "19:00")
        self.assertEqual(len(h1_labels), 16)
        m30_labels = [r["label"] for r in bds["time_of_day_30m"]]
        self.assertEqual(m30_labels[0], "04:30")
        self.assertEqual(m30_labels[-1], "19:30")

        # Scratch threshold > 0 must partition win/loss/scratch sums with zero double-counting
        st_sc = self.db.get_detailed_stats(scratch_threshold=25.0)
        ms = st_sc["metrics"]
        self.assertGreater(ms["scratch_trades"], 0)
        self.assertAlmostEqual(
            ms["total_winning_pnl"] + ms["total_losing_pnl"] + ms["total_scratch_pnl"],
            ms["total_pnl"],
            places=2,
        )

    def test_multiday_partial_exit_produces_exact_lot_basis_diff(self) -> None:
        # Buy 200 on May 29 @ $10, sell 100 on May 29 @ $11 (+$100 in May), sell 100 on Jun 2 @ $12 (+$200 in June)
        self.db.ingest_executions([
            self._exec("md1", "2026-05-29 10:00:00", "MSFT", "BUY", "200", "10.00", seq=1),
            self._exec("md2", "2026-05-29 14:00:00", "MSFT", "SELL", "100", "11.00", seq=2),
            self._exec("md3", "2026-06-02 10:00:00", "MSFT", "SELL", "100", "12.00", seq=3),
        ])
        self.db.rebuild_trades()

        st_jun = self.db.get_detailed_stats(date_from="2026-06-01", date_to="2026-06-30")
        json.dumps(st_jun, allow_nan=False)
        self.assertAlmostEqual(st_jun["metrics"]["total_pnl"], 300.0, places=2)
        self.assertAlmostEqual(st_jun["equity_curve"]["daily"][-1]["cum_pnl"], 300.0, places=2)
        self.assertAlmostEqual(st_jun["equity_curve"]["lot_basis_diff"], -100.0, places=2)

    def test_trade_curve_decimation_over_2000_preserves_extrema_and_order(self) -> None:
        pts = []
        cum = 0.0
        peak = 0.0
        for i in range(1, 2501):
            if i == 500:
                delta = 5000.0   # Global peak
            elif i == 501:
                delta = -2000.0  # Worst drawdown (-2000) while cum is still +3000 > 0!
            elif i == 1500:
                delta = -4500.0  # Global minimum cum_pnl
            else:
                delta = 1.0 if i % 2 == 0 else -0.5
            cum = round(cum + delta, 2)
            if cum > peak:
                peak = cum
            dd = round(cum - peak, 2)
            pts.append({"idx": i, "date": "2026-06-01", "time": "10:00:00", "symbol": "SPY", "pnl": delta, "cum_pnl": cum, "drawdown": dd})

        dec = _decimate_trade_curve(pts, max_points=800)
        self.assertLessEqual(len(dec), 800)
        self.assertEqual(dec[0]["idx"], 1)
        self.assertEqual(dec[-1]["idx"], 2500)
        idxs = [p["idx"] for p in dec]
        self.assertEqual(idxs, sorted(set(idxs)))
        self.assertEqual(max(p["cum_pnl"] for p in dec), max(p["cum_pnl"] for p in pts))
        self.assertEqual(min(p["cum_pnl"] for p in dec), min(p["cum_pnl"] for p in pts))
        self.assertEqual(min(p["drawdown"] for p in dec), min(p["drawdown"] for p in pts))

    def test_http_stats_endpoint_and_zero_external_urls_on_root(self) -> None:
        self.db.ingest_executions([
            self._exec("h1e", "2026-06-03 09:35:00", "AAPL", "BUY", "100", "10.00", seq=1),
            self._exec("h1x", "2026-06-03 09:37:00", "AAPL", "SELL", "100", "11.50", seq=2),
            self._exec("h2e", "2026-06-04 10:15:00", "TSLA", "SELL", "50", "20.00", seq=1),
            self._exec("h2x", "2026-06-04 10:20:00", "TSLA", "BUY", "50", "21.00", seq=2),
        ])
        self.db.rebuild_trades()

        server, ctx = create_journal_server(
            port=0,
            db_path=self.db_path,
            log_path="",
            config_path=str(self.tmp_path / "enforcer_config.json"),
            token_path=str(self.tmp_path / "schwab_token.json"),
            journal_config_path=str(self.tmp_path / "pnl_journal_config.json"),
            journal_token_path=str(self.tmp_path / "pnl_journal_schwab_token.json"),
        )
        port = server.server_address[1]
        base = f"http://127.0.0.1:{port}"
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(f"{base}/", timeout=3.0) as r_html:
                html = r_html.read().decode("utf-8")
            self.assertEqual(re.findall(r"https?://[^\s\"'<>]+", html), [])
            for dom_id in ("heroEquityCard", "heroEquityChartHost", "reportTabBar", "reportChartsHost", "eqModeDateBtn", "eqModeTradeBtn"):
                self.assertIn(f'id="{dom_id}"', html)

            hdrs = {"X-Journal-Token": ctx.csrf_token}
            with opener.open(urllib.request.Request(f"{base}/api/stats", headers=hdrs), timeout=3.0) as r_all:
                doc_all = json.loads(r_all.read().decode("utf-8"))
            self.assertTrue(doc_all["ok"])
            self.assertEqual(len(doc_all["equity_curve"]["daily"]), 2)
            self.assertAlmostEqual(doc_all["equity_curve"]["daily"][-1]["cum_pnl"], 100.0, places=2)
            self.assertIn("month_of_year", doc_all["breakdowns"])
            self.assertIn("time_of_day_1h", doc_all["breakdowns"])
            self.assertIn("fill_price_span", doc_all["breakdowns"])
            self.assertIn("side", doc_all["breakdowns"])
            self.assertIn("asset_type", doc_all["breakdowns"])

            # Filter by symbol updates cumulative curve cleanly
            with opener.open(urllib.request.Request(f"{base}/api/stats?symbol=AAPL", headers=hdrs), timeout=3.0) as r_sym:
                doc_sym = json.loads(r_sym.read().decode("utf-8"))
            self.assertEqual(len(doc_sym["equity_curve"]["daily"]), 1)
            self.assertAlmostEqual(doc_sym["equity_curve"]["daily"][0]["cum_pnl"], 150.0, places=2)
        finally:
            server.shutdown()
            server.server_close()


class TestWebullAccessTokenAndAuthDiagnostics(SandboxedJournalTestCase):
    """Verifies read-only Webull SDK `~/conf/token.txt` support, unsigned `x-access-token`
    signing exclusion, App-Key standalone isolation, paced 1x rotated/stale token retry,
    key-level INVALID_TOKEN early abort, safe 401 diagnostics, path allowlist, and 1-day 417 window guard."""

    def _write_cfg(self, path: pathlib.Path, app_key: str, app_secret: str, accounts: list) -> None:
        doc = {
            "brokers": {
                "WEBULL": {
                    "app_key": app_key,
                    "app_secret": app_secret,
                    "selected_account_id": accounts[0]["id"] if accounts else "",
                    "cached_accounts": accounts,
                }
            }
        }
        path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

    def test_token_parser_unsigned_header_redaction_and_guards(self) -> None:
        # 1. Parsing: raw single-line, BOM + multi-line, base64 with '=' padding, JSON, anchored KV, JWT > 512 chars
        tok_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        self.assertEqual(_parse_webull_token_text(f"  {tok_hex}\n"), tok_hex)
        self.assertEqual(_parse_webull_token_text(f"\ufeff{tok_hex}\n2026-12-23T00:00:00Z\nNORMAL\n"), tok_hex)
        tok_b64 = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/" + "=="
        self.assertEqual(_parse_webull_token_text(tok_b64), tok_b64)
        tok_b64_alnum_2 = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=="
        tok_b64_alnum_1 = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eX="
        self.assertEqual(_parse_webull_token_text(tok_b64_alnum_2 + "\n2026-12-23T00:00:00Z\n"), tok_b64_alnum_2)
        self.assertEqual(_parse_webull_token_text(tok_b64_alnum_1 + "\n"), tok_b64_alnum_1)
        self.assertEqual(_parse_webull_token_text(json.dumps({"token": tok_hex})), tok_hex)
        self.assertEqual(_parse_webull_token_text(json.dumps({"data": {"access_token": tok_hex}})), tok_hex)
        self.assertEqual(_parse_webull_token_text(json.dumps({"us.k1": {"token": tok_hex}}), app_key="us.k1"), tok_hex)
        self.assertEqual(_parse_webull_token_text(f"x-access-token: {tok_hex}\n"), tok_hex)
        jwt_tok = "eyJhbGciOiJIUzI1NiJ9." + ("A" * 600) + ".sig_val-123"
        self.assertEqual(_parse_webull_token_text(jwt_tok), jwt_tok)

        # Reject invalid/injection/corrupt/KV-metadata formats (never fall back to key=value lines)
        self.assertEqual(_parse_webull_token_text("short"), "")
        self.assertEqual(_parse_webull_token_text('bad"quote,token123456'), "")
        self.assertEqual(_parse_webull_token_text("has space inside token value"), "")
        self.assertEqual(_parse_webull_token_text("{corrupt json"), "")
        self.assertEqual(_parse_webull_token_text("access_token=short\n"), "")
        self.assertEqual(_parse_webull_token_text("expires_date=2026-12-23\nstatus=EXPIRED\n"), "")
        self.assertEqual(_parse_webull_token_text("token: short\n" + tok_hex + "\n"), "")

        # Flat JSON with explicit app_key rejects mismatching app_key
        flat_json = json.dumps({"app_key": "us.KEY_A", "token": tok_hex})
        self.assertEqual(_parse_webull_token_text(flat_json, app_key="us.KEY_A"), tok_hex)
        self.assertEqual(_parse_webull_token_text(flat_json, app_key="us.KEY_B"), "")
        data_json = json.dumps({"data": {"appKey": "us.KEY_A", "accessToken": tok_hex}})
        self.assertEqual(_parse_webull_token_text(data_json, app_key="us.KEY_A"), tok_hex)
        self.assertEqual(_parse_webull_token_text(data_json, app_key="us.KEY_B"), "")

        # 2. Unsigned header invariant: signature must match byte-for-byte with or without access_token
        h_no = build_webull_signed_headers(
            "/trading/orders/historical-orders/list",
            {"account_id": "ACCT1", "start_date": "2026-12-01", "end_date": "2026-12-07"},
            "us.key1",
            "sec1",
            api_version="v2",
            timestamp_iso="2026-12-07T15:30:00Z",
            nonce="11111111-2222-3333-4444-555555555555",
        )
        h_yes = build_webull_signed_headers(
            "/trading/orders/historical-orders/list",
            {"account_id": "ACCT1", "start_date": "2026-12-01", "end_date": "2026-12-07"},
            "us.key1",
            "sec1",
            api_version="v2",
            timestamp_iso="2026-12-07T15:30:00Z",
            nonce="11111111-2222-3333-4444-555555555555",
            access_token=tok_hex,
        )
        self.assertEqual(h_no["x-signature"], h_yes["x-signature"])
        self.assertNotIn("x-access-token", h_no)
        self.assertEqual(h_yes["x-access-token"], tok_hex)

        # 3. Redaction covers hyphenated x-access-token, access-token, and camelCase accessToken
        red = _redact_sensitive(f"x-access-token: {tok_b64} access-token={tok_b64} accessToken={tok_b64}")
        self.assertNotIn(tok_b64, red)

        # Error info extractor drops secret/32-hex error_code and preserves [REDACTED] brackets in message
        ec_sec, msg_sec = _extract_webull_error_info(
            {"error_code": tok_hex, "message": f"bad key us.SECRETKEY123 token={tok_b64}"},
            extra_secrets=["us.SECRETKEY123", tok_b64],
        )
        self.assertEqual(ec_sec, "")
        self.assertIn("[REDACTED]", msg_sec)
        self.assertNotIn("us.SECRETKEY123", msg_sec)
        self.assertNotIn(tok_b64, msg_sec)

        # 4. Hard write/delete guard protects ~/conf/token.txt, ~/.pnl_enforcer/conf/token.txt, and WEBULL_OPENAPI_TOKEN_DIR/token.txt
        tok_file = self.tmp_path / "conf" / "token.txt"
        tok_file.parent.mkdir(parents=True, exist_ok=True)
        tok_file.write_text(tok_hex + "\n", encoding="utf-8")
        with self.assertRaises(PermissionError):
            _assert_never_enforcer_path(str(tok_file))
        pnl_tok_file = self.tmp_path / ".pnl_enforcer" / "conf" / "token.txt"
        with self.assertRaises(PermissionError):
            _assert_never_enforcer_path(str(pnl_tok_file))

        env_dir = self.tmp_path / "custom_wb_tok"
        env_dir.mkdir(parents=True, exist_ok=True)
        os.environ["WEBULL_OPENAPI_TOKEN_DIR"] = str(env_dir)
        with self.assertRaises(PermissionError):
            _assert_never_enforcer_path(str(env_dir / "token.txt"))

        # Oversized token file (> 8 KB) reports bad_format cleanly
        big_file = env_dir / "token.txt"
        big_file.write_bytes(b"a" * 9000)
        r_big = _read_webull_token_readonly(_resolve_webull_token_candidates(), app_key="us.key1")
        self.assertEqual(r_big["state"], "bad_format")
        self.assertEqual(r_big["display"], "WEBULL_OPENAPI_TOKEN_DIR/token.txt")

        # Relative and Windows UNC WEBULL_OPENAPI_TOKEN_DIR values are ignored cleanly
        for bad_dir in ("relative_dir", r"\\evil-smb-host\share\wb", "//evil-smb-host/share/wb"):
            os.environ["WEBULL_OPENAPI_TOKEN_DIR"] = bad_dir
            cands = _resolve_webull_token_candidates()
            self.assertEqual([c[1] for c in cands], ["~/.pnl_enforcer/conf/token.txt", "~/conf/token.txt"])
        os.environ.pop("WEBULL_OPENAPI_TOKEN_DIR", None)

        # Short read-only reader retries once on transient PermissionError during os.open()
        real_open = os.open
        open_calls = {"n": 0}

        def flaky_open(p, flags, *a, **kw):
            open_calls["n"] += 1
            if open_calls["n"] == 1:
                raise PermissionError("simulated WinError 32 sharing violation")
            return real_open(p, flags, *a, **kw)

        with mock.patch("broker_sync.os.open", side_effect=flaky_open), mock.patch("broker_sync.time.sleep"):
            st_r, raw_r = _read_file_bytes_short_readonly(str(tok_file))
        self.assertEqual(st_r, "ok")
        self.assertEqual(raw_r, tok_file.read_bytes())
        self.assertEqual(open_calls["n"], 2)

        # Short read-only reader rejects parent directory junction/symlink reparse point
        fake_parent_st = mock.Mock(
            st_mode=stat.S_IFDIR | 0o755,
            st_file_attributes=getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400),
            st_reparse_tag=getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003),
        )
        with mock.patch("broker_sync.os.lstat", return_value=fake_parent_st):
            st_j, raw_j = _read_file_bytes_short_readonly(str(tok_file))
        self.assertEqual(st_j, "unreadable")
        self.assertIsNone(raw_j)

        # 5. Path allowlist refuses auth/token-minting endpoints
        wb = WebullSyncAdapter(config_path=str(self.tmp_path / "enforcer_config.json"))
        with self.assertRaises(ValueError):
            wb._http_get_signed("/auth/tokens/create", {}, "us.key1", "sec1")
        with self.assertRaises(ValueError):
            wb._http_get_signed("/openapi/auth/tokens/create", {}, "us.key1", "sec1")

    def test_enforcer_readonly_token_attached_and_file_untouched(self) -> None:
        cfg_file = self.tmp_path / "enforcer_config.json"
        self._write_cfg(cfg_file, "us.testkey123", "testsecret123", [{"id": "WB_A1", "label": "Webull Margin"}])

        tok_val = "f0e1d2c3b4a5968778695a4b3c2d1e0f"
        tok_file = self.tmp_path / "conf" / "token.txt"
        tok_file.parent.mkdir(parents=True, exist_ok=True)
        orig_bytes = (tok_val + "\n2026-12-23T00:00:00Z\nNORMAL\n").encode("utf-8")
        tok_file.write_bytes(orig_bytes)
        orig_mtime_ns = tok_file.stat().st_mtime_ns

        seen_tokens = []

        def fake_get(uri, params, headers):
            seen_tokens.append(headers.get("x-access-token"))
            if headers.get("x-access-token") != tok_val:
                return 401, {"error_code": "INVALID_TOKEN", "message": "Header x-access-token is missing or invalid."}
            return 200, {"data": []}

        adapter = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=fake_get,
            enforcer_running_fn=lambda: True,
            sleep_fn=lambda _s: None,
            standalone_mode=False,
        )
        res = adapter.sync_recent(self.db, lookback_days=7)
        self.assertTrue(res["ok"])
        self.assertEqual(seen_tokens, [tok_val])
        self.assertEqual(tok_file.read_bytes(), orig_bytes)
        self.assertEqual(tok_file.stat().st_mtime_ns, orig_mtime_ns)

    def test_rotated_token_retry_stale_fallback_and_early_abort(self) -> None:
        cfg_file = self.tmp_path / "enforcer_config.json"
        self._write_cfg(
            cfg_file,
            "us.testkey123",
            "testsecret123",
            [{"id": "WB_A1", "label": "Webull A1"}, {"id": "WB_A2", "label": "Webull A2"}],
        )
        tok_file = self.tmp_path / "conf" / "token.txt"
        tok_file.parent.mkdir(parents=True, exist_ok=True)

        # Case A: Enforcer rotates token.txt between initial 401 and re-read -> retry succeeds with rotated token!
        old_tok = "11111111222222223333333344444444"
        new_tok = "aaaaaaaa99999999bbbbbbbb88888888"
        tok_file.write_text(old_tok + "\n", encoding="utf-8")
        sleeps_a = []
        calls_a = []

        def fake_rot(uri, params, headers):
            t_sent = headers.get("x-access-token")
            calls_a.append((params.get("account_id"), t_sent))
            if t_sent == old_tok:
                tok_file.write_text(new_tok + "\n", encoding="utf-8")
                return 401, {"error_code": "INVALID_TOKEN", "message": "Header x-access-token is missing or invalid."}
            if t_sent == new_tok:
                return 200, {"data": []}
            return 401, {"error_code": "INVALID_TOKEN", "message": "missing"}

        ad_a = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=fake_rot,
            enforcer_running_fn=lambda: True,
            sleep_fn=lambda s: sleeps_a.append(s),
        )
        res_a = ad_a.sync_recent(self.db, lookback_days=7)
        self.assertTrue(res_a["ok"])
        self.assertEqual(calls_a, [("WB_A1", old_tok), ("WB_A1", new_tok), ("WB_A2", new_tok)])
        self.assertGreaterEqual(len(sleeps_a), 2)

        # Case B: Non-2FA key with stale token.txt -> 1x retry without token succeeds & latches warning!
        tok_file.write_text(old_tok + "\n", encoding="utf-8")
        calls_b = []

        def fake_stale(uri, params, headers):
            t_sent = headers.get("x-access-token")
            calls_b.append((params.get("account_id"), t_sent))
            if t_sent is not None:
                return 401, {"error_code": "INVALID_TOKEN", "message": "Header x-access-token is missing or invalid."}
            return 200, {"data": []}

        ad_b = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=fake_stale,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        res_b = ad_b.sync_recent(self.db, lookback_days=7)
        self.assertTrue(res_b["ok"])
        self.assertEqual(calls_b, [("WB_A1", old_tok), ("WB_A1", None), ("WB_A2", None)])
        self.assertIn("Ignored stale Webull SDK token cache.", res_b["warnings"])

        # Case C: True 2FA key with rejected token -> retries once without token, then ABORTS immediately (WB_A2 never called!)
        calls_c = []

        def fake_dead_2fa(uri, params, headers):
            calls_c.append((params.get("account_id"), headers.get("x-access-token")))
            return 401, {"error_code": "INVALID_TOKEN", "message": "Header x-access-token is missing or invalid."}

        ad_c = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=fake_dead_2fa,
            enforcer_running_fn=lambda: True,
            sleep_fn=lambda _s: None,
        )
        res_c = ad_c.sync_recent(self.db, lookback_days=7)
        self.assertFalse(res_c["ok"])
        self.assertEqual(res_c["status"], "auth_failed")
        self.assertEqual(calls_c, [("WB_A1", old_tok), ("WB_A1", None)])  # WB_A2 skipped!
        self.assertIn("INVALID_TOKEN", res_c["message"])
        self.assertIn("~/conf/token.txt", res_c["message"])
        self.assertNotIn("signature", res_c["message"].lower())

        # Case D: Discovery 401 maps to status='auth_failed' (not 'http_401')
        cfg_no_accts = self.tmp_path / "enforcer_no_accts.json"
        self._write_cfg(cfg_no_accts, "us.testkey123", "testsecret123", [])
        ad_d = WebullSyncAdapter(
            config_path=str(cfg_no_accts),
            http_get_fn=fake_dead_2fa,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        res_d = ad_d.sync_recent(self.db, lookback_days=7)
        self.assertFalse(res_d["ok"])
        self.assertEqual(res_d["status"], "auth_failed")

    def test_standalone_app_key_isolation_and_error_formatting(self) -> None:
        e_cfg = self.tmp_path / "enforcer_config.json"
        j_cfg = self.tmp_path / "pnl_journal_config.json"
        self._write_cfg(e_cfg, "us.ENFORCER_KEY_AAA", "sec_e", [{"id": "WB_E1", "label": "Enforcer"}])
        self._write_cfg(j_cfg, "us.STANDALONE_KEY_BBB", "sec_j", [{"id": "WB_J1", "label": "Standalone"}])

        tok_file = self.tmp_path / "conf" / "token.txt"
        tok_file.parent.mkdir(parents=True, exist_ok=True)
        tok_file.write_text("abcdef0123456789abcdef0123456789\n", encoding="utf-8")

        seen_hdrs = []

        def capture_get(uri, params, headers):
            seen_hdrs.append(dict(headers))
            return 401, {"error_code": "INVALID_TOKEN", "message": "Header x-access-token is missing or invalid."}

        # Different App Key in standalone -> MUST NOT attach Enforcer's token.txt
        ad_diff = WebullSyncAdapter(
            config_path=str(j_cfg),
            http_get_fn=capture_get,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
            standalone_mode=True,
            enforcer_config_path=str(e_cfg),
        )
        res_diff = ad_diff.sync_recent(self.db, lookback_days=7)
        self.assertFalse(res_diff["ok"])
        self.assertNotIn("x-access-token", seen_hdrs[0])
        self.assertIn("Import CSV / Folder", res_diff["message"])
        self.assertIn("PnL Enforcer or the Webull OpenAPI SDK", res_diff["message"])

        # Same check in discover_accounts()
        seen_hdrs.clear()
        ok_d, _, msg_d, code_d = ad_diff.discover_accounts("us.STANDALONE_KEY_BBB", "sec_j")
        self.assertFalse(ok_d)
        self.assertEqual(code_d, 401)
        self.assertNotIn("x-access-token", seen_hdrs[0])
        self.assertIn("Import CSV / Folder", msg_d)

        # Matching App Key in standalone -> allowed to reuse ~/conf/token.txt read-only
        seen_hdrs.clear()
        ad_diff.discover_accounts("us.ENFORCER_KEY_AAA", "sec_e")
        self.assertEqual(seen_hdrs[0].get("x-access-token"), "abcdef0123456789abcdef0123456789")

        # Standalone bad_format and unreadable messages distinguish parse/read failures from missing cache
        bf_msg = _format_webull_auth_error(
            401,
            {"error_code": "INVALID_TOKEN", "message": "Header x-access-token is missing or invalid."},
            standalone_mode=True,
            token_info={"state": "bad_format", "display": "~/conf/token.txt"},
        )
        self.assertIn("could not be parsed", bf_msg)
        self.assertIn("Import CSV / Folder", bf_msg)

        un_msg = _format_webull_auth_error(
            401,
            {"error_code": "INVALID_TOKEN", "message": "Header x-access-token is missing or invalid."},
            standalone_mode=True,
            token_info={"state": "unreadable", "display": "~/conf/token.txt"},
        )
        self.assertIn("was unreadable", un_msg)
        self.assertIn("Import CSV / Folder", un_msg)

        # Malformed non-dict `brokers` in enforcer_config.json never crashes standalone token reuse check
        bad_e_cfg = self.tmp_path / "bad_enforcer_config.json"
        bad_e_cfg.write_text(json.dumps({"brokers": ["WEBULL"]}), encoding="utf-8")
        self.assertTrue(_standalone_can_reuse_webull_sdk_token("us.STANDALONE_KEY_BBB", str(bad_e_cfg)))

        # Clock skew error message does not blame signature
        clk_msg = _format_webull_auth_error(
            401,
            {"error_code": "CLOCK_SKEW_EXCEEDED", "message": "x-timestamp drifted"},
            standalone_mode=False,
            token_info={"state": "missing", "display": "~/conf/token.txt"},
        )
        self.assertIn("system clock", clk_msg.lower())
        self.assertNotIn("signature", clk_msg.lower())

    def test_one_day_and_evening_tail_window_never_sends_equal_start_end_date(self) -> None:
        cfg_file = self.tmp_path / "enforcer_config.json"
        self._write_cfg(cfg_file, "us.testkey123", "testsecret123", [{"id": "WB_A1", "label": "Webull A1"}])
        seen_windows = []

        def fake_get(uri, params, headers):
            seen_windows.append((params.get("start_date"), params.get("end_date")))
            return 200, {"data": []}

        adapter = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=fake_get,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )

        # 1. lookback_days=1 uses omitted-date Window 0 on v2 (never sending start_date == end_date)
        seen_windows.clear()
        res1 = adapter.sync_recent(self.db, lookback_days=1)
        self.assertTrue(res1["ok"])
        self.assertEqual(seen_windows, [(None, None)])
        self.assertEqual(res1["sync_stats"]["w0_mode"], "omitted_dates")

        # 2. Evening rollover: today_et=2026-12-08, utc=2026-12-09
        #    (a) Routine lookback_days=7 -> 8-day UTC span stays 1 single window (omitted-date Window 0 on v2)
        #    (b) lookback_days=14 -> 3 newest-first slices: Window 0 omitted + 6d older slices (+2d UTC pad, span <= 7d)
        #    (c) lookback_days=30 -> 5 logical slices (Window 1 skipped via settled frontier from res14), all older s_d < e_d & <= 7d
        fake_now_utc = dt.datetime(2026, 12, 9, 1, 15, 0, tzinfo=dt.timezone.utc)
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-08"):
            with mock.patch("broker_sync.dt.datetime") as m_dt:
                m_dt.now.return_value = fake_now_utc
                m_dt.strptime = dt.datetime.strptime

                seen_windows.clear()
                res7 = adapter.sync_recent(self.db, lookback_days=7)
                self.assertTrue(res7["ok"])
                self.assertEqual(seen_windows, [(None, None)])

                seen_windows.clear()
                res14 = adapter.sync_recent(self.db, lookback_days=14)
                self.assertTrue(res14["ok"])
                self.assertEqual(len(seen_windows), 3)
                self.assertEqual(seen_windows[0], (None, None))
                # Newest-first order + 1-day oldest tail padded so start_date < end_date and span <= 7d
                self.assertGreater(seen_windows[1][1], seen_windows[-1][1])
                for s_d, e_d in seen_windows[1:]:
                    self.assertIsNotNone(s_d)
                    self.assertIsNotNone(e_d)
                    self.assertLess(s_d, e_d, f"Tail window must never send start_date == end_date ({s_d}, {e_d})")
                    span_d = (dt.date.fromisoformat(e_d) - dt.date.fromisoformat(s_d)).days
                    self.assertTrue(1 <= span_d <= 7, f"Unexpected v2 window span {span_d}d for ({s_d}, {e_d})")

                seen_windows.clear()
                res30 = adapter.sync_recent(self.db, lookback_days=30)
                self.assertTrue(res30["ok"])
                self.assertEqual(res30["sync_stats"]["windows_count"], 5)
                self.assertEqual(res30["sync_stats"]["resumed_skipped_windows"], 1)
                self.assertEqual(len(seen_windows), 4)
                self.assertEqual(seen_windows[0], (None, None))
                for s_d, e_d in seen_windows[1:]:
                    self.assertIsNotNone(s_d)
                    self.assertIsNotNone(e_d)
                    self.assertLess(s_d, e_d, f"Window must never send start_date == end_date ({s_d}, {e_d})")
                    span_d = (dt.date.fromisoformat(e_d) - dt.date.fromisoformat(s_d)).days
                    self.assertTrue(1 <= span_d <= 7, f"Unexpected v2 window span {span_d}d for ({s_d}, {e_d})")

    def test_tokenless_retry_error_preservation_and_multi_account_partial_success(self) -> None:
        cfg_file = self.tmp_path / "enforcer_config.json"
        self._write_cfg(
            cfg_file,
            "us.testkey123",
            "testsecret123",
            [
                {"id": "WB_A1", "label": "Webull A1"},
                {"id": "WB_A2", "label": "Webull A2"},
                {"id": "WB_A3", "label": "Webull A3"},
            ],
        )
        tok_val = "11111111222222223333333344444444"
        tok_file = self.tmp_path / "conf" / "token.txt"
        tok_file.parent.mkdir(parents=True, exist_ok=True)
        tok_file.write_text(tok_val + "\n", encoding="utf-8")

        # 1. Call 2 returning 401 with None/empty body MUST NOT latch stale_ignored or clobber 401 INVALID_TOKEN
        calls_401_none = []

        def fake_401_none(uri, params, headers):
            t_sent = headers.get("x-access-token")
            calls_401_none.append((params.get("account_id"), t_sent))
            if t_sent is not None:
                return 401, {"error_code": "INVALID_TOKEN", "message": "Header x-access-token is missing or invalid."}
            return 401, None

        ad_1 = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=fake_401_none,
            enforcer_running_fn=lambda: True,
            sleep_fn=lambda _s: None,
        )
        res_1 = ad_1.sync_recent(self.db, lookback_days=7)
        self.assertFalse(res_1["ok"])
        self.assertEqual(res_1["status"], "auth_failed")
        self.assertEqual(calls_401_none, [("WB_A1", tok_val), ("WB_A1", None)])  # WB_A2 & WB_A3 aborted!
        self.assertIn("INVALID_TOKEN", res_1["message"])
        self.assertNotIn("signature", res_1["message"].lower())
        self.assertNotIn("Ignored stale Webull SDK token cache.", res_1.get("warnings") or [])

        # 2. Call 2 returning 429 or 500 MUST NOT latch stale_ignored or emit stale-cache warning
        for transient_code in (429, 500):
            calls_tr = []

            def fake_transient(uri, params, headers, _code=transient_code):
                t_sent = headers.get("x-access-token")
                calls_tr.append((params.get("account_id"), t_sent))
                if t_sent is not None and len(calls_tr) == 1:
                    return 401, {"error_code": "INVALID_TOKEN", "message": "Header x-access-token is missing or invalid."}
                if t_sent is None:
                    return _code, {"message": "transient error"}
                return 200, {"data": []}

            ad_tr = WebullSyncAdapter(
                config_path=str(cfg_file),
                http_get_fn=fake_transient,
                enforcer_running_fn=lambda: True,
                sleep_fn=lambda _s: None,
            )
            res_tr = ad_tr.sync_recent(self.db, lookback_days=7)
            self.assertNotIn("Ignored stale Webull SDK token cache.", res_tr.get("warnings") or [])

        # 3. Multi-account partial success: WB_A1 succeeds (fill persisted), WB_A2 hits 401 INVALID_TOKEN ->
        #    preserves WB_A1 fill, aborts WB_A3 early, returns status="partial_synced" with INVALID_TOKEN warning.
        calls_partial = []

        def fake_partial(uri, params, headers):
            aid = params.get("account_id")
            calls_partial.append((aid, headers.get("x-access-token")))
            if aid == "WB_A1":
                return 200, {
                    "data": [
                        {
                            "order_id": "ORD_PARTIAL_1",
                            "symbol": "AAPL",
                            "instrument_type": "EQUITY",
                            "side": "BUY",
                            "status": "FILLED",
                            "filled_qty": "10",
                            "filled_price": "200.00",
                            "filled_time": "2026-12-07T15:00:00Z",
                            "fee": "0.00",
                        }
                    ]
                }
            return 401, {"error_code": "INVALID_TOKEN", "message": "Header x-access-token is missing or invalid."}

        ad_p = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=fake_partial,
            enforcer_running_fn=lambda: True,
            sleep_fn=lambda _s: None,
        )
        res_p = ad_p.sync_recent(self.db, lookback_days=7)
        self.assertTrue(res_p["ok"])
        self.assertEqual(res_p["status"], "partial_synced")
        self.assertTrue(res_p["partial_history"])
        self.assertEqual(res_p["new_fills"], 1)
        self.assertEqual(calls_partial, [("WB_A1", tok_val), ("WB_A2", tok_val), ("WB_A2", None)])  # WB_A3 skipped!
        self.assertTrue(any("INVALID_TOKEN" in w for w in (res_p.get("warnings") or [])))

    def test_http_client_loopback_lowercase_wire_headers_gzip_redirect_and_caps(self) -> None:
        tok_val = "cafebabe0123456789abcdef01234567"
        cfg_file = self.tmp_path / "enforcer_config.json"
        self._write_cfg(cfg_file, "us.testkey123", "testsecret123", [])

        # 1. Real 127.0.0.1 raw TCP socket server proving EXACT verbatim lowercase wire headers + gzip + 302 + HTML
        responses: list[bytes] = [
            (
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n"
                + gzip.compress(b'{"data": [{"account_id": "WB_WIRE_1", "account_type": "MARGIN"}]}')
            ),
            (
                b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n"
                + gzip.compress(b'{"error_code": "INVALID_TOKEN", "message": "Header x-access-token is missing or invalid."}')
            ),
            (
                b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html>captive portal</html>"
            ),
        ]
        captured_wire: list[bytes] = []

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        srv.settimeout(5.0)
        port = srv.getsockname()[1]

        def serve_all() -> None:
            try:
                for raw_resp in responses:
                    c_sock, _ = srv.accept()
                    try:
                        c_sock.settimeout(3.0)
                        req_buf = b""
                        while b"\r\n\r\n" not in req_buf:
                            chunk = c_sock.recv(4096)
                            if not chunk:
                                break
                            req_buf += chunk
                        captured_wire.append(req_buf)
                        c_sock.sendall(raw_resp)
                    finally:
                        c_sock.close()
            finally:
                srv.close()

        th = threading.Thread(target=serve_all, daemon=True)
        th.start()

        wb = WebullSyncAdapter(
            config_path=str(cfg_file),
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
            http_conn_factory=lambda host, p, timeout, ctx: http.client.HTTPConnection("127.0.0.1", port, timeout=5.0),
        )
        # Call 1: gzipped 200 OK + exact lowercase wire headers!
        st1, p1 = wb._http_get_signed("/trading/accounts/list", {}, "us.testkey123", "testsecret123", api_version="v3", access_token=tok_val)
        self.assertEqual(st1, 200)
        self.assertEqual(p1["data"][0]["account_id"], "WB_WIRE_1")

        # Call 2: gzipped 401 INVALID_TOKEN decodes cleanly (does NOT collapse to None/signature error!)
        st2, p2 = wb._http_get_signed("/trading/accounts/list", {}, "us.testkey123", "testsecret123", api_version="v3", access_token=tok_val)
        self.assertEqual(st2, 401)
        self.assertIsInstance(p2, dict)
        self.assertEqual(p2.get("error_code"), "INVALID_TOKEN")

        # Call 3: 302 redirect returns 302 directly without following Location
        st3, _ = wb._http_get_signed("/trading/accounts/list", {}, "us.testkey123", "testsecret123", api_version="v3", access_token=tok_val)
        self.assertEqual(st3, 302)

        # Call 4: 200 OK captive-portal HTML maps to clean ValueError
        with self.assertRaises(ValueError) as cm_html:
            wb._http_get_signed("/trading/accounts/list", {}, "us.testkey123", "testsecret123", api_version="v3", access_token=tok_val)
        self.assertIn("non-JSON response (HTTP 200)", str(cm_html.exception))

        th.join(timeout=5.0)
        wire0 = captured_wire[0]
        self.assertIn(f"\r\nx-access-token: {tok_val}\r\n".encode("ascii"), wire0)
        self.assertNotIn(b"X-access-token", wire0)
        self.assertIn(b"\r\nx-app-key: us.testkey123\r\n", wire0)
        self.assertIn(b"\r\nx-signature: ", wire0)
        self.assertIn(b"\r\nx-version: v3\r\n", wire0)
        self.assertEqual(wire0.lower().count(b"\r\nhost: "), 1)
        self.assertIn(b"\r\nHost: api.webull.com\r\n", wire0)

        # 2. Gzip bomb cap blocks decompressed overflow cleanly
        bomb_gz = gzip.compress(b"A" * 2048)
        with self.assertRaises(ValueError):
            _decode_http_body_bounded(bomb_gz, "gzip", 512, raise_on_overflow=True)
        capped_err = _decode_http_body_bounded(bomb_gz, "gzip", 512, raise_on_overflow=False)
        self.assertLessEqual(len(capped_err), 512)

        # 3a. 302 redirect on token-less Call 2 MUST NOT latch stale_ignored or emit stale-cache warning
        tok_file = self.tmp_path / "conf" / "token.txt"
        tok_file.parent.mkdir(parents=True, exist_ok=True)
        tok_file.write_text(tok_val + "\n1765432100\nNORMAL\n", encoding="utf-8")
        cfg_1acct = self.tmp_path / "enforcer_1acct.json"
        self._write_cfg(cfg_1acct, "us.testkey123", "testsecret123", [{"id": "WB_A1", "label": "Webull A1"}])
        seen_302_toks = []

        def fake_302_retry(uri, params, headers):
            t_sent = headers.get("x-access-token")
            seen_302_toks.append(t_sent)
            if t_sent:
                return 401, {"error_code": "INVALID_TOKEN", "message": "invalid"}
            return 302, None

        ad_302_sync = WebullSyncAdapter(
            config_path=str(cfg_1acct),
            http_get_fn=fake_302_retry,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        res_302 = ad_302_sync.sync_recent(self.db, lookback_days=7)
        self.assertEqual(seen_302_toks, [tok_val, None])
        self.assertNotIn("Ignored stale Webull SDK token cache.", res_302.get("warnings") or [])

        # 3b. 302/503 on discovery endpoints returns real HTTP status (NOT 404 No active accounts)
        ad_302_disc = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=lambda uri, params, headers: (302, None),
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        ok_302, _, msg_302, code_302 = ad_302_disc.discover_accounts("us.testkey123", "testsecret123")
        self.assertFalse(ok_302)
        self.assertEqual(code_302, 302)
        self.assertIn("HTTP 302", msg_302)

        # 4. conn.close() is guaranteed on TimeoutError() and error string is never blank
        closed_flag = {"closed": False}

        class _BoomConn:
            def request(self, *a, **kw):
                pass
            def getresponse(self):
                raise TimeoutError()
            def close(self):
                closed_flag["closed"] = True

        ad_boom = WebullSyncAdapter(
            config_path=str(cfg_file),
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
            http_conn_factory=lambda *a: _BoomConn(),
        )
        ok_b, _, msg_b, code_b = ad_boom.discover_accounts("us.testkey123", "testsecret123")
        self.assertFalse(ok_b)
        self.assertEqual(code_b, 0)
        self.assertTrue(closed_flag["closed"])
        self.assertIn("TimeoutError", msg_b)

    def test_dual_path_token_ranking_shadowing_pending_promotion_and_alt_fallback(self) -> None:
        # 1. Positional line-0 check: leading blank line MUST NOT promote line 2
        self.assertEqual(_parse_webull_token_details("\n176543210012345678\nNORMAL\n"), ("", ""))
        tok_a = "aaaa1111bbbb2222cccc3333dddd4444"
        tok_b = "9999eeee8888ffff7777aaaa6666bbbb"
        self.assertEqual(_parse_webull_token_details(f"{tok_a}\n1765432100\nPENDING\n"), (tok_a, "PENDING"))
        self.assertEqual(_parse_webull_token_details(f"{tok_a}\n1765432100\nNORMAL\n"), (tok_a, "NORMAL"))

        # 2. Missing display label defaults to ~/conf/token.txt until ~/.pnl_enforcer/conf exists
        cands_empty = _resolve_webull_token_candidates()
        r_miss_default = _read_webull_token_readonly(cands_empty)
        self.assertEqual(r_miss_default["state"], "missing")
        self.assertEqual(r_miss_default["display"], "~/conf/token.txt")

        pnl_conf = self.tmp_path / ".pnl_enforcer" / "conf"
        pnl_conf.mkdir(parents=True, exist_ok=True)
        r_miss_pnl = _read_webull_token_readonly(cands_empty)
        self.assertEqual(r_miss_pnl["state"], "missing")
        self.assertEqual(r_miss_pnl["display"], "~/.pnl_enforcer/conf/token.txt")

        # 3. Corrupt/empty ~/.pnl_enforcer/conf/token.txt MUST NOT shadow valid ~/conf/token.txt!
        pnl_tok = pnl_conf / "token.txt"
        home_tok = self.tmp_path / "conf" / "token.txt"
        home_tok.parent.mkdir(parents=True, exist_ok=True)
        pnl_tok.write_text("", encoding="utf-8")
        home_tok.write_text(f"{tok_a}\n1765432100\nNORMAL\n", encoding="utf-8")
        r_no_shadow = _read_webull_token_readonly(_resolve_webull_token_candidates())
        self.assertEqual(r_no_shadow["state"], "ok")
        self.assertEqual(r_no_shadow["token"], tok_a)
        self.assertEqual(r_no_shadow["display"], "~/conf/token.txt")

        # 4. NORMAL in ~/conf/token.txt beats PENDING in ~/.pnl_enforcer/conf/token.txt;
        #    between two NORMAL files, newest mtime_ns wins!
        pnl_tok.write_text(f"{tok_b}\n1765432100\nPENDING\n", encoding="utf-8")
        r_norm_beats_pend = _read_webull_token_readonly(_resolve_webull_token_candidates())
        self.assertEqual(r_norm_beats_pend["token"], tok_a)
        self.assertEqual(r_norm_beats_pend["sdk_status"], "NORMAL")

        pnl_tok.write_text(f"{tok_b}\n1765432100\nNORMAL\n", encoding="utf-8")
        os.utime(home_tok, (1_700_000_000, 1_700_000_000))
        os.utime(pnl_tok, (1_700_000_500, 1_700_000_500))
        r_newest = _read_webull_token_readonly(_resolve_webull_token_candidates())
        self.assertEqual(r_newest["token"], tok_b)
        self.assertEqual(r_newest["display"], "~/.pnl_enforcer/conf/token.txt")
        self.assertEqual(len(r_newest["alt_entries"]), 1)
        self.assertEqual(r_newest["alt_entries"][0]["token"], tok_a)

        # 5. Alternate candidate fallback: ~/.pnl_enforcer token rejected (TOKEN_EXPIRED) -> tries ~/conf token -> succeeds!
        cfg_file = self.tmp_path / "enforcer_config.json"
        self._write_cfg(cfg_file, "us.testkey123", "testsecret123", [{"id": "WB_A1", "label": "Webull A1"}])
        seen_alt = []

        def fake_alt_win(uri, params, headers):
            t_sent = headers.get("x-access-token")
            seen_alt.append(t_sent)
            if t_sent == tok_b:
                return 401, {"error_code": "TOKEN_EXPIRED", "message": "token expired"}
            if t_sent == tok_a:
                return 200, {"data": []}
            return 401, {"error_code": "INVALID_TOKEN", "message": "missing"}

        ad_alt = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=fake_alt_win,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        res_alt = ad_alt.sync_recent(self.db, lookback_days=7)
        self.assertTrue(res_alt["ok"])
        self.assertEqual(seen_alt, [tok_b, tok_a])

        # 6. Same-token PENDING -> NORMAL promotion triggers retry cleanly!
        pnl_tok.unlink()
        home_tok.write_text(f"{tok_a}\n1765432100\nPENDING\n", encoding="utf-8")
        seen_promo = []

        def fake_promo(uri, params, headers):
            t_sent = headers.get("x-access-token")
            seen_promo.append(t_sent)
            if len(seen_promo) == 1:
                home_tok.write_text(f"{tok_a}\n1765432100\nNORMAL\n", encoding="utf-8")
                return 401, {"error_code": "INVALID_TOKEN", "message": "pending"}
            return 200, {"data": []}

        ad_promo = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=fake_promo,
            enforcer_running_fn=lambda: True,
            sleep_fn=lambda _s: None,
        )
        res_promo = ad_promo.sync_recent(self.db, lookback_days=7)
        self.assertTrue(res_promo["ok"])
        self.assertEqual(seen_promo, [tok_a, tok_a])

        # 7. PENDING & EXPIRED 401 diagnostics surface exact status + code (including TOKEN_EXPIRED)
        pend_msg = _format_webull_auth_error(
            401,
            {"error_code": "TOKEN_EXPIRED", "message": "pending"},
            standalone_mode=False,
            token_info={"state": "ok", "sdk_status": "PENDING", "display": "~/conf/token.txt"},
        )
        self.assertIn("PENDING", pend_msg)
        self.assertIn("Webull app", pend_msg)
        self.assertIn("TOKEN_EXPIRED", pend_msg)

        exp_msg = _format_webull_auth_error(
            401,
            {"error_code": "TOKEN_EXPIRED", "message": "expired"},
            standalone_mode=True,
            token_info={"state": "ok", "sdk_status": "EXPIRED", "display": "~/conf/token.txt"},
        )
        self.assertIn("EXPIRED", exp_msg)
        self.assertIn("Import CSV / Folder", exp_msg)

    def test_webull_401_hardening_empty_body_clock_skew_ip_whitelist_sanitizer_and_tier1_stripping(self) -> None:
        import email.utils
        import io

        # 1. Empty, non-JSON, and message-only 401 bodies NEVER falsely blame "OpenAPI signature"
        empty_msg = _format_webull_auth_error(
            401,
            None,
            standalone_mode=False,
            token_info={"state": "missing", "display": "~/conf/token.txt"},
            transport_meta={"body_shape": "empty", "clock_skew_sec": None},
            app_key_masked="...y123",
            config_display="~/.pnl_enforcer/enforcer_config.json",
            app_version="2.4.0",
        )
        self.assertNotIn("signature", empty_msg.lower())
        self.assertIn("HTTP 401, no error code", empty_msg)
        self.assertIn("key ...y123", empty_msg)
        self.assertIn("source ~/.pnl_enforcer/enforcer_config.json", empty_msg)
        self.assertIn("2FA token: missing", empty_msg)
        self.assertIn("v2.4.0", empty_msg)

        non_json_msg = _format_webull_auth_error(
            401,
            None,
            standalone_mode=False,
            token_info={"state": "missing", "display": "~/conf/token.txt"},
            transport_meta={"body_shape": "non_json", "clock_skew_sec": 4},
        )
        self.assertNotIn("signature", non_json_msg.lower())
        self.assertIn("non-JSON response", non_json_msg)
        # Small clock skew (<60s) drops the clock-drift guess
        self.assertNotIn("clock", non_json_msg.lower())

        msg_only_401 = _format_webull_auth_error(
            401,
            {"code": 401, "msg": "Invalid credentials for environment"},
            standalone_mode=False,
            token_info={"state": "missing", "display": "~/conf/token.txt"},
        )
        self.assertNotIn("signature", msg_only_401.lower())
        self.assertNotIn("(HTTP 401 )", msg_only_401)
        self.assertIn("Invalid credentials for environment", msg_only_401)

        # 2. Code precedence & tightened classifiers (non-numeric wins over HTTP 401 mirror; nested error dict)
        c1, m1 = _extract_webull_error_info({"code": 401, "error": "INVALID_TOKEN", "err_msg": "Token expired"})
        self.assertEqual(c1, "INVALID_TOKEN")
        self.assertEqual(m1, "Token expired")
        self.assertTrue(_is_webull_invalid_token_401(401, {"code": 401, "error": "INVALID_TOKEN"}))

        # Token-by-message triggers ONLY on explicit `x-access-token` / `access token` without signature keywords
        self.assertTrue(
            _is_webull_invalid_token_401(
                401, {"error_code": "UNAUTHORIZED", "message": "Header x-access-token is missing or invalid."}
            )
        )
        self.assertFalse(
            _is_webull_invalid_token_401(
                401, {"error_code": "UNAUTHORIZED", "message": "Header x-signature is invalid."}
            )
        )

        # IP Whitelist requires word-bounded `\bIP\b` + whitelist/match keyword
        ip_msg = _format_webull_auth_error(
            401,
            {
                "error": {
                    "code": "UNAUTHORIZED",
                    "message": "Access denied. The request IP does not match your configured settings.",
                }
            },
            standalone_mode=False,
            token_info={"state": "missing", "display": "~/conf/token.txt"},
        )
        self.assertIn("IP Whitelist", ip_msg)
        self.assertNotIn("signature", ip_msg.lower())

        for non_ip_payload in (
            {"error_code": "UNAUTHORIZED", "message": "Access denied."},
            {"error_code": "UNAUTHORIZED", "message": "Invalid description for multiple skipped items"},
            {"error_code": "SIGN_IN_REQUIRED", "message": "Please sign in"},
            {"error_code": "UNASSIGNED", "message": "Account unassigned"},
        ):
            txt_ni = _format_webull_auth_error(
                401,
                non_ip_payload,
                standalone_mode=False,
                token_info={"state": "missing", "display": "~/conf/token.txt"},
            )
            self.assertNotIn("IP Whitelist", txt_ni)
            self.assertNotIn("rejected OpenAPI signature", txt_ni)

        # Explicit signature message still classifies as signature and respects small vs large clock skew
        sig_synced = _format_webull_auth_error(
            401,
            {"error_code": "UNAUTHORIZED", "message": "Header x-signature is invalid."},
            standalone_mode=False,
            token_info={"state": "missing", "display": "~/conf/token.txt"},
            transport_meta={"clock_skew_sec": 3},
        )
        self.assertIn("rejected OpenAPI signature", sig_synced)
        self.assertNotIn("clock", sig_synced.lower())

        sig_skewed = _format_webull_auth_error(
            401,
            {"error_code": "INVALID_SIGNATURE", "message": "Header x-signature is invalid."},
            standalone_mode=False,
            token_info={"state": "missing", "display": "~/conf/token.txt"},
            transport_meta={"clock_skew_sec": 600},
        )
        self.assertIn("~10.0 min ahead of Webull's server", sig_skewed)

        # 3. `_measure_http_date_skew_sec` handles malformed and naive dates safely
        ref_dt = dt.datetime(2026, 12, 9, 10, 10, 0, tzinfo=dt.timezone.utc)
        self.assertIsNone(_measure_http_date_skew_sec("", ref_dt))
        self.assertIsNone(_measure_http_date_skew_sec("not-an-http-date", ref_dt))
        self.assertEqual(_measure_http_date_skew_sec("Wed, 09 Dec 2026 10:00:00", ref_dt), 600)
        self.assertEqual(_measure_http_date_skew_sec("Wed, 09 Dec 2026 10:00:00 GMT", ref_dt), 600)

        # 4. Real transport `meta_out` pairing across token retry ladder (`Call 1` JSON 401 vs `Call 2` empty 401)
        cfg_pair = self.tmp_path / "enforcer_pair.json"
        raw_key = "us.SECRET_FULL_APP_KEY_7788"
        raw_sec = "SECRET_FULL_APP_SEC_9900"
        self._write_cfg(cfg_pair, raw_key, raw_sec, [{"id": "WB_PAIR_1", "label": "Webull Pair"}])
        tok_pair_file = self.tmp_path / "pair_token.txt"
        raw_tok = "abcdef0123456789abcdef0123456789"
        tok_pair_file.write_text(f"{raw_tok}\n1765432100\nNORMAL\n", encoding="utf-8")

        now_hdr = email.utils.format_datetime(dt.datetime.now(dt.timezone.utc), usegmt=True)
        wire_calls = {"n": 0}

        class _FakeResp:
            def __init__(self, status: int, body_b: bytes, headers_map: dict[str, str]):
                self.status = status
                self._buf = io.BytesIO(body_b)
                self._hdrs = {k.lower(): v for k, v in headers_map.items()}

            def getheader(self, name: str, default: Any = None) -> Any:
                return self._hdrs.get(name.lower(), default)

            def read(self, amt: Optional[int] = None) -> bytes:
                return self._buf.read() if amt is None else self._buf.read(amt)

        class _FakePairConn:
            def __init__(self):
                self._resp: Optional[_FakeResp] = None

            def request(self, method: str, path: str, headers: Optional[dict[str, str]] = None) -> None:
                wire_calls["n"] += 1
                hdrs = headers or {}
                if "x-access-token" in hdrs:
                    body = json.dumps({"error_code": "INVALID_TOKEN", "message": "bad token"}).encode("utf-8")
                    self._resp = _FakeResp(401, body, {"Date": now_hdr, "Content-Type": "application/json"})
                else:
                    # Call 2 (token-less) returns an empty 401 body -> ladder returns Call 1's (st, payload) + meta1!
                    self._resp = _FakeResp(401, b"", {"Date": now_hdr})

            def getresponse(self) -> _FakeResp:
                assert self._resp is not None
                return self._resp

            def close(self) -> None:
                pass

        ad_pair = WebullSyncAdapter(
            config_path=str(cfg_pair),
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
            webull_token_path=str(tok_pair_file),
            http_conn_factory=lambda *a: _FakePairConn(),
            app_version="2.4.0",
        )
        res_pair = ad_pair.sync_recent(self.db, lookback_days=7)
        self.assertFalse(res_pair["ok"])
        self.assertEqual(wire_calls["n"], 2)
        diag_pair = res_pair["auth_diagnostics"]
        self.assertEqual(diag_pair["body_shape"], "json_dict")
        self.assertTrue(diag_pair["sent_access_token"])
        self.assertEqual(diag_pair["webull_error_code"], "INVALID_TOKEN")
        self.assertEqual(diag_pair["app_key_masked"], "...7788")
        # Ensure zero raw secrets or tokens exist in auth_diagnostics
        diag_dump = json.dumps(diag_pair)
        self.assertNotIn(raw_key, diag_dump)
        self.assertNotIn(raw_sec, diag_dump)
        self.assertNotIn(raw_tok, diag_dump)

        # 5. Unified credential sanitizer strips interleaved BOM/zero-width/bidi/NBSP paste artifacts,
        #    rejects non-string JSON types (`dict`, `list`, `int`, `bool`) without type confusion,
        #    and rejects internal whitespace/control/non-ASCII
        self.assertEqual(
            sanitize_webull_credential("\u00a0\u200b\u00a0\u200e\ufeff  us.CLEAN_KEY_42 \u200d\u00a0\u200f"),
            "us.CLEAN_KEY_42",
        )
        self.assertTrue(is_valid_webull_credential("us.CLEAN_KEY_42"))
        for non_str in (None, True, False, 0, 42, 3.14, [], ["abc"], {}, {"k": "v"}):
            self.assertEqual(sanitize_webull_credential(non_str), "")
            self.assertFalse(is_valid_webull_credential(non_str))  # type: ignore[arg-type]
        for bad_cred in ("", "has space", "ctrl\x00null", "del\x7fchar", "inner\u200bzwsp", "nonascii_é"):
            self.assertFalse(is_valid_webull_credential(bad_cred))

        # Non-string `app_key` / `app_secret` in config (`[]` / `{}` / `0`) fails closed as `invalid_credentials_format`
        cfg_nonstr = self.tmp_path / "enforcer_nonstr.json"
        cfg_nonstr.write_text(
            json.dumps({"brokers": {"WEBULL": {"app_key": [], "app_secret": {}}}}),
            encoding="utf-8",
        )
        res_nonstr = WebullSyncAdapter(config_path=str(cfg_nonstr), sleep_fn=lambda _s: None).sync_recent(
            self.db, lookback_days=7
        )
        self.assertFalse(res_nonstr["ok"])
        self.assertEqual(res_nonstr["status"], "invalid_credentials_format")
        self.assertEqual(
            _parse_webull_token_details(json.dumps({"app_key": ["bad"], "token": raw_tok}), app_key="us.k"),
            ("", ""),
        )
        # `extra_secrets` redacts echoed secret containing "signature" before token-by-message classification
        secret_with_sig_word = "tok_contains_signature_substr_99"
        self.assertTrue(
            _is_webull_invalid_token_401(
                401,
                {"error_code": "UNAUTHORIZED", "message": f"Header x-access-token {secret_with_sig_word} is invalid"},
                extra_secrets=[secret_with_sig_word],
            )
        )

        # Sanitized keys match consistently across _standalone_can_reuse_webull_sdk_token & JSON token.txt
        e_zw = self.tmp_path / "enforcer_zw.json"
        self._write_cfg(e_zw, "\ufeffus.ZW_MATCH_9999\u200b", "\u200bsec_zw\ufeff", [])
        self.assertTrue(_standalone_can_reuse_webull_sdk_token("us.ZW_MATCH_9999", str(e_zw)))
        tok_json_zw = json.dumps({"\ufeffus.ZW_MATCH_9999\u200b": {"token": raw_tok, "status": "NORMAL"}})
        self.assertEqual(_parse_webull_token_details(tok_json_zw, app_key="us.ZW_MATCH_9999"), (raw_tok, "NORMAL"))

        # Malformed internal whitespace/non-ASCII in config fails closed with status='invalid_credentials_format'
        cfg_bad_fmt = self.tmp_path / "enforcer_bad_fmt.json"
        self._write_cfg(cfg_bad_fmt, "us.BAD KEY WITH SPACE", "clean_secret_123", [])
        ad_bad_fmt = WebullSyncAdapter(config_path=str(cfg_bad_fmt), sleep_fn=lambda _s: None)
        res_bad_fmt = ad_bad_fmt.sync_recent(self.db, lookback_days=7)
        self.assertFalse(res_bad_fmt["ok"])
        self.assertEqual(res_bad_fmt["status"], "invalid_credentials_format")
        self.assertIn("App Key", res_bad_fmt["message"])

        # 6. Dual enforcer_config.json divergence probe + Server Tier-1 diagnostics & browser stripping
        fake_home = self.tmp_path / "home_div_test"
        (fake_home / ".pnl_enforcer").mkdir(parents=True, exist_ok=True)
        (fake_home / ".pnl_journal").mkdir(parents=True, exist_ok=True)
        new_ecfg = fake_home / ".pnl_enforcer" / "enforcer_config.json"
        leg_ecfg = fake_home / "enforcer_config.json"
        self._write_cfg(leg_ecfg, "us.LEGACY_KEY_OLD2", "leg_secret_222", [{"id": "WB_D1", "label": "Webull D1"}])
        self._write_cfg(new_ecfg, "us.ACTIVE_KEY_NEW1", "new_secret_111", [{"id": "WB_D1", "label": "Webull D1"}])
        leg_st = os.stat(leg_ecfg)
        os.utime(new_ecfg, ns=(leg_st.st_atime_ns + 5_000_000_000, leg_st.st_mtime_ns + 5_000_000_000))

        diag_jsonl = fake_home / ".pnl_journal" / "pnl_journal_diagnostics.jsonl"
        bug_buf = fake_home / ".pnl_journal" / "pnl_journal_bug_buffer.json"
        srv_db = fake_home / ".pnl_journal" / "srv_div.db"
        srv_jcfg = fake_home / ".pnl_journal" / "pnl_journal_config.json"
        srv_jtok = fake_home / ".pnl_journal" / "pnl_journal_schwab_token.json"

        mode_state = {"code": 200, "used_keys": []}

        def _fake_srv_wb_get(uri: str, params: dict[str, Any], headers: dict[str, str]):
            mode_state["used_keys"].append(headers.get("x-app-key"))
            if mode_state["code"] == 200:
                return 200, {"data": []}
            return 401, None  # Empty-body 401

        with mock.patch.dict(os.environ, {"USERPROFILE": str(fake_home), "HOME": str(fake_home)}, clear=False):
            server, ctx = create_journal_server(
                db_path=str(srv_db),
                port=0,
                max_port_tries=1,
                journal_config_path=str(srv_jcfg),
                journal_token_path=str(srv_jtok),
                diagnostics_path=str(diag_jsonl),
                bug_buffer_path=str(bug_buf),
                webull_http_get_fn=_fake_srv_wb_get,
                enforcer_running_fn=lambda: False,
                sync_cooldown_sec=0.0,
            )
            t_srv = threading.Thread(target=server.serve_forever, daemon=True)
            t_srv.start()
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                base_u = f"http://127.0.0.1:{ctx.bound_port}"
                hdrs_csrf = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

                def _run_sync_and_wait() -> dict[str, Any]:
                    req_s = urllib.request.Request(
                        f"{base_u}/api/sync-brokers",
                        data=json.dumps({"broker": "WEBULL", "lookback_days": 7}).encode("utf-8"),
                        method="POST",
                        headers=hdrs_csrf,
                    )
                    with opener.open(req_s, timeout=3.0) as rs:
                        self.assertEqual(rs.status, 202)
                    for _ in range(80):
                        req_j = urllib.request.Request(f"{base_u}/api/job-status", headers=hdrs_csrf)
                        with opener.open(req_j, timeout=3.0) as rj:
                            jdoc = json.loads(rj.read().decode("utf-8"))
                        job = jdoc["job"]
                        if not job["running"]:
                            return job["result"]
                        time.sleep(0.03)
                    self.fail("Timed out waiting for sync_brokers job")

                # 6a. HTTP 200 success: uses newer ~/.pnl_enforcer config, green banner stays clean, Tier-1 logs divergence
                res_ok = _run_sync_and_wait()
                self.assertTrue(res_ok["ok"])
                self.assertEqual(mode_state["used_keys"], ["us.ACTIVE_KEY_NEW1"])
                self.assertNotIn("different Webull keys", res_ok["message"])
                self.assertNotIn("auth_diagnostics", res_ok["brokers"]["WEBULL"])
                self.assertNotIn("dual_config_divergence", res_ok["brokers"]["WEBULL"])

                # 6b. HTTP 401 empty-body failure: never falls back to legacy key, banner surfaces divergence + masked tail + version,
                #     browser JSON strips `auth_diagnostics`, and Tier-1 JSONL records `auth_diagnostics` with zero raw secrets!
                mode_state["code"] = 401
                mode_state["used_keys"].clear()
                res_401 = _run_sync_and_wait()
                self.assertFalse(res_401["ok"])
                self.assertEqual(mode_state["used_keys"], ["us.ACTIVE_KEY_NEW1"])
                self.assertNotIn("signature", res_401["message"].lower())
                self.assertIn("...NEW1", res_401["message"])
                self.assertIn("...OLD2", res_401["message"])
                self.assertIn(f"v{APP_VERSION}", res_401["message"])
                self.assertNotIn("us.ACTIVE_KEY_NEW1", res_401["message"])
                self.assertNotIn("us.LEGACY_KEY_OLD2", res_401["message"])
                self.assertNotIn("auth_diagnostics", res_401["brokers"]["WEBULL"])
                self.assertNotIn("dual_config_divergence", res_401["brokers"]["WEBULL"])

                diag_raw_txt = diag_jsonl.read_text(encoding="utf-8")
                self.assertIn('"auth_diagnostics"', diag_raw_txt)
                self.assertIn('"dual_enforcer_config_diverged"', diag_raw_txt)
                self.assertNotIn("us.ACTIVE_KEY_NEW1", diag_raw_txt)
                self.assertNotIn("us.LEGACY_KEY_OLD2", diag_raw_txt)
                self.assertNotIn("new_secret_111", diag_raw_txt)
                self.assertNotIn("leg_secret_222", diag_raw_txt)

                # 6c. `invalid_credentials_format` MUST NOT be recorded into Tier-2 bug_buffer
                bug_before = bug_buf.read_text(encoding="utf-8") if bug_buf.exists() else ""
                self._write_cfg(new_ecfg, "us.BAD SPACE KEY", "new_secret_111", [{"id": "WB_D1", "label": "Webull D1"}])
                os.utime(new_ecfg, ns=(leg_st.st_atime_ns + 9_000_000_000, leg_st.st_mtime_ns + 9_000_000_000))
                res_fmt = _run_sync_and_wait()
                self.assertFalse(res_fmt["ok"])
                self.assertNotIn("invalid_credentials_format", bug_buf.read_text(encoding="utf-8") if bug_buf.exists() else bug_before)

                # 6d. Standalone `/api/settings/webull/save` rejects non-string JSON `app_key` / `app_secret` (`[]`, `{}`, `0`) with HTTP 400
                req_mode = urllib.request.Request(
                    f"{base_u}/api/settings/mode",
                    data=json.dumps({"use_enforcer_credentials": False}).encode("utf-8"),
                    method="POST",
                    headers=hdrs_csrf,
                )
                with opener.open(req_mode, timeout=3.0) as rm:
                    self.assertEqual(rm.status, 200)
                for bad_save_body in (
                    {"app_key": ["bad"], "app_secret": "valid_sec"},
                    {"app_key": "us.VALID_KEY", "app_secret": {}},
                    {"app_key": 0, "app_secret": "valid_sec"},
                ):
                    req_bad_wb = urllib.request.Request(
                        f"{base_u}/api/settings/webull/save",
                        data=json.dumps(bad_save_body).encode("utf-8"),
                        method="POST",
                        headers=hdrs_csrf,
                    )
                    with self.assertRaises(urllib.error.HTTPError) as cm_wb:
                        opener.open(req_bad_wb, timeout=3.0)
                    self.assertEqual(cm_wb.exception.code, 400)
                    cm_wb.exception.close()
            finally:
                server.shutdown()
                server.server_close()


class TestDedicatedDataDirMigrationAndDualEnforcerLink(SandboxedJournalTestCase):
    def _with_sandboxed_home(self, home_path: pathlib.Path):
        return mock.patch.dict(
            os.environ,
            {"USERPROFILE": str(home_path), "HOME": str(home_path)},
            clear=False,
        )

    def _create_wal_db_with_uncheckpointed_note(
        self,
        db_path: pathlib.Path,
        main_note: str,
        wal_only_note: str,
    ) -> None:
        """Creates a real SCHEMA_VERSION=2 SQLite WAL DB where `wal_only_note` exists ONLY
        inside the uncheckpointed `-wal` sidecar on disk."""
        seed_path = db_path.parent / f"_seed_{db_path.name}"
        jdb = JournalDB(str(seed_path))
        jdb.save_daily_note("2026-11-10", main_note, ["MainRule"], "Calm")
        conn = sqlite3.connect(str(seed_path), isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA wal_autocheckpoint = 0;")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            conn.execute(
                "INSERT INTO daily_notes (trade_date_et, notes, tags_json, mood_discipline, updated_at_utc) "
                "VALUES (?, ?, '[]', 'Focused', '2026-11-11T21:00:00Z')",
                ("2026-11-11", wal_only_note),
            )
            wal_p = pathlib.Path(f"{seed_path}-wal")
            self.assertTrue(wal_p.is_file() and wal_p.stat().st_size > 0)
            shutil.copy2(seed_path, db_path)
            shutil.copy2(wal_p, pathlib.Path(f"{db_path}-wal"))
            shm_p = pathlib.Path(f"{seed_path}-shm")
            if shm_p.is_file():
                shutil.copy2(shm_p, pathlib.Path(f"{db_path}-shm"))
        finally:
            conn.close()
            for suf in ("", "-wal", "-shm", "-journal"):
                p = pathlib.Path(f"{seed_path}{suf}")
                if p.exists():
                    p.unlink()

    def test_fresh_install_backstop_and_no_side_effects_on_self_check_or_stop(self) -> None:
        self.assertEqual(SCHEMA_VERSION, 2)
        fresh_home = self.tmp_path / "fresh_home"
        fresh_home.mkdir()

        # 1. Pure fresh install: creates ~/.pnl_journal lazily; backups/ stays lazy until needed
        with self._with_sandboxed_home(fresh_home):
            plan = prepare_legacy_migration(str(fresh_home), migrate_db=True, migrate_aux=True)
            self.assertFalse(plan["needs_commit"])
            self.assertTrue((fresh_home / ".pnl_journal").is_dir())
            self.assertFalse((fresh_home / ".pnl_journal" / "backups").exists())
            db_fresh = JournalDB(resolve_default_db_path(str(fresh_home)))
            self.assertTrue(os.path.isfile(db_fresh.db_path))

        # 2. Constructor backstop (B5) + --self-check & --stop leave legacy home untouched (zero .pnl_journal!)
        leg_home = self.tmp_path / "legacy_untouched_home"
        leg_home.mkdir()
        leg_db = leg_home / "enforcer_journal.db"
        _ = JournalDB(str(leg_db))
        (leg_home / "pnl_journal_config.json").write_text('{"schema_version": 1}\n', encoding="utf-8")

        with self._with_sandboxed_home(leg_home):
            # Direct JournalDB(default_path) MUST fail closed instead of creating empty DB beside legacy!
            with self.assertRaises(RuntimeError):
                JournalDB(resolve_default_db_path(str(leg_home)))
            self.assertFalse((leg_home / ".pnl_journal").exists())

            # --self-check must NEVER create ~/.pnl_journal or touch legacy files
            rc_sc = journal_server_main(["--self-check"])
            self.assertEqual(rc_sc, 0)
            self.assertFalse((leg_home / ".pnl_journal").exists())

            # --stop (both normal & invalid port error path) must NEVER create ~/.pnl_journal!
            unused_p = _find_consecutive_free_ports(2)
            rc_stop_ok = journal_server_main(["--stop", "--port", str(unused_p)])
            self.assertEqual(rc_stop_ok, 0)
            self.assertFalse((leg_home / ".pnl_journal").exists())
            rc_stop_err = journal_server_main(["--stop", "--port", "0"])
            self.assertEqual(rc_stop_err, 1)
            self.assertFalse((leg_home / ".pnl_journal").exists())

    def test_full_two_phase_legacy_wal_migration_backup_sidecars_orphans_and_aux_files(self) -> None:
        home = self.tmp_path / "full_mig_home"
        home.mkdir()

        # Legacy WAL DB with committed row ONLY in -wal sidecar
        leg_db = home / "enforcer_journal.db"
        self._create_wal_db_with_uncheckpointed_note(leg_db, "Main table note", "WAL-only committed note")

        # Legacy backups + WAL/SHM sidecars + corrupt bak + stale .bak.tmp + true orphan .bak-wal
        (home / "enforcer_journal.db.pre_v2.bak").write_bytes(b"BAK_MAIN_BYTES")
        (home / "enforcer_journal.db.pre_v2.bak-wal").write_bytes(b"BAK_WAL_BYTES")
        (home / "enforcer_journal.db.pre_v2.bak-shm").write_bytes(b"BAK_SHM_BYTES")
        (home / "enforcer_journal.db.pre-v3.bak.corrupt.1700000.a1b2c3").write_bytes(b"CORRUPT_BAK")
        (home / "enforcer_journal.db.pre-v4.bak.tmp.123.456.deadbeef").write_bytes(b"STALE_TMP")
        (home / "pnl_journal.db.pre_v2.bak-wal").write_bytes(b"FOREIGN_ORPHAN_WAL")

        # All 6 Journal-owned auxiliary files + untouched Webull SDK ~/conf/token.txt
        (home / "pnl_journal_config.json").write_text('{"schema_version": 1, "brokers": {}}\n', encoding="utf-8")
        (home / "pnl_journal_schwab_token.json").write_text('{"token": {"access_token": "tok_mig_1"}}\n', encoding="utf-8")
        (home / "pnl_journal.log").write_text("[log] legacy journal log\n", encoding="utf-8")
        (home / "enforcer_journal.log").write_text("[log] legacy enforcer journal log\n", encoding="utf-8")
        (home / "pnl_journal_diagnostics.jsonl").write_text('{"event":"diag1"}\n', encoding="utf-8")
        (home / "pnl_journal_bug_buffer.json").write_text('{"entries":[]}\n', encoding="utf-8")
        (home / "conf").mkdir()
        wb_sdk_tok = home / "conf" / "token.txt"
        wb_sdk_tok.write_text("WB_SDK_UNTOUCHED_TOKEN", encoding="utf-8")

        with self._with_sandboxed_home(home):
            # Phase 1: Copy-first -> legacy DB & config/token MUST stay intact in ~/ until commit!
            plan = prepare_legacy_migration(str(home), migrate_db=True, migrate_aux=True)
            self.assertTrue(plan["needs_commit"])
            self.assertTrue(leg_db.is_file())
            self.assertTrue((home / "pnl_journal_config.json").is_file())
            self.assertTrue((home / "pnl_journal_schwab_token.json").is_file())

            data_dir = home / ".pnl_journal"
            dst_db = data_dir / "pnl_journal.db"
            self.assertTrue(dst_db.is_file())
            marker = json.loads((data_dir / MIGRATION_MARKER_FILENAME).read_text(encoding="utf-8"))
            self.assertEqual(marker["state"], "copied")

            # Verify migrated DB contains BOTH main and WAL-only rows!
            db_mig = JournalDB(str(dst_db))
            self.assertEqual(db_mig.get_day_detail("2026-11-10")["daily_note"]["notes"], "Main table note")
            self.assertEqual(db_mig.get_day_detail("2026-11-11")["daily_note"]["notes"], "WAL-only committed note")

            # Pre-create ~/.pnl_journal/pnl_journal.log before Phase 2 to verify H6 `.legacy.log` fallback
            (data_dir / "pnl_journal.log").write_text("[new boot log]\n", encoding="utf-8")

            # Phase 2: Commit & retire legacy files
            commit_res = commit_legacy_migration(str(home), plan=plan, migrate_db=True, migrate_aux=True)
            self.assertEqual(commit_res["retired_db"], "enforcer_journal.db.pre_datadir.bak")
            self.assertFalse(leg_db.exists())
            self.assertFalse(pathlib.Path(f"{leg_db}-wal").exists())
            self.assertFalse(pathlib.Path(f"{leg_db}-shm").exists())
            self.assertFalse((data_dir / MIGRATION_MARKER_FILENAME).exists())

            bak_dir = data_dir / "backups"
            self.assertTrue((bak_dir / "enforcer_journal.db.pre_datadir.bak").is_file())
            self.assertTrue((bak_dir / "enforcer_journal.db.pre_v2.bak").is_file())
            self.assertTrue((bak_dir / "enforcer_journal.db.pre_v2.bak-wal").is_file())
            self.assertTrue((bak_dir / "enforcer_journal.db.pre_v2.bak-shm").is_file())
            self.assertTrue((bak_dir / "enforcer_journal.db.pre-v3.bak.corrupt.1700000.a1b2c3").is_file())
            self.assertFalse((home / "enforcer_journal.db.pre-v4.bak.tmp.123.456.deadbeef").exists())
            # Foreign orphan -wal MUST be suffixed with `.orphan` (never reunited with a future .bak!)
            self.assertTrue((bak_dir / "pnl_journal.db.pre_v2.bak-wal.orphan").is_file())
            self.assertFalse((bak_dir / "pnl_journal.db.pre_v2.bak-wal").exists())

            # All 6 aux files migrated cleanly and removed from ~/
            for fn in (
                "pnl_journal_config.json",
                "pnl_journal_schwab_token.json",
                "pnl_journal.log",
                "enforcer_journal.log",
                "pnl_journal_diagnostics.jsonl",
                "pnl_journal_bug_buffer.json",
            ):
                self.assertFalse((home / fn).exists(), f"Legacy ~/{fn} should have been retired")
            self.assertTrue((data_dir / "pnl_journal_config.json").is_file())
            self.assertTrue((data_dir / "pnl_journal_schwab_token.json").is_file())
            self.assertTrue((data_dir / "pnl_journal.legacy.log").is_file())  # H6 non-clobber preservation
            self.assertTrue((data_dir / "enforcer_journal.log").is_file())
            self.assertTrue((data_dir / "pnl_journal_diagnostics.jsonl").is_file())
            self.assertTrue((data_dir / "pnl_journal_bug_buffer.json").is_file())

            # Webull SDK ~/conf/token.txt MUST remain completely untouched
            self.assertEqual(wb_sdk_tok.read_text(encoding="utf-8"), "WB_SDK_UNTOUCHED_TOKEN")

            # Strict idempotency on second pass
            plan2 = prepare_legacy_migration(str(home), migrate_db=True, migrate_aux=True)
            self.assertFalse(plan2["needs_commit"])

    def test_partial_temp_cleanup_and_fail_closed_on_corrupt_locked_backup_error_and_symlink(self) -> None:
        # 1. Corrupt legacy DB -> fails closed, zero .migrate.*.tmp leftovers, legacy untouched
        h_corrupt = self.tmp_path / "corrupt_home"
        h_corrupt.mkdir()
        (h_corrupt / "enforcer_journal.db").write_bytes(b"NOT_A_VALID_SQLITE_FILE")
        with self._with_sandboxed_home(h_corrupt):
            with self.assertRaises(RuntimeError):
                prepare_legacy_migration(str(h_corrupt), migrate_db=True, migrate_aux=False)
            self.assertFalse((h_corrupt / ".pnl_journal" / "pnl_journal.db").exists())
            tmps = [f for f in os.listdir(h_corrupt / ".pnl_journal") if ".tmp" in f]
            self.assertEqual(tmps, [])
            self.assertEqual((h_corrupt / "enforcer_journal.db").read_bytes(), b"NOT_A_VALID_SQLITE_FILE")

        # 2. Simulated OSError mid-backup() (e.g. low disk space) -> unlinks temp file & fails closed!
        h_oom = self.tmp_path / "backup_err_home"
        h_oom.mkdir()
        leg_oom = h_oom / "pnl_journal.db"
        j_oom = JournalDB(str(leg_oom))
        j_oom.save_daily_note("2026-11-12", "Keep safe on disk full", [], "Calm")

        orig_connect = sqlite3.connect

        class _FailingBackupConn:
            def __init__(self, real_c):
                self._c = real_c

            def execute(self, *a, **kw):
                return self._c.execute(*a, **kw)

            def backup(self, target, *a, **kw):
                # Write partial bytes into temp file then simulate ENOSPC
                target.execute("CREATE TABLE partial(x INT);")
                target.commit()
                raise OSError(28, "No space left on device")

            def close(self):
                return self._c.close()

        def _fake_connect(path, *a, **kw):
            c = orig_connect(path, *a, **kw)
            if os.path.abspath(str(path)) == os.path.abspath(str(leg_oom)):
                return _FailingBackupConn(c)
            return c

        with self._with_sandboxed_home(h_oom), mock.patch("journal_db.sqlite3.connect", side_effect=_fake_connect):
            with self.assertRaises(RuntimeError):
                prepare_legacy_migration(str(h_oom), migrate_db=True, migrate_aux=False)
            self.assertFalse((h_oom / ".pnl_journal" / "pnl_journal.db").exists())
            tmps = [f for f in os.listdir(h_oom / ".pnl_journal") if ".tmp" in f]
            self.assertEqual(tmps, [])
            self.assertTrue(leg_oom.is_file())
        self.assertEqual(JournalDB(str(leg_oom)).get_day_detail("2026-11-12")["daily_note"]["notes"], "Keep safe on disk full")

        # 3. External active writer holding BEGIN IMMEDIATE -> fails closed without creating dst_db!
        h_lock = self.tmp_path / "locked_home"
        h_lock.mkdir()
        leg_lock = h_lock / "enforcer_journal.db"
        _ = JournalDB(str(leg_lock))
        holder = sqlite3.connect(str(leg_lock), isolation_level=None)
        try:
            holder.execute("BEGIN IMMEDIATE;")
            with self._with_sandboxed_home(h_lock):
                with self.assertRaises(RuntimeError):
                    prepare_legacy_migration(str(h_lock), migrate_db=True, migrate_aux=False)
                self.assertFalse((h_lock / ".pnl_journal" / "pnl_journal.db").exists())
        finally:
            holder.execute("ROLLBACK;")
            holder.close()

    def test_no_overwrite_split_brain_zero_byte_placeholder_and_rollback_recovery(self) -> None:
        # 1. Sign-Off #1 Option A: valid 0-row schema DB at dst MUST NEVER be overwritten; UI surfaces notice!
        h_sb = self.tmp_path / "split_brain_home"
        h_sb.mkdir()
        leg_sb = h_sb / "enforcer_journal.db"
        j_leg = JournalDB(str(leg_sb))
        j_leg.save_daily_note("2026-11-15", "Legacy real note", [], "Calm")

        dst_sb = h_sb / ".pnl_journal" / "pnl_journal.db"
        _ = JournalDB(str(dst_sb))  # valid 0-user-row schema DB already present!

        with self._with_sandboxed_home(h_sb):
            srv, ctx = create_journal_server(
                db_path=str(dst_sb),
                port=0,
                max_port_tries=1,
                migrate_legacy_db=True,
                migrate_legacy_aux=True,
            )
            try:
                # dst was NOT overwritten (still has no 2026-11-15 note) and legacy is untouched
                self.assertEqual(ctx.db.get_day_detail("2026-11-15")["daily_note"]["notes"], "")
                self.assertTrue(leg_sb.is_file())
                self.assertTrue(any("Refusing to overwrite" in n for n in ctx.migration_notices))
                snap = ctx.build_settings_snapshot()
                self.assertTrue(any("Refusing to overwrite" in n for n in snap["migration_notices"]))
            finally:
                srv.server_close()

        # 2. True 0-byte placeholder at dst (no sidecars) IS safely replaced by legacy DB
        h_zero = self.tmp_path / "zero_placeholder_home"
        (h_zero / ".pnl_journal").mkdir(parents=True)
        leg_z = h_zero / "enforcer_journal.db"
        JournalDB(str(leg_z)).save_daily_note("2026-11-16", "Migrated over 0-byte placeholder", [], "Calm")
        (h_zero / ".pnl_journal" / "pnl_journal.db").write_bytes(b"")
        with self._with_sandboxed_home(h_zero):
            plan_z = prepare_legacy_migration(str(h_zero), migrate_db=True, migrate_aux=False)
            commit_legacy_migration(str(h_zero), plan=plan_z, migrate_db=True, migrate_aux=False)
            self.assertEqual(
                JournalDB(str(h_zero / ".pnl_journal" / "pnl_journal.db")).get_day_detail("2026-11-16")["daily_note"]["notes"],
                "Migrated over 0-byte placeholder",
            )

        # 3. Two-phase rollback recovery (B1/B2): unconfirmed Phase-1 dst is quarantined & re-copied after rollback!
        h_rb = self.tmp_path / "rollback_home"
        h_rb.mkdir()
        leg_rb = h_rb / "pnl_journal.db"
        JournalDB(str(leg_rb)).save_daily_note("2026-11-17", "Before update", [], "Calm")
        with self._with_sandboxed_home(h_rb):
            # Phase 1 runs (state="copied"), then update aborts/rolls back BEFORE Phase 2 commit
            plan_rb1 = prepare_legacy_migration(str(h_rb), migrate_db=True, migrate_aux=False)
            self.assertTrue(plan_rb1["needs_commit"])
            self.assertTrue(leg_rb.is_file())

            # Rolled-back v2.2.0 writes a NEW trade/note to legacy ~/pnl_journal.db!
            JournalDB(str(leg_rb)).save_daily_note("2026-11-18", "Added after rollback on v2.2.0", [], "Focused")

            # Re-upgrade runs Phase 1 -> sees state=="copied" + legacy present -> quarantines old dst & re-copies!
            plan_rb2 = prepare_legacy_migration(str(h_rb), migrate_db=True, migrate_aux=False)
            commit_legacy_migration(str(h_rb), plan=plan_rb2, migrate_db=True, migrate_aux=False)
            final_db = JournalDB(str(h_rb / ".pnl_journal" / "pnl_journal.db"))
            self.assertEqual(final_db.get_day_detail("2026-11-18")["daily_note"]["notes"], "Added after rollback on v2.2.0")
            unconf = [f for f in os.listdir(h_rb / ".pnl_journal" / "backups") if ".unconfirmed." in f]
            self.assertEqual(len(unconf), 1)

        # 4. Build-gate abort: if `.update_state.json` fails to clear, Phase 2 MUST NOT retire legacy files!
        h_gate = self.tmp_path / "gate_abort_home"
        h_gate.mkdir()
        app_gate = self.tmp_path / "gate_app"
        app_gate.mkdir()
        (app_gate / ".update_state.json").write_text(
            json.dumps({"status": "pending_boot", "to_version": "9.9.9-mismatch", "started_ts": time.time()}),
            encoding="utf-8",
        )
        leg_gate = h_gate / "enforcer_journal.db"
        JournalDB(str(leg_gate)).save_daily_note("2026-11-19", "Keep until confirmed", [], "Calm")
        (h_gate / "pnl_journal_config.json").write_text('{"schema_version": 1}\n', encoding="utf-8")
        with self._with_sandboxed_home(h_gate):
            with self.assertRaises(RuntimeError):
                create_journal_server(
                    db_path=str(h_gate / ".pnl_journal" / "pnl_journal.db"),
                    port=0,
                    max_port_tries=1,
                    app_dir=str(app_gate),
                    migrate_legacy_db=True,
                    migrate_legacy_aux=True,
                )
            # Legacy DB & config MUST still exist in ~/!
            self.assertTrue(leg_gate.is_file())
            self.assertTrue((h_gate / "pnl_journal_config.json").is_file())

    def test_concurrent_migration_lock_legacy_db_id_handoff_and_custom_db_aux_migration(self) -> None:
        # 1. Two concurrent workers migrating the same home serialize cleanly via .migrate.lock (B4)
        h_conc = self.tmp_path / "concurrent_mig_home"
        h_conc.mkdir()
        leg_c = h_conc / "enforcer_journal.db"
        JournalDB(str(leg_c)).save_daily_note("2026-11-20", "Concurrent safe note", [], "Calm")
        errors: list = []

        def _worker():
            try:
                p = prepare_legacy_migration(str(h_conc), migrate_db=True, migrate_aux=True)
                commit_legacy_migration(str(h_conc), plan=p, migrate_db=True, migrate_aux=True)
            except Exception as exc:
                errors.append(exc)

        t1 = threading.Thread(target=_worker)
        t2 = threading.Thread(target=_worker)
        t1.start()
        t2.start()
        t1.join(timeout=15.0)
        t2.join(timeout=15.0)
        self.assertEqual(errors, [])
        self.assertFalse(leg_c.exists())
        self.assertEqual(
            JournalDB(str(h_conc / ".pnl_journal" / "pnl_journal.db")).get_day_detail("2026-11-20")["daily_note"]["notes"],
            "Concurrent safe note",
        )
        self.assertFalse(is_migration_lock_held(str(h_conc)))

        # 2. Custom --db copies default aux config without moving default DB (B6),
        #    and DEFERS retiring ~/ aux files while an un-migrated legacy default DB exists (Medium #6),
        #    while retiring cleanly when no un-migrated legacy default DB is present!
        h_cust = self.tmp_path / "custom_db_home"
        h_cust.mkdir()
        leg_cust_db = h_cust / "enforcer_journal.db"
        JournalDB(str(leg_cust_db)).save_daily_note("2026-11-21", "Untouched legacy DB", [], "Calm")
        (h_cust / "pnl_journal_config.json").write_text('{"schema_version": 1, "brokers": {"WEBULL": {"app_key": "K1"}}}\n', encoding="utf-8")
        custom_db = self.tmp_path / "separate_custom.db"

        with self._with_sandboxed_home(h_cust):
            srv, ctx = create_journal_server(
                db_path=str(custom_db),
                port=0,
                max_port_tries=1,
                migrate_legacy_db=False,
                migrate_legacy_aux=True,
            )
            try:
                self.assertTrue(leg_cust_db.is_file())  # legacy DB untouched!
                self.assertFalse((h_cust / ".pnl_journal" / "pnl_journal.db").exists())
                self.assertTrue((h_cust / ".pnl_journal" / "pnl_journal_config.json").is_file())
                # Legacy ~/pnl_journal_config.json stays intact while un-migrated ~/enforcer_journal.db exists!
                self.assertTrue((h_cust / "pnl_journal_config.json").is_file())
            finally:
                srv.server_close()

        # When NO un-migrated legacy default DB exists, custom --db retires ~/pnl_journal_config.json cleanly!
        h_cust2 = self.tmp_path / "custom_db_only_home"
        h_cust2.mkdir()
        (h_cust2 / "pnl_journal_config.json").write_text('{"schema_version": 1, "brokers": {}}\n', encoding="utf-8")
        with self._with_sandboxed_home(h_cust2):
            srv2, _ = create_journal_server(
                db_path=str(custom_db),
                port=0,
                max_port_tries=1,
                migrate_legacy_db=False,
                migrate_legacy_aux=True,
            )
            try:
                self.assertTrue((h_cust2 / ".pnl_journal" / "pnl_journal_config.json").is_file())
                self.assertFalse((h_cust2 / "pnl_journal_config.json").exists())
            finally:
                srv2.server_close()

        # 3. Scoped legacy db_id handoff & --stop (B3): aliases ONLY the active v2.2 legacy DB!
        h_ho = self.tmp_path / "handoff_home"
        h_ho.mkdir()
        leg_ho_db = h_ho / "enforcer_journal.db"
        _ = JournalDB(str(leg_ho_db))
        new_ho_db = h_ho / ".pnl_journal" / "pnl_journal.db"
        old_db_id = _compute_db_id(str(leg_ho_db))
        p_ho = _find_consecutive_free_ports(2)
        stopped_flag = {"called": False}

        import http.server as _hs

        class _MockV22Server(_hs.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/api/ping":
                    body = json.dumps({
                        "app": "pnl-journal",
                        "version": "2.2.0",
                        "db_id": old_db_id,
                        "build_id": "old_v220_build",
                        "closing": False,
                    }).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/":
                    body = b'<meta name="journal-csrf" content="csrf_v220_tok">'
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def do_POST(self):
                if self.path == "/api/shutdown" and self.headers.get("X-Journal-Token") == "csrf_v220_tok":
                    stopped_flag["called"] = True
                    body = b'{"ok":true}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    threading.Thread(target=self.server.shutdown, daemon=True).start()

        def _serve_and_close(srv_obj) -> None:
            try:
                srv_obj.serve_forever()
            finally:
                srv_obj.server_close()

        mock_srv = ExclusiveThreadingHTTPServer(("127.0.0.1", p_ho), _MockV22Server)
        mt = threading.Thread(target=_serve_and_close, args=(mock_srv,), daemon=True)
        mt.start()
        try:
            # Non-matching alias (different legacy_db_ids) leaves mock_srv untouched and hops port!
            plan_other = _resolve_startup_port_and_handoff(
                db_path=str(new_ho_db),
                preferred_port=p_ho,
                max_port_tries=2,
                default_db_path=str(new_ho_db),
                legacy_db_ids=(_compute_db_id(str(h_ho / "pnl_journal.db")),),
            )
            self.assertEqual(plan_other["action"], "bind")
            self.assertEqual(plan_other["port"], p_ho + 1)
            self.assertFalse(stopped_flag["called"])

            # Matching scoped legacy_db_id gracefully shuts down v2.2.0 and reclaims p_ho!
            plan_match = _resolve_startup_port_and_handoff(
                db_path=str(new_ho_db),
                preferred_port=p_ho,
                max_port_tries=2,
                default_db_path=str(new_ho_db),
                legacy_db_ids=(old_db_id,),
            )
            self.assertEqual(plan_match["action"], "bind")
            self.assertEqual(plan_match["port"], p_ho)
            self.assertTrue(stopped_flag["called"])
        finally:
            try:
                mock_srv.shutdown()
            except Exception:
                pass
            mock_srv.server_close()

        # 4. --stop also stops a v2.2.0 server matching the scoped legacy_db_id!
        stopped_flag["called"] = False
        mock_srv2 = ExclusiveThreadingHTTPServer(("127.0.0.1", p_ho), _MockV22Server)
        mt2 = threading.Thread(target=_serve_and_close, args=(mock_srv2,), daemon=True)
        mt2.start()
        try:
            stop_res = _stop_running_journal_instances(
                db_path=str(new_ho_db),
                preferred_port=p_ho,
                max_port_tries=2,
                default_db_path=str(new_ho_db),
                legacy_db_ids=(old_db_id,),
            )
            self.assertTrue(stop_res["ok"])
            self.assertEqual(stop_res["stopped_ports"], [p_ho])
            self.assertTrue(stopped_flag["called"])
        finally:
            try:
                mock_srv2.shutdown()
            except Exception:
                pass
            mock_srv2.server_close()

        # 5. Takeover with non-preferred legacy --db stays in-place (B3):
        #    When ~/pnl_journal.db exists (preferred) AND takeover passes --db ~/enforcer_journal.db,
        #    it must NOT remap to ~/.pnl_journal/pnl_journal.db!
        h_tk = self.tmp_path / "takeover_nonpref_home"
        h_tk.mkdir()
        tk_pnl = h_tk / "pnl_journal.db"
        tk_enf = h_tk / "enforcer_journal.db"
        _ = JournalDB(str(tk_pnl))
        _ = JournalDB(str(tk_enf))
        captured_worker_cmds: list = []

        def _fake_popen(cmd, **kw):
            captured_worker_cmds.append(list(cmd))

            class _DeadProc:
                def poll(self):
                    return 1

                def terminate(self):
                    pass

            return _DeadProc()

        with self._with_sandboxed_home(h_tk):
            p_tk = _find_consecutive_free_ports(2)
            rc_tk = journal_server_main(
                [
                    "--detach",
                    "--no-browser",
                    "--complete-update-takeover",
                    "--port",
                    str(p_tk),
                    "--db",
                    str(tk_enf),
                    "--log-file",
                    "",
                ],
                popen_fn=_fake_popen,
            )
            self.assertEqual(rc_tk, 1)  # _DeadProc fails ping
            self.assertTrue(captured_worker_cmds)
            first_cmd = captured_worker_cmds[0]
            db_arg_idx = first_cmd.index("--db") + 1
            # Must stay pinned to ~/enforcer_journal.db and NOT pass --migrate-legacy-db!
            self.assertEqual(os.path.abspath(first_cmd[db_arg_idx]), os.path.abspath(str(tk_enf)))
            self.assertNotIn("--migrate-legacy-db", first_cmd)

    def test_enforcer_link_dual_path_mtime_hot_migration_secret_scan_and_hardened_guards(self) -> None:
        home = self.tmp_path / "enf_dual_home"
        home.mkdir()
        enf_dir = home / ".pnl_enforcer"
        leg_cfg = home / "enforcer_config.json"
        leg_tok = home / "schwab_token.json"
        new_cfg = enf_dir / "enforcer_config.json"
        new_tok = enf_dir / "schwab_token.json"

        with self._with_sandboxed_home(home):
            # 1. Neither exists -> defaults to ~/.pnl_enforcer/
            self.assertEqual(os.path.abspath(resolve_enforcer_config_path(str(home))), os.path.abspath(str(new_cfg)))
            self.assertEqual(os.path.abspath(resolve_enforcer_schwab_token_path(str(home))), os.path.abspath(str(new_tok)))

            # 2. Legacy-only fallback
            leg_cfg.write_text(json.dumps({"brokers": {"SCHWAB": {"app_key": "LEG_APP_KEY_123456"}}}), encoding="utf-8")
            leg_tok.write_text(json.dumps({"token": {"access_token": "LEG_ACCESS_SECRET_9999", "expires_at": int(time.time()) + 1200}}), encoding="utf-8")
            self.assertEqual(os.path.abspath(resolve_enforcer_config_path(str(home))), os.path.abspath(str(leg_cfg)))
            self.assertEqual(os.path.abspath(resolve_enforcer_schwab_token_path(str(home))), os.path.abspath(str(leg_tok)))

            # 3. Boot JournalAppContext while Enforcer is still at ~/ -> hot-migrates to ~/.pnl_enforcer/ live!
            jdb = JournalDB(str(self.tmp_path / "hot_mig.db"))
            srv, ctx = create_journal_server(db_path=jdb.db_path, port=0, max_port_tries=1)
            try:
                snap1 = ctx.build_settings_snapshot()
                self.assertTrue(snap1["enforcer_detected"])
                self.assertEqual(snap1["enforcer_config_display_path"], "~/enforcer_config.json")
                self.assertEqual(ctx.schwab_adapter.token_path, os.path.abspath(str(leg_tok)))

                # Enforcer moves to ~/.pnl_enforcer/ with newer mtime_ns
                enf_dir.mkdir()
                new_cfg.write_text(json.dumps({"brokers": {"SCHWAB": {"app_key": "NEW_APP_KEY_654321"}}}), encoding="utf-8")
                new_tok.write_text(json.dumps({"token": {"access_token": "NEW_ACCESS_SECRET_8888", "expires_at": int(time.time()) + 1800}}), encoding="utf-8")
                now_ns = time.time_ns()
                os.utime(leg_cfg, ns=(now_ns - 5_000_000_000, now_ns - 5_000_000_000))
                os.utime(new_cfg, ns=(now_ns, now_ns))
                os.utime(leg_tok, ns=(now_ns - 5_000_000_000, now_ns - 5_000_000_000))
                os.utime(new_tok, ns=(now_ns, now_ns))

                # Sign-Off #2 Option B: newer mtime_ns wins!
                self.assertEqual(os.path.abspath(resolve_enforcer_config_path(str(home))), os.path.abspath(str(new_cfg)))
                self.assertEqual(os.path.abspath(resolve_enforcer_schwab_token_path(str(home))), os.path.abspath(str(new_tok)))

                # Equal mtime_ns tie-breaks to ~/.pnl_enforcer/!
                os.utime(leg_tok, ns=(now_ns, now_ns))
                self.assertEqual(os.path.abspath(resolve_enforcer_schwab_token_path(str(home))), os.path.abspath(str(new_tok)))

                # If Enforcer rolls back and refreshes legacy ~/schwab_token.json (newer mtime_ns), legacy wins!
                os.utime(leg_tok, ns=(now_ns + 5_000_000_000, now_ns + 5_000_000_000))
                self.assertEqual(os.path.abspath(resolve_enforcer_schwab_token_path(str(home))), os.path.abspath(str(leg_tok)))
                # Restore new_tok as newer for live hot-migration check
                os.utime(new_tok, ns=(now_ns + 10_000_000_000, now_ns + 10_000_000_000))

                # Live hot-migration without restarting server
                ctx.ensure_adapters_current()
                self.assertEqual(ctx.schwab_adapter.token_path, os.path.abspath(str(new_tok)))
                snap2 = ctx.build_settings_snapshot()
                self.assertEqual(snap2["enforcer_config_display_path"], "~/.pnl_enforcer/enforcer_config.json")

                # Dual-location AI secret scan (H5): secrets from BOTH ~/.pnl_enforcer/ and ~/ are collected!
                secs, _, _ = ctx.collect_known_redaction_tokens()
                self.assertIn("LEG_APP_KEY_123456", secs)
                self.assertIn("NEW_APP_KEY_654321", secs)
                self.assertIn("LEG_ACCESS_SECRET_9999", secs)
                self.assertIn("NEW_ACCESS_SECRET_8888", secs)

                # GET / HTML displays ~/.pnl_journal/pnl_journal_config.json and contains ZERO literal external URLs
                t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
                t_srv.start()
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{ctx.bound_port}/", timeout=3.0) as resp:
                        html_body = resp.read().decode("utf-8")
                    self.assertIn("~/.pnl_journal/pnl_journal_config.json", html_body)
                    self.assertIn("genMigrationNoticeBox", html_body)
                    self.assertNotIn("https://", html_body)
                finally:
                    srv.shutdown()
            finally:
                srv.server_close()

            # 4. Hardened `_assert_never_enforcer_path` (H4): dir-wide, case variant, ADS, symlink, --db & --log-file!
            for bad_p in (
                str(new_cfg),
                str(new_tok),
                str(enf_dir / "arbitrary_enforcer_state.db"),
                str(enf_dir),
                str(home / ".PNL_ENFORCER" / "SCHWAB_TOKEN.JSON"),
                str(leg_cfg),
                str(leg_tok),
                str(home / "conf" / "token.txt"),
            ):
                self.assertTrue(is_protected_enforcer_path(bad_p))
                with self.assertRaises(PermissionError, msg=f"Should block {bad_p}"):
                    _assert_never_enforcer_path(bad_p)

            if os.name == "nt":
                ads_p = str(home / ".pnl_journal" / "pnl_journal_config.json::$DATA")
                with self.assertRaises(PermissionError):
                    _assert_never_enforcer_path(ads_p)

            # JournalDB & create_journal_server & _append_journal_log MUST refuse Enforcer paths!
            with self.assertRaises(PermissionError):
                JournalDB(str(enf_dir / "evil.db"))
            with self.assertRaises(PermissionError):
                create_journal_server(db_path=str(self.tmp_path / "ok.db"), log_path=str(enf_dir / "evil.log"), port=0)
            _append_journal_log("should never write", log_path=str(enf_dir / "blocked.log"))
            self.assertFalse((enf_dir / "blocked.log").exists())
            with self.assertRaises(PermissionError):
                with _MigrationFileLock(str(enf_dir)):
                    pass
            self.assertFalse((enf_dir / ".migrate.lock").exists())

            # Optional symlink / junction test (best-effort if OS privilege permits creating dir link)
            link_dir = home / "sneaky_link"
            created_link = False
            try:
                os.symlink(str(enf_dir), str(link_dir), target_is_directory=True)
                created_link = True
            except OSError:
                if os.name == "nt":
                    cp = subprocess.run(
                        ["cmd", "/c", "mklink", "/J", str(link_dir), str(enf_dir)],
                        capture_output=True,
                        timeout=5,
                    )
                    created_link = cp.returncode == 0 and link_dir.exists()
            if created_link:
                with self.assertRaises(PermissionError):
                    _assert_never_enforcer_path(str(link_dir / "new_child.json"))
                try:
                    os.rmdir(str(link_dir)) if os.name == "nt" else os.unlink(str(link_dir))
                except OSError:
                    pass

    def test_cold_audit_regressions_aux_rollback_rotation_stray_wal_and_live_enforcer_creation(self) -> None:
        # 1. High #4: Post-rollback re-upgrade replaces stale unconfirmed Phase-1 token/config with newer legacy copy!
        h_aux = self.tmp_path / "aux_rollback_home"
        h_aux.mkdir()
        JournalDB(str(h_aux / "pnl_journal.db")).save_daily_note("2026-11-22", "V1 note", [], "Calm")
        (h_aux / "pnl_journal_schwab_token.json").write_text('{"token": {"access_token": "T1_OLD"}}\n', encoding="utf-8")
        (h_aux / "pnl_journal_config.json").write_text('{"schema_version": 1, "v": 1}\n', encoding="utf-8")
        with self._with_sandboxed_home(h_aux):
            p1 = prepare_legacy_migration(str(h_aux), migrate_db=True, migrate_aux=True)
            self.assertIn("pnl_journal_schwab_token.json", p1["aux_copied"])
            # Simulate rollback before Phase 2 -> v2.2.0 rotates token to T2 and updates config to v=2
            (h_aux / "pnl_journal_schwab_token.json").write_text('{"token": {"access_token": "T2_FRESH"}}\n', encoding="utf-8")
            (h_aux / "pnl_journal_config.json").write_text('{"schema_version": 1, "v": 2}\n', encoding="utf-8")
            p2 = prepare_legacy_migration(str(h_aux), migrate_db=True, migrate_aux=True)
            commit_legacy_migration(str(h_aux), plan=p2, migrate_db=True, migrate_aux=True)
            tok_final = json.loads((h_aux / ".pnl_journal" / "pnl_journal_schwab_token.json").read_text(encoding="utf-8"))
            cfg_final = json.loads((h_aux / ".pnl_journal" / "pnl_journal_config.json").read_text(encoding="utf-8"))
            self.assertEqual(tok_final["token"]["access_token"], "T2_FRESH")
            self.assertEqual(cfg_final["v"], 2)
            self.assertFalse((h_aux / "pnl_journal_schwab_token.json").exists())

        # 2. High #3: Stray non-empty `pnl_journal.db-wal` in ~/.pnl_journal/ is quarantined before publish,
        #    and legacy `.bak` sweep skips if foreign `<name>.bak-wal` already sits in backups/!
        h_wal = self.tmp_path / "stray_wal_home"
        (h_wal / ".pnl_journal" / "backups").mkdir(parents=True)
        JournalDB(str(h_wal / "enforcer_journal.db")).save_daily_note("2026-11-23", "Clean DB", [], "Calm")
        (h_wal / ".pnl_journal" / "pnl_journal.db-wal").write_bytes(b"STRAY_FOREIGN_WAL_BYTES")
        (h_wal / "enforcer_journal.db.pre_v2.bak").write_bytes(b"LEGACY_BAK")
        (h_wal / ".pnl_journal" / "backups" / "enforcer_journal.db.pre_v2.bak-wal").write_bytes(b"FOREIGN_BAK_WAL")
        with self._with_sandboxed_home(h_wal):
            pw = prepare_legacy_migration(str(h_wal), migrate_db=True, migrate_aux=False)
            cw = commit_legacy_migration(str(h_wal), plan=pw, migrate_db=True, migrate_aux=False)
            # Stray WAL quarantined as .orphan -> new DB opens cleanly with zero corruption!
            orphans = [f for f in os.listdir(h_wal / ".pnl_journal" / "backups") if ".orphan" in f]
            self.assertTrue(orphans)
            self.assertEqual(
                JournalDB(str(h_wal / ".pnl_journal" / "pnl_journal.db")).get_day_detail("2026-11-23")["daily_note"]["notes"],
                "Clean DB",
            )
            # Legacy .bak skipped (NOT reunited with foreign .bak-wal in backups/)
            self.assertIn("enforcer_journal.db.pre_v2.bak", cw["skipped_existing"])
            self.assertTrue((h_wal / "enforcer_journal.db.pre_v2.bak").is_file())

        # 3. Medium #7: Dual legacy + existing dst emits ONLY refusal notice (never "Migrated active database...")
        h_dual = self.tmp_path / "dual_sb_home"
        h_dual.mkdir()
        JournalDB(str(h_dual / "pnl_journal.db")).save_daily_note("2026-11-24", "Leg1", [], "Calm")
        JournalDB(str(h_dual / "enforcer_journal.db")).save_daily_note("2026-11-24", "Leg2", [], "Calm")
        JournalDB(str(h_dual / ".pnl_journal" / "pnl_journal.db")).save_daily_note("2026-11-24", "Dst", [], "Calm")
        with self._with_sandboxed_home(h_dual):
            pd = prepare_legacy_migration(str(h_dual), migrate_db=True, migrate_aux=False)
            self.assertTrue(any("Refusing to overwrite" in n for n in pd["notices"]))
            self.assertFalse(any("Migrated active database" in n for n in pd["notices"]))

        # 4. Medium #5: `ensure_adapters_current()` detects live creation of `~/.pnl_enforcer/enforcer_config.json`!
        h_live = self.tmp_path / "live_enf_create_home"
        h_live.mkdir()
        with self._with_sandboxed_home(h_live):
            srv, ctx = create_journal_server(db_path=str(self.tmp_path / "live_enf.db"), port=0, max_port_tries=1)
            try:
                self.assertEqual(ctx.get_broker_mode()["mode"], "csv_only")
                self.assertTrue(ctx.schwab_adapter.owns_token)
                # User installs/launches PnL Enforcer -> creates ~/.pnl_enforcer/enforcer_config.json & schwab_token.json
                (h_live / ".pnl_enforcer").mkdir()
                (h_live / ".pnl_enforcer" / "enforcer_config.json").write_text(
                    json.dumps({"brokers": {"SCHWAB": {"app_key": "LIVE_NEW_KEY_123456"}}}), encoding="utf-8"
                )
                (h_live / ".pnl_enforcer" / "schwab_token.json").write_text(
                    json.dumps({"token": {"access_token": "LIVE_NEW_TOK_123456", "expires_at": int(time.time()) + 1200}}),
                    encoding="utf-8",
                )
                ctx.ensure_adapters_current()
                self.assertFalse(ctx.schwab_adapter.owns_token)
                self.assertTrue(ctx.schwab_adapter.allow_shared_token_refresh)
                self.assertTrue(ctx.schwab_adapter.get_status()["ready"])
            finally:
                srv.server_close()


class TestSharedEnforcerSchwabTokenAutoRefresh(SandboxedJournalTestCase):
    """Verifies `.lock`-coordinated Check-Lock-Recheck shared Enforcer `schwab_token.json`
    30-min auto-refresh, verbatim envelope preservation, `st_mtime_ns` hot-reload bump,
    cross-process subprocess lock contention, B1–B7 Council edge cases, and path isolation."""

    def _make_enforcer_files(
        self,
        base_dir: pathlib.Path,
        *,
        access_token: str = "enf_old_access_111111",
        refresh_token: str = "enf_refresh_7d_222222",
        expires_offset_sec: int = -1800,
        wrapped: bool = True,
        float_ts: bool = True,
    ) -> tuple[pathlib.Path, pathlib.Path]:
        enf_dir = base_dir / ".pnl_enforcer"
        enf_dir.mkdir(parents=True, exist_ok=True)
        cfg_p = enf_dir / "enforcer_config.json"
        tok_p = enf_dir / "schwab_token.json"

        cfg_doc = {
            "brokers": {
                "SCHWAB": {
                    "app_key": "ENF_SC_APP_KEY_7777",
                    "app_secret": "ENF_SC_APP_SECRET_8888",
                    "selected_account_id": "ENF_ACCT_HASH_999999999",
                    "cached_accounts": [
                        {"id": "ENF_ACCT_HASH_999999999", "account": "SCHWAB_505", "label": "Schwab (...505)"}
                    ],
                }
            }
        }
        cfg_p.write_text(json.dumps(cfg_doc, indent=2) + "\n", encoding="utf-8")

        now_i = int(time.time())
        c_ts = float(now_i - 7200) + 0.75 if float_ts else (now_i - 7200)
        exp_ts = float(now_i + expires_offset_sec) + 0.25 if float_ts else (now_i + expires_offset_sec)

        if wrapped:
            tok_doc = {
                "creation_timestamp": c_ts,
                "enforcer_meta": {"layout_v": 3, "keep_flag": True},
                "token": {
                    "access_token": access_token,
                    "refresh_token": refresh_token,
                    "token_type": "Bearer",
                    "expires_in": 1800.0 if float_ts else 1800,
                    "expires_at": exp_ts,
                    "scope": "api",
                    "id_token": "orig_id_jwt_token_abc123",
                    "unknown_inner": ["keep", 42],
                },
            }
        else:
            tok_doc = {
                "creation_timestamp": int(now_i - 7200),
                "access_token": access_token,
                "refresh_token": refresh_token,
                "expires_at": int(now_i + expires_offset_sec),
                "flat_custom": "preserve_me",
            }
        tok_p.write_text(json.dumps(tok_doc, indent=2) + "\n", encoding="utf-8")
        return cfg_p, tok_p

    def _mock_schwab_api_one_fill(self, expected_token: str):
        def _http_get(url: str, tok: str):
            self.assertEqual(tok, expected_token)
            if "/accounts/accountNumbers" in url:
                return 200, [{"accountNumber": "99990505", "hashValue": "ENF_ACCT_HASH_999999999"}]
            if "/transactions?" in url:
                return 200, []
            if "/orders?" in url:
                return 200, [
                    {
                        "orderId": 7101,
                        "status": "FILLED",
                        "filledQuantity": 10,
                        "orderLegCollection": [
                            {
                                "legId": 1,
                                "instruction": "BUY",
                                "positionEffect": "OPENING",
                                "instrument": {"assetType": "EQUITY", "symbol": "NVDA"},
                            }
                        ],
                        "orderActivityCollection": [
                            {
                                "activityType": "EXECUTION",
                                "executionType": "FILL",
                                "activityId": 8101,
                                "executionLegs": [
                                    {
                                        "legId": 1,
                                        "quantity": 10,
                                        "price": 135.50,
                                        "time": "2026-12-08T14:35:10+0000",
                                    }
                                ],
                            }
                        ],
                    }
                ]
            return 404, None

        return _http_get

    def test_tripwire_blocks_unmocked_schwab_oauth_post_and_valid_token_is_zero_write(self) -> None:
        # 1. Negative URL guard on real stdlib function still rejects non-Schwab hosts offline
        with self.assertRaises(ValueError):
            _ORIG_DEFAULT_SCHWAB_OAUTH_POST("https://evil.example/v1/oauth/token", {}, {})

        # 2. Module tripwire catches unmocked direct & shared-mode refresh calls (B6)
        res_trip = exchange_schwab_oauth_token(
            grant_type="refresh_token",
            app_key="k123456",
            app_secret="s123456",
            refresh_token="ref_tripwire_123456",
        )
        self.assertFalse(res_trip["ok"])
        self.assertEqual(res_trip["status"], "oauth_network_error")
        self.assertIn("TRIPWIRE", res_trip["message"])

        cfg_p, tok_p = self._make_enforcer_files(self.tmp_path, expires_offset_sec=-900)
        adapter_unmocked = SchwabSyncAdapter(
            token_path=str(tok_p),
            config_path=str(cfg_p),
            allow_shared_token_refresh=True,
            enforcer_running_fn=lambda: False,
        )
        res_unmocked = adapter_unmocked.sync_recent(self.db)
        self.assertFalse(res_unmocked["ok"])
        self.assertEqual(res_unmocked["status"], "oauth_network_error")
        self.assertIn("TRIPWIRE", res_unmocked["message"])
        # Clean up `.lock` created during tripwire verification before testing zero-write fast path
        lock_p = pathlib.Path(f"{tok_p}.lock")
        if lock_p.exists():
            lock_p.unlink()

        # 3. Valid 30-min token fast path: ZERO `.lock` creation, ZERO POSTs, byte-identical files!
        cfg_p2, tok_p2 = self._make_enforcer_files(
            self.tmp_path, access_token="enf_valid_fast_9999", expires_offset_sec=1800
        )
        cfg_before = cfg_p2.read_bytes()
        tok_before = tok_p2.read_bytes()
        post_calls: list = []

        adapter_fast = SchwabSyncAdapter(
            token_path=str(tok_p2),
            config_path=str(cfg_p2),
            allow_shared_token_refresh=True,
            enforcer_running_fn=lambda: False,
            oauth_post_fn=lambda u, h, f: (post_calls.append(f) or (500, {})),
            http_get_fn=self._mock_schwab_api_one_fill("enf_valid_fast_9999"),
        )
        st = adapter_fast.get_status()
        self.assertTrue(st["ready"])
        self.assertEqual(st["status"], "ready")
        self.assertNotIn("ENF_SC_APP_SECRET_8888", json.dumps(st))
        self.assertFalse(pathlib.Path(f"{tok_p2}.lock").exists())

        sync_ok = adapter_fast.sync_recent(self.db)
        self.assertTrue(sync_ok["ok"])
        self.assertEqual(sync_ok["new_fills"], 1)
        self.assertEqual(len(post_calls), 0)
        self.assertFalse(pathlib.Path(f"{tok_p2}.lock").exists())
        self.assertEqual(cfg_p2.read_bytes(), cfg_before)
        self.assertEqual(tok_p2.read_bytes(), tok_before)

    def test_expired_30m_refresh_preserves_wrapped_and_flat_envelopes_advances_future_mtime_and_syncs(self) -> None:
        # Part A: Wrapped envelope with float timestamps + future mtime + unknown keys
        cfg_p, tok_p = self._make_enforcer_files(self.tmp_path, expires_offset_sec=-1200, wrapped=True, float_ts=True)
        cfg_bytes_before = cfg_p.read_bytes()
        orig_doc = json.loads(tok_p.read_text(encoding="utf-8"))
        future_ns = time.time_ns() + 5_000_000_000  # +5s in the future
        os.utime(tok_p, ns=(future_ns, future_ns))
        prev_mt_ns = tok_p.stat().st_mtime_ns

        oauth_posts: list[dict] = []

        def _mock_post_wrapped(url: str, hdrs: dict, form: dict):
            oauth_posts.append(dict(form))
            self.assertEqual(form["grant_type"], "refresh_token")
            self.assertEqual(form["refresh_token"], "enf_refresh_7d_222222")
            return 200, {
                "access_token": "enf_refreshed_access_333333",
                "refresh_token": "enf_refresh_7d_222222",
                "token_type": "Bearer",
                "expires_in": 1800,
                "scope": "api",
                "id_token": "updated_id_jwt_token_xyz789",
            }

        adapter = SchwabSyncAdapter(
            token_path=str(tok_p),
            config_path=str(cfg_p),
            allow_shared_token_refresh=True,
            enforcer_running_fn=lambda: False,
            oauth_post_fn=_mock_post_wrapped,
            http_get_fn=self._mock_schwab_api_one_fill("enf_refreshed_access_333333"),
        )
        # get_status() is 100% read-only (zero POSTs, zero `.lock`) and reports `ready_auto_refresh`
        st = adapter.get_status()
        self.assertTrue(st["ready"])
        self.assertEqual(st["status"], "ready_auto_refresh")
        self.assertEqual(len(oauth_posts), 0)
        self.assertFalse(pathlib.Path(f"{tok_p}.lock").exists())

        res = adapter.sync_recent(self.db)
        self.assertTrue(res["ok"])
        self.assertEqual(res["new_fills"], 1)
        self.assertEqual(len(oauth_posts), 1)
        # `.lock` exists and is NEVER unlinked!
        self.assertTrue(pathlib.Path(f"{tok_p}.lock").is_file())
        # `enforcer_config.json` is byte-for-byte untouched!
        self.assertEqual(cfg_p.read_bytes(), cfg_bytes_before)
        # `st_mtime_ns` strictly advanced beyond the future timestamp so Enforcer hot-reloads!
        self.assertGreater(tok_p.stat().st_mtime_ns, prev_mt_ns)

        new_doc = json.loads(tok_p.read_text(encoding="utf-8"))
        self.assertIs(type(new_doc["creation_timestamp"]), float)
        self.assertEqual(new_doc["creation_timestamp"], orig_doc["creation_timestamp"])
        self.assertEqual(new_doc["enforcer_meta"], {"layout_v": 3, "keep_flag": True})
        self.assertNotIn("refresh_expires_at", new_doc)
        self.assertEqual(new_doc["token"]["access_token"], "enf_refreshed_access_333333")
        self.assertEqual(new_doc["token"]["id_token"], "updated_id_jwt_token_xyz789")
        self.assertEqual(new_doc["token"]["unknown_inner"], ["keep", 42])
        self.assertIs(type(new_doc["token"]["expires_at"]), float)
        self.assertIs(type(new_doc["token"]["expires_in"]), float)

        # Part B: Flat envelope WITHOUT scope/id_token/token_type -> zero optional keys injected (SF1)!
        h_flat = self.tmp_path / "flat_home"
        h_flat.mkdir()
        with mock.patch.dict(os.environ, {"HOME": str(h_flat), "USERPROFILE": str(h_flat)}):
            cfg_f, tok_f = self._make_enforcer_files(h_flat, expires_offset_sec=-1200, wrapped=False, float_ts=False)
            adapter_f = SchwabSyncAdapter(
                token_path=str(tok_f),
                config_path=str(cfg_f),
                allow_shared_token_refresh=True,
                enforcer_running_fn=lambda: False,
                oauth_post_fn=lambda u, h, f: (
                    200,
                    {
                        "access_token": "flat_refreshed_access_444444",
                        "refresh_token": "enf_refresh_7d_222222",
                        "token_type": "Bearer",
                        "expires_in": 1800,
                        "scope": "api",
                        "id_token": "should_never_be_injected",
                    },
                ),
                http_get_fn=self._mock_schwab_api_one_fill("flat_refreshed_access_444444"),
            )
            res_f = adapter_f.sync_recent(self.db)
            self.assertTrue(res_f["ok"])
            flat_after = json.loads(tok_f.read_text(encoding="utf-8"))
            self.assertEqual(
                set(flat_after.keys()),
                {"creation_timestamp", "access_token", "refresh_token", "expires_at", "flat_custom"},
            )
            self.assertIs(type(flat_after["creation_timestamp"]), int)
            self.assertIs(type(flat_after["expires_at"]), int)
            self.assertEqual(flat_after["flat_custom"], "preserve_me")

    def test_cross_process_lock_contention_recovery_and_multithread_subprocess_single_post_race(self) -> None:
        cfg_p, tok_p = self._make_enforcer_files(self.tmp_path, expires_offset_sec=-1200)
        tok_bytes_before = tok_p.read_bytes()
        lock_path = f"{tok_p}.lock"

        holder_script = (
            "import os, sys\n"
            "lp = sys.argv[1]\n"
            "fd = os.open(lp, os.O_CREAT | os.O_RDWR, 0o600)\n"
            "if os.name == 'nt':\n"
            "    import msvcrt\n"
            "    os.lseek(fd, 0, os.SEEK_SET)\n"
            "    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)\n"
            "else:\n"
            "    import fcntl\n"
            "    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
            "sys.stdout.write('LOCKED\\n')\n"
            "sys.stdout.flush()\n"
            "sys.stdin.readline()\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", holder_script, lock_path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ready_line = proc.stdout.readline().strip() if proc.stdout else ""
            self.assertEqual(ready_line, "LOCKED")

            post_calls: list = []
            adapter_busy = SchwabSyncAdapter(
                token_path=str(tok_p),
                config_path=str(cfg_p),
                allow_shared_token_refresh=True,
                shared_lock_timeout_sec=0.2,
                enforcer_running_fn=lambda: False,
                oauth_post_fn=lambda u, h, f: (post_calls.append(1) or (200, {"access_token": "x_should_not_run"})),
            )
            res_busy = adapter_busy.sync_recent(self.db)
            self.assertFalse(res_busy["ok"])
            self.assertEqual(res_busy["status"], "token_lock_busy")
            self.assertEqual(len(post_calls), 0)
            self.assertEqual(tok_p.read_bytes(), tok_bytes_before)
        finally:
            proc.kill()
            proc.wait(timeout=5)
            if proc.stdin:
                proc.stdin.close()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        # After holder crash/kill, OS releases lock -> 2 concurrent threads racing produce strictly 1 POST!
        race_posts: list[int] = []
        race_guard = threading.Lock()
        barrier = threading.Barrier(2)

        def _slow_post(url: str, hdrs: dict, form: dict):
            with race_guard:
                race_posts.append(1)
            time.sleep(0.08)
            return 200, {
                "access_token": "race_winner_access_555555",
                "refresh_token": "enf_refresh_7d_222222",
                "expires_in": 1800,
            }

        results_t: list[dict] = []

        def _worker():
            ad = SchwabSyncAdapter(
                token_path=str(tok_p),
                config_path=str(cfg_p),
                allow_shared_token_refresh=True,
                shared_lock_timeout_sec=5.0,
                enforcer_running_fn=lambda: False,
                oauth_post_fn=_slow_post,
                http_get_fn=self._mock_schwab_api_one_fill("race_winner_access_555555"),
            )
            barrier.wait(timeout=5.0)
            results_t.append(ad.sync_recent(self.db))

        t1 = threading.Thread(target=_worker)
        t2 = threading.Thread(target=_worker)
        t1.start()
        t2.start()
        t1.join(timeout=10.0)
        t2.join(timeout=10.0)
        self.assertEqual(len(results_t), 2)
        self.assertTrue(all(r["ok"] for r in results_t))
        self.assertEqual(len(race_posts), 1)

    def test_401_recheck_zero_post_on_rotated_token_single_post_and_60s_forced_rate_limit(self) -> None:
        # 1. Apparent unexpired token hits 401, but Enforcer already rotated disk token -> 0 POSTs!
        cfg_p, tok_p = self._make_enforcer_files(
            self.tmp_path, access_token="stale_unexpired_1111", expires_offset_sec=1200
        )
        posts_1: list = []
        calls_1 = {"n": 0}

        def _http_rotated_on_401(url: str, tok: str):
            if "/accounts/accountNumbers" in url:
                calls_1["n"] += 1
                if calls_1["n"] == 1:
                    self.assertEqual(tok, "stale_unexpired_1111")
                    # Simulate Enforcer having already refreshed `schwab_token.json` on disk!
                    d = json.loads(tok_p.read_text(encoding="utf-8"))
                    d["token"]["access_token"] = "enforcer_rotated_2222"
                    d["token"]["expires_at"] = float(int(time.time()) + 1800)
                    tok_p.write_text(json.dumps(d, indent=2) + "\n", encoding="utf-8")
                    return 401, None
                self.assertEqual(tok, "enforcer_rotated_2222")
                return 200, [{"accountNumber": "99990505", "hashValue": "ENF_ACCT_HASH_999999999"}]
            return 200, []

        ad1 = SchwabSyncAdapter(
            token_path=str(tok_p),
            config_path=str(cfg_p),
            allow_shared_token_refresh=True,
            enforcer_running_fn=lambda: False,
            oauth_post_fn=lambda u, h, f: (posts_1.append(1) or (500, {})),
            http_get_fn=_http_rotated_on_401,
        )
        r1 = ad1.sync_recent(self.db)
        self.assertTrue(r1["ok"])
        self.assertEqual(len(posts_1), 0)

        # 2. Disk token NOT rotated + persistent 401 -> 1 POST on first sync, then 0 POSTs within 60s rate limit!
        posts_2: list = []
        ad2 = SchwabSyncAdapter(
            token_path=str(tok_p),
            config_path=str(cfg_p),
            allow_shared_token_refresh=True,
            enforcer_running_fn=lambda: False,
            oauth_post_fn=lambda u, h, f: (
                posts_2.append(1)
                or (
                    200,
                    {
                        "access_token": "minted_still_401_3333",
                        "refresh_token": "enf_refresh_7d_222222",
                        "expires_in": 1800,
                    },
                )
            ),
            http_get_fn=lambda u, t: (401, None),
        )
        r2_a = ad2.sync_recent(self.db)
        self.assertFalse(r2_a["ok"])
        self.assertEqual(r2_a["status"], "oauth_auth_rejected")
        self.assertEqual(len(posts_2), 1)

        # Second sync within 60s sees `minted_still_401_3333` was minted <60s ago -> refuses forced re-POST!
        r2_b = ad2.sync_recent(self.db)
        self.assertFalse(r2_b["ok"])
        self.assertEqual(r2_b["status"], "oauth_auth_rejected")
        self.assertEqual(len(posts_2), 1)

    def test_mid_post_toggle_flip_still_commits_minted_token_b1_and_dual_path_lock_b3(self) -> None:
        cfg_p, tok_p = self._make_enforcer_files(self.tmp_path, expires_offset_sec=-1200)
        gate_state = {"enabled": True}

        def _gate_fn():
            return str(tok_p) if gate_state["enabled"] else None

        def _post_flips_toggle(url: str, hdrs: dict, form: dict):
            # Flip toggle OFF mid-POST after gate already approved pre-POST (B1)!
            gate_state["enabled"] = False
            return 200, {
                "access_token": "b1_committed_access_7777",
                "refresh_token": "b1_rotated_refresh_8888",
                "expires_in": 1800,
            }

        ad_b1 = SchwabSyncAdapter(
            token_path=str(tok_p),
            config_path=str(cfg_p),
            allow_shared_token_refresh=True,
            shared_refresh_gate_fn=_gate_fn,
            enforcer_running_fn=lambda: False,
            oauth_post_fn=_post_flips_toggle,
            http_get_fn=self._mock_schwab_api_one_fill("b1_committed_access_7777"),
        )
        res_b1 = ad_b1.sync_recent(self.db)
        self.assertTrue(res_b1["ok"])
        saved_b1 = json.loads(tok_p.read_text(encoding="utf-8"))
        self.assertEqual(saved_b1["token"]["access_token"], "b1_committed_access_7777")
        self.assertEqual(saved_b1["token"]["refresh_token"], "b1_rotated_refresh_8888")

        # B3: Dual-path `~/.pnl_enforcer/schwab_token.json` + legacy `~/schwab_token.json`:
        # refreshing primary does NOT create stray `~/schwab_token.json.lock`, and path mismatch returns `token_path_changed`!
        leg_tok = self.tmp_path / "schwab_token.json"
        leg_tok.write_text(tok_p.read_text(encoding="utf-8"), encoding="utf-8")
        # Expire primary token again
        saved_b1["token"]["expires_at"] = float(int(time.time()) - 600)
        tok_p.write_text(json.dumps(saved_b1, indent=2) + "\n", encoding="utf-8")

        ad_mismatch = SchwabSyncAdapter(
            token_path=str(tok_p),
            config_path=str(cfg_p),
            allow_shared_token_refresh=True,
            shared_refresh_gate_fn=lambda: str(leg_tok),
            enforcer_running_fn=lambda: False,
            oauth_post_fn=lambda u, h, f: (_ for _ in ()).throw(AssertionError("Must abort before POST!")),
        )
        res_mis = ad_mismatch.sync_recent(self.db)
        self.assertFalse(res_mis["ok"])
        self.assertEqual(res_mis["status"], "token_path_changed")
        self.assertFalse(pathlib.Path(f"{leg_tok}.lock").exists())

        ad_dual = SchwabSyncAdapter(
            token_path=str(tok_p),
            config_path=str(cfg_p),
            allow_shared_token_refresh=True,
            shared_refresh_gate_fn=lambda: str(tok_p),
            enforcer_running_fn=lambda: False,
            oauth_post_fn=lambda u, h, f: (
                200,
                {"access_token": "dual_ok_access_9999", "refresh_token": "b1_rotated_refresh_8888", "expires_in": 1800},
            ),
            http_get_fn=self._mock_schwab_api_one_fill("dual_ok_access_9999"),
        )
        self.assertTrue(ad_dual.sync_recent(self.db)["ok"])
        self.assertFalse(pathlib.Path(f"{leg_tok}.lock").exists())

        # When secondary `~/schwab_token.json.lock` ALREADY exists and is held by another process,
        # `_shared_schwab_token_lock` acquires it too and cleanly returns `token_lock_busy`!
        leg_lock_p = f"{leg_tok}.lock"
        sec_holder = (
            "import os, sys\n"
            "lp = sys.argv[1]\n"
            "fd = os.open(lp, os.O_CREAT | os.O_RDWR, 0o600)\n"
            "if os.name == 'nt':\n"
            "    import msvcrt\n"
            "    os.lseek(fd, 0, os.SEEK_SET)\n"
            "    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)\n"
            "else:\n"
            "    import fcntl\n"
            "    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
            "sys.stdout.write('SEC_LOCKED\\n')\n"
            "sys.stdout.flush()\n"
            "sys.stdin.readline()\n"
        )
        d_reexp = json.loads(tok_p.read_text(encoding="utf-8"))
        d_reexp["token"]["expires_at"] = float(int(time.time()) - 600)
        tok_p.write_text(json.dumps(d_reexp, indent=2) + "\n", encoding="utf-8")
        proc_sec = subprocess.Popen(
            [sys.executable, "-c", sec_holder, leg_lock_p],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            self.assertEqual((proc_sec.stdout.readline().strip() if proc_sec.stdout else ""), "SEC_LOCKED")
            ad_dual_busy = SchwabSyncAdapter(
                token_path=str(tok_p),
                config_path=str(cfg_p),
                allow_shared_token_refresh=True,
                shared_lock_timeout_sec=0.2,
                shared_refresh_gate_fn=lambda: str(tok_p),
                enforcer_running_fn=lambda: False,
                oauth_post_fn=lambda u, h, f: (_ for _ in ()).throw(AssertionError("Must not POST while secondary locked!")),
            )
            res_sec_busy = ad_dual_busy.sync_recent(self.db)
            self.assertFalse(res_sec_busy["ok"])
            self.assertEqual(res_sec_busy["status"], "token_lock_busy")
        finally:
            proc_sec.kill()
            proc_sec.wait(timeout=5)
            if proc_sec.stdin:
                proc_sec.stdin.close()
            if proc_sec.stdout:
                proc_sec.stdout.close()
            if proc_sec.stderr:
                proc_sec.stderr.close()

    def test_post_200_replace_failure_unrotated_inmem_and_rotated_recovery_promote_rules_b2(self) -> None:
        cfg_p, tok_p = self._make_enforcer_files(self.tmp_path, expires_offset_sec=-1200)
        enf_dir = tok_p.parent

        # 1. Unrotated `refresh_token` + `os.replace` blocked -> uses in-memory token, unlinks tmp, 0 POST on Sync 2!
        unrot_posts: list = []
        ad_unrot = SchwabSyncAdapter(
            token_path=str(tok_p),
            config_path=str(cfg_p),
            allow_shared_token_refresh=True,
            shared_replace_retries=2,
            shared_replace_delay_sec=0.005,
            enforcer_running_fn=lambda: False,
            oauth_post_fn=lambda u, h, f: (
                unrot_posts.append(1)
                or (
                    200,
                    {
                        "access_token": "inmem_unrot_access_1111",
                        "refresh_token": "enf_refresh_7d_222222",
                        "expires_in": 1800,
                    },
                )
            ),
            http_get_fn=self._mock_schwab_api_one_fill("inmem_unrot_access_1111"),
        )
        with unittest.mock.patch("broker_sync.os.replace", side_effect=PermissionError("locked")):
            r_u1 = ad_unrot.sync_recent(self.db)
            self.assertTrue(r_u1["ok"])
            self.assertTrue(any("in memory" in w for w in r_u1["warnings"]))
            self.assertEqual([n for n in os.listdir(enf_dir) if ".tmp." in n], [])
            r_u2 = ad_unrot.sync_recent(self.db)
            self.assertTrue(r_u2["ok"])
            self.assertEqual(len(unrot_posts), 1)

        with _SHARED_STATE_GUARD:
            _SHARED_INMEM_FALLBACK_CACHE.clear()
            _SHARED_TOKEN_MINTED_AT.clear()

        # 2. Rotated `refresh_token` + `os.replace` blocked -> preserves `0o600` tmp, emits `token_write_error`,
        #    never re-POSTs stale disk refresh_token while blocked, then self-heals on next unlocked sync!
        rot_posts: list = []
        ad_rot = SchwabSyncAdapter(
            token_path=str(tok_p),
            config_path=str(cfg_p),
            allow_shared_token_refresh=True,
            shared_replace_retries=2,
            shared_replace_delay_sec=0.005,
            enforcer_running_fn=lambda: False,
            oauth_post_fn=lambda u, h, f: (
                rot_posts.append(f["refresh_token"])
                or (
                    200,
                    {
                        "access_token": "inmem_rot_access_2222",
                        "refresh_token": "rotated_refresh_NEW_3333",
                        "expires_in": 1800,
                    },
                )
            ),
            http_get_fn=self._mock_schwab_api_one_fill("inmem_rot_access_2222"),
        )
        with unittest.mock.patch("broker_sync.os.replace", side_effect=PermissionError("locked")):
            r_r1 = ad_rot.sync_recent(self.db)
            self.assertTrue(r_r1["ok"])
            self.assertEqual(r_r1.get("write_error_code"), "token_write_error")
            tmps_on_disk = [n for n in os.listdir(enf_dir) if ".tmp." in n]
            self.assertEqual(len(tmps_on_disk), 1)
            # Still blocked on Sync 2 -> reuses in-memory token with ZERO additional POSTs!
            r_r2 = ad_rot.sync_recent(self.db)
            self.assertTrue(r_r2["ok"])
            self.assertEqual(len(rot_posts), 1)

        # Once `os.replace` unblocks, Sync 3 promotes the recovery tmp file onto `schwab_token.json` with 0 POSTs!
        r_r3 = ad_rot.sync_recent(self.db)
        self.assertTrue(r_r3["ok"])
        self.assertEqual(len(rot_posts), 1)
        self.assertEqual([n for n in os.listdir(enf_dir) if ".tmp." in n], [])
        healed_doc = json.loads(tok_p.read_text(encoding="utf-8"))
        self.assertEqual(healed_doc["token"]["refresh_token"], "rotated_refresh_NEW_3333")
        self.assertEqual(healed_doc["token"]["access_token"], "inmem_rot_access_2222")

        # 3. Negative promote guard: an older recovery tmp MUST NEVER overwrite a newer Enforcer login,
        #    and stale (>10m) non-qualifying tmp files are swept cleanly!
        stale_tmp = enf_dir / "schwab_token.json.tmp.99999.88888"
        old_cand = copy.deepcopy(healed_doc)
        old_cand["token"]["access_token"] = "stale_recovery_must_not_win"
        old_cand["token"]["expires_at"] = float(int(time.time()) + 1800)
        stale_tmp.write_text(json.dumps(old_cand, indent=2) + "\n", encoding="utf-8")
        old_ns = time.time_ns() - 700_000_000_000  # 700s (>10 min) ago
        os.utime(stale_tmp, ns=(old_ns, old_ns))

        # Newer Enforcer re-auth on disk (expired 30m so sync enters `.lock` recovery/sweep)
        fresh_login = copy.deepcopy(healed_doc)
        fresh_login["token"]["refresh_token"] = "brand_new_enforcer_login_4444"
        fresh_login["token"]["expires_at"] = float(int(time.time()) - 100)
        tok_p.write_text(json.dumps(fresh_login, indent=2) + "\n", encoding="utf-8")

        ad_guard = SchwabSyncAdapter(
            token_path=str(tok_p),
            config_path=str(cfg_p),
            allow_shared_token_refresh=True,
            enforcer_running_fn=lambda: False,
            oauth_post_fn=lambda u, h, f: (
                self.assertEqual(f["refresh_token"], "brand_new_enforcer_login_4444")
                or (
                    200,
                    {
                        "access_token": "post_relogin_access_5555",
                        "refresh_token": "brand_new_enforcer_login_4444",
                        "expires_in": 1800,
                    },
                )
            ),
            http_get_fn=self._mock_schwab_api_one_fill("post_relogin_access_5555"),
        )
        self.assertTrue(ad_guard.sync_recent(self.db)["ok"])
        self.assertFalse(stale_tmp.exists())
        final_doc = json.loads(tok_p.read_text(encoding="utf-8"))
        self.assertEqual(final_doc["token"]["refresh_token"], "brand_new_enforcer_login_4444")

    def test_legacy_enforcer_open_without_lock_stays_readonly_and_with_lock_refreshes_b7(self) -> None:
        cfg_p, tok_p = self._make_enforcer_files(self.tmp_path, expires_offset_sec=-1200)
        tok_before = tok_p.read_bytes()
        posts: list = []

        ad_live = SchwabSyncAdapter(
            token_path=str(tok_p),
            config_path=str(cfg_p),
            allow_shared_token_refresh=True,
            enforcer_wait_sec=0.01,
            enforcer_running_fn=lambda: True,
            oauth_post_fn=lambda u, h, f: (
                posts.append(1)
                or (
                    200,
                    {
                        "access_token": "modern_live_enforcer_6666",
                        "refresh_token": "enf_refresh_7d_222222",
                        "expires_in": 1800,
                    },
                )
            ),
            http_get_fn=self._mock_schwab_api_one_fill("modern_live_enforcer_6666"),
        )
        # No `.lock` on disk while Enforcer is live -> legacy pre-`.lock` guard stays strictly read-only!
        st_leg = ad_live.get_status()
        self.assertFalse(st_leg["ready"])
        self.assertEqual(st_leg["status"], "token_expired")
        res_leg = ad_live.sync_recent(self.db)
        self.assertFalse(res_leg["ok"])
        self.assertEqual(res_leg["status"], "token_expired")
        self.assertEqual(len(posts), 0)
        self.assertFalse(pathlib.Path(f"{tok_p}.lock").exists())
        self.assertEqual(tok_p.read_bytes(), tok_before)

        # Modern Enforcer creates sibling `.lock` on startup -> Journal coordinates and refreshes cleanly!
        pathlib.Path(f"{tok_p}.lock").write_bytes(b"")
        st_mod = ad_live.get_status()
        self.assertTrue(st_mod["ready"])
        self.assertEqual(st_mod["status"], "ready_auto_refresh")
        res_mod = ad_live.sync_recent(self.db)
        self.assertTrue(res_mod["ok"])
        self.assertEqual(len(posts), 1)

    def test_oauth_error_classification_matrix_invalid_grant_latch_and_server_ui_badges_b5(self) -> None:
        # 1. Exhaustive B5 classification matrix
        cases = [
            ((400, {"error": "invalid_grant"}), "reauth_required", True, False),
            ((400, {"error": "refresh_token_authentication_error"}), "reauth_required", True, False),
            ((400, {"error": "unsupported_token_type"}), "reauth_required", True, False),
            ((400, None), "reauth_required", True, False),
            ((401, {"error": "invalid_client"}), "oauth_client_error", False, False),
            ((403, {"error": "unauthorized_client"}), "oauth_client_error", False, False),
            ((401, None), "oauth_client_error", False, False),
            ((403, None), "oauth_transient_error", False, True),
            ((429, {"error": "rate_limit"}), "oauth_transient_error", False, True),
            ((503, None), "oauth_transient_error", False, True),
            ((200, {}), "oauth_transient_error", False, True),
            ((404, None), "oauth_request_error", False, False),
            ((400, {"error": "invalid_request", "error_description": "bad refresh token param"}), "oauth_request_error", False, False),
        ]
        for (http_c, body_obj), exp_status, exp_inv_grant, exp_transient in cases:
            out = exchange_schwab_oauth_token(
                grant_type="refresh_token",
                app_key="k123456",
                app_secret="s123456",
                refresh_token="r12345678",
                oauth_post_fn=lambda u, h, f, hc=http_c, bo=body_obj: (hc, bo),
            )
            self.assertFalse(out["ok"])
            self.assertEqual(out["status"], exp_status, msg=f"Failed for {(http_c, body_obj)}")
            self.assertEqual(bool(out.get("invalid_grant")), exp_inv_grant, msg=f"Failed for {(http_c, body_obj)}")
            self.assertEqual(bool(out.get("transient")), exp_transient, msg=f"Failed for {(http_c, body_obj)}")

        # 2. Server end-to-end: auto-sync refresh when Enforcer closed >30m, `invalid_grant` latch & clear,
        #    bug_buffer exclusions vs `oauth_request_error` inclusion, and ZERO external URLs on `GET /`!
        cfg_p, tok_p = self._make_enforcer_files(self.tmp_path, expires_offset_sec=-3600)
        bug_buf_p = self.tmp_path / "bug_buf.json"
        oauth_mode = {"mode": "ok", "posts": 0}

        def _server_oauth_post(url: str, hdrs: dict, form: dict):
            oauth_mode["posts"] += 1
            if oauth_mode["mode"] == "ok":
                return 200, {
                    "access_token": "srv_auto_refreshed_8888",
                    "refresh_token": form["refresh_token"],
                    "expires_in": 1800,
                }
            if oauth_mode["mode"] == "invalid_grant":
                return 400, {"error": "refresh_token_authentication_error", "error_description": "7d expired"}
            return 400, {"error": "invalid_request"}

        srv, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            bug_buffer_path=str(bug_buf_p),
            schwab_oauth_post_fn=_server_oauth_post,
            schwab_http_get_fn=self._mock_schwab_api_one_fill("srv_auto_refreshed_8888"),
            enforcer_running_fn=lambda: False,
            sync_cooldown_sec=0.0,
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            # GET / has ZERO external URLs!
            with opener.open(f"{base}/", timeout=3.0) as r_root:
                root_html = r_root.read().decode("utf-8")
            self.assertEqual(re.findall(r"https?://[^\s\"'<>]+", root_html), [])
            self.assertIn("Use PnL Enforcer Credentials", root_html)
            self.assertIn("PnL Enforcer Link (Shared Token Refresh)", root_html)

            # GET /api/settings reports `mode == 'enforcer_readonly'` and `ready_auto_refresh`!
            with opener.open(urllib.request.Request(f"{base}/api/settings", headers=hdrs), timeout=3.0) as rs1:
                snap1 = json.loads(rs1.read().decode("utf-8"))["settings"]
            self.assertEqual(snap1["mode"], "enforcer_readonly")
            self.assertTrue(snap1["schwab"]["status"]["ready"])
            self.assertEqual(snap1["schwab"]["status"]["status"], "ready_auto_refresh")

            # Startup auto-sync (`auto: true`) refreshes 30m token silently and ingests fill!
            with opener.open(
                urllib.request.Request(
                    f"{base}/api/sync-brokers",
                    data=json.dumps({"broker": "SCHWAB", "auto": True}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=3.0,
            ) as ra:
                self.assertEqual(ra.status, 202)
            for _ in range(40):
                with opener.open(urllib.request.Request(f"{base}/api/job-status", headers=hdrs), timeout=3.0) as rj:
                    jd = json.loads(rj.read().decode("utf-8"))["job"]
                    if not jd["running"]:
                        break
                time.sleep(0.03)
            self.assertTrue(jd["result"]["ok"])
            self.assertEqual(jd["result"]["new_fills"], 1)
            self.assertEqual(oauth_mode["posts"], 1)

            # Expire token & trigger 7-day `invalid_grant` -> latches `reauth_required`, does NOT pollute bug_buffer!
            d_exp = json.loads(tok_p.read_text(encoding="utf-8"))
            d_exp["token"]["expires_at"] = float(int(time.time()) - 1200)
            tok_p.write_text(json.dumps(d_exp, indent=2) + "\n", encoding="utf-8")
            oauth_mode["mode"] = "invalid_grant"

            res_ig1 = ctx.schwab_adapter.sync_recent(self.db)
            self.assertFalse(res_ig1["ok"])
            self.assertEqual(res_ig1["status"], "reauth_required")
            self.assertIn("RE-AUTH NEEDED", res_ig1["message"])
            self.assertEqual(oauth_mode["posts"], 2)

            # `get_status()` now honors the latch -> `ready: False, status: 'reauth_required'` -> auto-sync skips!
            st_latched = ctx.schwab_adapter.get_status()
            self.assertFalse(st_latched["ready"])
            self.assertEqual(st_latched["status"], "reauth_required")
            # Immediate manual retry within 600s cooldown also honors latch (0 extra POSTs)!
            res_ig2 = ctx.schwab_adapter.sync_recent(self.db)
            self.assertEqual(res_ig2["status"], "reauth_required")
            self.assertEqual(oauth_mode["posts"], 2)

            # User re-authenticates in PnL Enforcer (new `refresh_token` hash) -> latch clears immediately!
            d_exp["token"]["refresh_token"] = "fresh_7d_relogin_refresh_9999"
            tok_p.write_text(json.dumps(d_exp, indent=2) + "\n", encoding="utf-8")
            st_cleared = ctx.schwab_adapter.get_status()
            self.assertTrue(st_cleared["ready"])
            self.assertEqual(st_cleared["status"], "ready_auto_refresh")

            # `oauth_request_error` DOES reach `bug_buffer` (unlike `reauth_required`)!
            oauth_mode["mode"] = "bad_req"
            with opener.open(
                urllib.request.Request(
                    f"{base}/api/sync-brokers",
                    data=json.dumps({"broker": "SCHWAB", "auto": False}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=3.0,
            ) as rb:
                self.assertEqual(rb.status, 202)
            for _ in range(40):
                with opener.open(urllib.request.Request(f"{base}/api/job-status", headers=hdrs), timeout=3.0) as rj2:
                    jd2 = json.loads(rj2.read().decode("utf-8"))["job"]
                    if not jd2["running"]:
                        break
                time.sleep(0.03)
            buf_txt = bug_buf_p.read_text(encoding="utf-8") if bug_buf_p.is_file() else ""
            self.assertIn("schwab_oauth_request_error", buf_txt)
            self.assertNotIn("reauth_required", buf_txt)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_adversarial_path_and_schema_isolation_guards(self) -> None:
        cfg_p, tok_p = self._make_enforcer_files(self.tmp_path, expires_offset_sec=-600)
        cfg_before = cfg_p.read_bytes()
        tok_before = tok_p.read_bytes()
        existing_doc = json.loads(tok_before.decode("utf-8"))

        # 1.Mutually exclusive flags raise ValueError; environment issues in __init__ degrade read-only without crashing!
        with self.assertRaises(ValueError):
            SchwabSyncAdapter(token_path=str(tok_p), config_path=str(cfg_p), owns_token=True, allow_shared_token_refresh=True)
        bad_env_ad = SchwabSyncAdapter(
            token_path=str(cfg_p),
            config_path=str(cfg_p),
            allow_shared_token_refresh=True,
        )
        self.assertTrue(bool(bad_env_ad._shared_refresh_disabled_reason))
        self.assertFalse(bad_env_ad._is_shared_refresh_active())

        # 2. `use_enforcer_credentials_enabled=False` -> hard PermissionError on both lock and dedicated writer!
        valid_merged = _merge_refreshed_schwab_token_envelope(
            existing_doc,
            {
                "access_token": "valid_new_access_123456",
                "refresh_token": "enf_refresh_7d_222222",
                "expires_in": 1800,
                "expires_at": int(time.time()) + 1800,
            },
        )
        with self.assertRaises(PermissionError):
            with _shared_schwab_token_lock(
                str(tok_p),
                expected_token_path=str(tok_p),
                config_path=str(cfg_p),
                use_enforcer_credentials_enabled=False,
            ):
                pass
        with self.assertRaises(PermissionError):
            _write_shared_enforcer_schwab_token_atomic(
                str(tok_p),
                valid_merged,
                expected_token_path=str(tok_p),
                config_path=str(cfg_p),
                use_enforcer_credentials_enabled=False,
                existing_doc=existing_doc,
            )

        # 3. Forbidden paths (`enforcer_config.json`, `conf/token.txt`, `~/.pnl_enforcer/sub/schwab_token.json`, ADS, symlink/junction)
        sub_dir = tok_p.parent / "sub"
        sub_dir.mkdir()
        sub_tok = sub_dir / "schwab_token.json"
        sub_tok.write_bytes(tok_before)
        wb_conf = self.tmp_path / "conf"
        wb_conf.mkdir()
        wb_tok = wb_conf / "token.txt"
        wb_tok.write_text("wb_secret_token_123456\n", encoding="utf-8")

        for bad_target in (str(cfg_p), str(wb_tok), str(sub_tok)):
            with self.assertRaises(PermissionError, msg=f"Must block {bad_target}"):
                _write_shared_enforcer_schwab_token_atomic(
                    bad_target,
                    valid_merged,
                    expected_token_path=bad_target,
                    config_path=str(cfg_p),
                    use_enforcer_credentials_enabled=True,
                    existing_doc=existing_doc,
                )

        if os.name == "nt":
            with self.assertRaises(PermissionError):
                _assert_allowed_shared_enforcer_token_path(
                    f"{tok_p}::$DATA",
                    expected_token_path=str(tok_p),
                    config_path=str(cfg_p),
                )

        # Optional junction / directory symlink guard check
        junc_dir = self.tmp_path / "junc_enf"
        made_junc = False
        try:
            os.symlink(str(tok_p.parent), str(junc_dir), target_is_directory=True)
            made_junc = True
        except OSError:
            if os.name == "nt":
                cp = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(junc_dir), str(tok_p.parent)],
                    capture_output=True,
                    timeout=5,
                )
                made_junc = cp.returncode == 0 and junc_dir.exists()
        if made_junc:
            try:
                junc_tok = junc_dir / "schwab_token.json"
                with self.assertRaises(PermissionError):
                    _assert_allowed_shared_enforcer_token_path(
                        str(junc_tok),
                        expected_token_path=str(junc_tok),
                        config_path=str(cfg_p),
                        require_exists=True,
                    )
            finally:
                try:
                    os.rmdir(str(junc_dir)) if os.name == "nt" else os.unlink(str(junc_dir))
                except OSError:
                    pass

        # 4. Schema & strict structural diff rejections (hybrid doc, non-numeric expires_at, mutated creation_timestamp,
        #    injected key, deleted key, int-vs-float drift, NaN)
        with self.assertRaises(ValueError):
            _locate_schwab_token_dict({"access_token": "top", "token": {"access_token": "nested"}})
        with self.assertRaises(ValueError):
            _locate_schwab_token_dict({"token": {"access_token": "abcdefgh", "expires_at": "bad_str"}})

        mut_ctime = copy.deepcopy(valid_merged)
        mut_ctime["creation_timestamp"] = int(existing_doc["creation_timestamp"])  # float -> int type drift!
        with self.assertRaises(ValueError):
            _validate_shared_schwab_token_schema(mut_ctime, existing_doc=existing_doc)

        inj_top = copy.deepcopy(valid_merged)
        inj_top["injected_top"] = 1
        with self.assertRaises(ValueError):
            _validate_shared_schwab_token_schema(inj_top, existing_doc=existing_doc)

        inj_inner = copy.deepcopy(valid_merged)
        inj_inner["token"]["injected_inner"] = "nope"
        with self.assertRaises(ValueError):
            _validate_shared_schwab_token_schema(inj_inner, existing_doc=existing_doc)

        del_inner = copy.deepcopy(valid_merged)
        del del_inner["token"]["unknown_inner"]
        with self.assertRaises(ValueError):
            _validate_shared_schwab_token_schema(del_inner, existing_doc=existing_doc)

        nan_doc = copy.deepcopy(valid_merged)
        nan_doc["token"]["expires_at"] = float("nan")
        with self.assertRaises(ValueError):
            _validate_shared_schwab_token_schema(nan_doc, existing_doc=existing_doc)

        self.assertEqual(cfg_p.read_bytes(), cfg_before)
        self.assertEqual(tok_p.read_bytes(), tok_before)

        # 5. Audit L2: Calling `_write_shared_enforcer_schwab_token_atomic` WITHOUT holding `_shared_schwab_token_lock`
        #    MUST raise `PermissionError` even when flag and path are valid!
        with self.assertRaises(PermissionError):
            _write_shared_enforcer_schwab_token_atomic(
                str(tok_p),
                valid_merged,
                expected_token_path=str(tok_p),
                config_path=str(cfg_p),
                use_enforcer_credentials_enabled=True,
                existing_doc=existing_doc,
            )
        self.assertEqual(tok_p.read_bytes(), tok_before)

    def test_cold_audit_h1_m1_m2_l1_restart_recovery_mid_sync_401_oserror_and_prelock_gate(self) -> None:
        cfg_p, tok_p = self._make_enforcer_files(self.tmp_path, expires_offset_sec=-1200)
        enf_dir = tok_p.parent

        # 1. Audit L1: Pre-lock `shared_refresh_gate_fn` returning `None` must NOT create `<token_path>.lock`!
        ad_gate_off = SchwabSyncAdapter(
            token_path=str(tok_p),
            config_path=str(cfg_p),
            allow_shared_token_refresh=True,
            shared_refresh_gate_fn=lambda: None,
            enforcer_running_fn=lambda: False,
        )
        res_off = ad_gate_off.sync_recent(self.db)
        self.assertFalse(res_off["ok"])
        self.assertFalse(pathlib.Path(f"{tok_p}.lock").exists())

        # 2. Audit H1: Staged rotated `.tmp` survives PnL Journal restart (`_SHARED_INMEM_FALLBACK_CACHE` cleared)
        #    while `os.replace` stays blocked — ZERO POSTs of revoked `disk_refresh`, and if staged `.tmp` also
        #    expires while `os.replace` is STILL blocked, returns `token_write_error` without clobbering `.tmp`!
        rot_posts: list[str] = []
        ad_h1 = SchwabSyncAdapter(
            token_path=str(tok_p),
            config_path=str(cfg_p),
            allow_shared_token_refresh=True,
            shared_replace_retries=2,
            shared_replace_delay_sec=0.005,
            enforcer_running_fn=lambda: False,
            oauth_post_fn=lambda u, h, f: (
                rot_posts.append(f["refresh_token"])
                or (
                    200,
                    {
                        "access_token": "h1_rot_access_1111",
                        "refresh_token": "h1_rot_refresh_NEW_2222",
                        "expires_in": 1800,
                    },
                )
            ),
            http_get_fn=self._mock_schwab_api_one_fill("h1_rot_access_1111"),
        )
        with mock.patch("broker_sync.os.replace", side_effect=PermissionError("still_locked")):
            self.assertTrue(ad_h1.sync_recent(self.db)["ok"])
            self.assertEqual(len(rot_posts), 1)
            tmps = [enf_dir / n for n in os.listdir(enf_dir) if ".tmp." in n]
            self.assertEqual(len(tmps), 1)
            staged_tmp = tmps[0]

            # Simulate full PnL Journal process restart -> in-memory cache is cold!
            with _SHARED_STATE_GUARD:
                _SHARED_INMEM_FALLBACK_CACHE.clear()
                _SHARED_TOKEN_MINTED_AT.clear()

            # Sync after restart recovers `h1_rot_access_1111` directly from `staged_tmp` with 0 POSTs!
            r_restart = ad_h1.sync_recent(self.db)
            self.assertTrue(r_restart["ok"])
            self.assertEqual(len(rot_posts), 1)
            self.assertTrue(staged_tmp.is_file())

            # Now expire `staged_tmp`'s 30m `access_token` while `os.replace` is STILL blocked (keeping mtime > disk):
            with _SHARED_STATE_GUARD:
                _SHARED_INMEM_FALLBACK_CACHE.clear()
            st_doc = json.loads(staged_tmp.read_text(encoding="utf-8"))
            st_doc["token"]["expires_at"] = float(int(time.time()) - 120)
            staged_tmp.write_text(json.dumps(st_doc, indent=2) + "\n", encoding="utf-8")
            bump_ns = tok_p.stat().st_mtime_ns + 50_000_000
            os.utime(staged_tmp, ns=(bump_ns, bump_ns))

            r_blocked_exp = ad_h1.sync_recent(self.db)
            self.assertFalse(r_blocked_exp["ok"])
            self.assertEqual(r_blocked_exp["status"], "token_write_error")
            self.assertEqual(len(rot_posts), 1)  # NEVER sent revoked `disk_refresh`!
            self.assertTrue(staged_tmp.is_file())  # NEVER deleted `staged_tmp`!
            self.assertEqual(
                json.loads(staged_tmp.read_text(encoding="utf-8"))["token"]["refresh_token"],
                "h1_rot_refresh_NEW_2222",
            )

        # Unblock `os.replace` -> next sync promotes `staged_tmp` (now on disk with `h1_rot_refresh_NEW_2222`),
        # sees its 30m access_token is expired, and refreshes using `h1_rot_refresh_NEW_2222`!
        ad_healed = SchwabSyncAdapter(
            token_path=str(tok_p),
            config_path=str(cfg_p),
            allow_shared_token_refresh=True,
            enforcer_running_fn=lambda: False,
            oauth_post_fn=lambda u, h, f: (
                rot_posts.append(f["refresh_token"])
                or (
                    200,
                    {
                        "access_token": "h1_healed_access_3333",
                        "refresh_token": "h1_rot_refresh_NEW_2222",
                        "expires_in": 1800,
                    },
                )
            ),
            http_get_fn=self._mock_schwab_api_one_fill("h1_healed_access_3333"),
        )
        self.assertTrue(ad_healed.sync_recent(self.db)["ok"])
        self.assertEqual(rot_posts[-1], "h1_rot_refresh_NEW_2222")
        self.assertFalse(staged_tmp.exists())

        # 3. Audit M1: Mid-sync HTTP 401 on `/transactions` where refresh fails (`invalid_grant`) MUST return
        #    `ok: False, status: 'reauth_required'` instead of swallowing the error as a green 0-fill sync!
        def _http_tx_401(url: str, tok: str):
            if "/accounts/accountNumbers" in url:
                return 200, [{"accountNumber": "99990505", "hashValue": "ENF_ACCT_HASH_999999999"}]
            if "/transactions?" in url:
                return 401, None
            return 200, []

        ad_m1 = SchwabSyncAdapter(
            token_path=str(tok_p),
            config_path=str(cfg_p),
            allow_shared_token_refresh=True,
            enforcer_running_fn=lambda: False,
            oauth_post_fn=lambda u, h, f: (400, {"error": "invalid_grant"}),
            http_get_fn=_http_tx_401,
        )
        with _SHARED_STATE_GUARD:
            _SHARED_TOKEN_MINTED_AT.clear()
        res_m1 = ad_m1.sync_recent(self.db)
        self.assertFalse(res_m1["ok"])
        self.assertEqual(res_m1["status"], "reauth_required")

        # 4. Audit M2: Non-`PermissionError` `OSError` when opening `.lock` returns `token_write_error` cleanly
        #    with zero raw file-path leak!
        with _SHARED_STATE_GUARD:
            _SHARED_REFRESH_INVALID_GRANT.clear()
        d_exp2 = json.loads(tok_p.read_text(encoding="utf-8"))
        d_exp2["token"]["expires_at"] = float(int(time.time()) - 900)
        tok_p.write_text(json.dumps(d_exp2, indent=2) + "\n", encoding="utf-8")

        orig_os_open = os.open

        def _failing_lock_open(p_arg, flags, *a, **kw):
            if str(p_arg).endswith(".lock"):
                raise OSError(errno.ENOSPC, "No space left on device", str(p_arg))
            return orig_os_open(p_arg, flags, *a, **kw)

        with mock.patch("broker_sync.os.open", side_effect=_failing_lock_open):
            res_m2 = ad_healed.sync_recent(self.db)
        self.assertFalse(res_m2["ok"])
        self.assertEqual(res_m2["status"], "token_write_error")
        self.assertNotIn(str(self.tmp_path), res_m2["message"])


class TestMultiAccountSyncSwingExclusionsManualFeesAndAiPaste(SandboxedJournalTestCase):
    """End-to-end verification of:
    1. Multi-account Schwab & Webull sync filtering, catalog union, cached-vs-live key matching,
       B1 3-digit Schwab collision guard, and pre-rekey Webull `all_accounts_disabled` short-circuit.
    2. Sync-proof trade ignore, ticker ignore (`VOO`), wall-clock-free `ignore_swing_trades`,
       sync-proof trade delete tombstones, B3 strict 3-tier `OPEN`+`CLOSED` re-anchoring,
       `.prev` v2.3.0 rollback self-heal with `SCHEMA_VERSION == 2`, and AI prompt exclusion.
    3. Manual commission & fee overrides (`CLOSED` pro-rata penny reconciliation across Calendar,
       Day Drill-Down, and Detailed Stats; `409` on `OPEN` trades; `reset_fees` broker restore).
    4. Handoff AI review paste dedupe, `ALL DATES` multi-account visibility, and CSRF reload stash."""

    @staticmethod
    def _mk_exec(
        account: str,
        utc_iso: str,
        et_str: str,
        symbol: str,
        side: str,
        qty: str,
        price: str,
        *,
        underlying: Optional[str] = None,
        asset_type: str = "EQUITY",
        multiplier: str = "1",
        comm: Optional[str] = "0.0000",
        fees: Optional[str] = "0.0000",
        fees_status: str = "final",
        source: str = "schwab_tx",
        source_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        sk = source_key or f"{source}|{account}|{symbol}|{side}|{utc_iso}|{qty}|{price}"
        return {
            "account": account,
            "exec_time_utc": utc_iso,
            "exec_time_et": et_str,
            "trade_date_et": et_str[:10],
            "symbol": symbol,
            "underlying": underlying or symbol.split(" ")[0],
            "asset_type": asset_type,
            "multiplier": multiplier,
            "side": side,
            "pos_effect": "AUTO",
            "qty": Decimal(qty),
            "price": Decimal(price),
            "commission": Decimal(comm) if comm is not None else None,
            "fees": Decimal(fees) if fees is not None else None,
            "fees_status": fees_status,
            "source": source,
            "source_key": sk,
            "raw_ref": sk,
        }

    def test_multi_account_schwab_and_webull_sync_filtering_collision_guard_and_catalog_union(self) -> None:
        enf_dir = self.tmp_path / ".pnl_enforcer"
        enf_dir.mkdir(parents=True, exist_ok=True)
        enf_cfg = enf_dir / "enforcer_config.json"
        enf_tok = enf_dir / "schwab_token.json"
        j_cfg = self.tmp_path / "pnl_journal_config.json"

        # Enforcer has 2 Schwab accounts cached (`...101` active in Enforcer, `...202 (401k)` inactive)
        enf_cfg_doc = {
            "brokers": {
                "SCHWAB": {
                    "app_key": "ENF_SC_KEY_123456",
                    "app_secret": "ENF_SC_SEC_654321",
                    "selected_account_id": "HASH_ACCT_101",
                    "cached_accounts": [
                        {"id": "HASH_ACCT_101", "label": "Schwab (...101)"},
                        {"id": "HASH_ACCT_202", "label": "Schwab ...202 (401k)"},
                    ],
                },
                "WEBULL": {
                    "app_key": "ENF_WB_KEY_111",
                    "app_secret": "ENF_WB_SEC_222",
                    "selected_account_id": "WB_RAW_ACCT_ALPHA",
                    "cached_accounts": [
                        {"id": "WB_RAW_ACCT_ALPHA", "label": "Webull Margin"},
                    ],
                },
            }
        }
        enf_cfg_bytes = (json.dumps(enf_cfg_doc, indent=2) + "\n").encode("utf-8")
        enf_cfg.write_bytes(enf_cfg_bytes)
        now_ts = int(time.time())
        enf_tok.write_text(
            json.dumps(
                {
                    "creation_timestamp": now_ts - 60,
                    "token": {
                        "access_token": "valid_multi_sc_tok",
                        "refresh_token": "valid_multi_sc_ref",
                        "expires_at": now_ts + 1500,
                    },
                }
            ),
            encoding="utf-8",
        )
        enf_cfg_mtime_before = enf_cfg.stat().st_mtime_ns

        tx_today = now_et_date_str()

        def _mock_sc_http(url: str, tok: str):
            if "/accounts/accountNumbers" in url:
                return 200, [
                    {"accountNumber": "99990101", "hashValue": "HASH_ACCT_101"},
                    {"accountNumber": "88880202", "hashValue": "HASH_ACCT_202"},
                ]
            if "/accounts/HASH_ACCT_101/transactions" in url:
                return 200, [
                    {
                        "type": "TRADE",
                        "activityId": "500101",
                        "time": f"{tx_today}T14:35:00Z",
                        "orderId": "9101",
                        "fees": {"commission": 0.0, "regFee": 0.02},
                        "transferItems": [
                            {
                                "instrument": {"assetType": "EQUITY", "symbol": "SPY"},
                                "amount": 10,
                                "price": 500.0,
                            }
                        ],
                    }
                ]
            if "/accounts/HASH_ACCT_202/transactions" in url:
                return 200, [
                    {
                        "type": "TRADE",
                        "activityId": "500202",
                        "time": f"{tx_today}T14:40:00Z",
                        "orderId": "9202",
                        "fees": {"commission": 0.0, "regFee": 0.02},
                        "transferItems": [
                            {
                                "instrument": {"assetType": "EQUITY", "symbol": "QQQ"},
                                "amount": 5,
                                "price": 450.0,
                            }
                        ],
                    }
                ]
            return 200, []

        ad = SchwabSyncAdapter(
            token_path=str(enf_tok),
            config_path=str(enf_cfg),
            http_get_fn=_mock_sc_http,
            enforcer_running_fn=lambda: False,
            owns_token=False,
        )

        # 1. Default (`disabled_accounts=None`) syncs BOTH Schwab accounts even though `selected_account_id` is HASH_ACCT_101!
        r_both = ad.sync_recent(self.db, lookback_days=7)
        self.assertTrue(r_both["ok"])
        self.assertEqual(r_both["new_fills"], 2)
        self.assertEqual(sorted(r_both["synced_accounts"]), ["SCHWAB_101", "SCHWAB_202"])
        self.assertEqual(sorted(self.db.list_accounts()), ["SCHWAB_101", "SCHWAB_202"])
        # Zero writes to `enforcer_config.json`!
        self.assertEqual(enf_cfg.read_bytes(), enf_cfg_bytes)
        self.assertEqual(enf_cfg.stat().st_mtime_ns, enf_cfg_mtime_before)

        # 2. Cached-vs-live key divergence guard (`Q3`): cached label `"Schwab ...202 (401k)"` canonicalizes
        #    to `SCHWAB_401` whereas live `accountNumber` `"88880202"` canonicalizes to `SCHWAB_202`.
        #    Unchecking EITHER `SCHWAB_401` or `SCHWAB_202` must skip `HASH_ACCT_202`!
        db2 = JournalDB(str(self.tmp_path / "diverge_check.db"))
        r_skip_cached = ad.sync_recent(db2, lookback_days=7, disabled_accounts=["SCHWAB_401"])
        self.assertTrue(r_skip_cached["ok"])
        self.assertEqual(r_skip_cached["synced_accounts"], ["SCHWAB_101"])
        self.assertEqual(db2.list_accounts(), ["SCHWAB_101"])

        r_skip_all_sc = ad.sync_recent(db2, lookback_days=7, disabled_accounts=["SCHWAB_101", "SCHWAB_202"])
        self.assertFalse(r_skip_all_sc["ok"])
        self.assertEqual(r_skip_all_sc["status"], "all_accounts_disabled")

        # 3. B1 duplicate last-3-digit suffix collision guard (`11111333` vs `22222333` -> both `SCHWAB_333`):
        queried_urls: List[str] = []

        def _mock_collision_http(url: str, tok: str):
            queried_urls.append(url)
            if "/accounts/accountNumbers" in url:
                return 200, [
                    {"accountNumber": "11111333", "hashValue": "HASH_ACCT_101"},
                    {"accountNumber": "22222333", "hashValue": "HASH_COLLIDE_B"},
                ]
            return 200, []

        ad_col = SchwabSyncAdapter(
            token_path=str(enf_tok),
            config_path=str(enf_cfg),
            http_get_fn=_mock_collision_http,
            enforcer_running_fn=lambda: False,
            owns_token=False,
        )
        r_col = ad_col.sync_recent(db2, lookback_days=7)
        self.assertTrue(r_col["ok"])
        self.assertTrue(any("HASH_ACCT_101/transactions" in u for u in queried_urls))
        self.assertFalse(any("HASH_COLLIDE_B/transactions" in u for u in queried_urls))
        self.assertTrue(any("share suffix SCHWAB_333" in w for w in r_col["warnings"]))

        # When `selected_hash` is NOT in the colliding group (or disabled), returns `account_suffix_collision` cleanly
        r_col_blocked = ad_col.sync_recent(db2, lookback_days=7, disabled_accounts=["SCHWAB_333"])
        self.assertFalse(r_col_blocked["ok"])
        self.assertEqual(r_col_blocked["status"], "all_accounts_disabled")

        # 4. Webull `all_accounts_disabled` short-circuits BEFORE `WEBULL_DEFAULT` auto-rekey!
        db_wb = JournalDB(str(self.tmp_path / "wb_pre_rekey.db"))
        db_wb.ingest_executions(
            [
                self._mk_exec(
                    "WEBULL_DEFAULT",
                    "2026-12-04T15:00:00Z",
                    "2026-12-04 10:00:00",
                    "AMD",
                    "BUY",
                    "10",
                    "140.00",
                    comm=None,
                    fees=None,
                    fees_status="provisional",
                    source="webull_csv",
                )
            ],
            source_label="webull_csv",
        )
        wb_canon = canonicalize_webull_account("WB_RAW_ACCT_ALPHA")
        wb_ad = broker_sync.WebullSyncAdapter(
            config_path=str(enf_cfg),
            http_get_fn=lambda *a, **k: (_ for _ in ()).throw(AssertionError("Must not call Webull HTTP when disabled!")),
            enforcer_running_fn=lambda: False,
        )
        r_wb_dis = wb_ad.sync_recent(db_wb, lookback_days=7, disabled_accounts=[wb_canon])
        self.assertFalse(r_wb_dis["ok"])
        self.assertEqual(r_wb_dis["status"], "all_accounts_disabled")
        # `WEBULL_DEFAULT` was NOT rekeyed while account was disabled!
        self.assertEqual(db_wb.list_accounts(), ["WEBULL_DEFAULT"])

        # 5. `build_accounts_catalog()` unions Schwab `cached_accounts` even on an empty DB!
        db_empty = JournalDB(str(self.tmp_path / "empty_cat.db"))
        srv, ctx = create_journal_server(
            db_path=db_empty.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(j_cfg),
            config_path=str(enf_cfg),
            token_path=str(enf_tok),
        )
        srv.server_close()
        cat, _ = ctx.build_accounts_catalog()
        cat_keys = [c["account"] for c in cat]
        self.assertIn("SCHWAB", cat_keys)
        self.assertIn("SCHWAB_101", cat_keys)
        self.assertIn(wb_canon, cat_keys)

        # 6. Cold Audit Regressions:
        #    (a) Pre-discovery SQLite DB second account (`SCHWAB_303`) prevents false `all_accounts_disabled`
        #        when `enforcer_config.json` only cached a single account (`Individual` -> `SCHWAB_<8hex>`)!
        enf_nondigit_cfg = enf_dir / "enf_nondigit_cfg.json"
        enf_nondigit_cfg.write_text(
            json.dumps(
                {
                    "brokers": {
                        "SCHWAB": {
                            "app_key": "ENF_SC_KEY_123456",
                            "app_secret": "ENF_SC_SEC_654321",
                            "selected_account_id": "HASH_ACCT_101",
                            "cached_accounts": [{"id": "HASH_ACCT_101", "label": "Individual"}],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        db_with_csv = JournalDB(str(self.tmp_path / "with_csv_second_acct.db"))
        db_with_csv.ingest_executions(
            [self._mk_exec("SCHWAB_303", "2026-12-01T15:00:00Z", "2026-12-01 10:00:00", "SPY", "BUY", "10", "500.00")],
            source_label="tos_csv",
        )
        j_cfg_nd = self.tmp_path / "j_cfg_nd.json"
        srv_nd, ctx_nd = create_journal_server(
            db_path=db_with_csv.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(j_cfg_nd),
            config_path=str(enf_nondigit_cfg),
            token_path=str(enf_tok),
        )
        srv_nd.server_close()
        nondigit_key = canonicalize_account("Individual", "SCHWAB")
        pre_keys = ctx_nd.known_sync_account_keys_for_broker("SCHWAB", ctx_nd.schwab_adapter.get_status())
        self.assertEqual(pre_keys, {nondigit_key, "SCHWAB_303"})
        #    (b) Once live discovery persists `SCHWAB_101` + `SCHWAB_303`, the non-digit `SCHWAB_<8hex>`
        #        placeholder is superseded cleanly with zero phantom duplicate checkboxes!
        ctx_nd.persist_discovered_broker_accounts(
            "SCHWAB",
            [
                {"account": "SCHWAB_101", "label": "Schwab (...101)"},
                {"account": "SCHWAB_303", "label": "Schwab (...303)"},
            ],
        )
        cat_nd, _ = ctx_nd.build_accounts_catalog()
        sc_syncables = [c["account"] for c in cat_nd if c["broker"] == "SCHWAB" and c["sync_capable"]]
        self.assertEqual(sc_syncables, ["SCHWAB_101", "SCHWAB_303"])
        self.assertNotIn(nondigit_key, [c["account"] for c in cat_nd])
        snap_nd = ctx_nd.build_settings_snapshot()
        self.assertEqual([a["account"] for a in snap_nd["schwab"]["accounts"]], ["SCHWAB_101", "SCHWAB_303"])

    def test_sync_proof_ignore_swing_ticker_rules_delete_tombstones_open_binding_and_ai_prompt_exclusion(self) -> None:
        # Seed Day 1 (`2026-12-01`):
        #   - SPY intraday winner (+$100 net)
        #   - TSLA intraday loser (-$50 net)
        #   - VOO OPEN parked swing (`BUY 50 VOO @ $540.00`, not closed yet!)
        #   - AAPL multi-day swing (`BUY 20 AAPL @ $200.00` on 12-01, `SELL 20 AAPL @ $210.00` on 12-02 -> +$200)
        #   - NVDA intraday loser (-$80 net) that user will DELETE
        day1_execs = [
            self._mk_exec("SCHWAB_101", "2026-12-01T14:35:00Z", "2026-12-01 09:35:00", "SPY", "BUY", "100", "500.00", comm="0.50", fees="0.00"),
            self._mk_exec("SCHWAB_101", "2026-12-01T14:50:00Z", "2026-12-01 09:50:00", "SPY", "SELL", "100", "501.01", comm="0.50", fees="0.00"),
            self._mk_exec("SCHWAB_101", "2026-12-01T15:05:00Z", "2026-12-01 10:05:00", "TSLA", "BUY", "50", "250.00", comm="0.00", fees="0.00"),
            self._mk_exec("SCHWAB_101", "2026-12-01T15:20:00Z", "2026-12-01 10:20:00", "TSLA", "SELL", "50", "249.00", comm="0.00", fees="0.00"),
            self._mk_exec("SCHWAB_101", "2026-12-01T15:30:00Z", "2026-12-01 10:30:00", "QCOM", "BUY", "50", "160.00", comm="0.00", fees="0.00"),
            self._mk_exec("SCHWAB_101", "2026-12-01T15:40:00Z", "2026-12-01 10:40:00", "QCOM", "SELL", "50", "159.20", comm="0.00", fees="0.00"),
            self._mk_exec("SCHWAB_101", "2026-12-01T16:00:00Z", "2026-12-01 11:00:00", "VOO", "BUY", "50", "540.00", comm="0.00", fees="0.00"),
            self._mk_exec("SCHWAB_101", "2026-12-01T17:00:00Z", "2026-12-01 12:00:00", "AAPL", "BUY", "20", "200.00", comm="0.00", fees="0.00"),
            self._mk_exec("SCHWAB_101", "2026-12-01T18:00:00Z", "2026-12-01 13:00:00", "NVDA", "BUY", "40", "130.00", comm="0.00", fees="0.00"),
            self._mk_exec("SCHWAB_101", "2026-12-01T18:10:00Z", "2026-12-01 13:10:00", "NVDA", "SELL", "40", "128.00", comm="0.00", fees="0.00"),
            self._mk_exec("SCHWAB_101", "2026-12-02T15:10:00Z", "2026-12-02 10:10:00", "AAPL", "SELL", "20", "210.00", comm="0.00", fees="0.00"),
        ]
        self.db.ingest_executions(day1_execs, source_label="schwab_api")

        d1 = self.db.get_day_detail("2026-12-01")
        open_voo = [op for op in d1["open_positions"] if op["symbol"] == "VOO"]
        self.assertEqual(len(open_voo), 1)
        voo_tid = open_voo[0]["trade_id"]
        self.assertFalse(open_voo[0]["is_excluded"])

        # 1. Ignore OPEN `VOO` position immediately (`Approved Note #3`):
        ov_voo = self.db.save_trade_override(voo_tid, track_state="ignored")
        self.assertTrue(ov_voo["is_excluded"])
        self.assertEqual(ov_voo["exclude_reason"], "manual_ignore")
        d1_after_voo = self.db.get_day_detail("2026-12-01")
        self.assertTrue([op for op in d1_after_voo["open_positions"] if op["symbol"] == "VOO"][0]["is_excluded"])

        # Now VOO scales in +50 shares on 12-03 and closes all 100 shares on 12-05 (+$1,000 gain), AND re-syncs all Day 1 fills:
        voo_followup = day1_execs + [
            self._mk_exec("SCHWAB_101", "2026-12-03T15:00:00Z", "2026-12-03 10:00:00", "VOO", "BUY", "50", "542.00", comm="0.00", fees="0.00"),
            self._mk_exec("SCHWAB_101", "2026-12-05T16:00:00Z", "2026-12-05 11:00:00", "VOO", "SELL", "100", "551.00", comm="0.00", fees="0.00"),
        ]
        self.db.ingest_executions(voo_followup, source_label="schwab_api")

        # VOO remains excluded on 2026-12-05: 0 active trades on 12-05, listed in `excluded_trades`, excluded from Calendar & Stats!
        d5 = self.db.get_day_detail("2026-12-05")
        self.assertEqual(d5["summary"]["total_trades"], 0)
        self.assertEqual(d5["summary"]["day_pnl"], 0.0)
        self.assertEqual(len(d5["excluded_trades"]), 1)
        self.assertEqual(d5["excluded_trades"][0]["symbol"], "VOO")
        self.assertNotIn("2026-12-05", self.db.list_active_dates())

        # 2. Delete `NVDA` (-$80) with sync-proof tombstone -> disappears from `trades`, `excluded_trades`, Calendar, Stats, AND AI Prompts!
        nvda_tid = [t["trade_id"] for t in d1["trades"] if t["symbol"] == "NVDA"][0]
        self.db.save_trade_override(nvda_tid, track_state="deleted")
        # Re-ingest identical sync batch -> NVDA MUST NOT reappear!
        self.db.ingest_executions(voo_followup, source_label="schwab_api")
        d1_post_del = self.db.get_day_detail("2026-12-01")
        self.assertNotIn("NVDA", [t["symbol"] for t in d1_post_del["trades"]])
        self.assertNotIn("NVDA", [t["symbol"] for t in d1_post_del["excluded_trades"]])
        # Day 1 active P&L = SPY (+100.00) + TSLA (-50.00) + QCOM (-40.00) = +$10.00
        self.assertAlmostEqual(d1_post_del["summary"]["day_pnl"], 10.00, places=2)

        # 3. Enable `ignore_swing_trades` -> AAPL multi-day swing (+$200 on 12-02) is automatically excluded without wall-clock coupling!
        self.db.set_ignore_swing_trades(True)
        d2_sw = self.db.get_day_detail("2026-12-02")
        self.assertEqual(d2_sw["summary"]["total_trades"], 0)
        self.assertEqual(len(d2_sw["excluded_trades"]), 1)
        self.assertEqual(d2_sw["excluded_trades"][0]["exclude_reason"], "swing_rule")

        # Force-track override (`track_state='track'`) overrides `swing_rule` on AAPL, then restore to `'default'`
        aapl_tid = d2_sw["excluded_trades"][0]["trade_id"]
        self.db.save_trade_override(aapl_tid, track_state="track")
        self.assertEqual(self.db.get_day_detail("2026-12-02")["summary"]["total_trades"], 1)
        self.db.save_trade_override(aapl_tid, track_state="default")
        self.assertEqual(self.db.get_day_detail("2026-12-02")["summary"]["total_trades"], 0)

        # 4. Verify AI Behavioral Digest (`session`, `range`, and `1.00R` trailing loss unit) strictly excludes VOO, AAPL, and NVDA (`Approved Note #2`)!
        dig_session = self.db.build_behavioral_digest(scope_type="session", trade_date_et="2026-12-01")
        dig_range = self.db.build_behavioral_digest(scope_type="range")
        for dig in (dig_session, dig_range):
            syms_in_dig = (
                {t["symbol"] for t in dig["top_best_trades"]}
                | {t["symbol"] for t in dig["top_worst_trades"]}
                | {t["symbol"] for t in dig["chronological_tape"]}
                | {str(tk.get("label") or tk.get("symbol") or "") for tk in dig["top_tickers_best"]}
                | {str(tk.get("label") or tk.get("symbol") or "") for tk in dig["top_tickers_worst"]}
            )
            self.assertNotIn("VOO", syms_in_dig)
            self.assertNotIn("NVDA", syms_in_dig)
            self.assertNotIn("AAPL", syms_in_dig)
            self.assertAlmostEqual(dig["headline"]["total_pnl"], 10.00, places=2)
        # Scope 1.00R loss unit uses ONLY TSLA (-50) & QCOM (-40) -> mean 45.00 (excluded NVDA -80 did NOT pollute 1R!)
        self.assertAlmostEqual(dig_range["unit_r"]["value"], 45.00, places=2)
        # And 0-loss session `2026-12-02` invokes `_compute_trailing_loss_unit_r` directly -> must ALSO return 45.00!
        dig_trail = self.db.build_behavioral_digest(scope_type="session", trade_date_et="2026-12-02")
        self.assertAlmostEqual(dig_trail["unit_r"]["value"], 45.00, places=2)

        # 5. Always-Ignore Ticker rule (`VOO`) excludes a brand-new same-day `VOO` round-trip automatically on sync!
        self.db.add_ignored_ticker("voo")
        self.db.ingest_executions(
            [
                self._mk_exec("SCHWAB_101", "2026-12-06T15:00:00Z", "2026-12-06 10:00:00", "VOO", "BUY", "10", "555.00"),
                self._mk_exec("SCHWAB_101", "2026-12-06T16:00:00Z", "2026-12-06 11:00:00", "VOO", "SELL", "10", "556.00"),
            ],
            source_label="schwab_api",
        )
        d6 = self.db.get_day_detail("2026-12-06")
        self.assertEqual(d6["summary"]["total_trades"], 0)
        self.assertEqual(d6["excluded_trades"][0]["exclude_reason"], "ticker_rule")

        # 6. B3 Tier-3 strict 1:1 `+-15s` + `entry_qty` CSV -> API supersede re-anchoring (and scalper ambiguity refusal):
        db_sup = JournalDB(str(self.tmp_path / "tier3_supersede.db"))
        # Provisional By-Order CSV fill at 10:15:08 ET (50 shares MSFT) + neighboring scalper trade of DIFFERENT size (100 shares at 10:15:18 ET)
        db_sup.ingest_executions(
            [
                self._mk_exec("SCHWAB_101", "2026-12-07T15:15:08Z", "2026-12-07 10:15:08", "MSFT", "BUY", "50", "420.00", fees_status="provisional", source="tos_csv"),
                self._mk_exec("SCHWAB_101", "2026-12-07T15:16:00Z", "2026-12-07 10:16:00", "MSFT", "SELL", "50", "421.00", fees_status="provisional", source="tos_csv"),
            ],
            source_label="tos_csv",
        )
        msft_csv_tid = db_sup.get_day_detail("2026-12-07")["trades"][0]["trade_id"]
        db_sup.save_trade_override(msft_csv_tid, track_state="deleted")

        # Simulate day-supersede replacing By-Order 50-share fill at 10:15:08 with 20+30=50 individual API fills starting at 10:15:02 (6s earlier)
        # PLUS a second scalper entry of 100 shares at 10:15:14 (6s after original 10:15:08, different `entry_qty`!)
        conn_s = db_sup._connect()
        try:
            conn_s.execute("BEGIN IMMEDIATE;")
            conn_s.execute("DELETE FROM executions;")
            conn_s.execute("COMMIT;")
        finally:
            conn_s.close()
        db_sup.ingest_executions(
            [
                self._mk_exec("SCHWAB_101", "2026-12-07T15:15:02Z", "2026-12-07 10:15:02", "MSFT", "BUY", "20", "420.00", source="schwab_tx"),
                self._mk_exec("SCHWAB_101", "2026-12-07T15:15:05Z", "2026-12-07 10:15:05", "MSFT", "BUY", "30", "420.00", source="schwab_tx"),
                self._mk_exec("SCHWAB_101", "2026-12-07T15:15:10Z", "2026-12-07 10:15:10", "MSFT", "SELL", "50", "421.00", source="schwab_tx"),
                self._mk_exec("SCHWAB_101", "2026-12-07T15:15:14Z", "2026-12-07 10:15:14", "MSFT", "BUY", "100", "421.50", source="schwab_tx"),
                self._mk_exec("SCHWAB_101", "2026-12-07T15:17:00Z", "2026-12-07 10:17:00", "MSFT", "SELL", "100", "422.50", source="schwab_tx"),
            ],
            source_label="schwab_api",
        )
        d7_after = db_sup.get_day_detail("2026-12-07")
        # 50-share trade re-anchored and stayed deleted; 100-share scalper trade stayed tracked!
        self.assertEqual(len(d7_after["trades"]), 1)
        self.assertAlmostEqual(d7_after["trades"][0]["total_shares"], 100.0)

        # 7. Pre-v2.4 upgrade backup (`<db>.pre-v2_4.bak`) & `.prev` rollback self-heal with `SCHEMA_VERSION == 2`:
        self.assertEqual(SCHEMA_VERSION, 2)
        v23_db_path = str(self.tmp_path / "legacy_v23_no_excl_col.db")
        raw_c = sqlite3.connect(v23_db_path)
        try:
            for stmt in JournalDB._CORE_SCHEMA_DDL:
                raw_c.execute(stmt)
            raw_c.execute("PRAGMA user_version = 2;")
            raw_c.commit()
        finally:
            raw_c.close()
        # Note: `legacy_v23_no_excl_col.db` has `executions` & `trades` WITHOUT `is_excluded`!
        upgraded_db = JournalDB(v23_db_path)
        bak_24 = os.path.join(str(self.tmp_path), JOURNAL_BACKUPS_DIR_NAME, "legacy_v23_no_excl_col.db.pre-v2_4.bak")
        self.assertTrue(os.path.isfile(bak_24))
        del upgraded_db

    def test_manual_commission_and_fee_edits_pro_rata_reconciliation_open_409_and_http_endpoints(self) -> None:
        j_cfg = self.tmp_path / "pnl_journal_config.json"
        # Seed a 2-lot Webull CSV closed trade (`fees_status == 'unavailable'`, gross +$200.00 across 2 exit days!)
        # plus an OPEN trade (`META` Long 25 sh)
        self.db.ingest_executions(
            [
                self._mk_exec("WEBULL_A1B2C3D4", "2026-12-03T15:00:00Z", "2026-12-03 10:00:00", "META", "BUY", "100", "500.00", comm=None, fees=None, fees_status="provisional", source="webull_csv"),
                self._mk_exec("WEBULL_A1B2C3D4", "2026-12-03T16:00:00Z", "2026-12-03 11:00:00", "META", "SELL", "60", "502.00", comm=None, fees=None, fees_status="provisional", source="webull_csv"),
                self._mk_exec("WEBULL_A1B2C3D4", "2026-12-04T15:30:00Z", "2026-12-04 10:30:00", "META", "SELL", "40", "502.00", comm=None, fees=None, fees_status="provisional", source="webull_csv"),
                self._mk_exec("WEBULL_A1B2C3D4", "2026-12-04T17:00:00Z", "2026-12-04 12:00:00", "AMZN", "BUY", "25", "210.00", comm=None, fees=None, fees_status="provisional", source="webull_csv"),
            ],
            source_label="webull_csv",
        )
        d4_pre = self.db.get_day_detail("2026-12-04")
        meta_tid = d4_pre["trades"][0]["trade_id"]
        self.assertEqual(d4_pre["trades"][0]["fees_status"], "unavailable")
        amzn_open_tid = d4_pre["open_positions"][0]["trade_id"]

        sc_calls: List[str] = []
        srv, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(j_cfg),
            schwab_http_get_fn=lambda u, t: (sc_calls.append(u) or (200, [])),
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            def _post(ep: str, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
                req = urllib.request.Request(
                    f"{base}{ep}",
                    data=json.dumps(payload).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                )
                try:
                    with opener.open(req, timeout=3.0) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as he:
                    raw = he.read().decode("utf-8")
                    he.close()
                    return he.code, json.loads(raw)

            # 1. B5: Manual fee edit on OPEN trade MUST return 409 Conflict (`code == 'trade_open'`)
            st_open, doc_open = _post(f"/api/trades/{amzn_open_tid}/override", {"custom_commissions": "1.50"})
            self.assertEqual(st_open, 409)
            self.assertEqual(doc_open["code"], "trade_open")

            # 2. Validation rejects negative, scientific notation, and >4 decimal places
            for bad_val in ("-1.00", "1e2", "0.12345"):
                st_bad, _ = _post(f"/api/trades/{meta_tid}/override", {"custom_commissions": bad_val})
                self.assertEqual(st_bad, 400)

            # 3. Set manual commissions=$2.00, fees=$1.00 on 2-lot META trade (60 sh on 12-03, 40 sh on 12-04):
            #    Pro-rata allocation: 60% ($1.80) on 12-03 -> net = 120.00 - 1.80 = 118.20;
            #                         40% ($1.20) on 12-04 -> net = 80.00 - 1.20 = 78.80; total = 197.00!
            st_ok, doc_ok = _post(
                f"/api/trades/{meta_tid}/override",
                {"custom_commissions": "2.00", "custom_fees": "1.00"},
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(doc_ok["override"]["fees_status"], "manual")
            self.assertAlmostEqual(doc_ok["override"]["net_pnl"], 197.00, places=2)

            cal = self.db.get_calendar_month(2026, 12)
            day_pnls = {d["date"]: d["pnl"] for wk in cal["weeks"] for d in wk["days"] if d["pnl"] is not None}
            self.assertAlmostEqual(day_pnls["2026-12-03"], 118.20, places=2)
            self.assertAlmostEqual(day_pnls["2026-12-04"], 78.80, places=2)
            self.assertAlmostEqual(cal["monthly_pnl"], 197.00, places=2)
            self.assertAlmostEqual(self.db.get_day_detail("2026-12-03")["summary"]["day_pnl"], 118.20, places=2)
            self.assertAlmostEqual(self.db.get_day_detail("2026-12-04")["summary"]["day_pnl"], 78.80, places=2)
            stats = self.db.get_detailed_stats()
            self.assertAlmostEqual(stats["metrics"]["total_pnl"], 197.00, places=2)
            self.assertEqual(stats["metrics"]["unavailable_fee_trades"], 0)

            # Survives full `rebuild_trades()` AND simulates `.prev` rollback self-heal on startup!
            self.db.rebuild_trades()
            self.assertAlmostEqual(self.db.get_detailed_stats()["metrics"]["total_pnl"], 197.00, places=2)

            conn_sim_prev = self.db._connect()
            try:
                conn_sim_prev.execute("BEGIN IMMEDIATE;")
                conn_sim_prev.execute("UPDATE trades SET commissions = 0, fees = 0, net_pnl = 200.0, fees_status = 'unavailable' WHERE trade_id = ?", (meta_tid,))
                conn_sim_prev.execute("COMMIT;")
            finally:
                conn_sim_prev.close()
            # Re-opening `JournalDB` detects unstamped manual fee override and heals automatically!
            reopened_db = JournalDB(self.db_path)
            self.assertAlmostEqual(reopened_db.get_detailed_stats()["metrics"]["total_pnl"], 197.00, places=2)
            del reopened_db

            # Reset back to broker fees (`unavailable`, $200.00)
            st_rst, doc_rst = _post(f"/api/trades/{meta_tid}/override", {"reset_fees": True})
            self.assertEqual(st_rst, 200)
            self.assertEqual(doc_rst["override"]["fees_status"], "unavailable")
            self.assertAlmostEqual(self.db.get_detailed_stats()["metrics"]["total_pnl"], 200.00, places=2)

            # 3b. Cold Audit Regression: Partial override (`custom_commissions` ONLY) MUST NOT smear
            #     an untouched multi-day broker regulatory fee (`$0.00` on 12-03, `$0.50` on 12-04)!
            self.db.ingest_executions(
                [
                    self._mk_exec("SCHWAB_777", "2026-12-03T15:00:00Z", "2026-12-03 10:00:00", "GOOG", "BUY", "100", "180.00", comm="0.00", fees="0.00"),
                    self._mk_exec("SCHWAB_777", "2026-12-03T16:00:00Z", "2026-12-03 11:00:00", "GOOG", "SELL", "60", "181.00", comm="0.00", fees="0.00"),
                    self._mk_exec("SCHWAB_777", "2026-12-04T15:30:00Z", "2026-12-04 10:30:00", "GOOG", "SELL", "40", "181.00", comm="0.00", fees="0.50"),
                ],
                source_label="schwab_api",
            )
            goog_tid = [t["trade_id"] for t in self.db.get_day_detail("2026-12-04")["trades"] if t["symbol"] == "GOOG"][0]
            st_part, _ = _post(f"/api/trades/{goog_tid}/override", {"custom_commissions": "2.00"})
            self.assertEqual(st_part, 200)
            for check_rebuild in (False, True):
                if check_rebuild:
                    self.db.rebuild_trades()
                goog_d3 = [t for t in self.db.get_day_detail("2026-12-03")["trades"] if t["symbol"] == "GOOG"][0]
                goog_d4 = [t for t in self.db.get_day_detail("2026-12-04")["trades"] if t["symbol"] == "GOOG"][0]
                self.assertAlmostEqual(goog_d3["commissions"], 1.20, places=4)
                self.assertAlmostEqual(goog_d3["fees"], 0.00, places=4)  # NOT smeared to 0.30!
                self.assertAlmostEqual(goog_d4["commissions"], 0.80, places=4)
                self.assertAlmostEqual(goog_d4["fees"], 0.50, places=4)  # Preserved on Day 2!

            # 4. Atomic delta `toggle_sync_account` in `/api/settings/preferences` + token-safe adapter skip
            #    on BOTH `/api/sync-brokers` AND `/api/sync-schwab`:
            ctx.persist_discovered_broker_accounts("SCHWAB", [{"account": "SCHWAB_777", "label": "Schwab (...777)"}])
            st_tog, doc_tog = _post(
                "/api/settings/preferences",
                {"toggle_sync_account": {"account": "SCHWAB_777", "sync_enabled": False}},
            )
            self.assertEqual(st_tog, 200)
            self.assertEqual(doc_tog["preferences"]["disabled_sync_accounts"], ["SCHWAB_777"])
            st_sync, _ = _post("/api/sync-brokers", {"broker": "SCHWAB", "lookback_days": 7})
            self.assertEqual(st_sync, 202)
            for _ in range(25):
                if not ctx.jobs.get_state()["running"]:
                    break
                time.sleep(0.05)
            job_res = ctx.jobs.get_state()["result"]
            self.assertEqual(job_res["brokers"]["SCHWAB"]["status"], "all_accounts_disabled")
            ctx.clear_sync_cooldown()
            st_sc_only, _ = _post("/api/sync-schwab", {"lookback_days": 7})
            self.assertEqual(st_sc_only, 202)
            for _ in range(25):
                if not ctx.jobs.get_state()["running"]:
                    break
                time.sleep(0.05)
            self.assertEqual(ctx.jobs.get_state()["result"]["status"], "all_accounts_disabled")
            self.assertEqual(sc_calls, [])  # Zero Schwab HTTP/token calls made on either endpoint!
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)

    def test_ai_handoff_paste_dedupe_all_dates_account_visibility_and_csrf_draft_stash(self) -> None:
        j_cfg = self.tmp_path / "pnl_journal_config.json"
        srv, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(j_cfg),
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            # Enable AI Review
            opener.open(
                urllib.request.Request(
                    f"{base}/api/settings/ai-review",
                    data=json.dumps({"enabled": True}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=3.0,
            ).close()

            # 1. Save a handoff range review under a specific account (`SCHWAB_101`, `ALL_DATES`) + duplicate paste retry
            md_text = "## Behavioral Coaching Summary\n\nGreat discipline cutting TSLA quickly and avoiding post-loss tilt."
            for _ in range(2):
                with opener.open(
                    urllib.request.Request(
                        f"{base}/api/ai-reviews/save",
                        data=json.dumps(
                            {
                                "scope_type": "range",
                                "account": "SCHWAB_101",
                                "source": "handoff",
                                "provider": "claude",
                                "review_md": md_text,
                            }
                        ).encode("utf-8"),
                        method="POST",
                        headers=hdrs,
                    ),
                    timeout=3.0,
                ) as rs:
                    saved_doc = json.loads(rs.read().decode("utf-8"))
                    self.assertTrue(saved_doc["ok"])

            # Also save a sub-range review (`2026-12-01`..`2026-12-05`)
            opener.open(
                urllib.request.Request(
                    f"{base}/api/ai-reviews/save",
                    data=json.dumps(
                        {
                            "scope_type": "range",
                            "from": "2026-12-01",
                            "to": "2026-12-05",
                            "account": "SCHWAB_101",
                            "source": "handoff",
                            "provider": "claude",
                            "review_md": "## Weekly Review\n\nSolid week.",
                        }
                    ).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=3.0,
            ).close()

            # 2. Querying `ALL DATES` + `account=ALL` MUST show the `SCHWAB_101` `ALL_DATES` review in `reviews`
            #    (deduped to 1 row, NOT 2!) and the weekly review in `recent_other_reviews` with zero overlap!
            with opener.open(
                urllib.request.Request(f"{base}/api/ai-reviews?scope_type=range&account=ALL", headers=hdrs),
                timeout=3.0,
            ) as rl:
                listed = json.loads(rl.read().decode("utf-8"))
            self.assertEqual(len(listed["reviews"]), 1)
            self.assertEqual(listed["reviews"][0]["account_filter"], "SCHWAB_101")
            self.assertEqual(len(listed["recent_other_reviews"]), 1)
            self.assertNotEqual(listed["reviews"][0]["review_id"], listed["recent_other_reviews"][0]["review_id"])

            # Synthetic broker group `account=SCHWAB` (`All Schwab Accounts`) matches `SCHWAB_101` reviews too
            with opener.open(
                urllib.request.Request(f"{base}/api/ai-reviews?scope_type=range&account=SCHWAB", headers=hdrs),
                timeout=3.0,
            ) as rl_grp:
                listed_grp = json.loads(rl_grp.read().decode("utf-8"))
            self.assertEqual(len(listed_grp["reviews"]), 1)
            self.assertEqual(listed_grp["reviews"][0]["account_filter"], "SCHWAB_101")
            self.assertEqual(len(listed_grp["recent_other_reviews"]), 1)

            # 3. Verify root HTML contains CSRF reload AI paste stash (`B2`), `insertFromPaste` auto-save, and prompt-echo guard
            with opener.open(f"{base}/", timeout=3.0) as rh:
                html_s = rh.read().decode("utf-8")
            self.assertIn("AI_PASTE_DRAFT_STORAGE_KEY", html_s)
            self.assertIn("stashDirtyAiPasteDrafts", html_s)
            self.assertIn("restoreStashedAiPasteDraftsIfAny", html_s)
            self.assertIn("insertFromPaste", html_s)
            self.assertIn("wasBlankBeforePaste", html_s)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)


class TestBrowserHistoryNavigationAndStrictDateValidation(SandboxedJournalTestCase):
    def test_day_endpoints_reject_iso_week_and_invalid_calendar_dates(self) -> None:
        sandbox_cfg = str(self.tmp_path / "sandbox_enforcer_config.json")
        sandbox_tok = str(self.tmp_path / "sandbox_schwab_token.json")
        srv, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            config_path=sandbox_cfg,
            token_path=sandbox_tok,
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {
                "X-Journal-Token": ctx.csrf_token,
                "Content-Type": "application/json",
            }

            # Python 3.11+ accepts 10-char ISO week strings like "2026-W49-2" in date.fromisoformat();
            # both GET /api/day/<date> and POST /api/day/<date>/notes MUST strictly require YYYY-MM-DD.
            for bad_date in ("2026-W49-2", "2026-02-31", "20261120", "not-a-date"):
                with self.assertRaises(urllib.error.HTTPError) as cm_get:
                    opener.open(
                        urllib.request.Request(f"{base}/api/day/{bad_date}", headers=hdrs),
                        timeout=3.0,
                    )
                self.assertEqual(cm_get.exception.code, 400, f"GET /api/day/{bad_date} should return 400")
                cm_get.exception.close()

                with self.assertRaises(urllib.error.HTTPError) as cm_post:
                    opener.open(
                        urllib.request.Request(
                            f"{base}/api/day/{bad_date}/notes",
                            data=json.dumps({"notes": "bad date test"}).encode("utf-8"),
                            method="POST",
                            headers=hdrs,
                        ),
                        timeout=3.0,
                    )
                self.assertEqual(cm_post.exception.code, 400, f"POST /api/day/{bad_date}/notes should return 400")
                cm_post.exception.close()

            # Valid YYYY-MM-DD date continues to succeed on both GET and POST
            with opener.open(
                urllib.request.Request(
                    f"{base}/api/day/2026-11-20/notes",
                    data=json.dumps({"notes": "Valid ISO date", "tags": ["Ok"], "mood_discipline": "Calm"}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=3.0,
            ) as resp_ok_post:
                self.assertEqual(resp_ok_post.status, 200)
                self.assertTrue(json.loads(resp_ok_post.read().decode("utf-8"))["ok"])

            with opener.open(
                urllib.request.Request(f"{base}/api/day/2026-11-20", headers=hdrs),
                timeout=3.0,
            ) as resp_ok_get:
                self.assertEqual(resp_ok_get.status, 200)
                day_doc = json.loads(resp_ok_get.read().decode("utf-8"))
                self.assertEqual(day_doc["date"], "2026-11-20")
                self.assertEqual(day_doc["daily_note"]["notes"], "Valid ISO date")
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)

    def test_dashboard_history_navigation_contract_and_js_integrity(self) -> None:
        sandbox_cfg = str(self.tmp_path / "sandbox_enforcer_config.json")
        sandbox_tok = str(self.tmp_path / "sandbox_schwab_token.json")
        srv, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            config_path=sandbox_cfg,
            token_path=sandbox_tok,
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            with opener.open(f"{base}/", timeout=3.0) as resp:
                self.assertEqual(resp.status, 200)
                html_s = resp.read().decode("utf-8")

            m_script = re.search(r"<script>(.*)</script>", html_s, re.DOTALL)
            self.assertIsNotNone(m_script, "Missing inline <script> block in dashboard HTML")
            js_code = m_script.group(1)

            # 1. Zero external URLs & no duplicate hashchange listener
            self.assertEqual(re.findall(r"https?://[^\s\"'<>]+", html_s), [])
            self.assertNotIn('"hashchange"', js_code)
            self.assertNotIn("'hashchange'", js_code)

            # 2. Required History API, modal-dismissal, scroll-restoration, and Option 1 Prev/Next symbols
            for required_sym in (
                'window.history.scrollRestoration = "manual"',
                "function mintNavSessionId(",
                "function isValidIsoDate(",
                "function parseNavHash(",
                "function readValidatedHistoryState(",
                "function commitNavHistory(",
                "function syncCalendarHashIfActive(",
                "function hasOpenModalLayer(",
                "function dismissTopLayer(",
                "function revertPopstateToRendered(",
                "async function handlePopstate(",
                'window.addEventListener("popstate", handlePopstate)',
                "err.isNoteFlushAbort = true",
                'outcome: "note_flush_failed"',
                "window.history.back()",
                'commitNavHistory("replace", { view: "day", date: state.selectedDate, scrollY: 0 })',
                "y < 2000 || y > 2100",
                "yn >= 2000 && yn <= 2100",
                "state.navPopstateEventSeq",
                "state.closingSettingsInFlight",
                "clearTimeout(symTimer);",
            ):
                self.assertIn(required_sym, js_code)

            # 3. Verify all getElementById(...) targets still exist in static HTML
            html_ids = set(re.findall(r'\bid="([^"]+)"', html_s))
            js_ids = set(re.findall(r'document\.getElementById\("([^"]+)"\)', js_code))
            self.assertEqual(js_ids - html_ids, set())

            # 4. If Node.js is available, verify syntax AND run behavioral assertions on extracted nav helpers
            node_bin = shutil.which("node")
            if node_bin:
                js_file = self.tmp_path / "dashboard_nav_syntax.js"
                js_file.write_text(js_code, encoding="utf-8")
                chk = subprocess.run(
                    [node_bin, "--check", str(js_file)],
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                )
                self.assertEqual(chk.returncode, 0, msg=f"Embedded JS syntax error:\n{chk.stderr}")

                m_helpers = re.search(
                    r"(function mintNavSessionId\(.*?)function switchView\(viewName\)",
                    js_code,
                    re.DOTALL,
                )
                self.assertIsNotNone(m_helpers, "Could not locate navigation helpers slice")
                harness_js = (
                    "const assert = require('assert');\n"
                    "const state = { activeView: 'calendar', calYear: 2026, calMonth: 12, selectedDate: null, "
                    "navSid: '', renderedNav: null, navScrollByKey: {}, navActionSeq: 0, navPopstateInFlightSeq: 0, "
                    "pendingHistoryBackIdx: null, pendingHistoryBackTimer: null, serverStopped: false, "
                    "shuttingDown: false, quitBusy: false, updatingToVersion: '', quitArmMode: '' };\n"
                    "const stack = [{ state: null, url: '/' }];\n"
                    "let cur = 0;\n"
                    "const window = {\n"
                    "  scrollY: 0,\n"
                    "  scrollTo: (x, y) => { window.scrollY = y; },\n"
                    "  location: { pathname: '/', search: '', hash: '' },\n"
                    "  history: {\n"
                    "    get state() { return stack[cur].state; },\n"
                    "    get length() { return stack.length; },\n"
                    "    pushState(s, _t, u) { stack.splice(cur + 1); stack.push({ state: s, url: u }); cur = stack.length - 1; window.location.hash = (u.split('#')[1] ? '#' + u.split('#')[1] : ''); },\n"
                    "    replaceState(s, _t, u) { stack[cur] = { state: s, url: u }; window.location.hash = (u.split('#')[1] ? '#' + u.split('#')[1] : ''); },\n"
                    "    go(d) { cur = Math.max(0, Math.min(stack.length - 1, cur + d)); const u = stack[cur].url; window.location.hash = (u.split('#')[1] ? '#' + u.split('#')[1] : ''); }\n"
                    "  }\n"
                    "};\n"
                    "const bugReportModal = null, updateModal = null, settingsModal = null, importModal = null;\n"
                    "const document = { getElementById: () => null };\n"
                    + m_helpers.group(1)
                    + "\n"
                    "assert.strictEqual(isValidIsoDate('2026-12-05'), true);\n"
                    "assert.strictEqual(isValidIsoDate('2024-02-29'), true);\n"
                    "assert.strictEqual(isValidIsoDate('2026-02-29'), false);\n"
                    "assert.strictEqual(isValidIsoDate('2026-02-31'), false);\n"
                    "assert.strictEqual(isValidIsoDate('2026-W49-2'), false);\n"
                    "assert.strictEqual(isValidIsoDate('1999-12-31'), false);\n"
                    "assert.deepStrictEqual(parseNavHash('#day/2026-12-05'), { view: 'day', date: '2026-12-05', calYear: 2026, calMonth: 12 });\n"
                    "assert.strictEqual(parseNavHash('#day/2026-02-31'), null);\n"
                    "assert.strictEqual(parseNavHash('#day/2026-W49-2'), null);\n"
                    "assert.strictEqual(parseNavHash('#day/1999-12-31'), null);\n"
                    "assert.strictEqual(parseNavHash('#<img onerror=alert(1)>'), null);\n"
                    "assert.deepStrictEqual(parseNavHash('#stats'), { view: 'stats', date: null, calYear: null, calMonth: null });\n"
                    "assert.deepStrictEqual(parseNavHash('#calendar/2026-11'), { view: 'calendar', date: null, calYear: 2026, calMonth: 11 });\n"
                    "assert.strictEqual(parseNavHash('#calendar/2026-13'), null);\n"
                    "assert.strictEqual(parseNavHash('#calendar/1999-12'), null);\n"
                    "state.navSid = mintNavSessionId();\n"
                    "commitNavHistory('replace', { view: 'calendar', calYear: 2026, calMonth: 12, scrollY: 0 });\n"
                    "assert.strictEqual(window.history.state.idx, 0);\n"
                    "assert.strictEqual(window.location.hash, '#calendar/2026-12');\n"
                    "state.activeView = 'day'; state.selectedDate = '2026-12-05';\n"
                    "commitNavHistory('push', { view: 'day', date: '2026-12-05', departingScrollY: 320 });\n"
                    "assert.strictEqual(window.history.state.idx, 1);\n"
                    "assert.strictEqual(window.history.state.fromCal, true);\n"
                    "assert.strictEqual(stack[0].state.scrollY, 320);\n"
                    "state.selectedDate = '2026-12-08';\n"
                    "commitNavHistory('replace', { view: 'day', date: '2026-12-08', scrollY: 0 });\n"
                    "assert.strictEqual(window.history.state.idx, 1);\n"
                    "assert.strictEqual(window.history.state.fromCal, true);\n"
                    "assert.strictEqual(window.location.hash, '#day/2026-12-08');\n"
                    "console.log('NAV_HARNESS_OK');\n"
                )
                harness_file = self.tmp_path / "nav_harness.js"
                harness_file.write_text(harness_js, encoding="utf-8")
                run_h = subprocess.run(
                    [node_bin, str(harness_file)],
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                )
                self.assertEqual(run_h.returncode, 0, msg=f"Nav JS harness failed:\n{run_h.stderr}")
                self.assertIn("NAV_HARNESS_OK", run_h.stdout)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)


class TestDayTickersExpandableTrades(SandboxedJournalTestCase):
    """Verifies Session Review Tickers Traded inline expansion data parity,
    mixed broker fee status propagation, Net/Gross consistency, and dashboard
    markup / JS helper contracts."""

    def _exec(
        self,
        exec_id: str,
        et_time: str,
        symbol: str,
        side: str,
        qty: str,
        price: str,
        *,
        asset_type: str = "EQUITY",
        multiplier: str = "1",
        account: str = "SCHWAB_101",
        comm: Optional[str] = "0",
        fees: Optional[str] = "0",
        fees_status: str = "final",
        source: str = "tos_csv",
        seq: int = 1,
    ) -> dict:
        return {
            "exec_id": exec_id,
            "account": account,
            "exec_time_utc": et_str_to_utc_iso(et_time),
            "exec_time_et": et_time,
            "trade_date_et": et_time[:10],
            "source_seq": seq,
            "symbol": symbol,
            "underlying": symbol.split()[0],
            "asset_type": asset_type,
            "multiplier": multiplier,
            "side": side,
            "pos_effect": "AUTO",
            "qty": qty,
            "price": price,
            "commission": comm,
            "fees": fees,
            "fees_status": fees_status,
            "source": source,
            "source_key": f"test_day_tk|{exec_id}",
            "raw_ref": f"test:{exec_id}",
        }

    def test_day_detail_multi_trade_ticker_grouping_mixed_fees_and_net_gross(self) -> None:
        execs = [
            # MOBX Trade 1 (Schwab final, win +$100 gross, $0.50 fees)
            self._exec("m1e", "2026-12-09 09:31:00", "MOBX", "BUY", "1000", "2.00", fees="0.25", seq=1),
            self._exec("m1x", "2026-12-09 09:33:00", "MOBX", "SELL", "1000", "2.10", fees="0.25", seq=2),
            # MOBX Trade 2 (Webull CSV unavailable fees: provisional + NULL comm/fees -> trade fees_status='unavailable')
            self._exec(
                "m2e", "2026-12-09 09:35:00", "MOBX", "BUY", "500", "2.20",
                account="WEBULL_202", comm=None, fees=None, fees_status="provisional", source="webull_csv", seq=1,
            ),
            self._exec(
                "m2x", "2026-12-09 09:37:00", "MOBX", "SELL", "500", "2.12",
                account="WEBULL_202", comm=None, fees=None, fees_status="provisional", source="webull_csv", seq=2,
            ),
            # MOBX Trade 3 (Schwab final, short win +$150 gross, $0.30 fees)
            self._exec("m3e", "2026-12-09 09:42:00", "MOBX", "SELL", "1000", "2.30", fees="0.15", seq=3),
            self._exec("m3x", "2026-12-09 09:46:00", "MOBX", "BUY", "1000", "2.15", fees="0.15", seq=4),
            # CODX Trade 1 (Schwab settled, small win)
            self._exec("c1e", "2026-12-09 09:34:00", "CODX", "BUY", "200", "1.00", fees="0.01", seq=1),
            self._exec("c1x", "2026-12-09 09:36:00", "CODX", "SELL", "200", "1.05", fees="0.00", seq=2),
            # Option contract with spaces in symbol
            self._exec(
                "o1e", "2026-12-09 09:40:00", "SPY 261211C600", "BUY", "2", "1.50",
                asset_type="OPTION", multiplier="100", comm="1.30", fees="0.04", seq=1,
            ),
            self._exec(
                "o1x", "2026-12-09 09:44:00", "SPY 261211C600", "SELL", "2", "1.80",
                asset_type="OPTION", multiplier="100", comm="1.30", fees="0.04", seq=2,
            ),
        ]
        self.db.ingest_executions(execs)
        self.db.rebuild_trades()

        net_detail = self.db.get_day_detail("2026-12-09", pnl_mode="net")
        gross_detail = self.db.get_day_detail("2026-12-09", pnl_mode="gross")

        tk_map_net = {tk["symbol"]: tk for tk in net_detail["tickers"]}
        tk_map_gross = {tk["symbol"]: tk for tk in gross_detail["tickers"]}
        self.assertEqual(set(tk_map_net.keys()), {"MOBX", "CODX", "SPY 261211C600"})

        grouped_net: dict[str, list[dict]] = {}
        for tr in net_detail["trades"]:
            self.assertIn(tr["symbol"], tk_map_net)
            grouped_net.setdefault(tr["symbol"], []).append(tr)

        for sym, tk in tk_map_net.items():
            children = grouped_net.get(sym, [])
            self.assertEqual(len(children), tk["trades"], f"Count mismatch for {sym}")
            sort_keys = [(c["entry_time_et"], c["exit_time_et"] or "") for c in children]
            self.assertEqual(sort_keys, sorted(sort_keys), f"Non-chronological trades for {sym}")

        # MOBX spans both SCHWAB_101 (settled) and WEBULL_202 (unavailable)
        mobx_children = grouped_net["MOBX"]
        self.assertEqual(len(mobx_children), 3)
        self.assertEqual({c["account"] for c in mobx_children}, {"SCHWAB_101", "WEBULL_202"})
        self.assertIn("unavailable", {c["fees_status"] for c in mobx_children})
        self.assertTrue(any(c["fees_status"] != "unavailable" for c in mobx_children))

        # Net vs Gross display_pnl switches consistently on both tickers and child trades
        self.assertAlmostEqual(tk_map_gross["MOBX"]["display_pnl"] - tk_map_net["MOBX"]["display_pnl"], 0.80, places=2)
        self.assertAlmostEqual(
            tk_map_gross["SPY 261211C600"]["display_pnl"] - tk_map_net["SPY 261211C600"]["display_pnl"],
            2.68,
            places=2,
        )
        gross_by_tid = {tr["trade_id"]: tr for tr in gross_detail["trades"]}
        for tr_n in net_detail["trades"]:
            tr_g = gross_by_tid[tr_n["trade_id"]]
            self.assertEqual(tr_g["display_pnl"], tr_g["gross_pnl"])
            self.assertEqual(tr_n["display_pnl"], tr_n["net_pnl"])

    def test_dashboard_day_tickers_expandable_markup_and_js_helpers(self) -> None:
        sandbox_cfg = str(self.tmp_path / "sandbox_enforcer_config.json")
        sandbox_tok = str(self.tmp_path / "sandbox_schwab_token.json")
        srv, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            config_path=sandbox_cfg,
            token_path=sandbox_tok,
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            with opener.open(f"{base}/", timeout=3.0) as resp:
                self.assertEqual(resp.status, 200)
                html_s = resp.read().decode("utf-8")

            m_script = re.search(r"<script>(.*)</script>", html_s, re.DOTALL)
            self.assertIsNotNone(m_script, "Missing inline <script> block")
            js_code = m_script.group(1)

            # 1. Zero external URLs & static ID parity
            self.assertEqual(re.findall(r"https?://[^\s\"'<>]+", html_s), [])
            html_ids = set(re.findall(r'\bid="([^"]+)"', html_s))
            js_ids = set(re.findall(r'document\.getElementById\("([^"]+)"\)', js_code))
            self.assertEqual(js_ids - html_ids, set())

            # 2. Required HTML/CSS/JS wiring markers & safe selector hygiene
            for marker in (
                'id="dayTickersExpandAllBtn"',
                'class="card day-notes-card"',
                "tr.ticker-trades-row > td",
                "table.tk-sub-table",
                "tk-sub-col-hold",
                "tk-exp-btn",
                "tk-jump-btn",
                "prefers-reduced-motion: reduce",
                'colspan="7"',
                "expandedDayTickersByDate: new Map()",
                "openDayFillsByDate: new Map()",
                "function getBoundedDateSet(",
                "function findElByAttr(",
                "function hasNonEmptyTradeNoteOrTags(",
                "function syncTradeNoteDots(",
                "function syncDayTickersExpandAllBtn(",
                "function setTickerTradesOpen(",
                "function setTradeFillsOpen(",
                "function jumpToDayTradeFills(",
                'document.getElementById("dayTickersExpandAllBtn").addEventListener("click"',
                'document.getElementById("dayTickersBody").addEventListener("click"',
            ):
                self.assertIn(marker, html_s)

            # Ensure raw data-tid CSS selector concatenation is gone on trade editors
            self.assertNotIn('.tr-note-in[data-tid="', js_code)
            self.assertNotIn('.tr-tags-in[data-tid="', js_code)
            self.assertNotIn('.tr-comm-in[data-tid="', js_code)
            self.assertNotIn('.tr-fees-in[data-tid="', js_code)

            # 3. Node.js syntax check + behavioral assertions on extracted helpers
            node_bin = shutil.which("node")
            if node_bin:
                js_file = self.tmp_path / "dashboard_tickers_syntax.js"
                js_file.write_text(js_code, encoding="utf-8")
                chk = subprocess.run(
                    [node_bin, "--check", str(js_file)],
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                )
                self.assertEqual(chk.returncode, 0, msg=f"Embedded JS syntax error:\n{chk.stderr}")

                m_slice = re.search(
                    r"(const MAX_TRACKED_DAY_DRAWER_DATES = 30;.*?)function makeNoteFlushAbortError\(",
                    js_code,
                    re.DOTALL,
                )
                self.assertIsNotNone(m_slice, "Could not extract day drawer helpers")
                harness_js = (
                    "const assert = require('assert');\n"
                    "const state = { selectedDate: '2026-12-09', expandedDayTickersByDate: new Map(), "
                    "openDayFillsByDate: new Map(), currentDayExpandableSymbols: [] };\n"
                    "const document = { getElementById: () => null };\n"
                    "const window = { matchMedia: () => ({ matches: false }) };\n"
                    + m_slice.group(1)
                    + "\n"
                    # Bounded 30-date FIFO cache & non-mutating read
                    "const m = new Map();\n"
                    "const ro = getBoundedDateSet(m, '2026-01-01', false);\n"
                    "assert.strictEqual(m.size, 0);\n"
                    "assert.strictEqual(ro.size, 0);\n"
                    "for (let i = 1; i <= 35; i += 1) {\n"
                    "  const dt = '2026-01-' + String(i).padStart(2, '0');\n"
                    "  getBoundedDateSet(m, dt, true).add('MOBX');\n"
                    "}\n"
                    "assert.strictEqual(m.size, 30);\n"
                    "assert.strictEqual(m.has('2026-01-01'), false);\n"
                    "assert.strictEqual(m.has('2026-01-05'), false);\n"
                    "assert.strictEqual(m.has('2026-01-06'), true);\n"
                    "assert.strictEqual(m.has('2026-01-35'), true);\n"
                    # Trimmed note & tag detection
                    "assert.strictEqual(hasNonEmptyTradeNoteOrTags('', ''), false);\n"
                    "assert.strictEqual(hasNonEmptyTradeNoteOrTags('   ', ' ,  , '), false);\n"
                    "assert.strictEqual(hasNonEmptyTradeNoteOrTags('   ', [' ', '']), false);\n"
                    "assert.strictEqual(hasNonEmptyTradeNoteOrTags('clean break', ''), true);\n"
                    "assert.strictEqual(hasNonEmptyTradeNoteOrTags('', ' , A+ Setup '), true);\n"
                    "assert.strictEqual(hasNonEmptyTradeNoteOrTags('', [' ', 'VWAP']), true);\n"
                    # Aria labels
                    "assert.strictEqual(formatTickerExpAriaLabel('MOBX', 8, false), 'Expand MOBX (8 trades)');\n"
                    "assert.strictEqual(formatTickerExpAriaLabel('CODX', 1, true), 'Collapse CODX (1 trade)');\n"
                    "assert.strictEqual(formatTickerExpAriaLabel('SPY 261211C600', 0, false), 'Expand SPY 261211C600 trades');\n"
                    "console.log('DAY_TICKER_HELPERS_OK');\n"
                )
                harness_file = self.tmp_path / "day_ticker_helpers_harness.js"
                harness_file.write_text(harness_js, encoding="utf-8")
                run_h = subprocess.run(
                    [node_bin, str(harness_file)],
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                )
                self.assertEqual(run_h.returncode, 0, msg=f"Day ticker helpers JS harness failed:\n{run_h.stderr}")
                self.assertIn("DAY_TICKER_HELPERS_OK", run_h.stdout)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)


class TestWebullMultiAccountResilienceAndPartialSyncUX(SandboxedJournalTestCase):
    def _write_wb_cfg(self, path: pathlib.Path, accounts: list[dict], selected_id: str = "") -> None:
        doc = {
            "brokers": {
                "WEBULL": {
                    "app_key": "us.testkey123",
                    "app_secret": "testsecret456",
                    "selected_account_id": selected_id,
                    "cached_accounts": accounts,
                }
            }
        }
        path.write_text(json.dumps(doc, indent=2), encoding="utf-8")

    def _sample_order(self, oid: str, sym: str = "AAPL", ts_iso: str = "2026-12-09T15:00:00Z") -> dict:
        return {
            "order_id": oid,
            "symbol": sym,
            "instrument_type": "EQUITY",
            "side": "BUY",
            "status": "FILLED",
            "filled_qty": "10",
            "filled_price": "200.00",
            "filled_time": ts_iso,
            "fee": "0.00",
        }

    def test_parse_retry_after_sec_delta_http_date_and_invalid(self) -> None:
        ref = dt.datetime(2026, 12, 9, 16, 0, 0, tzinfo=dt.timezone.utc)
        self.assertEqual(_parse_retry_after_sec("5", ref), 5.0)
        self.assertEqual(_parse_retry_after_sec("2.5", ref), 2.5)
        self.assertEqual(_parse_retry_after_sec("0", ref), 0.0)
        self.assertIsNone(_parse_retry_after_sec("-3", ref))
        self.assertIsNone(_parse_retry_after_sec("NaN", ref))
        self.assertIsNone(_parse_retry_after_sec("inf", ref))
        self.assertIsNone(_parse_retry_after_sec("", ref))
        self.assertIsNone(_parse_retry_after_sec("not-a-date", ref))
        self.assertAlmostEqual(_parse_retry_after_sec("Wed, 09 Dec 2026 16:00:07 GMT", ref), 7.0, places=3)
        self.assertEqual(_parse_retry_after_sec("Wed, 09 Dec 2026 15:59:50 GMT", ref), 0.0)

    def test_429_single_paced_retry_succeeds_and_enforcer_restricts_retry_to_priority_account(self) -> None:
        cfg_file = self.tmp_path / "enforcer_429.json"
        self._write_wb_cfg(
            cfg_file,
            [
                {"id": "WB_A1", "label": "Webull MARGIN (...1111)"},
                {"id": "WB_A2", "label": "Webull CASH (...2222)"},
                {"id": "WB_A3", "label": "Webull MARGIN (...3333)"},
            ],
            selected_id="WB_A1",
        )

        # 1. Enforcer closed: WB_A1 hits 429 once then succeeds on retry with >= 2.5s backoff
        calls_1: list[str] = []
        sleeps_1: list[float] = []

        def fake_429_then_200(uri, params, headers):
            aid = params.get("account_id")
            calls_1.append(aid)
            if aid == "WB_A1" and len(calls_1) == 1:
                return 429, {"message": "Too Many Requests"}
            if aid == "WB_A1":
                return 200, {"data": [self._sample_order("ORD_429_OK_1")]}
            return 200, {"data": []}

        ad1 = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=fake_429_then_200,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda s: sleeps_1.append(s),
        )
        res1 = ad1.sync_recent(self.db, lookback_days=7)
        self.assertTrue(res1["ok"])
        self.assertEqual(res1["status"], "synced")
        self.assertFalse(res1["partial_history"])
        self.assertEqual(res1["new_fills"], 1)
        self.assertEqual(calls_1, ["WB_A1", "WB_A1", "WB_A2", "WB_A3"])
        self.assertEqual(len(sleeps_1), 3)  # backoff before retry + pace before WB_A2 + pace before WB_A3 (no double-sleep!)
        self.assertGreaterEqual(sleeps_1[0], 2.5)
        self.assertEqual(res1["skipped_accounts"], [])
        self.assertEqual(len(res1["synced_accounts"]), 3)

        # 2. Enforcer open: priority account WB_A1 succeeds; secondary WB_A2 hits 429 -> ZERO retry on secondary, WB_A3 skipped
        calls_2: list[str] = []
        sleeps_2: list[float] = []

        def fake_enf_secondary_429(uri, params, headers):
            aid = params.get("account_id")
            calls_2.append(aid)
            if aid == "WB_A1":
                return 200, {"data": [self._sample_order("ORD_429_OK_1")]}
            return 429, {"message": "rate limit"}

        ad2 = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=fake_enf_secondary_429,
            enforcer_running_fn=lambda: True,
            sleep_fn=lambda s: sleeps_2.append(s),
        )
        res2 = ad2.sync_recent(self.db, lookback_days=7)
        self.assertTrue(res2["ok"])
        self.assertEqual(res2["status"], "partial_rate_limited")
        self.assertTrue(res2["partial_history"])
        self.assertEqual(calls_2, ["WB_A1", "WB_A2"])  # No retry on secondary WB_A2, WB_A3 unreached!
        self.assertEqual(res2["synced_accounts"], [canonicalize_webull_account("WB_A1")])
        self.assertEqual(
            res2["skipped_accounts"],
            [canonicalize_webull_account("WB_A2"), canonicalize_webull_account("WB_A3")],
        )
        self.assertIn("...2222", res2["message"])
        self.assertIn("...3333", res2["message"])
        self.assertIn("HTTP 429", res2["message"])

    def test_retry_after_header_above_cap_skips_retry_and_within_cap_honors_wait(self) -> None:
        cfg_file = self.tmp_path / "enforcer_ra.json"
        self._write_wb_cfg(
            cfg_file,
            [{"id": "WB_RA_1", "label": "Webull CASH (...9001)"}],
            selected_id="WB_RA_1",
        )

        def _make_conn_factory(responses_seq: list[tuple[int, dict[str, str], bytes]]):
            idx_box = [0]

            class _FakeResp:
                def __init__(self, status: int, hdrs: dict[str, str], body: bytes) -> None:
                    self.status = status
                    self._hdrs = {k.lower(): v for k, v in hdrs.items()}
                    self._body = body

                def getheader(self, name: str, default=None):
                    return self._hdrs.get(name.lower(), default)

                def read(self, n: int = -1) -> bytes:
                    return self._body[:n] if n >= 0 else self._body

            class _FakeConn:
                def request(self, method, path, headers=None):
                    pass

                def getresponse(self):
                    st, hdrs, body = responses_seq[idx_box[0]]
                    idx_box[0] += 1
                    return _FakeResp(st, hdrs, body)

                def close(self):
                    pass

            return (lambda host, port, timeout, ctx: _FakeConn()), idx_box

        # Case A: Retry-After: 30 (> 8s cap) -> MUST NOT retry (only 1 call made, zero retry sleep)
        sleeps_hi: list[float] = []
        fac_hi, calls_hi = _make_conn_factory([(429, {"Retry-After": "30"}, b'{"message":"slow down"}')])
        ad_hi = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_conn_factory=fac_hi,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda s: sleeps_hi.append(s),
        )
        res_hi = ad_hi.sync_recent(self.db, lookback_days=7)
        self.assertFalse(res_hi["ok"])
        self.assertEqual(res_hi["status"], "rate_limited")
        self.assertEqual(calls_hi[0], 1)
        self.assertEqual(sleeps_hi, [])
        self.assertIn("Retry-After 30s", res_hi["message"])

        # Case B: Retry-After: 4 (<= 8s cap) -> retries once after sleeping >= 4.0s and succeeds
        sleeps_ok: list[float] = []
        ok_body = json.dumps({"data": [self._sample_order("ORD_RA_4S")]}).encode("utf-8")
        fac_ok, calls_ok = _make_conn_factory(
            [
                (429, {"Retry-After": "4"}, b'{"message":"retry soon"}'),
                (200, {}, ok_body),
            ]
        )
        ad_ok = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_conn_factory=fac_ok,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda s: sleeps_ok.append(s),
        )
        res_ok = ad_ok.sync_recent(self.db, lookback_days=7)
        self.assertTrue(res_ok["ok"])
        self.assertEqual(res_ok["status"], "synced")
        self.assertEqual(calls_ok[0], 2)
        self.assertEqual(sleeps_ok, [4.0])
        self.assertEqual(res_ok["new_fills"], 1)

    def test_v2_v3_404_fallback_paced_sticky_v2_skips_v3_and_stale_account_hint(self) -> None:
        cfg_file = self.tmp_path / "enforcer_stale.json"
        # Subcase A: Account #1 gets 404 on v2 and v3 (stale), Account #2 succeeds on v2 ->
        # verifies sleep between v2 and v3 (no 0ms burst!), Account #2 ingests, and stale hint emitted.
        self._write_wb_cfg(
            cfg_file,
            [
                {"id": "WB_STALE_4511", "label": "Webull MARGIN (...4511)"},
                {"id": "WB_LIVE_KYD0", "label": "Webull CASH (...KYD0)"},
            ],
            selected_id="WB_STALE_4511",
        )
        events_a: list[tuple] = []

        def fake_stale_first(uri, params, headers):
            aid = params.get("account_id")
            ver = headers.get("x-version")
            events_a.append(("req", aid, ver))
            if aid == "WB_STALE_4511":
                return 404, {"message": "account not found"}
            return 200, {"data": [self._sample_order("ORD_LIVE_KYD0")]}

        ad_a = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=fake_stale_first,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda s: events_a.append(("sleep", s)),
        )
        res_a = ad_a.sync_recent(self.db, lookback_days=7)
        self.assertTrue(res_a["ok"])
        self.assertEqual(res_a["status"], "partial_synced")
        self.assertTrue(res_a["partial_history"])
        self.assertEqual(res_a["new_fills"], 1)
        self.assertEqual(res_a["synced_accounts"], [canonicalize_webull_account("WB_LIVE_KYD0")])
        self.assertEqual(res_a["skipped_accounts"], [canonicalize_webull_account("WB_STALE_4511")])
        # Strict pacing check: there MUST be a sleep event between WB_STALE_4511 v2 and WB_STALE_4511 v3!
        self.assertEqual(
            [e[0] for e in events_a],
            ["req", "sleep", "req", "sleep", "req"],
        )
        self.assertEqual(events_a[0], ("req", "WB_STALE_4511", "v2"))
        self.assertEqual(events_a[2], ("req", "WB_STALE_4511", "v3"))
        self.assertEqual(events_a[4], ("req", "WB_LIVE_KYD0", "v2"))
        self.assertIn("stale PnL Enforcer account entry", res_a["message"])
        self.assertIn("...4511", res_a["message"])

        # Subcase B: Now WB_LIVE_KYD0 is selected (runs first and confirms v2 via 200).
        # WB_STALE_4511 returns 404 on v2 -> sticky v2 MUST skip wasted v3 probe (1 call on stale account, not 2)!
        self._write_wb_cfg(
            cfg_file,
            [
                {"id": "WB_STALE_4511", "label": "Webull MARGIN (...4511)"},
                {"id": "WB_LIVE_KYD0", "label": "Webull CASH (...KYD0)"},
            ],
            selected_id="WB_LIVE_KYD0",
        )
        calls_b: list[tuple[str, str]] = []

        def fake_sticky_v2(uri, params, headers):
            aid = params.get("account_id")
            ver = headers.get("x-version")
            calls_b.append((aid, ver))
            if aid == "WB_LIVE_KYD0":
                return 200, {"data": []}
            return 404, {"message": "not found"}

        ad_b = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=fake_sticky_v2,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        res_b = ad_b.sync_recent(self.db, lookback_days=7)
        self.assertTrue(res_b["ok"])
        self.assertEqual(calls_b, [("WB_LIVE_KYD0", "v2"), ("WB_STALE_4511", "v2")])
        self.assertIn("stale PnL Enforcer account entry", res_b["message"])

    def test_selected_id_and_db_bucket_account_priority_ordering(self) -> None:
        cfg_file = self.tmp_path / "enforcer_order.json"
        id_stale = "WB_ORD_STALE_1"
        id_db = "WB_ORD_DB_2"
        id_sel = "WB_ORD_SEL_3"
        canon_db = canonicalize_webull_account(id_db)

        # Pre-seed SQLite with 1 execution under `canon_db` so DB-bucket tiebreak ranks it ahead of `id_stale`
        pre_csv = _build_webull_csv(
            [
                "AAPL,AAPL,Buy,Filled,10,10,200.00,200.00,DAY,12/08/2026 09:35:00 EST,12/08/2026 09:35:01 EST",
            ]
        )
        self.db.import_csv_files([("wb_seed.csv", pre_csv)], webull_account=canon_db)

        self._write_wb_cfg(
            cfg_file,
            [
                {"id": id_stale, "label": "Webull MARGIN (...4511)"},
                {"id": id_db, "label": "Webull MARGIN (...RH8A)"},
                {"id": id_sel, "label": "Webull CASH (...KYD0)"},
            ],
            selected_id=id_sel,
        )
        seen_order: list[str] = []

        def fake_order(uri, params, headers):
            seen_order.append(params.get("account_id"))
            return 200, {"data": []}

        ad = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=fake_order,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        res = ad.sync_recent(self.db, lookback_days=7)
        self.assertTrue(res["ok"])
        self.assertEqual(seen_order, [id_sel, id_db, id_stale])

    def test_sync_brokers_partial_amber_diagnostics_skipped_brokers_and_scoped_cooldown_clear(self) -> None:
        cfg_file = self.tmp_path / "srv_wb_cfg.json"
        tok_file = self.tmp_path / "srv_sc_tok.json"
        diag_file = self.tmp_path / "srv_diag.jsonl"
        bug_file = self.tmp_path / "srv_bug.json"
        wb1, wb2, wb3 = "WB_SRV_1", "WB_SRV_2", "WB_SRV_3"
        self._write_wb_cfg(
            cfg_file,
            [
                {"id": wb1, "label": "Webull MARGIN (...1111)"},
                {"id": wb2, "label": "Webull CASH (...2222)"},
                {"id": wb3, "label": "Webull MARGIN (...3333)"},
            ],
            selected_id=wb1,
        )

        enforcer_state = {"live": False}

        def fake_wb_partial_429(uri, params, headers):
            if params.get("account_id") == wb1:
                return 200, {"data": [self._sample_order("ORD_SRV_PARTIAL_1")]}
            return 429, {"message": "rate limit"}

        wb_ad = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=fake_wb_partial_429,
            enforcer_running_fn=lambda: enforcer_state["live"],
            sleep_fn=lambda _s: None,
        )
        sc_ready = {"ready": False}

        class _StubSchwab(SchwabSyncAdapter):
            def get_status(self):
                return {
                    "broker": "SCHWAB",
                    "ready": sc_ready["ready"],
                    "status": "ready" if sc_ready["ready"] else "not_configured",
                    "enforcer_running": enforcer_state["live"],
                    "accounts": [{"account": "SCHWAB_101", "label": "Schwab (...101)"}] if sc_ready["ready"] else [],
                    "message": "ok",
                }

            def sync_recent(self, db, lookback_days=7, disabled_accounts=None):
                if not sc_ready["ready"]:
                    return {"ok": False, "broker": "SCHWAB", "status": "not_configured", "message": "not configured", "new_fills": 0, "skipped_fills": 0, "upgraded_fills": 0}
                return {"ok": True, "broker": "SCHWAB", "status": "synced", "message": "Schwab sync complete (0 new).", "new_fills": 0, "skipped_fills": 0, "upgraded_fills": 0}

        sc_ad = _StubSchwab(token_path=str(tok_file), config_path=str(cfg_file))
        server, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            schwab_adapter=sc_ad,
            webull_adapter=wb_ad,
            config_path=str(cfg_file),
            token_path=str(tok_file),
            diagnostics_path=str(diag_file),
            bug_buffer_path=str(bug_file),
            sync_cooldown_sec=30.0,
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            def _post(path: str, payload: dict):
                req = urllib.request.Request(
                    f"{base}{path}",
                    data=json.dumps(payload).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                )
                with opener.open(req, timeout=4.0) as r:
                    return r.status, json.loads(r.read().decode("utf-8"))

            def _wait_job():
                for _ in range(60):
                    with opener.open(
                        urllib.request.Request(f"{base}/api/job-status", headers={"X-Journal-Token": ctx.csrf_token}),
                        timeout=3.0,
                    ) as rj:
                        job = json.loads(rj.read().decode("utf-8"))["job"]
                        if not job["running"]:
                            return job
                    time.sleep(0.03)
                raise AssertionError("Background job timed out")

            # 1. Partial Webull 429 on single-broker sync MUST set top-level `partial: True`, log Tier-1 diagnostic,
            #    and record ZERO Tier-2 bug_buffer signatures!
            st_sync, _ = _post("/api/sync-brokers", {"broker": "WEBULL", "lookback_days": 7, "auto": False})
            self.assertEqual(st_sync, 202)
            job1 = _wait_job()
            self.assertTrue(job1["ok"])
            self.assertTrue(job1["result"]["ok"])
            self.assertTrue(job1["result"]["partial"])
            self.assertIn("...2222", job1["result"]["message"])
            self.assertIn("...3333", job1["result"]["message"])
            self.assertEqual(ctx.bug_buffer.get_summary_counts()["buffered_signatures"], 0)
            diag_txt = diag_file.read_text(encoding="utf-8")
            self.assertIn("adapter_partial_sync", diag_txt)

            # 2. Scoped cooldown clear:
            #    - Toggling a SCHWAB account clears SCHWAB cooldown, NOT WEBULL!
            ctx._last_sync_ts["SCHWAB"] = time.monotonic()
            ctx._last_sync_ts["WEBULL"] = time.monotonic()
            _post("/api/settings/preferences", {"toggle_sync_account": {"account": "SCHWAB_101", "sync_enabled": False}})
            self.assertNotIn("SCHWAB", ctx._last_sync_ts)
            self.assertIn("WEBULL", ctx._last_sync_ts)

            #    - No-op toggle (setting SCHWAB_101 False again) does NOT clear SCHWAB cooldown
            ctx._last_sync_ts["SCHWAB"] = time.monotonic()
            _post("/api/settings/preferences", {"toggle_sync_account": {"account": "SCHWAB_101", "sync_enabled": False}})
            self.assertIn("SCHWAB", ctx._last_sync_ts)

            #    - Toggling a WEBULL account while Enforcer IS LIVE keeps WEBULL cooldown intact
            enforcer_state["live"] = True
            _post(
                "/api/settings/preferences",
                {"toggle_sync_account": {"account": canonicalize_webull_account(wb3), "sync_enabled": False}},
            )
            self.assertIn("WEBULL", ctx._last_sync_ts)

            #    - Toggling a WEBULL account while Enforcer is CLOSED clears WEBULL cooldown (not SCHWAB)
            enforcer_state["live"] = False
            _post(
                "/api/settings/preferences",
                {"toggle_sync_account": {"account": canonicalize_webull_account(wb2), "sync_enabled": False}},
            )
            self.assertNotIn("WEBULL", ctx._last_sync_ts)
            self.assertIn("SCHWAB", ctx._last_sync_ts)

            # 3. Structured `skipped_brokers` for auto-sync while Enforcer is live:
            #    (a) Schwab unconfigured -> immediate `skipped: True` with `skipped_brokers`
            enforcer_state["live"] = True
            sc_ready["ready"] = False
            ctx.clear_sync_cooldown()
            st_auto1, doc_auto1 = _post("/api/sync-brokers", {"broker": "ALL", "auto": True})
            self.assertEqual(st_auto1, 200)
            self.assertTrue(doc_auto1["skipped"])
            self.assertEqual(len(doc_auto1["skipped_brokers"]), 1)
            self.assertEqual(doc_auto1["skipped_brokers"][0]["broker"], "WEBULL")
            self.assertEqual(doc_auto1["skipped_brokers"][0]["reason"], "enforcer_live")

            #    (b) Schwab ready + enabled -> runs Schwab job and STILL surfaces `skipped_brokers` for Webull
            sc_ready["ready"] = True
            _post("/api/settings/preferences", {"toggle_sync_account": {"account": "SCHWAB_101", "sync_enabled": True}})
            ctx.clear_sync_cooldown()
            st_auto2, _ = _post("/api/sync-brokers", {"broker": "ALL", "auto": True})
            self.assertEqual(st_auto2, 202)
            job2 = _wait_job()
            self.assertTrue(job2["result"]["ok"])
            self.assertFalse(job2["result"]["partial"])
            self.assertEqual(len(job2["result"]["skipped_brokers"]), 1)
            self.assertEqual(job2["result"]["skipped_brokers"][0]["broker"], "WEBULL")
            self.assertEqual(job2["result"]["skipped_brokers"][0]["reason"], "enforcer_live")

            #    (c) All Webull accounts disabled while Enforcer is live -> MUST NOT emit `enforcer_live` Webull skip!
            _post(
                "/api/settings/preferences",
                {
                    "disabled_sync_accounts": [
                        canonicalize_webull_account(wb1),
                        canonicalize_webull_account(wb2),
                        canonicalize_webull_account(wb3),
                    ]
                },
            )
            ctx.clear_sync_cooldown()
            st_auto3, _ = _post("/api/sync-brokers", {"broker": "ALL", "auto": True})
            self.assertEqual(st_auto3, 202)
            job3 = _wait_job()
            self.assertTrue(job3["result"]["ok"])
            self.assertEqual(job3["result"]["skipped_brokers"], [])
            self.assertNotIn("Webull auto-sync skipped", job3["result"]["message"])

            # 4. Verify embedded dashboard JS includes Syncing... state, skipped_brokers, and passes `node --check`
            with opener.open(urllib.request.Request(f"{base}/"), timeout=3.0) as r_html:
                html_doc = r_html.read().decode("utf-8")
            self.assertIn('syncBtn.textContent = "Syncing..."', html_doc)
            self.assertIn("AUTO_QUIET_SYNC_STATUSES", html_doc)
            self.assertIn("skipped_brokers", html_doc)
            m_js = re.search(r"<script>([\s\S]*?)</script>", html_doc)
            self.assertIsNotNone(m_js)
            node_bin = shutil.which("node")
            if node_bin and m_js:
                js_tmp = self.tmp_path / "sync_ux_syntax.js"
                js_tmp.write_text(m_js.group(1), encoding="utf-8")
                chk = subprocess.run([node_bin, "--check", str(js_tmp)], capture_output=True, text=True, timeout=10.0)
                self.assertEqual(chk.returncode, 0, msg=f"JS syntax error:\n{chk.stderr}")
        finally:
            server.shutdown()
            server.server_close()
            t.join(timeout=2.0)

    def test_cold_audit_regressions_mixed_404_429_58d_window2_discovery_pacing_and_schwab_only(self) -> None:
        # 1. Mixed 3-account sync: Acct1=404 (stale), Acct2=200, Acct3=429 (Enforcer open -> no retry on Acct3).
        #    HTTP 429 partial reason MUST name ONLY Acct3 (not Acct1!), while Acct1 gets the stale 404 hint.
        cfg_mix = self.tmp_path / "enforcer_mix.json"
        self._write_wb_cfg(
            cfg_mix,
            [
                {"id": "WB_MIX_1", "label": "Webull MARGIN (...4511)"},
                {"id": "WB_MIX_2", "label": "Webull MARGIN (...RH8A)"},
                {"id": "WB_MIX_3", "label": "Webull CASH (...KYD0)"},
            ],
            selected_id="WB_MIX_1",
        )

        def fake_mix(uri, params, headers):
            aid = params.get("account_id")
            if aid == "WB_MIX_1":
                return 404, {"message": "not found"}
            if aid == "WB_MIX_2":
                return 200, {"data": [self._sample_order("ORD_MIX_2")]}
            return 429, {"message": "rate limit"}

        ad_mix = WebullSyncAdapter(
            config_path=str(cfg_mix),
            http_get_fn=fake_mix,
            enforcer_running_fn=lambda: True,
            sleep_fn=lambda _s: None,
        )
        res_mix = ad_mix.sync_recent(self.db, lookback_days=7)
        self.assertTrue(res_mix["ok"])
        self.assertEqual(res_mix["status"], "partial_rate_limited")
        self.assertEqual(res_mix["synced_accounts"], [canonicalize_webull_account("WB_MIX_2")])
        self.assertEqual(
            res_mix["skipped_accounts"],
            [canonicalize_webull_account("WB_MIX_1"), canonicalize_webull_account("WB_MIX_3")],
        )
        pr_429 = [r for r in res_mix["partial_reasons"] if "HTTP 429" in r]
        self.assertEqual(len(pr_429), 1)
        self.assertIn("...KYD0", pr_429[0])
        self.assertNotIn("...4511", pr_429[0])
        self.assertTrue(any("...4511" in r and "stale PnL Enforcer account entry" in r for r in res_mix["partial_reasons"]))

        # 2. Multi-window (58d) non-200 on Window 2 after 200 on Window 1 MUST record HTTP 500 in partial_reasons
        #    and exclude the incomplete account from synced_accounts.
        cfg_58 = self.tmp_path / "enforcer_58.json"
        self._write_wb_cfg(
            cfg_58,
            [{"id": "WB_58_1", "label": "Webull CASH (...5858)"}],
            selected_id="WB_58_1",
        )
        win_calls = [0]

        def fake_58_win2_500(uri, params, headers):
            win_calls[0] += 1
            if win_calls[0] == 1:
                return 200, {"data": [self._sample_order("ORD_58_W1")]}
            return 500, {"message": "internal error"}

        ad_58 = WebullSyncAdapter(
            config_path=str(cfg_58),
            http_get_fn=fake_58_win2_500,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        res_58 = ad_58.sync_recent(self.db, lookback_days=58)
        self.assertTrue(res_58["ok"])
        self.assertEqual(res_58["status"], "partial_synced")
        self.assertEqual(res_58["synced_accounts"], [])
        self.assertTrue(any("HTTP 500" in r and "...5858" in r for r in res_58["partial_reasons"]))
        self.assertIn("HTTP 500", res_58["message"])

        # 3. Live discovery (`cached_accounts == []`) MUST pace before first orders request, AND Enforcer-open
        #    priority Account #1 429 retry MUST honor `2.0 * pace_sec` (`3.3s`).
        cfg_disc = self.tmp_path / "enforcer_disc.json"
        self._write_wb_cfg(cfg_disc, [], selected_id="")
        disc_events: list[tuple] = []
        ord_hits = [0]

        def fake_disc_and_429(uri, params, headers):
            disc_events.append(("req", uri))
            if uri == "/trading/accounts/list":
                return 200, [{"account_id": "WB_DISC_1", "account_type": "CASH"}]
            ord_hits[0] += 1
            if ord_hits[0] == 1:
                return 429, {"message": "too fast"}
            return 200, {"data": []}

        ad_disc = WebullSyncAdapter(
            config_path=str(cfg_disc),
            http_get_fn=fake_disc_and_429,
            enforcer_running_fn=lambda: True,
            sleep_fn=lambda s: disc_events.append(("sleep", round(s, 2))),
        )
        res_disc = ad_disc.sync_recent(self.db, lookback_days=7)
        self.assertTrue(res_disc["ok"])
        self.assertEqual(
            disc_events,
            [
                ("req", "/trading/accounts/list"),
                ("sleep", 1.65),  # paced after live discovery before first orders call!
                ("req", "/trading/orders/historical-orders/list"),
                ("sleep", 3.3),   # 2.0 * 1.65s Enforcer-open priority Account #1 429 backoff!
                ("req", "/trading/orders/historical-orders/list"),
            ],
        )

        # 4. `not any_http_200` with `pre_warnings` (skipped WEBULL_DEFAULT rekey) MUST surface the real 429/network
        #    error as `message`, NOT the unrelated rekey pre-warning!
        db_pre = JournalDB(str(self.tmp_path / "pre_warn.db"))
        csv_row = _build_webull_csv(
            ["AAPL,AAPL,Buy,Filled,10,10,200.00,200.00,DAY,12/08/2026 09:35:00 EST,12/08/2026 09:35:01 EST"]
        )
        db_pre.import_csv_files([("def.csv", csv_row)], webull_account="WEBULL_DEFAULT")
        db_pre.import_csv_files([("oth.csv", csv_row)], webull_account="WEBULL_DEADBEEF")
        cfg_pre = self.tmp_path / "enforcer_pre.json"
        self._write_wb_cfg(cfg_pre, [{"id": "WB_PRE_ONLY", "label": "Webull CASH (...7777)"}], selected_id="WB_PRE_ONLY")
        ad_pre = WebullSyncAdapter(
            config_path=str(cfg_pre),
            http_get_fn=lambda uri, params, headers: (429, {"message": "rate limit"}),
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        res_pre = ad_pre.sync_recent(db_pre, lookback_days=7)
        self.assertFalse(res_pre["ok"])
        self.assertEqual(res_pre["status"], "rate_limited")
        self.assertIn("HTTP 429", res_pre["message"])
        self.assertNotIn("WEBULL_DEFAULT", res_pre["message"])

        # 5. Schwab-only user (Webull not configured) with Enforcer live -> auto-sync MUST NOT emit Webull skipped_brokers!
        cfg_sc_only = self.tmp_path / "schwab_only_cfg.json"
        cfg_sc_only.write_text(json.dumps({"brokers": {"SCHWAB": {"app_key": "sc_k"}}}), encoding="utf-8")
        wb_unconf = WebullSyncAdapter(
            config_path=str(cfg_sc_only),
            enforcer_running_fn=lambda: True,
            sleep_fn=lambda _s: None,
        )

        class _ReadySchwabOnly(SchwabSyncAdapter):
            def get_status(self):
                return {
                    "broker": "SCHWAB",
                    "ready": True,
                    "status": "ready",
                    "enforcer_running": True,
                    "accounts": [{"account": "SCHWAB_202", "label": "Schwab (...202)"}],
                    "message": "ok",
                }

            def sync_recent(self, db, lookback_days=7, disabled_accounts=None):
                return {
                    "ok": True,
                    "broker": "SCHWAB",
                    "status": "synced",
                    "message": "Schwab sync complete (0 new).",
                    "new_fills": 0,
                    "skipped_fills": 0,
                    "upgraded_fills": 0,
                }

        srv_sc, ctx_sc = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            schwab_adapter=_ReadySchwabOnly(token_path=str(self.tmp_path / "sc_tok.json"), config_path=str(cfg_sc_only)),
            webull_adapter=wb_unconf,
            config_path=str(cfg_sc_only),
            token_path=str(self.tmp_path / "sc_tok.json"),
        )
        t_sc = threading.Thread(target=srv_sc.serve_forever, daemon=True)
        t_sc.start()
        try:
            op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            b_sc = f"http://127.0.0.1:{ctx_sc.bound_port}"
            h_sc = {"X-Journal-Token": ctx_sc.csrf_token, "Content-Type": "application/json"}
            req_s = urllib.request.Request(
                f"{b_sc}/api/sync-brokers",
                data=json.dumps({"broker": "ALL", "auto": True}).encode("utf-8"),
                method="POST",
                headers=h_sc,
            )
            with op.open(req_s, timeout=4.0) as r_s:
                self.assertEqual(r_s.status, 202)
            for _ in range(60):
                with op.open(urllib.request.Request(f"{b_sc}/api/job-status", headers={"X-Journal-Token": ctx_sc.csrf_token}), timeout=3.0) as r_j:
                    j_sc = json.loads(r_j.read().decode("utf-8"))["job"]
                    if not j_sc["running"]:
                        break
                time.sleep(0.03)
            self.assertTrue(j_sc["result"]["ok"])
            self.assertEqual(j_sc["result"]["skipped_brokers"], [])
            self.assertNotIn("Webull auto-sync skipped", j_sc["result"]["message"])
        finally:
            srv_sc.shutdown()
            srv_sc.server_close()
            t_sc.join(timeout=2.0)


class TestIntradayExecutionCharts(unittest.TestCase):
    """Comprehensive verification for Tradervue-style Intraday Execution Charts,
    permanent WITHOUT ROWID SQLite OHLCV cache, 1m CSV parser, hardened Schwab/Webull
    market-data fetchers, circuit-breaker unlatch, and localhost API consent gates."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory(prefix="pnl_journal_charts_test_")
        self.tmp_path = pathlib.Path(self.tmp_dir.name)
        self.db_path = str(self.tmp_path / "charts_test.db")
        self.db = JournalDB(self.db_path)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    @staticmethod
    def _mk_exec(
        *,
        exec_id: str,
        account: str,
        symbol: str,
        exec_time_et: str,
        side: str,
        qty: str,
        price: str,
        asset_type: str = "EQUITY",
        underlying: Optional[str] = None,
        pos_effect: str = "AUTO",
        source_seq: int = 0,
    ) -> dict:
        from decimal import Decimal
        import journal_db as jdb

        utc_iso = jdb.et_str_to_utc_iso(exec_time_et)
        return {
            "exec_id": exec_id,
            "account": account,
            "exec_time_utc": utc_iso,
            "exec_time_et": exec_time_et,
            "trade_date_et": exec_time_et[:10],
            "source_seq": source_seq,
            "symbol": symbol,
            "underlying": underlying or symbol.split(" ")[0],
            "asset_type": asset_type,
            "multiplier": Decimal("100") if asset_type == "OPTION" else Decimal("1"),
            "side": side,
            "pos_effect": pos_effect,
            "qty": Decimal(qty),
            "price": Decimal(price),
            "commission": Decimal("0"),
            "fees": Decimal("0"),
            "fees_status": "final",
            "source": "test_seed",
            "source_key": f"tst|{exec_id}",
            "raw_ref": exec_id,
        }

    def test_ohlcv_schema_without_rowid_bounds_zero_tombstone_and_csv_protection(self) -> None:
        import journal_db as jdb

        conn = self.db._connect()
        try:
            ver = conn.execute("PRAGMA user_version;").fetchone()[0]
            self.assertEqual(ver, jdb.SCHEMA_VERSION)
            self.assertEqual(ver, 2)
            ddl_rows = {
                r["name"]: str(r["sql"])
                for r in conn.execute(
                    "SELECT name, sql FROM sqlite_master WHERE type='table' AND name IN ('ohlcv_bars', 'ohlcv_days')"
                ).fetchall()
            }
            self.assertIn("WITHOUT ROWID", ddl_rows["ohlcv_bars"].upper())
            self.assertIn("WITHOUT ROWID", ddl_rows["ohlcv_days"].upper())
            # Zero secondary indexes on ohlcv_bars
            sec_idx = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='ohlcv_bars' AND sql IS NOT NULL"
            ).fetchall()
            self.assertEqual(sec_idx, [])
        finally:
            conn.close()

        # Half-open DST-exact bounds (2026-03-08 = 23h, 2026-11-01 = 25h, 2026-12-09 = 24h)
        s_sp, e_sp, _ = jdb.et_date_utc_bounds("2026-03-08")
        self.assertEqual(e_sp - s_sp, 23 * 3600)
        s_fb, e_fb, _ = jdb.et_date_utc_bounds("2026-11-01")
        self.assertEqual(e_fb - s_fb, 25 * 3600)
        s_nm, e_nm, et_2005 = jdb.et_date_utc_bounds("2026-12-09")
        self.assertEqual(e_nm - s_nm, 24 * 3600)
        self.assertEqual(et_2005 - s_nm, 20 * 3600 + 5 * 60)

        # Zero negative tombstones when upserting empty bars
        res_empty = self.db.upsert_ohlcv_day_bars("NVDA", "2026-12-09", [], source="schwab_api")
        self.assertEqual(res_empty["saved"], 0)
        conn = self.db._connect()
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM ohlcv_bars").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM ohlcv_days").fetchone()[0], 0)
        finally:
            conn.close()

        # Upsert csv_1m bars and verify protect_csv=True blocks API overwrite
        t0930 = s_nm + 9 * 3600 + 30 * 60
        csv_bars = [
            {"bar_ts_utc": t0930, "open": 140.0, "high": 141.0, "low": 139.5, "close": 140.5, "volume": 5000},
            {"bar_ts_utc": t0930 + 60, "open": 140.5, "high": 142.0, "low": 140.2, "close": 141.8, "volume": 6000},
        ]
        u_csv = self.db.upsert_ohlcv_day_bars(
            "NVDA", "2026-12-09", csv_bars, source="csv_1m", has_volume=True, is_complete=True, protect_csv=False
        )
        self.assertEqual(u_csv["saved"], 2)
        api_bars = [
            {"bar_ts_utc": t0930, "open": 999.0, "high": 999.5, "low": 998.0, "close": 999.0, "volume": 100},
        ]
        u_prot = self.db.upsert_ohlcv_day_bars(
            "NVDA", "2026-12-09", api_bars, source="schwab_api", protect_csv=True
        )
        self.assertTrue(u_prot["skipped_csv_protected"])
        got = self.db.get_ohlcv_day_bars("NVDA", "2026-12-09")
        self.assertEqual(len(got["bars"]), 2)
        self.assertEqual(got["bars"][0]["o"], 140.0)
        self.assertEqual(got["bars"][0]["t_et"], "09:30")
        self.assertEqual(got["bars"][0]["min_et"], 570)
        self.assertEqual(got["day_meta"]["source"], "csv_1m")
        self.assertTrue(got["day_meta"]["is_complete"])

    def test_chart_session_context_open_positions_multiday_flips_exclusions_and_account_filters(self) -> None:
        execs = [
            # 1. SCHWAB_101 NVDA across-zero flip on 2026-12-09 (BUY 100 -> SELL 200 -> BUY 100)
            self._mk_exec(exec_id="e1", account="SCHWAB_101", symbol="NVDA", exec_time_et="2026-12-09 09:31:10", side="BUY", qty="100", price="140.00", source_seq=1),
            self._mk_exec(exec_id="e2_flip", account="SCHWAB_101", symbol="NVDA", exec_time_et="2026-12-09 09:32:20", side="SELL", qty="200", price="141.00", source_seq=2),
            self._mk_exec(exec_id="e3", account="SCHWAB_101", symbol="NVDA", exec_time_et="2026-12-09 09:35:05", side="BUY", qty="100", price="140.25", source_seq=3),
            # 2. SCHWAB_101 NVDA still-OPEN entry on 2026-12-09
            self._mk_exec(exec_id="e4_open", account="SCHWAB_101", symbol="NVDA", exec_time_et="2026-12-09 15:45:00", side="BUY", qty="50", price="142.00", source_seq=4),
            # 3. WEBULL_202 NVDA carried-in multi-day trade (entry Dec 8 @ 100, partial exit Dec 9 @ 105, final exit Dec 10 @ 115)
            self._mk_exec(exec_id="e5_in", account="WEBULL_202", symbol="NVDA", exec_time_et="2026-12-08 15:50:00", side="BUY", qty="200", price="100.00", source_seq=5),
            self._mk_exec(exec_id="e6_p1", account="WEBULL_202", symbol="NVDA", exec_time_et="2026-12-09 10:05:00", side="SELL", qty="100", price="105.00", source_seq=6),
            self._mk_exec(exec_id="e7_p2", account="WEBULL_202", symbol="NVDA", exec_time_et="2026-12-10 10:15:00", side="SELL", qty="100", price="115.00", source_seq=7),
            # 4. Option-only AAPL trade on 2026-12-09 (must NOT authorize equity "AAPL")
            self._mk_exec(exec_id="e8_opt1", account="SCHWAB_101", symbol="AAPL 261218C00230000", underlying="AAPL", asset_type="OPTION", exec_time_et="2026-12-09 09:40:00", side="BUY", qty="1", price="3.50", pos_effect="TO OPEN", source_seq=8),
            self._mk_exec(exec_id="e9_opt2", account="SCHWAB_101", symbol="AAPL 261218C00230000", underlying="AAPL", asset_type="OPTION", exec_time_et="2026-12-09 09:55:00", side="SELL", qty="1", price="4.10", pos_effect="TO CLOSE", source_seq=9),
            # 5. Unclosed overnight swing position entered on 2026-12-01 (for dynamic B4 test)
            self._mk_exec(exec_id="e10_sw", account="SCHWAB_101", symbol="MSFT", exec_time_et="2026-12-01 11:00:00", side="BUY", qty="10", price="420.00", source_seq=10),
        ]
        self.db.ingest_executions(execs)

        # Full ALL-accounts view on NVDA 2026-12-09
        ctx_all = self.db.get_chart_session_context("NVDA", "2026-12-09", account=None)
        self.assertTrue(ctx_all["traded"])
        self.assertEqual(ctx_all["asset_type"], "EQUITY")
        self.assertEqual(ctx_all["accounts"], ["SCHWAB_101", "WEBULL_202"])
        fill_times = [f["time_et"] for f in ctx_all["fills"]]
        # Position-flip fill at 09:32:20 appears twice with the SAME deterministic exec_id (T1 EXIT + T2 ENTRY)
        flip_fills = [f for f in ctx_all["fills"] if f["time_et"] == "09:32:20"]
        self.assertEqual(len(flip_fills), 2)
        self.assertEqual(flip_fills[0]["exec_id"], flip_fills[1]["exec_id"])
        self.assertEqual({f["leg_role"] for f in flip_fills}, {"ENTRY", "EXIT"})
        # Still-OPEN entry at 15:45:00 appears; Dec 9 partial exit at 10:05:00 appears; Dec 8 (15:50) & Dec 10 (10:15) do NOT
        self.assertIn("15:45:00", fill_times)
        self.assertIn("10:05:00", fill_times)
        self.assertNotIn("15:50:00", fill_times)
        self.assertNotIn("10:15:00", fill_times)

        # Verify carried-in multi-day bridge uses Dec 9 exit VWAP ($105), NOT trade-level avg_exit ($110)!
        wb_bridges = [b for b in ctx_all["trade_bridges"] if b["account"] == "WEBULL_202"]
        self.assertEqual(len(wb_bridges), 1)
        self.assertTrue(wb_bridges[0]["carried_in"])
        self.assertAlmostEqual(wb_bridges[0]["entry_price"], 100.0, places=4)
        self.assertAlmostEqual(wb_bridges[0]["exit_price"], 105.0, places=4)
        self.assertAlmostEqual(wb_bridges[0]["day_pnl"], 500.0, places=2)

        # Verify still-OPEN position has still_open_or_future_exit=True
        open_brs = [b for b in ctx_all["trade_bridges"] if b["status"] == "OPEN"]
        self.assertEqual(len(open_brs), 1)
        self.assertTrue(open_brs[0]["still_open_or_future_exit"])

        # 3-case account filter parity: broker-wide SCHWAB vs WEBULL vs exact account
        ctx_sc = self.db.get_chart_session_context("NVDA", "2026-12-09", account="SCHWAB")
        self.assertEqual(ctx_sc["accounts"], ["SCHWAB_101"])
        self.assertNotIn("10:05:00", [f["time_et"] for f in ctx_sc["fills"]])
        ctx_wb = self.db.get_chart_session_context("NVDA", "2026-12-09", account="WEBULL")
        self.assertEqual(ctx_wb["accounts"], ["WEBULL_202"])
        self.assertEqual([f["time_et"] for f in ctx_wb["fills"]], ["10:05:00"])

        # Exact symbol isolation: AAPL equity MUST NOT match AAPL option day
        self.assertFalse(self.db.verify_symbol_traded_on_date("AAPL", "2026-12-09")["traded"])
        opt_chk = self.db.verify_symbol_traded_on_date("AAPL 261218C00230000", "2026-12-09")
        self.assertTrue(opt_chk["traded"])
        self.assertEqual(opt_chk["asset_type"], "OPTION")

        # Excluded / deleted trade never renders on chart
        t1_id = next(f["trade_id"] for f in ctx_sc["fills"] if f["time_et"] == "09:31:10")
        self.db.save_trade_override(t1_id, track_state="deleted")
        ctx_after_del = self.db.get_chart_session_context("NVDA", "2026-12-09", account="SCHWAB")
        self.assertNotIn("09:31:10", [f["time_et"] for f in ctx_after_del["fills"]])
        # Dynamic B4 overnight-open exclusion when ignore_swing_trades is ON
        self.assertTrue(self.db.get_chart_session_context("MSFT", "2026-12-01")["traded"])
        self.db.set_ignore_swing_trades(True)
        self.assertFalse(self.db.get_chart_session_context("MSFT", "2026-12-01")["traded"])

    def test_parse_ohlcv_1m_csv_tradingview_tos_spacing_and_alignment_gates(self) -> None:
        import journal_db as jdb

        s_utc, _, _ = jdb.et_date_utc_bounds("2026-12-09")
        t0930 = s_utc + 9 * 3600 + 30 * 60
        fills = [{"exec_ts_utc": t0930 + 15, "price": 140.40}, {"exec_ts_utc": t0930 + 75, "price": 141.10}]

        # 1. TradingView CSV with extra VWAP/EMA indicator columns between close and Volume + UNIX epoch
        tv_csv = (
            "time,open,high,low,close,VWAP,EMA 20,Volume,Volume MA\n"
            f"{t0930},140.00,140.80,139.90,140.60,140.30,140.10,12500,10000\n"
            f"{t0930 + 60}.0,140.60,141.40,140.50,141.20,140.70,140.30,18000,12000\n"
            f"{t0930 + 120},141.20,141.60,140.90,141.00,140.85,140.45,9500,11000\n"
        ).encode("utf-8")
        res_tv = jdb.parse_ohlcv_1m_csv_bytes(tv_csv, "NVDA", "2026-12-09", session_fills=fills, file_name="tv_nvda.csv")
        self.assertEqual(len(res_tv["bars"]), 3)
        self.assertTrue(res_tv["has_volume"])
        self.assertEqual(res_tv["alignment_note"], "")

        # 2. thinkorswim split Date,Time naive ET CSV + preamble line
        tos_csv = (
            "Chart Export - NVDA 1m\n"
            "Date,Time,Open,High,Low,Close,Volume\n"
            "12/09/2026,09:30:00,140.00,140.80,139.90,140.60,12500\n"
            "12/09/2026,09:31:00,140.60,141.40,140.50,141.20,18000\n"
            "12/09/2026,09:32:00,141.20,141.60,140.90,141.00,9500\n"
        ).encode("utf-8")
        res_tos = jdb.parse_ohlcv_1m_csv_bytes(tos_csv, "NVDA", "2026-12-09", session_fills=fills, file_name="tos_nvda.csv")
        self.assertEqual(len(res_tos["bars"]), 3)

        # 3. Reject 5-minute spacing
        # 3. Grid-aligned 5m CSV now succeeds with `bar_interval_min == 5`, while unsupported 30m / 2m spacings fail
        csv_5m = (
            "time,open,high,low,close,volume\n"
            f"{t0930},140.00,140.80,139.90,140.60,1000\n"
            f"{t0930 + 300},140.60,141.40,140.50,141.20,1000\n"
            f"{t0930 + 600},141.20,141.60,140.90,141.00,1000\n"
        ).encode("utf-8")
        res_5m = jdb.parse_ohlcv_1m_csv_bytes(csv_5m, "NVDA", "2026-12-09", session_fills=fills)
        self.assertEqual(res_5m["bar_interval_min"], 5)
        self.assertEqual(len(res_5m["bars"]), 3)

        csv_30m = (
            "time,open,high,low,close,volume\n"
            f"{t0930},140.00,140.80,139.90,140.60,1000\n"
            f"{t0930 + 1800},140.60,141.40,140.50,141.20,1000\n"
            f"{t0930 + 3600},141.20,141.60,140.90,141.00,1000\n"
        ).encode("utf-8")
        with self.assertRaisesRegex(ValueError, "30-minute"):
            jdb.parse_ohlcv_1m_csv_bytes(csv_30m, "NVDA", "2026-12-09", session_fills=fills)

        csv_2m = (
            "time,open,high,low,close,volume\n"
            f"{t0930},140.00,140.80,139.90,140.60,1000\n"
            f"{t0930 + 120},140.60,141.40,140.50,141.20,1000\n"
            f"{t0930 + 240},141.20,141.60,140.90,141.00,1000\n"
        ).encode("utf-8")
        with self.assertRaisesRegex(ValueError, "2-minute"):
            jdb.parse_ohlcv_1m_csv_bytes(csv_2m, "NVDA", "2026-12-09", session_fills=fills)

        # 4. Tight low-priced ($2.00) fill-alignment gate catches $0.30 mismatch (15% > max($0.05, 3%))
        cheap_fills = [{"exec_ts_utc": t0930 + 10, "price": 2.00}]
        cheap_bad_csv = (
            "time,open,high,low,close,volume\n"
            f"{t0930},2.35,2.45,2.30,2.40,5000\n"
            f"{t0930 + 60},2.40,2.48,2.38,2.45,5000\n"
            f"{t0930 + 120},2.45,2.50,2.42,2.48,5000\n"
        ).encode("utf-8")
        with self.assertRaisesRegex(ValueError, "do not align"):
            jdb.parse_ohlcv_1m_csv_bytes(cheap_bad_csv, "PENNY", "2026-12-09", session_fills=cheap_fills)

        # 5. Naive timezone shift hint (-3h PT vs ET)
        shifted_csv = (
            "Date,Time,Open,High,Low,Close,Volume\n"
            "2026-12-09,06:30:00,140.00,140.80,139.90,140.60,1000\n"
            "2026-12-09,06:31:00,140.60,141.40,140.50,141.20,1000\n"
            "2026-12-09,09:30:00,180.00,181.00,179.00,180.50,1000\n"
            "2026-12-09,09:31:00,180.50,181.50,180.00,181.00,1000\n"
        ).encode("utf-8")
        with self.assertRaisesRegex(ValueError, r"shifted by -3h"):
            jdb.parse_ohlcv_1m_csv_bytes(shifted_csv, "NVDA", "2026-12-09", session_fills=fills)

        # 6. Zero overlap (premarket-only fill vs RTH-only CSV) accepts with non-empty alignment_note
        pm_fills = [{"exec_ts_utc": s_utc + 8 * 3600 + 15 * 60, "price": 139.00}]
        res_no_ov = jdb.parse_ohlcv_1m_csv_bytes(tv_csv, "NVDA", "2026-12-09", session_fills=pm_fills)
        self.assertEqual(len(res_no_ov["bars"]), 3)
        self.assertIn("do not overlap", res_no_ov["alignment_note"])

    def test_schwab_fetch_1m_bars_safety_no_401_refresh_and_latch_identity(self) -> None:
        tok_path = self.tmp_path / "schwab_token.json"
        cfg_path = self.tmp_path / "enforcer_config.json"
        now_s = int(time.time())
        cfg_path.write_text(json.dumps({"brokers": {"SCHWAB": {"app_key": "SC_KEY_1234", "app_secret": "SC_SEC"}}}), encoding="utf-8")

        def _write_tok(acc_tok: str, creation_ts: int, ref_tok: str = "REF_1") -> None:
            tok_path.write_text(
                json.dumps(
                    {
                        "creation_timestamp": creation_ts,
                        "token": {
                            "access_token": acc_tok,
                            "refresh_token": ref_tok,
                            "expires_at": now_s + 1500,
                            "scope": "api",
                        },
                    }
                ),
                encoding="utf-8",
            )

        _write_tok("ACC_V1", creation_ts=1700000000)

        oauth_calls = []
        http_urls = []

        def _fake_get(url: str, tok: str):
            http_urls.append((url, tok))
            if "401_ROTATE" in url:
                if tok == "ACC_V1":
                    _write_tok("ACC_V2", creation_ts=1700000000)
                    return 401, None
                return 200, {"candles": [{"datetime": 1796826600000, "open": 10, "high": 11, "low": 9.5, "close": 10.5, "volume": 500}]}
            if "BRK%2FB" in url:
                return 200, {"candles": [{"datetime": 1796826600000, "open": 450, "high": 452, "low": 449, "close": 451, "volume": 200}]}
            return 403, None

        ad = SchwabSyncAdapter(
            token_path=str(tok_path),
            config_path=str(cfg_path),
            owns_token=False,
            allow_shared_token_refresh=True,
            http_get_fn=_fake_get,
            oauth_post_fn=lambda *a, **kw: oauth_calls.append(a) or (200, {}),
            enforcer_running_fn=lambda: False,
        )

        # 1. Exact allowlist rejects non-pricehistory marketdata paths
        with self.assertRaises(ValueError):
            ad._http_get_json("https://api.schwabapi.com/marketdata/v1/quotes?symbols=AAPL", "ACC_V1", allow_marketdata=True)

        # 2. Share-class ticker BRK/B encodes cleanly + periodType=day present
        res_brk = ad.fetch_intraday_1m_bars("BRK/B", "2026-12-09", manual=True)
        self.assertTrue(res_brk["ok"])
        self.assertTrue(res_brk["entitlement_ok"])
        self.assertIn("symbol=BRK%2FB", http_urls[-1][0])
        self.assertIn("periodType=day", http_urls[-1][0])

        # 3. 403 NEVER calls OAuth refresh
        res_403 = ad.fetch_intraday_1m_bars("NVDA", "2026-12-09", manual=True)
        self.assertFalse(res_403["ok"])
        self.assertTrue(res_403["latch_eligible"])
        self.assertEqual(len(oauth_calls), 0)

        # 4. Latch identity stays identical across 30-min access-token refresh (same creation_timestamp),
        #    and changes immediately upon full OAuth re-auth (new creation_timestamp)
        id1 = ad.get_marketdata_latch_identity()
        _write_tok("ACC_V1_REFRESHED", creation_ts=1700000000, ref_tok="REF_ROTATED")
        id2 = ad.get_marketdata_latch_identity()
        self.assertEqual(id1, id2)
        _write_tok("ACC_REAUTH", creation_ts=1700099999, ref_tok="REF_NEW")
        id3 = ad.get_marketdata_latch_identity()
        self.assertNotEqual(id1, id3)

        # 5. On 401, re-reads token once read-only and retries ONLY when on-disk access_token differs (zero OAuth POST!)
        _write_tok("ACC_V1", creation_ts=1700000000)
        res_rot = ad.fetch_intraday_1m_bars("401_ROTATE", "2026-12-09", manual=True)
        self.assertTrue(res_rot["ok"])
        self.assertEqual(len(oauth_calls), 0)

        # 6. Shared-mode enforcer_running=True skips auto-fetch (`manual=False`) with zero HTTP calls
        pre_cnt = len(http_urls)
        ad_live = SchwabSyncAdapter(
            token_path=str(tok_path),
            config_path=str(cfg_path),
            owns_token=False,
            allow_shared_token_refresh=True,
            http_get_fn=_fake_get,
            enforcer_running_fn=lambda: True,
        )
        res_skip = ad_live.fetch_intraday_1m_bars("NVDA", "2026-12-09", manual=False)
        self.assertEqual(res_skip["reason"], "enforcer_live_shared_skip")
        self.assertEqual(len(http_urls), pre_cnt)

    def test_webull_fetch_1m_bars_enforcer_guard_timestamps_pagination_and_split_latches(self) -> None:
        import journal_db as jdb

        cfg_path = self.tmp_path / "wb_cfg.json"
        tok_file = self.tmp_path / "wb_token.txt"
        cfg_path.write_text(
            json.dumps(
                {
                    "brokers": {
                        "WEBULL": {
                            "app_key": "WB_TEST_KEY_ABCD",
                            "app_secret": "WB_TEST_SECRET_9999",
                            "cached_accounts": [{"id": "WB_ACC_1", "label": "Webull (...1111)"}],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        tok_file.write_text("TOKEN_ALPHA_1234567890\n2099-01-01\nNORMAL\n", encoding="utf-8")

        # 1. Hard enforcer_running=True guard makes 0 HTTP calls
        calls = []
        ad_enf = WebullSyncAdapter(
            config_path=str(cfg_path),
            standalone_mode=True,
            webull_token_path=str(tok_file),
            http_get_fn=lambda u, p, h: calls.append((u, p)) or (200, {}),
            enforcer_running_fn=lambda: True,
            sleep_fn=lambda _s: None,
        )
        res_paused = ad_enf.fetch_intraday_1m_bars("NVDA", "2026-12-09", manual=True)
        self.assertEqual(res_paused["reason"], "enforcer_live_paused")
        self.assertEqual(calls, [])

        # 2. Split latch hashes: rotating token.txt leaves 403 entitlement hash stable while changing 401 token hash
        ad_wb = WebullSyncAdapter(
            config_path=str(cfg_path),
            standalone_mode=True,
            webull_token_path=str(tok_file),
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        ent_h1, tok_h1 = ad_wb.get_marketdata_latch_identities()
        tok_file.write_text("TOKEN_BETA_98765432100\n2099-01-01\nNORMAL\n", encoding="utf-8")
        ent_h2, tok_h2 = ad_wb.get_marketdata_latch_identities()
        self.assertEqual(ent_h1, ent_h2)
        self.assertNotEqual(tok_h1, tok_h2)

        # 3. Dual ISO +0000 & epoch timestamps + verbatim min(epoch_us) last_time cursor on page 2 +
        #    morning-truncation is_complete=False guard when full 1650 page cuts off mid-session!
        s_utc, _, _ = jdb.et_date_utc_bounds("2026-12-08")
        # Build 1650 bars on page 1 ending at Dec 8 15:00 ET (ascending order so result[-1] is NEWEST, NOT oldest!)
        p1_oldest_iso = "2026-12-08T20:00:00.000+0000"  # 15:00 ET
        p1_bars = [
            {"time": p1_oldest_iso, "open": "100.0", "high": "101.0", "low": "99.5", "close": "100.5", "volume": "1000"},
        ]
        # Fill remaining 1649 bars on Dec 9 (adjacent day -> must be discarded!)
        s_dec9, _, _ = jdb.et_date_utc_bounds("2026-12-09")
        for i in range(1649):
            p1_bars.append(
                {
                    "time": str(s_dec9 + 9 * 3600 + i * 60),
                    "open": "102.0",
                    "high": "103.0",
                    "low": "101.5",
                    "close": "102.5",
                    "volume": "500",
                }
            )
        # Page 2 returns 1650 bars still starting mid-day Dec 8 11:00 ET (never reached 00:00 ET -> is_complete MUST be False!)
        p2_bars = [
            {
                "time": str(s_utc + 11 * 3600 + (i % 240) * 60) + ".0",
                "open": "99.0",
                "high": "100.0",
                "low": "98.5",
                "close": "99.5",
                "volume": "800",
            }
            for i in range(1650)
        ]
        seen_params = []

        def _wb_page_get(uri: str, params: dict, headers: dict):
            self.assertEqual(uri, "/market-data/stocks/bars/get")
            seen_params.append(dict(params))
            if "last_time" not in params:
                return 200, {"symbol": "NVDA", "result": p1_bars}
            return 200, {"symbol": "NVDA", "result": p2_bars}

        ad_pg = WebullSyncAdapter(
            config_path=str(cfg_path),
            standalone_mode=True,
            webull_token_path=str(tok_file),
            http_get_fn=_wb_page_get,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        res_pg = ad_pg.fetch_intraday_1m_bars("NVDA", "2026-12-08", manual=True)
        self.assertTrue(res_pg["ok"])
        self.assertTrue(res_pg["entitlement_ok"])
        self.assertEqual(len(seen_params), 2)
        # Verifies min(epoch_us) raw ISO +0000 string was sent verbatim as last_time (NOT result[-1]!)
        self.assertEqual(seen_params[1]["last_time"], p1_oldest_iso)
        # Adjacent Dec 9 bars were discarded
        self.assertTrue(all(s_utc <= b["bar_ts_utc"] < s_dec9 for b in res_pg["bars"]))
        # Mid-day page-2 cutoff MUST keep is_complete=False so missing morning is never frozen!
        self.assertFalse(res_pg["is_complete"])

        # 4. Disguised HTTP 200 business-error envelope sets entitlement_ok=False + latch_eligible=True
        ad_biz = WebullSyncAdapter(
            config_path=str(cfg_path),
            standalone_mode=True,
            webull_token_path=str(tok_file),
            http_get_fn=lambda u, p, h: (200, {"error_code": "NO_QUOTE_PERMISSION", "message": "Market data plan required"}),
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        res_biz = ad_biz.fetch_intraday_1m_bars("NVDA", "2026-12-09", manual=True)
        self.assertFalse(res_biz["ok"])
        self.assertFalse(res_biz["entitlement_ok"])
        self.assertTrue(res_biz["latch_eligible"])
        self.assertEqual(res_biz["reason"], "webull_marketdata_unentitled")
        self.assertIn("ABCD", res_biz["subtitle"])

    def test_http_chart_endpoints_consent_manual_unlatch_csv_cap_and_zero_bug_buffer(self) -> None:
        import journal_db as jdb

        # Seed a traded symbol NVDA on 2026-12-09
        self.db.ingest_executions(
            [
                self._mk_exec(exec_id="h1", account="SCHWAB_555", symbol="NVDA", exec_time_et="2026-12-09 09:31:00", side="BUY", qty="100", price="140.00", source_seq=1),
                self._mk_exec(exec_id="h2", account="SCHWAB_555", symbol="NVDA", exec_time_et="2026-12-09 09:35:00", side="SELL", qty="100", price="141.00", source_seq=2),
            ]
        )

        j_cfg = self.tmp_path / "pnl_journal_config.json"
        sc_tok = self.tmp_path / "pnl_journal_schwab_token.json"
        now_s = int(time.time())
        j_cfg.write_text(
            json.dumps(
                {
                    "use_enforcer_credentials": False,
                    "brokers": {
                        "SCHWAB": {
                            "app_key": "SC_HTTP_KEY",
                            "app_secret": "SC_HTTP_SEC",
                            "cached_accounts": [{"id": "H555", "account": "SCHWAB_555", "label": "Schwab (...555)"}],
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        sc_tok.write_text(
            json.dumps(
                {
                    "creation_timestamp": 1700123456,
                    "token": {"access_token": "TOK_LIVE", "refresh_token": "REF_LIVE", "expires_at": now_s + 1500},
                }
            ),
            encoding="utf-8",
        )

        mode_box = {"resp": (403, None)}
        sc_hits = []

        def _sc_http(url: str, tok: str):
            sc_hits.append(url)
            return mode_box["resp"]

        srv, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(j_cfg),
            journal_token_path=str(sc_tok),
            config_path=str(self.tmp_path / "no_enforcer.json"),
            token_path=str(self.tmp_path / "no_enforcer_tok.json"),
            schwab_http_get_fn=_sc_http,
            enforcer_running_fn=lambda: False,
            bug_buffer_path=str(self.tmp_path / "bug_buf.json"),
            diagnostics_path=str(self.tmp_path / "diag.jsonl"),
            sync_cooldown_sec=0.0,
        )
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        try:
            op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            def _get(p: str):
                with op.open(urllib.request.Request(base + p, headers={"X-Journal-Token": ctx.csrf_token}), timeout=4.0) as r:
                    return r.status, json.loads(r.read().decode("utf-8"))

            def _post(p: str, body: dict):
                req = urllib.request.Request(base + p, data=json.dumps(body).encode("utf-8"), method="POST", headers=hdrs)
                try:
                    with op.open(req, timeout=5.0) as r:
                        return r.status, json.loads(r.read().decode("utf-8"))
                except urllib.error.HTTPError as he:
                    try:
                        return he.code, json.loads(he.read().decode("utf-8"))
                    finally:
                        he.close()

            # 1. GET /api/chart-bars makes 0 network calls & auto_fetch_chart_bars defaults OFF
            st, snap = _get("/api/chart-bars?date=2026-12-09&symbol=NVDA")
            self.assertEqual(st, 200)
            self.assertEqual(sc_hits, [])
            self.assertFalse(snap["auto_fetch_chart_bars"])
            self.assertFalse(snap["should_auto_fetch"])
            self.assertTrue(snap["can_fetch_api"])
            self.assertEqual(len(snap["fills"]), 2)

            # 2. Untraded (symbol, date) is rejected with 403 untraded_symbol_date (zero network calls)
            st_u, pay_u = _post("/api/chart-bars/fetch", {"date": "2026-12-09", "symbol": "TSLA", "manual": True})
            self.assertEqual(st_u, 403)
            self.assertEqual(pay_u["code"], "untraded_symbol_date")
            self.assertEqual(sc_hits, [])

            # 3. Server-side consent gate: manual=False blocked while auto_fetch_chart_bars is OFF
            st_off, pay_off = _post("/api/chart-bars/fetch", {"date": "2026-12-09", "symbol": "NVDA", "manual": False})
            self.assertEqual(st_off, 200)
            self.assertEqual(pay_off["reason"], "auto_fetch_disabled")
            self.assertEqual(sc_hits, [])

            # 4. Opt in to auto_fetch_chart_bars -> 403 latches circuit breaker, 0 bug_buffer entries, 2nd auto skips!
            st_p, _ = _post("/api/settings/preferences", {"auto_fetch_chart_bars": True})
            self.assertEqual(st_p, 200)
            st_f1, pay_f1 = _post("/api/chart-bars/fetch", {"date": "2026-12-09", "symbol": "NVDA", "manual": False})
            self.assertEqual(st_f1, 200)
            self.assertEqual(len(sc_hits), 1)
            self.assertEqual(pay_f1["reason"], "schwab_marketdata_unauthorized")
            self.assertIn("Market Data Production", pay_f1["subtitle"])
            self.assertTrue(pay_f1["can_fetch_api"])  # stays visible while latched!
            self.assertEqual(ctx.bug_buffer.get_summary_counts()["buffered_signatures"], 0)

            # Second auto-fetch is short-circuited by latch (0 extra HTTP calls!)
            st_f2, _ = _post("/api/chart-bars/fetch", {"date": "2026-12-09", "symbol": "NVDA", "manual": False})
            self.assertEqual(st_f2, 200)
            self.assertEqual(len(sc_hits), 1)

            # 5. Guard #1: Manual Fetch (`manual=True`) bypasses latch AND evicts latch on ANY HTTP 200 (even empty candles!)
            # (On a past date, empty 200 probes the 1m -> 5m -> 15m ladder = 3 calls; on today's live session, 1m only = 1 call.)
            mode_box["resp"] = (200, {"candles": [], "empty": True})
            st_m1, pay_m1 = _post("/api/chart-bars/fetch", {"date": "2026-12-09", "symbol": "NVDA", "manual": True})
            self.assertEqual(st_m1, 200)
            self.assertEqual(len(sc_hits), 2 if jdb.now_et_date_str() == "2026-12-09" else 4)
            self.assertEqual(pay_m1["latched_brokers"], {})

            # Now auto-fetch runs cleanly once empty memo is cleared and returns candles!
            ctx.clear_md_empty_memo_for_day("NVDA", "2026-12-09")
            s_utc, _, _ = jdb.et_date_utc_bounds("2026-12-09")
            t0931_ms = (s_utc + 9 * 3600 + 31 * 60) * 1000
            mode_box["resp"] = (
                200,
                {"candles": [{"datetime": t0931_ms, "open": 139.9, "high": 140.5, "low": 139.8, "close": 140.2, "volume": 9000}]},
            )
            st_f3, pay_f3 = _post("/api/chart-bars/fetch", {"date": "2026-12-09", "symbol": "NVDA", "manual": False})
            self.assertEqual(st_f3, 200)
            self.assertTrue(pay_f3["fetched"])
            self.assertEqual(len(pay_f3["bars"]), 1)

            # 6. POST /api/chart-bars/import-csv accepts >2 MB base64 body (validates 8 MB cap!)
            lines = ["time,open,high,low,close,Volume"]
            base_t = s_utc + 9 * 3600 + 30 * 60
            for m_i in range(390):
                lines.append(f"{base_t + m_i * 60},140.00,141.20,139.80,140.50,15000")
            # Pad with valid comment/prior-day rows to push raw CSV ~1.8 MB (> 2.4 MB base64, exceeding default 2 MB cap)
            pad_ts = s_utc - 86400 * 2
            pad_row = f"{pad_ts},135.00,136.00,134.50,135.50,10000"
            while sum(len(x) + 1 for x in lines) < 1_750_000:
                lines.extend([pad_row] * 500)
            big_csv_b = ("\n".join(lines) + "\n").encode("utf-8")
            big_b64 = base64.b64encode(big_csv_b).decode("ascii")
            self.assertGreater(len(big_b64), 2_100_000)
            st_imp, pay_imp = _post(
                "/api/chart-bars/import-csv",
                {"date": "2026-12-09", "symbol": "NVDA", "file_name": "big_nvda.csv", "content_b64": big_b64},
            )
            self.assertEqual(st_imp, 200)
            self.assertEqual(pay_imp["imported_count"], 390)
            self.assertEqual(pay_imp["day_meta"]["source"], "csv_1m")

            # 7. Disabling all Schwab accounts hides Fetch button & returns zero-network offline subtitle
            _post("/api/settings/preferences", {"disabled_sync_accounts": ["SCHWAB_555"]})
            st_dis, snap_dis = _get("/api/chart-bars?date=2026-12-09&symbol=NVDA")
            self.assertEqual(st_dis, 200)
            self.assertFalse(snap_dis["can_fetch_api"])
        finally:
            srv.shutdown()
            srv.server_close()
            t_srv.join(timeout=2.0)

    def test_cold_audit_regressions_expired_auto_refresh_known_accounts_benign_wb200_and_b4_partial_lot(self) -> None:
        # 1. Schwab expired 30-min access token (`ready_auto_refresh`) MUST NOT fire HTTP on auto-fetch or latch 401!
        tok_path = self.tmp_path / "sc_exp_tok.json"
        cfg_path = self.tmp_path / "sc_exp_cfg.json"
        now_s = int(time.time())
        cfg_path.write_text(
            json.dumps(
                {
                    "brokers": {
                        "SCHWAB": {
                            "app_key": "SC_EXP_K",
                            "app_secret": "SC_EXP_S",
                            "cached_accounts": [{"id": "H101", "account": "SCHWAB_101", "label": "Schwab (...101)"}],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        tok_path.write_text(
            json.dumps(
                {
                    "creation_timestamp": 1700555000,
                    "refresh_expires_at": now_s + 86400 * 5,
                    "token": {
                        "access_token": "EXPIRED_BEARER",
                        "refresh_token": "VALID_REFRESH",
                        "expires_at": now_s - 600,
                    },
                }
            ),
            encoding="utf-8",
        )
        sc_calls = []
        ad_exp = SchwabSyncAdapter(
            token_path=str(tok_path),
            config_path=str(cfg_path),
            owns_token=True,
            http_get_fn=lambda u, t: sc_calls.append((u, t)) or (401, None),
            enforcer_running_fn=lambda: False,
        )
        self.assertEqual(ad_exp.get_status()["status"], "ready_auto_refresh")
        res_auto_exp = ad_exp.fetch_intraday_1m_bars("NVDA", "2026-12-09", manual=False)
        self.assertFalse(res_auto_exp["ok"])
        self.assertEqual(res_auto_exp["reason"], "token_expired")
        self.assertFalse(res_auto_exp["latch_eligible"])
        self.assertEqual(sc_calls, [])

        # 2. Multi-account `known_accounts` override prevents false `all_accounts_disabled` when 2nd discovered account is enabled
        tok_path.write_text(
            json.dumps(
                {
                    "creation_timestamp": 1700555000,
                    "refresh_expires_at": now_s + 86400 * 5,
                    "token": {"access_token": "LIVE_TOK", "refresh_token": "VALID_REFRESH", "expires_at": now_s + 1500},
                }
            ),
            encoding="utf-8",
        )
        ad_multi = SchwabSyncAdapter(
            token_path=str(tok_path),
            config_path=str(cfg_path),
            owns_token=True,
            http_get_fn=lambda u, t: (200, {"candles": []}),
            enforcer_running_fn=lambda: False,
        )
        res_multi = ad_multi.fetch_intraday_1m_bars(
            "NVDA",
            "2026-12-09",
            manual=True,
            disabled_accounts=["SCHWAB_101"],
            known_accounts=["SCHWAB_101", "SCHWAB_202"],
        )
        self.assertTrue(res_multi["ok"])
        self.assertTrue(res_multi["entitlement_ok"])

        # 3. Webull benign HTTP 200 empty envelope (`code: "0", msg: "success", result: null`) does NOT latch!
        wb_cfg = self.tmp_path / "wb_benign.json"
        wb_cfg.write_text(
            json.dumps({"brokers": {"WEBULL": {"app_key": "WB_K_BENIGN", "app_secret": "WB_S_BENIGN"}}}),
            encoding="utf-8",
        )
        ad_wb_ok = WebullSyncAdapter(
            config_path=str(wb_cfg),
            standalone_mode=True,
            http_get_fn=lambda u, p, h: (200, {"code": "0", "msg": "success", "result": None}),
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        res_wb_benign = ad_wb_ok.fetch_intraday_1m_bars("NVDA", "2026-12-09", manual=True)
        self.assertTrue(res_wb_benign["ok"])
        self.assertTrue(res_wb_benign["entitlement_ok"])
        self.assertFalse(res_wb_benign["latch_eligible"])

        # 4. Prior-day OPEN trade that realized a same-day partial lot MUST retain its fills under ignore_swing_trades=ON
        self.db.ingest_executions(
            [
                self._mk_exec(exec_id="amd_b", account="SCHWAB_101", symbol="AMD", exec_time_et="2026-12-01 09:35:00", side="BUY", qty="200", price="120.00", source_seq=1),
                self._mk_exec(exec_id="amd_s", account="SCHWAB_101", symbol="AMD", exec_time_et="2026-12-01 09:50:00", side="SELL", qty="100", price="122.00", source_seq=2),
            ]
        )
        self.db.set_ignore_swing_trades(True)
        day_amd = self.db.get_day_detail("2026-12-01")
        self.assertTrue(any(tk["symbol"] == "AMD" for tk in day_amd["tickers"]))
        ctx_amd = self.db.get_chart_session_context("AMD", "2026-12-01")
        self.assertEqual(len(ctx_amd["fills"]), 2)
        self.assertEqual(len(ctx_amd["trade_bridges"]), 1)
        self.assertAlmostEqual(ctx_amd["trade_bridges"][0]["exit_price"], 122.0, places=4)
        self.assertEqual(len(ctx_amd["trade_bridges"][0]["entry_exec_ids"]), 1)
        self.assertEqual(len(ctx_amd["trade_bridges"][0]["exit_exec_ids"]), 1)

    def test_v2_transient_retries_bridge_exec_ids_auto_eligible_and_ui_contract(self) -> None:
        import ssl as _ssl
        from broker_sync import _is_transient_transport_exc
        from journal_db import et_date_utc_bounds
        from journal_server import DASHBOARD_HTML_TEMPLATE, JournalAppContext

        # 1. Shared transient transport classifier rules
        ok_u, tag_u = _is_transient_transport_exc(urllib.error.URLError(TimeoutError("timed out")))
        self.assertTrue(ok_u)
        self.assertIn("TimeoutError", tag_u)
        ok_rst, tag_rst = _is_transient_transport_exc(ConnectionResetError(10054, "reset"))
        self.assertTrue(ok_rst)
        self.assertIn("ConnectionResetError", tag_rst)
        ok_cert, _ = _is_transient_transport_exc(_ssl.SSLCertVerificationError("bad cert"))
        self.assertFalse(ok_cert)
        ok_cert_wrap, _ = _is_transient_transport_exc(urllib.error.URLError(_ssl.SSLCertVerificationError("bad cert")))
        self.assertFalse(ok_cert_wrap)
        ok_val, _ = _is_transient_transport_exc(ValueError("size cap"))
        self.assertFalse(ok_val)

        # 2. Schwab 1-shot transient URLError recovery + non-retry on SSLCertVerificationError
        now_s = int(time.time())
        cfg_path = self.tmp_path / "sc_v2_cfg.json"
        tok_path = self.tmp_path / "sc_v2_tok.json"
        cfg_path.write_text(json.dumps({"brokers": {"SCHWAB": {"app_key": "K_V2", "app_secret": "S_V2"}}}), encoding="utf-8")
        tok_path.write_text(
            json.dumps(
                {
                    "creation_timestamp": 1700888000,
                    "refresh_expires_at": now_s + 86400 * 5,
                    "token": {"access_token": "TOK_V2", "refresh_token": "REF_V2", "expires_at": now_s + 1500},
                }
            ),
            encoding="utf-8",
        )
        start_ts, _, _ = et_date_utc_bounds("2026-12-09")
        sc_attempts = []

        def _sc_flaky(url: str, tok: str):
            sc_attempts.append(url)
            if len(sc_attempts) == 1:
                raise urllib.error.URLError(TimeoutError("cold tls timeout"))
            return 200, {
                "candles": [
                    {"datetime": (start_ts + 9 * 3600 + 35 * 60) * 1000, "open": 1.5, "high": 1.6, "low": 1.48, "close": 1.55, "volume": 12000}
                ]
            }

        ad_sc = SchwabSyncAdapter(
            token_path=str(tok_path),
            config_path=str(cfg_path),
            owns_token=True,
            http_get_fn=_sc_flaky,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        res_sc_ok = ad_sc.fetch_intraday_1m_bars("MOBX", "2026-12-09", manual=True)
        self.assertTrue(res_sc_ok["ok"])
        self.assertEqual(len(sc_attempts), 2)
        self.assertEqual(res_sc_ok["transient_retries"], 1)
        self.assertIn("TimeoutError", res_sc_ok["first_transient_error"])
        self.assertEqual(len(res_sc_ok["bars"]), 1)

        cert_calls = []

        def _sc_cert_fail(url: str, tok: str):
            cert_calls.append(url)
            raise urllib.error.URLError(_ssl.SSLCertVerificationError("self-signed"))

        ad_sc_cert = SchwabSyncAdapter(
            token_path=str(tok_path),
            config_path=str(cfg_path),
            owns_token=True,
            http_get_fn=_sc_cert_fail,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        res_cert = ad_sc_cert.fetch_intraday_1m_bars("MOBX", "2026-12-09", manual=True)
        self.assertFalse(res_cert["ok"])
        self.assertEqual(len(cert_calls), 1)
        self.assertEqual(res_cert["transient_retries"], 0)
        self.assertIn("SSLCertVerificationError", res_cert["error_detail"])

        # 3. Webull 1-shot transient recovery inside `_http_get_signed` (fresh nonce, NO false 401 latch)
        #    AND live Enforcer mid-retry abort!
        wb_cfg = self.tmp_path / "wb_v2_cfg.json"
        wb_cfg.write_text(
            json.dumps({"brokers": {"WEBULL": {"app_key": "WB_K_V2", "app_secret": "WB_S_V2"}}}),
            encoding="utf-8",
        )
        wb_nonces = []

        def _wb_flaky(uri_path: str, params: dict, hdrs: dict):
            wb_nonces.append(hdrs.get("x-signature-nonce"))
            if len(wb_nonces) == 1:
                raise ConnectionResetError("transient reset")
            return 200, {
                "result": [
                    {
                        "time": "2026-12-09T14:35:00+0000",
                        "open": "0.74",
                        "high": "0.76",
                        "low": "0.71",
                        "close": "0.75",
                        "volume": "25000",
                    }
                ]
            }

        ad_wb = WebullSyncAdapter(
            config_path=str(wb_cfg),
            standalone_mode=True,
            http_get_fn=_wb_flaky,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        res_wb = ad_wb.fetch_intraday_1m_bars("FAMI", "2026-12-09", manual=True)
        self.assertTrue(res_wb["ok"])
        self.assertEqual(len(wb_nonces), 2)
        self.assertNotEqual(wb_nonces[0], wb_nonces[1])
        self.assertEqual(res_wb["transient_retries"], 1)

        enf_state = {"open": False}
        wb_enf_calls = []

        def _wb_enf_flips(uri_path: str, params: dict, hdrs: dict):
            wb_enf_calls.append(uri_path)
            enf_state["open"] = True  # PnL Enforcer opens right before attempt 2!
            raise TimeoutError("attempt 1 timed out")

        ad_wb_enf = WebullSyncAdapter(
            config_path=str(wb_cfg),
            standalone_mode=True,
            http_get_fn=_wb_enf_flips,
            enforcer_running_fn=lambda: enf_state["open"],
            sleep_fn=lambda _s: None,
        )
        res_wb_abort = ad_wb_enf.fetch_intraday_1m_bars("FAMI", "2026-12-09", manual=True)
        self.assertFalse(res_wb_abort["ok"])
        self.assertEqual(res_wb_abort["reason"], "enforcer_live_paused")
        self.assertEqual(len(wb_enf_calls), 1)

        # 4. Snapshot exposes `auto_fetch_eligible`, and recovered transient fetch logs Tier-1 diagnostic with 0 bug_buffer
        self.db.ingest_executions(
            [
                self._mk_exec(exec_id="mobx_b", account="SCHWAB_101", symbol="MOBX", exec_time_et="2026-12-09 09:34:06", side="BUY", qty="2500", price="1.4698", source_seq=1),
                self._mk_exec(exec_id="mobx_s", account="SCHWAB_101", symbol="MOBX", exec_time_et="2026-12-09 09:34:15", side="SELL", qty="2500", price="1.4603", source_seq=2),
            ]
        )
        sc_attempts.clear()
        j_cfg = self.tmp_path / "j_v2_cfg.json"
        j_cfg.write_text(json.dumps({"auto_fetch_chart_bars": False}), encoding="utf-8")
        diag_p = self.tmp_path / "v2_diag.jsonl"
        bug_p = self.tmp_path / "v2_bugs.json"
        ctx = JournalAppContext(
            db=self.db,
            schwab_adapter=ad_sc,
            webull_adapter=ad_wb,
            journal_config_path=str(j_cfg),
            journal_token_path=str(tok_path),
            diagnostics_path=str(diag_p),
            bug_buffer_path=str(bug_p),
            sync_cooldown_sec=0.0,
        )
        snap = ctx.get_chart_bars_snapshot("MOBX", "2026-12-09")
        self.assertIn("auto_fetch_eligible", snap)
        self.assertIn("auto_brokers_ready", snap)
        self.assertTrue(snap["auto_brokers_ready"])
        self.assertFalse(snap["auto_fetch_eligible"])
        self.assertTrue(snap["can_fetch_api"])
        self.assertEqual(len(snap["trade_bridges"][0]["entry_exec_ids"]), 1)
        self.assertEqual(len(snap["trade_bridges"][0]["exit_exec_ids"]), 1)

        j_cfg.write_text(json.dumps({"auto_fetch_chart_bars": True}), encoding="utf-8")
        snap_on = ctx.get_chart_bars_snapshot("MOBX", "2026-12-09")
        self.assertTrue(snap_on["auto_brokers_ready"])
        self.assertTrue(snap_on["auto_fetch_eligible"])

        st_f, doc_f = ctx.fetch_chart_bars_coordinated("MOBX", "2026-12-09", manual=True)
        self.assertEqual(st_f, 200)
        self.assertTrue(doc_f["fetched"])
        self.assertEqual(len(sc_attempts), 2)
        self.assertIn("marketdata_transient_recovered", diag_p.read_text(encoding="utf-8"))
        self.assertEqual(ctx.bug_buffer.get_summary_counts()["unsent_signatures"], 0)

        # 5. Dashboard V2/V3 HTML/CSS/JS contract tokens present
        for tok in (
            "tk-chart-overlay",
            "tk-chart-overlay-card",
            "tk-chart-resize-grip",
            "buildAggregatedMarkersForFills",
            "toggleAutoFetchChartBarsFromUi",
            "positionAnchoredMarkerTooltip",
            "drawHudStrip",
            "drawSpotlightCalloutLabels",
            "lastToolbarSig",
            "lastOverlaySig",
            "lastAnyScrollMs",
            "setHoverTradeId",
            "pj_day_chart_prefs_v2",
            "enable_autoload_and_fetch",
            "show_timeline",
            "preferTimelineWithoutBars",
            "manual_fetch_paused",
            "empty_bars_cached",
            "needs_split_confirm",
        ):
            self.assertIn(tok, DASHBOARD_HTML_TEMPLATE)

    def test_schwab_sc_tx2_shifted_transfer_items_and_startup_self_heal(self):
        """Pillar 1: Verifies `_parse_schwab_transactions` emits stable `sc_tx2|acct|act_id|pos_idx`,
        handles post-settlement fee-item pruning without duplicating fills across mixed TOS+API or
        pure-API days, preserves genuine 2-leg twin fills under one `activityId`, and runs the
        crash-safe `_heal_duplicate_schwab_tx_on_startup()` with verified timestamped backup."""
        from broker_sync import _parse_schwab_transactions
        from journal_db import JOURNAL_BACKUPS_DIR_NAME

        def _make_tx(act_id: str, time_iso: str, sym: str, amt: float, price: float, n_fee_items: int, pos_eff: str = "OPENING"):
            items = [
                {"feeType": f"FEE_{i}", "amount": 0.0, "cost": 0.0, "instrument": {"assetType": "CURRENCY"}}
                for i in range(n_fee_items)
            ]
            items.append(
                {
                    "amount": amt,
                    "price": price,
                    "positionEffect": pos_eff,
                    "instrument": {"assetType": "EQUITY", "symbol": sym},
                }
            )
            return {
                "type": "TRADE",
                "activityId": act_id,
                "orderId": f"ORD_{act_id}",
                "time": time_iso,
                "transferItems": items,
            }

        # 1. `_parse_schwab_transactions` produces identical `sc_tx2|...|0` regardless of fee item count
        tx_day0 = [_make_tx("9001", "2026-12-02T12:07:19+0000", "TWG", 250, 4.87, 4, "OPENING")]
        tx_day2 = [_make_tx("9001", "2026-12-02T12:07:19+0000", "TWG", 250, 4.87, 1, "OPENING")]
        ex_d0, _, _, _ = _parse_schwab_transactions(tx_day0, "SCHWAB_101")
        ex_d2, _, _, _ = _parse_schwab_transactions(tx_day2, "SCHWAB_101")
        self.assertEqual(ex_d0[0]["source_key"], "sc_tx2|SCHWAB_101|9001|0")
        self.assertEqual(ex_d2[0]["source_key"], "sc_tx2|SCHWAB_101|9001|0")

        # 2. Legacy `sc_tx1|...|4` already in DB + incoming `sc_tx2|...|0` matches cleanly (0 duplicates)
        db_p = self.tmp_path / "sc_tx_dedup.db"
        db = JournalDB(str(db_p))
        legacy_buy = dict(ex_d0[0])
        legacy_buy["source_key"] = "sc_tx1|SCHWAB_101|9001|4"
        legacy_sell = _parse_schwab_transactions(
            [_make_tx("9002", "2026-12-02T12:07:35+0000", "TWG", -250, 5.07, 4, "CLOSING")],
            "SCHWAB_101",
        )[0][0]
        legacy_sell["source_key"] = "sc_tx1|SCHWAB_101|9002|4"
        r1 = db.ingest_executions([legacy_buy, legacy_sell], source_label="schwab_tx")
        self.assertEqual(r1["new_fills"], 2)

        # Re-sync after fee pruning (`sc_tx2|...|0`) through `reconcile_schwab_days` + `ingest_executions`
        ex_sell_d2 = _parse_schwab_transactions(
            [_make_tx("9002", "2026-12-02T12:07:35+0000", "TWG", -250, 5.07, 2, "CLOSING")],
            "SCHWAB_101",
        )[0][0]
        chosen, pre_sk, _, _, _, _ = db.reconcile_schwab_days({("SCHWAB_101", "2026-12-02"): [ex_d2[0], ex_sell_d2]})
        self.assertEqual(len(chosen), 2)
        self.assertEqual(pre_sk, 0)
        r2 = db.ingest_executions(chosen, source_label="schwab_tx")
        self.assertEqual(r2["new_fills"], 0)
        self.assertEqual(r2["skipped_fills"], 2)

        # 3. Genuine 2-leg transaction with identical legs under one `activityId` preserves BOTH legs
        twin_tx = {
            "type": "TRADE",
            "activityId": "9010",
            "orderId": "ORD_9010",
            "time": "2026-12-02T13:00:00+0000",
            "transferItems": [
                {"feeType": "COMMISSION", "amount": 0.0, "cost": 0.0, "instrument": {"assetType": "CURRENCY"}},
                {"amount": 100, "price": 5.00, "positionEffect": "OPENING", "instrument": {"assetType": "EQUITY", "symbol": "TWIN"}},
                {"amount": 100, "price": 5.00, "positionEffect": "OPENING", "instrument": {"assetType": "EQUITY", "symbol": "TWIN"}},
            ],
        }
        twin_execs, _, _, _ = _parse_schwab_transactions([twin_tx], "SCHWAB_101")
        self.assertEqual(len(twin_execs), 2)
        self.assertEqual(twin_execs[0]["source_key"], "sc_tx2|SCHWAB_101|9010|0")
        self.assertEqual(twin_execs[1]["source_key"], "sc_tx2|SCHWAB_101|9010|1")
        r_twin1 = db.ingest_executions(twin_execs, source_label="schwab_tx")
        self.assertEqual(r_twin1["new_fills"], 2)
        # Re-ingesting legacy shifted keys (`sc_tx1|...|1` and `sc_tx1|...|2`) must claim distinct exec_ids!
        twin_leg_resync = [dict(twin_execs[0], source_key="sc_tx1|SCHWAB_101|9010|1"), dict(twin_execs[1], source_key="sc_tx1|SCHWAB_101|9010|2")]
        r_twin2 = db.ingest_executions(twin_leg_resync, source_label="schwab_tx")
        self.assertEqual(r_twin2["new_fills"], 0)
        self.assertEqual(r_twin2["skipped_fills"], 2)

        # Pass-0 exact-alias precedence: un-aliased `sc_tx2|...|0` preceding an already-aliased `sc_tx2|...|1`
        # must NOT steal the exact-aliased leg's `exec_id` (preserves new leg insertion!)
        ex_pass0_a = dict(twin_execs[0], source_key="sc_tx2|SCHWAB_101|9011|1", fees="0")
        self.assertEqual(db.ingest_executions([ex_pass0_a], source_label="schwab_tx")["new_fills"], 1)
        ex_pass0_new0 = dict(twin_execs[0], source_key="sc_tx2|SCHWAB_101|9011|0", fees="0")
        ex_pass0_same1 = dict(twin_execs[0], source_key="sc_tx2|SCHWAB_101|9011|1", fees="0.04")
        r_p0 = db.ingest_executions([ex_pass0_new0, ex_pass0_same1], source_label="schwab_tx")
        # Pass 0 claims existing `...|1` (and upgrades Day-0 $0 -> Day-2 $0.04 settled fees), so `...|0` inserts as new leg!
        self.assertEqual(r_p0["new_fills"], 1)
        self.assertEqual(r_p0["upgraded_fills"], 1)

        # 4. Startup self-heal on a v2 DB containing N-way shifted `sc_tx1` duplicates (`idx 4 -> 2 -> 1`),
        #    a TOS+API duplicate that caused a bogus `(partial)` OPEN trade + orphan sell quarantine,
        #    a pure-API shifted duplicate, and a malformed `'sc_tx1|dup'` key.
        heal_p = self.tmp_path / "heal_sc_tx.db"
        hdb = JournalDB(str(heal_p))
        conn = hdb._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            # Clean TOS round-trip #1: BUY 250 @ 4.87, SELL 250 @ 4.97 (+$25.00 gross)
            # Clean TOS round-trip #2: BUY 100 @ 5.00, SELL 100 @ 5.20 (+$20.00 gross)
            seed_execs = [
                ("e_b1", "SCHWAB_101", "2026-12-02T12:07:19Z", "2026-12-02 07:07:19", "2026-12-02", 1, "TWG", "TWG", "EQUITY", "1", "BUY", "TO OPEN", "250", "4.87", "0", "0", "provisional", "tos_csv", "tos:1"),
                ("e_b1_dup1", "SCHWAB_101", "2026-12-02T12:07:19Z", "2026-12-02 07:07:19", "2026-12-02", 10, "TWG", "TWG", "EQUITY", "1", "BUY", "TO OPEN", "250", "4.87", "0", "0.05", "final", "schwab_tx", "sc:2"),
                ("e_b1_dup2", "SCHWAB_101", "2026-12-02T12:07:19Z", "2026-12-02 07:07:19", "2026-12-02", 11, "TWG", "TWG", "EQUITY", "1", "BUY", "TO OPEN", "250", "4.87", "0", "0.05", "final", "schwab_tx", "sc:1"),
                ("e_s1", "SCHWAB_101", "2026-12-02T12:07:30Z", "2026-12-02 07:07:30", "2026-12-02", 2, "TWG", "TWG", "EQUITY", "1", "SELL", "TO CLOSE", "250", "4.97", "0", "0.02", "final", "tos_csv", "tos:2"),
                ("e_b2", "SCHWAB_101", "2026-12-02T12:08:00Z", "2026-12-02 07:08:00", "2026-12-02", 3, "TWG", "TWG", "EQUITY", "1", "BUY", "TO OPEN", "100", "5.00", "0", "0", "final", "tos_csv", "tos:3"),
                ("e_s2", "SCHWAB_101", "2026-12-02T12:08:20Z", "2026-12-02 07:08:20", "2026-12-02", 4, "TWG", "TWG", "EQUITY", "1", "SELL", "TO CLOSE", "100", "5.20", "0", "0.01", "final", "tos_csv", "tos:4"),
                # Pure-API duplicate sell (causes orphan close before heal)
                ("e_s2_dup", "SCHWAB_101", "2026-12-02T12:08:20Z", "2026-12-02 07:08:20", "2026-12-02", 12, "TWG", "TWG", "EQUITY", "1", "SELL", "TO CLOSE", "100", "5.20", "0", "0.01", "final", "schwab_tx", "sc:1"),
                # Pure-API standalone day with shifted duplicate
                ("e_p1", "SCHWAB_101", "2026-12-03T14:30:00Z", "2026-12-03 09:30:00", "2026-12-03", 20, "PURE", "PURE", "EQUITY", "1", "BUY", "TO OPEN", "50", "2.00", "0", "0", "final", "schwab_tx", "sc:4"),
                ("e_p1_dup", "SCHWAB_101", "2026-12-03T14:30:00Z", "2026-12-03 09:30:00", "2026-12-03", 25, "PURE", "PURE", "EQUITY", "1", "BUY", "TO OPEN", "50", "2.00", "0", "0", "final", "schwab_tx", "sc:2"),
                ("e_p2", "SCHWAB_101", "2026-12-03T14:31:00Z", "2026-12-03 09:31:00", "2026-12-03", 21, "PURE", "PURE", "EQUITY", "1", "SELL", "TO CLOSE", "50", "2.50", "0", "0", "final", "schwab_tx", "sc:4"),
                # Malformed synthetic key row (must not crash heal)
                ("e_syn", "SCHWAB_101", "2026-12-03T15:00:00Z", "2026-12-03 10:00:00", "2026-12-03", 30, "SYN", "SYN", "EQUITY", "1", "BUY", "TO OPEN", "10", "1.00", "0", "0", "final", "schwab_tx", "sc:0"),
                ("e_syn_s", "SCHWAB_101", "2026-12-03T15:01:00Z", "2026-12-03 10:01:00", "2026-12-03", 31, "SYN", "SYN", "EQUITY", "1", "SELL", "TO CLOSE", "10", "1.10", "0", "0", "final", "schwab_tx", "sc:0"),
            ]
            conn.executemany(
                """
                INSERT INTO executions (
                    exec_id, account, exec_time_utc, exec_time_et, trade_date_et, source_seq,
                    symbol, underlying, asset_type, multiplier, side, pos_effect, qty, price,
                    commission, fees, fees_status, source, raw_ref
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                seed_execs,
            )
            seed_aliases = [
                ("tos_csv", "tos1|b1", "e_b1", "2026-12-02T20:00:00Z"),
                ("schwab_tx", "sc_tx1|SCHWAB_101|7001|4", "e_b1", "2026-12-02T20:05:00Z"),
                ("schwab_tx", "sc_tx1|SCHWAB_101|7001|2", "e_b1_dup1", "2026-12-04T12:00:00Z"),
                ("schwab_tx", "sc_tx1|SCHWAB_101|7001|1", "e_b1_dup2", "2026-12-05T12:00:00Z"),
                ("tos_csv", "tos1|s1", "e_s1", "2026-12-02T20:00:00Z"),
                ("tos_csv", "tos1|b2", "e_b2", "2026-12-02T20:00:00Z"),
                ("tos_csv", "tos1|s2", "e_s2", "2026-12-02T20:00:00Z"),
                ("schwab_tx", "sc_tx1|SCHWAB_101|7004|4", "e_s2", "2026-12-02T20:05:00Z"),
                ("schwab_tx", "sc_tx1|SCHWAB_101|7004|1", "e_s2_dup", "2026-12-04T12:00:00Z"),
                ("schwab_tx", "sc_tx1|SCHWAB_101|8001|4", "e_p1", "2026-12-03T20:05:00Z"),
                ("schwab_tx", "sc_tx1|SCHWAB_101|8001|2", "e_p1_dup", "2026-12-05T12:00:00Z"),
                ("schwab_tx", "sc_tx1|SCHWAB_101|8002|4", "e_p2", "2026-12-03T20:05:00Z"),
                ("schwab_tx", "sc_tx1|dup", "e_syn", "2026-12-03T20:05:00Z"),
                ("schwab_tx", "sc_tx1|SCHWAB_101|8099|0", "e_syn_s", "2026-12-03T20:05:00Z"),
            ]
            conn.executemany(
                "INSERT INTO exec_aliases (source, source_key, exec_id, created_at_utc) VALUES (?, ?, ?, ?)",
                seed_aliases,
            )
            conn.execute("COMMIT;")
        finally:
            conn.close()

        # Before heal: broken open trades exist on TWG and PURE
        pre_rb = hdb.rebuild_trades()
        self.assertGreater(pre_rb["open_trades"], 0)

        # Re-open JournalDB -> triggers `_heal_duplicate_schwab_tx_on_startup()` automatically
        healed = JournalDB(str(heal_p))
        bak_dir = os.path.join(os.path.dirname(str(heal_p)), JOURNAL_BACKUPS_DIR_NAME)
        baks = [n for n in os.listdir(bak_dir) if ".pre-sc_tx_dedup." in n and n.endswith(".bak")]
        self.assertEqual(len(baks), 1)
        self.assertTrue(JournalDB._verify_sqlite_file_quick_check(os.path.join(bak_dir, baks[0])))

        c_v = healed._connect()
        try:
            rem_dups = c_v.execute(
                "SELECT COUNT(*) FROM executions WHERE exec_id IN ('e_b1_dup1', 'e_b1_dup2', 'e_s2_dup', 'e_p1_dup')"
            ).fetchone()[0]
            self.assertEqual(rem_dups, 0)
            # Fee upgrade from dup1 propagated onto provisional `e_b1`, and `tos_day_snapshots` updated
            eb1 = c_v.execute("SELECT fees_status, fees FROM executions WHERE exec_id = 'e_b1'").fetchone()
            self.assertEqual(eb1["fees_status"], "final")
            self.assertEqual(eb1["fees"], "0.05")
            snap_r = c_v.execute(
                "SELECT fill_count, final_count FROM tos_day_snapshots WHERE account='SCHWAB_101' AND trade_date_et='2026-12-02'"
            ).fetchone()
            self.assertEqual((snap_r["fill_count"], snap_r["final_count"]), (4, 4))
            # Crash marker cleared
            self.assertIsNone(
                c_v.execute("SELECT meta_value FROM journal_meta WHERE meta_key='pending_sc_tx_dedup_rebuild'").fetchone()
            )
            # Zero open trades & zero fifo_engine orphan quarantines
            self.assertEqual(c_v.execute("SELECT COUNT(*) FROM trades WHERE status='OPEN'").fetchone()[0], 0)
            self.assertEqual(c_v.execute("SELECT COUNT(*) FROM quarantined_fills WHERE source='fifo_engine'").fetchone()[0], 0)
        finally:
            c_v.close()

        d2 = healed.get_day_detail("2026-12-02", pnl_mode="gross")
        self.assertEqual(len(d2["trades"]), 2)
        self.assertAlmostEqual(d2["summary"]["gross_pnl"], 45.00, places=2)

        # 5. Crash-recovery marker check: if `pending_sc_tx_dedup_rebuild='1'` was left set with stale trades,
        #    next startup rebuilds trades and clears the marker!
        c_cr = healed._connect()
        try:
            c_cr.execute("BEGIN IMMEDIATE;")
            c_cr.execute("DELETE FROM trades;")
            c_cr.execute(
                "INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc) VALUES ('pending_sc_tx_dedup_rebuild', '1', '2026-12-05T00:00:00Z')"
            )
            c_cr.execute("COMMIT;")
        finally:
            c_cr.close()
        healed2 = JournalDB(str(heal_p))
        self.assertEqual(len(healed2.get_day_detail("2026-12-02", pnl_mode="gross")["trades"]), 2)

    def test_post_trade_split_normalization_and_csv_confirmation(self):
        """Pillar 2: Verifies 1-for-17.5 reverse split picks 17.5 (not 17/18), preserves unadjusted
        volume, handles 10-for-1 forward splits, stays invariant under account filter, rejects
        wrong-ticker CSVs, and gates split-adjusted CSV imports behind explicit confirmation."""
        import base64
        from journal_db import (
            SplitAdjustedCSVConfirmationRequired,
            et_date_utc_bounds,
            normalize_bars_for_post_trade_split,
            parse_ohlcv_1m_csv_bytes,
        )
        from journal_server import JournalAppContext

        s_utc, _, _ = et_date_utc_bounds("2026-11-05")
        base_ts = s_utc + 9 * 3600 + 40 * 60  # 09:40 ET
        # 1-for-17.5 (2-for-35) reverse split bars where fills at $0.4641..$0.6800 lie inside bar/17.5,
        # while 17 and 18 fail zero-tolerance containment on tight candles!
        rev_bars = [
            {"ts": base_ts, "t_et": "09:40", "min_et": 580, "o": 8.10, "h": 8.16, "l": 8.08, "c": 8.14, "v": 218300.0},
            {"ts": base_ts + 60, "t_et": "09:41", "min_et": 581, "o": 10.50, "h": 10.60, "l": 10.45, "c": 10.55, "v": 104438.0},
            {"ts": base_ts + 120, "t_et": "09:42", "min_et": 582, "o": 11.88, "h": 11.95, "l": 11.82, "c": 11.90, "v": 78124.0},
        ]
        rev_fills = [
            {"exec_ts_utc": base_ts + 10, "price": 0.4641},   # 8.12175 / 17.5
            {"exec_ts_utc": base_ts + 25, "price": 0.4650},   # inside [0.4617, 0.4663]
            {"exec_ts_utc": base_ts + 70, "price": 0.6000},   # 10.50 / 17.5 -> inside [0.5971, 0.6057]
            {"exec_ts_utc": base_ts + 135, "price": 0.6800},  # 11.90 / 17.5 -> inside [0.6754, 0.6829]
        ]
        res_rev = normalize_bars_for_post_trade_split(rev_bars, rev_fills)
        self.assertTrue(res_rev["applied"])
        self.assertAlmostEqual(res_rev["factor"], 17.5, places=6)
        self.assertIn("1-for-17.5", res_rev["label"])
        self.assertAlmostEqual(res_rev["bars"][0]["o"], round(8.10 / 17.5, 6), places=6)
        # Volume MUST remain unadjusted
        self.assertEqual(res_rev["bars"][0]["v"], 218300.0)
        self.assertEqual(res_rev["bars"][1]["v"], 104438.0)

        # Forward 10-for-1 split ($50 fills vs $5 post-split bars -> factor = 0.1 -> scaled back to $50)
        fwd_bars = [
            {"ts": base_ts, "t_et": "09:40", "min_et": 580, "o": 4.95, "h": 5.10, "l": 4.90, "c": 5.05, "v": 10000.0},
            {"ts": base_ts + 60, "t_et": "09:41", "min_et": 581, "o": 5.05, "h": 5.20, "l": 5.00, "c": 5.15, "v": 12000.0},
        ]
        fwd_fills = [
            {"exec_ts_utc": base_ts + 5, "price": 50.00},
            {"exec_ts_utc": base_ts + 65, "price": 51.00},
        ]
        res_fwd = normalize_bars_for_post_trade_split(fwd_bars, fwd_fills)
        self.assertTrue(res_fwd["applied"])
        self.assertAlmostEqual(res_fwd["factor"], 0.1, places=6)
        self.assertIn("10-for-1", res_fwd["label"])
        self.assertAlmostEqual(res_fwd["bars"][0]["o"], 49.5, places=4)
        self.assertEqual(res_fwd["bars"][0]["v"], 10000.0)

        # Volatile wide 1m candle (`$0.40-$0.45` pre-split -> `$4.00-$4.50` post-split, fills near low `$0.402/$0.408`)
        # must still lock onto exact 1-for-10 (not 10.5 or 11 due to midpoint offset > 4.5%!)
        vol_rev = normalize_bars_for_post_trade_split(
            [{"ts": base_ts, "o": 4.02, "h": 4.50, "l": 4.00, "c": 4.45, "v": 50000.0}],
            [{"exec_ts_utc": base_ts + 5, "price": 0.402}, {"exec_ts_utc": base_ts + 12, "price": 0.408}],
        )
        self.assertTrue(vol_rev["applied"])
        self.assertAlmostEqual(vol_rev["factor"], 10.0, places=6)

        # Normal unsplit bars -> untouched
        norm_res = normalize_bars_for_post_trade_split(
            [{"ts": base_ts, "o": 1.00, "h": 1.25, "l": 0.95, "c": 1.20, "v": 5000.0}],
            [{"exec_ts_utc": base_ts + 5, "price": 1.10}],
        )
        self.assertFalse(norm_res["applied"])

        # CSV gate: split-adjusted CSV requires explicit confirmation; wrong-ticker CSV raises plain ValueError
        csv_split = (
            "time,open,high,low,close,volume\n"
            f"{base_ts},8.10,8.16,8.08,8.14,218300\n"
            f"{base_ts + 60},10.50,10.60,10.45,10.55,104438\n"
            f"{base_ts + 120},11.88,11.95,11.82,11.90,78124\n"
        ).encode("utf-8")
        with self.assertRaises(SplitAdjustedCSVConfirmationRequired) as cm_sp:
            parse_ohlcv_1m_csv_bytes(csv_split, "LABT", "2026-11-05", session_fills=rev_fills, file_name="labt.csv")
        self.assertAlmostEqual(cm_sp.exception.split_info["factor"], 17.5, places=4)

        parsed_ok = parse_ohlcv_1m_csv_bytes(
            csv_split, "LABT", "2026-11-05", session_fills=rev_fills, file_name="labt.csv", allow_split_adjusted=True
        )
        # Raw bars stored in DB (no double-scaling!)
        self.assertAlmostEqual(parsed_ok["bars"][0]["open"], 8.10, places=4)

        # Unrelated volatile wrong-ticker CSV (ratio swings wildly across minutes) -> rejected as plain ValueError
        csv_wrong = (
            "time,open,high,low,close,volume\n"
            f"{base_ts},50.0,50.2,49.9,50.1,1000\n"
            f"{base_ts + 60},12.0,12.2,11.9,12.1,1000\n"
            f"{base_ts + 120},88.0,88.2,87.9,88.1,1000\n"
        ).encode("utf-8")
        with self.assertRaises(ValueError) as cm_wr:
            parse_ohlcv_1m_csv_bytes(csv_wrong, "LABT", "2026-11-05", session_fills=rev_fills, file_name="wrong.csv")
        self.assertNotIsInstance(cm_wr.exception, SplitAdjustedCSVConfirmationRequired)

        # End-to-end `get_chart_bars_snapshot` read-time normalization + account-filter invariance
        self.db.ingest_executions(
            [
                self._mk_exec(exec_id="l_b1", account="SCHWAB_101", symbol="LABT", exec_time_et="2026-11-05 09:40:10", side="BUY", qty="1000", price="0.4641", source_seq=1),
                self._mk_exec(exec_id="l_s1", account="SCHWAB_101", symbol="LABT", exec_time_et="2026-11-05 09:41:10", side="SELL", qty="1000", price="0.6000", source_seq=2),
                self._mk_exec(exec_id="l_b2", account="WEBULL_202", symbol="LABT", exec_time_et="2026-11-05 09:42:15", side="BUY", qty="500", price="0.6800", source_seq=3),
                self._mk_exec(exec_id="l_s2", account="WEBULL_202", symbol="LABT", exec_time_et="2026-11-05 09:42:45", side="SELL", qty="500", price="0.6810", source_seq=4),
            ]
        )
        self.db.upsert_ohlcv_day_bars("LABT", "2026-11-05", parsed_ok["bars"], source="csv_1m", has_volume=True, is_complete=True, protect_csv=False)
        j_cfg = self.tmp_path / "j_sp_cfg.json"
        j_cfg.write_text(json.dumps({"auto_fetch_chart_bars": False}), encoding="utf-8")
        ctx = JournalAppContext(
            db=self.db,
            schwab_adapter=SchwabSyncAdapter(token_path=str(self.tmp_path / "no_tok.json"), config_path=str(self.tmp_path / "no_cfg.json"), owns_token=True, enforcer_running_fn=lambda: False),
            webull_adapter=WebullSyncAdapter(config_path=str(self.tmp_path / "no_wb.json"), standalone_mode=True, enforcer_running_fn=lambda: False),
            journal_config_path=str(j_cfg),
            journal_token_path=str(self.tmp_path / "no_tok.json"),
            diagnostics_path=str(self.tmp_path / "sp_diag.jsonl"),
            bug_buffer_path=str(self.tmp_path / "sp_bugs.json"),
            sync_cooldown_sec=0.0,
        )
        snap_all = ctx.get_chart_bars_snapshot("LABT", "2026-11-05")
        snap_wb = ctx.get_chart_bars_snapshot("LABT", "2026-11-05", account="WEBULL_202")
        self.assertTrue(snap_all["split_adjustment"]["applied"])
        self.assertAlmostEqual(snap_all["split_adjustment"]["factor"], 17.5, places=4)
        self.assertAlmostEqual(snap_wb["split_adjustment"]["factor"], 17.5, places=4)
        self.assertAlmostEqual(snap_all["bars"][0]["o"], round(8.10 / 17.5, 6), places=6)
        self.assertEqual(snap_all["bars"][0]["v"], 218300.0)
        # Re-reading snapshot does NOT double-scale
        snap_again = ctx.get_chart_bars_snapshot("LABT", "2026-11-05")
        self.assertAlmostEqual(snap_again["bars"][0]["o"], snap_all["bars"][0]["o"], places=6)

        # HTTP endpoint `/api/chart-bars/import-csv` returns `needs_split_confirm=True` first, then imports on confirm
        import http.client
        import threading
        from journal_server import make_request_handler

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_request_handler(ctx))
        port = srv.server_address[1]
        ctx.bound_port = port
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            b64_csv = base64.b64encode(csv_split).decode("ascii")
            hdrs = {"Content-Type": "application/json", "X-Journal-Token": ctx.csrf_token}
            c1 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c1.request(
                "POST",
                "/api/chart-bars/import-csv",
                body=json.dumps({"date": "2026-11-05", "symbol": "LABT", "file_name": "labt.csv", "content_b64": b64_csv}),
                headers=hdrs,
            )
            r1 = c1.getresponse()
            d1 = json.loads(r1.read().decode("utf-8"))
            c1.close()
            self.assertEqual(r1.status, 200)
            self.assertTrue(d1["needs_split_confirm"])
            self.assertAlmostEqual(d1["split_info"]["factor"], 17.5, places=4)

            c_str_false = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c_str_false.request(
                "POST",
                "/api/chart-bars/import-csv",
                body=json.dumps({"date": "2026-11-05", "symbol": "LABT", "file_name": "labt.csv", "content_b64": b64_csv, "confirm_split_adjusted": "false"}),
                headers=hdrs,
            )
            r_sf = c_str_false.getresponse()
            d_sf = json.loads(r_sf.read().decode("utf-8"))
            c_str_false.close()
            self.assertEqual(r_sf.status, 200)
            self.assertTrue(d_sf["needs_split_confirm"])

            c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c2.request(
                "POST",
                "/api/chart-bars/import-csv",
                body=json.dumps({"date": "2026-11-05", "symbol": "LABT", "file_name": "labt.csv", "content_b64": b64_csv, "confirm_split_adjusted": True}),
                headers=hdrs,
            )
            r2 = c2.getresponse()
            d2 = json.loads(r2.read().decode("utf-8"))
            c2.close()
            self.assertEqual(r2.status, 200)
            self.assertFalse(d2.get("needs_split_confirm", False))
            self.assertEqual(d2["imported_count"], 3)
            self.assertAlmostEqual(d2["split_adjustment"]["factor"], 17.5, places=4)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_chart_snapshot_webull_enforcer_paused_and_empty_bars_cached(self):
        """Pillar 3 + Webull Guard: Verifies `manual_fetch_paused=True` and `can_fetch_api=False`
        when Webull is the sole broker and PnL Enforcer is live, plus `empty_bars_cached=True`
        after an empty HTTP 200 response memo."""
        from journal_server import JournalAppContext

        self.db.ingest_executions(
            [
                self._mk_exec(exec_id="w_b", account="WEBULL_202", symbol="TWG", exec_time_et="2026-12-08 09:55:00", side="BUY", qty="1000", price="3.09", source_seq=1),
                self._mk_exec(exec_id="w_s", account="WEBULL_202", symbol="TWG", exec_time_et="2026-12-08 09:55:11", side="SELL", qty="1000", price="3.15", source_seq=2),
            ]
        )
        wb_cfg = self.tmp_path / "wb_p3_cfg.json"
        wb_cfg.write_text(
            json.dumps({"brokers": {"WEBULL": {"app_key": "WB_K_P3", "app_secret": "WB_S_P3"}}}),
            encoding="utf-8",
        )
        j_cfg = self.tmp_path / "j_p3_cfg.json"
        j_cfg.write_text(json.dumps({"auto_fetch_chart_bars": True}), encoding="utf-8")

        enf_flag = {"open": True}
        ad_wb = WebullSyncAdapter(
            config_path=str(wb_cfg),
            standalone_mode=True,
            http_get_fn=lambda _u, _p, _h: (200, {"result": []}),
            enforcer_running_fn=lambda: enf_flag["open"],
            sleep_fn=lambda _s: None,
        )
        ad_sc_none = SchwabSyncAdapter(
            token_path=str(self.tmp_path / "missing_sc_tok.json"),
            config_path=str(self.tmp_path / "missing_sc_cfg.json"),
            owns_token=True,
            enforcer_running_fn=lambda: False,
        )
        ctx = JournalAppContext(
            db=self.db,
            schwab_adapter=ad_sc_none,
            webull_adapter=ad_wb,
            journal_config_path=str(j_cfg),
            journal_token_path=str(self.tmp_path / "missing_sc_tok.json"),
            diagnostics_path=str(self.tmp_path / "p3_diag.jsonl"),
            bug_buffer_path=str(self.tmp_path / "p3_bugs.json"),
            sync_cooldown_sec=0.0,
        )

        # 1. Webull-only + Enforcer live -> `manual_fetch_paused=True`, `can_fetch_api=False` (skips opt-in card!)
        snap_paused = ctx.get_chart_bars_snapshot("TWG", "2026-12-08")
        self.assertTrue(snap_paused["manual_fetch_paused"])
        self.assertFalse(snap_paused["can_fetch_api"])
        self.assertFalse(snap_paused["auto_fetch_eligible"])
        self.assertIn("paused while PnL Enforcer is live", snap_paused["subtitle"])

        # 2. Enforcer closes -> Webull returns HTTP 200 with 0 bars -> `empty_bars_cached=True`
        enf_flag["open"] = False
        snap_ready = ctx.get_chart_bars_snapshot("TWG", "2026-12-08")
        self.assertFalse(snap_ready["manual_fetch_paused"])
        self.assertTrue(snap_ready["can_fetch_api"])
        self.assertFalse(snap_ready["empty_bars_cached"])

        st_e, doc_e = ctx.fetch_chart_bars_coordinated("TWG", "2026-12-08", manual=True)
        self.assertEqual(st_e, 200)
        self.assertFalse(doc_e["fetched"])
        self.assertEqual(doc_e["reason"], "no_bars_returned")
        self.assertTrue(doc_e["empty_bars_cached"])
        snap_after = ctx.get_chart_bars_snapshot("TWG", "2026-12-08")
        self.assertTrue(snap_after["empty_bars_cached"])
        self.assertIn("Execution Timeline", snap_after["subtitle"])

        # 3. Dual-broker user with 1 latched broker (Schwab 403) + 1 unlatched broker (Webull empty 200) ->
        #    `empty_bars_cached` MUST still be True so Opt-In card never blocks!
        sc_tok = self.tmp_path / "dual_sc_tok.json"
        sc_tok.write_text(
            json.dumps({
                "creation_timestamp": 1796000000,
                "token": {"access_token": "A", "refresh_token": "R", "expires_at": int(time.time()) + 1800},
            }),
            encoding="utf-8",
        )
        sc_cfg = self.tmp_path / "dual_sc_cfg.json"
        sc_cfg.write_text(json.dumps({"brokers": {"SCHWAB": {"app_key": "K", "app_secret": "S"}}}), encoding="utf-8")
        ad_sc_latched = SchwabSyncAdapter(
            token_path=str(sc_tok),
            config_path=str(sc_cfg),
            owns_token=True,
            enforcer_running_fn=lambda: False,
        )
        ctx_dual = JournalAppContext(
            db=self.db,
            schwab_adapter=ad_sc_latched,
            webull_adapter=ad_wb,
            journal_config_path=str(j_cfg),
            journal_token_path=str(sc_tok),
            diagnostics_path=str(self.tmp_path / "p3_dual_diag.jsonl"),
            bug_buffer_path=str(self.tmp_path / "p3_dual_bugs.json"),
            sync_cooldown_sec=0.0,
        )
        ctx_dual._latch_md_broker(
            "SCHWAB",
            identity_hash=ad_sc_latched.get_marketdata_latch_identity(),
            latch_kind="schwab_entitlement",
            reason="missing_entitlement",
            subtitle="Schwab Market Data Production missing",
        )
        ctx_dual._set_md_empty_memo("WEBULL", "TWG", "2026-12-08")
        snap_dual = ctx_dual.get_chart_bars_snapshot("TWG", "2026-12-08")
        self.assertTrue(snap_dual["empty_bars_cached"])
        self.assertFalse(snap_dual["should_auto_fetch"])

    def test_tiered_5m_15m_fallback_cache_guards_sparse_csv_and_split_ambiguity(self) -> None:
        """Council regression suite covering tiered `1m -> 5m -> 15m` historical fallback,
        B1 non-final coarse cache & dual-broker paused non-descent, B2 sparse-1m CSV preservation
        & misaligned-bar rejection, H1 stranded partial-1m recovery, H2 CSV equal-interval
        protection, M3 same-day 5m CSV completeness, and H3 wide-bar split ambiguity."""
        import urllib.parse
        import journal_db as jdb
        from journal_server import JournalAppContext

        def _et_utc(date_s: str, hour: int, minute: int) -> int:
            d_obj = dt.date.fromisoformat(date_s)
            utc_naive = jdb.et_naive_to_utc(dt.datetime(d_obj.year, d_obj.month, d_obj.day, hour, minute))
            return int(utc_naive.replace(tzinfo=dt.timezone.utc).timestamp())

        today_s = jdb.now_et_date_str()
        today_d = dt.date.fromisoformat(today_s)

        def _past_day(days_ago: int) -> str:
            d = today_d - dt.timedelta(days=days_ago)
            return d.isoformat()

        d_55 = _past_day(55)     # > 50d -> 5m fallback finalized (`is_complete=True`)
        d_230 = _past_day(230)   # >= 220d -> 15m fallback finalized + auto skips 1m/5m
        d_10 = _past_day(10)     # < 50d -> 5m fallback stays `is_complete=False` for 1m upgrade
        d_12 = _past_day(12)     # dual-broker paused non-descent
        d_56 = _past_day(56)     # H1 partial 1m covering 100% fills -> finalize
        d_57 = _past_day(57)     # H1 partial 1m with 3 morning fills missing afternoon fill -> replace with 5m
        d_11 = _past_day(11)     # < 50d partial 1m cache clamped ladder + L4 incomplete 1m upgrade guard

        execs = []
        seq = 1
        for sym, ds, times in (
            ("SPHL", d_55, ("09:46:10", "09:48:20")),
            ("OLDX", d_230, ("09:50:10", "09:55:20")),
            ("RECN", d_10, ("09:31:10", "09:32:20")),
            ("DUAL", d_12, ("09:35:10", "09:36:20")),
            ("PRTF", d_56, ("09:31:10", "09:32:20")),
            ("CSVK", d_55, ("09:35:10", "09:40:20")),
            ("SAME", today_s, ("09:31:10", "09:32:20")),
            ("L4UP", d_11, ("09:31:10", "09:32:20")),
        ):
            execs.append(
                self._mk_exec(
                    exec_id=f"e_{sym}_1",
                    account="SCHWAB_101",
                    symbol=sym,
                    exec_time_et=f"{ds} {times[0]}",
                    side="BUY",
                    qty="100",
                    price="5.00",
                    source_seq=seq,
                )
            )
            seq += 1
            execs.append(
                self._mk_exec(
                    exec_id=f"e_{sym}_2",
                    account="SCHWAB_101",
                    symbol=sym,
                    exec_time_et=f"{ds} {times[1]}",
                    side="SELL",
                    qty="100",
                    price="5.20",
                    source_seq=seq,
                )
            )
            seq += 1
        # PRTM: 3 morning fills inside 09:30-09:34 (09:31, 09:32, 09:34) + 1 afternoon fill (14:32)
        # Exercises cross-interval denominator parity (3 morning 1m vs 4 covered 1m minutes under 2 5m bars!)
        for idx_pm, (t_pm, s_pm) in enumerate(
            (("09:31:10", "BUY"), ("09:32:10", "SELL"), ("09:34:10", "BUY"), ("14:32:20", "SELL")), start=1
        ):
            execs.append(
                self._mk_exec(
                    exec_id=f"e_PRTM_{idx_pm}",
                    account="SCHWAB_101",
                    symbol="PRTM",
                    exec_time_et=f"{d_57} {t_pm}",
                    side=s_pm,
                    qty="100",
                    price="5.00" if s_pm == "BUY" else "5.20",
                    source_seq=seq,
                )
            )
            seq += 1
        # L4UP extra afternoon fill at 14:32 (total 3 distinct 1m fill buckets: 09:31, 09:32, 14:32)
        for idx_l4, (t_l4, s_l4) in enumerate((("14:31:10", "BUY"), ("14:32:20", "SELL")), start=3):
            execs.append(
                self._mk_exec(
                    exec_id=f"e_L4UP_{idx_l4}",
                    account="SCHWAB_101",
                    symbol="L4UP",
                    exec_time_et=f"{d_11} {t_l4}",
                    side=s_l4,
                    qty="100",
                    price="5.00" if s_l4 == "BUY" else "5.20",
                    source_seq=seq,
                )
            )
            seq += 1
        self.db.ingest_executions(execs)

        sc_tok = self.tmp_path / "tier_sc_tok.json"
        sc_tok.write_text(
            json.dumps({
                "creation_timestamp": 1796000000,
                "token": {"access_token": "TIER_TOK", "refresh_token": "TIER_REF", "expires_at": int(time.time()) + 3600},
            }),
            encoding="utf-8",
        )
        sc_cfg = self.tmp_path / "tier_sc_cfg.json"
        sc_cfg.write_text(json.dumps({"brokers": {"SCHWAB": {"app_key": "K1", "app_secret": "S1"}}}), encoding="utf-8")
        j_cfg = self.tmp_path / "tier_j_cfg.json"
        j_cfg.write_text(
            json.dumps({
                "use_enforcer_credentials": False,
                "auto_fetch_chart_bars": True,
                "brokers": {"SCHWAB": {"app_key": "K1", "app_secret": "S1"}},
            }),
            encoding="utf-8",
        )

        sc_calls: List[Tuple[str, int]] = []
        mode_state = {"recn_1m_ready": False, "csvk_1m_ready": False, "misalign_5m": False}

        def _fake_sc_get(url: str, _token: str):
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            sym_q = (q.get("symbol") or [""])[0]
            freq_q = int((q.get("frequency") or ["1"])[0])
            sc_calls.append((sym_q, freq_q))
            if sym_q == "SPHL":
                if freq_q == 1:
                    return 200, {"candles": []}
                if freq_q == 5:
                    t945 = _et_utc(d_55, 9, 45)
                    return 200, {
                        "candles": [
                            {"datetime": t945 * 1000, "open": 4.95, "high": 5.30, "low": 4.90, "close": 5.25, "volume": 12000},
                            {"datetime": (t945 + 300) * 1000, "open": 5.25, "high": 5.40, "low": 5.10, "close": 5.20, "volume": 9000},
                        ]
                    }
            if sym_q == "OLDX":
                if freq_q in (1, 5):
                    return 200, {"candles": []}
                if freq_q == 15:
                    t945 = _et_utc(d_230, 9, 45)
                    return 200, {
                        "candles": [
                            {"datetime": t945 * 1000, "open": 4.90, "high": 5.35, "low": 4.85, "close": 5.20, "volume": 45000},
                        ]
                    }
            if sym_q == "RECN":
                t930 = _et_utc(d_10, 9, 30)
                if freq_q == 1:
                    if not mode_state["recn_1m_ready"]:
                        return 200, {"candles": []}
                    return 200, {
                        "candles": [
                            {"datetime": (t930 + 60) * 1000, "open": 4.98, "high": 5.08, "low": 4.96, "close": 5.05, "volume": 3000},
                            {"datetime": (t930 + 120) * 1000, "open": 5.05, "high": 5.25, "low": 5.04, "close": 5.20, "volume": 4000},
                        ]
                    }
                if freq_q == 5:
                    if mode_state["misalign_5m"]:
                        return 200, {
                            "candles": [
                                {"datetime": (t930 + 60) * 1000, "open": 4.98, "high": 5.25, "low": 4.95, "close": 5.20, "volume": 7000},
                            ]
                        }
                    return 200, {
                        "candles": [
                            {"datetime": t930 * 1000, "open": 4.95, "high": 5.25, "low": 4.94, "close": 5.20, "volume": 7000},
                            {"datetime": (t930 + 300) * 1000, "open": 5.20, "high": 5.30, "low": 5.15, "close": 5.25, "volume": 6000},
                        ]
                    }
            if sym_q == "DUAL":
                if freq_q == 1:
                    return 200, {"candles": []}
                if freq_q == 5:
                    t935 = _et_utc(d_12, 9, 35)
                    return 200, {
                        "candles": [{"datetime": t935 * 1000, "open": 4.95, "high": 5.25, "low": 4.94, "close": 5.20, "volume": 5000}]
                    }
            if sym_q == "PRTF":
                return 200, {"candles": []}
            if sym_q == "PRTM":
                if freq_q == 1:
                    return 200, {"candles": []}
                if freq_q == 5:
                    t930 = _et_utc(d_57, 9, 30)
                    t1430 = _et_utc(d_57, 14, 30)
                    return 200, {
                        "candles": [
                            {"datetime": t930 * 1000, "open": 4.95, "high": 5.10, "low": 4.90, "close": 5.05, "volume": 5000},
                            {"datetime": t1430 * 1000, "open": 5.10, "high": 5.28, "low": 5.08, "close": 5.22, "volume": 6000},
                        ]
                    }
            if sym_q == "CSVK":
                t930 = _et_utc(d_55, 9, 30)
                if freq_q == 1 and mode_state["csvk_1m_ready"]:
                    return 200, {
                        "candles": [
                            {"datetime": (t930 + 300) * 1000, "open": 4.99, "high": 5.05, "low": 4.98, "close": 5.02, "volume": 1000},
                            {"datetime": (t930 + 600) * 1000, "open": 5.15, "high": 5.25, "low": 5.14, "close": 5.22, "volume": 1200},
                        ]
                    }
                if freq_q == 15:
                    return 200, {
                        "candles": [
                            {"datetime": t930 * 1000, "open": 9.99, "high": 9.99, "low": 9.99, "close": 9.99, "volume": 999},
                        ]
                    }
                return 200, {"candles": []}
            if sym_q == "L4UP":
                # Truncated morning-only 1m response (drops afternoon 14:31/14:32 fills!)
                if freq_q == 1:
                    t930 = _et_utc(d_11, 9, 30)
                    return 200, {
                        "candles": [
                            {"datetime": (t930 + 60) * 1000, "open": 4.98, "high": 5.08, "low": 4.96, "close": 5.05, "volume": 3000},
                            {"datetime": (t930 + 120) * 1000, "open": 5.05, "high": 5.25, "low": 5.04, "close": 5.20, "volume": 4000},
                        ]
                    }
                return 200, {"candles": []}
            return 200, {"candles": []}

        ad_sc = SchwabSyncAdapter(
            token_path=str(sc_tok),
            config_path=str(sc_cfg),
            http_get_fn=_fake_sc_get,
            owns_token=True,
            enforcer_running_fn=lambda: False,
        )
        ad_wb_none = WebullSyncAdapter(
            config_path=str(self.tmp_path / "missing_wb_cfg.json"),
            standalone_mode=True,
            enforcer_running_fn=lambda: False,
        )
        ctx = JournalAppContext(
            db=self.db,
            schwab_adapter=ad_sc,
            webull_adapter=ad_wb_none,
            journal_config_path=str(j_cfg),
            journal_token_path=str(sc_tok),
            diagnostics_path=str(self.tmp_path / "tier_diag.jsonl"),
            bug_buffer_path=str(self.tmp_path / "tier_bugs.json"),
            sync_cooldown_sec=0.0,
        )
        ctx.chart_fetch_pace_sec = 0.0

        # (a) 55d-old SPHL falls back 1m -> 5m and marks finalized (`is_complete=True`)
        sc_calls.clear()
        st_5, res_5 = ctx.fetch_chart_bars_coordinated("SPHL", d_55, manual=False)
        self.assertEqual(st_5, 200)
        self.assertTrue(res_5["fetched"])
        self.assertEqual(res_5["bar_interval_min"], 5)
        self.assertEqual(res_5["day_meta"]["source"], "schwab_api_5m")
        self.assertTrue(res_5["day_meta"]["is_complete"])
        self.assertEqual(sc_calls, [("SPHL", 1), ("SPHL", 5)])

        # (a2) >=220d-old OLDX auto-fetch skips straight to 15m (`is_complete=True`)
        sc_calls.clear()
        st_15, res_15 = ctx.fetch_chart_bars_coordinated("OLDX", d_230, manual=False)
        self.assertEqual(st_15, 200)
        self.assertTrue(res_15["fetched"])
        self.assertEqual(res_15["bar_interval_min"], 15)
        self.assertEqual(res_15["day_meta"]["source"], "schwab_api_15m")
        self.assertTrue(res_15["day_meta"]["is_complete"])
        self.assertEqual(sc_calls, [("OLDX", 15)])

        # (b) Transient-empty 1m inside <50 days stores 5m as NON-FINAL (`is_complete=False`), retains 1m empty memo
        # so immediate chart reopen does NOT spam redundant 1m fetches, then cleanly upgrades 5m -> 1m once memo expires!
        sc_calls.clear()
        st_r1, res_r1 = ctx.fetch_chart_bars_coordinated("RECN", d_10, manual=False)
        self.assertEqual(st_r1, 200)
        self.assertTrue(res_r1["fetched"])
        self.assertEqual(res_r1["bar_interval_min"], 5)
        self.assertFalse(res_r1["day_meta"]["is_complete"])
        # Finding #4: immediate reopen must see 1m memo still active -> `should_auto_fetch=False`
        self.assertFalse(ctx.get_chart_bars_snapshot("RECN", d_10)["should_auto_fetch"])
        # Now 1m recovers & memo expires -> clean-slate DELETE leaves zero stale 5m-only rows (t930+300 removed!)
        mode_state["recn_1m_ready"] = True
        ctx.clear_md_empty_memo_for_day("RECN", d_10)
        snap_r_pre = ctx.get_chart_bars_snapshot("RECN", d_10)
        self.assertTrue(snap_r_pre["should_auto_fetch"])
        sc_calls.clear()
        st_r2, res_r2 = ctx.fetch_chart_bars_coordinated("RECN", d_10, manual=False)
        self.assertEqual(st_r2, 200)
        self.assertTrue(res_r2["fetched"])
        self.assertEqual(res_r2["bar_interval_min"], 1)
        self.assertEqual(res_r2["day_meta"]["source"], "schwab_api")
        self.assertTrue(res_r2["day_meta"]["is_complete"])
        self.assertEqual(len(res_r2["bars"]), 2)
        self.assertEqual(sc_calls, [("RECN", 1)])

        # (b2) Finding #1 (L4) + Finding #3: Complete 5m cache covering 09:30 & 14:30 MUST reject truncated morning-only 1m
        # upgrade (only 2/4 fill minutes covered vs 4/4 under 5m!), AND manual re-fetch on non-complete 5m never probes 15m!
        self.db.upsert_ohlcv_day_bars(
            "L4UP",
            d_11,
            [
                {"bar_ts_utc": _et_utc(d_11, 9, 30), "open": 4.95, "high": 5.25, "low": 4.94, "close": 5.20, "volume": 8000},
                {"bar_ts_utc": _et_utc(d_11, 14, 30), "open": 4.95, "high": 5.25, "low": 4.94, "close": 5.20, "volume": 8000},
            ],
            source="schwab_api_5m",
            bar_interval_min=5,
            is_complete=False,
        )
        sc_calls.clear()
        st_l4, res_l4 = ctx.fetch_chart_bars_coordinated("L4UP", d_11, manual=True)
        self.assertEqual(st_l4, 200)
        self.assertFalse(res_l4["fetched"])
        self.assertEqual(res_l4["bar_interval_min"], 5)
        self.assertEqual(len(res_l4["bars"]), 2)
        self.assertNotIn(("L4UP", 15), sc_calls)

        # (d1) Cached 1m survives coarser 5m API upsert (`skipped_finer_resolution=True`)
        u_down = self.db.upsert_ohlcv_day_bars(
            "RECN",
            d_10,
            [{"bar_ts_utc": _et_utc(d_10, 9, 30), "open": 9.0, "high": 9.5, "low": 8.9, "close": 9.2, "volume": 100}],
            source="schwab_api_5m",
            bar_interval_min=5,
            protect_csv=False,
        )
        self.assertTrue(u_down["skipped_finer_resolution"])
        self.assertEqual(u_down["saved"], 0)
        self.assertEqual(self.db.get_ohlcv_day_bars("RECN", d_10)["bar_interval_min"], 1)

        # (c) Dual-broker paused sibling (`WEBULL` paused by live Enforcer) blocks auto-descent from 1m -> 5m
        wb_cfg = self.tmp_path / "tier_wb_cfg.json"
        wb_cfg.write_text(
            json.dumps({
                "brokers": {
                    "WEBULL": {
                        "app_key": "wbk_1234567890",
                        "app_secret": "wbs_1234567890",
                        "accounts": [{"account": "WEBULL_777", "account_id": "acc_777"}],
                    }
                }
            }),
            encoding="utf-8",
        )
        ad_wb_paused = WebullSyncAdapter(
            config_path=str(wb_cfg),
            standalone_mode=True,
            http_get_fn=lambda _u, _p, _h: (200, {"result": []}),
            enforcer_running_fn=lambda: True,
            sleep_fn=lambda _s: None,
        )
        ctx_dual = JournalAppContext(
            db=self.db,
            schwab_adapter=ad_sc,
            webull_adapter=ad_wb_paused,
            journal_config_path=str(j_cfg),
            journal_token_path=str(sc_tok),
            diagnostics_path=str(self.tmp_path / "tier_dual_diag.jsonl"),
            bug_buffer_path=str(self.tmp_path / "tier_dual_bugs.json"),
            sync_cooldown_sec=0.0,
        )
        ctx_dual.chart_fetch_pace_sec = 0.0
        sc_calls.clear()
        st_du, res_du = ctx_dual.fetch_chart_bars_coordinated("DUAL", d_12, manual=False)
        self.assertEqual(st_du, 200)
        self.assertFalse(res_du["fetched"])
        self.assertEqual(sc_calls, [("DUAL", 1)])  # Did NOT descend to Schwab 5m while Webull was paused!

        # (d2) H2: `csv_15m` survives equal-interval manual API re-fetch, while strictly finer 1m manual API upgrades cleanly
        t_c930 = _et_utc(d_55, 9, 30)
        self.db.upsert_ohlcv_day_bars(
            "CSVK",
            d_55,
            [{"bar_ts_utc": t_c930, "open": 5.00, "high": 5.25, "low": 4.95, "close": 5.20, "volume": 1000}],
            source="csv_15m",
            bar_interval_min=15,
            is_complete=True,
            protect_csv=False,
        )
        # Direct equal-interval API upsert with protect_csv=False is still blocked by H2
        u_csv_eq = self.db.upsert_ohlcv_day_bars(
            "CSVK",
            d_55,
            [{"bar_ts_utc": t_c930, "open": 9.99, "high": 9.99, "low": 9.99, "close": 9.99, "volume": 999}],
            source="schwab_api_15m",
            bar_interval_min=15,
            protect_csv=False,
        )
        self.assertTrue(u_csv_eq["skipped_csv_protected"])
        self.assertEqual(self.db.get_ohlcv_day_bars("CSVK", d_55)["bars"][0]["o"], 5.00)
        # Manual coordinator re-fetch never probes 15m over `csv_15m` (only probes < 15: 1m and 5m)
        sc_calls.clear()
        st_ck1, res_ck1 = ctx.fetch_chart_bars_coordinated("CSVK", d_55, manual=True)
        self.assertEqual(st_ck1, 200)
        self.assertFalse(res_ck1["fetched"])
        self.assertEqual(sc_calls, [("CSVK", 1), ("CSVK", 5)])
        self.assertEqual(res_ck1["day_meta"]["source"], "csv_15m")
        # When 1m becomes available on manual re-fetch, strictly finer 1m upgrades `csv_15m` cleanly!
        mode_state["csvk_1m_ready"] = True
        st_ck2, res_ck2 = ctx.fetch_chart_bars_coordinated("CSVK", d_55, manual=True)
        self.assertEqual(st_ck2, 200)
        self.assertTrue(res_ck2["fetched"])
        self.assertEqual(res_ck2["day_meta"]["source"], "schwab_api")
        self.assertEqual(res_ck2["bar_interval_min"], 1)

        # (e) H1: Stranded partial 1m covering 100% of fills past 50d auto-finalizes; partial 1m with 3 morning fills
        # missing the afternoon 14:32 fill upgrades cleanly to complete 5m (4/4 1m fill minutes > 3/4!)
        self.db.upsert_ohlcv_day_bars(
            "PRTF",
            d_56,
            [
                {"bar_ts_utc": _et_utc(d_56, 9, 31), "open": 4.98, "high": 5.05, "low": 4.97, "close": 5.02, "volume": 500},
                {"bar_ts_utc": _et_utc(d_56, 9, 32), "open": 5.02, "high": 5.22, "low": 5.01, "close": 5.20, "volume": 600},
            ],
            source="schwab_api",
            is_complete=False,
        )
        st_pf, res_pf = ctx.fetch_chart_bars_coordinated("PRTF", d_56, manual=False)
        self.assertEqual(st_pf, 200)
        self.assertEqual(res_pf["reason"], "partial_finalized")
        self.assertTrue(res_pf["day_meta"]["is_complete"])
        self.assertEqual(res_pf["bar_interval_min"], 1)

        self.db.upsert_ohlcv_day_bars(
            "PRTM",
            d_57,
            [
                {"bar_ts_utc": _et_utc(d_57, 9, 31), "open": 4.98, "high": 5.05, "low": 4.97, "close": 5.02, "volume": 500},
                {"bar_ts_utc": _et_utc(d_57, 9, 32), "open": 5.02, "high": 5.22, "low": 5.01, "close": 5.20, "volume": 600},
                {"bar_ts_utc": _et_utc(d_57, 9, 34), "open": 4.99, "high": 5.04, "low": 4.96, "close": 5.01, "volume": 400},
            ],
            source="schwab_api",
            is_complete=False,
        )
        st_pm, res_pm = ctx.fetch_chart_bars_coordinated("PRTM", d_57, manual=False)
        self.assertEqual(st_pm, 200)
        self.assertTrue(res_pm["fetched"])
        self.assertEqual(res_pm["bar_interval_min"], 5)
        self.assertEqual(res_pm["day_meta"]["source"], "schwab_api_5m")
        self.assertTrue(res_pm["day_meta"]["is_complete"])

        # (f) B2 + Finding #2: Sparse 1m CSV stays 1m (zero collapsing); sparse 5m CSV stays 5m;
        # extended-hours 60m CSV (with 09:00->09:30 RTH 30m step) is rejected; misaligned 5m rejected
        t_sp1 = _et_utc(today_s, 9, 31)  # 09:31 (off 5m grid!)
        sparse_1m_csv = (
            "time,open,high,low,close,volume\n"
            f"{t_sp1},4.95,5.05,4.94,5.02,100\n"
            f"{t_sp1 + 300},5.02,5.12,5.00,5.10,120\n"
            f"{t_sp1 + 600},5.10,5.25,5.08,5.20,150\n"
        ).encode("utf-8")
        res_sparse = jdb.parse_ohlcv_1m_csv_bytes(
            sparse_1m_csv,
            "SAME",
            today_s,
            session_fills=[{"exec_ts_utc": t_sp1 + 10, "price": 5.00}],
        )
        self.assertEqual(res_sparse["bar_interval_min"], 1)
        self.assertEqual([b["bar_ts_utc"] for b in res_sparse["bars"]], [t_sp1, t_sp1 + 300, t_sp1 + 600])

        t_930_s = _et_utc(today_s, 9, 30)
        sparse_5m_csv = (
            "time,open,high,low,close,volume\n"
            f"{t_930_s},4.95,5.25,4.90,5.20,1000\n"
            f"{t_930_s + 300},5.20,5.30,5.10,5.25,1000\n"
            f"{t_930_s + 900},5.15,5.25,5.10,5.20,1000\n"
            f"{t_930_s + 1500},5.10,5.20,5.05,5.15,1000\n"
        ).encode("utf-8")
        res_sparse_5m = jdb.parse_ohlcv_1m_csv_bytes(
            sparse_5m_csv,
            "SAME",
            today_s,
            session_fills=[{"exec_ts_utc": t_930_s + 70, "price": 5.00}],
        )
        self.assertEqual(res_sparse_5m["bar_interval_min"], 5)

        ext_60m_csv = (
            "time,open,high,low,close,volume\n"
            f"{_et_utc(today_s, 4, 0)},4.90,5.10,4.85,5.00,500\n"
            f"{_et_utc(today_s, 5, 0)},5.00,5.15,4.95,5.05,500\n"
            f"{_et_utc(today_s, 8, 0)},5.00,5.15,4.95,5.05,500\n"
            f"{_et_utc(today_s, 9, 0)},5.00,5.20,4.95,5.10,500\n"
            f"{_et_utc(today_s, 9, 30)},4.95,5.25,4.90,5.20,2000\n"
            f"{_et_utc(today_s, 10, 30)},5.20,5.30,5.10,5.25,2000\n"
            f"{_et_utc(today_s, 15, 30)},5.15,5.25,5.10,5.20,2000\n"
            f"{_et_utc(today_s, 16, 0)},5.15,5.25,5.10,5.20,500\n"
        ).encode("utf-8")
        with self.assertRaisesRegex(ValueError, "60-minute"):
            jdb.parse_ohlcv_1m_csv_bytes(ext_60m_csv, "SAME", today_s)

        u_mis = self.db.upsert_ohlcv_day_bars(
            "SAME",
            today_s,
            [{"bar_ts_utc": t_sp1, "open": 5.0, "high": 5.1, "low": 4.9, "close": 5.05, "volume": 100}],
            source="schwab_api_5m",
            bar_interval_min=5,
        )
        self.assertTrue(u_mis["skipped_misaligned"])
        self.assertEqual(u_mis["saved"], 0)
        self.assertEqual(len(self.db.get_ohlcv_day_bars("SAME", today_s)["bars"]), 0)

        mode_state["misalign_5m"] = True
        mis_ad = ad_sc.fetch_intraday_1m_bars("RECN", d_10, manual=True, interval_min=5)
        self.assertFalse(mis_ad["ok"])
        self.assertEqual(mis_ad["reason"], "misaligned_bars")
        mode_state["misalign_5m"] = False

        # (g) M3: Same-day 5m CSV ending at 15:55 ET (`min_et=955`) marks `is_complete=True`
        t_1555_s = _et_utc(today_s, 15, 55)
        same_5m_csv = (
            "time,open,high,low,close,volume\n"
            f"{t_930_s},4.95,5.25,4.90,5.20,1000\n"
            f"{t_930_s + 300},5.20,5.30,5.10,5.25,1000\n"
            f"{t_1555_s - 300},5.10,5.20,5.08,5.15,1000\n"
            f"{t_1555_s},5.15,5.25,5.10,5.20,1000\n"
        ).encode("utf-8")
        res_same_5m = jdb.parse_ohlcv_1m_csv_bytes(
            same_5m_csv,
            "SAME",
            today_s,
            session_fills=[{"exec_ts_utc": t_930_s + 70, "price": 5.00}],
        )
        self.assertEqual(res_same_5m["bar_interval_min"], 5)
        self.assertTrue(res_same_5m["is_complete"])

        # (h) H3: Split normalization on 5m buckets matches off-grid fill minute + wide 15m candle flags `ambiguous=True`
        t_b5 = _et_utc("2026-11-05", 9, 45)  # 09:45
        bars_5m_split = [
            {"ts": t_b5, "o": 17.50, "h": 17.85, "l": 17.15, "c": 17.60, "v": 20000.0},
            {"ts": t_b5 + 300, "o": 17.60, "h": 18.00, "l": 17.40, "c": 17.85, "v": 18000.0},
        ]
        fills_5m_split = [
            {"exec_ts_utc": t_b5 + 82, "price": 1.00},    # 09:46:22 -> buckets into 09:45!
            {"exec_ts_utc": t_b5 + 425, "price": 1.015},  # 09:52:05 -> buckets into 09:50!
        ]
        sp_5m = jdb.normalize_bars_for_post_trade_split(bars_5m_split, fills_5m_split, bar_interval_min=5)
        self.assertTrue(sp_5m["applied"])
        self.assertAlmostEqual(sp_5m["factor"], 17.5, places=4)
        self.assertFalse(sp_5m["ambiguous"])

        wide_15m_bar = [{"ts": t_b5, "o": 8.10, "h": 10.60, "l": 7.90, "c": 9.80, "v": 90000.0}]
        wide_15m_fill = [{"exec_ts_utc": t_b5 + 180, "price": 1.00}]
        sp_15m = jdb.normalize_bars_for_post_trade_split(wide_15m_bar, wide_15m_fill, bar_interval_min=15)
        self.assertTrue(sp_15m["applied"])
        self.assertTrue(sp_15m["ambiguous"])
        self.assertEqual(sp_15m["label"], "15m split-adjusted (estimated on 15m bars)") if False else self.assertIn("estimated on 15m bars", sp_15m["label"])


class TestDiagnosticsSupportBundleAndOpenLogsFolder(SandboxedJournalTestCase):
    def test_tier1_recursive_json_traceback_tail_and_redact_sensitive_extensions(self) -> None:
        from broker_sync import _redact_sensitive
        from journal_server import ConfidentialDiagnosticsLogger

        # 1. Extended secret redaction: URL userinfo, GitHub tokens, bare JWT
        raw_sec = (
            "remote=https://devuser:s3cr3tpass@github.com/org/repo.git "
            "gh1=ghp_1234567890abcdefghij1234567890 "
            "gh2=github_pat_11ABCDEFGH_0123456789abcdef012345 "
            "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        red = _redact_sensitive(raw_sec)
        for leak in ("devuser:s3cr3tpass", "ghp_1234567890", "github_pat_11ABCDEFGH", "eyJhbGciOiJIUzI1NiJ9"):
            self.assertNotIn(leak, red)
        self.assertIn("[URL_USERINFO_REDACTED]", red)
        self.assertIn("[GH_TOKEN_REDACTED]", red)
        self.assertIn("[JWT_REDACTED]", red)

        # 2. Tier-1 logger preserves nested dicts/lists as structured JSON + monotonic seq + head/tail tb slice
        diag_p = self.tmp_path / "diag_struct.jsonl"
        logger = ConfidentialDiagnosticsLogger(diagnostics_path=str(diag_p))
        deep_tb = "Traceback (most recent call last):\n" + ("  File \"/a/b.py\", line 1, in pad\n" * 240) + (
            '  File "C:\\Users\\Alice\\repo\\journal_server.py", line 9876, in inner_handler\n'
            "ValueError: innermost boom\n"
        )
        logger.record(
            "WARN",
            "broker_setup",
            "webull_connect_failed",
            {
                "broker": "webull",
                "auth_diagnostics": {
                    "http_status": 401,
                    "webull_error_code": "INVALID_TOKEN",
                    "webull_error_msg": "Token rejected for 1234567890",
                    "nested_list": [1, 2, "ok"],
                },
            },
            tb_text=deep_tb,
        )
        logger.record("INFO", "server", "server_started", {"broker_mode": "standalone"})

        # Append a malformed trailing line to confirm lock-safe reader skips corrupt lines cleanly
        with open(diag_p, "ab") as af:
            af.write(b"{not-valid-json\n")

        events, unavail, fsize = logger.read_recent_events()
        self.assertFalse(unavail)
        self.assertGreater(fsize, 0)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["seq"], 1)
        self.assertEqual(events[1]["seq"], 2)
        # Nested dict MUST remain a real dict (not flattened Python repr string!)
        ad = events[0]["detail"]["auth_diagnostics"]
        self.assertIsInstance(ad, dict)
        self.assertEqual(ad["http_status"], 401)
        self.assertIn("[ACCT_DIGITS_REDACTED]", ad["webull_error_msg"])
        # Innermost traceback frame preserved via head+tail slicing
        self.assertIn("journal_server.py", events[0]["traceback"])
        self.assertIn("inner_handler", events[0]["traceback"])

    def test_quarantine_reason_strict_classifier_and_db_diagnostic_health(self) -> None:
        from journal_db import (
            classify_import_source_strict,
            classify_import_target_kind,
            classify_import_warning_code,
            classify_quarantine_reason_strict,
        )

        # Prefix-only strict classification never leaks dynamic suffix text
        self.assertEqual(classify_quarantine_reason_strict("webull_unrecognized_side:SECRET_CELL_XYZ"), "webull_unrecognized_side")
        self.assertEqual(classify_quarantine_reason_strict("unsupported_asset_type:CRYPTO_BTC"), "unsupported_asset_type")
        self.assertEqual(classify_quarantine_reason_strict("webull_multi_leg_no_leg_price"), "webull_multi_leg_no_leg_price")
        self.assertEqual(classify_quarantine_reason_strict("orphan_close_without_prior_open"), "orphan_close_without_prior_open")
        self.assertEqual(classify_quarantine_reason_strict("orphan_excess_close_exceeded_open_qty"), "orphan_excess_close_exceeded_open_qty")
        self.assertEqual(classify_quarantine_reason_strict("totally_unknown:NVDA_123"), "other")

        # Source & target_kind strict classifiers
        self.assertEqual(classify_import_source_strict("webull_api"), "webull_api")
        self.assertEqual(classify_import_source_strict("custom_evil_source"), "other")
        self.assertEqual(classify_import_target_kind("webull_sync_7d"), "webull_sync_7d")
        self.assertEqual(classify_import_target_kind("upload:secret_account_1234.csv"), "csv_upload")
        self.assertEqual(classify_import_target_kind(r"C:\Users\SecretName\Desktop\MyTrades"), "folder_scan")
        self.assertEqual(classify_import_warning_code("webull_unrecognized_side on row 4"), "webull_unrecognized_side")
        self.assertEqual(classify_import_warning_code("Skipped multi-leg option with no per-leg price"), "multileg_missing_leg_price")

        # Seed executions, quarantined fills with dynamic suffix, and import_log with raw OS path
        self.db.ingest_executions(
            executions=[
                {
                    "exec_id": "dh_e1",
                    "source_key": "dh_sk_1",
                    "account": "WEBULL_9911",
                    "exec_time_utc": "2026-12-09T14:31:00Z",
                    "exec_time_et": "2026-12-09 09:31:00",
                    "trade_date_et": "2026-12-09",
                    "symbol": "CANARYTICK",
                    "underlying": "CANARYTICK",
                    "asset_type": "EQUITY",
                    "multiplier": 1.0,
                    "side": "BUY",
                    "pos_effect": "TO OPEN",
                    "qty": "100",
                    "price": "50.25",
                    "commission": "0",
                    "fees": "0",
                    "fees_status": "final",
                    "source": "webull_api",
                    "source_seq": 1,
                },
                {
                    "exec_id": "dh_e2",
                    "source_key": "dh_sk_2",
                    "account": "WEBULL_9911",
                    "exec_time_utc": "2026-12-09T14:35:00Z",
                    "exec_time_et": "2026-12-09 09:35:00",
                    "trade_date_et": "2026-12-09",
                    "symbol": "CANARYTICK",
                    "underlying": "CANARYTICK",
                    "asset_type": "EQUITY",
                    "multiplier": 1.0,
                    "side": "SELL",
                    "pos_effect": "TO CLOSE",
                    "qty": "100",
                    "price": "51.75",
                    "commission": "0",
                    "fees": "0",
                    "fees_status": "final",
                    "source": "webull_api",
                    "source_seq": 2,
                },
            ],
            quarantined=[
                {
                    "quarantine_id": "dh_q1",
                    "account": "WEBULL_9911",
                    "exec_time_et": "2026-12-09 09:40:00",
                    "trade_date_et": "2026-12-09",
                    "symbol": "CANARYOPT",
                    "asset_type": "OPTION",
                    "side": "BUY",
                    "pos_effect": "TO OPEN",
                    "qty": "1",
                    "price": "1.25",
                    "reason": "webull_unrecognized_side:RAW_SENSITIVE_SUFFIX",
                    "source": "webull_csv",
                    "raw_ref": "row_99",
                }
            ],
            source_label="webull_csv",
            target_ref=r"C:\Users\SecretPerson\Documents\Exports",
            files_scanned=1,
        )
        health = self.db.get_diagnostic_db_health()
        health_txt = json.dumps(health)
        self.assertEqual(health["executions_count"], 2)
        self.assertEqual(health["closed_trades_count"], 1)
        self.assertEqual(health["quarantined_count"], 1)
        self.assertEqual(health["executions_by_source"].get("webull_api"), 2)
        self.assertEqual(health["quarantine_reasons"], [{"source": "webull_csv", "reason_code": "webull_unrecognized_side", "count": 1}])
        self.assertEqual(health["recent_imports"][0]["target_kind"], "folder_scan")
        for forbidden in ("CANARYTICK", "CANARYOPT", "WEBULL_9911", "RAW_SENSITIVE_SUFFIX", "SecretPerson", "50.25"):
            self.assertNotIn(forbidden, health_txt)

    def test_webull_connect_failure_quiet_sync_logging_and_auto_throttle(self) -> None:
        j_cfg = self.tmp_path / "j_cfg.json"
        j_cfg.write_text(json.dumps({"use_enforcer_credentials": False, "brokers": {}}), encoding="utf-8")
        diag_file = self.tmp_path / "diag_wb.jsonl"
        bug_file = self.tmp_path / "bug_wb.json"

        def _wb_401(uri, params, headers):
            return 401, {"error_code": "INVALID_TOKEN", "message": "Invalid access token 987654321"}

        srv, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(j_cfg),
            journal_token_path=str(self.tmp_path / "j_tok.json"),
            config_path=str(self.tmp_path / "no_enf.json"),
            token_path=str(self.tmp_path / "no_enf_tok.json"),
            webull_http_get_fn=_wb_401,
            enforcer_running_fn=lambda: False,
            diagnostics_path=str(diag_file),
            bug_buffer_path=str(bug_file),
            sync_cooldown_sec=0.0,
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            # 1. Standalone Webull connect 401 -> MUST log structured `webull_connect_failed` with dict `auth_diagnostics`!
            req_wb = urllib.request.Request(
                f"{base}/api/settings/webull/save",
                data=json.dumps({"app_key": "WB_KEY_TEST_1234", "app_secret": "WB_SECRET_TEST_9999"}).encode("utf-8"),
                method="POST",
                headers=hdrs,
            )
            with self.assertRaises(urllib.error.HTTPError) as cm:
                opener.open(req_wb, timeout=4.0)
            self.assertEqual(cm.exception.code, 400)
            cm.exception.close()

            events, _, _ = ctx.diagnostics.read_recent_events()
            wb_fails = [e for e in events if e.get("event") == "webull_connect_failed"]
            self.assertEqual(len(wb_fails), 1)
            ad = wb_fails[0]["detail"].get("auth_diagnostics")
            self.assertIsInstance(ad, dict)
            self.assertEqual(ad.get("http_status"), 401)
            self.assertEqual(ad.get("webull_error_code"), "INVALID_TOKEN")
            # Server started breadcrumb logged too
            self.assertTrue(any(e.get("event") == "server_started" for e in events))
            # Tier-2 bug buffer remains untouched
            self.assertEqual(ctx.bug_buffer.get_summary_counts()["buffered_signatures"], 0)

            # 2. Auto-sync quiet skip throttling: 5 identical auto-sync skips -> logged once (not 5x spam!)
            for _ in range(5):
                req_auto = urllib.request.Request(
                    f"{base}/api/sync-brokers",
                    data=json.dumps({"broker": "ALL", "auto": True}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                )
                with opener.open(req_auto, timeout=4.0) as r:
                    self.assertEqual(r.status, 200)
            events2, _, _ = ctx.diagnostics.read_recent_events()
            wb_skips = [e for e in events2 if e.get("event") == "sync_skipped" and e["detail"].get("broker") == "webull"]
            self.assertEqual(len(wb_skips), 1)
            # Transitioning to a DIFFERENT skip_reason attaches `prior_suppressed_count`, NEVER `repeat_count`!
            ctx.record_sync_skipped_throttled(broker="WEBULL", skip_reason="cooldown_active", is_auto=True)
            events3, _, _ = ctx.diagnostics.read_recent_events()
            cd_skips = [e for e in events3 if e.get("event") == "sync_skipped" and e["detail"].get("skip_reason") == "cooldown_active"]
            self.assertEqual(len(cd_skips), 1)
            self.assertEqual(cd_skips[0]["detail"].get("prior_suppressed_count"), 4)
            self.assertNotIn("repeat_count", cd_skips[0]["detail"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_support_bundle_three_layer_privacy_tripwire_48kb_cap_and_tier2_isolation(self) -> None:
        j_cfg = self.tmp_path / "j_cfg_b.json"
        j_cfg.write_text(
            json.dumps(
                {
                    "use_enforcer_credentials": False,
                    "discovered_accounts_cache": {
                        "WEBULL": [{"account": "WEBULL_887766", "label": "Webull MARGIN (...8877)"}]
                    },
                    "brokers": {
                        "WEBULL": {
                            "app_key": "MY_WB_KEY_TAIL9999",
                            "app_secret": "MY_WB_SEC_SUPERSECRET",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        # Seed DB with normal canary ticker + English-word ticker "OK" to prove structural keys survive!
        self.db.ingest_executions(
            executions=[
                {
                    "exec_id": "sb_e1",
                    "source_key": "sb_sk_1",
                    "account": "WEBULL_887766",
                    "exec_time_utc": "2026-12-09T14:31:00Z",
                    "exec_time_et": "2026-12-09 09:31:00",
                    "trade_date_et": "2026-12-09",
                    "symbol": "ZORRO",
                    "underlying": "ZORRO",
                    "asset_type": "EQUITY",
                    "multiplier": 1.0,
                    "side": "BUY",
                    "pos_effect": "TO OPEN",
                    "qty": "50",
                    "price": "123.45",
                    "commission": "0",
                    "fees": "0",
                    "fees_status": "final",
                    "source": "webull_api",
                    "source_seq": 1,
                },
                {
                    "exec_id": "sb_e2",
                    "source_key": "sb_sk_2",
                    "account": "SCHWAB_443322",
                    "exec_time_utc": "2026-12-09T14:32:00Z",
                    "exec_time_et": "2026-12-09 09:32:00",
                    "trade_date_et": "2026-12-09",
                    "symbol": "OK",
                    "underlying": "OK",
                    "asset_type": "EQUITY",
                    "multiplier": 1.0,
                    "side": "BUY",
                    "pos_effect": "TO OPEN",
                    "qty": "10",
                    "price": "12.00",
                    "commission": "0",
                    "fees": "0",
                    "fees_status": "final",
                    "source": "schwab_api",
                    "source_seq": 2,
                },
            ],
            source_label="webull_api",
            target_ref="webull_sync_7d",
        )

        diag_file = self.tmp_path / "diag_bundle.jsonl"
        bug_file = self.tmp_path / "bug_bundle.json"
        transmitted: list[bytes] = []

        # Pre-seed relay URL + AI Review provider/model in config to verify Support Bundle reads `active_provider`/`active_model`
        cfg_doc = json.loads(j_cfg.read_text(encoding="utf-8"))
        cfg_doc["bug_report_url"] = "https://relay.example.com/v1/report"
        cfg_doc["ai_review"] = {
            "enabled": True,
            "active_provider": "ollama",
            "providers": {"ollama": {"model": "llama3.1:8b"}},
            "mask_dollars": True,
        }
        j_cfg.write_text(json.dumps(cfg_doc), encoding="utf-8")

        srv, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            journal_config_path=str(j_cfg),
            journal_token_path=str(self.tmp_path / "j_tok_b.json"),
            config_path=str(self.tmp_path / "no_enf_b.json"),
            token_path=str(self.tmp_path / "no_enf_tok_b.json"),
            enforcer_running_fn=lambda: False,
            diagnostics_path=str(diag_file),
            bug_buffer_path=str(bug_file),
            bug_report_post_fn=lambda _u, b: (transmitted.append(b) or 200),
            sync_cooldown_sec=0.0,
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # Record noisy/canary events into Tier-1 diagnostics
            ctx.diagnostics.record(
                "WARN",
                "broker_sync",
                "adapter_partial_sync",
                {
                    "broker": "webull",
                    "status": "partial_synced",
                    "message": "Webull MARGIN (...8877) failed on ZORRO at $123.45",
                    "partial_reasons": ["Webull MARGIN (...8877) returned HTTP 429"],
                    "partial_reason_codes": ["acct_1:rate_limited_skipped"],
                    "auth_diagnostics": {
                        "http_status": 401,
                        "webull_error_code": "AUTH_FAIL",
                        "webull_error_msg": "Auth failed for ZORRO261218C00140000 on acct 887766 ZORRO",
                        "app_key_masked": "...9999",
                        "config_display": "~/.pnl_journal/pnl_journal_config.json",
                    },
                },
            )
            ctx.diagnostics.record(
                "WARN",
                "csv_import",
                "csv_warning",
                {"route": "/api/import-csv-files", "warning": "ZORRO_trades_8877.csv: skipped multi-leg without per-leg price"},
            )
            ctx.diagnostics.record(
                "ERROR",
                "http_post",
                "unhandled_exception",
                {"route": "/api/stats", "exc_type": "OperationalError"},
                tb_text='Traceback (most recent call last):\n  File "C:\\Users\\AliceSecret\\repo\\journal_server.py", line 4242, in do_POST\n    raise sqlite3.OperationalError("database is locked on ZORRO")\n',
            )
            ctx.bug_buffer.record_bug_signature("http_5xx", "OperationalError", "journal_server.py:do_POST:4242", "/api/stats", flush_now=True)

            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            base = f"http://127.0.0.1:{ctx.bound_port}"
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Content-Type": "application/json"}

            # 1. Freeze a Tier-2 preview BEFORE generating a Support Bundle
            with opener.open(
                urllib.request.Request(
                    f"{base}/api/bug-report/preview",
                    data=json.dumps({"user_note": "Tier 2 note"}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=4.0,
            ) as r_t2:
                t2_prev = json.loads(r_t2.read().decode("utf-8"))
            self.assertNotIn("ZORRO", t2_prev["pretty_json"])
            self.assertNotIn("AUTH_FAIL", t2_prev["pretty_json"])

            # 2. Generate Support Bundle with canary-packed user_note
            canary_note = (
                "Sync broke on ZORRO and OK for Webull MARGIN (...8877) WEBULL_887766 "
                "email=trader@example.com $4,250.50 ghp_abcdefghijklmnopqrstuvwxyz123456 "
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI5OTk5In0.abcdef1234567890"
            )
            with opener.open(
                urllib.request.Request(
                    f"{base}/api/diagnostics/bundle",
                    data=json.dumps({"user_note": canary_note}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=4.0,
            ) as r_bun:
                self.assertEqual(r_bun.status, 200)
                bun_res = json.loads(r_bun.read().decode("utf-8"))

            pretty = bun_res["pretty_json"]
            bun_obj = bun_res["bundle"]
            self.assertTrue(bun_res["ok"])
            self.assertEqual(bun_obj["schema_version"], 2)
            self.assertIn("summary", bun_obj)
            self.assertIn("broker_health", bun_obj)
            self.assertIn("database_health", bun_obj)
            self.assertGreater(bun_res["redaction_count"], 0)
            self.assertLessEqual(bun_res["size_bytes"], 48_000)

            # Assert ZERO leaks across entire serialized Support Bundle JSON!
            for forbidden in (
                "ZORRO",
                "ZORRO261218C00140000",
                "WEBULL_887766",
                "SCHWAB_443322",
                "...8877",
                "887766",
                "...9999",
                "AliceSecret",
                "trader@example.com",
                "4,250.50",
                "123.45",
                "ghp_abcdef",
                "eyJhbGciOiJIUzI1NiJ9",
                "ZORRO_trades_8877.csv",
            ):
                self.assertNotIn(forbidden, pretty)

            # Structural codes MUST stay intact despite trading ticker "OK"
            self.assertEqual(bun_obj["summary"]["app_version"], APP_VERSION)
            self.assertEqual(bun_obj["broker_health"]["ai_review"]["provider"], "ollama")
            self.assertEqual(bun_obj["broker_health"]["ai_review"]["model"], "llama3.1:8b")
            # Check partial_reason_codes preserved, raw partial_reasons dropped, app_frames + sqlite_error_code extracted
            evs = bun_obj["recent_diagnostic_events"]
            self.assertTrue(all("proc" in e and "pid" not in e for e in evs))
            part_ev = next(e for e in evs if e["event"] == "adapter_partial_sync")
            self.assertEqual(part_ev["detail"]["partial_reason_codes"], ["acct_1:rate_limited_skipped"])
            self.assertNotIn("partial_reasons", part_ev["detail"])
            self.assertNotIn("message", part_ev["detail"])
            self.assertEqual(part_ev["detail"]["auth_diagnostics"]["config_path_kind"], "journal_default")
            self.assertNotIn("app_key_masked", part_ev["detail"]["auth_diagnostics"])
            err_ev = next(e for e in evs if e["event"] == "unhandled_exception")
            self.assertEqual(err_ev["detail"]["app_frames"], ["journal_server.py:do_POST:4242"])
            self.assertEqual(err_ev["detail"]["sqlite_error_code"], "locked")

            # 3. Tier-2 isolation: the Tier-2 preview_hash frozen BEFORE the Support Bundle call MUST still send!
            with opener.open(
                urllib.request.Request(
                    f"{base}/api/bug-report/send",
                    data=json.dumps({"preview_hash": t2_prev["preview_hash"]}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=4.0,
            ) as r_send:
                self.assertEqual(r_send.status, 200)
            self.assertEqual(len(transmitted), 1)

            # 4. Client-side error capture: rate-limited past 10/min and NEVER writes Tier-2!
            sig_before = ctx.bug_buffer.get_summary_counts()["buffered_signatures"]
            rec_flags = []
            for idx_c in range(12):
                with opener.open(
                    urllib.request.Request(
                        f"{base}/api/diagnostics/client-error",
                        data=json.dumps({"file": "http://127.0.0.1:8765/app.js", "line": idx_c + 1, "col": 5, "error_name": "TypeError"}).encode("utf-8"),
                        method="POST",
                        headers=hdrs,
                    ),
                    timeout=4.0,
                ) as r_ce:
                    rec_flags.append(json.loads(r_ce.read().decode("utf-8"))["recorded"])
            self.assertEqual(sum(1 for f in rec_flags if f), 10)
            self.assertEqual(ctx.bug_buffer.get_summary_counts()["buffered_signatures"], sig_before)

            # 5. Size-cap stress check: pump 120 events with long allowed fields -> bundle stays <= 48 KB & valid JSON!
            for idx_sz in range(120):
                ctx.diagnostics.record(
                    "INFO",
                    "broker_sync",
                    "sync_completed",
                    {
                        "broker": "webull",
                        "status": "synced",
                        "ok": True,
                        "new_fills": idx_sz,
                        "partial_reason_codes": [f"acct_{k}:rate_limited_skipped" for k in range(1, 18)],
                        "sync_stats": {
                            "accounts_attempted": 5,
                            "accounts_succeeded": 5,
                            "orders_fetched": 100 + idx_sz,
                            "pages_fetched": 10,
                            "api_version": "v2",
                            "token_state": "ok",
                        },
                    },
                )
            with opener.open(
                urllib.request.Request(
                    f"{base}/api/diagnostics/bundle",
                    data=json.dumps({"user_note": ""}).encode("utf-8"),
                    method="POST",
                    headers=hdrs,
                ),
                timeout=4.0,
            ) as r_big:
                big_res = json.loads(r_big.read().decode("utf-8"))
            self.assertLessEqual(big_res["size_bytes"], 48_000)
            self.assertIsInstance(json.loads(big_res["pretty_json"]), dict)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_open_logs_folder_sandbox_no_fallback_debounce_and_guards(self) -> None:
        # 1. Disk logging disabled (`diagnostics_path=""`, `log_path=""`) -> 409 with zero fallback & zero calls
        opened_dirs: list[str] = []
        srv_off, ctx_off = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            log_path="",
            diagnostics_path="",
            bug_buffer_path="",
            config_path=str(self.tmp_path / "no_enf_1.json"),
            token_path=str(self.tmp_path / "no_enf_tok_1.json"),
            journal_config_path=str(self.tmp_path / "j_cfg_1.json"),
            journal_token_path=str(self.tmp_path / "j_tok_1.json"),
            open_folder_fn=lambda d: opened_dirs.append(d),
        )
        t1 = threading.Thread(target=srv_off.serve_forever, daemon=True)
        t1.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            req_off = urllib.request.Request(
                f"http://127.0.0.1:{ctx_off.bound_port}/api/diagnostics/open-logs-folder",
                data=b"{}",
                method="POST",
                headers={"X-Journal-Token": ctx_off.csrf_token, "Content-Type": "application/json"},
            )
            with self.assertRaises(urllib.error.HTTPError) as cm_off:
                opener.open(req_off, timeout=4.0)
            self.assertEqual(cm_off.exception.code, 409)
            body_off = json.loads(cm_off.exception.read().decode("utf-8"))
            cm_off.exception.close()
            self.assertEqual(body_off["status"], "disk_logging_disabled")
            self.assertEqual(opened_dirs, [])
        finally:
            srv_off.shutdown()
            srv_off.server_close()

        # 2. Disk logging enabled in temp data dir -> opens realpath, debounces immediate retry (429), handles OSError
        log_dir = self.tmp_path / "journal_logs_dir"
        fail_mode = {"raise": False}

        def _fake_open(d: str) -> None:
            if fail_mode["raise"]:
                raise OSError("headless")
            opened_dirs.append(d)

        srv_on, ctx_on = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            log_path=str(log_dir / "pnl_journal.log"),
            diagnostics_path=str(log_dir / "pnl_journal_diagnostics.jsonl"),
            bug_buffer_path=str(log_dir / "pnl_journal_bug_buffer.json"),
            config_path=str(self.tmp_path / "no_enf_2.json"),
            token_path=str(self.tmp_path / "no_enf_tok_2.json"),
            journal_config_path=str(self.tmp_path / "j_cfg_2.json"),
            journal_token_path=str(self.tmp_path / "j_tok_2.json"),
            open_folder_fn=_fake_open,
        )
        t2 = threading.Thread(target=srv_on.serve_forever, daemon=True)
        t2.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            hdrs_on = {"X-Journal-Token": ctx_on.csrf_token, "Content-Type": "application/json"}
            url_on = f"http://127.0.0.1:{ctx_on.bound_port}/api/diagnostics/open-logs-folder"

            with opener.open(urllib.request.Request(url_on, data=b"{}", method="POST", headers=hdrs_on), timeout=4.0) as r1:
                self.assertEqual(r1.status, 200)
                d1 = json.loads(r1.read().decode("utf-8"))
            self.assertTrue(d1["ok"])
            self.assertEqual(len(opened_dirs), 1)
            self.assertEqual(os.path.realpath(opened_dirs[0]), os.path.realpath(str(log_dir)))

            # Immediate retry -> 429 debounced
            with self.assertRaises(urllib.error.HTTPError) as cm_429:
                opener.open(urllib.request.Request(url_on, data=b"{}", method="POST", headers=hdrs_on), timeout=4.0)
            self.assertEqual(cm_429.exception.code, 429)
            cm_429.exception.close()

            # Reset debounce & simulate headless OSError -> returns ok=False with display_path
            ctx_on._last_open_folder_mono = 0.0
            fail_mode["raise"] = True
            with opener.open(urllib.request.Request(url_on, data=b"{}", method="POST", headers=hdrs_on), timeout=4.0) as r2:
                self.assertEqual(r2.status, 200)
                d2 = json.loads(r2.read().decode("utf-8"))
            self.assertFalse(d2["ok"])
            self.assertEqual(d2["status"], "open_failed")
            self.assertTrue(bool(d2.get("display_path")))
        finally:
            srv_on.shutdown()
            srv_on.server_close()


class TestChunkedAdaptiveBrokerSyncAndSelfHeal(SandboxedJournalTestCase):
    """Tests Schwab adaptive chunked syncing (Guards #1-#5, B1-B5, Tweak 1),
    full November self-heal + DST boundary, and Webull 7d newest-first pre-squash (B4, Tweak 2)."""

    def _make_schwab_files(self, suffix: str = ""):
        tok = self.tmp_path / f"sc_tok{suffix}.json"
        cfg = self.tmp_path / f"sc_cfg{suffix}.json"
        tok.write_text(
            json.dumps({"token": {"access_token": "tok_chunk_1", "expires_at": int(time.time()) + 1800}}),
            encoding="utf-8",
        )
        cfg.write_text(json.dumps({"brokers": {"SCHWAB": {"selected_account_id": "H901"}}}), encoding="utf-8")
        return tok, cfg

    @staticmethod
    def _mk_tx(act_id: int, ts_iso: str, sym: str, amt: int, price: float, fee: float = 0.05, oid: int = 0) -> dict:
        items = [
            {
                "instrument": {"assetType": "EQUITY", "symbol": sym},
                "amount": amt,
                "price": price,
                "positionEffect": "OPENING" if amt > 0 else "CLOSING",
            }
        ]
        if fee > 0:
            items.insert(0, {"feeType": "TAF_FEE", "instrument": {"assetType": "CURRENCY"}, "cost": -fee})
        out = {"activityId": act_id, "type": "TRADE", "time": ts_iso, "transferItems": items}
        if oid:
            out["orderId"] = oid
        return out

    def test_schwab_raw_cap_bisection_oversize_learned_span_and_decoupled_orders(self) -> None:
        from broker_sync import _SchwabResponseTooLarge

        tok, cfg = self._make_schwab_files("_cap")
        # Build synthetic trades across Nov 6, Nov 13, Nov 24, Nov 25, Dec 8 plus non-TRADE noise rows
        # that push a multi-day slice over a small test TX_CAP_THRESHOLD=4!
        all_tx = [
            self._mk_tx(1001, "2026-11-06T14:35:00+0000", "AAA", 100, 10.00, 0.00),
            self._mk_tx(1002, "2026-11-06T14:36:00+0000", "AAA", -100, 11.00, 0.05),
            self._mk_tx(1003, "2026-11-13T14:35:00+0000", "BBB", 100, 20.00, 0.00),
            self._mk_tx(1004, "2026-11-13T14:36:00+0000", "BBB", -100, 22.00, 0.05),
            self._mk_tx(1005, "2026-11-25T14:30:00+0000", "CCC", 200, 5.00, 0.00),
            self._mk_tx(1006, "2026-11-25T16:35:00+0000", "CCC", -200, 6.00, 0.10),
            self._mk_tx(1007, "2026-12-08T14:31:00+0000", "DDD", 100, 15.00, 0.00),
            self._mk_tx(1008, "2026-12-08T14:32:00+0000", "DDD", -100, 16.00, 0.05),
            # Non-trade rows consuming raw HTTP array cap on Nov 25!
            {"activityId": 9001, "type": "JOURNAL", "time": "2026-11-25T15:00:00+0000", "transferItems": []},
            {"activityId": 9002, "type": "JOURNAL", "time": "2026-11-25T15:05:00+0000", "transferItems": []},
        ]
        seen_tx_calls: list[tuple[str, str]] = []
        seen_ord_calls: list[dict] = []
        oversize_fired = {"done": False}

        def _parse_iso_utc(s: str) -> dt.datetime:
            return dt.datetime.strptime(s.replace(".000Z", "Z"), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)

        def _mock_http(url: str, _tok: str):
            if "/accounts/accountNumbers" in url:
                return 200, [{"accountNumber": "88888901", "hashValue": "H901"}]
            q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            if "/transactions?" in url:
                s_u = _parse_iso_utc(q["startDate"][0])
                e_u = _parse_iso_utc(q["endDate"][0])
                seen_tx_calls.append((q["startDate"][0], q["endDate"][0]))
                # Trigger one typed oversize split on the Nov 13 window
                if (
                    not oversize_fired["done"]
                    and s_u <= dt.datetime(2026, 11, 13, 14, 35, tzinfo=dt.timezone.utc) <= e_u
                    and (e_u - s_u).total_seconds() > 3600
                ):
                    oversize_fired["done"] = True
                    raise _SchwabResponseTooLarge("oversize test")
                hits = [
                    x for x in all_tx
                    if s_u <= dt.datetime.strptime(x["time"], "%Y-%m-%dT%H:%M:%S+0000").replace(tzinfo=dt.timezone.utc) <= e_u
                ]
                # Simulate Schwab silent cap at 4 raw items when slice has >= 4 items (newest-first)
                return 200, hits[-4:]
            if "/orders?" in url:
                seen_ord_calls.append(q)
                return 200, []
            return 404, None

        adapter = SchwabSyncAdapter(
            token_path=str(tok),
            config_path=str(cfg),
            http_get_fn=_mock_http,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        adapter.TX_CAP_THRESHOLD = 4

        fake_now = dt.datetime(2026, 12, 10, 15, 0, 0, tzinfo=dt.timezone.utc)

        class _FakeDT(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return fake_now if tz is not None else fake_now.replace(tzinfo=None)

        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            with mock.patch("broker_sync.dt.datetime", _FakeDT):
                res = adapter.sync_recent(self.db, lookback_days=58)

        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "synced")
        self.assertEqual(res["new_fills"], 8)
        # B2: `/orders` decoupled to <= 7d and raised to maxResults=3000 (1 call total even on 58d backfill!)
        self.assertEqual(len(seen_ord_calls), 1)
        self.assertEqual(seen_ord_calls[0]["maxResults"][0], "3000")
        ord_span_d = (_parse_iso_utc(seen_ord_calls[0]["toEnteredTime"][0]) - _parse_iso_utc(seen_ord_calls[0]["fromEnteredTime"][0])).days
        self.assertLessEqual(ord_span_d, 8)
        # Guard #1 + B3 + Guard #5: both cap_splits (Nov 25 raw 4 incl JOURNAL) and oversize_splits (Nov 13) recorded!
        st = res["sync_stats"]
        self.assertGreaterEqual(st["cap_splits"], 1)
        self.assertEqual(st["oversize_splits"], 1)
        self.assertGreater(st["chunks_fetched"], 9)
        self.assertEqual(st["skipped_incomplete_days"], 0)
        # Verify all 4 historical days reconstructed cleanly (including Nov 1 DST boundary covered in 58d window!)
        self.assertAlmostEqual(self.db.get_day_detail("2026-11-06")["summary"]["gross_pnl"], 100.00, places=2)
        self.assertAlmostEqual(self.db.get_day_detail("2026-11-13")["summary"]["gross_pnl"], 200.00, places=2)
        self.assertAlmostEqual(self.db.get_day_detail("2026-11-25")["summary"]["gross_pnl"], 200.00, places=2)
        self.assertAlmostEqual(self.db.get_day_detail("2026-12-08")["summary"]["gross_pnl"], 100.00, places=2)

        # B5: Learned span hint should make a subsequent 7d sync pre-chunk at the smaller learned span!
        seen_tx_calls.clear()
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            with mock.patch("broker_sync.dt.datetime", _FakeDT):
                res_next = adapter.sync_recent(self.db, lookback_days=7)
        self.assertTrue(res_next["ok"])
        self.assertGreater(len(seen_tx_calls), 1, "Learned span hint must pre-chunk next 7d sync below 7d")

    def test_schwab_completeness_gate_option_b_withholds_incomplete_day_and_prevents_half_slice(self) -> None:
        tok, cfg = self._make_schwab_files("_gate")
        # Day 1 (2026-11-25, settled historical): `/transactions` hits irreducible cap on 60s slice -> MUST withhold!
        # Day 2 (2026-12-07, settled historical): `/transactions` succeeds cleanly; `/orders` returns 500 -> Option B KEEPS Dec 7 tx!
        # Day 3 (2026-12-10, today): `/transactions` returns [] (unsettled), `/orders` returns 500 -> Option B WITHHOLDS today!
        def _parse_iso_utc(s: str) -> dt.datetime:
            return dt.datetime.strptime(s.replace(".000Z", "Z"), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)

        def _mock_http(url: str, _tok: str):
            if "/accounts/accountNumbers" in url:
                return 200, [{"accountNumber": "88888901", "hashValue": "H901"}]
            q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            if "/transactions?" in url:
                s_u = _parse_iso_utc(q["startDate"][0])
                e_u = _parse_iso_utc(q["endDate"][0])
                # Always return >= cap on Nov 25 14:30Z even at <= 60s -> irreducible cap!
                t_nov25 = dt.datetime(2026, 11, 25, 14, 30, 0, tzinfo=dt.timezone.utc)
                if s_u <= t_nov25 <= e_u:
                    return 200, [
                        self._mk_tx(2001, "2026-11-25T14:30:00+0000", "HALF", -500, 1.18, 0.05),
                        self._mk_tx(2002, "2026-11-25T14:30:01+0000", "HALF", -500, 1.17, 0.05),
                        {"activityId": 2003, "type": "JOURNAL", "time": "2026-11-25T14:30:02+0000", "transferItems": []},
                    ]
                t_dec7 = dt.datetime(2026, 12, 7, 15, 0, 0, tzinfo=dt.timezone.utc)
                if s_u <= t_dec7 <= e_u:
                    return 200, [
                        self._mk_tx(3001, "2026-12-07T15:00:00+0000", "GOOD", 100, 10.00, 0.00),
                        self._mk_tx(3002, "2026-12-07T15:05:00+0000", "GOOD", -100, 12.00, 0.05),
                    ]
                return 200, []
            if "/orders?" in url:
                return 500, {"error": "orders outage"}
            return 404, None

        adapter = SchwabSyncAdapter(
            token_path=str(tok),
            config_path=str(cfg),
            http_get_fn=_mock_http,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        adapter.TX_CAP_THRESHOLD = 3
        adapter.MIN_SLICE_SECONDS = 3600  # speed up irreducible test

        fake_now = dt.datetime(2026, 12, 10, 15, 0, 0, tzinfo=dt.timezone.utc)

        class _FakeDT(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return fake_now if tz is not None else fake_now.replace(tzinfo=None)

        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            with mock.patch("broker_sync.dt.datetime", _FakeDT):
                res = adapter.sync_recent(self.db, lookback_days=20)

        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "partial_synced")
        self.assertTrue(res["partial_history"])
        self.assertGreaterEqual(res["sync_stats"]["skipped_incomplete_days"], 1)
        self.assertTrue(any("tx_irreducible_cap" in c for c in res["partial_reason_codes"]))
        self.assertTrue(any("orders_http_500" in c for c in res["partial_reason_codes"]))
        # Nov 25 half-sliced orphan SELLs MUST NOT be ingested!
        self.assertEqual(self.db.get_day_detail("2026-11-25")["summary"]["total_trades"], 0)
        self.assertEqual(self.db.get_diagnostic_db_health()["quarantined_count"], 0)
        # Dec 7 settled `/transactions` survived `/orders` 500 cleanly (Option B)!
        self.assertAlmostEqual(self.db.get_day_detail("2026-12-07")["summary"]["gross_pnl"], 200.00, places=2)

    def test_november_self_heal_fee_harvest_preserves_finer_fills_and_clears_nov25_orphans(self) -> None:
        tok, cfg = self._make_schwab_files("_heal")
        # 1. Seed Nov 11 as provisional finer-fill TOS CSV (2 partial buys + 2 partial sells, fees=0 provisional)
        #    and annotate the trade so we verify zero exec_id churn / annotation preservation!
        nov11_tos = _build_tos_csv(
            "*****901SCHW",
            "since 11/11/26 through 11/11/26",
            cb_rows=[],
            ath_rows_newest_first=[
                ',11/11/26 09:35:04,STOCK,SELL,-600,TO CLOSE,NVDA,10.2000,,,STOCK,10.2000,LMT',
                ',11/11/26 09:35:00,STOCK,SELL,-400,TO CLOSE,NVDA,10.1000,,,STOCK,10.1000,LMT',
                ',11/11/26 09:31:02,STOCK,BUY,+600,TO OPEN,NVDA,10.0000,,,STOCK,10.0000,LMT',
                ',11/11/26 09:31:00,STOCK,BUY,+400,TO OPEN,NVDA,10.0000,,,STOCK,10.0000,LMT',
            ],
        ).encode("utf-8")
        # 2. Seed Nov 24 as partial morning TOS CSV (1 trade at 09:31)
        nov24_tos = _build_tos_csv(
            "*****901SCHW",
            "since 11/24/26 through 11/24/26",
            cb_rows=[
                '11/24/26,09:31:00,TRD,="1",BOT +100 AMZN @50.00,,,-5000.00,10000.00',
                '11/24/26,09:32:00,TRD,="2",SOLD -100 AMZN @51.00,-0.05,,5100.00,10000.00',
            ],
            ath_rows_newest_first=[
                ',11/24/26 09:32:00,STOCK,SELL,-100,TO CLOSE,AMZN,51.00,,,STOCK,51.00,LMT',
                ',11/24/26 09:31:00,STOCK,BUY,+100,TO OPEN,AMZN,50.00,,,STOCK,50.00,LMT',
            ],
        ).encode("utf-8")
        self.db.import_csv_files([("2026-11-11-AccountStatement.csv", nov11_tos), ("2026-11-24-AccountStatement.csv", nov24_tos)])
        d11_before = self.db.get_day_detail("2026-11-11")
        self.assertEqual(d11_before["trades"][0]["fees_status"], "provisional")
        tid_11 = d11_before["trades"][0]["trade_id"]
        self.db.save_trade_annotation(tid_11, notes="Keep this Nov 11 note", tags=["A+"])

        # 3. Seed Nov 25 as half-sliced `schwab_orders` creating 1 closed trade + 1 orphan close in `quarantined_fills`!
        self.db.ingest_executions(
            [
                {
                    "account": "SCHWAB_901",
                    "exec_time_utc": "2026-11-25T16:35:43Z",
                    "exec_time_et": "2026-11-25 11:35:43",
                    "trade_date_et": "2026-11-25",
                    "symbol": "BGLC",
                    "underlying": "BGLC",
                    "asset_type": "EQUITY",
                    "multiplier": Decimal("1"),
                    "side": "BUY",
                    "pos_effect": "TO OPEN",
                    "qty": Decimal("500"),
                    "price": Decimal("1.35"),
                    "commission": Decimal("0"),
                    "fees": Decimal("0"),
                    "fees_status": "provisional",
                    "source": "schwab_orders",
                    "source_key": "sc_ord1|SCHWAB_901|555|1|0",
                    "raw_ref": "schwab_orders:555",
                },
                {
                    "account": "SCHWAB_901",
                    "exec_time_utc": "2026-11-25T16:35:47Z",
                    "exec_time_et": "2026-11-25 11:35:47",
                    "trade_date_et": "2026-11-25",
                    "symbol": "BGLC",
                    "underlying": "BGLC",
                    "asset_type": "EQUITY",
                    "multiplier": Decimal("1"),
                    "side": "SELL",
                    "pos_effect": "TO CLOSE",
                    "qty": Decimal("500"),
                    "price": Decimal("1.27"),
                    "commission": Decimal("0"),
                    "fees": Decimal("0"),
                    "fees_status": "provisional",
                    "source": "schwab_orders",
                    "source_key": "sc_ord1|SCHWAB_901|556|1|0",
                    "raw_ref": "schwab_orders:556",
                },
                {
                    "account": "SCHWAB_901",
                    "exec_time_utc": "2026-11-25T16:41:02Z",
                    "exec_time_et": "2026-11-25 11:41:02",
                    "trade_date_et": "2026-11-25",
                    "symbol": "BGLC",
                    "underlying": "BGLC",
                    "asset_type": "EQUITY",
                    "multiplier": Decimal("1"),
                    "side": "SELL",
                    "pos_effect": "TO CLOSE",
                    "qty": Decimal("500"),
                    "price": Decimal("1.18"),
                    "commission": Decimal("0"),
                    "fees": Decimal("0"),
                    "fees_status": "provisional",
                    "source": "schwab_orders",
                    "source_key": "sc_ord1|SCHWAB_901|557|1|0",
                    "raw_ref": "schwab_orders:557",
                },
            ],
            source_label="schwab_api",
        )
        self.assertEqual(self.db.get_diagnostic_db_health()["quarantined_count"], 1)

        # 4. Run 58d Schwab self-heal backfill:
        #    - Nov 11: coarser aggregated settled schwab_tx (2 rows vs 4 DB rows) with rounded avg sell price 10.1600
        #      (exact notional match) + $1.25 fees -> Tweak 1 MUST harvest fees onto the 4 finer TOS rows without deleting!
        #    - Nov 24: full day with AMZN + afternoon META trade -> supersedes partial CSV atomically!
        #    - Nov 25: full day with prior 500-sh BGLC buy at 11:20 + all sells -> supersedes & clears orphan quarantine!
        heal_tx = [
            # Nov 11 coarser settled schwab_tx (1000 buy @ 10.0000, 1000 sell @ 10.1600, fee=1.25)
            self._mk_tx(4001, "2026-11-11T14:31:02+0000", "NVDA", 1000, 10.0000, 0.00),
            self._mk_tx(4002, "2026-11-11T14:35:04+0000", "NVDA", -1000, 10.1600, 1.25),
            # Nov 24 full day
            self._mk_tx(4011, "2026-11-24T14:31:00+0000", "AMZN", 100, 50.00, 0.00),
            self._mk_tx(4012, "2026-11-24T14:32:00+0000", "AMZN", -100, 51.00, 0.05),
            self._mk_tx(4013, "2026-11-24T16:10:00+0000", "META", 100, 40.00, 0.00),
            self._mk_tx(4014, "2026-11-24T16:15:00+0000", "META", -100, 42.00, 0.10),
            # Nov 25 full day (includes earlier 500-sh buy that was previously truncated!)
            self._mk_tx(4021, "2026-11-25T16:20:00+0000", "BGLC", 500, 1.30, 0.00),
            self._mk_tx(4022, "2026-11-25T16:35:43+0000", "BGLC", 500, 1.35, 0.00),
            self._mk_tx(4023, "2026-11-25T16:35:47+0000", "BGLC", -500, 1.27, 0.05),
            self._mk_tx(4024, "2026-11-25T16:41:02+0000", "BGLC", -500, 1.18, 0.05),
        ]

        def _mock_heal(url: str, _tok: str):
            if "/accounts/accountNumbers" in url:
                return 200, [{"accountNumber": "88888901", "hashValue": "H901"}]
            if "/transactions?" in url:
                return 200, heal_tx
            if "/orders?" in url:
                return 200, []
            return 404, None

        adapter = SchwabSyncAdapter(str(tok), str(cfg), _mock_heal, lambda: False, sleep_fn=lambda _s: None)
        fake_now = dt.datetime(2026, 12, 10, 15, 0, 0, tzinfo=dt.timezone.utc)

        class _FakeDT(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return fake_now if tz is not None else fake_now.replace(tzinfo=None)

        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            with mock.patch("broker_sync.dt.datetime", _FakeDT):
                res = adapter.sync_recent(self.db, lookback_days=58)

        self.assertTrue(res["ok"])
        # Nov 11: preserved all 4 finer TOS executions, upgraded to `final` with $1.25 fees, note intact!
        d11_after = self.db.get_day_detail("2026-11-11")
        self.assertEqual(len(d11_after["trades"][0]["executions"]), 4)
        self.assertEqual(d11_after["trades"][0]["fees_status"], "final")
        self.assertAlmostEqual(d11_after["trades"][0]["gross_pnl"], 160.00, places=2)
        self.assertAlmostEqual(d11_after["trades"][0]["fees"], 1.25, places=2)
        self.assertAlmostEqual(d11_after["trades"][0]["net_pnl"], 158.75, places=2)
        self.assertEqual(d11_after["trades"][0]["notes"], "Keep this Nov 11 note")
        # Nov 24: both morning AMZN and afternoon META present!
        d24_after = self.db.get_day_detail("2026-11-24")
        self.assertEqual(d24_after["summary"]["total_trades"], 2)
        self.assertAlmostEqual(d24_after["summary"]["gross_pnl"], 300.00, places=2)
        # Nov 25: full 1000-sh BGLC trade reconstructed and stale orphan quarantine cleared!
        d25_after = self.db.get_day_detail("2026-11-25")
        self.assertEqual(d25_after["summary"]["total_trades"], 1)
        self.assertEqual(d25_after["trades"][0]["total_shares"], 1000.0)
        self.assertEqual(self.db.get_diagnostic_db_health()["quarantined_count"], 0)

    def test_webull_7d_newest_first_staging_gate_cursor_anomaly_and_bundle_allowlist(self) -> None:
        cfg_file = self.tmp_path / "wb_gate_cfg.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "brokers": {
                        "WEBULL": {
                            "app_key": "us.wbtest99",
                            "app_secret": "wbsecret99",
                            "selected_account_id": "WB_GATE_1",
                            "cached_accounts": [{"id": "WB_GATE_1", "label": "Webull CASH (...9911)"}],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        # Simulate 30d backfill with 7d newest-first windows:
        #  - Window 1 (newest week, 2026-12-04..2026-12-10): 2 pages clean -> COMMITTED!
        #  - Window 2 (2026-11-27..2026-12-03): page 1 returns an order + has_next=True with repeated cursor -> DISCARDED!
        #  - Also an order dated 2026-12-03 (inside Window 2's [ws-1..we] boundary) returned in Window 1 -> WITHHELD!
        seen_wins: list[tuple[str, str]] = []

        def _ord(oid: str, sym: str, side: str, ts: str, prc: str) -> dict:
            return {
                "order_id": oid,
                "client_order_id": oid,
                "symbol": sym,
                "instrument_type": "EQUITY",
                "side": side,
                "status": "FILLED",
                "filled_qty": "10",
                "filled_price": prc,
                "filled_time": ts,
                "fee": "0.00",
            }

        def _fake_wb(uri: str, params: dict, _hdrs: dict):
            w_pair = (params.get("start_date"), params.get("end_date"))
            if not params.get("last_client_order_id"):
                seen_wins.append(w_pair)
            if w_pair == seen_wins[0]:
                if not params.get("last_client_order_id"):
                    return 200, {
                        "has_next": True,
                        "last_client_order_id": "CUR_P1",
                        "data": [
                            _ord("WB_OK_1", "AAPL", "BUY", "2026-12-08T15:00:00Z", "200.00"),
                            _ord("WB_OK_2", "AAPL", "SELL", "2026-12-08T15:05:00Z", "205.00"),
                            # Boundary day fill on 2026-12-03 (overlaps failed Window 2!)
                            _ord("WB_BND_1", "MSFT", "BUY", "2026-12-03T18:00:00Z", "400.00"),
                        ],
                    }
                return 200, {"has_next": False, "data": []}
            if len(seen_wins) == 2:
                # Page 1 returns cursor LOOP_C, Page 2 repeats LOOP_C -> cursor_loop must discard entire Window 2!
                if not params.get("last_client_order_id"):
                    return 200, {
                        "has_next": True,
                        "last_client_order_id": "LOOP_C",
                        "data": [_ord("WB_HALF_1", "TSLA", "SELL", "2026-11-30T15:00:00Z", "300.00")],
                    }
                return 200, {
                    "has_next": True,
                    "last_client_order_id": "LOOP_C",
                    "data": [_ord("WB_HALF_2", "TSLA", "SELL", "2026-11-30T15:01:00Z", "301.00")],
                }
            return 200, {"has_next": False, "data": []}

        ad = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=_fake_wb,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        fake_now = dt.datetime(2026, 12, 10, 15, 0, 0, tzinfo=dt.timezone.utc)

        class _FakeDT(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return fake_now if tz is not None else fake_now.replace(tzinfo=None)

        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            with mock.patch("broker_sync.dt.datetime", _FakeDT):
                res = ad.sync_recent(self.db, lookback_days=30)

        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "partial_synced")
        self.assertTrue(res["partial_history"])
        self.assertEqual(res["sync_stats"]["skipped_incomplete_windows"], 1)
        self.assertEqual(res["sync_stats"]["skipped_incomplete_days"], 1)
        self.assertTrue(any("cursor_loop" in c for c in res["partial_reason_codes"]))
        # Newest-first Window 1 clean day (2026-12-08) persisted; Window 2 half-paginated TSLA & boundary MSFT withheld!
        self.assertEqual(self.db.get_day_detail("2026-12-08")["summary"]["total_trades"], 1)
        self.assertEqual(self.db.get_day_detail("2026-11-30")["summary"]["total_trades"], 0)
        self.assertEqual(self.db.get_day_detail("2026-12-03")["summary"]["total_trades"], 0)
        self.assertEqual(self.db.get_diagnostic_db_health()["quarantined_count"], 0)

        # Verify Support Bundle sanitizer allowlists all new Schwab/Webull sync_stats keys with 0 redactions
        from journal_server import _sanitize_support_bundle_event

        raw_evt = {
            "ts_utc": "2026-12-10T15:00:00Z",
            "level": "INFO",
            "category": "broker_sync",
            "event": "sync_completed",
            "detail": {
                "broker": "schwab",
                "status": "partial_synced",
                "sync_stats": {
                    "chunks_fetched": 12,
                    "cap_splits": 2,
                    "oversize_splits": 1,
                    "max_raw_tx_rows": 2950,
                    "max_raw_order_rows": 420,
                    "out_of_window_rows": 0,
                    "skipped_incomplete_days": 1,
                    "skipped_incomplete_windows": 1,
                    "partial_history": True,
                },
            },
        }
        clean_evt, red_cnt = _sanitize_support_bundle_event(raw_evt, {}, [])
        self.assertEqual(red_cnt, 0)
        self.assertEqual(clean_evt["detail"]["sync_stats"]["chunks_fetched"], 12)
        self.assertEqual(clean_evt["detail"]["sync_stats"]["cap_splits"], 2)
        self.assertEqual(clean_evt["detail"]["sync_stats"]["oversize_splits"], 1)
        self.assertEqual(clean_evt["detail"]["sync_stats"]["skipped_incomplete_windows"], 1)

    def test_webull_enforcer_page_budget_and_v3_missing_cursor_discard_incomplete_window(self) -> None:
        cfg_file = self.tmp_path / "wb_budget_cfg.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "brokers": {
                        "WEBULL": {
                            "app_key": "us.wbbudget1",
                            "app_secret": "wbbudgetsec",
                            "selected_account_id": "WB_BUD_1",
                            "cached_accounts": [{"id": "WB_BUD_1", "label": "Webull CASH (...7777)"}],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        def _ord(oid: str, sym: str, side: str, ts: str, prc: str) -> dict:
            return {
                "order_id": oid,
                "client_order_id": oid,
                "symbol": sym,
                "instrument_type": "EQUITY",
                "side": side,
                "status": "FILLED",
                "filled_qty": "10",
                "filled_price": prc,
                "filled_time": ts,
                "fee": "0.00",
            }

        # 1. Enforcer open with tiny test budget=2:
        #    Window 1 (newest 7d) finishes in 1 page -> COMMITTED.
        #    Window 2 (older 7d) uses page 2 with has_next=True -> hits budget before page 3 -> DISCARDED!
        win_calls: list[tuple[str, str]] = []

        def _fake_budget(uri: str, params: dict, _hdrs: dict):
            wp = (params.get("start_date"), params.get("end_date"))
            win_calls.append(wp)
            if len(win_calls) == 1:
                return 200, {
                    "has_next": False,
                    "data": [
                        _ord("WB_B1", "NVDA", "BUY", "2026-12-09T15:00:00Z", "100.00"),
                        _ord("WB_B2", "NVDA", "SELL", "2026-12-09T15:05:00Z", "105.00"),
                    ],
                }
            return 200, {
                "has_next": True,
                "last_client_order_id": f"C_{len(win_calls)}",
                "data": [_ord(f"WB_DROP_{len(win_calls)}", "AMD", "SELL", "2026-11-29T15:00:00Z", "150.00")],
            }

        ad_b = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=_fake_budget,
            enforcer_running_fn=lambda: True,
            sleep_fn=lambda _s: None,
        )
        ad_b.MAX_TOTAL_PAGES_ENFORCER = 2
        fake_now = dt.datetime(2026, 12, 10, 15, 0, 0, tzinfo=dt.timezone.utc)

        class _FakeDT(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return fake_now if tz is not None else fake_now.replace(tzinfo=None)

        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            with mock.patch("broker_sync.dt.datetime", _FakeDT):
                res_b = ad_b.sync_recent(self.db, lookback_days=21)

        self.assertTrue(res_b["ok"])
        self.assertEqual(res_b["status"], "partial_synced")
        self.assertEqual(res_b["sync_stats"]["pages_fetched"], 2)
        self.assertGreaterEqual(res_b["sync_stats"]["skipped_incomplete_windows"], 1)
        self.assertTrue(any("page_cap" in c for c in res_b["partial_reason_codes"]))
        # Newer week NVDA committed, older capped week AMD discarded!
        self.assertEqual(self.db.get_day_detail("2026-12-09")["summary"]["total_trades"], 1)
        self.assertEqual(self.db.get_day_detail("2026-11-29")["summary"]["total_trades"], 0)
        self.assertEqual(self.db.get_diagnostic_db_health()["quarantined_count"], 0)

        # 2. v3 fallback with has_next=True and empty pagination_key -> MUST mark missing_cursor & discard!
        def _fake_v3_missing(uri: str, params: dict, _hdrs: dict):
            if _hdrs.get("x-version") == "v2":
                return 404, {"message": "use v3"}
            return 200, {
                "has_next": True,
                "pagination_key": "",
                "data": [_ord("WB_V3_DROP", "SPY", "SELL", "2026-12-08T15:00:00Z", "500.00")],
            }

        ad_v3 = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=_fake_v3_missing,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            with mock.patch("broker_sync.dt.datetime", _FakeDT):
                res_v3 = ad_v3.sync_recent(self.db, lookback_days=7)

        self.assertTrue(res_v3["ok"])
        self.assertEqual(res_v3["status"], "partial_synced")
        self.assertEqual(res_v3["sync_stats"]["api_version"], "v3")
        self.assertEqual(res_v3["sync_stats"]["orders_fetched"], 0)
        self.assertEqual(res_v3["sync_stats"]["skipped_incomplete_windows"], 1)
        self.assertTrue(any("missing_cursor" in c for c in res_v3["partial_reason_codes"]))
        self.assertEqual(self.db.get_day_detail("2026-12-08")["summary"]["total_trades"], 0)

    def test_cold_audit_chunk_budget_hard_cap_multi_acct_429_total_tx_fail_and_warning_codes(self) -> None:
        from journal_db import classify_import_warning_code

        tok, cfg = self._make_schwab_files("_aud")
        fake_now = dt.datetime(2026, 12, 10, 15, 0, 0, tzinfo=dt.timezone.utc)

        class _FakeDT(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return fake_now if tz is not None else fake_now.replace(tzinfo=None)

        # 1. HIGH #1: Enforcer-live 58d sync with learned_tx_span=1 MUST NEVER exceed MAX_CHUNKS_ENFORCER!
        tx_hits = [0]

        def _mock_budget(url: str, _tok: str):
            if "/accounts/accountNumbers" in url:
                return 200, [{"accountNumber": "88888901", "hashValue": "H901"}]
            if "/transactions?" in url:
                tx_hits[0] += 1
                return 200, []
            if "/orders?" in url:
                return 200, []
            return 404, None

        ad_cap = SchwabSyncAdapter(str(tok), str(cfg), _mock_budget, lambda: True, sleep_fn=lambda _s: None)
        ad_cap.MAX_CHUNKS_ENFORCER = 4
        ad_cap._learned_tx_span_days["SCHWAB_901"] = 1
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            with mock.patch("broker_sync.dt.datetime", _FakeDT):
                res_cap = ad_cap.sync_recent(self.db, lookback_days=20)
        self.assertEqual(tx_hits[0], 4, "Must strictly enforce MAX_CHUNKS_ENFORCER at loop top")
        self.assertTrue(any("tx_chunk_budget" in c for c in res_cap["partial_reason_codes"]))

        # 2. HIGH #2: Multi-account HTTP 429 on Account 1 MUST stop immediately without calling Account 2!
        seen_hashes: list[str] = []

        def _mock_429_multi(url: str, _tok: str):
            if "/accounts/accountNumbers" in url:
                return 200, [
                    {"accountNumber": "88888901", "hashValue": "H901"},
                    {"accountNumber": "88888902", "hashValue": "H902"},
                ]
            if "/H901/" in url:
                seen_hashes.append("H901")
                return 429, {"error": "rate limit"}
            if "/H902/" in url:
                seen_hashes.append("H902")
                return 200, []
            return 404, None

        ad_429 = SchwabSyncAdapter(str(tok), str(cfg), _mock_429_multi, lambda: True, sleep_fn=lambda _s: None)
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            with mock.patch("broker_sync.dt.datetime", _FakeDT):
                res_429 = ad_429.sync_recent(self.db, lookback_days=7)
        self.assertFalse(res_429["ok"])
        self.assertEqual(res_429["status"], "rate_limited")
        self.assertNotIn("H902", seen_hashes)
        self.assertTrue(any("acct_2:rate_limited_skipped" in c for c in res_429["partial_reason_codes"]))

        # 3. MEDIUM #3: Total `/transactions` HTTP 500 with `/orders` 200 (all requested days withheld) -> ok=False!
        def _mock_tx500_ord200(url: str, _tok: str):
            if "/accounts/accountNumbers" in url:
                return 200, [{"accountNumber": "88888901", "hashValue": "H901"}]
            if "/transactions?" in url:
                return 500, {"error": "server err"}
            if "/orders?" in url:
                return 200, []
            return 404, None

        ad_m3 = SchwabSyncAdapter(str(tok), str(cfg), _mock_tx500_ord200, lambda: False, sleep_fn=lambda _s: None)
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            with mock.patch("broker_sync.dt.datetime", _FakeDT):
                res_m3 = ad_m3.sync_recent(self.db, lookback_days=7)
        self.assertFalse(res_m3["ok"])
        self.assertEqual(res_m3["status"], "sync_failed")
        self.assertEqual(res_m3["sync_stats"]["accounts_succeeded"], 0)

        # 4. LOW #5: Warning classifier prioritizes broker_cap_truncation over incomplete_day_skipped!
        self.assertEqual(
            classify_import_warning_code(
                "Schwab transactions hit 40-chunk safety budget; withheld incomplete day(s)."
            ),
            "broker_cap_truncation",
        )
        self.assertEqual(
            classify_import_warning_code(
                "Schwab sync withheld 2 incomplete day(s) (2026-11-25) to prevent partial-day position splits."
            ),
            "incomplete_day_skipped",
        )


class TestWebullCrossSourceHealIntradayWindow0AndBundleEnums(SandboxedJournalTestCase):
    def _make_wb_cfg(self, suffix: str = "") -> tuple[pathlib.Path, str, str]:
        cfg_file = self.tmp_path / f"wb_heal_cfg{suffix}.json"
        raw_id = f"WB_RAW_ACCT_{suffix or '01'}"
        canon_acct = canonicalize_webull_account(raw_id)
        cfg_file.write_text(
            json.dumps(
                {
                    "brokers": {
                        "WEBULL": {
                            "app_key": "us.wbtestkey1",
                            "app_secret": "wbtestsecret1",
                            "selected_account_id": raw_id,
                            "cached_accounts": [{"id": raw_id, "label": "Webull Margin (...0101)"}],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        return cfg_file, raw_id, canon_acct

    def test_webull_two_tier_subpenny_truncation_bracket_fallback_and_same_second_scalps(self) -> None:
        from journal_db import _webull_prices_match_placed_tier

        # Directional sub-penny checks: half-up, midpoint, truncation pass; distinct whole-cents fail;
        # reversed direction (API finer than CSV) fails unless within 4-dp ULP.
        self.assertTrue(_webull_prices_match_placed_tier("12.3466666667", "12.35", True, False))
        self.assertTrue(_webull_prices_match_placed_tier("12.345", "12.35", True, False))
        self.assertTrue(_webull_prices_match_placed_tier("4.5099", "4.50", True, False))
        self.assertTrue(_webull_prices_match_placed_tier("12.004", "12", True, False))
        self.assertFalse(_webull_prices_match_placed_tier("5.01", "5.02", True, False))
        self.assertFalse(_webull_prices_match_placed_tier("5.00", "5.01", True, False))
        self.assertFalse(_webull_prices_match_placed_tier("5.01", "5.015", True, False))
        self.assertFalse(_webull_prices_match_placed_tier("12.3466", "12.35", True, True))

        cfg_file, _, canon_wb = self._make_wb_cfg("tier2")

        # 1. Pre-import CSV with:
        #    - Half-up sub-penny buy (12.3466666667) & truncated sub-penny sell (4.5099 -> API 4.50)
        #    - Two distinct whole-cent fills 1s apart ($5.01 and $5.02)
        #    - Two identical same-second double fills (100 @ 9.1055000000)
        #    - OTO/bracket child fill whose CSV Placed Time differs from API parent place_time by 120s
        csv_bytes = _build_webull_csv(
            [
                "Alpha,ALPH,Buy,Filled,100,100,12.35,12.3466666667,DAY,12/08/2026 09:31:00 EST,12/08/2026 09:31:01 EST",
                "Alpha,ALPH,Sell,Filled,100,100,4.51,4.5099000000,DAY,12/08/2026 09:35:00 EST,12/08/2026 09:35:01 EST",
                "Scalp,SCLP,Buy,Filled,50,50,5.01,5.01,DAY,12/08/2026 10:00:00 EST,12/08/2026 10:00:01 EST",
                "Double,DBL,Buy,Filled,100,100,9.11,9.1055000000,DAY,12/08/2026 10:10:00 EST,12/08/2026 10:10:01 EST",
                "Double,DBL,Buy,Filled,100,100,9.11,9.1055000000,DAY,12/08/2026 10:10:00 EST,12/08/2026 10:10:01 EST",
                "Bracket,BRKT,Sell,Filled,25,25,20.00,20.00,DAY,12/08/2026 10:22:00 EST,12/08/2026 10:22:02 EST",
            ]
        )
        imp = self.db.import_csv_files([("wb_subp.csv", csv_bytes)], webull_account=canon_wb)
        self.assertEqual(imp["new_fills"], 6)

        # 2. Webull API sync arrives with:
        #    - ALPH buy rounded 2-dp "12.35" + ALPH sell truncated 2-dp "4.50" + SEC fee 0.02
        #    - SCLP distinct buy "$5.02" 1s later -> MUST NOT merge with "$5.01"!
        #    - DBL two identical same-second fills rounded 2-dp "9.11" -> MUST match 1-to-1 (2 stays 2)!
        #    - BRKT OTO child inheriting parent place_time (2m earlier) -> MUST still match in Tier 1 (e_diff <= 60s)!
        #    - Today (2026-12-10) API-first fill with provisional fee $0.03 and 2-dp price "8.25"
        v2_orders = [
            {
                "combo_type": "NORMAL",
                "orders": [
                    {
                        "order_id": "API_ALPH_B",
                        "symbol": "ALPH",
                        "instrument_type": "EQUITY",
                        "side": "BUY",
                        "status": "FILLED",
                        "filled_quantity": "100",
                        "filled_price": "12.35",
                        "commission": {},
                        "fees": [],
                        "place_time_at": "2026-12-08T14:31:00.100Z",
                        "filled_time_at": "2026-12-08T14:31:01.200Z",
                    }
                ],
            },
            {
                "combo_type": "NORMAL",
                "orders": [
                    {
                        "order_id": "API_ALPH_S",
                        "symbol": "ALPH",
                        "instrument_type": "EQUITY",
                        "side": "SELL",
                        "status": "FILLED",
                        "filled_quantity": "100",
                        "filled_price": "4.50",
                        "commission": {},
                        "fees": [{"type": "SEC_FEE", "actual_value": "0.02", "receivable_value": "0.02"}],
                        "place_time_at": "2026-12-08T14:35:00.400Z",
                        "filled_time_at": "2026-12-08T14:35:01.500Z",
                    }
                ],
            },
            {
                "combo_type": "NORMAL",
                "orders": [
                    {
                        "order_id": "API_SCLP_502",
                        "symbol": "SCLP",
                        "instrument_type": "EQUITY",
                        "side": "BUY",
                        "status": "FILLED",
                        "filled_quantity": "50",
                        "filled_price": "5.02",
                        "commission": {},
                        "fees": [],
                        "place_time_at": "2026-12-08T15:00:00.500Z",
                        "filled_time_at": "2026-12-08T15:00:01.500Z",
                    }
                ],
            },
            {
                "combo_type": "NORMAL",
                "orders": [
                    {
                        "order_id": "API_DBL_1",
                        "symbol": "DBL",
                        "instrument_type": "EQUITY",
                        "side": "BUY",
                        "status": "FILLED",
                        "filled_quantity": "100",
                        "filled_price": "9.11",
                        "commission": {},
                        "fees": [],
                        "place_time_at": "2026-12-08T15:10:00.000Z",
                        "filled_time_at": "2026-12-08T15:10:01.000Z",
                    }
                ],
            },
            {
                "combo_type": "NORMAL",
                "orders": [
                    {
                        "order_id": "API_DBL_2",
                        "symbol": "DBL",
                        "instrument_type": "EQUITY",
                        "side": "BUY",
                        "status": "FILLED",
                        "filled_quantity": "100",
                        "filled_price": "9.11",
                        "commission": {},
                        "fees": [],
                        "place_time_at": "2026-12-08T15:10:00.000Z",
                        "filled_time_at": "2026-12-08T15:10:01.000Z",
                    }
                ],
            },
            {
                "combo_type": "OTO",
                "place_time_at": "2026-12-08T15:20:00.000Z",
                "orders": [
                    {
                        "order_id": "API_BRKT_CHILD",
                        "symbol": "BRKT",
                        "instrument_type": "EQUITY",
                        "side": "SELL",
                        "status": "FILLED",
                        "filled_quantity": "25",
                        "filled_price": "20.00",
                        "commission": {},
                        "fees": [{"type": "SEC_FEE", "actual_value": "0.01", "receivable_value": "0.01"}],
                        "filled_time_at": "2026-12-08T15:22:02.000Z",
                    }
                ],
            },
            {
                "combo_type": "NORMAL",
                "orders": [
                    {
                        "order_id": "API_TODAY_FIRST",
                        "symbol": "TDAY",
                        "instrument_type": "EQUITY",
                        "side": "SELL",
                        "status": "FILLED",
                        "filled_quantity": "100",
                        "filled_price": "8.25",
                        "commission": {},
                        "fees": [{"type": "SEC_FEE", "actual_value": "0.03", "receivable_value": "0.03"}],
                        "place_time_at": "2026-12-10T14:40:00.000Z",
                        "filled_time_at": "2026-12-10T14:40:01.000Z",
                    }
                ],
            },
        ]

        ad = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=lambda _u, _p, _h: (200, v2_orders),
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        fake_now = dt.datetime(2026, 12, 10, 15, 30, 0, tzinfo=dt.timezone.utc)

        class _FakeDT(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return fake_now if tz is not None else fake_now.replace(tzinfo=None)

        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            with mock.patch("broker_sync.dt.datetime", _FakeDT):
                s_res = ad.sync_recent(self.db, lookback_days=7)

        self.assertTrue(s_res["ok"])
        # Only SCLP $5.02 + TDAY are genuinely new (2 new_fills); ALPH B/S, DBL x2, BRKT child all matched!
        self.assertEqual(s_res["new_fills"], 2)
        self.assertEqual(s_res["upgraded_fills"], 5)

        conn = self.db._connect()
        try:
            alph_rows = conn.execute(
                "SELECT side, price, fees, fees_status FROM executions WHERE symbol = 'ALPH' ORDER BY side"
            ).fetchall()
            self.assertEqual(len(alph_rows), 2)
            self.assertEqual(alph_rows[0]["price"], "12.3466666667")
            self.assertEqual(alph_rows[1]["price"], "4.5099")
            self.assertEqual(alph_rows[1]["fees"], "0.02")
            self.assertEqual(alph_rows[1]["fees_status"], "final")

            dbl_cnt = conn.execute("SELECT COUNT(*) AS c FROM executions WHERE symbol = 'DBL'").fetchone()["c"]
            self.assertEqual(dbl_cnt, 2)
            sclp_cnt = conn.execute("SELECT COUNT(*) AS c FROM executions WHERE symbol = 'SCLP'").fetchone()["c"]
            self.assertEqual(sclp_cnt, 2)
            brkt_cnt = conn.execute("SELECT COUNT(*) AS c FROM executions WHERE symbol = 'BRKT'").fetchone()["c"]
            self.assertEqual(brkt_cnt, 1)
        finally:
            conn.close()

        # 3. Reverse direction: CSV arrives AFTER today's provisional API-first TDAY fill -> upgrades 8.25 -> 8.2466666667
        #    while preserving API's provisional fee $0.03 and fees_status='provisional'!
        csv_today = _build_webull_csv(
            [
                "TodayCo,TDAY,Sell,Filled,100,100,8.25,8.2466666667,DAY,12/10/2026 09:40:00 EST,12/10/2026 09:40:01 EST",
            ]
        )
        imp2 = self.db.import_csv_files([("wb_today.csv", csv_today)], webull_account=canon_wb)
        self.assertEqual(imp2["new_fills"], 0)
        self.assertEqual(imp2["price_upgraded_fills"], 1)
        conn2 = self.db._connect()
        try:
            td = conn2.execute("SELECT price, fees, fees_status FROM executions WHERE symbol = 'TDAY'").fetchone()
            self.assertEqual(td["price"], "8.2466666667")
            self.assertEqual(td["fees"], "0.03")
            self.assertEqual(td["fees_status"], "provisional")
        finally:
            conn2.close()

    def test_webull_startup_self_heal_repairs_corrupted_db_preserves_notes_provisional_fees_and_skips_clean_backup(self) -> None:
        canon_wb = canonicalize_webull_account("WB_TMAC_CORRUPT")

        # Directly seed a corrupted pre-v2.5.3 DB with unmerged CSV-only + API-only duplicate rows:
        #   - NVDA (Nov 18): both entry & exit duplicated (10-dp CSV vs 2-dp API) -> doubled PnL ($400 instead of $200)
        #   - AMD  (Nov 19): entry duplicated, exit single -> phantom OPEN trade!
        #   - META (Nov 20): entry single, exit duplicated with API pos_effect='TO CLOSE' -> orphan_close_without_prior_open!
        #   - TSLA (Dec 10): same-day API-first row (fees_status='provisional', fees='0.04') + unmerged CSV 10-dp twin
        conn = self.db._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            seed_rows = [
                # (exec_id, seq, sym, side, pos_eff, qty, price, comm, fees, f_status, src, utc, et, d_et, raw_ref, sk)
                ("e_nvda_b_csv", 1, "NVDA", "BUY", None, "100", "100.0040", None, None, "provisional", "webull_csv", "2026-11-18T14:31:01Z", "2026-11-18 09:31:01", "2026-11-18", "wb.csv:L2|placed=2026-11-18T14:31:00Z", "wb_csv1|1"),
                ("e_nvda_s_csv", 2, "NVDA", "SELL", None, "100", "102.0040", None, None, "provisional", "webull_csv", "2026-11-18T14:35:01Z", "2026-11-18 09:35:01", "2026-11-18", "wb.csv:L3|placed=2026-11-18T14:35:00Z", "wb_csv1|2"),
                ("e_amd_b_csv", 3, "AMD", "BUY", None, "100", "150.1266666667", None, None, "provisional", "webull_csv", "2026-11-19T14:31:01Z", "2026-11-19 09:31:01", "2026-11-19", "wb.csv:L4|placed=2026-11-19T14:31:00Z", "wb_csv1|3"),
                ("e_amd_s_csv", 4, "AMD", "SELL", None, "100", "151.00", "0", "0.02", "final", "webull_csv", "2026-11-19T14:40:01Z", "2026-11-19 09:40:01", "2026-11-19", "wb.csv:L5|placed=2026-11-19T14:40:00Z", "wb_csv1|4"),
                ("e_meta_b_csv", 5, "META", "BUY", None, "10", "500.00", "0", "0", "final", "webull_csv", "2026-11-20T14:31:01Z", "2026-11-20 09:31:01", "2026-11-20", "wb.csv:L6|placed=2026-11-20T14:31:00Z", "wb_csv1|5"),
                ("e_meta_s_csv", 6, "META", "SELL", None, "10", "505.0099", None, None, "provisional", "webull_csv", "2026-11-20T14:45:01Z", "2026-11-20 09:45:01", "2026-11-20", "wb.csv:L7|placed=2026-11-20T14:45:00Z", "wb_csv1|6"),
                # Duplicate API rows that previously failed min_scale=4:
                ("e_nvda_b_api", 7, "NVDA", "BUY", "TO OPEN", "100", "100.00", "0", "0", "final", "webull_api", "2026-11-18T14:31:01Z", "2026-11-18 09:31:01", "2026-11-18", "webull_api:...1|placed=2026-11-18T14:31:00Z", "wb_api1|1"),
                ("e_nvda_s_api", 8, "NVDA", "SELL", "TO CLOSE", "100", "102.00", "0", "0.05", "final", "webull_api", "2026-11-18T14:35:01Z", "2026-11-18 09:35:01", "2026-11-18", "webull_api:...2|placed=2026-11-18T14:35:00Z", "wb_api1|2"),
                ("e_amd_b_api", 9, "AMD", "BUY", "TO OPEN", "100", "150.13", "0", "0", "final", "webull_api", "2026-11-19T14:31:01Z", "2026-11-19 09:31:01", "2026-11-19", "webull_api:...3|placed=2026-11-19T14:31:00Z", "wb_api1|3"),
                ("e_meta_s_api", 10, "META", "SELL", "TO CLOSE", "10", "505.00", "0", "0.03", "final", "webull_api", "2026-11-20T14:45:01Z", "2026-11-20 09:45:01", "2026-11-20", "webull_api:...4|placed=2026-11-20T14:45:00Z", "wb_api1|4"),
                # Same-day API-first provisional twin + CSV 10-dp twin
                ("e_tsla_b_api", 11, "TSLA", "BUY", "TO OPEN", "20", "300.00", "0", "0.04", "provisional", "webull_api", "2026-12-10T14:31:01Z", "2026-12-10 09:31:01", "2026-12-10", "webull_api:...5|placed=2026-12-10T14:31:00Z", "wb_api1|5"),
                ("e_tsla_b_csv", 12, "TSLA", "BUY", None, "20", "300.0045", None, None, "provisional", "webull_csv", "2026-12-10T14:31:01Z", "2026-12-10 09:31:01", "2026-12-10", "wb.csv:L8|placed=2026-12-10T14:31:00Z", "wb_csv1|8"),
                ("e_tsla_s_csv", 13, "TSLA", "SELL", None, "20", "302.00", None, None, "provisional", "webull_csv", "2026-12-10T14:40:01Z", "2026-12-10 09:40:01", "2026-12-10", "wb.csv:L9|placed=2026-12-10T14:40:00Z", "wb_csv1|9"),
            ]
            for eid, seq, sym, side, pe, qty, prc, cm, fe, fs, src, utc, et, det, rref, sk in seed_rows:
                conn.execute(
                    """
                    INSERT INTO executions (
                        exec_id, account, exec_time_utc, exec_time_et, trade_date_et,
                        source_seq, symbol, underlying, asset_type, multiplier,
                        side, pos_effect, qty, price, commission, fees, fees_status,
                        source, raw_ref
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'EQUITY', '1', ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (eid, canon_wb, utc, et, det, seq, sym, sym, side, pe, qty, prc, cm, fe, fs, src, rref),
                )
                conn.execute(
                    "INSERT INTO exec_aliases (source, source_key, exec_id, created_at_utc) VALUES (?, ?, ?, ?)",
                    (src, sk, eid, "2026-12-10T15:00:00Z"),
                )
            # Also add paired API aliases for the two already-clean rows (AMD sell, META buy)
            conn.execute(
                "INSERT INTO exec_aliases (source, source_key, exec_id, created_at_utc) VALUES ('webull_api', 'wb_api1|amd_s', 'e_amd_s_csv', '2026-12-10T15:00:00Z')"
            )
            conn.execute(
                "INSERT INTO exec_aliases (source, source_key, exec_id, created_at_utc) VALUES ('webull_api', 'wb_api1|meta_b', 'e_meta_b_csv', '2026-12-10T15:00:00Z')"
            )
            conn.execute("COMMIT;")
        finally:
            conn.close()

        pre_rb = self.db.rebuild_trades()
        self.assertGreaterEqual(pre_rb["orphan_closes"], 1)  # META TO CLOSE orphan!
        self.assertGreaterEqual(pre_rb["open_trades"], 1)    # AMD phantom OPEN!

        # Save user trade note on doubled NVDA trade BEFORE startup self-heal
        d18_pre = self.db.get_day_detail("2026-11-18", account=canon_wb)
        nvda_pre_tid = d18_pre["trades"][0]["trade_id"]
        self.assertAlmostEqual(d18_pre["summary"]["day_pnl"], 399.95, places=2)  # Doubled!
        self.db.save_trade_annotation(nvda_pre_tid, notes="Keep this NVDA note", tags=["A+"])

        # Re-open JournalDB -> triggers verified-backup startup self-heal automatically!
        healed_db = JournalDB(self.db_path)
        hm = healed_db.last_webull_dedup_heal
        self.assertEqual(hm["healed_duplicates"], 5)
        self.assertEqual(hm["tier0_placed_matches"], 5)
        self.assertEqual(hm["subpenny_price_matches"], 5)
        self.assertTrue(hm["rebuilt"])
        self.assertTrue(hm["backup_path"] and os.path.isfile(hm["backup_path"]))

        # Verify repaired DB state
        dh = healed_db.get_diagnostic_db_health()
        self.assertEqual(dh["quarantined_count"], 0)
        self.assertEqual(dh["open_trades_count"], 0)
        self.assertEqual(dh["closed_trades_count"], 4)
        self.assertEqual(dh["unpaired_webull_api_count"], 0)
        self.assertEqual(dh["paired_webull_cross_source_count"], 7)
        self.assertEqual(dh["healed_webull_twins_total"], 5)

        d18_post = healed_db.get_day_detail("2026-11-18", account=canon_wb)
        self.assertAlmostEqual(d18_post["summary"]["day_pnl"], 199.95, places=2)  # Exact $200.00 - $0.05!
        self.assertEqual(d18_post["trades"][0]["notes"], "Keep this NVDA note")
        self.assertEqual(d18_post["trades"][0]["trade_id"], nvda_pre_tid)  # Tier-1 trade_id preserved!

        # Verify TSLA kept API-first provisional fee WITHOUT freezing to final + upgraded to 10-dp CSV price!
        conn_v = healed_db._connect()
        try:
            tsla_b = conn_v.execute("SELECT price, fees, fees_status FROM executions WHERE exec_id = 'e_tsla_b_api'").fetchone()
            self.assertEqual(tsla_b["price"], "300.0045")
            self.assertEqual(tsla_b["fees"], "0.04")
            self.assertEqual(tsla_b["fees_status"], "provisional")
            dangling = conn_v.execute(
                "SELECT COUNT(*) AS c FROM exec_aliases a LEFT JOIN executions e ON e.exec_id = a.exec_id WHERE e.exec_id IS NULL"
            ).fetchone()["c"]
            self.assertEqual(dangling, 0)
        finally:
            conn_v.close()

        # Re-open a SECOND time -> 0 merges and ZERO new backup files written!
        bak_dir = os.path.dirname(hm["backup_path"])
        baks_before = sorted(os.listdir(bak_dir))
        healed_db2 = JournalDB(self.db_path)
        self.assertEqual(healed_db2.last_webull_dedup_heal["healed_duplicates"], 0)
        self.assertIsNone(healed_db2.last_webull_dedup_heal["backup_path"])
        self.assertEqual(sorted(os.listdir(bak_dir)), baks_before)

    def test_webull_v2_window0_omitted_intraday_floor_stop_padded_seams_and_58d_frontier_resume(self) -> None:
        cfg_file, _, canon_wb = self._make_wb_cfg("win0")
        fake_now = dt.datetime(2026, 12, 10, 15, 53, 0, tzinfo=dt.timezone.utc)

        class _FakeDT(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return fake_now if tz is not None else fake_now.replace(tzinfo=None)

        def _ord(oid: str, sym: str, side: str, ts: str, prc: str) -> dict:
            return {
                "order_id": oid,
                "client_order_id": oid,
                "symbol": sym,
                "instrument_type": "EQUITY",
                "side": side,
                "status": "FILLED",
                "filled_quantity": "10",
                "filled_price": prc,
                "place_time_at": ts,
                "filled_time_at": ts,
                "commission": {},
                "fees": [],
            }

        # 1. Daytime 7d sync omits start_date/end_date on Window 0, ingests today's fills,
        #    and Safeguard #1 stops cleanly on Page 2 when all orders < today - 14d (never calls Page 3!)
        w0_calls: list[dict] = []

        def _mock_w0_floor(_uri: str, params: dict, _hdrs: dict):
            w0_calls.append(dict(params))
            cur = params.get("last_client_order_id")
            if not cur:
                return 200, {
                    "has_next": True,
                    "last_client_order_id": "P1_CUR",
                    "data": [
                        _ord("TD_B", "PLTR", "BUY", "2026-12-10T14:35:00Z", "70.00"),
                        _ord("TD_S", "PLTR", "SELL", "2026-12-10T14:40:00Z", "72.00"),
                    ],
                }
            if cur == "P1_CUR":
                # Entire page older than 2026-12-10 - 14d = 2026-11-26, yet has_next=True!
                return 200, {
                    "has_next": True,
                    "last_client_order_id": "P2_CUR_SHOULD_NOT_CALL",
                    "data": [
                        _ord("OLD_1", "PLTR", "BUY", "2026-11-20T14:35:00Z", "60.00"),
                    ],
                }
            raise AssertionError("Safeguard #1 failed: Page 3 should not be requested after 14d floor stop!")

        ad0 = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=_mock_w0_floor,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            with mock.patch("broker_sync.dt.datetime", _FakeDT):
                r0 = ad0.sync_recent(self.db, lookback_days=7)

        self.assertTrue(r0["ok"])
        self.assertEqual(r0["status"], "synced")
        self.assertEqual(len(w0_calls), 2)
        self.assertNotIn("start_date", w0_calls[0])
        self.assertNotIn("end_date", w0_calls[0])
        self.assertEqual(r0["sync_stats"]["w0_mode"], "omitted_dates")
        self.assertTrue(r0["sync_stats"]["w0_floor_stopped"])
        self.assertTrue(r0["sync_stats"]["w0_includes_today_et"])
        # Today's PLTR trade ingested (+$20), while OLD_1 (2026-11-20) filtered out by min_trade_date_et!
        self.assertAlmostEqual(self.db.get_day_detail("2026-12-10")["summary"]["day_pnl"], 20.00, places=2)
        self.assertEqual(self.db.get_day_detail("2026-11-20")["summary"]["total_trades"], 0)

        # 2. 58d backfill: verify older windows have (end_date - start_date) <= 7d and +2d seam pad,
        #    hit HTTP 429 on 4th request, then verify 2nd 58d sync skips completed settled older windows!
        run1_queries: list[tuple[Optional[str], Optional[str]]] = []

        def _mock_58d_run1(_uri: str, params: dict, _hdrs: dict):
            sd, ed = params.get("start_date"), params.get("end_date")
            run1_queries.append((sd, ed))
            if sd and ed:
                diff_d = (dt.date.fromisoformat(ed) - dt.date.fromisoformat(sd)).days
                self.assertLessEqual(diff_d, 7)
                self.assertGreaterEqual(diff_d, 1)
                self.assertLessEqual(dt.date.fromisoformat(ed), dt.date(2026, 12, 10))
            if len(run1_queries) >= 4:
                return 429, {"msg": "rate limited"}
            if len(run1_queries) == 2:
                # Window 1 (logical 2026-11-28..2026-12-03, queried 2026-11-28..2026-12-05)
                return 200, {
                    "has_next": False,
                    "data": [
                        _ord("W1_B", "MSFT", "BUY", "2026-12-03T15:00:00Z", "400.00"),
                        _ord("W1_S", "MSFT", "SELL", "2026-12-03T15:05:00Z", "405.00"),
                    ],
                }
            return 200, {"has_next": False, "data": []}

        ad58_1 = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=_mock_58d_run1,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            with mock.patch("broker_sync.dt.datetime", _FakeDT):
                r58_1 = ad58_1.sync_recent(self.db, lookback_days=58)

        self.assertTrue(r58_1["ok"])
        self.assertEqual(r58_1["status"], "partial_rate_limited")
        self.assertEqual(self.db.get_day_detail("2026-12-03")["summary"]["total_trades"], 1)

        # Second 58d click: MUST refresh Window 0, SKIP already-completed Window 1 & Window 2 via frontier,
        # and finish remaining older windows cleanly!
        run2_queries: list[tuple[Optional[str], Optional[str]]] = []

        def _mock_58d_run2(_uri: str, params: dict, _hdrs: dict):
            sd, ed = params.get("start_date"), params.get("end_date")
            run2_queries.append((sd, ed))
            if sd == "2026-10-14":
                return 200, {
                    "has_next": False,
                    "data": [
                        _ord("OCT_B", "QQQ", "BUY", "2026-10-15T15:00:00Z", "500.00"),
                        _ord("OCT_S", "QQQ", "SELL", "2026-10-15T15:05:00Z", "502.00"),
                    ],
                }
            return 200, {"has_next": False, "data": []}

        ad58_2 = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=_mock_58d_run2,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            with mock.patch("broker_sync.dt.datetime", _FakeDT):
                r58_2 = ad58_2.sync_recent(self.db, lookback_days=58)

        self.assertTrue(r58_2["ok"])
        self.assertEqual(r58_2["status"], "synced")
        # Window 1 (2026-11-28..2026-12-03) is skipped via settled frontier; Window 2 (2026-11-22..2026-11-27)
        # had `sw_s - 1d` (2026-11-21) overlapping failed Window 3 so it is conservatively re-fetched!
        self.assertEqual(r58_2["sync_stats"]["resumed_skipped_windows"], 1)
        self.assertNotIn(run1_queries[1], run2_queries)
        self.assertIn(run1_queries[2], run2_queries)
        self.assertEqual(self.db.get_day_detail("2026-10-15")["summary"]["total_trades"], 1)

        # 3. Single-page Window 0 response with old orders and has_next=False finishes naturally
        #    without flipping `w0_floor_stopped` (LOW #5)
        def _mock_w0_single_old(_uri: str, _params: dict, _hdrs: dict):
            return 200, {
                "has_next": False,
                "data": [_ord("OLD_NAT", "PLTR", "BUY", "2026-11-20T14:35:00Z", "60.00")],
            }

        ad_nat = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=_mock_w0_single_old,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            with mock.patch("broker_sync.dt.datetime", _FakeDT):
                r_nat = ad_nat.sync_recent(self.db, lookback_days=7)
        self.assertTrue(r_nat["ok"])
        self.assertFalse(r_nat["sync_stats"]["w0_floor_stopped"])

    def test_webull_pass1b_bypass_no_steal_on_20s_scale_in_and_scrub_hard_pii_keys(self) -> None:
        from journal_server import _build_tripwire_patterns, _scrub_webull_error_msg_for_bundle

        # 1. HIGH #1: Webull bypasses Pass 1B so an adjacent exact-price scale-in order 20s later
        #    never steals a sub-penny CSV fill's API partner.
        cfg_file, _, canon_wb = self._make_wb_cfg("nosteal")
        csv_scale = _build_webull_csv(
            [
                "Acme,ACME,Buy,Filled,10,10,5.0145,5.0145,DAY,12/08/2026 09:30:00 EST,12/08/2026 09:30:00 EST",
                "Acme,ACME,Buy,Filled,10,10,5.01,5.01,DAY,12/08/2026 09:30:20 EST,12/08/2026 09:30:20 EST",
                "Acme,ACME,Sell,Filled,20,20,5.20,5.20,DAY,12/08/2026 09:35:00 EST,12/08/2026 09:35:00 EST",
            ]
        )
        imp_res = self.db.import_csv_files([("wb_scale.csv", csv_scale)], webull_account=canon_wb)
        self.assertEqual(imp_res["new_fills"], 3)

        def _mock_scale_api(_uri: str, _params: dict, _hdrs: dict):
            return 200, {
                "has_next": False,
                "data": [
                    {
                        "order_id": "A1_SUBPENNY",
                        "client_order_id": "A1_SUBPENNY",
                        "symbol": "ACME",
                        "instrument_type": "EQUITY",
                        "side": "BUY",
                        "status": "FILLED",
                        "filled_quantity": "10",
                        "filled_price": "5.01",
                        "place_time_at": "2026-12-08T14:30:00Z",
                        "filled_time_at": "2026-12-08T14:30:00Z",
                        "commission": {},
                        "fees": [],
                    },
                    {
                        "order_id": "A2_EXACT",
                        "client_order_id": "A2_EXACT",
                        "symbol": "ACME",
                        "instrument_type": "EQUITY",
                        "side": "BUY",
                        "status": "FILLED",
                        "filled_quantity": "10",
                        "filled_price": "5.01",
                        "place_time_at": "2026-12-08T14:30:20Z",
                        "filled_time_at": "2026-12-08T14:30:20Z",
                        "commission": {},
                        "fees": [],
                    },
                ],
            }

        fake_now = dt.datetime(2026, 12, 10, 15, 53, 0, tzinfo=dt.timezone.utc)

        class _FakeDT(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return fake_now if tz is not None else fake_now.replace(tzinfo=None)

        ad = WebullSyncAdapter(
            config_path=str(cfg_file),
            http_get_fn=_mock_scale_api,
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"):
            with mock.patch("broker_sync.dt.datetime", _FakeDT):
                sync_res = ad.sync_recent(self.db, lookback_days=7)

        self.assertTrue(sync_res["ok"])
        self.assertEqual(sync_res["new_fills"], 0)
        conn_s = self.db._connect()
        try:
            rows_s = conn_s.execute(
                """
                SELECT e.exec_time_utc, e.price, a.source_key
                  FROM executions e
                  JOIN exec_aliases a ON a.exec_id = e.exec_id
                 WHERE e.symbol = 'ACME' AND e.side = 'BUY' AND a.source = 'webull_api'
                 ORDER BY e.exec_time_utc ASC
                """
            ).fetchall()
            self.assertEqual(len(rows_s), 2)
            self.assertEqual(rows_s[0]["exec_time_utc"], "2026-12-08T14:30:00Z")
            self.assertEqual(rows_s[0]["price"], "5.0145")
            self.assertIn("A1_SUBPENNY", rows_s[0]["source_key"])
            self.assertEqual(rows_s[1]["exec_time_utc"], "2026-12-08T14:30:20Z")
            self.assertEqual(rows_s[1]["price"], "5.01")
            self.assertIn("A2_EXACT", rows_s[1]["source_key"])
        finally:
            conn_s.close()

        # 2. LOW #4: Account key scrubbing runs BEFORE 4-digit replacement on hyphenated keys
        scrubbed_err, err_hits = _scrub_webull_error_msg_for_bundle("Failed on WEBULL_1-12345 order 98765", [])
        self.assertEqual(scrubbed_err, "Failed on [ACCT] order [NUM]")
        self.assertGreaterEqual(err_hits, 2)

        # 3. LOW #7: `hard_pii_keys` excludes bare username/hostname words so JSON schema keys never corrupt
        tw = _build_tripwire_patterns(
            db_symbols=[],
            db_accounts=["WEBULL_9999"],
            extra_labels=[],
            extra_key_tails=["us.ab...cd12"],
            known_home_dir=r"C:\Users\summary",
            known_username="summary",
            known_hostname="level",
        )
        for pat in tw["hard_pii_keys"]:
            self.assertIsNone(pat.search("summary"))
            self.assertIsNone(pat.search("level"))
        self.assertTrue(any(pat.search("WEBULL_9999") for pat in tw["hard_pii_keys"]))

    def test_support_bundle_lowercase_enum_allowlist_dict_key_sweep_and_csv_warning_codes(self) -> None:
        from journal_db import classify_import_warning_code
        from journal_server import _classify_csv_or_quarantine_code, _scrub_support_acct_keys

        # 1. CSV warning classifier top-priority codes (even when ticker is PRICE or COMBO!)
        cases = [
            (
                "wb.csv:12: missing Filled Time on Cancelled partial fill (PRICE); fell back to Placed Time.",
                "missing_filled_time_fallback",
            ),
            (
                "wb.csv:15: skipped active non-terminal order (COMBO Partial Filled, Filled=10) until order completes or cancels.",
                "active_partial_order_deferred",
            ),
            (
                "wb.csv:20: Status=Filled row had Filled='0'",
                "filled_status_zero_qty",
            ),
            (
                "wb.csv:25: skipped unrecognized Webull Status 'MYSTERY' with Filled=5.",
                "unrecognized_order_status",
            ),
            (
                "Possible ticker rename detected at 2026-11-10 09:31:00: COMBO matches existing PRICE (BUY 10 @ 5.00); kept separate by symbol.",
                "possible_ticker_rename",
            ),
        ]
        for msg, expected_code in cases:
            self.assertEqual(classify_import_warning_code(msg), expected_code)
            self.assertEqual(_classify_csv_or_quarantine_code(msg, "csv_parse_warning"), expected_code)

        # 2. Safeguard #2 `_scrub_support_acct_keys`: exact lowercase closed enums survive; uppercase/mixed/unknown scrub!
        for safe_tok in (
            "webull_api",
            "webull_csv",
            "webull_sync_58d",
            "webull_api_5m",
            "webull_api_15m",
            "schwab_api_5m",
            "schwab_api_15m",
            "schwab_tx",
            "schwab_orders",
            "tos_csv",
            "webull_cross_account_twin",
            "webull_unrecognized_side",
            "webull_multi_leg_no_leg_price",
        ):
            out_s, hits = _scrub_support_acct_keys(safe_tok)
            self.assertEqual(out_s, safe_tok)
            self.assertEqual(hits, 0)

        for secret_tok in ("WEBULL_1A2B3C4D", "WEBULL_DEFAULT", "SCHWAB_123", "Webull_Roth", "webull_roth", "Webull_Api"):
            out_s, hits = _scrub_support_acct_keys(secret_tok)
            self.assertEqual(out_s, "[ACCT]")
            self.assertEqual(hits, 1)

        # 3. Full Support Bundle end-to-end check: recent_imports, executions_by_source, warning_codes,
        #    and dict-key sweep preserve closed enum literals and scrub injected account keys!
        cfg_file, _, canon_wb = self._make_wb_cfg("bndl")
        csv_b = _build_webull_csv(
            [
                "PriceCo,PRICE,Buy,Cancelled,10,20,5.00,5.00,DAY,12/08/2026 09:31:00 EST,",
            ]
        )
        self.db.import_csv_files([("wb_b.csv", csv_b)], webull_account=canon_wb)
        self.db.record_import_log(
            {"source": "webull_api", "files_scanned": 0, "new_fills": 0, "skipped_fills": 1, "upgraded_fills": 0, "warnings_count": 0, "trades_built": 0},
            target_ref="webull_sync_58d",
        )

        srv, ctx = create_journal_server(
            db_path=self.db_path,
            port=0,
            max_port_tries=1,
            config_path=str(cfg_file),
            token_path=str(self.tmp_path / "no_tok.json"),
            diagnostics_path=str(self.tmp_path / "diag_bndl.jsonl"),
        )
        try:
            ctx.diagnostics.record(
                "INFO",
                "ingest_summary",
                "sync_ingest_notes",
                {
                    "route": "/api/sync-brokers",
                    "origin": "webull_sync",
                    "warnings_count": 1,
                    "warning_codes": {"webull_cross_account_twin": 1},
                },
            )
            bundle_res = ctx.build_sanitized_support_bundle(
                raw_user_note="Checking Webull_Roth and WEBULL_DEADBEEF"
            )
            bundle = bundle_res["bundle"]
            self.assertEqual(bundle["database_health"]["executions_by_source"].get("webull_csv"), 1)
            self.assertEqual(bundle["database_health"]["recent_imports"][0]["source"], "webull_api")
            self.assertEqual(bundle["database_health"]["recent_imports"][0]["target_kind"], "webull_sync_58d")
            self.assertNotIn("Webull_Roth", bundle["user_note"])
            self.assertNotIn("WEBULL_DEADBEEF", bundle["user_note"])
            self.assertIn("[ACCT]", bundle["user_note"])

            sync_ev = next(
                e for e in bundle["recent_diagnostic_events"] if e.get("event") == "sync_ingest_notes"
            )
            self.assertEqual(sync_ev["detail"]["origin"], "webull_sync")
            self.assertEqual(sync_ev["detail"]["warning_codes"].get("webull_cross_account_twin"), 1)

            # Verify dict-key sweep inside `_final_hard_sweep` scrubs injected account dict keys while preserving
            # OHLCV `webull_api_5m`/`schwab_api_15m` and execution source dict keys verbatim!
            orig_db_health = ctx.db.get_diagnostic_db_health

            def _injected_db_health(*args, **kwargs):
                h = orig_db_health(*args, **kwargs)
                h["executions_by_source"] = {
                    "webull_csv": 1,
                    "webull_api_5m": 2,
                    "schwab_api_15m": 3,
                    "WEBULL_DEADBEEF": 4,
                }
                return h

            with mock.patch.object(ctx.db, "get_diagnostic_db_health", side_effect=_injected_db_health):
                bundle_k = ctx.build_sanitized_support_bundle()["bundle"]
            eb_k = bundle_k["database_health"]["executions_by_source"]
            self.assertEqual(eb_k.get("webull_csv"), 1)
            self.assertEqual(eb_k.get("webull_api_5m"), 2)
            self.assertEqual(eb_k.get("schwab_api_15m"), 3)
            self.assertNotIn("WEBULL_DEADBEEF", eb_k)
            self.assertEqual(eb_k.get("[ACCT]"), 4)
        finally:
            srv.server_close()


class TestDataBackupAndRestorePnlbak(SandboxedJournalTestCase):
    """Comprehensive sandboxed tests for `.pnlbak` backup/restore crypto, staging,
    cross-machine config sanitization, Enforcer isolation, Windows WAL online swap,
    single-flight maintenance latch, `data_epoch` concurrency guard, and UI integrity."""

    def _seed_rich_source_db(self, db: JournalDB) -> Dict[str, Any]:
        csv_text = _build_tos_csv(
            banner_acct="12345678",
            date_range="since 3/10/26 through 3/10/26",
            cb_rows=[
                '3/10/26,09:35:00,TRD,1001,"BOT +100 NVDA @100.00","-0.02","-0.65","-10,000.00","50,000.00"',
                '3/10/26,09:42:00,TRD,1002,"SOLD -100 NVDA @102.50","-0.04","-0.65","10,250.00","60,248.64"',
            ],
            ath_rows_newest_first=[
                ",3/10/26 09:42:00,STOCK,SELL,-100,TO CLOSE,NVDA,102.50,,,STOCK,102.50,LMT",
                ",3/10/26 09:35:00,STOCK,BUY,+100,TO OPEN,NVDA,100.00,,,STOCK,100.00,LMT",
            ],
        )
        imp = db.import_csv_files([("C:\\Users\\SecretTraderJoe\\Downloads\\tos_20260310.csv", csv_text.encode("utf-8"))])
        self.assertGreaterEqual(imp["trades_built"], 1)

        # Inject explicit raw Windows, POSIX, and dynamic expanduser("~") paths in import_log
        # to confirm cross-platform snapshot scrubbing (without relying on host OS username)
        dyn_home_drop = os.path.join(os.path.expanduser("~"), "SandboxCSVDrop")
        conn = db._connect()
        try:
            raw_refs = [str(r["raw_ref"] or "") for r in conn.execute("SELECT raw_ref FROM executions").fetchall()]
            self.assertTrue(all("SecretTraderJoe" not in r for r in raw_refs))
            conn.execute(
                "INSERT INTO import_log (timestamp_utc, source, target_ref, summary_json) VALUES (?, ?, ?, ?)",
                (
                    "2026-03-10T15:00:00Z",
                    "tos_csv",
                    "C:\\Users\\SecretTraderJoe\\Downloads\\TOS_Archive",
                    json.dumps(
                        {
                            "folder_path": "C:\\Users\\SecretTraderJoe\\Downloads\\TOS_Archive",
                            "posix_path": "/home/SecretTraderJoe/Downloads/TOS_Posix",
                            "dyn_home_path": dyn_home_drop,
                            "ok": True,
                        }
                    ),
                ),
            )
            conn.execute(
                "INSERT INTO import_log (timestamp_utc, source, target_ref, summary_json) VALUES (?, ?, ?, ?)",
                (
                    "2026-03-10T15:01:00Z",
                    "tos_csv",
                    dyn_home_drop,
                    json.dumps({"folder_path": dyn_home_drop, "ok": True}),
                ),
            )
            tr_row = conn.execute("SELECT trade_id FROM trades WHERE status = 'CLOSED' LIMIT 1").fetchone()
            self.assertIsNotNone(tr_row)
            trade_id = str(tr_row["trade_id"])
        finally:
            conn.close()

        db.save_daily_note("2026-03-10", "Clean ORB entry on NVDA", ["orb", "discipline"], "Calm")
        db.save_trade_annotation(trade_id=trade_id, notes="Held to target", tags=["A+"])
        db.save_trade_override(trade_id=trade_id, custom_commissions="1.50", custom_fees="0.25")
        db.add_ignored_ticker("VOO", "ALL")
        db.save_ai_review(
            scope_type="session",
            trade_date_et="2026-03-10",
            source="handoff",
            provider="claude",
            review_md="## Coaching Summary\nSolid patience on the open.",
        )
        # 1m OHLCV bar cache
        base_ts = int(dt.datetime(2026, 3, 10, 13, 30, tzinfo=dt.timezone.utc).timestamp())
        db.upsert_ohlcv_day_bars(
            symbol="NVDA",
            trade_date_et="2026-03-10",
            bars=[
                {"ts": base_ts, "o": 100.0, "h": 101.2, "l": 99.8, "c": 100.9, "v": 150000.0},
                {"ts": base_ts + 60, "o": 100.9, "h": 102.6, "l": 100.5, "c": 102.4, "v": 210000.0},
            ],
            source="schwab_api",
        )
        db.finalize_ohlcv_day_complete(symbol="NVDA", trade_date_et="2026-03-10")
        return {"trade_id": trade_id}

    def _http_req(
        self,
        port: int,
        method: str,
        path: str,
        *,
        csrf: str = "",
        headers: Optional[Dict[str, str]] = None,
        body: Optional[bytes] = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15.0)
        try:
            req_hdrs = {"Host": f"127.0.0.1:{port}"}
            if csrf:
                req_hdrs["X-Journal-Token"] = csrf
            if headers:
                req_hdrs.update(headers)
            conn.request(method, path, body=body, headers=req_hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_hdrs, raw
        finally:
            conn.close()

    def _start_test_server(self, sub_name: str, **kwargs: Any):
        sub_dir = self.tmp_path / sub_name
        sub_dir.mkdir(parents=True, exist_ok=True)
        db_p = str(sub_dir / "pnl_journal.db")
        j_cfg = str(sub_dir / "pnl_journal_config.json")
        j_tok = str(sub_dir / "pnl_journal_schwab_token.json")
        diag_p = str(sub_dir / "pnl_journal_diagnostics.jsonl")
        e_cfg = kwargs.pop("config_path", str(sub_dir / "absent_enforcer_config.json"))
        e_tok = kwargs.pop("token_path", str(sub_dir / "absent_enforcer_token.json"))
        srv, ctx = create_journal_server(
            db_path=db_p,
            port=0,
            max_port_tries=1,
            config_path=e_cfg,
            token_path=e_tok,
            journal_config_path=j_cfg,
            journal_token_path=j_tok,
            diagnostics_path=diag_p,
            sync_cooldown_sec=0.0,
            **kwargs,
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv, ctx, t, sub_dir

    def _stop_test_server(self, srv: Any, t: threading.Thread) -> None:
        try:
            srv.shutdown()
            srv.server_close()
        finally:
            t.join(timeout=3.0)

    def test_unencrypted_export_and_roundtrip_restore_with_secret_canary_and_unexpected_passphrase(self) -> None:
        srv_src, ctx_src, t_src, src_dir = self._start_test_server("bak_src")
        try:
            seeded = self._seed_rich_source_db(ctx_src.db)
            sc_secret = "SCHWAB_SUPER_SECRET_CANARY_987654"
            wb_secret = "WEBULL_SUPER_SECRET_CANARY_123456"
            ai_secret = "sk-ant-CANARY-APIKEY-555555555555"
            relay_url = "https://relay.example.invalid/canary_hook_999"
            cfg_doc = {
                "schema_version": 1,
                "auto_fetch_chart_bars": True,
                "hide_support_prompt": True,
                "default_tos_folder": "C:\\Users\\SecretTraderJoe\\Downloads\\CSVs",
                "bug_report_url": relay_url,
                "discovered_accounts_cache": {"SCHWAB": [{"account": "SCHWAB_9999", "label": "Indiv (...9999)"}]},
                "brokers": {
                    "SCHWAB": {
                        "app_key": "SCHWAB_APPKEY_CANARY_111111",
                        "app_secret": sc_secret,
                        "callback_url": "https://127.0.0.1:8182",
                        "selected_account_id": "HASH_CANARY_ACCT_777777",
                    },
                    "WEBULL": {
                        "app_key": "WEBULL_APPKEY_CANARY_222222",
                        "app_secret": wb_secret,
                    },
                },
                "ai_review": {
                    "enabled": True,
                    "active_provider": "anthropic",
                    "providers": {"anthropic": {"model": "claude-sonnet-4-6", "api_key": ai_secret}},
                },
            }
            _write_json_atomic(ctx_src.journal_config_path, cfg_doc)

            # 1. include_secrets=True with blank passphrase MUST be rejected (400)
            st_bad, _, raw_bad = self._http_req(
                ctx_src.bound_port,
                "POST",
                "/api/settings/backup/export",
                csrf=ctx_src.csrf_token,
                headers={"Content-Type": "application/json"},
                body=json.dumps({"passphrase": "", "passphrase_confirm": "", "include_secrets": True}).encode("utf-8"),
            )
            self.assertEqual(st_bad, 400)
            self.assertEqual(json.loads(raw_bad)["code"], "passphrase_required_for_secrets")

            # 2. Unencrypted 1-click export
            st_exp, hdrs_exp, pnlbak_bytes = self._http_req(
                ctx_src.bound_port,
                "POST",
                "/api/settings/backup/export",
                csrf=ctx_src.csrf_token,
                headers={"Content-Type": "application/json"},
                body=json.dumps({"passphrase": "", "passphrase_confirm": "", "include_secrets": False}).encode("utf-8"),
            )
            self.assertEqual(st_exp, 200)
            self.assertEqual(hdrs_exp.get("content-type"), "application/octet-stream")
            self.assertIn(".pnlbak", hdrs_exp.get("content-disposition", ""))
            self.assertTrue(pnlbak_bytes.startswith(PNLBAK_MAGIC))

            # 3. Canary scan: ZERO secrets, synthetic OS usernames, or dynamic sandbox home paths
            # in wire OR decompressed inner payload (never asserts on generic CI host usernames like 'runner').
            hdr_obj, _, hdr_len = parse_pnlbak_outer_header(pnlbak_bytes)
            self.assertFalse(hdr_obj["encrypted"])
            self.assertFalse(hdr_obj["includes_secrets"])
            inner_plain = zlib.decompress(pnlbak_bytes[12 + hdr_len : -32])
            dyn_home_norm = os.path.abspath(os.path.expanduser("~")).rstrip("\\/")
            forbidden_list = [
                sc_secret.encode(),
                wb_secret.encode(),
                ai_secret.encode(),
                b"SCHWAB_APPKEY_CANARY_111111",
                b"WEBULL_APPKEY_CANARY_222222",
                b"HASH_CANARY_ACCT_777777",
                relay_url.encode(),
                b"SecretTraderJoe",
            ]
            if len(dyn_home_norm) >= 6:
                forbidden_list.append(dyn_home_norm.encode("utf-8"))
                forbidden_list.append(dyn_home_norm.replace("\\", "/").encode("utf-8"))
            for forbidden in forbidden_list:
                self.assertNotIn(forbidden, pnlbak_bytes)
                self.assertNotIn(forbidden, inner_plain)
        finally:
            self._stop_test_server(srv_src, t_src)

        # 4. Restore onto a brand-new empty target server
        srv_dst, ctx_dst, t_dst, _ = self._start_test_server("bak_dst")
        try:
            # Unexpected passphrase on unencrypted backup -> 400 unexpected_passphrase + Connection: close
            st_upw, hdrs_upw, raw_upw = self._http_req(
                ctx_dst.bound_port,
                "POST",
                "/api/settings/backup/import",
                csrf=ctx_dst.csrf_token,
                headers={
                    "Content-Type": "application/octet-stream",
                    "X-Backup-Passphrase-B64": base64.b64encode(b"should-not-be-here").decode("ascii"),
                },
                body=pnlbak_bytes,
            )
            self.assertEqual(st_upw, 400)
            self.assertEqual(json.loads(raw_upw)["code"], "unexpected_passphrase")
            self.assertEqual(hdrs_upw.get("connection", "").lower(), "close")

            # Preflight -> 200
            st_pre, _, raw_pre = self._http_req(
                ctx_dst.bound_port,
                "POST",
                "/api/settings/backup/preflight",
                csrf=ctx_dst.csrf_token,
                headers={"Content-Type": "application/json"},
                body=json.dumps({"file_size": len(pnlbak_bytes)}).encode("utf-8"),
            )
            self.assertEqual(st_pre, 200)
            self.assertTrue(json.loads(raw_pre)["ok"])

            # Import -> 200
            st_imp, _, raw_imp = self._http_req(
                ctx_dst.bound_port,
                "POST",
                "/api/settings/backup/import",
                csrf=ctx_dst.csrf_token,
                headers={
                    "Content-Type": "application/octet-stream",
                    "X-Backup-Preserve-Local-Secrets": "true",
                },
                body=pnlbak_bytes,
            )
            self.assertEqual(st_imp, 200, raw_imp.decode("utf-8", "replace"))
            res_imp = json.loads(raw_imp)
            self.assertTrue(res_imp["ok"])
            self.assertIn(".pre_restore.", res_imp["pre_restore_backup"])

            # Verify full DB fidelity
            day_d = ctx_dst.db.get_day_detail("2026-03-10")
            self.assertEqual(day_d["daily_note"]["notes"], "Clean ORB entry on NVDA")
            self.assertEqual(day_d["daily_note"]["mood_discipline"], "Calm")
            self.assertEqual(len(day_d["trades"]), 1)
            tr = day_d["trades"][0]
            self.assertEqual(tr["trade_id"], seeded["trade_id"])
            self.assertEqual(tr["notes"], "Held to target")
            self.assertAlmostEqual(float(tr["commissions"]), 1.50, places=2)
            self.assertAlmostEqual(float(tr["fees"]), 0.25, places=2)
            self.assertTrue(any(r["symbol"] == "VOO" for r in ctx_dst.db.list_ignored_tickers()))
            ai_res = ctx_dst.db.list_ai_reviews(scope_type="session", trade_date_et="2026-03-10")
            ai_list = ai_res["reviews"]
            self.assertEqual(len(ai_list), 1)
            self.assertIn("Solid patience", ai_list[0]["review_md"])
            bars = ctx_dst.db.get_ohlcv_day_bars("NVDA", "2026-03-10")
            self.assertEqual(len(bars["bars"]), 2)
            self.assertTrue(bars["day_meta"]["is_complete"])

            # Verify preferences restored & Support Bundle allowlist clean
            restored_cfg = json.loads(pathlib.Path(ctx_dst.journal_config_path).read_text(encoding="utf-8"))
            self.assertTrue(restored_cfg.get("auto_fetch_chart_bars"))
            self.assertTrue(restored_cfg.get("hide_support_prompt"))
            bundle = ctx_dst.build_sanitized_support_bundle()["bundle"]
            evts = [e for e in bundle["recent_diagnostic_events"] if e.get("category") == "backup"]
            self.assertTrue(any(e.get("event") == "backup_restore_ok" for e in evts))
            self.assertNotIn("SecretTraderJoe", json.dumps(bundle))
        finally:
            self._stop_test_server(srv_dst, t_dst)

    def test_encrypted_export_nfc_passphrase_secrets_tamper_rejection_and_zip_bomb_cap(self) -> None:
        # Use faster PBKDF2 iterations in unit tests while staying within valid 100k..5M import bounds
        with mock.patch.object(journal_db, "PNLBAK_PBKDF2_ITERATIONS", 100_000):
            srv_src, ctx_src, t_src, _ = self._start_test_server("enc_src")
            try:
                self._seed_rich_source_db(ctx_src.db)
                cfg_doc = {
                    "schema_version": 1,
                    "brokers": {
                        "SCHWAB": {"app_key": "SC_ENC_KEY_12345", "app_secret": "SC_ENC_SEC_99999"},
                        "WEBULL": {"app_key": "WB_ENC_KEY_12345", "app_secret": "WB_ENC_SEC_99999"},
                    },
                    "ai_review": {
                        "enabled": True,
                        "providers": {"openai": {"model": "gpt-4.1", "api_key": "sk-proj-ENC_TEST_KEY_123456"}},
                    },
                }
                _write_json_atomic(ctx_src.journal_config_path, cfg_doc)

                pw_nfd = "cafe\u0301-P@ssw0rd!"  # NFD combining acute accent
                pw_nfc = "caf\u00e9-P@ssw0rd!"   # NFC precomposed e-acute

                # Export 1: encrypted with include_secrets=False
                st1, _, bak_nosec = self._http_req(
                    ctx_src.bound_port,
                    "POST",
                    "/api/settings/backup/export",
                    csrf=ctx_src.csrf_token,
                    headers={"Content-Type": "application/json"},
                    body=json.dumps({"passphrase": pw_nfd, "passphrase_confirm": pw_nfd, "include_secrets": False}).encode("utf-8"),
                )
                self.assertEqual(st1, 200)
                hdr1, _, _ = parse_pnlbak_outer_header(bak_nosec)
                self.assertTrue(hdr1["encrypted"])
                self.assertFalse(hdr1["includes_secrets"])

                # Export 2: encrypted with include_secrets=True
                st2, _, bak_withsec = self._http_req(
                    ctx_src.bound_port,
                    "POST",
                    "/api/settings/backup/export",
                    csrf=ctx_src.csrf_token,
                    headers={"Content-Type": "application/json"},
                    body=json.dumps({"passphrase": pw_nfd, "passphrase_confirm": pw_nfd, "include_secrets": True}).encode("utf-8"),
                )
                self.assertEqual(st2, 200)
                hdr2, _, hdr2_len = parse_pnlbak_outer_header(bak_withsec)
                self.assertTrue(hdr2["encrypted"])
                self.assertTrue(hdr2["includes_secrets"])
                self.assertNotIn(b"SC_ENC_SEC_99999", bak_withsec)
            finally:
                self._stop_test_server(srv_src, t_src)

            # Verify tamper, wrong passphrase, truncation, and trailing-byte rejection BEFORE zlib.decompressobj
            bak_file = self.tmp_path / "valid_enc.pnlbak"
            bak_file.write_bytes(bak_withsec)
            with mock.patch("journal_db.zlib.decompressobj", side_effect=AssertionError("Must not decompress before MAC verification!")):
                # Wrong passphrase
                with self.assertRaises(BackupValidationError) as cm_wp:
                    stage_journal_backup_restore(str(bak_file), str(self.tmp_path / "st_wp"), passphrase="WrongPassword123!")
                self.assertEqual(cm_wp.exception.code, "invalid_passphrase_or_tampered")

                # Bit-flip in header (flip app_version character inside JSON header without breaking JSON syntax)
                ba_hdr = bytearray(bak_withsec)
                ver_idx = bytes(ba_hdr[: 12 + hdr2_len]).find(b'"app_version":"')
                self.assertGreater(ver_idx, 0)
                flip_pos = ver_idx + len(b'"app_version":"')
                ba_hdr[flip_pos] = ord("9") if ba_hdr[flip_pos] != ord("9") else ord("8")
                hdr_tamper_p = self.tmp_path / "hdr_tamper.pnlbak"
                hdr_tamper_p.write_bytes(bytes(ba_hdr))
                with self.assertRaises(BackupValidationError) as cm_ht:
                    stage_journal_backup_restore(str(hdr_tamper_p), str(self.tmp_path / "st_ht"), passphrase=pw_nfc)
                self.assertEqual(cm_ht.exception.code, "invalid_passphrase_or_tampered")

                # Bit-flip in ciphertext
                ba_ct = bytearray(bak_withsec)
                ba_ct[12 + hdr2_len + 5] ^= 0x01
                ct_tamper_p = self.tmp_path / "ct_tamper.pnlbak"
                ct_tamper_p.write_bytes(bytes(ba_ct))
                with self.assertRaises(BackupValidationError) as cm_ct:
                    stage_journal_backup_restore(str(ct_tamper_p), str(self.tmp_path / "st_ct"), passphrase=pw_nfc)
                self.assertEqual(cm_ct.exception.code, "invalid_passphrase_or_tampered")

                # Truncated by 1 byte
                trunc_p = self.tmp_path / "trunc.pnlbak"
                trunc_p.write_bytes(bak_withsec[:-1])
                with self.assertRaises(BackupValidationError) as cm_tr:
                    stage_journal_backup_restore(str(trunc_p), str(self.tmp_path / "st_tr"), passphrase=pw_nfc)
                self.assertEqual(cm_tr.exception.code, "truncated_or_trailing_bytes")

                # Trailing extra byte
                trail_p = self.tmp_path / "trail.pnlbak"
                trail_p.write_bytes(bak_withsec + b"\x00")
                with self.assertRaises(BackupValidationError) as cm_tl:
                    stage_journal_backup_restore(str(trail_p), str(self.tmp_path / "st_tl"), passphrase=pw_nfc)
                self.assertEqual(cm_tl.exception.code, "truncated_or_trailing_bytes")

            # Restore via HTTP using NFC UTF-8 Base64 passphrase (proving NFD->NFC parity + include_secrets=True vs False)
            srv_d1, ctx_d1, t_d1, _ = self._start_test_server("enc_dst_nosec")
            try:
                st_r1, _, raw_r1 = self._http_req(
                    ctx_d1.bound_port,
                    "POST",
                    "/api/settings/backup/import",
                    csrf=ctx_d1.csrf_token,
                    headers={
                        "Content-Type": "application/octet-stream",
                        "X-Backup-Passphrase-B64": base64.b64encode(pw_nfc.encode("utf-8")).decode("ascii"),
                        "X-Backup-Preserve-Local-Secrets": "false",
                    },
                    body=bak_nosec,
                )
                self.assertEqual(st_r1, 200, raw_r1.decode("utf-8", "replace"))
                cfg_d1 = json.loads(pathlib.Path(ctx_d1.journal_config_path).read_text(encoding="utf-8"))
                self.assertNotIn("app_secret", (cfg_d1.get("brokers") or {}).get("SCHWAB") or {})
                self.assertNotIn("api_key", ((cfg_d1.get("ai_review") or {}).get("providers") or {}).get("openai") or {})
            finally:
                self._stop_test_server(srv_d1, t_d1)

            srv_d2, ctx_d2, t_d2, _ = self._start_test_server("enc_dst_withsec")
            try:
                st_r2, _, raw_r2 = self._http_req(
                    ctx_d2.bound_port,
                    "POST",
                    "/api/settings/backup/import",
                    csrf=ctx_d2.csrf_token,
                    headers={
                        "Content-Type": "application/octet-stream",
                        "X-Backup-Passphrase-B64": base64.b64encode(pw_nfc.encode("utf-8")).decode("ascii"),
                    },
                    body=bak_withsec,
                )
                self.assertEqual(st_r2, 200, raw_r2.decode("utf-8", "replace"))
                cfg_d2 = json.loads(pathlib.Path(ctx_d2.journal_config_path).read_text(encoding="utf-8"))
                self.assertEqual(cfg_d2["brokers"]["SCHWAB"]["app_secret"], "SC_ENC_SEC_99999")
                self.assertEqual(cfg_d2["brokers"]["WEBULL"]["app_secret"], "WB_ENC_SEC_99999")
                self.assertEqual(cfg_d2["ai_review"]["providers"]["openai"]["api_key"], "sk-proj-ENC_TEST_KEY_123456")
            finally:
                self._stop_test_server(srv_d2, t_d2)

            # Zip-bomb cap enforcement (tiny compressed payload expanding past MAX_PNLBAK_UNCOMPRESSED_BYTES)
            bomb_db = b"\x00" * (256 * 1024)
            bomb_m = json.dumps(
                {
                    "config_bytes": 0,
                    "config_present": False,
                    "config_sha256": "",
                    "config_status": "absent",
                    "db_bytes": len(bomb_db),
                    "db_sha256": hashlib.sha256(bomb_db).hexdigest(),
                    "includes_secrets": False,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            bomb_inner = PNLBAK_INNER_MAGIC + struct.pack(">I", len(bomb_m)) + bomb_m + bomb_db
            bomb_comp = zlib.compress(bomb_inner, level=9)
            bomb_hdr = json.dumps(
                {
                    "app": "pnl-journal",
                    "app_version": APP_VERSION,
                    "cipher": "none",
                    "compression": "zlib",
                    "created_at_utc": "2026-03-10T15:00:00Z",
                    "encrypted": False,
                    "format_version": 1,
                    "includes_secrets": False,
                    "kdf": "none",
                    "kdf_iterations": 0,
                    "nonce_hex": "",
                    "payload_bytes": len(bomb_comp),
                    "salt_hex": "",
                    "schema_version": SCHEMA_VERSION,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            bomb_prefix = PNLBAK_MAGIC + struct.pack(">I", len(bomb_hdr)) + bomb_hdr + bomb_comp
            bomb_bytes = bomb_prefix + hashlib.sha256(bomb_prefix).digest()
            bomb_path = self.tmp_path / "zipbomb.pnlbak"
            bomb_path.write_bytes(bomb_bytes)
            with mock.patch.object(journal_db, "MAX_PNLBAK_UNCOMPRESSED_BYTES", 64 * 1024):
                with self.assertRaises(BackupValidationError) as cm_zb:
                    stage_journal_backup_restore(str(bomb_path), str(self.tmp_path / "st_zb"))
                self.assertEqual(cm_zb.exception.code, "backup_uncompressed_limit")

    def test_cross_machine_config_sanitization_enforcer_isolation_and_token_cleanup(self) -> None:
        existing_local_dir = self.tmp_path / "existing_csv_dir"
        existing_local_dir.mkdir(parents=True, exist_ok=True)
        missing_dir = str(self.tmp_path / "missing_other_pc_dir")

        # 1. Unit checks on sanitize_and_merge_restored_config
        staged_cfg = {
            "schema_version": 1,
            "default_tos_folder": missing_dir,
            "use_enforcer_credentials": True,
            "auto_fetch_chart_bars": True,
            "unknown_malicious_key": "drop-me",
            "brokers": {
                "SCHWAB": {"app_key": "ENFORCER_SHARED_KEY_999", "app_secret": "SHOULD_STRIP"},
            },
        }
        # Enforcer absent -> use_enforcer_credentials forced False, missing folder stripped, unknown key dropped
        merged1, notices1 = sanitize_and_merge_restored_config(
            staged_cfg,
            config_present=True,
            includes_secrets=False,
            existing_local_doc={},
            preserve_local_secrets=True,
            enforcer_detected=False,
            enforcer_schwab_app_key="",
        )
        assert merged1 is not None
        self.assertNotIn("default_tos_folder", merged1)
        self.assertNotIn("unknown_malicious_key", merged1)
        self.assertFalse(merged1["use_enforcer_credentials"])
        self.assertGreaterEqual(len(notices1), 2)

        # Enforcer detected locally with local standalone (False) + colliding Schwab app_key
        merged2, notices2 = sanitize_and_merge_restored_config(
            {
                "schema_version": 1,
                "default_tos_folder": str(existing_local_dir),
                "use_enforcer_credentials": True,
                "brokers": {"SCHWAB": {"app_key": "ENFORCER_SHARED_KEY_999", "app_secret": "SEC_COLLIDE"}},
            },
            config_present=True,
            includes_secrets=True,
            existing_local_doc={"use_enforcer_credentials": False},
            preserve_local_secrets=False,
            enforcer_detected=True,
            enforcer_schwab_app_key="ENFORCER_SHARED_KEY_999",
        )
        assert merged2 is not None
        self.assertEqual(merged2["default_tos_folder"], str(existing_local_dir.resolve()))
        self.assertFalse(merged2["use_enforcer_credentials"])  # NEVER flipped False -> True
        self.assertNotIn("app_key", merged2["brokers"]["SCHWAB"])
        self.assertTrue(any("collides" in n.lower() for n in notices2))

        # Malformed nested container types (e.g., brokers: ["bad"]) normalized safely instead of crashing post-swap
        merged_malformed, _ = sanitize_and_merge_restored_config(
            {
                "schema_version": 1,
                "brokers": ["bad"],
                "ai_review": "bad",
                "discovered_accounts_cache": ["bad"],
                "disabled_sync_accounts": {"bad": 1},
            },
            config_present=True,
            includes_secrets=False,
        )
        assert merged_malformed is not None
        self.assertNotIn("brokers", merged_malformed)
        self.assertNotIn("ai_review", merged_malformed)
        self.assertNotIn("discovered_accounts_cache", merged_malformed)
        self.assertNotIn("disabled_sync_accounts", merged_malformed)

        # 2. End-to-end HTTP restore with preserve_local_secrets=True vs False + Enforcer zero-touch + stale token cleanup
        enf_dir = self.tmp_path / ".pnl_enforcer"
        enf_dir.mkdir(parents=True, exist_ok=True)
        enf_cfg = enf_dir / "enforcer_config.json"
        enf_tok = enf_dir / "schwab_token.json"
        enf_cfg_bytes = json.dumps({"brokers": {"SCHWAB": {"app_key": "ENF_PROTECTED_KEY_001"}}}).encode("utf-8")
        enf_tok_bytes = json.dumps({"access_token": "ENF_TOK_UNTOUCHED", "expires_at": 9999999999}).encode("utf-8")
        enf_cfg.write_bytes(enf_cfg_bytes)
        enf_tok.write_bytes(enf_tok_bytes)
        enf_cfg_mtime = os.stat(enf_cfg).st_mtime_ns
        enf_tok_mtime = os.stat(enf_tok).st_mtime_ns

        # Build a clean unencrypted backup from a source DB
        src_db_p = str(self.tmp_path / "xmach_src.db")
        src_db = JournalDB(src_db_p)
        self._seed_rich_source_db(src_db)
        bak_path = str(self.tmp_path / "xmach.pnlbak")
        write_journal_backup_file(
            src_db,
            bak_path,
            config_doc={"schema_version": 1, "use_enforcer_credentials": True, "hide_support_prompt": True},
            config_status="included",
            app_version=APP_VERSION,
        )
        bak_bytes = pathlib.Path(bak_path).read_bytes()

        srv_t, ctx_t, t_t, _ = self._start_test_server(
            "xmach_target",
            config_path=str(enf_cfg),
            token_path=str(enf_tok),
        )
        try:
            # Seed local standalone keys + standalone token on target PC
            local_cfg = {
                "schema_version": 1,
                "use_enforcer_credentials": False,
                "brokers": {
                    "SCHWAB": {"app_key": "LOCAL_SC_KEY_777", "app_secret": "LOCAL_SC_SEC_777"},
                    "WEBULL": {"app_key": "LOCAL_WB_KEY_777", "app_secret": "LOCAL_WB_SEC_777"},
                },
                "ai_review": {"providers": {"gemini": {"model": "gemini-2.5-pro", "api_key": "LOCAL_AI_KEY_777"}}},
            }
            _write_json_atomic(ctx_t.journal_config_path, local_cfg)
            pathlib.Path(ctx_t.journal_token_path).write_text('{"access_token":"OLD_STANDALONE_TOK"}', encoding="utf-8")

            # Restore with preserve_local_secrets=True -> local keys & standalone token preserved
            st_p1, _, raw_p1 = self._http_req(
                ctx_t.bound_port,
                "POST",
                "/api/settings/backup/import",
                csrf=ctx_t.csrf_token,
                headers={"Content-Type": "application/octet-stream", "X-Backup-Preserve-Local-Secrets": "true"},
                body=bak_bytes,
            )
            self.assertEqual(st_p1, 200, raw_p1.decode("utf-8", "replace"))
            cfg_after1 = json.loads(pathlib.Path(ctx_t.journal_config_path).read_text(encoding="utf-8"))
            self.assertEqual(cfg_after1["brokers"]["SCHWAB"]["app_key"], "LOCAL_SC_KEY_777")
            self.assertEqual(cfg_after1["ai_review"]["providers"]["gemini"]["api_key"], "LOCAL_AI_KEY_777")
            self.assertFalse(cfg_after1["use_enforcer_credentials"])
            self.assertTrue(os.path.isfile(ctx_t.journal_token_path))

            # Restore with preserve_local_secrets=False -> local standalone keys cleared & stale standalone token removed
            st_p2, _, raw_p2 = self._http_req(
                ctx_t.bound_port,
                "POST",
                "/api/settings/backup/import",
                csrf=ctx_t.csrf_token,
                headers={"Content-Type": "application/octet-stream", "X-Backup-Preserve-Local-Secrets": "false"},
                body=bak_bytes,
            )
            self.assertEqual(st_p2, 200, raw_p2.decode("utf-8", "replace"))
            cfg_after2 = json.loads(pathlib.Path(ctx_t.journal_config_path).read_text(encoding="utf-8"))
            self.assertNotIn("app_key", (cfg_after2.get("brokers") or {}).get("SCHWAB") or {})
            self.assertFalse(os.path.exists(ctx_t.journal_token_path))

            # Enforcer files MUST be 100% untouched
            self.assertEqual(enf_cfg.read_bytes(), enf_cfg_bytes)
            self.assertEqual(enf_tok.read_bytes(), enf_tok_bytes)
            self.assertEqual(os.stat(enf_cfg).st_mtime_ns, enf_cfg_mtime)
            self.assertEqual(os.stat(enf_tok).st_mtime_ns, enf_tok_mtime)
        finally:
            self._stop_test_server(srv_t, t_t)

    def _pack_raw_sqlite_into_pnlbak(self, raw_sqlite_path: str, out_path: str, *, schema_version: int = SCHEMA_VERSION) -> bytes:
        db_bytes = pathlib.Path(raw_sqlite_path).read_bytes()
        inner_m = json.dumps(
            {
                "config_bytes": 0,
                "config_present": False,
                "config_sha256": "",
                "config_status": "absent",
                "db_bytes": len(db_bytes),
                "db_sha256": hashlib.sha256(db_bytes).hexdigest(),
                "includes_secrets": False,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        inner_raw = PNLBAK_INNER_MAGIC + struct.pack(">I", len(inner_m)) + inner_m + db_bytes
        comp = zlib.compress(inner_raw, level=4)
        hdr = json.dumps(
            {
                "app": "pnl-journal",
                "app_version": APP_VERSION,
                "cipher": "none",
                "compression": "zlib",
                "created_at_utc": "2026-03-10T15:00:00Z",
                "encrypted": False,
                "format_version": 1,
                "includes_secrets": False,
                "kdf": "none",
                "kdf_iterations": 0,
                "nonce_hex": "",
                "payload_bytes": len(comp),
                "salt_hex": "",
                "schema_version": schema_version,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        prefix = PNLBAK_MAGIC + struct.pack(">I", len(hdr)) + hdr + comp
        full = prefix + hashlib.sha256(prefix).digest()
        pathlib.Path(out_path).write_bytes(full)
        return full

    def test_adversarial_sqlite_windows_wal_lock_pre_restore_pruning_single_flight_and_data_epoch(self) -> None:
        # 1. Adversarial SQLite: user_version > SCHEMA_VERSION rejected
        future_db_p = str(self.tmp_path / "future_ver.db")
        JournalDB(future_db_p)
        c_f = sqlite3.connect(future_db_p, isolation_level=None)
        c_f.execute("PRAGMA journal_mode = DELETE;")
        c_f.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 5};")
        c_f.close()
        future_bak = str(self.tmp_path / "future_ver.pnlbak")
        self._pack_raw_sqlite_into_pnlbak(future_db_p, future_bak, schema_version=SCHEMA_VERSION)
        with self.assertRaises(BackupValidationError) as cm_fv:
            stage_journal_backup_restore(future_bak, str(self.tmp_path / "st_fv"))
        self.assertEqual(cm_fv.exception.code, "unsupported_schema_version")

        # 2. Adversarial SQLite: rogue TRIGGER, VIEW, and unknown table rejected
        for label, ddl in (
            ("trigger", "CREATE TRIGGER evil_trig AFTER INSERT ON daily_notes BEGIN SELECT 1; END;"),
            ("view", "CREATE VIEW evil_view AS SELECT * FROM executions;"),
            ("rogue_tbl", "CREATE TABLE evil_tbl (id INTEGER PRIMARY KEY);"),
        ):
            bad_db_p = str(self.tmp_path / f"bad_{label}.db")
            JournalDB(bad_db_p)
            c_b = sqlite3.connect(bad_db_p, isolation_level=None)
            c_b.execute("PRAGMA journal_mode = DELETE;")
            c_b.execute(ddl)
            c_b.close()
            bad_bak = str(self.tmp_path / f"bad_{label}.pnlbak")
            self._pack_raw_sqlite_into_pnlbak(bad_db_p, bad_bak)
            with self.assertRaises(BackupValidationError) as cm_b:
                stage_journal_backup_restore(bad_bak, str(self.tmp_path / f"st_bad_{label}"))
            self.assertEqual(cm_b.exception.code, "disallowed_sqlite_schema", f"Failed to reject {label}")

        # 3. Legacy v1 staged self-heal + mismatched page_size (8192 -> 4096) normalized in staging
        v1_db_p = str(self.tmp_path / "legacy_v1_8k.db")
        v1_db = JournalDB(v1_db_p)
        self._seed_rich_source_db(v1_db)
        c_v1 = sqlite3.connect(v1_db_p, isolation_level=None)
        c_v1.execute("PRAGMA journal_mode = DELETE;")
        c_v1.execute("PRAGMA page_size = 8192;")
        c_v1.execute("VACUUM;")
        c_v1.execute("PRAGMA user_version = 1;")
        c_v1.close()
        v1_bak_p = str(self.tmp_path / "legacy_v1_8k.pnlbak")
        v1_bak_bytes = self._pack_raw_sqlite_into_pnlbak(v1_db_p, v1_bak_p, schema_version=1)

        staged_v1 = stage_journal_backup_restore(v1_bak_p, str(self.tmp_path / "st_v1"), target_page_size=4096)
        c_chk = sqlite3.connect(staged_v1["staged_db_path"])
        self.assertEqual(int(c_chk.execute("PRAGMA page_size;").fetchone()[0]), 4096)
        self.assertEqual(int(c_chk.execute("PRAGMA user_version;").fetchone()[0]), SCHEMA_VERSION)
        c_chk.close()

        # 4. Windows concurrent open WAL reader handle + stable SERVER_DB_ID + data_epoch 409 + pruning
        srv, ctx, t_srv, srv_dir = self._start_test_server("online_swap_srv")
        reader_conn: Optional[sqlite3.Connection] = None
        try:
            st_p0, _, raw_p0 = self._http_req(ctx.bound_port, "GET", "/api/ping")
            self.assertEqual(st_p0, 200)
            ping0 = json.loads(raw_p0)
            orig_db_id = ping0["db_id"]
            epoch1 = ping0["data_epoch"]
            self.assertTrue(bool(epoch1))

            # Hold an active WAL reader handle on live DB throughout restore
            reader_conn = sqlite3.connect(ctx.db.db_path, timeout=5.0, isolation_level=None)
            reader_conn.execute("BEGIN DEFERRED;")
            reader_conn.execute("SELECT COUNT(*) FROM trades").fetchone()

            st_imp, _, raw_imp = self._http_req(
                ctx.bound_port,
                "POST",
                "/api/settings/backup/import",
                csrf=ctx.csrf_token,
                headers={"Content-Type": "application/octet-stream"},
                body=v1_bak_bytes,
            )
            self.assertEqual(st_imp, 200, raw_imp.decode("utf-8", "replace"))
            imp_doc = json.loads(raw_imp)
            epoch2 = imp_doc["data_epoch"]
            self.assertNotEqual(epoch2, epoch1)

            reader_conn.execute("ROLLBACK;")
            reader_conn.close()
            reader_conn = None

            # Verify SERVER_DB_ID stayed 100% stable
            st_p1, _, raw_p1 = self._http_req(ctx.bound_port, "GET", "/api/ping")
            self.assertEqual(st_p1, 200)
            ping1 = json.loads(raw_p1)
            self.assertEqual(ping1["db_id"], orig_db_id)
            self.assertEqual(ping1["data_epoch"], epoch2)

            # 5. Stale data_epoch 409 guard blocks background tab from clobbering restored note & swing rules
            st_stale, _, raw_stale = self._http_req(
                ctx.bound_port,
                "POST",
                "/api/day/2026-03-10/notes",
                csrf=ctx.csrf_token,
                headers={"Content-Type": "application/json", "X-Journal-Data-Epoch": epoch1},
                body=json.dumps({"notes": "STALE TAB OVERWRITE", "tags": [], "mood_discipline": ""}).encode("utf-8"),
            )
            self.assertEqual(st_stale, 409)
            self.assertEqual(json.loads(raw_stale)["code"], "data_epoch_changed")
            self.assertEqual(ctx.db.get_day_detail("2026-03-10")["daily_note"]["notes"], "Clean ORB entry on NVDA")

            st_stale_sw, _, raw_stale_sw = self._http_req(
                ctx.bound_port,
                "POST",
                "/api/swing-rules",
                csrf=ctx.csrf_token,
                headers={"Content-Type": "application/json", "X-Journal-Data-Epoch": epoch1},
                body=json.dumps({"action": "set_ignore_swings", "enabled": True}).encode("utf-8"),
            )
            self.assertEqual(st_stale_sw, 409)
            self.assertEqual(json.loads(raw_stale_sw)["code"], "data_epoch_changed")

            # Stale data_epoch also blocks /api/ai-reviews/save and /api/ai-reviews/delete
            _write_json_atomic(ctx.journal_config_path, {"schema_version": 1, "ai_review": {"enabled": True}})
            st_stale_ai_s, _, raw_stale_ai_s = self._http_req(
                ctx.bound_port,
                "POST",
                "/api/ai-reviews/save",
                csrf=ctx.csrf_token,
                headers={"Content-Type": "application/json", "X-Journal-Data-Epoch": epoch1},
                body=json.dumps({"scope_type": "session", "date": "2026-03-10", "review_md": "stale"}).encode("utf-8"),
            )
            self.assertEqual(st_stale_ai_s, 409)
            self.assertEqual(json.loads(raw_stale_ai_s)["code"], "data_epoch_changed")

            st_stale_ai_d, _, raw_stale_ai_d = self._http_req(
                ctx.bound_port,
                "POST",
                "/api/ai-reviews/delete",
                csrf=ctx.csrf_token,
                headers={"Content-Type": "application/json", "X-Journal-Data-Epoch": epoch1},
                body=json.dumps({"review_id": 1}).encode("utf-8"),
            )
            self.assertEqual(st_stale_ai_d, 409)
            self.assertEqual(json.loads(raw_stale_ai_d)["code"], "data_epoch_changed")

            # Current epoch succeeds
            st_ok_n, _, _ = self._http_req(
                ctx.bound_port,
                "POST",
                "/api/day/2026-03-10/notes",
                csrf=ctx.csrf_token,
                headers={"Content-Type": "application/json", "X-Journal-Data-Epoch": epoch2},
                body=json.dumps({"notes": "Updated after restore", "tags": ["ok"], "mood_discipline": "Focused"}).encode("utf-8"),
            )
            self.assertEqual(st_ok_n, 200)

            # 6. External BEGIN IMMEDIATE lock aborts apply_staged_db_restore cleanly within deadline
            before_note = ctx.db.get_day_detail("2026-03-10")["daily_note"]["notes"]
            lock_conn = sqlite3.connect(ctx.db.db_path, timeout=5.0, isolation_level=None)
            try:
                lock_conn.execute("BEGIN IMMEDIATE;")
                t0 = time.monotonic()
                with self.assertRaises(JournalDBBusyError):
                    apply_staged_db_restore(ctx.db, staged_v1["staged_db_path"], busy_deadline_sec=0.35)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 4.0)
            finally:
                lock_conn.execute("ROLLBACK;")
                lock_conn.close()
            self.assertEqual(ctx.db.get_day_detail("2026-03-10")["daily_note"]["notes"], before_note)

            # 7. `.pre_restore.*.bak` pruning keeps strictly newest 5
            for _ in range(6):
                apply_staged_db_restore(ctx.db, staged_v1["staged_db_path"], journal_config_path=ctx.journal_config_path)
            bak_dir = srv_dir / JOURNAL_BACKUPS_DIR_NAME
            pre_db_files = [p.name for p in bak_dir.iterdir() if p.name.startswith("pnl_journal.db.pre_restore.") and p.name.endswith(".bak")]
            self.assertEqual(len(pre_db_files), 5)

            # 8. Single-flight maintenance coordination (409 while held)
            ok_m, _, _ = ctx.jobs.begin_maintenance("backup_export")
            self.assertTrue(ok_m)
            try:
                self.assertFalse(ctx.jobs.start_job("test", lambda: {"ok": True})[0])
                self.assertFalse(ctx.jobs.begin_ai_generation()[0])
                self.assertFalse(ctx.jobs.begin_update()[0])
                self.assertFalse(ctx.jobs.begin_shutdown()[0])
                st_pf_busy, _, _ = self._http_req(
                    ctx.bound_port,
                    "POST",
                    "/api/settings/backup/preflight",
                    csrf=ctx.csrf_token,
                    headers={"Content-Type": "application/json"},
                    body=json.dumps({"file_size": 1024}).encode("utf-8"),
                )
                self.assertEqual(st_pf_busy, 409)
                # /api/sync-schwab returns 409 during maintenance WITHOUT burning sync cooldown
                ctx.clear_sync_cooldown()
                st_sc_busy, _, _ = self._http_req(
                    ctx.bound_port,
                    "POST",
                    "/api/sync-schwab",
                    csrf=ctx.csrf_token,
                    headers={"Content-Type": "application/json"},
                    body=json.dumps({"lookback_days": 7}).encode("utf-8"),
                )
                self.assertEqual(st_sc_busy, 409)
                self.assertEqual(ctx._last_sync_ts, {})
            finally:
                ctx.jobs.finish_maintenance()

            # 9. Abrupt client disconnect mid-stream releases maintenance latch & leaves zero staging dirs
            raw_sock = socket.create_connection(("127.0.0.1", ctx.bound_port), timeout=5.0)
            try:
                req_head = (
                    f"POST /api/settings/backup/import HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{ctx.bound_port}\r\n"
                    f"X-Journal-Token: {ctx.csrf_token}\r\n"
                    f"Content-Type: application/octet-stream\r\n"
                    f"Content-Length: 50000\r\n\r\n"
                ).encode("ascii")
                raw_sock.sendall(req_head + b"PNLBAK01partial")
            finally:
                raw_sock.close()

            deadline_rel = time.monotonic() + 5.0
            while ctx.jobs.is_maintenance_running() and time.monotonic() < deadline_rel:
                time.sleep(0.05)
            self.assertFalse(ctx.jobs.is_maintenance_running())
            leftover_stage = [p.name for p in srv_dir.iterdir() if p.name.startswith(".pnlbak_stage_")]
            self.assertEqual(leftover_stage, [])

            # 10. Dashboard HTML/JS syntax & DOM ID integrity for Data & Backup tab
            st_html, _, html_raw = self._http_req(ctx.bound_port, "GET", "/")
            self.assertEqual(st_html, 200)
            html_txt = html_raw.decode("utf-8")
            m_script = re.search(r"<script>([\s\S]*?)</script>", html_txt)
            self.assertIsNotNone(m_script)
            assert m_script is not None
            js_code = m_script.group(1)
            html_before = html_txt[: m_script.start()]
            static_ids = set(re.findall(r'\bid="([^"]+)"', html_before))
            js_ids = set(re.findall(r'getElementById\(\s*"([^"]+)"\s*\)', js_code))
            self.assertEqual(js_ids - static_ids - {"dayCurveSvg"}, set())
            for req_tok in (
                'id="stabBackupBtn"',
                'id="spaneBackup"',
                'id="genOpenBackupTabBtn"',
                "encodeUtf8ToBase64",
                "TextEncoder",
                "X-Backup-Passphrase-B64",
                "X-Journal-Data-Epoch",
                "data_epoch_changed",
                "syncDataEpochOrReload",
            ):
                self.assertIn(req_tok, html_txt)
            node_bin = shutil.which("node")
            if node_bin:
                js_chk_p = self.tmp_path / "backup_ui_check.js"
                js_chk_p.write_text(js_code, encoding="utf-8")
                chk = subprocess.run([node_bin, "--check", str(js_chk_p)], capture_output=True, text=True, timeout=10.0)
                self.assertEqual(chk.returncode, 0, msg=chk.stderr)
        finally:
            if reader_conn is not None:
                try:
                    reader_conn.close()
                except Exception:
                    pass
            self._stop_test_server(srv, t_srv)


class TestIntradayCurveWebullTier1AManualExpiryAndFeeResume(SandboxedJournalTestCase):
    """Comprehensive verification for Pillars 1-4:
    - Pillar 1: Dynamic zero-crossing green/red intraday curve with unique per-SVG gradient IDs
    - Pillar 2: Shared Webull cross-source Tier-1A matcher, Tier-0 lookahead, |ft=placed tag,
                one-time startup journal_meta heal, and validated _extract_webull_best_fill_price
    - Pillar 3: Sync-proof Webull Expire @ $0.00 (defer-last + clamped), auto-supersede,
                is_flip_origin gating, 1-click undo, and CSRF + SingleFlight HTTP routes
    - Pillar 4: 14-day frontier TTL, persistent webull_incomplete_backfill_v1 resume ordering,
                calendar fee legend / Day View footnote data, and 4 Support Bundle proof counters."""

    def _mk_exec(
        self,
        acct: str,
        utc: str,
        et: str,
        sym: str,
        side: str,
        qty: str,
        price: str,
        *,
        asset_type: str = "EQUITY",
        multiplier: str = "1",
        pos_effect=None,
        comm=None,
        fees=None,
        fees_status: str = "provisional",
        source: str = "webull_csv",
        source_key: str = "",
        raw_ref: str = "",
    ) -> dict:
        sk = source_key or f"{source}|{acct}|{utc}|{sym}|{side}|{qty}|{price}|{hashlib.sha256(f'{time.time_ns()}-{sym}-{qty}-{price}'.encode()).hexdigest()[:8]}"
        return {
            "account": acct,
            "exec_time_utc": utc,
            "exec_time_et": et,
            "trade_date_et": et[:10],
            "symbol": sym,
            "underlying": sym.split()[0],
            "asset_type": asset_type,
            "multiplier": multiplier,
            "side": side,
            "pos_effect": pos_effect,
            "qty": qty,
            "price": price,
            "commission": comm,
            "fees": fees,
            "fees_status": fees_status,
            "source": source,
            "source_key": sk,
            "raw_ref": raw_ref,
        }

    def _http_req(self, port: int, method: str, path: str, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
        try:
            hdrs = dict(headers or {})
            payload = None
            if body is not None:
                payload = json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, raw
        finally:
            conn.close()

    def test_pillar1_render_intraday_curve_regimes_unique_gradients_and_markers(self) -> None:
        port = _find_consecutive_free_ports(1)
        srv, ctx = create_journal_server(
            db_path=self.db_path,
            port=port,
            config_path=str(self.tmp_path / "p1_cfg.json"),
            enforcer_running_fn=lambda: False,
        )
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        try:
            st, raw = self._http_req(port, "GET", "/")
            self.assertEqual(st, 200)
            html_txt = raw.decode("utf-8")
            m_script = re.search(r"<script>([\s\S]*?)</script>", html_txt)
            self.assertIsNotNone(m_script)
            assert m_script is not None
            js_code = m_script.group(1)

            # Static DOM ID integrity check (zero dynamic getElementById drift)
            html_before = html_txt[: m_script.start()]
            static_ids = set(re.findall(r'\bid="([^"]+)"', html_before))
            js_ids = set(re.findall(r'getElementById\(\s*"([^"]+)"\s*\)', js_code))
            self.assertEqual(js_ids - static_ids - {"dayCurveSvg"}, set())

            # Pillar 1, 3, 4 static markup & JS hooks present
            for marker in (
                "intradayCurveGradSeq",
                'gradientUnits="userSpaceOnUse"',
                "#34d399",
                "#f87171",
                "#94a3b8",
                "#64748b",
                'id="calFeeLegendStrip"',
                'id="dayTickersFootnote"',
                'id="dayPastExpiryNotice"',
                'id="dayOpenPositionsBatchWrap"',
                "/api/trades/expire-worthless",
                "/api/trades/undo-expiry",
                "Backfill 58d Fees",
                "Undo $0.00 Expiry",
            ):
                self.assertIn(marker, html_txt)

            node_bin = shutil.which("node")
            if node_bin:
                # Extract renderIntradayCurve + helpers and run in Node across all 4 regimes
                m_fn = re.search(
                    r"(let intradayCurveGradSeq = 0;[\s\S]*?function renderIntradayCurve\(points\)[\s\S]*?tip\.style\.display = \"none\"; \}\);\s*\})",
                    js_code,
                )
                self.assertIsNotNone(m_fn)
                assert m_fn is not None
                harness_js = f"""
function esc(s) {{ return String(s); }}
function fmtMoney(v, signed) {{
  const n = Number(v || 0);
  const abs = Math.abs(n).toFixed(2);
  if (signed) return (n >= 0 ? "+" : "-") + "$" + abs;
  return (n < 0 ? "-" : "") + "$" + abs;
}}
const els = {{
  daySvgHost: {{ innerHTML: "" }},
  dayChartTip: {{ style: {{ display: "" }}, textContent: "" }},
  dayCurveCaption: {{ textContent: "" }},
  dayCurveSvg: {{ addEventListener: function() {{}} }}
}};
const document = {{ getElementById: function(id) {{ return els[id] || null; }} }};
{m_fn.group(1)}
const results = {{}};
renderIntradayCurve([{{time:"09:30",pnl:0,delta:0}}, {{time:"10:00",pnl:0,delta:0}}]);
results.allZero = els.daySvgHost.innerHTML;
renderIntradayCurve([{{time:"09:30",pnl:0,delta:0}}, {{time:"09:35",pnl:0,delta:0}}, {{time:"10:00",pnl:150,delta:150}}]);
results.purePos = els.daySvgHost.innerHTML;
renderIntradayCurve([{{time:"09:30",pnl:0,delta:0}}, {{time:"10:00",pnl:-120,delta:-120}}]);
results.pureNeg = els.daySvgHost.innerHTML;
renderIntradayCurve([{{time:"09:30",pnl:0,delta:0}}, {{time:"09:45",pnl:100,delta:100}}, {{time:"10:00",pnl:-50,delta:-150}}, {{time:"10:15",pnl:0,delta:50}}, {{time:"10:30",pnl:0,delta:0}}, {{time:"11:00",pnl:80,delta:80}}]);
results.zeroCross1 = els.daySvgHost.innerHTML;
renderIntradayCurve([{{time:"09:30",pnl:0,delta:0}}, {{time:"09:45",pnl:200,delta:200}}, {{time:"10:00",pnl:-10,delta:-210}}]);
results.zeroCross2 = els.daySvgHost.innerHTML;
console.log(JSON.stringify(results));
"""
                h_path = self.tmp_path / "p1_curve_harness.js"
                h_path.write_text(harness_js, encoding="utf-8")
                run_res = subprocess.run([node_bin, str(h_path)], capture_output=True, text=True, timeout=10.0)
                self.assertEqual(run_res.returncode, 0, msg=run_res.stderr)
                out = json.loads(run_res.stdout)

                # 1. All-zero: neutral #94a3b8 stroke, no filled polygon, neutral circles
                self.assertIn('stroke="#94a3b8"', out["allZero"])
                self.assertNotIn("<polygon", out["allZero"])
                self.assertEqual(out["allZero"].count('fill="#94a3b8"'), 2)

                # 2. Pure positive: single-hue #34d399 stroke, userSpaceOnUse fill gradient, #64748b flat 0->0 overlay
                self.assertIn('stroke="#34d399"', out["purePos"])
                self.assertIn('gradientUnits="userSpaceOnUse"', out["purePos"])
                self.assertIn('stroke="#64748b"', out["purePos"])
                self.assertEqual(out["purePos"].count('fill="#94a3b8"'), 2)
                self.assertEqual(out["purePos"].count('fill="#34d399"'), 1)

                # 3. Pure negative: single-hue #f87171 stroke, userSpaceOnUse fill gradient
                self.assertIn('stroke="#f87171"', out["pureNeg"])
                self.assertIn('gradientUnits="userSpaceOnUse"', out["pureNeg"])
                self.assertEqual(out["pureNeg"].count('fill="#f87171"'), 1)

                # 4. Zero-crossing: stroke & fill gradients with hard stop at zeroY, flat 0->0 overlay, per-circle colors, unique IDs
                zc1 = out["zeroCross1"]
                zc2 = out["zeroCross2"]
                self.assertIn("dayCurveStrokeGrad_", zc1)
                self.assertIn("dayCurveFillGrad_", zc1)
                self.assertIn('stroke="#64748b"', zc1)
                self.assertEqual(zc1.count('fill="#34d399"'), 2)
                self.assertEqual(zc1.count('fill="#f87171"'), 1)
                self.assertEqual(zc1.count('fill="#94a3b8"'), 3)
                ids1 = set(re.findall(r'<linearGradient id="([^"]+)"', zc1))
                ids2 = set(re.findall(r'<linearGradient id="([^"]+)"', zc2))
                self.assertEqual(len(ids1), 2)
                self.assertEqual(len(ids2), 2)
                self.assertEqual(ids1 & ids2, set())
        finally:
            srv.shutdown()
            srv.server_close()
            t_srv.join(timeout=3.0)

    def test_pillar2_webull_tier1a_lookahead_ft_placed_startup_heal_and_best_price(self) -> None:
        from decimal import Decimal
        from broker_sync import _WEBULL_FILL_PRICE_KEYS, _extract_webull_best_fill_price, _parse_webull_api_orders
        from journal_db import _match_webull_cross_source_tier, parse_webull_orders_csv_bytes

        # 1. Pure classifier _match_webull_cross_source_tier
        self.assertEqual(
            _match_webull_cross_source_tier("100.0045", "100.00", True, False, e_diff=120.0, p_diff=1.0),
            (0, 1.0),
        )
        # Tier 1A: OTO/bracket child (p_diff=300s, e_diff=2.0s <= 5s, 2-dp API vs 4-dp CSV)
        self.assertEqual(
            _match_webull_cross_source_tier("100.0045", "100.00", True, False, e_diff=2.0, p_diff=300.0),
            (1, 2.0),
        )
        # Tier 1A blocked when CSV row used placed-time fallback (|ft=placed)
        self.assertIsNone(
            _match_webull_cross_source_tier(
                "100.0045", "100.00", True, False, e_diff=2.0, p_diff=300.0, ft_is_placed_fallback=True
            )
        )
        # Tier 1A still rejects distinct whole-cent fills ($5.01 vs $5.02)
        self.assertIsNone(
            _match_webull_cross_source_tier("5.01", "5.02", True, False, e_diff=1.0, p_diff=300.0)
        )
        # Tier 1B: e_diff=25s <= 60s exact/4-dp ULP match
        self.assertEqual(
            _match_webull_cross_source_tier("100.0000", "100.00", True, False, e_diff=25.0, p_diff=300.0),
            (2, 25.0),
        )

        # 2. CSV |ft=placed tagging on Status != FILLED with blank Filled Time
        wb_csv = (
            "Name,Symbol,Side,Status,Filled,Total Qty,Price,Avg Price,Time-in-Force,Placed Time,Filled Time\n"
            "NVDA,NVDA,Buy,Cancelled,50,100,@100.00,100.0045,DAY,11/18/2026 09:30:00 EST,\n"
            "NVDA,NVDA,Sell,Filled,50,50,@101.00,101.00,DAY,11/18/2026 09:35:00 EST,11/18/2026 09:35:02 EST\n"
        ).encode("utf-8")
        parsed_csv = parse_webull_orders_csv_bytes(wb_csv, "wb_ft.csv", account="WEBULL_AABBCCDD")
        self.assertEqual(len(parsed_csv["executions"]), 2)
        buy_csv = next(e for e in parsed_csv["executions"] if e["side"] == "BUY")
        sell_csv = next(e for e in parsed_csv["executions"] if e["side"] == "SELL")
        self.assertIn("|ft=placed", buy_csv["raw_ref"])
        self.assertNotIn("|ft=placed", sell_csv["raw_ref"])

        # 3. Validated _extract_webull_best_fill_price & _parse_webull_api_orders
        self.assertEqual(
            _WEBULL_FILL_PRICE_KEYS,
            ("filled_price", "avg_filled_price", "avg_fill_price", "filled_avg_price", "avg_price"),
        )
        self.assertEqual(
            _extract_webull_best_fill_price({"filled_price": "10.00", "avg_filled_price": "10.0045"}),
            Decimal("10.0045"),
        )
        # Inconsistent sibling (drift >= 0.01) must be rejected!
        self.assertEqual(
            _extract_webull_best_fill_price({"filled_price": "10.00", "avg_filled_price": "10.0250"}),
            Decimal("10.00"),
        )
        # 3-dp filled_price tightens tolerance to < 0.001
        self.assertEqual(
            _extract_webull_best_fill_price({"filled_price": "10.005", "avg_fill_price": "10.0054"}),
            Decimal("10.0054"),
        )
        self.assertEqual(
            _extract_webull_best_fill_price({"filled_price": "10.005", "avg_fill_price": "10.0070"}),
            Decimal("10.005"),
        )
        api_execs, _, _, _, _ = _parse_webull_api_orders(
            [
                {
                    "order_id": "ORD_PREC_1",
                    "symbol": "AAPL",
                    "instrument_type": "EQUITY",
                    "side": "BUY",
                    "status": "FILLED",
                    "filled_quantity": "10",
                    "filled_price": "200.12",
                    "avg_filled_price": "200.1234",
                    "place_time_at": "2026-11-18T14:31:00Z",
                    "filled_time_at": "2026-11-18T14:31:01Z",
                }
            ],
            canon_acct="WEBULL_AABBCCDD",
            today_et_str="2026-12-11",
        )
        self.assertEqual(len(api_execs), 1)
        self.assertEqual(api_execs[0]["price"], Decimal("200.1234"))

        # 4. Online Pass-2 Tier-0 lookahead reservation (matches offline bipartite ranking!)
        acct = "WEBULL_11223344"
        self.db.ingest_executions(
            [
                self._mk_exec(
                    acct, "2026-11-18T14:31:01Z", "2026-11-18 09:31:01", "AMD", "BUY", "100", "150.12",
                    source="webull_api", source_key="wb_api1|look_1",
                    raw_ref="webull_api:...1|placed=2026-11-18T14:31:00Z",
                    comm="0", fees="0.02", fees_status="final",
                ),
            ],
            source_label="webull_api",
        )
        # Incoming CSV batch has:
        #   Row 0: bracket child (placed 14:25:00Z, exec 14:31:02Z) -> would greedily steal look_1 via Tier 1A!
        #   Row 1: true Tier-0 twin (placed 14:31:00Z, exec 14:31:05Z) -> MUST win look_1 via Tier-0 lookahead!
        ing_res = self.db.ingest_executions(
            [
                self._mk_exec(
                    acct, "2026-11-18T14:31:02Z", "2026-11-18 09:31:02", "AMD", "BUY", "100", "150.1240",
                    source="webull_csv", source_key="wb_csv1|bracket_other",
                    raw_ref="wb.csv:L2|placed=2026-11-18T14:25:00Z",
                ),
                self._mk_exec(
                    acct, "2026-11-18T14:31:05Z", "2026-11-18 09:31:05", "AMD", "BUY", "100", "150.1233",
                    source="webull_csv", source_key="wb_csv1|true_t0",
                    raw_ref="wb.csv:L3|placed=2026-11-18T14:31:00Z",
                ),
            ],
            source_label="webull_csv",
        )
        self.assertEqual(ing_res["price_upgraded_fills"], 1)
        self.assertEqual(ing_res["new_fills"], 1)
        conn_chk = self.db._connect()
        try:
            paired_row = conn_chk.execute(
                """
                SELECT e.price, a.source_key
                  FROM executions e
                  JOIN exec_aliases a ON a.exec_id = e.exec_id AND a.source = 'webull_csv'
                 WHERE EXISTS (
                     SELECT 1 FROM exec_aliases a2 WHERE a2.exec_id = e.exec_id AND a2.source_key = 'wb_api1|look_1'
                 )
                """
            ).fetchone()
            self.assertIsNotNone(paired_row)
            self.assertEqual(paired_row["source_key"], "wb_csv1|true_t0")
            self.assertEqual(paired_row["price"], "150.1233")
        finally:
            conn_chk.close()

        # 5. Startup one-time Tier-1A self-heal + journal_meta marker on upgrading existing DBs
        upg_db_path = str(self.tmp_path / "upgrade_tier1a.db")
        db_u = JournalDB(upg_db_path)
        conn_u = db_u._connect()
        try:
            conn_u.execute("BEGIN IMMEDIATE;")
            # Seed unmerged OTO/bracket Tier-1A twin (p_diff=120s, e_diff=1s, 100.00 vs 100.0045)
            # AND a flip-origin open position with stale is_flip_origin=0, then delete marker to simulate upgrade
            raw_seed = [
                ("e_oto_csv", 1, "MSFT", "BUY", "100", "100.0045", None, None, "provisional", "webull_csv", "2026-11-18T14:31:01Z", "2026-11-18 09:31:01", "2026-11-18", "wb.csv:L2|placed=2026-11-18T14:30:00Z", "wb_csv1|oto1"),
                ("e_oto_api", 2, "MSFT", "BUY", "100", "100.00", "0", "0.02", "final", "webull_api", "2026-11-18T14:31:02Z", "2026-11-18 09:31:02", "2026-11-18", "webull_api:...1|placed=2026-11-18T14:28:00Z", "wb_api1|oto1"),
                ("e_oto_s", 3, "MSFT", "SELL", "100", "102.00", "0", "0.02", "final", "webull_api", "2026-11-18T14:35:00Z", "2026-11-18 09:35:00", "2026-11-18", "webull_api:...2|placed=2026-11-18T14:35:00Z", "wb_api1|oto2"),
                ("e_fl_b", 4, "TSLA", "BUY", "10", "300.00", "0", "0", "final", "webull_api", "2026-11-19T14:31:00Z", "2026-11-19 09:31:00", "2026-11-19", "", "wb_api1|fl1"),
                ("e_fl_s", 5, "TSLA", "SELL", "25", "305.00", "0", "0", "final", "webull_api", "2026-11-19T14:35:00Z", "2026-11-19 09:35:00", "2026-11-19", "", "wb_api1|fl2"),
            ]
            for eid, seq, sym, side, qty, prc, cm, fe, fs, src, utc, et, det, rref, sk in raw_seed:
                conn_u.execute(
                    """
                    INSERT INTO executions (
                        exec_id, account, exec_time_utc, exec_time_et, trade_date_et,
                        source_seq, symbol, underlying, asset_type, multiplier,
                        side, pos_effect, qty, price, commission, fees, fees_status, source, raw_ref
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'EQUITY', '1', ?, NULL, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (eid, acct, utc, et, det, seq, sym, sym, side, qty, prc, cm, fe, fs, src, rref),
                )
                conn_u.execute(
                    "INSERT INTO exec_aliases (source, source_key, exec_id, created_at_utc) VALUES (?, ?, ?, ?)",
                    (src, sk, eid, "2026-11-19T15:00:00Z"),
                )
            conn_u.execute("DELETE FROM journal_meta WHERE meta_key = 'webull_tier1a_self_heal_v1'")
            conn_u.execute("COMMIT;")
        finally:
            conn_u.close()

        healed_u = JournalDB(upg_db_path)
        hm_u = healed_u.last_webull_dedup_heal
        self.assertEqual(hm_u["healed_duplicates"], 1)
        self.assertEqual(hm_u["tier1a_exec_time_matches"], 1)
        self.assertEqual(hm_u["tier1_exec_time_matches"], 1)
        self.assertTrue(hm_u["rebuilt"])
        self.assertTrue(hm_u["backup_path"] and os.path.isfile(hm_u["backup_path"]))
        d18_u = healed_u.get_day_detail("2026-11-18", account=acct)
        self.assertEqual(len(d18_u["trades"]), 1)
        self.assertAlmostEqual(d18_u["trades"][0]["avg_entry"], 100.0045, places=4)
        # Flip-origin open TSLA position stamped automatically!
        d19_u = healed_u.get_day_detail("2026-11-19", account=acct)
        self.assertEqual(len(d19_u["open_positions"]), 1)
        self.assertTrue(d19_u["open_positions"][0]["is_flip_origin"])

        # Re-open on clean DB with marker present -> fast noop, zero rebuild, zero new backup
        healed_u2 = JournalDB(upg_db_path)
        self.assertEqual(healed_u2.last_webull_dedup_heal["healed_duplicates"], 0)
        self.assertFalse(healed_u2.last_webull_dedup_heal["rebuilt"])
        self.assertIsNone(healed_u2.last_webull_dedup_heal["backup_path"])

        # Also test marker-only one-time upgrade rebuild (0 merges, existing open flip trade) -> rebuilds once with ZERO backup!
        conn_m = healed_u2._connect()
        try:
            conn_m.execute("BEGIN IMMEDIATE;")
            conn_m.execute("UPDATE trades SET is_flip_origin = 0")
            conn_m.execute("DELETE FROM journal_meta WHERE meta_key = 'webull_tier1a_self_heal_v1'")
            conn_m.execute("COMMIT;")
        finally:
            conn_m.close()
        healed_u3 = JournalDB(upg_db_path)
        self.assertEqual(healed_u3.last_webull_dedup_heal["healed_duplicates"], 0)
        self.assertTrue(healed_u3.last_webull_dedup_heal["rebuilt"])
        self.assertIsNone(healed_u3.last_webull_dedup_heal["backup_path"])
        self.assertTrue(healed_u3.get_day_detail("2026-11-19", account=acct)["open_positions"][0]["is_flip_origin"])

    def test_pillar3_manual_option_expiry_defer_last_clamped_autosupersede_undo_and_http(self) -> None:
        from journal_db import DIAG_ALLOWED_SOURCES, classify_import_target_kind, extract_canonical_option_expiry_date

        # 1. Option expiry date extraction & closed enum registration
        self.assertEqual(extract_canonical_option_expiry_date("SPY 261120C600", "OPTION"), "2026-11-20")
        self.assertEqual(extract_canonical_option_expiry_date("SPXW 261204P5950.5", "OPTION"), "2026-12-04")
        self.assertIsNone(extract_canonical_option_expiry_date("SPY 261120C600", "EQUITY"))
        self.assertIsNone(extract_canonical_option_expiry_date("SPY 260230C600", "OPTION"))
        self.assertIn("manual_expiry", DIAG_ALLOWED_SOURCES)
        self.assertEqual(classify_import_target_kind("manual_expiry"), "manual_expiry")

        wb_acct = "WEBULL_55667788"
        sc_acct = "SCHWAB_123"
        self.db.ingest_executions(
            [
                # Past-expiry Webull Long option (5 contracts @ $1.20 -> -$600 impact)
                self._mk_exec(
                    wb_acct, "2026-11-18T14:35:00Z", "2026-11-18 09:35:00", "SPY 261120C600", "BUY", "5", "1.20",
                    asset_type="OPTION", multiplier="100", source="webull_csv", source_key="wb_exp_l1",
                ),
                # Past-expiry Webull Short option (2 contracts @ $0.80 -> +$160 impact)
                self._mk_exec(
                    wb_acct, "2026-11-18T14:40:00Z", "2026-11-18 09:40:00", "QQQ 261120P500", "SELL", "2", "0.80",
                    asset_type="OPTION", multiplier="100", source="webull_csv", source_key="wb_exp_s1",
                ),
                # Future-expiry Webull option (not eligible!)
                self._mk_exec(
                    wb_acct, "2026-11-18T14:45:00Z", "2026-11-18 09:45:00", "IWM 291221C250", "BUY", "1", "2.00",
                    asset_type="OPTION", multiplier="100", source="webull_csv", source_key="wb_exp_fut",
                ),
                # Past-expiry Schwab option (not eligible — strictly WEBULL_%!)
                self._mk_exec(
                    sc_acct, "2026-11-18T14:50:00Z", "2026-11-18 09:50:00", "SPY 261120P580", "BUY", "1", "1.00",
                    asset_type="OPTION", multiplier="100", source="tos_csv", source_key="sc_exp_1",
                ),
                # Webull Equity (not eligible!)
                self._mk_exec(
                    wb_acct, "2026-11-18T14:55:00Z", "2026-11-18 09:55:00", "NVDA", "BUY", "10", "120.00",
                    asset_type="EQUITY", multiplier="1", source="webull_csv", source_key="wb_eq_1",
                ),
            ],
            source_label="webull_csv",
        )

        day_open = self.db.get_day_detail("2026-11-20")["open_positions"]
        by_sym = {op["symbol"]: op for op in day_open}
        self.assertTrue(by_sym["SPY 261120C600"]["can_expire_worthless"])
        self.assertEqual(by_sym["SPY 261120C600"]["expiry_date_et"], "2026-11-20")
        self.assertAlmostEqual(by_sym["SPY 261120C600"]["estimated_expiry_pnl"], -600.00, places=2)
        self.assertTrue(by_sym["QQQ 261120P500"]["can_expire_worthless"])
        self.assertAlmostEqual(by_sym["QQQ 261120P500"]["estimated_expiry_pnl"], 160.00, places=2)
        self.assertFalse(by_sym["IWM 291221C250"]["can_expire_worthless"])
        self.assertFalse(by_sym["SPY 261120P580"]["can_expire_worthless"])
        self.assertFalse(by_sym["NVDA"]["can_expire_worthless"])

        spy_tid = by_sym["SPY 261120C600"]["trade_id"]
        self.db.save_trade_annotation(spy_tid, notes="Lotto call expired", tags=["0dte"])

        # Strict validation rejects non-Webull, future-expiry, and equities
        for bad_sym in ("IWM 291221C250", "SPY 261120P580", "NVDA"):
            with self.assertRaises(ValueError):
                self.db.expire_open_option_trades([by_sym[bad_sym]["trade_id"]], today_et_str="2026-12-11")

        # Expire SPY 261120C600 via HTTP API with CSRF + data_epoch + SingleFlight guards
        port = _find_consecutive_free_ports(1)
        srv, ctx = create_journal_server(
            db_path=self.db_path,
            port=port,
            config_path=str(self.tmp_path / "p3_cfg.json"),
            enforcer_running_fn=lambda: False,
        )
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        try:
            hdrs_ok = {
                "X-Journal-Token": ctx.csrf_token,
                "X-Journal-Data-Epoch": ctx.data_epoch,
                "Origin": f"http://127.0.0.1:{port}",
            }
            # Missing CSRF -> 403
            st_no_csrf, _ = self._http_req(port, "POST", "/api/trades/expire-worthless", {"trade_ids": [spy_tid]})
            self.assertEqual(st_no_csrf, 403)
            # Stale data_epoch -> 409
            st_stale, _ = self._http_req(
                port, "POST", "/api/trades/expire-worthless", {"trade_ids": [spy_tid]},
                headers={**hdrs_ok, "X-Journal-Data-Epoch": "stale_epoch"},
            )
            self.assertEqual(st_stale, 409)
            # Active SingleFlight maintenance -> 409
            ok_m, _, _ = ctx.jobs.begin_maintenance("backup_export")
            self.assertTrue(ok_m)
            try:
                st_busy, _ = self._http_req(
                    port, "POST", "/api/trades/expire-worthless", {"trade_ids": [spy_tid]}, headers=hdrs_ok
                )
                self.assertEqual(st_busy, 409)
            finally:
                ctx.jobs.finish_maintenance()

            # Valid expire -> 200
            st_exp, raw_exp = self._http_req(
                port, "POST", "/api/trades/expire-worthless", {"trade_ids": [spy_tid]}, headers=hdrs_ok
            )
            self.assertEqual(st_exp, 200, msg=raw_exp.decode("utf-8", errors="replace"))
            exp_doc = json.loads(raw_exp)
            self.assertEqual(exp_doc["expired_count"], 1)

            # Verify closed trade on 2026-11-20 with exact -$600 PnL, preserved note, has_manual_expiry=True
            d20 = ctx.db.get_day_detail("2026-11-20", account=wb_acct)
            self.assertEqual(len(d20["trades"]), 1)
            tr_closed = d20["trades"][0]
            self.assertEqual(tr_closed["trade_id"], spy_tid)
            self.assertAlmostEqual(tr_closed["net_pnl"], -600.00, places=2)
            self.assertEqual(tr_closed["notes"], "Lotto call expired")
            self.assertTrue(tr_closed["has_manual_expiry"])
            self.assertEqual(tr_closed["exit_time_et"], "2026-11-20 16:15:00")

            # Immediate sequential Undo via HTTP -> 200 (zero maintenance-lock race!)
            st_undo, raw_undo = self._http_req(
                port, "POST", "/api/trades/undo-expiry", {"trade_id": spy_tid}, headers=hdrs_ok
            )
            self.assertEqual(st_undo, 200, msg=raw_undo.decode("utf-8", errors="replace"))
            self.assertTrue(json.loads(raw_undo)["undone"])
            # Position restored to OPEN with zero closed trades on 2026-11-20
            d20_after_undo = ctx.db.get_day_detail("2026-11-20", account=wb_acct)
            self.assertEqual(len(d20_after_undo["trades"]), 0)
            self.assertTrue(any(op["trade_id"] == spy_tid for op in d20_after_undo["open_positions"]))

            # Re-expire SPY 261120C600, then test defer-last + clamped on late real SELL 3 on 2026-11-19!
            st_exp2, _ = self._http_req(
                port, "POST", "/api/trades/expire-worthless", {"trade_ids": [spy_tid]}, headers=hdrs_ok
            )
            self.assertEqual(st_exp2, 200)
        finally:
            srv.shutdown()
            srv.server_close()
            t_srv.join(timeout=3.0)

        # Late partial close of 3 contracts @ $1.50 arrives after manual expiry of 5 contracts:
        # Defer-last processes real SELL 3 first (+$90 on 2026-11-19), then clamps manual_expiry 5 -> 2 (-$240 on 2026-11-20)!
        self.db.ingest_executions(
            [
                self._mk_exec(
                    wb_acct, "2026-11-19T15:00:00Z", "2026-11-19 10:00:00", "SPY 261120C600", "SELL", "3", "1.50",
                    asset_type="OPTION", multiplier="100", source="webull_csv", source_key="wb_late_sell3",
                ),
            ],
            source_label="webull_csv",
        )
        rb_clamped = self.db.rebuild_trades()
        self.assertEqual(rb_clamped["orphan_closes"], 0)
        self.assertEqual(rb_clamped["manual_expiry_clamped"], 1)
        self.assertAlmostEqual(self.db.get_day_detail("2026-11-19", account=wb_acct)["summary"]["day_pnl"], 90.00, places=2)
        self.assertAlmostEqual(self.db.get_day_detail("2026-11-20", account=wb_acct)["summary"]["day_pnl"], -240.00, places=2)

        # Auto-supersede: real broker $0 TO CLOSE option fill deletes synthetic manual_expiry automatically!
        self.db.ingest_executions(
            [
                self._mk_exec(
                    wb_acct, "2026-11-20T21:15:00Z", "2026-11-20 16:15:00", "SPY 261120C600", "SELL", "2", "0",
                    asset_type="OPTION", multiplier="100", pos_effect="TO CLOSE",
                    comm="0", fees="0", fees_status="final", source="webull_api", source_key="wb_real_exp_0",
                ),
            ],
            source_label="webull_api",
        )
        dh_post_sup = self.db.get_diagnostic_db_health()
        self.assertEqual(dh_post_sup["manual_expiry_count"], 0)
        self.assertEqual(dh_post_sup["quarantined_count"], 0)
        self.assertAlmostEqual(self.db.get_day_detail("2026-11-20", account=wb_acct)["summary"]["day_pnl"], -240.00, places=2)

    def test_pillar4_persistent_58d_resume_legend_footnote_and_support_bundle_counters(self) -> None:
        self.assertEqual(WebullSyncAdapter.FRONTIER_TTL_SEC, 14 * 86400)

        cfg_p = self.tmp_path / "wb_p4_cfg.json"
        raw_aid = "WB_P4_ACCT_1"
        canon_wb = canonicalize_webull_account(raw_aid)
        cfg_p.write_text(
            json.dumps(
                {
                    "brokers": {
                        "WEBULL": {
                            "app_key": "wb_app_key_p4_test_123456",
                            "app_secret": "wb_app_sec_p4_test_123456",
                            "selected_account_id": raw_aid,
                            "cached_accounts": [{"id": raw_aid, "label": "Webull Cash (...0404)"}],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        # 1. 58d backfill Run 1 on Dec 05 hits 429 on 3rd window -> persists webull_incomplete_backfill_v1
        now_day1 = dt.datetime(2026, 12, 5, 16, 0, 0, tzinfo=dt.timezone.utc)

        class _FakeDT1(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return now_day1 if tz is not None else now_day1.replace(tzinfo=None)

        run1_reqs: list[tuple] = []

        def _mock_r1(_uri: str, params: dict, _hdrs: dict):
            run1_reqs.append((params.get("start_date"), params.get("end_date")))
            if len(run1_reqs) >= 3:
                return 429, {"msg": "rate limited"}
            return 200, {"has_next": False, "data": []}

        ad1 = WebullSyncAdapter(
            config_path=str(cfg_p), http_get_fn=_mock_r1, enforcer_running_fn=lambda: False, sleep_fn=lambda _s: None
        )
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-05"), mock.patch("broker_sync.dt.datetime", _FakeDT1):
            res1 = ad1.sync_recent(self.db, lookback_days=58)
        self.assertEqual(res1["status"], "partial_rate_limited")

        # Verify webull_incomplete_backfill_v1 persisted in journal_meta
        conn_m = self.db._connect()
        try:
            inc_row = conn_m.execute(
                "SELECT meta_value FROM journal_meta WHERE meta_key = 'webull_incomplete_backfill_v1'"
            ).fetchone()
            self.assertIsNotNone(inc_row)
            inc_doc = json.loads(inc_row["meta_value"])
            self.assertIn(canon_wb, inc_doc)
            self.assertGreaterEqual(len(inc_doc[canon_wb]), 2)
            first_failed_range = (inc_doc[canon_wb][0][0], inc_doc[canon_wb][0][1])
        finally:
            conn_m.close()

        # 2. 5 days later (Dec 10, > 24h but <= 14d TTL!):
        #    - Routine 7d sync does NOT expand into 58d or wipe webull_incomplete_backfill_v1!
        #    - 58d resume prioritizes failed older incomplete windows IMMEDIATELY after Window 0!
        now_day6 = dt.datetime(2026, 12, 10, 16, 0, 0, tzinfo=dt.timezone.utc)

        class _FakeDT6(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return now_day6 if tz is not None else now_day6.replace(tzinfo=None)

        r7_reqs: list[tuple] = []

        def _mock_7d(_uri: str, params: dict, _hdrs: dict):
            r7_reqs.append((params.get("start_date"), params.get("end_date")))
            return 200, {"has_next": False, "data": []}

        ad_7d = WebullSyncAdapter(
            config_path=str(cfg_p), http_get_fn=_mock_7d, enforcer_running_fn=lambda: False, sleep_fn=lambda _s: None
        )
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"), mock.patch("broker_sync.dt.datetime", _FakeDT6):
            res_7d = ad_7d.sync_recent(self.db, lookback_days=7)
        self.assertTrue(res_7d["ok"])
        self.assertEqual(len(r7_reqs), 1)

        run2_reqs: list[tuple] = []

        def _mock_r2(_uri: str, params: dict, _hdrs: dict):
            run2_reqs.append((params.get("start_date"), params.get("end_date")))
            return 200, {"has_next": False, "data": []}

        ad2 = WebullSyncAdapter(
            config_path=str(cfg_p), http_get_fn=_mock_r2, enforcer_running_fn=lambda: False, sleep_fn=lambda _s: None
        )
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"), mock.patch("broker_sync.dt.datetime", _FakeDT6):
            res2 = ad2.sync_recent(self.db, lookback_days=58)
        self.assertTrue(res2["ok"])
        self.assertEqual(res2["status"], "synced")
        self.assertGreaterEqual(res2["sync_stats"]["prioritized_incomplete_windows"], 1)
        # Request 0 is Window 0 (omitted dates); Request 1 MUST start with the prioritized failed older window!
        self.assertIsNone(run2_reqs[0][0])
        self.assertEqual(run2_reqs[1][0], first_failed_range[0])

        # After clean completion, webull_incomplete_backfill_v1 for canon_wb is cleared!
        conn_m2 = self.db._connect()
        try:
            inc_row2 = conn_m2.execute(
                "SELECT meta_value FROM journal_meta WHERE meta_key = 'webull_incomplete_backfill_v1'"
            ).fetchone()
            inc_doc2 = json.loads(inc_row2["meta_value"]) if inc_row2 else {}
            self.assertNotIn(canon_wb, inc_doc2)
        finally:
            conn_m2.close()

        # 3. Seed Calendar/Day footnote data + all 4 Support Bundle proof counters
        self.db.ingest_executions(
            [
                # Closed Webull CSV-only trade (missing regulatory fees -> unavailable) on 2026-12-08
                self._mk_exec(canon_wb, "2026-12-08T14:35:00Z", "2026-12-08 09:35:00", "AAPL", "BUY", "10", "220.00", source="webull_csv"),
                self._mk_exec(canon_wb, "2026-12-08T14:40:00Z", "2026-12-08 09:40:00", "AAPL", "SELL", "10", "222.00", source="webull_csv"),
                # Closed unpaired 2-dp Webull API-only trade older than 2d (2026-12-01)
                self._mk_exec(
                    canon_wb, "2026-12-01T14:35:00Z", "2026-12-01 09:35:00", "META", "BUY", "5", "500.00",
                    comm="0", fees="0.02", fees_status="final", source="webull_api",
                ),
                self._mk_exec(
                    canon_wb, "2026-12-01T14:40:00Z", "2026-12-01 09:40:00", "META", "SELL", "5", "505.00",
                    comm="0", fees="0.02", fees_status="final", source="webull_api",
                ),
                # Open past-expiry Webull option (counted in open_past_expiry_options_count)
                self._mk_exec(
                    canon_wb, "2026-11-18T14:35:00Z", "2026-11-18 09:35:00", "SPY 261120C610", "BUY", "2", "1.10",
                    asset_type="OPTION", multiplier="100", source="webull_csv",
                ),
                # Second past-expiry option that we expire via manual_expiry (manual_expiry_count == 1)
                self._mk_exec(
                    canon_wb, "2026-11-18T14:36:00Z", "2026-11-18 09:36:00", "SPY 261120C615", "BUY", "1", "0.50",
                    asset_type="OPTION", multiplier="100", source="webull_csv",
                ),
                # Flip-origin open trade (open_flip_origin_count == 1)
                self._mk_exec(canon_wb, "2026-12-02T14:35:00Z", "2026-12-02 09:35:00", "AMD", "BUY", "10", "140.00", source="webull_csv"),
                self._mk_exec(canon_wb, "2026-12-02T14:40:00Z", "2026-12-02 09:40:00", "AMD", "SELL", "25", "142.00", source="webull_csv"),
            ],
            source_label="webull_csv",
        )
        ops_18 = self.db.get_day_detail("2026-11-20")["open_positions"]
        t615 = next(op["trade_id"] for op in ops_18 if op["symbol"] == "SPY 261120C615")
        self.db.expire_open_option_trades([t615], today_et_str="2026-12-11")

        # Day View has_webull_2dp_api_only_fills flag
        self.assertTrue(self.db.get_day_detail("2026-12-01")["has_webull_2dp_api_only_fills"])
        self.assertFalse(self.db.get_day_detail("2026-12-08")["has_webull_2dp_api_only_fills"])

        # Diagnostic DB health + Support Bundle proof counters
        with mock.patch("journal_db.now_et_date_str", return_value="2026-12-11"):
            dh = self.db.get_diagnostic_db_health()
        self.assertEqual(dh["open_past_expiry_options_count"], 1)
        self.assertEqual(dh["open_flip_origin_count"], 1)
        self.assertEqual(dh["unpaired_webull_older_than_2d_count"], 2)
        self.assertEqual(dh["manual_expiry_count"], 1)

        # HTTP /api/calendar enforcer_running + missing_webull_fee_days_58d & Support Bundle
        port = _find_consecutive_free_ports(1)
        srv, ctx = create_journal_server(
            db_path=self.db_path,
            port=port,
            config_path=str(cfg_p),
            enforcer_running_fn=lambda: True,
        )
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        try:
            hdrs = {"X-Journal-Token": ctx.csrf_token, "Origin": f"http://127.0.0.1:{port}"}
            with mock.patch("journal_db.now_et_date_str", return_value="2026-12-11"):
                st_c, raw_c = self._http_req(port, "GET", "/api/calendar?year=2026&month=12", headers=hdrs)
            self.assertEqual(st_c, 200)
            cal_doc = json.loads(raw_c)
            self.assertTrue(cal_doc["enforcer_running"])
            self.assertGreaterEqual(cal_doc["missing_webull_fee_days"], 1)
            self.assertGreaterEqual(cal_doc["missing_webull_fee_days_58d"], 1)

            with mock.patch("journal_db.now_et_date_str", return_value="2026-12-11"):
                st_b, raw_b = self._http_req(port, "POST", "/api/diagnostics/bundle", {"user_note": ""}, headers=hdrs)
            self.assertEqual(st_b, 200)
            bun_txt = raw_b.decode("utf-8")
            bun_doc = json.loads(bun_txt)["bundle"]
            dbh = bun_doc["database_health"]
            self.assertEqual(dbh["open_past_expiry_options_count"], 1)
            self.assertEqual(dbh["open_flip_origin_count"], 1)
            self.assertEqual(dbh["unpaired_webull_older_than_2d_count"], 2)
            self.assertEqual(dbh["manual_expiry_count"], 1)
            # Zero-leak check: no tickers or raw account ID in bundle
            self.assertNotIn("SPY 261120C610", bun_txt)
            self.assertNotIn(raw_aid, bun_txt)
        finally:
            srv.shutdown()
            srv.server_close()
            t_srv.join(timeout=3.0)

    def test_cold_audit_regressions_h1_h2_h3_h4_m1_m2_l1_l4(self) -> None:
        from decimal import Decimal
        from broker_sync import _extract_webull_best_fill_price, _parse_webull_api_orders

        # H1 + L1: Unparseable secondary price placeholder ("-", "MARKET") must never raise or drop order,
        # and third key must also satisfy `< 10^-max(2, scale(best_d))` consistency with best_d!
        self.assertEqual(
            _extract_webull_best_fill_price({"filled_price": "100.12", "avg_price": "-", "avg_fill_price": "MARKET"}),
            Decimal("100.12"),
        )
        self.assertEqual(
            _extract_webull_best_fill_price({"filled_price": "10.00", "avg_filled_price": "10.002", "avg_price": "10.0099"}),
            Decimal("10.002"),
        )
        ex_h1, _, _, _, had_err_h1 = _parse_webull_api_orders(
            [
                {
                    "order_id": "ORD_H1_SAFE",
                    "symbol": "NVDA",
                    "instrument_type": "EQUITY",
                    "side": "BUY",
                    "status": "FILLED",
                    "filled_quantity": "10",
                    "filled_price": "100.12",
                    "avg_price": "-",
                    "place_time_at": "2026-11-18T14:31:00Z",
                    "filled_time_at": "2026-11-18T14:31:01Z",
                }
            ],
            canon_acct="WEBULL_AABBCCDD",
            today_et_str="2026-12-11",
        )
        self.assertFalse(had_err_h1)
        self.assertEqual(len(ex_h1), 1)
        self.assertEqual(ex_h1[0]["price"], Decimal("100.12"))

        # H2: Single mixed batch containing both webull_api and webull_csv merges into 1 execution (not 2 duplicates!)
        acct = "WEBULL_99887766"
        mix_res = self.db.ingest_executions(
            [
                self._mk_exec(
                    acct, "2026-11-18T14:31:01Z", "2026-11-18 09:31:01", "PLTR", "BUY", "50", "60.12",
                    comm="0", fees="0.02", fees_status="final", source="webull_api", source_key="wb_api1|mix1",
                    raw_ref="webull_api:...1|placed=2026-11-18T14:31:00Z",
                ),
                self._mk_exec(
                    acct, "2026-11-18T14:31:01Z", "2026-11-18 09:31:01", "PLTR", "BUY", "50", "60.1234",
                    source="webull_csv", source_key="wb_csv1|mix1",
                    raw_ref="wb.csv:L2|placed=2026-11-18T14:31:00Z",
                ),
            ],
            source_label="mixed_csv",
        )
        self.assertEqual(mix_res["new_fills"], 1)
        self.assertEqual(mix_res["price_upgraded_fills"], 1)

        # M2: Pass-1A exact-alias webull_api re-sync must NOT overwrite CSV-verified exact price
        self.db.ingest_executions(
            [
                self._mk_exec(
                    acct, "2026-11-18T14:40:01Z", "2026-11-18 09:40:01", "AAPL", "BUY", "10", "200",
                    source="webull_csv", source_key="wb_csv1|m2_exact",
                    raw_ref="wb.csv:L3|placed=2026-11-18T14:40:00Z",
                ),
            ],
            source_label="webull_csv",
        )
        self.db.ingest_executions(
            [
                self._mk_exec(
                    acct, "2026-11-18T14:40:01Z", "2026-11-18 09:40:01", "AAPL", "BUY", "10", "200.00",
                    comm="0", fees="0.01", fees_status="final", source="webull_api", source_key="wb_api1|m2_exact",
                    raw_ref="webull_api:...2|placed=2026-11-18T14:40:00Z",
                ),
            ],
            source_label="webull_api",
        )
        m2_res = self.db.ingest_executions(
            [
                self._mk_exec(
                    acct, "2026-11-18T14:40:01Z", "2026-11-18 09:40:01", "AAPL", "BUY", "10", "200.0045",
                    comm="0", fees="0.01", fees_status="final", source="webull_api", source_key="wb_api1|m2_exact",
                    raw_ref="webull_api:...2|placed=2026-11-18T14:40:00Z",
                ),
            ],
            source_label="webull_api",
        )
        self.assertEqual(m2_res["price_upgraded_fills"], 0)

        # H3 + H4: Shorter 30d sync preserves older days 31..58 incomplete ranges, and shifted 58d resume
        # deduplicates overlapping tail windows so requests never amplify across multi-day resumes!
        cfg_h = self.tmp_path / "wb_h34_cfg.json"
        raw_h = "WB_H34_ACCT"
        canon_h = canonicalize_webull_account(raw_h)
        cfg_h.write_text(
            json.dumps(
                {
                    "brokers": {
                        "WEBULL": {
                            "app_key": "wb_app_key_h34_test_1234",
                            "app_secret": "wb_app_sec_h34_test_1234",
                            "selected_account_id": raw_h,
                            "cached_accounts": [{"id": raw_h, "label": "Webull H34"}],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        now_d1 = dt.datetime(2026, 12, 5, 16, 0, 0, tzinfo=dt.timezone.utc)

        class _DT1(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return now_d1 if tz is not None else now_d1.replace(tzinfo=None)

        c1 = [0]

        def _mock_fail_early(_u, _p, _h):
            c1[0] += 1
            return (429, {"msg": "rl"}) if c1[0] >= 3 else (200, {"has_next": False, "data": []})

        ad_h1 = WebullSyncAdapter(
            config_path=str(cfg_h), http_get_fn=_mock_fail_early, enforcer_running_fn=lambda: False, sleep_fn=lambda _s: None
        )
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-05"), mock.patch("broker_sync.dt.datetime", _DT1):
            ad_h1.sync_recent(self.db, lookback_days=58)

        # Run a clean 30d sync on Dec 10 -> MUST preserve older Oct/early-Nov incomplete ranges (< 2026-11-11)!
        now_d6 = dt.datetime(2026, 12, 10, 16, 0, 0, tzinfo=dt.timezone.utc)

        class _DT6(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return now_d6 if tz is not None else now_d6.replace(tzinfo=None)

        ad_30 = WebullSyncAdapter(
            config_path=str(cfg_h),
            http_get_fn=lambda _u, _p, _h: (200, {"has_next": False, "data": []}),
            enforcer_running_fn=lambda: False,
            sleep_fn=lambda _s: None,
        )
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"), mock.patch("broker_sync.dt.datetime", _DT6):
            r30 = ad_30.sync_recent(self.db, lookback_days=30)
        self.assertTrue(r30["ok"])

        conn_h = self.db._connect()
        try:
            inc_after_30 = json.loads(
                conn_h.execute("SELECT meta_value FROM journal_meta WHERE meta_key = 'webull_incomplete_backfill_v1'").fetchone()["meta_value"]
            )
            self.assertIn(canon_h, inc_after_30)
            self.assertTrue(any(ent[1] < "2026-11-11" for ent in inc_after_30[canon_h]))
        finally:
            conn_h.close()

        # Now run a 58d sync on Dec 10 and verify total requests do NOT amplify (<= 11 windows, zero redundant covered tail!)
        r58_calls: list[tuple] = []

        def _mock_count_58(_u, params, _h):
            r58_calls.append((params.get("start_date"), params.get("end_date")))
            return 200, {"has_next": False, "data": []}

        ad_58 = WebullSyncAdapter(
            config_path=str(cfg_h), http_get_fn=_mock_count_58, enforcer_running_fn=lambda: False, sleep_fn=lambda _s: None
        )
        with mock.patch("broker_sync.now_et_date_str", return_value="2026-12-10"), mock.patch("broker_sync.dt.datetime", _DT6):
            r58 = ad_58.sync_recent(self.db, lookback_days=58)
        self.assertTrue(r58["ok"])
        self.assertLessEqual(len(r58_calls), 8)  # 30d already covered recent half; only W0 + older gaps queried!

        # M1: Excluded swing option closed via manual_expiry carries has_manual_expiry=True in excluded_trades
        self.db.set_ignore_swing_trades(True)
        self.db.ingest_executions(
            [
                self._mk_exec(
                    acct, "2026-11-18T14:35:00Z", "2026-11-18 09:35:00", "QQQ 261120C510", "BUY", "1", "1.50",
                    asset_type="OPTION", multiplier="100", source="webull_csv", source_key="wb_m1_opt",
                ),
            ],
            source_label="webull_csv",
        )
        m1_tid = next(
            op["trade_id"] for op in self.db.get_day_detail("2026-11-20", account=acct)["open_positions"]
            if op["symbol"] == "QQQ 261120C510"
        )
        self.db.expire_open_option_trades([m1_tid], today_et_str="2026-12-11")
        d20_m1 = self.db.get_day_detail("2026-11-20", account=acct)
        self.assertEqual(len(d20_m1["trades"]), 0)
        excl_hit = next(et for et in d20_m1["excluded_trades"] if et["trade_id"] == m1_tid)
        self.assertTrue(excl_hit["has_manual_expiry"])
        self.db.undo_manual_option_expiry(m1_tid)
        self.db.set_ignore_swing_trades(False)

        # L4: manual_expiry created under WEBULL_DEFAULT -> rekeyed -> re-expired updates existing row (no duplicate!)
        rekey_target = "WEBULL_1234ABCD"
        self.db.ingest_executions(
            [
                self._mk_exec(
                    "WEBULL_DEFAULT", "2026-11-18T14:35:00Z", "2026-11-18 09:35:00", "IWM 261120C220", "BUY", "2", "1.00",
                    asset_type="OPTION", multiplier="100", source="webull_csv", source_key="wb_l4_1",
                ),
            ],
            source_label="webull_csv",
        )
        l4_tid = next(
            op["trade_id"] for op in self.db.get_day_detail("2026-11-20", account="WEBULL_DEFAULT")["open_positions"]
            if op["symbol"] == "IWM 261120C220"
        )
        self.db.expire_open_option_trades([l4_tid], today_et_str="2026-12-11")
        self.db.rekey_account("WEBULL_DEFAULT", rekey_target)
        # Add another 3 contracts so 3 remain open after the existing 2-contract manual_expiry
        self.db.ingest_executions(
            [
                self._mk_exec(
                    rekey_target, "2026-11-19T14:35:00Z", "2026-11-19 09:35:00", "IWM 261120C220", "BUY", "3", "0.80",
                    asset_type="OPTION", multiplier="100", source="webull_csv", source_key="wb_l4_2",
                ),
            ],
            source_label="webull_csv",
        )
        l4_tid2 = next(
            op["trade_id"] for op in self.db.get_day_detail("2026-11-20", account=rekey_target)["open_positions"]
            if op["symbol"] == "IWM 261120C220"
        )
        self.db.expire_open_option_trades([l4_tid2], today_et_str="2026-12-11")
        conn_l4 = self.db._connect()
        try:
            me_cnt = conn_l4.execute(
                "SELECT COUNT(*) AS c, SUM(CAST(qty AS REAL)) AS q FROM executions WHERE account = ? AND symbol = 'IWM 261120C220' AND source = 'manual_expiry'",
                (rekey_target,),
            ).fetchone()
            self.assertEqual(int(me_cnt["c"]), 1)
            self.assertAlmostEqual(float(me_cnt["q"]), 5.0, places=4)
        finally:
            conn_l4.close()


def _iter_suite_tests(suite: unittest.TestSuite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _iter_suite_tests(item)
        else:
            yield item


def _make_worker_port_finder(slot_idx: int):
    base_start = 28910 + (int(slot_idx) * 300)
    base_end = base_start + 280

    def _slot_find_consecutive_free_ports(count: int = 2) -> int:
        for rng in (range(base_start, base_end, count + 1), range(35000, 39000, count + 1)):
            for base_p in rng:
                if all(_can_exclusively_bind_loopback(base_p + offset) for offset in range(count)):
                    return base_p
        raise RuntimeError(f"Could not locate {count} consecutive free loopback ports for worker {slot_idx}")

    return _slot_find_consecutive_free_ports


def _cli_main(argv: list[str] | None = None) -> int:
    import argparse
    import concurrent.futures
    import io

    raw_args = list(sys.argv[1:] if argv is None else argv)
    env_quiet = os.environ.get("PNL_TEST_QUIET", "").strip() == "1"

    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("-j", "--jobs", default=None)
    parser.add_argument("-q", "--quiet", action="store_true", default=env_quiet)
    parser.add_argument("-k", dest="patterns", action="append", default=[])
    parser.add_argument("-v", "--verbose", action="store_true", default=False)
    parser.add_argument("-h", "--help", action="store_true", default=False)
    parser.add_argument("--worker-slot", type=int, default=None)
    parser.add_argument("--worker-in", default="")
    parser.add_argument("--worker-out", default="")
    ns, remaining = parser.parse_known_args(raw_args)

    if ns.help:
        print("Fast parallel/quiet options: [--jobs auto|N] [--quiet|-q] [-k PATTERN] [TestClass[.test_method] ...]\n")
        unittest.main(argv=[sys.argv[0], "-h"])
        return 0

    # Keep plain `python test_journal.py` (including GitHub Actions CI) 100% untouched.
    if ns.worker_slot is None and ns.jobs is None and not ns.quiet:
        unittest.main(verbosity=2)
        return 0

    mod = sys.modules[__name__]

    # Internal child worker execution path.
    if ns.worker_slot is not None:
        globals()["_find_consecutive_free_ports"] = _make_worker_port_finder(ns.worker_slot)
        target_names = json.loads(pathlib.Path(ns.worker_in).read_text(encoding="utf-8"))
        loader = unittest.TestLoader()
        suite = loader.loadTestsFromNames(target_names, mod)
        t0 = time.monotonic()
        res = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0, buffer=True).run(suite)
        elapsed = time.monotonic() - t0
        payload = {
            "ok": res.wasSuccessful(),
            "tests_run": res.testsRun,
            "skipped": len(res.skipped),
            "elapsed": elapsed,
            "failures": [(t.id(), tb) for t, tb in res.failures],
            "errors": [(t.id(), tb) for t, tb in res.errors],
        }
        pathlib.Path(ns.worker_out).write_text(json.dumps(payload), encoding="utf-8")
        return 0 if res.wasSuccessful() else 1

    targets = [a for a in remaining if not a.startswith("-")]
    unknown_flags = [a for a in remaining if a.startswith("-")]
    if unknown_flags and ns.jobs is None:
        unittest.main(verbosity=0 if ns.quiet else 2)
        return 0

    loader = unittest.TestLoader()
    if ns.patterns:
        loader.testNamePatterns = [f"*{p}*" if "*" not in p else p for p in ns.patterns]
    suite = loader.loadTestsFromNames(targets, mod) if targets else loader.loadTestsFromModule(mod)
    discovered = list(_iter_suite_tests(suite))

    # Fail immediately in-process if a CLI target name had a typo (`unittest.loader._FailedTest`).
    if any(t.__class__.__module__ == "unittest.loader" for t in discovered):
        res_bad = unittest.TextTestRunner(stream=sys.stderr, verbosity=1).run(suite)
        return 0 if res_bad.wasSuccessful() else 1

    if ns.jobs is None:
        num_jobs = 1
    elif str(ns.jobs).strip().lower() == "auto":
        num_jobs = min(8, max(1, os.cpu_count() or 4))
    else:
        try:
            num_jobs = max(1, min(32, int(ns.jobs)))
        except ValueError:
            print(f"Invalid --jobs value: {ns.jobs!r} (expected 'auto' or integer)", file=sys.stderr)
            return 2

    t0_all = time.monotonic()
    if num_jobs == 1 or len(discovered) <= 1:
        res = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0, buffer=True).run(suite)
        elapsed_all = time.monotonic() - t0_all
        if res.wasSuccessful():
            sk_note = f", skipped={len(res.skipped)}" if res.skipped else ""
            print(f"OK: {res.testsRun}/{res.testsRun} tests passed in {elapsed_all:.2f}s{sk_note}")
            return 0
        for kind, items in (("FAIL", res.failures), ("ERROR", res.errors)):
            for test_obj, tb in items:
                print("=" * 70, file=sys.stderr)
                print(f"{kind}: {test_obj.id()}", file=sys.stderr)
                print("-" * 70, file=sys.stderr)
                print(tb.rstrip(), file=sys.stderr)
        print(
            f"FAILED: {len(res.failures)} failed, {len(res.errors)} errors out of {res.testsRun} tests ({elapsed_all:.2f}s)",
            file=sys.stderr,
        )
        return 1

    test_ids = [f"{t.__class__.__qualname__}.{t._testMethodName}" for t in discovered]
    num_workers = min(num_jobs, len(test_ids))
    shards = [test_ids[i::num_workers] for i in range(num_workers)]

    child_env = os.environ.copy()
    child_env["USERPROFILE"] = _REAL_USER_HOME
    child_env["HOME"] = _REAL_USER_HOME
    child_env.pop("WEBULL_OPENAPI_TOKEN_DIR", None)

    total_ran = 0
    total_skipped = 0
    all_failures: list[tuple[str, str]] = []
    all_errors: list[tuple[str, str]] = []
    worker_summaries: list[str] = []

    with tempfile.TemporaryDirectory(prefix="pnl_journal_shards_") as shard_dir:
        shard_path = pathlib.Path(shard_dir)

        def _run_shard(slot_and_items: tuple[int, list[str]]):
            slot, items = slot_and_items
            in_p = shard_path / f"in_{slot}.json"
            out_p = shard_path / f"out_{slot}.json"
            in_p.write_text(json.dumps(items), encoding="utf-8")
            cmd = [
                sys.executable,
                os.path.abspath(__file__),
                "--worker-slot",
                str(slot),
                "--worker-in",
                str(in_p),
                "--worker-out",
                str(out_p),
            ]
            proc = subprocess.run(
                cmd,
                cwd=os.path.dirname(os.path.abspath(__file__)),
                env=child_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            data = json.loads(out_p.read_text(encoding="utf-8")) if out_p.is_file() else None
            return slot, items, proc, data

        with concurrent.futures.ThreadPoolExecutor(max_workers=num_workers) as pool:
            results = list(pool.map(_run_shard, enumerate(shards)))

    for slot, items, proc, data in results:
        if data is None:
            tail = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[-2000:]
            all_errors.append((f"worker_slot_{slot}", f"Worker exited (rc={proc.returncode}) without summary:\n{tail}"))
            continue
        ran = int(data.get("tests_run", 0))
        total_ran += ran
        total_skipped += int(data.get("skipped", 0))
        worker_summaries.append(f"  [Worker {slot}] {ran}/{len(items)} ran in {float(data.get('elapsed', 0.0)):.2f}s")
        for tid, tb in data.get("failures", []):
            all_failures.append((tid, tb))
        for tid, tb in data.get("errors", []):
            all_errors.append((tid, tb))
        if proc.returncode != 0 and not data.get("failures") and not data.get("errors"):
            tail = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[-2000:]
            all_errors.append((f"worker_slot_{slot}", f"Worker rc={proc.returncode}:\n{tail}"))
        elif ran != len(items) and not data.get("failures") and not data.get("errors"):
            all_errors.append((f"worker_slot_{slot}", f"Expected {len(items)} tests to run, but worker ran {ran}."))

    elapsed_all = time.monotonic() - t0_all
    if ns.verbose and not ns.quiet:
        for line in worker_summaries:
            print(line)

    if not all_failures and not all_errors and total_ran == len(test_ids):
        sk_note = f", skipped={total_skipped}" if total_skipped else ""
        print(f"OK: {total_ran}/{len(test_ids)} tests passed across {num_workers} workers in {elapsed_all:.2f}s{sk_note}")
        return 0

    for kind, items in (("FAIL", all_failures), ("ERROR", all_errors)):
        for tid, tb in items:
            print("=" * 70, file=sys.stderr)
            print(f"{kind}: {tid}", file=sys.stderr)
            print("-" * 70, file=sys.stderr)
            print(str(tb).rstrip(), file=sys.stderr)
    print(
        f"FAILED: {len(all_failures)} failed, {len(all_errors)} errors ({total_ran}/{len(test_ids)} ran in {elapsed_all:.2f}s)",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(_cli_main())