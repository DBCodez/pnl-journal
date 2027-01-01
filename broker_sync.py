#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""
PnL Journal — Broker Sync, Standalone OAuth/HMAC Config & PnL Enforcer Link (`broker_sync.py`).

Implements:
  1. Standalone Configuration (`~/.pnl_journal/pnl_journal_config.json`) & Dual-Mode Credential Resolver
     (CSV-Only Mode, Standalone Schwab/Webull Mode, or PnL Enforcer Link with hard realpath/samefile
     write & delete guards protecting `enforcer_config.json`, Enforcer DBs/logs, and `conf/token.txt`,
     plus a narrowly-scoped `.lock`-coordinated shared `schwab_token.json` 30-min refresh writer).
  2. `SchwabSyncAdapter` — Schwab Trader API sync supporting strictly read-only shared tokens,
     Check-Lock-Recheck shared Enforcer `schwab_token.json` auto-refresh within Schwab's 7-day OAuth
     window (`owns_token=False, allow_shared_token_refresh=True`), and standalone OAuth 2.0
     authorization-code exchange + thread-safe 7-day auto-refresh (`owns_token=True` on
     `~/.pnl_journal/pnl_journal_schwab_token.json`), ET-midnight window anchoring, canceled `$0`
     order-leg rejection, in-batch `/transactions` vs `/orders` dedup, and bidirectional
     day-granularity reconciliation.
  3. `WebullSyncAdapter` — pure-stdlib strictly read-only Webull OpenAPI v2/v3 HMAC-SHA256 client
     allowlisted exclusively to `https://api.webull.com` (zero third-party SDK imports), using
     `GET` for account/subscription/order-history reads and a single allowlisted read-only query
     `POST` for historical candlestick bars (`/market-data/stocks/bars/list`), standalone account
     discovery, live PnL Enforcer mutex pacing (`>= 1.0s` while Enforcer is open), terminal-only
     fill extraction (Equities + Options), date-windowed pagination to exhaustion, and safe
     single-account `WEBULL_DEFAULT -> WEBULL_<8hex>` unification.

Python 3 Standard Library ONLY.
"""

from __future__ import annotations

import abc
import base64
import collections
import contextlib
import copy
import ctypes
from ctypes import wintypes
import datetime as dt
from decimal import Decimal
import email.utils
import errno
import hashlib
import hmac
import http.client
import json
import math
import os
import pathlib
import re
import secrets
import socket
import ssl
import stat
import threading
import time
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib

try:
    import msvcrt as _msvcrt  # type: ignore[import-not-found]
except ImportError:
    _msvcrt = None  # type: ignore[assignment]

try:
    import fcntl as _fcntl  # type: ignore[import-not-found]
except ImportError:
    _fcntl = None  # type: ignore[assignment]

from journal_db import (
    DEC_HUNDRED,
    DEC_ONE,
    DEC_ZERO,
    ENFORCER_DATA_DIR_NAME,
    FEE_QUANT,
    JournalDB,
    PRICE_QUANT,
    QTY_QUANT,
    WEBULL_REPLACED_STATUSES,
    WEBULL_TERMINAL_STATUSES,
    _WEBULL_STRICT_OCC_RE,
    _ALLOWED_INDEX_CACHE_SYMBOLS,
    _decimal_frac_scale,
    _has_windows_ads,
    _paths_point_to_same_target_hardened,
    _prices_match_ulp,
    _strip_win_extended_prefix,
    allocate_pro_rata,
    assert_never_enforcer_path_base,
    canonical_option_underlying_family,
    canonicalize_account,
    canonicalize_webull_account,
    classify_webull_symbol_fail_closed,
    dec_str,
    ensure_private_dir,
    et_date_utc_bounds,
    et_naive_to_utc,
    finalize_parsed_combo_blocks,
    format_canonical_option_symbol,
    format_home_relative_display_path,
    is_bar_cache_symbol,
    is_enforcer_protected_path,
    is_equity_chart_symbol,
    make_opaque_combo_group_id,
    normalize_bar_cache_symbol,
    normalize_chart_symbol,
    normalize_raw_combo_strategy,
    normalize_webull_side_fail_closed,
    normalize_webull_status,
    now_et_date_str,
    parse_active_webull_fee_attempted_dates,
    parse_iso_to_utc_et_and_us,
    parse_schwab_occ_option_symbol,
    parse_webull_csv_timestamp,
    resolve_journal_data_dir,
    to_decimal,
    utc_naive_to_et,
)


def resolve_journal_config_path(home_dir: Optional[str] = None) -> str:
    """Returns `~/.pnl_journal/pnl_journal_config.json` (dynamic, pure path helper)."""
    return os.path.join(resolve_journal_data_dir(home_dir), "pnl_journal_config.json")


def resolve_journal_schwab_token_path(home_dir: Optional[str] = None) -> str:
    """Returns `~/.pnl_journal/pnl_journal_schwab_token.json` (dynamic, pure path helper)."""
    return os.path.join(resolve_journal_data_dir(home_dir), "pnl_journal_schwab_token.json")


def resolve_enforcer_data_dir(home_dir: Optional[str] = None) -> str:
    """Returns `~/.pnl_enforcer` (read-only Enforcer data directory; pure path helper)."""
    base = os.path.abspath(home_dir if home_dir is not None else os.path.expanduser("~"))
    return os.path.join(base, ENFORCER_DATA_DIR_NAME)


def list_enforcer_candidate_paths(filename: str, home_dir: Optional[str] = None) -> Tuple[str, str]:
    """Returns `(~/.pnl_enforcer/<filename>, ~/<filename>)` for dual-location scans/guards."""
    base = os.path.abspath(home_dir if home_dir is not None else os.path.expanduser("~"))
    return (
        os.path.join(base, ENFORCER_DATA_DIR_NAME, filename),
        os.path.join(base, filename),
    )


def _resolve_dual_enforcer_file(filename: str, home_dir: Optional[str] = None) -> str:
    """Strictly read-only dual-path Enforcer file resolver (Sign-Off #2 Option B):
      - Checks `~/.pnl_enforcer/<filename>` and legacy `~/<filename>`.
      - If only one exists on disk, returns that existing path.
      - If BOTH exist on disk, returns whichever has the newer `st_mtime_ns`
        (tie-breaking to `~/.pnl_enforcer/<filename>` on equal timestamps) so PnL Journal
        never reads a stale/expired token or config if PnL Enforcer rolls back.
      - If neither exists, returns `~/.pnl_enforcer/<filename>`."""
    new_p, leg_p = list_enforcer_candidate_paths(filename, home_dir=home_dir)
    new_exists = os.path.isfile(new_p)
    leg_exists = os.path.isfile(leg_p)
    if new_exists and leg_exists:
        try:
            new_mt = os.stat(new_p).st_mtime_ns
            leg_mt = os.stat(leg_p).st_mtime_ns
            return leg_p if leg_mt > new_mt else new_p
        except OSError:
            return new_p
    if new_exists:
        return new_p
    if leg_exists:
        return leg_p
    return new_p


def resolve_enforcer_config_path(home_dir: Optional[str] = None) -> str:
    """Resolves PnL Enforcer's read-only `enforcer_config.json` across `~/.pnl_enforcer/` and `~/`."""
    return _resolve_dual_enforcer_file("enforcer_config.json", home_dir=home_dir)


def resolve_enforcer_schwab_token_path(home_dir: Optional[str] = None) -> str:
    """Resolves PnL Enforcer's read-only `schwab_token.json` across `~/.pnl_enforcer/` and `~/`."""
    return _resolve_dual_enforcer_file("schwab_token.json", home_dir=home_dir)


_ENFORCER_TESTER_ID_RE = re.compile(r"^[a-f0-9]{6,8}$")
_ENFORCER_TESTER_TAG_RE = re.compile(
    r"^(?:WEBULL|SCHWAB|MULTI|CSV|IBKR|TOS|ENFORCER)_([A-Fa-f0-9]{6,8})$",
    re.IGNORECASE,
)
_ENFORCER_SUPPORT_ID_CANDIDATE_FILES: Tuple[str, ...] = (
    "enforcer_config.json",
    "support_state.json",
    "enforcer_state.json",
)
_ENFORCER_SUPPORT_ID_MAX_BYTES = 262_144
_ENFORCER_SUPPORT_ID_KEYS: Tuple[str, ...] = (
    "anonymous_tester_id",
    "support_tester_id",
    "tester_id",
)
_ENFORCER_SUPPORT_TAG_KEYS: Tuple[str, ...] = (
    "support_tester_tag",
    "tester_tag",
)


def _extract_enforcer_tester_id_from_mapping(mapping: Dict[str, Any]) -> Optional[str]:
    """Extracts ONLY non-secret anonymous tester ID/tag scalar strings from a dict.
    NEVER inspects brokers/schwab/webull/accounts or credential/token fields."""
    for key in _ENFORCER_SUPPORT_ID_KEYS:
        raw = mapping.get(key)
        if isinstance(raw, str):
            val = raw.strip().lower()
            if _ENFORCER_TESTER_ID_RE.fullmatch(val):
                return val
    for key in _ENFORCER_SUPPORT_TAG_KEYS:
        raw = mapping.get(key)
        if isinstance(raw, str):
            m = _ENFORCER_TESTER_TAG_RE.fullmatch(raw.strip())
            if m:
                cand = m.group(1).lower()
                if _ENFORCER_TESTER_ID_RE.fullmatch(cand):
                    return cand
    return None


def probe_enforcer_support_tester_id(home_dir: Optional[str] = None) -> Optional[str]:
    """Strictly read-only probe for PnL Enforcer's existing anonymous tester ID (6..8 lowercase hex).
    Hard credential/token fence:
    - Inspects ONLY `~/.pnl_enforcer/` (with reparse/symlink rejection) and ONLY the explicit
      allowlisted filenames (`enforcer_config.json`, `support_state.json`, `enforcer_state.json`).
    - NEVER opens `schwab_token.json`, `conf/token.txt`, or any `*token*`/`*secret*`/`*key*`/`*.db`/`*.log`/`*.jsonl`.
    - Extracts ONLY scalar tester ID/tag keys (and optional non-secret `support` sub-dict),
      never touching broker/account/credential fields; returns None on any missing/malformed/error case."""
    try:
        enf_dir = resolve_enforcer_data_dir(home_dir)
        if not os.path.isdir(enf_dir):
            return None
        _check_no_reparse_or_symlink_dir(enf_dir)
    except (PermissionError, OSError):
        return None

    for fname in _ENFORCER_SUPPORT_ID_CANDIDATE_FILES:
        cand_path = os.path.join(enf_dir, fname)
        if not _is_regular_non_symlink_file(cand_path):
            continue
        try:
            st = os.lstat(cand_path)
            if st.st_size <= 0 or st.st_size > _ENFORCER_SUPPORT_ID_MAX_BYTES:
                continue
            doc = _read_json_one_shot(cand_path, retries=2, delay_sec=0.02)
        except Exception:
            continue
        found = _extract_enforcer_tester_id_from_mapping(doc)
        if found:
            return found
        sub_support = doc.get("support")
        if isinstance(sub_support, dict):
            found = _extract_enforcer_tester_id_from_mapping(sub_support)
            if found:
                return found
    return None


USER_HOME = os.path.expanduser("~")
DEFAULT_JOURNAL_CONFIG_PATH = resolve_journal_config_path(USER_HOME)
DEFAULT_JOURNAL_SCHWAB_TOKEN_PATH = resolve_journal_schwab_token_path(USER_HOME)
LEGACY_ENFORCER_CONFIG_PATH = os.path.join(USER_HOME, "enforcer_config.json")
LEGACY_SCHWAB_TOKEN_PATH = os.path.join(USER_HOME, "schwab_token.json")
DEFAULT_ENFORCER_CONFIG_PATH = os.path.join(USER_HOME, ENFORCER_DATA_DIR_NAME, "enforcer_config.json")
DEFAULT_SCHWAB_TOKEN_PATH = os.path.join(USER_HOME, ENFORCER_DATA_DIR_NAME, "schwab_token.json")
DEFAULT_WEBULL_SDK_TOKEN_PATH = os.path.join(USER_HOME, "conf", "token.txt")
DEFAULT_SCHWAB_CALLBACK_URL = "https://127.0.0.1:8182"
ENFORCER_MUTEX_NAME = "Local\\PnLEnforcerBeta_SingleInstance_Mutex"
SCHWAB_API_HOST = "api.schwabapi.com"
SCHWAB_API_BASE = f"https://{SCHWAB_API_HOST}/trader/v1"
SCHWAB_MARKETDATA_BASE = f"https://{SCHWAB_API_HOST}/marketdata/v1"
SCHWAB_OAUTH_AUTHORIZE_URL = f"https://{SCHWAB_API_HOST}/v1/oauth/authorize"
SCHWAB_OAUTH_TOKEN_URL = f"https://{SCHWAB_API_HOST}/v1/oauth/token"
SCHWAB_REFRESH_TTL_SEC = 7 * 86400
WEBULL_API_HOST = "api.webull.com"
WEBULL_API_BASE = f"https://{WEBULL_API_HOST}"
_WEBULL_ALLOWED_GET_PATHS = frozenset({
    "/trading/accounts/list",
    "/app/subscriptions/list",
    "/trading/orders/historical-orders/list",
})
_WEBULL_ALLOWED_POST_PATHS = frozenset({
    "/market-data/stocks/bars/list",
})
_WEBULL_ALLOWED_PATHS = _WEBULL_ALLOWED_GET_PATHS | _WEBULL_ALLOWED_POST_PATHS
_WEBULL_MAX_SUCCESS_BYTES = 10 * 1024 * 1024
_WEBULL_MAX_ERROR_BYTES = 65_536
_WEBULL_TOKEN_FILE_MAX_BYTES = 8_192
_WEBULL_ACCESS_TOKEN_RE = re.compile(r"\A[A-Za-z0-9._~+/-]{14,2048}={0,2}\Z")
_WEBULL_ERROR_CODE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_WEBULL_ZERO_WIDTH_STRIP_CHARS = " \t\r\n\x0b\x0c\ufeff\u200b\u200c\u200d\u200e\u200f\u2060"
_WEBULL_PRINTABLE_ASCII_RE = re.compile(r"\A[\x21-\x7e]{1,512}\Z")
_WEBULL_CLOCK_SKEW_LEAD_SEC = 180
_WEBULL_CLOCK_SYNCED_MAX_SEC = 60

_CONFIG_LOCK = threading.RLock()
_TOKEN_LOCKS_GUARD = threading.Lock()
_TOKEN_LOCKS: Dict[str, threading.Lock] = {}
_TOKEN_BACKOFF_UNTIL: Dict[str, float] = {}

_SHARED_SCHWAB_TOKEN_MAX_BYTES = 65_536
_SCHWAB_OAUTH_MAX_SUCCESS_BYTES = 262_144
_SCHWAB_OAUTH_MAX_ERROR_BYTES = 65_536
_SHARED_SCHWAB_TMP_RE = re.compile(
    r"^schwab_token\.json\.tmp\.\d+\.\d+(?:\.[0-9a-f]{8,16})?$",
    re.IGNORECASE if os.name == "nt" else 0,
)
_SCHWAB_ALLOWED_TOKEN_MUTATION_KEYS = frozenset({
    "access_token",
    "refresh_token",
    "expires_at",
    "expires_in",
    "token_type",
    "scope",
    "id_token",
})
_SCHWAB_INVALID_GRANT_TAGS = frozenset({
    "invalid_grant",
    "refresh_token_authentication_error",
    "unsupported_token_type",
})
_SCHWAB_INVALID_CLIENT_TAGS = frozenset({
    "invalid_client",
    "unauthorized_client",
})
_SHARED_INVALID_GRANT_MANUAL_COOLDOWN_SEC = 600.0
_SHARED_FORCED_REFRESH_MIN_INTERVAL_SEC = 60.0
_SHARED_ORPHAN_TMP_MAX_AGE_SEC = 600.0
_SHARED_OAUTH_POST_TIMEOUT_SEC = 5.0

_SHARED_STATE_GUARD = threading.Lock()
_SHARED_LOCK_HELD_LOCAL = threading.local()
# lock_key -> (sha256(refresh_token), latched_monotonic_ts)
_SHARED_REFRESH_INVALID_GRANT: Dict[str, Tuple[str, float]] = {}
# lock_key -> (sha256(access_token), minted_monotonic_ts)
_SHARED_TOKEN_MINTED_AT: Dict[str, Tuple[str, float]] = {}
# lock_key -> {"access_token", "expires_at", "disk_mtime_ns", "needs_recovery_promote", "warning", "write_warning_code"}
_SHARED_INMEM_FALLBACK_CACHE: Dict[str, Dict[str, Any]] = {}

_WEBULL_TERMINAL_STATUSES = WEBULL_TERMINAL_STATUSES

# Prefer epoch-ms strings (`filled_time`, `place_time`) ahead of ISO `_at` strings ("first parseable wins").
# Keep true fill timestamps strictly separated from terminal update_time fallbacks (`|ft=update`).
_WEBULL_TRUE_FILL_TIME_KEYS = (
    "filled_time",
    "filled_time_at",
    "filled_at",
    "last_fill_time",
)
_WEBULL_UPDATE_TIME_KEYS = (
    "update_time",
    "updated_time",
)
_WEBULL_FILL_TIME_KEYS = _WEBULL_TRUE_FILL_TIME_KEYS + _WEBULL_UPDATE_TIME_KEYS
_WEBULL_PLACE_TIME_KEYS = (
    "place_time",
    "place_time_at",
    "placed_time",
    "order_time",
    "create_time",
    "create_time_at",
    "created_at",
    "created_time",
)


# ==============================================================================
# Non-Invasive Live PnL Enforcer Process Detection (Windows Named Mutex)
# ==============================================================================

def is_pnl_enforcer_running() -> bool:
    """Probes whether PnL Enforcer currently holds `Local\\PnLEnforcerBeta_SingleInstance_Mutex`
    using `OpenMutexW` (NEVER `CreateMutexW`, so we never create or block the mutex)."""
    if os.name != "nt":
        return False
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        open_mutex = kernel32.OpenMutexW
        open_mutex.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
        open_mutex.restype = wintypes.HANDLE

        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [wintypes.HANDLE]
        close_handle.restype = wintypes.BOOL

        SYNCHRONIZE = 0x00100000
        ctypes.set_last_error(0)
        handle = open_mutex(SYNCHRONIZE, False, ENFORCER_MUTEX_NAME)
        err = ctypes.get_last_error()
        if handle:
            close_handle(handle)
            return True
        if err == 5:  # ERROR_ACCESS_DENIED => mutex exists
            return True
        return False
    except Exception:
        return False


# ==============================================================================
# One-Shot Non-Locking JSON Reader, Secret Redactor & Hardened HTTPS Helpers
# ==============================================================================

def _read_json_one_shot(path: str, retries: int = 3, delay_sec: float = 0.05) -> Dict[str, Any]:
    """Reads a JSON file in one `read_bytes()` shot so no Windows file handle is kept open,
    retrying briefly on `JSONDecodeError`/`PermissionError` in case PnL Enforcer is mid-write."""
    p = pathlib.Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"File not found: {p.name}")
    last_err: Optional[Exception] = None
    for attempt in range(max(1, retries)):
        try:
            raw = p.read_bytes()
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError(f"Expected JSON object in {p.name}")
            return data
        except (json.JSONDecodeError, PermissionError, OSError) as exc:
            last_err = exc
            if attempt + 1 < retries:
                time.sleep(delay_sec)
    raise RuntimeError(f"Could not read {p.name} cleanly: {type(last_err).__name__}")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses all HTTP redirects so auth/signature headers are never forwarded."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Redirects refused for security", headers, fp)


_TS_MAGICDNS_HOST_RE = re.compile(
    r"(?<![a-z0-9-])[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.ts\.net(?![a-z0-9-])",
    re.IGNORECASE,
)


def _redact_sensitive(text: str, extra_secrets: Iterable[str] = ()) -> str:
    s = str(text or "")
    for sec in extra_secrets:
        sec_s = str(sec or "").strip()
        if len(sec_s) >= 5:
            s = s.replace(sec_s, "[REDACTED]")
            s = s.replace(urllib.parse.quote(sec_s, safe=""), "[REDACTED]")
    s = re.sub(r"Bearer\s+[A-Za-z0-9._\-~+/]+=*", "Bearer [REDACTED]", s, flags=re.IGNORECASE)
    s = re.sub(r"Basic\s+[A-Za-z0-9._\-~+/]+=*", "Basic [REDACTED]", s, flags=re.IGNORECASE)
    s = re.sub(r"/accounts/[A-Za-z0-9]{8,128}", "/accounts/[ACCT_HASH]", s)
    s = re.sub(r"(account_id=)[^&\s\"']+", r"\1[ACCT_ID]", s, flags=re.IGNORECASE)
    s = re.sub(
        r"""(["']?(?:code|refresh_token|access_token|id_token|client_secret|client_id)["']?\s*[:=]\s*["']?)[^\s,;\"'&}]+""",
        r"\1[REDACTED]",
        s,
        flags=re.IGNORECASE,
    )
    s = re.sub(
        r"""(["']?(?:x-app-key|x-signature|x-access-token|access-token|accesstoken|app_secret|app_key|x-api-key|x-goog-api-key|anthropic-api-key|openai_api_key|api_key)["']?\s*[:=]\s*["']?)[^\s,;\"'&}]+""",
        r"\1[REDACTED]",
        s,
        flags=re.IGNORECASE,
    )
    s = re.sub(r"([?&]key=)[^&\s\"']+", r"\1[REDACTED]", s, flags=re.IGNORECASE)
    s = re.sub(
        r"\b(https?://)[^/\s:@\"'<>]+:[^/\s@\"'<>]+@",
        r"\1[URL_USERINFO_REDACTED]@",
        s,
        flags=re.IGNORECASE,
    )
    s = re.sub(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b", "[GH_TOKEN_REDACTED]", s)
    s = re.sub(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b", "[GH_TOKEN_REDACTED]", s)
    s = re.sub(
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        "[JWT_REDACTED]",
        s,
    )
    s = re.sub(r"\bsk-[A-Za-z0-9_-]{16,}\b", "[API_KEY_REDACTED]", s)
    s = re.sub(r"\bAIza[A-Za-z0-9_-]{20,}\b", "[API_KEY_REDACTED]", s)
    s = _TS_MAGICDNS_HOST_RE.sub("[TS_HOST_REDACTED]", s)
    s = re.sub(r"\b[A-Fa-f0-9]{32,128}\b", "[HASH_REDACTED]", s)
    return s


def classify_diagnostic_path_kind(target_path: Optional[str]) -> str:
    """Classifies a local config/token path into a strictly closed ASCII enum without leaking
    OS paths, directory names, or usernames (`journal_default`, `enforcer_default`, `legacy_home`, `custom`)."""
    raw = str(target_path or "").strip()
    if not raw:
        return "custom"
    try:
        norm = os.path.normcase(os.path.abspath(raw))
        home_abs = os.path.normcase(os.path.abspath(os.path.expanduser("~")))
        j_dir = os.path.normcase(os.path.abspath(resolve_journal_data_dir()))
        e_dir = os.path.normcase(os.path.abspath(resolve_enforcer_data_dir()))
    except Exception:
        return "custom"
    parent = os.path.dirname(norm)
    if norm == j_dir or parent == j_dir or norm.startswith(j_dir + os.sep):
        return "journal_default"
    if norm == e_dir or parent == e_dir or norm.startswith(e_dir + os.sep):
        return "enforcer_default"
    if parent == home_abs or parent == os.path.normcase(os.path.join(home_abs, "conf")):
        return "legacy_home"
    return "custom"


def _bucket_remaining_seconds(rem: Any) -> str:
    """Coarsely buckets token remaining/age seconds into closed ASCII tags."""
    if not isinstance(rem, (int, float)) or isinstance(rem, bool):
        return "unknown"
    val = int(rem)
    if val <= 0:
        return "expired"
    if val < 300:
        return "lt_5m"
    if val < 1800:
        return "5m_to_30m"
    if val < 86400:
        return "30m_to_24h"
    if val < 3 * 86400:
        return "1d_to_3d"
    if val < 7 * 86400:
        return "3d_to_7d"
    return "gt_7d"


_SCHWAB_REFRESH_ERROR_CODES = frozenset(
    {
        "ok",
        "reauth_required",
        "token_expired",
        "oauth_transient_error",
        "oauth_network_error",
        "oauth_client_error",
        "oauth_request_error",
        "token_lock_busy",
        "token_write_error",
        "token_path_changed",
        "enforcer_live_cooldown",
        "invalid_grant",
        "other",
    }
)


def mask_key_tail(raw_key: Any) -> str:
    """Returns a fixed-format last-4 hint (`...ABCD` or `****`) without leaking secret length."""
    s = sanitize_webull_credential(raw_key)
    if not s:
        return ""
    if len(s) <= 4:
        return "****"
    return f"...{s[-4:]}"


def sanitize_webull_credential(raw: Any) -> str:
    """Strips outer Unicode whitespace and invisible zero-width/BOM/bidi paste artifacts
    (`\\ufeff`, `\\u200b`..`\\u200f`, `\\u2060`) from string inputs without mutating printable ASCII.
    Non-string values (`None`, `bool`, `int`, `list`, `dict`) return `""` to prevent JSON type confusion."""
    if not isinstance(raw, str):
        return ""
    s = raw
    while s:
        nxt = s.strip().strip(_WEBULL_ZERO_WIDTH_STRIP_CHARS)
        if nxt == s:
            break
        s = nxt
    return s


def is_valid_webull_credential(clean_val: Any) -> bool:
    """Validates a sanitized Webull App Key or App Secret as strict printable ASCII (`0x21..0x7E`, 1..512 chars)."""
    return bool(
        isinstance(clean_val, str)
        and clean_val
        and _WEBULL_PRINTABLE_ASCII_RE.fullmatch(clean_val)
    )


def compute_webull_md_cred_tag(app_key: Any, app_secret: Any) -> str:
    """Computes a mode-independent 24-hex SHA-256 tag identifying a valid Webull OpenAPI
    `(app_key, app_secret)` pair so verification survives Standalone <-> Enforcer Link toggles."""
    ak = sanitize_webull_credential(app_key)
    as_ = sanitize_webull_credential(app_secret)
    if not (is_valid_webull_credential(ak) and is_valid_webull_credential(as_)):
        return ""
    return hashlib.sha256(f"pnl_journal_wb_md_v1|{ak}|{as_}".encode("utf-8")).hexdigest()[:24]


def _canonical_lock_key(path: str) -> str:
    return os.path.normcase(os.path.realpath(os.path.abspath(path)))


def _get_token_lock(token_path: str) -> threading.Lock:
    key = _canonical_lock_key(token_path)
    with _TOKEN_LOCKS_GUARD:
        lk = _TOKEN_LOCKS.get(key)
        if lk is None:
            lk = threading.Lock()
            _TOKEN_LOCKS[key] = lk
        return lk


def _paths_point_to_same_target(path_a: str, path_b: str) -> bool:
    return _paths_point_to_same_target_hardened(path_a, path_b)


def _is_local_abs_dir(path_str: str) -> bool:
    """Returns True only for local-disk absolute directory paths (blocks relative and UNC/SMB paths)."""
    p = str(path_str or "").strip()
    if not p or p.startswith(("\\\\", "//")):
        return False
    return os.path.isabs(p)


def _resolve_extra_forbidden(
    extra_forbidden: Any = (),
) -> Tuple[str, ...]:
    if callable(extra_forbidden):
        try:
            items = extra_forbidden()
        except Exception:
            items = ()
    else:
        items = extra_forbidden or ()
    return tuple(str(p) for p in items if p)


def is_protected_enforcer_path(
    target_path: str,
    extra_forbidden: Any = (),
) -> bool:
    """Boolean wrapper around hardened Enforcer write/delete isolation (checks `~/.pnl_enforcer/`
    directory prefix, legacy `~/enforcer_config.json` & `~/schwab_token.json`, Webull SDK
    `~/conf/token.txt`, `WEBULL_OPENAPI_TOKEN_DIR/token.txt`, NTFS ADS streams, and `extra_forbidden`)."""
    extras = (
        DEFAULT_ENFORCER_CONFIG_PATH,
        DEFAULT_SCHWAB_TOKEN_PATH,
        LEGACY_ENFORCER_CONFIG_PATH,
        LEGACY_SCHWAB_TOKEN_PATH,
        DEFAULT_WEBULL_SDK_TOKEN_PATH,
        *_resolve_extra_forbidden(extra_forbidden),
    )
    return is_enforcer_protected_path(target_path, extra_forbidden=extras)


def _assert_never_enforcer_path(target_path: str, extra_forbidden: Any = ()) -> None:
    """Hard safety invariant: PnL Journal MUST NEVER write to, overwrite, or delete
    ANY path inside `~/.pnl_enforcer/`, legacy `~/enforcer_config.json`, legacy
    `~/schwab_token.json`, Webull SDK's `~/conf/token.txt`, or Windows ADS streams
    (including via symlinks/junctions, case variants, 8.3 names, `\\?\\`, or `subst`)."""
    extras = (
        DEFAULT_ENFORCER_CONFIG_PATH,
        DEFAULT_SCHWAB_TOKEN_PATH,
        LEGACY_ENFORCER_CONFIG_PATH,
        LEGACY_SCHWAB_TOKEN_PATH,
        DEFAULT_WEBULL_SDK_TOKEN_PATH,
        *_resolve_extra_forbidden(extra_forbidden),
    )
    assert_never_enforcer_path_base(target_path, extra_forbidden=extras)


def _sweep_orphan_tmp_files(target_path: str, max_age_sec: float = 300.0) -> None:
    """Best-effort cleanup of stale `<basename>.tmp.*` atomic-write artifacts."""
    abs_target = os.path.abspath(target_path)
    parent = os.path.dirname(abs_target)
    prefix = os.path.basename(abs_target) + ".tmp."
    if not parent or not os.path.isdir(parent):
        return
    now_ts = time.time()
    try:
        for name in os.listdir(parent):
            if not name.startswith(prefix):
                continue
            cand = os.path.join(parent, name)
            try:
                st = os.stat(cand)
                if (now_ts - st.st_mtime) >= max_age_sec:
                    _assert_never_enforcer_path(cand)
                    os.remove(cand)
            except OSError:
                continue
    except OSError:
        pass


def _write_json_atomic(
    target_path: str,
    payload: Dict[str, Any],
    extra_forbidden: Any = (),
    retries: int = 5,
    delay_sec: float = 0.05,
) -> None:
    """Atomically writes a UTF-8 JSON object with restrictive `0o600` creation mode,
    `os.fsync`, and Windows sharing-violation retry on `os.replace`."""
    _assert_never_enforcer_path(target_path, extra_forbidden)
    abs_target = os.path.abspath(target_path)
    parent = os.path.dirname(abs_target)
    if parent and not os.path.isdir(parent):
        ensure_private_dir(parent)
    _sweep_orphan_tmp_files(abs_target)

    raw_bytes = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    nonce = secrets.token_hex(6)
    tmp_path = f"{abs_target}.tmp.{os.getpid()}.{threading.get_ident()}.{nonce}"
    _assert_never_enforcer_path(tmp_path, extra_forbidden)

    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            written = 0
            while written < len(raw_bytes):
                written += os.write(fd, raw_bytes[written:])
            os.fsync(fd)
        finally:
            os.close(fd)

        last_err: Optional[Exception] = None
        for attempt in range(max(1, retries)):
            try:
                os.replace(tmp_path, abs_target)
                return
            except (PermissionError, OSError) as exc:
                last_err = exc
                if attempt + 1 < retries:
                    time.sleep(delay_sec)
        raise RuntimeError(f"Could not atomically replace {os.path.basename(abs_target)}: {type(last_err).__name__}")
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def _remove_file_guarded(
    target_path: str,
    extra_forbidden: Any = (),
    retries: int = 5,
    delay_sec: float = 0.05,
) -> bool:
    """Removes a Journal-owned file after verifying it never resolves to a PnL Enforcer path."""
    _assert_never_enforcer_path(target_path, extra_forbidden)
    abs_target = os.path.abspath(target_path)
    if not os.path.lexists(abs_target):
        return False
    last_err: Optional[Exception] = None
    for attempt in range(max(1, retries)):
        try:
            os.remove(abs_target)
            return True
        except FileNotFoundError:
            return False
        except (PermissionError, OSError) as exc:
            last_err = exc
            if attempt + 1 < retries:
                time.sleep(delay_sec)
    raise RuntimeError(f"Could not remove {os.path.basename(abs_target)}: {type(last_err).__name__}")


# ==============================================================================
# Narrowly-Scoped Shared PnL Enforcer `schwab_token.json` Lock & Atomic Writer
# (Everything Else in `~/.pnl_enforcer/` and Legacy `~/` Stays 100% Read-Only)
# ==============================================================================

def _is_finite_positive_number(val: Any) -> bool:
    return (
        isinstance(val, (int, float))
        and not isinstance(val, bool)
        and math.isfinite(float(val))
        and float(val) > 0
    )


def _parse_epoch_int(val: Any) -> int:
    if val is None or val == "" or isinstance(val, bool):
        return 0
    if isinstance(val, int):
        return val if val > 0 else 0
    if isinstance(val, float):
        return int(val) if (math.isfinite(val) and val > 0) else 0
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return 0
        try:
            f = float(s)
            return int(f) if (math.isfinite(f) and f > 0) else 0
        except ValueError:
            return 0
    return 0


def _is_header_safe_oauth_token_str(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    if len(val) < 8 or len(val) > 8192 or not val.isascii():
        return False
    return not any(ord(ch) <= 32 or ord(ch) == 127 for ch in val)


def _strict_json_equal(a: Any, b: Any) -> bool:
    """Type-strict JSON deep equality (`int(1) != float(1.0)` and `int(1) != True`)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if set(a.keys()) != set(b.keys()):
            return False
        return all(_strict_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        if len(a) != len(b):
            return False
        return all(_strict_json_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, float):
        return not math.isnan(a) and not math.isnan(b) and a == b
    return a == b


def _locate_schwab_token_dict(doc: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    """Locates the single token dict `(inner_dict, is_wrapped)` across wrapped (`{"token": {...}}`)
    and flat (`{"access_token": ...}`) envelopes. Fails closed on hybrid docs or non-numeric `expires_at`."""
    if not isinstance(doc, dict) or not doc:
        raise ValueError("Invalid schwab_token.json: expected non-empty JSON object.")
    if "token" in doc and not isinstance(doc.get("token"), dict):
        raise ValueError("Invalid schwab_token.json: 'token' field is not a JSON object.")
    is_wrapped = isinstance(doc.get("token"), dict)
    if is_wrapped:
        if "access_token" in doc or "refresh_token" in doc:
            raise ValueError(
                "Ambiguous hybrid schwab_token.json with token keys at both top-level and nested 'token'."
            )
        inner = doc["token"]
    else:
        inner = doc

    for num_k in ("expires_at", "expires_in"):
        if num_k in inner and inner[num_k] is not None:
            v = inner[num_k]
            if not isinstance(v, (int, float)) or isinstance(v, bool) or not math.isfinite(float(v)):
                raise ValueError(f"Non-numeric {num_k} in schwab_token.json.")
    return inner, is_wrapped


def _merge_refreshed_schwab_token_envelope(
    existing_doc: Dict[str, Any],
    refreshed_fields: Dict[str, Any],
) -> Dict[str, Any]:
    """Merges refreshed OAuth fields into a deep copy of `existing_doc` while preserving
    Enforcer's exact JSON envelope verbatim (`creation_timestamp`, wrapped vs flat structure,
    `int` vs `float` numeric types, and all unknown keys — never injecting optional keys)."""
    _locate_schwab_token_dict(existing_doc)
    merged = copy.deepcopy(existing_doc)
    target, _ = _locate_schwab_token_dict(merged)

    new_access = str(refreshed_fields.get("access_token") or "").strip()
    old_refresh = str(target.get("refresh_token") or "").strip()
    new_refresh = str(refreshed_fields.get("refresh_token") or old_refresh).strip()
    target["access_token"] = new_access
    target["refresh_token"] = new_refresh

    raw_exp_at = int(refreshed_fields["expires_at"])
    if "expires_at" in target and isinstance(target["expires_at"], float):
        target["expires_at"] = float(raw_exp_at)
    else:
        target["expires_at"] = int(raw_exp_at)

    if "expires_in" in target and refreshed_fields.get("expires_in") is not None:
        raw_exp_in = int(refreshed_fields["expires_in"])
        target["expires_in"] = (
            float(raw_exp_in) if isinstance(target["expires_in"], float) else int(raw_exp_in)
        )

    for opt_key in ("token_type", "scope", "id_token"):
        if opt_key in target:
            cand_v = str(refreshed_fields.get(opt_key) or "").strip()
            if cand_v:
                target[opt_key] = cand_v

    return merged


def _validate_shared_schwab_token_schema(
    payload: Dict[str, Any],
    *,
    existing_doc: Dict[str, Any],
) -> bytes:
    """Validates schema + generic type-strict deep-equal diff outside `_SCHWAB_ALLOWED_TOKEN_MUTATION_KEYS`
    and returns UTF-8 serialized JSON bytes (`allow_nan=False`, `<= 64 KB`)."""
    if not isinstance(payload, dict) or not payload:
        raise ValueError("Shared Schwab token payload must be a non-empty dict.")
    if not isinstance(existing_doc, dict) or not existing_doc:
        raise ValueError("Existing Schwab token document must be a non-empty dict.")

    ex_inner, ex_wrapped = _locate_schwab_token_dict(existing_doc)
    new_inner, new_wrapped = _locate_schwab_token_dict(payload)
    if new_wrapped != ex_wrapped:
        raise ValueError("Shared Schwab token envelope shape (wrapped vs flat) must not change.")

    if not _is_header_safe_oauth_token_str(new_inner.get("access_token")):
        raise ValueError("Refusing to write invalid shared Schwab access_token.")
    if not _is_header_safe_oauth_token_str(new_inner.get("refresh_token")):
        raise ValueError("Refusing to write invalid shared Schwab refresh_token.")
    if not _is_finite_positive_number(new_inner.get("expires_at")):
        raise ValueError("Refusing to write non-positive or non-finite expires_at.")
    if "expires_in" in new_inner and new_inner["expires_in"] is not None:
        if not _is_finite_positive_number(new_inner["expires_in"]):
            raise ValueError("Refusing to write non-positive or non-finite expires_in.")
    if "token_type" in new_inner and new_inner["token_type"] is not None:
        if not isinstance(new_inner["token_type"], str) or not new_inner["token_type"].strip():
            raise ValueError("Refusing to write invalid token_type.")

    if ex_wrapped:
        if set(payload.keys()) != set(existing_doc.keys()):
            raise ValueError("Top-level keys of wrapped schwab_token.json must not be added or removed.")
        for top_k in existing_doc:
            if top_k != "token" and not _strict_json_equal(payload[top_k], existing_doc[top_k]):
                raise ValueError(f"Unrelated top-level key '{top_k}' must remain byte/type-identical.")

    added_inner = set(new_inner.keys()) - set(ex_inner.keys())
    removed_inner = set(ex_inner.keys()) - set(new_inner.keys())
    if removed_inner:
        raise ValueError("Shared token refresh must never delete existing token keys.")
    if not added_inner.issubset({"expires_at"}):
        raise ValueError(f"Shared token refresh must not inject unexpected keys: {sorted(added_inner)}")

    for k, ex_val in ex_inner.items():
        if k not in _SCHWAB_ALLOWED_TOKEN_MUTATION_KEYS:
            if not _strict_json_equal(new_inner[k], ex_val):
                raise ValueError(f"Unknown inner token key '{k}' must remain verbatim.")
        elif k in ("expires_at", "expires_in") and ex_val is not None:
            if type(new_inner[k]) is not type(ex_val):
                raise ValueError(f"Numeric type of '{k}' must be preserved verbatim.")

    raw_txt = json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    raw_bytes = raw_txt.encode("utf-8")
    if len(raw_bytes) > _SHARED_SCHWAB_TOKEN_MAX_BYTES:
        raise ValueError("Serialized shared schwab_token.json exceeds 64 KB safety limit.")
    roundtrip = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(roundtrip, dict):
        raise ValueError("Serialized shared schwab_token.json failed JSON round-trip check.")
    return raw_bytes


def _check_no_reparse_or_symlink_dir(dir_path: str) -> None:
    try:
        plst = os.lstat(dir_path)
    except FileNotFoundError as exc:
        raise PermissionError("Shared Schwab token parent directory does not exist.") from exc
    except OSError as exc:
        raise PermissionError(f"Could not inspect shared token directory ({type(exc).__name__}).") from exc

    if stat.S_ISLNK(plst.st_mode) or not stat.S_ISDIR(plst.st_mode):
        raise PermissionError("Refusing symlink or non-directory parent for shared Schwab token.")
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    symlink_or_junction_tags = (
        getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
        getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003),
    )
    if getattr(plst, "st_file_attributes", 0) & reparse_flag:
        ptag = getattr(plst, "st_reparse_tag", None)
        if ptag is None or ptag in symlink_or_junction_tags:
            raise PermissionError("Refusing junction or reparse-point parent directory for shared Schwab token.")


def _check_existing_regular_no_symlink_file(file_path: str) -> os.stat_result:
    try:
        lst = os.lstat(file_path)
    except FileNotFoundError as exc:
        raise PermissionError(f"Shared Schwab token file does not exist: {os.path.basename(file_path)}") from exc
    except OSError as exc:
        raise PermissionError(f"Could not inspect shared Schwab token file ({type(exc).__name__}).") from exc

    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        raise PermissionError("Refusing symlink or non-regular file for shared Schwab token.")
    if getattr(lst, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400):
        raise PermissionError("Refusing reparse-point file for shared Schwab token.")
    return lst


def _is_regular_non_symlink_file(file_path: str) -> bool:
    if not file_path or _has_windows_ads(file_path):
        return False
    try:
        _check_existing_regular_no_symlink_file(file_path)
        return True
    except PermissionError:
        return False


def _assert_allowed_shared_enforcer_token_path(
    target_path: str,
    *,
    expected_token_path: str,
    config_path: Optional[str] = None,
    require_exists: bool = True,
) -> str:
    """Narrow path allowlist for the dedicated shared Enforcer `schwab_token.json` writer & `.lock`."""
    if not target_path or not str(target_path).strip():
        raise PermissionError("Shared Schwab token target path cannot be empty.")
    if not expected_token_path or not str(expected_token_path).strip():
        raise PermissionError("Expected shared Schwab token path is required.")
    if _has_windows_ads(target_path) or _has_windows_ads(expected_token_path):
        raise PermissionError("SAFETY VIOLATION: Refusing Windows alternate data stream on shared Schwab token path.")

    abs_target = os.path.abspath(target_path)
    base_name = os.path.basename(_strip_win_extended_prefix(abs_target))
    valid_name = (
        (base_name.casefold() == "schwab_token.json")
        if os.name == "nt"
        else (base_name == "schwab_token.json")
    )
    if not valid_name:
        raise PermissionError("SAFETY VIOLATION: Shared token writer only permits 'schwab_token.json'.")

    if not _paths_point_to_same_target_hardened(abs_target, expected_token_path):
        raise PermissionError("SAFETY VIOLATION: Target path does not match resolved shared Enforcer token path.")

    dyn_home = os.path.expanduser("~")
    forbidden_non_token: List[str] = [
        *list_enforcer_candidate_paths("enforcer_config.json", home_dir=dyn_home),
        DEFAULT_ENFORCER_CONFIG_PATH,
        LEGACY_ENFORCER_CONFIG_PATH,
        DEFAULT_WEBULL_SDK_TOKEN_PATH,
        os.path.join(dyn_home, "conf", "token.txt"),
        os.path.join(dyn_home, ENFORCER_DATA_DIR_NAME, "conf", "token.txt"),
        resolve_journal_config_path(dyn_home),
        resolve_journal_schwab_token_path(dyn_home),
        DEFAULT_JOURNAL_CONFIG_PATH,
        DEFAULT_JOURNAL_SCHWAB_TOKEN_PATH,
    ]
    if config_path:
        forbidden_non_token.append(os.path.abspath(config_path))
    env_wb_dir = str(os.environ.get("WEBULL_OPENAPI_TOKEN_DIR") or "").strip()
    if env_wb_dir and not env_wb_dir.startswith(("\\\\", "//")) and os.path.isabs(env_wb_dir):
        forbidden_non_token.append(os.path.join(os.path.normpath(env_wb_dir), "token.txt"))

    for fb in forbidden_non_token:
        if fb and _paths_point_to_same_target_hardened(abs_target, fb):
            raise PermissionError("SAFETY VIOLATION: Shared token writer refused config, Webull SDK, or Journal path.")

    if is_protected_enforcer_path(abs_target):
        allowed_enforcer_cands = (
            *list_enforcer_candidate_paths("schwab_token.json", home_dir=dyn_home),
            DEFAULT_SCHWAB_TOKEN_PATH,
            LEGACY_SCHWAB_TOKEN_PATH,
        )
        if not any(_paths_point_to_same_target_hardened(abs_target, c) for c in allowed_enforcer_cands):
            raise PermissionError(
                "SAFETY VIOLATION: Shared token writer refused unexpected path inside protected Enforcer directory."
            )

    parent_dir = os.path.dirname(abs_target)
    if not parent_dir:
        raise PermissionError("Shared Schwab token path must have a valid parent directory.")
    if require_exists or os.path.lexists(parent_dir):
        _check_no_reparse_or_symlink_dir(parent_dir)
        if os.path.basename(_strip_win_extended_prefix(parent_dir)).casefold() == ENFORCER_DATA_DIR_NAME.casefold():
            grandparent = os.path.dirname(parent_dir)
            if grandparent and os.path.lexists(grandparent):
                _check_no_reparse_or_symlink_dir(grandparent)

    if require_exists:
        _check_existing_regular_no_symlink_file(abs_target)

    return abs_target


def _assert_safe_secondary_enforcer_token_candidate(cand_token_path: str) -> str:
    """Lock-only validator for the non-selected dual-path Enforcer `schwab_token.json` candidate."""
    if not cand_token_path or _has_windows_ads(cand_token_path):
        raise PermissionError("Invalid secondary Enforcer token path.")
    abs_cand = os.path.abspath(cand_token_path)
    allowed_cands = (
        *list_enforcer_candidate_paths("schwab_token.json"),
        DEFAULT_SCHWAB_TOKEN_PATH,
        LEGACY_SCHWAB_TOKEN_PATH,
    )
    if not any(_paths_point_to_same_target_hardened(abs_cand, c) for c in allowed_cands):
        raise PermissionError("Secondary lock target is not a canonical Enforcer schwab_token.json candidate.")
    parent_dir = os.path.dirname(abs_cand)
    _check_no_reparse_or_symlink_dir(parent_dir)
    _check_existing_regular_no_symlink_file(abs_cand)
    return abs_cand


def _acquire_os_lock_byte_nonblocking(fd: int) -> None:
    if os.name == "nt" and _msvcrt is not None:
        os.lseek(fd, 0, os.SEEK_SET)
        _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)
    elif _fcntl is not None:
        _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)


def _release_os_lock_byte(fd: int) -> None:
    if os.name == "nt" and _msvcrt is not None:
        os.lseek(fd, 0, os.SEEK_SET)
        _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
    elif _fcntl is not None:
        _fcntl.flock(fd, _fcntl.LOCK_UN)


def _is_lock_contention_error(exc: OSError) -> bool:
    if isinstance(exc, (BlockingIOError, PermissionError)):
        return True
    return exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK, errno.EDEADLK)


def _is_shared_token_lock_held_by_current_thread(target_path: str) -> bool:
    held: Dict[str, int] = getattr(_SHARED_LOCK_HELD_LOCAL, "held", None) or {}
    return held.get(_canonical_lock_key(target_path), 0) > 0


@contextlib.contextmanager
def _shared_schwab_token_lock(
    target_path: str,
    *,
    expected_token_path: str,
    config_path: Optional[str] = None,
    use_enforcer_credentials_enabled: bool = False,
    timeout_sec: float = 20.0,
) -> Iterator[str]:
    """Coordinates on sibling `<schwab_token_path>.lock` using PnL Enforcer's exact lock protocol:
      - In-process `_get_token_lock` acquired first, then OS 1-byte lock (`msvcrt.locking` on Windows
        with explicit `os.lseek(fd, 0, os.SEEK_SET)`, `fcntl.flock` on POSIX).
      - When both `~/.pnl_enforcer/schwab_token.json` and `~/schwab_token.json` exist on disk, acquires
        in canonical order (`~/.pnl_enforcer/` first) and opens the secondary `.lock` with plain `O_RDWR`
        (no `O_CREAT`) so an unused legacy `~/` is never polluted with a new `.lock` file.
      - Leak-free nested `try/finally`; NEVER truncates, `fchmod`s, or unlinks `.lock`."""
    if not use_enforcer_credentials_enabled:
        raise PermissionError("Shared Schwab token lock requires 'Use PnL Enforcer Credentials' to be enabled.")

    abs_primary = _assert_allowed_shared_enforcer_token_path(
        target_path,
        expected_token_path=expected_token_path,
        config_path=config_path,
        require_exists=True,
    )

    eff_timeout = max(0.05, float(timeout_sec))
    deadline = time.monotonic() + eff_timeout

    # Determine lock plan: `[(token_abs_path, create_if_missing), ...]` in deadlock-free canonical order
    new_cand, leg_cand = list_enforcer_candidate_paths("schwab_token.json")
    primary_is_new = _paths_point_to_same_target_hardened(abs_primary, new_cand)
    primary_is_leg = _paths_point_to_same_target_hardened(abs_primary, leg_cand)

    lock_plan: List[Tuple[str, bool]] = []
    if (
        (primary_is_new or primary_is_leg)
        and not _paths_point_to_same_target_hardened(new_cand, leg_cand)
        and _is_regular_non_symlink_file(new_cand)
        and _is_regular_non_symlink_file(leg_cand)
    ):
        if primary_is_new:
            sec_abs = _assert_safe_secondary_enforcer_token_candidate(leg_cand)
            lock_plan = [(abs_primary, True), (sec_abs, False)]
        else:
            sec_abs = _assert_safe_secondary_enforcer_token_candidate(new_cand)
            lock_plan = [(sec_abs, False), (abs_primary, True)]
    else:
        lock_plan = [(abs_primary, True)]

    inproc_locks: List[threading.Lock] = []
    seen_keys: set[str] = set()
    for tok_p, _ in lock_plan:
        k = _canonical_lock_key(tok_p)
        if k not in seen_keys:
            seen_keys.add(k)
            inproc_locks.append(_get_token_lock(tok_p))

    acquired_inproc: List[threading.Lock] = []
    opened_fds: List[Tuple[int, bool]] = []  # (fd, is_os_locked)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)

    try:
        for lk in inproc_locks:
            rem = max(0.001, deadline - time.monotonic())
            if not lk.acquire(timeout=rem):
                raise TimeoutError("Timed out waiting for in-process Schwab token lock.")
            acquired_inproc.append(lk)

        for tok_p, create_lock in lock_plan:
            lock_path = f"{tok_p}.lock"
            if _has_windows_ads(lock_path):
                raise PermissionError("Refusing ADS path on Schwab token lock file.")

            pre_lst: Optional[os.stat_result] = None
            if os.path.lexists(lock_path):
                pre_lst = _check_existing_regular_no_symlink_file(lock_path)

            if create_lock:
                fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | o_nofollow, 0o600)
            else:
                try:
                    fd = os.open(lock_path, os.O_RDWR | o_nofollow)
                except FileNotFoundError:
                    continue

            # Track `fd` immediately so any subsequent validation/timeout closes it cleanly
            opened_fds.append((fd, False))
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise PermissionError("Shared Schwab token lock is not a regular file.")
            if pre_lst is not None and pre_lst.st_ino != 0:
                if fst.st_dev != pre_lst.st_dev or fst.st_ino != pre_lst.st_ino:
                    raise PermissionError("TOCTOU swap detected on shared Schwab token lock file.")

            while True:
                try:
                    _acquire_os_lock_byte_nonblocking(fd)
                    opened_fds[-1] = (fd, True)
                    break
                except OSError as exc:
                    if not _is_lock_contention_error(exc):
                        raise
                    now_m = time.monotonic()
                    if now_m >= deadline:
                        raise TimeoutError(
                            f"Timed out waiting for shared Schwab token lock ({os.path.basename(lock_path)})."
                        ) from exc
                    time.sleep(min(0.05, max(0.005, deadline - now_m)))

        held_map: Dict[str, int] = getattr(_SHARED_LOCK_HELD_LOCAL, "held", None)  # type: ignore[assignment]
        if held_map is None:
            held_map = {}
            _SHARED_LOCK_HELD_LOCAL.held = held_map
        primary_lock_key = _canonical_lock_key(abs_primary)
        held_map[primary_lock_key] = held_map.get(primary_lock_key, 0) + 1
        try:
            yield abs_primary
        finally:
            rem_cnt = held_map.get(primary_lock_key, 0) - 1
            if rem_cnt > 0:
                held_map[primary_lock_key] = rem_cnt
            else:
                held_map.pop(primary_lock_key, None)
    finally:
        for fd, is_locked in reversed(opened_fds):
            if is_locked:
                try:
                    _release_os_lock_byte(fd)
                except OSError:
                    pass
            try:
                os.close(fd)
            except OSError:
                pass
        for lk in reversed(acquired_inproc):
            try:
                lk.release()
            except RuntimeError:
                pass


def _is_windows_sharing_or_permission_error(exc: OSError) -> bool:
    if isinstance(exc, PermissionError):
        return True
    if os.name == "nt" and getattr(exc, "winerror", None) in (5, 32, 33):
        return True
    return False


def _fsync_parent_dir_posix_best_effort(target_path: str) -> None:
    if os.name == "nt" or not hasattr(os, "O_DIRECTORY"):
        return
    parent = os.path.dirname(os.path.abspath(target_path))
    if not parent:
        return
    dfd: Optional[int] = None
    try:
        dfd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        if dfd is not None:
            try:
                os.close(dfd)
            except OSError:
                pass


def _replace_shared_token_with_retry_and_mtime(
    tmp_path: str,
    abs_target: str,
    *,
    prev_mtime_ns: int = 0,
    retries: int = 40,
    delay_sec: float = 0.1,
) -> int:
    """Atomically replaces `abs_target` with `tmp_path` while guaranteeing `st_mtime_ns > prev_mtime_ns`
    so PnL Enforcer's `st_mtime_ns` watcher always hot-reloads the refreshed token."""
    try:
        tmp_st = os.stat(tmp_path)
        if prev_mtime_ns > 0 and tmp_st.st_mtime_ns <= prev_mtime_ns:
            bump_ns = prev_mtime_ns + 10_000_000  # +10ms before replace
            os.utime(tmp_path, ns=(max(tmp_st.st_atime_ns, bump_ns), bump_ns))
    except (OSError, OverflowError):
        pass

    last_err: Optional[Exception] = None
    for attempt in range(max(1, int(retries))):
        try:
            os.replace(tmp_path, abs_target)
            last_err = None
            break
        except OSError as exc:
            last_err = exc
            if not _is_windows_sharing_or_permission_error(exc):
                break
            if attempt + 1 < retries:
                time.sleep(delay_sec)

    if last_err is not None:
        raise RuntimeError(
            f"Could not atomically replace shared {os.path.basename(abs_target)}: {type(last_err).__name__}"
        ) from last_err

    new_mtime_ns = 0
    try:
        post_st = os.stat(abs_target)
        new_mtime_ns = int(post_st.st_mtime_ns)
        if prev_mtime_ns > 0 and new_mtime_ns <= prev_mtime_ns:
            # Coarse-granularity filesystem rounded down -> bump by +1s while still holding `.lock`
            coarse_ns = prev_mtime_ns + 1_000_000_000
            os.utime(abs_target, ns=(max(post_st.st_atime_ns, coarse_ns), coarse_ns))
            new_mtime_ns = int(os.stat(abs_target).st_mtime_ns)
    except (OSError, OverflowError):
        pass

    _fsync_parent_dir_posix_best_effort(abs_target)
    return new_mtime_ns


def _open_shared_token_preflight_tmp(abs_target: str) -> Tuple[int, str]:
    """Pre-creates `<token_path>.tmp.<pid>.<tid>` with `O_CREAT | O_EXCL | O_RDWR` (`0o600`)
    before calling `/v1/oauth/token` so directory/ACL failures fail cleanly prior to token rotation."""
    tmp_path = f"{abs_target}.tmp.{os.getpid()}.{threading.get_ident()}"
    if _has_windows_ads(tmp_path):
        raise PermissionError("Refusing ADS path on shared Schwab token temp file.")
    o_flags = (
        os.O_CREAT
        | os.O_EXCL
        | os.O_RDWR
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        fd = os.open(tmp_path, o_flags, 0o600)
    except FileExistsError:
        # Verify regular non-symlink first; NEVER overwrite/delete a non-empty file (could hold a staged rotated token!)
        ex_lst = _check_existing_regular_no_symlink_file(tmp_path)
        if ex_lst.st_size == 0:
            os.remove(tmp_path)
            fd = os.open(tmp_path, o_flags, 0o600)
        else:
            tmp_path = f"{abs_target}.tmp.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(6)}"
            fd = os.open(tmp_path, o_flags, 0o600)

    if hasattr(os, "fchmod"):
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
    return fd, tmp_path


def _commit_shared_enforcer_schwab_token_from_tmp(
    tmp_fd: int,
    tmp_path: str,
    abs_target: str,
    payload: Dict[str, Any],
    *,
    config_path: Optional[str] = None,
    existing_doc: Dict[str, Any],
    prev_mtime_ns: int = 0,
    retries: int = 40,
    delay_sec: float = 0.1,
    preserve_tmp_on_replace_error: bool = False,
) -> Tuple[int, bool]:
    """Schema-validates, writes, `O_RDWR` `os.fsync`s, and atomically replaces `abs_target`.
    Re-checks path safety ONLY (never re-checks the UI toggle after HTTP 200 — B1).
    Returns `(new_mtime_ns, tmp_preserved_for_recovery)`."""
    fd_open = True
    wrote_and_synced = False
    replaced = False
    try:
        _assert_allowed_shared_enforcer_token_path(
            abs_target,
            expected_token_path=abs_target,
            config_path=config_path,
            require_exists=True,
        )
        if not _is_shared_token_lock_held_by_current_thread(abs_target):
            raise PermissionError(
                "SAFETY VIOLATION: Shared Schwab token writer requires holding _shared_schwab_token_lock."
            )
        raw_bytes = _validate_shared_schwab_token_schema(payload, existing_doc=existing_doc)
        written = 0
        while written < len(raw_bytes):
            written += os.write(tmp_fd, raw_bytes[written:])
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        fd_open = False
        wrote_and_synced = True

        new_mt = _replace_shared_token_with_retry_and_mtime(
            tmp_path,
            abs_target,
            prev_mtime_ns=prev_mtime_ns,
            retries=retries,
            delay_sec=delay_sec,
        )
        replaced = True
        return new_mt, False
    finally:
        if fd_open:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if not replaced:
            if not (preserve_tmp_on_replace_error and wrote_and_synced):
                if os.path.lexists(tmp_path):
                    try:
                        if _is_regular_non_symlink_file(tmp_path):
                            os.remove(tmp_path)
                    except OSError:
                        pass


def _write_shared_enforcer_schwab_token_atomic(
    target_path: str,
    payload: Dict[str, Any],
    *,
    expected_token_path: str,
    config_path: Optional[str] = None,
    use_enforcer_credentials_enabled: bool = False,
    existing_doc: Dict[str, Any],
    prev_mtime_ns: int = 0,
    retries: int = 40,
    delay_sec: float = 0.1,
) -> int:
    """Dedicated, narrowly-scoped, schema-validated atomic writer exclusively for PnL Enforcer's
    resolved shared `schwab_token.json` when `Use PnL Enforcer Credentials` is enabled.
    Caller must hold `_shared_schwab_token_lock`."""
    if not use_enforcer_credentials_enabled:
        raise PermissionError(
            "SAFETY VIOLATION: Shared schwab_token.json write refused because 'Use PnL Enforcer Credentials' is disabled."
        )
    abs_target = _assert_allowed_shared_enforcer_token_path(
        target_path,
        expected_token_path=expected_token_path,
        config_path=config_path,
        require_exists=True,
    )
    if not _is_shared_token_lock_held_by_current_thread(abs_target):
        raise PermissionError(
            "SAFETY VIOLATION: Shared Schwab token writer requires holding _shared_schwab_token_lock."
        )
    # Validate schema & diff BEFORE creating any temp file on disk
    _validate_shared_schwab_token_schema(payload, existing_doc=existing_doc)
    tmp_fd, tmp_path = _open_shared_token_preflight_tmp(abs_target)
    new_mt, _ = _commit_shared_enforcer_schwab_token_from_tmp(
        tmp_fd,
        tmp_path,
        abs_target,
        payload,
        config_path=config_path,
        existing_doc=existing_doc,
        prev_mtime_ns=prev_mtime_ns,
        retries=retries,
        delay_sec=delay_sec,
        preserve_tmp_on_replace_error=False,
    )
    return new_mt


def _read_shared_token_json_hardened(path: str) -> Tuple[Dict[str, Any], int]:
    """Reads `schwab_token.json` and its `st_mtime_ns` from a single hardened `fd` (rejecting
    parent/leaf symlinks, junctions, TOCTOU swaps, and files `> 64 KB`)."""
    st, raw_b, mtime_ns = _read_file_bytes_and_mtime_short_readonly(
        path, max_bytes=_SHARED_SCHWAB_TOKEN_MAX_BYTES
    )
    if st == "missing":
        raise FileNotFoundError(f"File not found: {os.path.basename(path)}")
    if st != "ok" or raw_b is None:
        raise RuntimeError(f"Could not read {os.path.basename(path)} safely ({st}).")
    doc = json.loads(raw_b.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError(f"Expected JSON object in {os.path.basename(path)}.")
    return doc, mtime_ns


def _recover_or_sweep_shared_token_tmps(
    abs_target: str,
    disk_doc: Dict[str, Any],
    disk_mtime_ns: int,
) -> Tuple[Dict[str, Any], int, bool, Optional[Dict[str, Any]]]:
    """Runs inside `_shared_schwab_token_lock`:
      1. Promotes a staged recovery `<token_path>.tmp.<pid>.<tid>` ONLY if all three hold (Round 2 B2):
         (a) `tmp.st_mtime_ns > disk_mtime_ns` (never overwrites a newer Enforcer re-auth),
         (b) passes `_validate_shared_schwab_token_schema` against `disk_doc`, AND
         (c) strict structural diff stays inside `_SCHWAB_ALLOWED_TOKEN_MUTATION_KEYS`.
         Newest qualifying candidate wins. If `os.replace` is still blocked, returns `best_unpromoted_doc`
         so callers never fall back to POSTing a revoked `disk_doc` `refresh_token` (Audit H1).
      2. Sweeps non-qualifying regular files matching `_SHARED_SCHWAB_TMP_RE` older than 10 minutes."""
    parent_dir = os.path.dirname(abs_target)
    if not parent_dir or not os.path.isdir(parent_dir):
        return disk_doc, disk_mtime_ns, False, None

    qualifying: List[Tuple[int, str, Dict[str, Any]]] = []
    non_qualifying: List[Tuple[float, str]] = []

    try:
        names = os.listdir(parent_dir)
    except OSError:
        return disk_doc, disk_mtime_ns, False, None

    for name in names:
        if not _SHARED_SCHWAB_TMP_RE.fullmatch(name):
            continue
        cand_p = os.path.join(parent_dir, name)
        if not _is_regular_non_symlink_file(cand_p):
            continue
        try:
            lst = os.lstat(cand_p)
        except OSError:
            continue

        st_r, raw_b, cand_mt_ns = _read_file_bytes_and_mtime_short_readonly(
            cand_p, max_bytes=_SHARED_SCHWAB_TOKEN_MAX_BYTES
        )
        if st_r == "ok" and raw_b is not None and cand_mt_ns > disk_mtime_ns:
            try:
                cand_doc = json.loads(raw_b.decode("utf-8"))
                if isinstance(cand_doc, dict):
                    _validate_shared_schwab_token_schema(cand_doc, existing_doc=disk_doc)
                    qualifying.append((cand_mt_ns, cand_p, cand_doc))
                    continue
            except Exception:
                pass
        non_qualifying.append((float(lst.st_mtime), cand_p))

    promoted = False
    best_unpromoted_doc: Optional[Dict[str, Any]] = None
    if qualifying:
        qualifying.sort(key=lambda item: item[0], reverse=True)
        _, best_p, best_doc = qualifying[0]
        try:
            _replace_shared_token_with_retry_and_mtime(
                best_p,
                abs_target,
                prev_mtime_ns=disk_mtime_ns,
                retries=10,
                delay_sec=0.05,
            )
            disk_doc, disk_mtime_ns = _read_shared_token_json_hardened(abs_target)
            promoted = True
            for _, older_p, _ in qualifying[1:]:
                try:
                    if _is_regular_non_symlink_file(older_p):
                        os.remove(older_p)
                except OSError:
                    pass
        except Exception:
            # Leave `best_p` intact on disk and surface `best_doc` so revoked `disk_doc` refresh_token is never POSTed
            best_unpromoted_doc = best_doc

    now_wall = time.time()
    for st_mtime, nq_p in non_qualifying:
        if (now_wall - st_mtime) >= _SHARED_ORPHAN_TMP_MAX_AGE_SEC:
            try:
                if _is_regular_non_symlink_file(nq_p):
                    os.remove(nq_p)
            except OSError:
                pass

    return disk_doc, disk_mtime_ns, promoted, best_unpromoted_doc


def read_journal_config_strict(journal_config_path: Optional[str] = None) -> Dict[str, Any]:
    """Reads `pnl_journal_config.json` strictly: returns `{}` if absent, or raises `RuntimeError`
    if present on disk with corrupted JSON so user keys or future sections are never wiped."""
    cfg_path = os.path.abspath(journal_config_path or resolve_journal_config_path())
    if not os.path.isfile(cfg_path):
        return {}
    return _read_json_one_shot(cfg_path)


def update_journal_config(
    journal_config_path: str,
    mutator_fn: Callable[[Dict[str, Any]], None],
    extra_forbidden: Any = (),
) -> Dict[str, Any]:
    """Thread-safe read-modify-write update on `pnl_journal_config.json` that preserves all
    unrelated top-level keys (such as future `ai_review` sections on a `beta` branch)."""
    cfg_path = os.path.abspath(journal_config_path)
    _assert_never_enforcer_path(cfg_path, extra_forbidden)
    with _CONFIG_LOCK:
        doc = read_journal_config_strict(cfg_path)
        if "schema_version" not in doc:
            doc["schema_version"] = 1
        brokers = doc.get("brokers")
        if not isinstance(brokers, dict):
            brokers = {}
            doc["brokers"] = brokers
        mutator_fn(doc)
        _write_json_atomic(cfg_path, doc, extra_forbidden=extra_forbidden)
        return doc


def resolve_broker_mode(
    journal_config_path: Optional[str] = None,
    journal_token_path: Optional[str] = None,
    enforcer_config_path: Optional[str] = None,
    enforcer_token_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Resolves active credential source mode across Standalone (`~/.pnl_journal/pnl_journal_config.json`),
    Read-Only PnL Enforcer Link (`~/.pnl_enforcer/enforcer_config.json` or legacy `~/enforcer_config.json`),
    and First-Launch CSV-Only Mode."""
    j_cfg = os.path.abspath(journal_config_path or resolve_journal_config_path())
    j_tok = os.path.abspath(journal_token_path or resolve_journal_schwab_token_path())
    e_cfg = os.path.abspath(enforcer_config_path or resolve_enforcer_config_path())
    e_tok = os.path.abspath(enforcer_token_path or resolve_enforcer_schwab_token_path())

    enforcer_detected = os.path.isfile(e_cfg)
    journal_cfg_exists = os.path.isfile(j_cfg)
    journal_tok_exists = os.path.isfile(j_tok)
    enforcer_tok_exists = os.path.isfile(e_tok)

    j_doc: Dict[str, Any] = {}
    journal_config_error: Optional[str] = None
    if journal_cfg_exists:
        try:
            j_doc = _read_json_one_shot(j_cfg)
        except Exception as exc:
            journal_config_error = _redact_sensitive(str(exc))

    j_brokers = j_doc.get("brokers") if isinstance(j_doc.get("brokers"), dict) else {}
    j_wb = j_brokers.get("WEBULL") if isinstance(j_brokers.get("WEBULL"), dict) else {}
    j_sc = j_brokers.get("SCHWAB") if isinstance(j_brokers.get("SCHWAB"), dict) else {}

    j_wb_key = sanitize_webull_credential(j_wb.get("app_key"))
    j_wb_sec = sanitize_webull_credential(j_wb.get("app_secret"))
    j_sc_key = str(j_sc.get("app_key") or "").strip()
    j_sc_sec = str(j_sc.get("app_secret") or "").strip()
    j_sc_cb = str(j_sc.get("callback_url") or "").strip() or DEFAULT_SCHWAB_CALLBACK_URL

    has_standalone_wb = bool(j_wb_key and j_wb_sec)
    has_standalone_sc = bool((j_sc_key and j_sc_sec) or journal_tok_exists)

    explicit_toggle = (
        j_doc["use_enforcer_credentials"]
        if isinstance(j_doc.get("use_enforcer_credentials"), bool)
        else None
    )
    if not enforcer_detected:
        use_enforcer = False
    elif explicit_toggle is not None:
        use_enforcer = explicit_toggle
    elif has_standalone_wb or has_standalone_sc:
        use_enforcer = False
    else:
        use_enforcer = True

    e_doc: Dict[str, Any] = {}
    if enforcer_detected:
        try:
            e_doc = _read_json_one_shot(e_cfg)
        except Exception:
            e_doc = {}
    e_brokers = e_doc.get("brokers") if isinstance(e_doc.get("brokers"), dict) else {}
    e_wb = e_brokers.get("WEBULL") if isinstance(e_brokers.get("WEBULL"), dict) else {}
    e_sc = e_brokers.get("SCHWAB") if isinstance(e_brokers.get("SCHWAB"), dict) else {}
    enforcer_schwab_app_key = str(e_sc.get("app_key") or "").strip()
    has_enforcer_wb = bool(
        sanitize_webull_credential(e_wb.get("app_key"))
        and sanitize_webull_credential(e_wb.get("app_secret"))
    )
    has_enforcer_sc = bool(
        enforcer_tok_exists
        or enforcer_schwab_app_key
        or str(e_sc.get("selected_account_id") or "").strip()
        or bool(e_sc.get("cached_accounts"))
    )

    if use_enforcer:
        broker_sync_configured = bool(has_enforcer_wb or has_enforcer_sc)
        active_config_path = e_cfg
        active_token_path = e_tok
        owns_schwab_token = False
        allow_shared_schwab_refresh = True
        mode_label = "enforcer_readonly"
    else:
        broker_sync_configured = bool(has_standalone_wb or has_standalone_sc)
        active_config_path = j_cfg
        active_token_path = j_tok
        owns_schwab_token = not (
            _paths_point_to_same_target(j_tok, e_tok)
            or is_protected_enforcer_path(j_tok, extra_forbidden=(e_cfg, e_tok))
        )
        allow_shared_schwab_refresh = False
        mode_label = "standalone" if broker_sync_configured else "csv_only"

    active_wb_dict = e_wb if use_enforcer else j_wb
    active_webull_md_cred_tag = compute_webull_md_cred_tag(
        active_wb_dict.get("app_key"),
        active_wb_dict.get("app_secret"),
    )
    active_webull_configured = bool(has_enforcer_wb if use_enforcer else has_standalone_wb)

    return {
        "mode": mode_label,
        "enforcer_detected": enforcer_detected,
        "use_enforcer_credentials": use_enforcer,
        "explicit_toggle": explicit_toggle,
        "broker_sync_configured": broker_sync_configured,
        "active_config_path": active_config_path,
        "active_token_path": active_token_path,
        "owns_schwab_token": owns_schwab_token,
        "allow_shared_schwab_refresh": allow_shared_schwab_refresh,
        "journal_config_path": j_cfg,
        "journal_token_path": j_tok,
        "enforcer_config_path": e_cfg,
        "enforcer_token_path": e_tok,
        "journal_config_error": journal_config_error,
        "enforcer_schwab_app_key": enforcer_schwab_app_key,
        "active_webull_md_cred_tag": active_webull_md_cred_tag,
        "active_webull_configured": active_webull_configured,
        "standalone_schwab": {
            "has_app_key": bool(j_sc_key),
            "app_key_masked": mask_key_tail(j_sc_key),
            "has_app_secret": bool(j_sc_sec),
            "callback_url": j_sc_cb,
            "has_token_file": journal_tok_exists,
        },
        "standalone_webull": {
            "has_app_key": bool(j_wb_key),
            "app_key_masked": mask_key_tail(j_wb_key),
            "has_app_secret": bool(j_wb_sec),
        },
    }


# ==============================================================================
# Pure-Stdlib Standalone Schwab OAuth 2.0 Helpers
# ==============================================================================

def validate_schwab_callback_url(raw_url: str) -> str:
    """Validates a Schwab OAuth Redirect URI strictly as loopback HTTPS (`127.0.0.1` or `localhost`),
    preserving trailing slashes byte-for-byte so `/authorize` and `/token` match Schwab's registration."""
    u = str(raw_url or "").strip()
    if not u:
        raise ValueError("Callback URL is required (e.g. https://127.0.0.1:8182).")
    if re.search(r"\s", u):
        raise ValueError("Callback URL must not contain whitespace.")
    parsed = urllib.parse.urlparse(u)
    if parsed.scheme != "https":
        raise ValueError("Schwab requires an https:// Callback URL (e.g. https://127.0.0.1:8182).")
    if parsed.hostname not in ("127.0.0.1", "localhost"):
        raise ValueError("Callback URL host must be 127.0.0.1 or localhost.")
    if parsed.username or parsed.password:
        raise ValueError("Callback URL must not include userinfo.")
    if parsed.query or parsed.fragment:
        raise ValueError("Callback URL must not include query parameters or '#' fragments.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Callback URL contains an invalid port number.") from exc
    if port is not None and (port <= 0 or port > 65535):
        raise ValueError("Callback URL port must be between 1 and 65535.")
    return u


def build_schwab_authorize_url(app_key: str, callback_url: str, state: str) -> str:
    key_s = str(app_key or "").strip()
    if not key_s or re.search(r"\s", key_s):
        raise ValueError("Valid Schwab App Key is required.")
    cb_s = validate_schwab_callback_url(callback_url)
    st_s = str(state or "").strip()
    if not st_s:
        raise ValueError("OAuth state nonce is required.")
    qs = urllib.parse.urlencode(
        {
            "response_type": "code",
            "client_id": key_s,
            "redirect_uri": cb_s,
            "state": st_s,
        }
    )
    return f"{SCHWAB_OAUTH_AUTHORIZE_URL}?{qs}"


def parse_schwab_redirect_input(
    raw_input: str,
    expected_callback_url: str,
    expected_state: Optional[str] = None,
) -> str:
    """Extracts and URL-decodes the Schwab OAuth `code` (`%40` -> `@`) from either:
      1. The full browser redirect URL (`https://127.0.0.1:8182/?code=...&session=...&state=...`),
         verifying origin/path against `expected_callback_url` and `state` via `compare_digest`.
      2. A raw pasted authorization code value (fallback when user copies only the `code` value)."""
    s = str(raw_input or "").strip()
    if not s:
        raise ValueError("Please paste the full redirect URL from your browser address bar.")

    # Chrome/Edge on Windows hide `https://` when drag-selecting the visible omnibox text (`127.0.0.1:8182/?code=...`)
    if re.match(r"^(?:127\.0\.0\.1|localhost)(?:[:/?]|$)", s, re.IGNORECASE):
        s = "https://" + s

    cb_valid = validate_schwab_callback_url(expected_callback_url)
    exp_parsed = urllib.parse.urlparse(cb_valid)
    exp_port = exp_parsed.port or 443
    exp_path_norm = (exp_parsed.path or "").rstrip("/")

    looks_like_url = s.lower().startswith(("https://", "http://"))
    looks_like_qs = ("code=" in s) or ("error=" in s) or ("state=" in s)

    if looks_like_url or looks_like_qs:
        if looks_like_url:
            got_parsed = urllib.parse.urlparse(s)
            try:
                got_port = got_parsed.port or (443 if got_parsed.scheme == "https" else 80)
            except ValueError as exc:
                raise ValueError("Pasted redirect URL has an invalid port.") from exc
            got_path_norm = (got_parsed.path or "").rstrip("/")
            if (
                got_parsed.scheme != exp_parsed.scheme
                or got_parsed.hostname != exp_parsed.hostname
                or got_port != exp_port
                or got_path_norm != exp_path_norm
            ):
                raise ValueError(
                    f"Pasted URL does not match your configured Callback URL ({cb_valid})."
                )
            qs_raw = got_parsed.query
        else:
            qs_raw = s.lstrip("?")

        params = urllib.parse.parse_qs(qs_raw, keep_blank_values=True)
        if "error" in params:
            err_c = (params.get("error") or ["access_denied"])[0].strip()
            err_d = (params.get("error_description") or [""])[0].strip()
            detail = f": {err_d}" if err_d else ""
            raise ValueError(f"Schwab authorization declined or failed ({err_c}{detail}).")

        got_state = (params.get("state") or [""])[0].strip()
        if expected_state:
            if not got_state:
                raise ValueError(
                    "Redirect URL is missing the OAuth state parameter. Click '1. Open Schwab Login' "
                    "to start a fresh login, or paste only the raw code parameter value."
                )
            if not secrets.compare_digest(got_state.encode("utf-8"), expected_state.encode("utf-8")):
                raise ValueError(
                    "OAuth state mismatch (redirect URL is from an older login attempt). "
                    "Click '1. Open Schwab Login' again and paste the new URL."
                )
        code_val = (params.get("code") or [""])[0].strip()
    else:
        code_val = urllib.parse.unquote(s).strip()

    if not code_val or not code_val.isascii() or re.search(r"\s", code_val):
        raise ValueError("No valid authorization code found in the pasted text.")
    return code_val


def default_schwab_oauth_post(
    url: str,
    headers: Dict[str, str],
    form_params: Dict[str, str],
    *,
    timeout_sec: float = 15.0,
) -> Tuple[int, Any]:
    """Hardened stdlib HTTPS POST strictly allowlisted to `https://api.schwabapi.com/v1/oauth/token`."""
    if url != SCHWAB_OAUTH_TOKEN_URL:
        raise ValueError("Refusing non-Schwab OAuth token endpoint")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname != SCHWAB_API_HOST:
        raise ValueError("Refusing non-Schwab OAuth host")

    eff_timeout = max(1.0, float(timeout_sec or 15.0))
    body_bytes = urllib.parse.urlencode(form_params).encode("utf-8")
    ssl_ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl_ctx),
        _NoRedirectHandler(),
    )
    req = urllib.request.Request(url, data=body_bytes, method="POST", headers=headers)
    try:
        with opener.open(req, timeout=eff_timeout) as resp:
            status = int(getattr(resp, "status", 200))
            raw_b = resp.read(_SCHWAB_OAUTH_MAX_SUCCESS_BYTES + 1)
            if len(raw_b) > _SCHWAB_OAUTH_MAX_SUCCESS_BYTES:
                raise ValueError("Schwab OAuth response exceeded 256 KB safety limit.")
            raw = raw_b.decode("utf-8", errors="replace")
            payload = json.loads(raw) if raw.strip() else {}
            return status, payload
    except urllib.error.HTTPError as he:
        code = int(he.code)
        err_payload: Any = None
        try:
            raw_err = he.read(_SCHWAB_OAUTH_MAX_ERROR_BYTES).decode("utf-8", errors="replace")
            if raw_err.strip():
                err_payload = json.loads(raw_err)
        except Exception:
            pass
        finally:
            try:
                he.close()
            except Exception:
                pass
        return code, err_payload


def exchange_schwab_oauth_token(
    *,
    grant_type: str,
    app_key: str,
    app_secret: str,
    code: Optional[str] = None,
    callback_url: Optional[str] = None,
    refresh_token: Optional[str] = None,
    preserve_creation_ts: Optional[int] = None,
    preserve_refresh_expires_at: Optional[int] = None,
    oauth_post_fn: Optional[Callable[[str, Dict[str, str], Dict[str, str]], Tuple[int, Any]]] = None,
) -> Dict[str, Any]:
    """Exchanges an `authorization_code` or `refresh_token` against Schwab OAuth2 (`/v1/oauth/token`).
    Standalone `token_doc` deliberately omits `id_token` and preserves 7-day `refresh_expires_at`;
    `refreshed_fields` exposes normalized response fields for verbatim shared-envelope merging."""
    key_s = str(app_key or "").strip()
    sec_s = str(app_secret or "").strip()
    if not key_s or not sec_s:
        return {
            "ok": False,
            "status": "not_configured",
            "http_status": 0,
            "message": "Schwab App Key and App Secret are required.",
        }

    basic_raw = f"{key_s}:{sec_s}".encode("utf-8")
    basic_b64 = base64.b64encode(basic_raw).decode("ascii")
    headers = {
        "Authorization": f"Basic {basic_b64}",
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
        "User-Agent": "PnLJournal/2.1",
    }

    extra_secrets: List[str] = [key_s, sec_s, basic_b64]
    if grant_type == "authorization_code":
        code_s = str(code or "").strip()
        cb_s = validate_schwab_callback_url(str(callback_url or ""))
        if not code_s:
            return {"ok": False, "status": "invalid_code", "http_status": 0, "message": "Authorization code is empty."}
        extra_secrets.append(code_s)
        form = {
            "grant_type": "authorization_code",
            "code": code_s,
            "redirect_uri": cb_s,
        }
    elif grant_type == "refresh_token":
        ref_s = str(refresh_token or "").strip()
        if not ref_s:
            return {
                "ok": False,
                "status": "reauth_required",
                "invalid_grant": True,
                "http_status": 0,
                "message": "Schwab refresh token is missing — open Settings > Schwab Sync to authenticate.",
            }
        extra_secrets.append(ref_s)
        form = {
            "grant_type": "refresh_token",
            "refresh_token": ref_s,
        }
    else:
        raise ValueError(f"Unsupported grant_type: {grant_type}")

    post_fn = oauth_post_fn if oauth_post_fn is not None else default_schwab_oauth_post
    try:
        st_code, resp_obj = post_fn(SCHWAB_OAUTH_TOKEN_URL, headers, form)
    except Exception as exc:
        return {
            "ok": False,
            "status": "oauth_network_error",
            "invalid_grant": False,
            "http_status": 0,
            "transient": True,
            "message": f"Schwab OAuth network error: {_redact_sensitive(str(exc), extra_secrets)}",
        }

    resp_dict = resp_obj if isinstance(resp_obj, dict) else {}
    err_tag = str(resp_dict.get("error") or "").strip().lower()

    if st_code != 200 or not resp_dict.get("access_token"):
        if grant_type == "authorization_code":
            if st_code in (400, 401):
                if err_tag in _SCHWAB_INVALID_CLIENT_TAGS or st_code == 401:
                    msg = (
                        "Schwab rejected App Key / App Secret (HTTP 401 invalid_client). "
                        "Verify your Schwab Developer App Key and App Secret."
                    )
                else:
                    msg = (
                        "Schwab authorization code expired or was rejected (codes expire in ~30 seconds, "
                        "and Callback URL must match your Schwab app registration). Click '1. Open Schwab Login' "
                        "and paste the redirect URL right away."
                    )
                return {"ok": False, "status": "invalid_grant", "http_status": st_code, "message": msg}
            return {
                "ok": False,
                "status": f"http_{st_code}",
                "http_status": st_code,
                "transient": st_code >= 500,
                "message": f"Schwab OAuth token exchange returned HTTP {st_code}.",
            }

        # Strict `refresh_token` error classification matrix (Council B5):
        if err_tag in _SCHWAB_INVALID_GRANT_TAGS:
            return {
                "ok": False,
                "status": "reauth_required",
                "invalid_grant": True,
                "oauth_error": err_tag,
                "http_status": st_code,
                "transient": False,
                "message": (
                    "Schwab 7-day session expired or was revoked — "
                    "open Settings > Schwab Sync to re-authenticate."
                ),
            }
        if err_tag in _SCHWAB_INVALID_CLIENT_TAGS:
            return {
                "ok": False,
                "status": "oauth_client_error",
                "invalid_grant": False,
                "oauth_error": err_tag,
                "http_status": st_code,
                "transient": False,
                "message": (
                    "Schwab rejected App Key / App Secret (invalid_client). "
                    "Verify your configured Schwab App Key and App Secret."
                ),
            }
        if not err_tag:
            if st_code == 400:
                return {
                    "ok": False,
                    "status": "reauth_required",
                    "invalid_grant": True,
                    "oauth_error": "http_400_untagged",
                    "http_status": 400,
                    "transient": False,
                    "message": (
                        "Schwab 7-day session expired or was revoked — "
                        "open Settings > Schwab Sync to re-authenticate."
                    ),
                }
            if st_code == 401:
                return {
                    "ok": False,
                    "status": "oauth_client_error",
                    "invalid_grant": False,
                    "oauth_error": "http_401_untagged",
                    "http_status": 401,
                    "transient": False,
                    "message": (
                        "Schwab rejected OAuth client credentials (HTTP 401). "
                        "Verify your Schwab App Key and App Secret."
                    ),
                }
            if st_code in (403, 429) or st_code >= 500 or st_code == 200:
                return {
                    "ok": False,
                    "status": "oauth_transient_error",
                    "invalid_grant": False,
                    "oauth_error": f"http_{st_code}",
                    "http_status": st_code,
                    "transient": True,
                    "message": f"Schwab token refresh temporarily unavailable (HTTP {st_code}).",
                }
            return {
                "ok": False,
                "status": "oauth_request_error",
                "invalid_grant": False,
                "oauth_error": f"http_{st_code}",
                "http_status": st_code,
                "transient": False,
                "message": f"Schwab OAuth token refresh rejected request (HTTP {st_code}).",
            }

        if st_code in (403, 429) or st_code >= 500:
            return {
                "ok": False,
                "status": "oauth_transient_error",
                "invalid_grant": False,
                "oauth_error": err_tag,
                "http_status": st_code,
                "transient": True,
                "message": f"Schwab token refresh temporarily unavailable (HTTP {st_code}).",
            }
        safe_tag = re.sub(r"[^a-z0-9_.-]", "_", _redact_sensitive(err_tag, extra_secrets).lower())[:64] or "unknown_error"
        return {
            "ok": False,
            "status": "oauth_request_error",
            "invalid_grant": False,
            "oauth_error": safe_tag,
            "http_status": st_code,
            "transient": False,
            "message": f"Schwab OAuth token refresh returned error ({safe_tag}).",
        }

    now_ts = int(time.time())
    access_tok = str(resp_dict["access_token"]).strip()
    new_ref = str(resp_dict.get("refresh_token") or refresh_token or "").strip()
    try:
        expires_in = max(60, int(resp_dict.get("expires_in") or 1800))
    except (TypeError, ValueError):
        expires_in = 1800

    if grant_type == "refresh_token" and preserve_refresh_expires_at and int(preserve_refresh_expires_at) > 0:
        refresh_exp = int(preserve_refresh_expires_at)
    else:
        refresh_exp = now_ts + SCHWAB_REFRESH_TTL_SEC

    created_ts = (
        int(preserve_creation_ts)
        if (grant_type == "refresh_token" and preserve_creation_ts and int(preserve_creation_ts) > 0)
        else now_ts
    )

    tok_type_raw = str(resp_dict.get("token_type") or "").strip()
    scope_raw = str(resp_dict.get("scope") or "").strip()
    id_tok_raw = str(resp_dict.get("id_token") or "").strip()

    # Standalone `token_doc` deliberately omits `id_token` so no user identity JWT is persisted
    token_doc = {
        "creation_timestamp": created_ts,
        "refresh_expires_at": refresh_exp,
        "token": {
            "access_token": access_tok,
            "refresh_token": new_ref,
            "token_type": tok_type_raw or "Bearer",
            "expires_in": expires_in,
            "expires_at": now_ts + expires_in,
        },
    }
    refreshed_fields = {
        "access_token": access_tok,
        "refresh_token": new_ref,
        "token_type": tok_type_raw,
        "expires_in": expires_in,
        "expires_at": now_ts + expires_in,
        "scope": scope_raw,
        "id_token": id_tok_raw,
    }
    return {
        "ok": True,
        "status": "ok",
        "http_status": 200,
        "token_doc": token_doc,
        "refreshed_fields": refreshed_fields,
    }


def _et_midnight_to_utc(date_et: dt.date) -> dt.datetime:
    """Converts `00:00:00 America/New_York` on `date_et` to an aware UTC `datetime`."""
    naive_utc = et_naive_to_utc(dt.datetime(date_et.year, date_et.month, date_et.day, 0, 0, 0))
    return naive_utc.replace(tzinfo=dt.timezone.utc)


class _WebullEnforcerLiveAbort(Exception):
    """Internal signal raised when PnL Enforcer becomes live before a Webull transient retry."""


class _SchwabResponseTooLarge(ValueError):
    """Raised when a Schwab API JSON payload exceeds `max_bytes`, signaling adaptive window bisection."""


def _et_dates_overlapping_utc_range(start_utc: dt.datetime, end_utc: dt.datetime) -> set[str]:
    """Returns all ET calendar dates (`YYYY-MM-DD`) overlapping `[start_utc, end_utc)` (DST-safe)."""
    s_naive = start_utc.astimezone(dt.timezone.utc).replace(tzinfo=None)
    eff_end = (end_utc - dt.timedelta(seconds=1)) if end_utc > start_utc else start_utc
    e_naive = eff_end.astimezone(dt.timezone.utc).replace(tzinfo=None)
    s_d = utc_naive_to_et(s_naive).date()
    e_d = utc_naive_to_et(e_naive).date()
    if e_d < s_d:
        s_d, e_d = e_d, s_d
    out: set[str] = set()
    cur = s_d
    while cur <= e_d:
        out.add(cur.isoformat())
        cur += dt.timedelta(days=1)
    return out


def _build_schwab_et_windows(
    start_et_d: dt.date,
    today_et_d: dt.date,
    end_utc: dt.datetime,
    span_days: int,
) -> List[Tuple[dt.datetime, dt.datetime]]:
    """Splits `[start_et_d .. today_et_d]` into chronological ET-midnight-aligned UTC windows of at most `span_days`."""
    eff_span = max(1, int(span_days))
    total_days = (today_et_d - start_et_d).days + 1
    if total_days <= eff_span:
        return [(_et_midnight_to_utc(start_et_d), end_utc)]
    windows: List[Tuple[dt.datetime, dt.datetime]] = []
    d_cur = start_et_d
    while d_cur <= today_et_d:
        w_start = _et_midnight_to_utc(d_cur)
        d_next = d_cur + dt.timedelta(days=eff_span)
        if d_next > today_et_d:
            windows.append((w_start, end_utc))
            break
        windows.append((w_start, _et_midnight_to_utc(d_next)))
        d_cur = d_next
    return windows


def _rechunk_schwab_stack_by_span(
    stack: List[Tuple[dt.datetime, dt.datetime]],
    target_span_days: int,
) -> List[Tuple[dt.datetime, dt.datetime]]:
    """Re-chunks any remaining multi-day slices on `stack` wider than `target_span_days` along ET midnights."""
    eff_span = max(1, int(target_span_days))
    rebuilt: List[Tuple[dt.datetime, dt.datetime]] = []
    for w_s, w_e in stack:
        s_d = utc_naive_to_et(w_s.astimezone(dt.timezone.utc).replace(tzinfo=None)).date()
        eff_e = (w_e - dt.timedelta(seconds=1)) if w_e > w_s else w_s
        e_d = utc_naive_to_et(eff_e.astimezone(dt.timezone.utc).replace(tzinfo=None)).date()
        if (e_d - s_d).days + 1 <= eff_span:
            rebuilt.append((w_s, w_e))
            continue
        cur_s = w_s
        d_cur = s_d
        while d_cur <= e_d:
            d_next = d_cur + dt.timedelta(days=eff_span)
            if d_next > e_d:
                rebuilt.append((cur_s, w_e))
                break
            nxt_utc = _et_midnight_to_utc(d_next)
            if nxt_utc <= cur_s or nxt_utc >= w_e:
                rebuilt.append((cur_s, w_e))
                break
            rebuilt.append((cur_s, nxt_utc))
            cur_s = nxt_utc
            d_cur = d_next
    return rebuilt


_TRANSIENT_NET_ERRNOS = frozenset(
    e
    for e in (
        getattr(errno, "ECONNRESET", None),
        getattr(errno, "ECONNABORTED", None),
        getattr(errno, "EPIPE", None),
        getattr(errno, "ETIMEDOUT", None),
        getattr(errno, "EHOSTUNREACH", None),
        getattr(errno, "ENETUNREACH", None),
        getattr(errno, "ECONNREFUSED", None),
        getattr(errno, "EAGAIN", None),
        getattr(errno, "EWOULDBLOCK", None),
    )
    if isinstance(e, int)
)
_TRANSIENT_NET_WINERRORS = frozenset({10053, 10054, 10060, 10061, 10065, 11001, 11002})


def _is_transient_transport_exc(exc: BaseException) -> Tuple[bool, str]:
    """Classifies transport exceptions for opt-in 1-shot market-data retry and returns
    `(is_retryable, secret_free_structured_tag)`. Never retries certificate verification
    failures, HTTP 4xx errors, size-limit/JSON `ValueError`s, or Enforcer live aborts."""
    if isinstance(exc, urllib.error.HTTPError):
        return False, f"HTTPError_{int(exc.code)}"
    inner: BaseException = (
        exc.reason
        if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, BaseException)
        else exc
    )
    cls_name = type(inner).__name__
    win_e = getattr(inner, "winerror", None)
    err_e = getattr(inner, "errno", None)
    if isinstance(win_e, int) and win_e:
        detail_tag = f"{cls_name}:winerror={win_e}"
    elif isinstance(err_e, int) and err_e:
        detail_tag = f"{cls_name}:errno={err_e}"
    else:
        detail_tag = cls_name

    # Explicitly NEVER retry TLS cert errors (subclass of ssl.SSLError), parse/overflow ValueErrors, or auth/perm errors
    if isinstance(
        inner,
        (
            ssl.SSLCertVerificationError,
            ValueError,
            TypeError,
            KeyError,
            MemoryError,
            PermissionError,
            _WebullEnforcerLiveAbort,
        ),
    ):
        return False, detail_tag
    if isinstance(
        inner,
        (
            TimeoutError,
            socket.timeout,
            socket.gaierror,
            ConnectionError,
            http.client.HTTPException,
            ssl.SSLError,
        ),
    ):
        return True, detail_tag
    if isinstance(exc, urllib.error.URLError):
        return True, detail_tag
    if isinstance(inner, OSError):
        if (isinstance(win_e, int) and win_e in _TRANSIENT_NET_WINERRORS) or (
            isinstance(err_e, int) and err_e in _TRANSIENT_NET_ERRNOS
        ):
            return True, detail_tag
    return False, detail_tag


def _mask_account_label(raw_label: str, raw_id: str, broker_prefix: str = "Webull") -> str:
    """Produces a clean, masked UI account label without leaking raw account IDs."""
    lbl = str(raw_label or "").strip()
    rid = str(raw_id or "").strip()
    if rid and len(rid) >= 5 and rid in lbl:
        tail = rid[-4:]
        lbl = lbl.replace(rid, f"...{tail}")
    # Mask any sequence of 5+ digits in label
    lbl = re.sub(r"\b\d{5,}\b", lambda m: f"...{m.group(0)[-4:]}", lbl)
    if lbl:
        return lbl
    if len(rid) >= 4:
        return f"{broker_prefix} (...{rid[-4:]})"
    return f"{broker_prefix} Account"


# ==============================================================================
# Read-Only Config Account Discovery (Schwab + Webull)
# ==============================================================================

def resolve_webull_accounts_info(config_path: Optional[str] = None) -> Dict[str, Any]:
    """Reads `brokers.WEBULL` strictly read-only from Enforcer or standalone config and returns
    configured canonical Webull accounts (`WEBULL_<8hex>`), masked UI labels, and default
    target account for Webull CSV imports."""
    cfg_file = os.path.abspath(config_path or resolve_enforcer_config_path())
    accounts: List[Dict[str, str]] = []
    seen_canon: set[str] = set()
    selected_canon = ""
    has_keys = False

    if os.path.isfile(cfg_file):
        try:
            cfg_doc = _read_json_one_shot(cfg_file)
            wb_cfg = ((cfg_doc.get("brokers") or {}).get("WEBULL") or {})
            if isinstance(wb_cfg, dict):
                app_k = sanitize_webull_credential(wb_cfg.get("app_key"))
                app_s = sanitize_webull_credential(wb_cfg.get("app_secret"))
                has_keys = bool(app_k and app_s)
                sel_raw = str(wb_cfg.get("selected_account_id") or "").strip()
                if sel_raw:
                    selected_canon = canonicalize_webull_account(sel_raw)

                for item in (wb_cfg.get("cached_accounts") or []):
                    if isinstance(item, dict) and item.get("id"):
                        rid = str(item["id"]).strip()
                        if not rid:
                            continue
                        c_key = canonicalize_webull_account(rid)
                        if c_key not in seen_canon:
                            seen_canon.add(c_key)
                            accounts.append(
                                {
                                    "account": c_key,
                                    "label": _mask_account_label(str(item.get("label") or ""), rid, "Webull"),
                                }
                            )
                if sel_raw and selected_canon and selected_canon not in seen_canon:
                    seen_canon.add(selected_canon)
                    accounts.append(
                        {
                            "account": selected_canon,
                            "label": _mask_account_label("", sel_raw, "Webull"),
                        }
                    )
        except Exception:
            pass

    if len(accounts) == 1:
        default_acct = accounts[0]["account"]
    elif len(accounts) > 1 and selected_canon:
        default_acct = selected_canon
    elif len(accounts) > 1:
        default_acct = accounts[0]["account"]
    else:
        default_acct = "WEBULL_DEFAULT"

    return {
        "has_api_keys": has_keys,
        "accounts": accounts,
        "selected_account": selected_canon or (accounts[0]["account"] if len(accounts) == 1 else ""),
        "default_csv_account": default_acct,
    }


def resolve_webull_csv_target_account(
    config_path: Optional[str] = None,
    explicit_account: Optional[str] = None,
) -> str:
    """Resolves the canonical `WEBULL_<8hex>` (or `WEBULL_DEFAULT`) bucket for Webull CSV imports.
    When 1 Webull account is configured in `enforcer_config.json`, automatically returns its
    `WEBULL_<8hex>` so historical CSVs and live `Sync Webull` share one unified bucket from day 1."""
    exp = str(explicit_account or "").strip().upper()
    if exp and re.match(r"^WEBULL_(?:DEFAULT|[0-9A-F]{8})$", exp):
        return exp
    info = resolve_webull_accounts_info(config_path)
    return info["default_csv_account"]


_DISABLED_SYNC_ACCT_RE = re.compile(r"^(?:SCHWAB|WEBULL)_(?:DEFAULT|[A-Z0-9]{3,8})$")


def validate_disabled_sync_account_key(raw_key: Any) -> str:
    """Strictly validates a canonical Schwab/Webull account key for sync toggle mutations."""
    if not isinstance(raw_key, str):
        raise ValueError("Account key must be a string.")
    s = raw_key.strip().upper()
    if not _DISABLED_SYNC_ACCT_RE.match(s):
        raise ValueError(f"Invalid canonical broker account key: {raw_key!r}")
    return s


def normalize_disabled_sync_accounts(raw_items: Any) -> List[str]:
    """Sanitizes a sequence of disabled sync account keys on read/filter (deduped, sorted, max 64)."""
    if not isinstance(raw_items, (list, tuple, set, frozenset)):
        return []
    out: set[str] = set()
    for it in raw_items:
        if isinstance(it, str):
            s = it.strip().upper()
            if _DISABLED_SYNC_ACCT_RE.match(s):
                out.add(s)
                if len(out) >= 64:
                    break
    return sorted(out)


# ==============================================================================
# Clean Adapter Interface (`BrokerSyncAdapter`)
# ==============================================================================

class BrokerSyncAdapter(abc.ABC):
    broker_name: str = "GENERIC"

    @abc.abstractmethod
    def get_status(self) -> Dict[str, Any]:
        """Returns current read-only readiness/token status without mutating any state."""

    @abc.abstractmethod
    def sync_recent(
        self,
        db: JournalDB,
        lookback_days: int = 7,
        disabled_accounts: Optional[Iterable[str]] = None,
        abort_check_fn: Optional[Callable[[], bool]] = None,
        *,
        adaptive_auto: bool = False,
    ) -> Dict[str, Any]:
        """Pulls recent executions read-only and ingests them into `db`."""


# ==============================================================================
# Schwab Trader API Sync Adapter (Read-Only Enforcer Link OR Standalone OAuth2)
# ==============================================================================

class SchwabSyncAdapter(BrokerSyncAdapter):
    broker_name = "SCHWAB"
    ORDERS_MAX_RESULTS = 3000
    TX_CAP_THRESHOLD = 2800
    ORDERS_CAP_THRESHOLD = 2800
    PRECHUNK_THRESHOLD_DAYS = 7
    PRECHUNK_SPAN_DAYS = 7
    ORDERS_LOOKBACK_CAP_DAYS = 7
    MIN_SLICE_SECONDS = 60
    BOUNDARY_OVERLAP_SECONDS = 2
    MAX_CHUNKS_IDLE = 80
    MAX_CHUNKS_ENFORCER = 40
    CHUNK_MAX_BYTES = 24 * 1024 * 1024

    def __init__(
        self,
        token_path: Optional[str] = None,
        config_path: Optional[str] = None,
        http_get_fn: Optional[Callable[[str, str], Tuple[int, Any]]] = None,
        enforcer_running_fn: Optional[Callable[[], bool]] = None,
        *,
        owns_token: bool = False,
        allow_shared_token_refresh: bool = False,
        shared_refresh_gate_fn: Optional[Callable[[], Optional[str]]] = None,
        shared_lock_timeout_sec: float = 20.0,
        enforcer_wait_sec: float = 1.5,
        shared_replace_retries: int = 40,
        shared_replace_delay_sec: float = 0.1,
        oauth_post_fn: Optional[Callable[[str, Dict[str, str], Dict[str, str]], Tuple[int, Any]]] = None,
        forbidden_write_paths: Any = (),
        sleep_fn: Optional[Callable[[float], None]] = None,
        app_version: str = "",
    ):
        self.owns_token = bool(owns_token)
        self.allow_shared_token_refresh = bool(allow_shared_token_refresh)
        if self.owns_token and self.allow_shared_token_refresh:
            raise ValueError("owns_token and allow_shared_token_refresh are mutually exclusive.")
        self._app_version = str(app_version or "").strip()
        self._shared_refresh_gate_fn = shared_refresh_gate_fn
        self._shared_lock_timeout_sec = max(0.05, float(shared_lock_timeout_sec))
        self._enforcer_wait_sec = max(0.0, float(enforcer_wait_sec))
        self._shared_replace_retries = max(1, int(shared_replace_retries))
        self._shared_replace_delay_sec = max(0.005, float(shared_replace_delay_sec))
        self._shared_refresh_disabled_reason: str = ""
        self._forbidden_paths_source = (
            forbidden_write_paths if callable(forbidden_write_paths) else tuple(forbidden_write_paths or ())
        )
        default_tok = resolve_journal_schwab_token_path() if self.owns_token else resolve_enforcer_schwab_token_path()
        default_cfg = resolve_journal_config_path() if self.owns_token else resolve_enforcer_config_path()
        self.token_path = os.path.abspath(token_path or default_tok)
        self.config_path = os.path.abspath(config_path or default_cfg)
        if self.owns_token:
            _assert_never_enforcer_path(self.token_path, self._forbidden_paths)
        elif self.allow_shared_token_refresh:
            # Never crash `reload_adapters()` on environment issues — record reason and degrade read-only (SF5)
            try:
                _assert_allowed_shared_enforcer_token_path(
                    self.token_path,
                    expected_token_path=self.token_path,
                    config_path=self.config_path,
                    require_exists=False,
                )
            except Exception as exc:
                self._shared_refresh_disabled_reason = _redact_sensitive(str(exc))
        self._http_get_fn = http_get_fn
        self._oauth_post_fn = oauth_post_fn
        self._enforcer_running_fn = enforcer_running_fn or is_pnl_enforcer_running
        self._sleep_fn = sleep_fn or time.sleep
        self._last_diag_meta: Dict[str, Any] = {}
        self._last_refresh_outcome: Optional[Dict[str, Any]] = None
        self._span_lock = threading.Lock()
        self._learned_tx_span_days: Dict[str, int] = {}

    @property
    def _forbidden_paths(self) -> Tuple[str, ...]:
        return _resolve_extra_forbidden(self._forbidden_paths_source)

    def _is_enforcer_open(self) -> bool:
        try:
            return bool(self._enforcer_running_fn())
        except Exception:
            return False

    def _is_shared_refresh_active(self) -> bool:
        if self.owns_token or not self.allow_shared_token_refresh:
            return False
        if self._shared_refresh_disabled_reason:
            return False
        if self._shared_refresh_gate_fn is not None:
            try:
                resolved = self._shared_refresh_gate_fn()
            except Exception:
                return False
            if not resolved:
                return False
        return True

    @staticmethod
    def _format_relogin_hint(ref_rem: Optional[int]) -> str:
        if ref_rem is None:
            return ""
        if 0 < ref_rem < 86400:
            hrs_left = max(1, int(round(ref_rem / 3600.0)))
            return f" (7-day login expires in ~{hrs_left}h)"
        if 86400 <= ref_rem < 2 * 86400:
            days_left = max(1, int(round(ref_rem / 86400.0)))
            return f" (re-login needed in ~{days_left}d)"
        return ""

    def _read_schwab_config_fields(self) -> Dict[str, Any]:
        app_key = ""
        app_secret = ""
        callback_url = DEFAULT_SCHWAB_CALLBACK_URL
        selected_hash = ""
        cached_label_map: Dict[str, str] = {}
        cached_accounts_public: List[Dict[str, str]] = []
        read_oauth_client_keys = bool(self.owns_token or self._is_shared_refresh_active())

        if os.path.isfile(self.config_path):
            try:
                cfg_doc = _read_json_one_shot(self.config_path)
                sc_cfg = ((cfg_doc.get("brokers") or {}).get("SCHWAB") or {})
                if isinstance(sc_cfg, dict):
                    if read_oauth_client_keys:
                        app_key = str(sc_cfg.get("app_key") or "").strip()
                        app_secret = str(sc_cfg.get("app_secret") or "").strip()
                        if self.owns_token:
                            callback_url = str(sc_cfg.get("callback_url") or "").strip() or DEFAULT_SCHWAB_CALLBACK_URL
                    selected_hash = str(sc_cfg.get("selected_account_id") or "").strip()
                    seen_sc_public: set[str] = set()
                    for item in (sc_cfg.get("cached_accounts") or []):
                        if isinstance(item, dict) and item.get("id"):
                            hid = str(item["id"]).strip()
                            lbl = str(item.get("label") or "").strip()
                            acct_c = str(item.get("account") or "").strip().upper()
                            cached_label_map[hid] = lbl
                            if not acct_c and lbl:
                                acct_c = canonicalize_account(lbl, "SCHWAB")
                            if acct_c and acct_c not in seen_sc_public:
                                seen_sc_public.add(acct_c)
                                cached_accounts_public.append(
                                    {"account": acct_c, "label": _mask_account_label(lbl, "", "Schwab")}
                                )
            except Exception:
                pass

        return {
            "app_key": app_key,
            "app_secret": app_secret,
            "callback_url": callback_url,
            "selected_hash": selected_hash,
            "cached_label_map": cached_label_map,
            "cached_accounts_public": cached_accounts_public,
        }

    def _load_readonly_credentials(self, allow_enforcer_wait: bool = True) -> Dict[str, Any]:
        """Reads readiness & active `access_token` strictly read-only (zero disk writes, zero `.lock`
        creation, zero network I/O). Tolerates symlinked home directories on the read path (SF4)."""
        enforcer_open = self._is_enforcer_open()
        cfg_fields = self._read_schwab_config_fields()

        if self.owns_token:
            has_keys = bool(cfg_fields["app_key"] and cfg_fields["app_secret"])
            if not os.path.isfile(self.token_path):
                if has_keys:
                    return {
                        "ready": False,
                        "status": "awaiting_oauth",
                        "enforcer_running": enforcer_open,
                        "accounts": cfg_fields["cached_accounts_public"],
                        "message": "Schwab App Key saved — complete OAuth login in Settings > Schwab Sync.",
                    }
                return {
                    "ready": False,
                    "status": "not_configured",
                    "enforcer_running": enforcer_open,
                    "accounts": [],
                    "message": "Schwab sync is not configured. Open Settings > Schwab Sync or use Import CSV / Folder.",
                }
            try:
                tok_doc = _read_json_one_shot(self.token_path)
            except Exception as exc:
                return {
                    "ready": False,
                    "status": "token_unreadable",
                    "enforcer_running": enforcer_open,
                    "accounts": cfg_fields["cached_accounts_public"],
                    "message": f"Could not read standalone Schwab token file ({_redact_sensitive(str(exc))}).",
                }

            tok_inner = tok_doc.get("token") if isinstance(tok_doc.get("token"), dict) else tok_doc
            access_token = str(tok_inner.get("access_token") or "").strip()
            refresh_token = str(tok_inner.get("refresh_token") or "").strip()
            expires_at = _parse_epoch_int(tok_inner.get("expires_at"))
            refresh_expires_at = _parse_epoch_int(tok_doc.get("refresh_expires_at"))
            now_ts = int(time.time())

            ref_rem: Optional[int] = (
                max(0, refresh_expires_at - now_ts) if refresh_expires_at > 0 else None
            )
            relogin_hint = self._format_relogin_hint(ref_rem)

            lock_key = _canonical_lock_key(self.token_path)
            ref_latched = False
            if refresh_token:
                ref_hash = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
                with _SHARED_STATE_GUARD:
                    latched = _SHARED_REFRESH_INVALID_GRANT.get(lock_key)
                    if latched is not None:
                        if latched[0] == ref_hash:
                            ref_latched = True
                        else:
                            _SHARED_REFRESH_INVALID_GRANT.pop(lock_key, None)

            can_refresh = bool(
                has_keys
                and refresh_token
                and not ref_latched
                and (refresh_expires_at == 0 or now_ts < (refresh_expires_at - 60))
            )
            access_valid = bool(access_token and (expires_at == 0 or now_ts < (expires_at - 30)))

            if access_valid:
                return {
                    "ready": True,
                    "status": "ready",
                    "enforcer_running": enforcer_open,
                    "access_token": access_token,
                    "expires_at": expires_at,
                    "seconds_remaining": max(0, expires_at - now_ts) if expires_at else None,
                    "refresh_seconds_remaining": ref_rem,
                    "selected_hash": cfg_fields["selected_hash"],
                    "cached_label_map": cfg_fields["cached_label_map"],
                    "accounts": cfg_fields["cached_accounts_public"],
                    "message": f"Schwab connected (standalone auto-refresh active).{relogin_hint}",
                }
            if can_refresh:
                return {
                    "ready": True,
                    "status": "ready_auto_refresh",
                    "enforcer_running": enforcer_open,
                    "access_token": access_token,
                    "expires_at": expires_at,
                    "seconds_remaining": 0,
                    "refresh_seconds_remaining": ref_rem,
                    "selected_hash": cfg_fields["selected_hash"],
                    "cached_label_map": cfg_fields["cached_label_map"],
                    "accounts": cfg_fields["cached_accounts_public"],
                    "message": f"Schwab connected (will auto-refresh on sync).{relogin_hint}",
                }
            return {
                "ready": False,
                "status": "reauth_required",
                "enforcer_running": enforcer_open,
                "expires_at": expires_at,
                "refresh_seconds_remaining": ref_rem,
                "accounts": cfg_fields["cached_accounts_public"],
                "message": "Schwab 7-day session expired — open Settings > Schwab Sync to re-authenticate.",
            }

        # Shared PnL Enforcer Token Mode (`owns_token=False`)
        tok_disp = format_home_relative_display_path(self.token_path) or "~/.pnl_enforcer/schwab_token.json"
        if not os.path.isfile(self.token_path):
            return {
                "ready": False,
                "status": "missing_token",
                "enforcer_running": enforcer_open,
                "accounts": cfg_fields["cached_accounts_public"],
                "message": f"Schwab token file ({tok_disp}) not found. Authenticate in PnL Enforcer or import CSVs.",
            }

        try:
            tok_doc = _read_json_one_shot(self.token_path)
        except Exception as exc:
            return {
                "ready": False,
                "status": "token_unreadable",
                "enforcer_running": enforcer_open,
                "accounts": cfg_fields["cached_accounts_public"],
                "message": f"Could not read {tok_disp} ({_redact_sensitive(str(exc))}).",
            }

        envelope_valid_for_refresh = True
        try:
            tok_inner, _ = _locate_schwab_token_dict(tok_doc)
        except ValueError:
            envelope_valid_for_refresh = False
            tok_inner = tok_doc.get("token") if isinstance(tok_doc.get("token"), dict) else tok_doc

        access_token = str(tok_inner.get("access_token") or "").strip()
        refresh_token = str(tok_inner.get("refresh_token") or "").strip()
        expires_at = _parse_epoch_int(tok_inner.get("expires_at"))
        now_ts = int(time.time())

        shared_refresh_on = self._is_shared_refresh_active() and envelope_valid_for_refresh
        expiry_margin = 30 if shared_refresh_on else 5

        if (
            allow_enforcer_wait
            and enforcer_open
            and expires_at > 0
            and now_ts >= (expires_at - max(10, expiry_margin))
            and self._enforcer_wait_sec > 0
        ):
            time.sleep(self._enforcer_wait_sec)
            try:
                tok_doc = _read_json_one_shot(self.token_path)
                try:
                    tok_inner, _ = _locate_schwab_token_dict(tok_doc)
                    envelope_valid_for_refresh = True
                except ValueError:
                    envelope_valid_for_refresh = False
                    tok_inner = tok_doc.get("token") if isinstance(tok_doc.get("token"), dict) else tok_doc
                access_token = str(tok_inner.get("access_token") or "").strip()
                refresh_token = str(tok_inner.get("refresh_token") or "").strip()
                expires_at = _parse_epoch_int(tok_inner.get("expires_at"))
                now_ts = int(time.time())
            except Exception:
                pass

        # Informational 7-day remaining window hint (never blocks refresh — Schwab's `/token` is authoritative)
        raw_ref_exp = _parse_epoch_int(tok_doc.get("refresh_expires_at"))
        raw_created = _parse_epoch_int(
            tok_doc.get("creation_timestamp")
            if tok_doc.get("creation_timestamp") is not None
            else tok_inner.get("creation_timestamp")
        )
        shared_ref_rem: Optional[int] = None
        if raw_ref_exp > 0:
            shared_ref_rem = max(0, raw_ref_exp - now_ts)
        elif raw_created > 0:
            shared_ref_rem = max(0, (raw_created + SCHWAB_REFRESH_TTL_SEC) - now_ts)
        relogin_hint = self._format_relogin_hint(shared_ref_rem)

        lock_key = _canonical_lock_key(self.token_path)
        try:
            cur_disk_mt = int(os.stat(self.token_path).st_mtime_ns)
        except OSError:
            cur_disk_mt = 0
        with _SHARED_STATE_GUARD:
            fb_entry = _SHARED_INMEM_FALLBACK_CACHE.get(lock_key)
            if fb_entry is not None and fb_entry.get("disk_mtime_ns") != cur_disk_mt:
                _SHARED_INMEM_FALLBACK_CACHE.pop(lock_key, None)
                fb_entry = None
        if fb_entry is not None:
            fb_acc = str(fb_entry.get("access_token") or "").strip()
            fb_exp = _parse_epoch_int(fb_entry.get("expires_at"))
            if fb_acc and (fb_exp == 0 or now_ts < (fb_exp - 30)):
                out_fb: Dict[str, Any] = {
                    "ready": True,
                    "status": "ready",
                    "enforcer_running": enforcer_open,
                    "access_token": fb_acc,
                    "expires_at": fb_exp,
                    "seconds_remaining": max(0, fb_exp - now_ts) if fb_exp else None,
                    "selected_hash": cfg_fields["selected_hash"],
                    "cached_label_map": cfg_fields["cached_label_map"],
                    "accounts": cfg_fields["cached_accounts_public"],
                    "message": f"Schwab token active (PnL Enforcer link).{relogin_hint}",
                }
                if shared_ref_rem is not None:
                    out_fb["refresh_seconds_remaining"] = shared_ref_rem
                return out_fb

        access_valid = bool(access_token and (expires_at == 0 or now_ts < (expires_at - expiry_margin)))
        if access_valid:
            out_ok: Dict[str, Any] = {
                "ready": True,
                "status": "ready",
                "enforcer_running": enforcer_open,
                "access_token": access_token,
                "expires_at": expires_at,
                "seconds_remaining": max(0, expires_at - now_ts) if expires_at else None,
                "selected_hash": cfg_fields["selected_hash"],
                "cached_label_map": cfg_fields["cached_label_map"],
                "accounts": cfg_fields["cached_accounts_public"],
                "message": (
                    f"Schwab token active (PnL Enforcer link).{relogin_hint}"
                    if shared_refresh_on
                    else "Schwab token active (read-only)."
                ),
            }
            if shared_ref_rem is not None:
                out_ok["refresh_seconds_remaining"] = shared_ref_rem
            return out_ok

        if shared_refresh_on:
            # Legacy pre-`.lock` live Enforcer guard: stay read-only if live Enforcer has no sibling `.lock`
            can_coord_live = (not enforcer_open) or os.path.lexists(f"{self.token_path}.lock")
            has_keys = bool(cfg_fields["app_key"] and cfg_fields["app_secret"])
            if can_coord_live and has_keys and refresh_token:
                ref_hash = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
                is_latched = False
                with _SHARED_STATE_GUARD:
                    latched_rec = _SHARED_REFRESH_INVALID_GRANT.get(lock_key)
                    if latched_rec is not None:
                        if latched_rec[0] == ref_hash:
                            is_latched = True
                        else:
                            _SHARED_REFRESH_INVALID_GRANT.pop(lock_key, None)

                if is_latched:
                    return {
                        "ready": False,
                        "status": "reauth_required",
                        "enforcer_running": enforcer_open,
                        "expires_at": expires_at,
                        "refresh_seconds_remaining": 0,
                        "accounts": cfg_fields["cached_accounts_public"],
                        "message": (
                            "RE-AUTH NEEDED: Shared Schwab 7-day refresh token expired or was revoked — "
                            "open PnL Enforcer to re-authenticate (or toggle off 'Use PnL Enforcer Credentials' in Settings)."
                        ),
                    }

                out_auto: Dict[str, Any] = {
                    "ready": True,
                    "status": "ready_auto_refresh",
                    "enforcer_running": enforcer_open,
                    "access_token": access_token,
                    "expires_at": expires_at,
                    "seconds_remaining": 0,
                    "selected_hash": cfg_fields["selected_hash"],
                    "cached_label_map": cfg_fields["cached_label_map"],
                    "accounts": cfg_fields["cached_accounts_public"],
                    "message": f"Schwab linked via PnL Enforcer (30-min token will auto-refresh on sync).{relogin_hint}",
                }
                if shared_ref_rem is not None:
                    out_auto["refresh_seconds_remaining"] = shared_ref_rem
                return out_auto

        if not access_token:
            return {
                "ready": False,
                "status": "missing_access_token",
                "enforcer_running": enforcer_open,
                "accounts": cfg_fields["cached_accounts_public"],
                "message": f"No active access_token found in {tok_disp}. Re-authenticate in PnL Enforcer.",
            }

        if enforcer_open:
            msg = (
                "Schwab access token is awaiting refresh in PnL Enforcer. "
                "Try Sync Schwab again in a few seconds once Enforcer's HUD refreshes."
            )
        else:
            msg = (
                "Schwab sync skipped (shared 30-min PnL Enforcer token expired and auto-refresh credentials are incomplete). "
                "Open PnL Enforcer briefly, import a CSV, or toggle off 'Use PnL Enforcer Credentials' "
                "in Settings to connect a separate Schwab App for 24/7 sync."
            )
        return {
            "ready": False,
            "status": "token_expired",
            "enforcer_running": enforcer_open,
            "expires_at": expires_at,
            "accounts": cfg_fields["cached_accounts_public"],
            "message": msg,
        }

    def _ensure_standalone_access_token(
        self,
        force_refresh: bool = False,
        failed_access_token: str = "",
    ) -> Dict[str, Any]:
        """Thread-safe standalone OAuth refresh for `~/.pnl_journal/pnl_journal_schwab_token.json`
        (`owns_token=True` ONLY). Proactively refreshes at `expires_at - 300s`, re-reading inside `_get_token_lock`."""
        if not self.owns_token:
            return self._load_readonly_credentials(allow_enforcer_wait=True)
        _assert_never_enforcer_path(self.token_path, self._forbidden_paths)
        enforcer_open = self._is_enforcer_open()
        cfg_fields = self._read_schwab_config_fields()
        app_key = cfg_fields["app_key"]
        app_secret = cfg_fields["app_secret"]

        if not os.path.isfile(self.token_path):
            st = "awaiting_oauth" if (app_key and app_secret) else "not_configured"
            msg = (
                "Schwab App Key saved — complete OAuth login in Settings > Schwab Sync."
                if st == "awaiting_oauth"
                else "Schwab sync is not configured. Open Settings > Schwab Sync or use Import CSV / Folder."
            )
            return {
                "ready": False,
                "status": st,
                "enforcer_running": enforcer_open,
                "accounts": cfg_fields["cached_accounts_public"],
                "message": msg,
            }

        lock_key = _canonical_lock_key(self.token_path)
        tok_lock = _get_token_lock(self.token_path)
        with tok_lock:
            try:
                tok_doc = _read_json_one_shot(self.token_path)
            except Exception as exc:
                return {
                    "ready": False,
                    "status": "token_unreadable",
                    "enforcer_running": enforcer_open,
                    "accounts": cfg_fields["cached_accounts_public"],
                    "message": f"Could not read standalone Schwab token ({_redact_sensitive(str(exc))}).",
                }

            tok_inner = tok_doc.get("token") if isinstance(tok_doc.get("token"), dict) else tok_doc
            access_token = str(tok_inner.get("access_token") or "").strip()
            refresh_token = str(tok_inner.get("refresh_token") or "").strip()
            expires_at = _parse_epoch_int(tok_inner.get("expires_at"))
            creation_ts = _parse_epoch_int(tok_doc.get("creation_timestamp"))
            refresh_expires_at = _parse_epoch_int(tok_doc.get("refresh_expires_at"))
            now_ts = int(time.time())

            is_fresh = bool(access_token and (expires_at == 0 or now_ts < (expires_at - 300)))
            if is_fresh and (not force_refresh or (failed_access_token and access_token != failed_access_token)):
                return {
                    "ready": True,
                    "status": "ready",
                    "enforcer_running": enforcer_open,
                    "access_token": access_token,
                    "selected_hash": cfg_fields["selected_hash"],
                    "cached_label_map": cfg_fields["cached_label_map"],
                    "accounts": cfg_fields["cached_accounts_public"],
                    "message": "Schwab connected.",
                }

            if not app_key or not app_secret or not refresh_token:
                return {
                    "ready": False,
                    "status": "reauth_required",
                    "enforcer_running": enforcer_open,
                    "accounts": cfg_fields["cached_accounts_public"],
                    "message": "Schwab credentials or refresh token missing — open Settings > Schwab Sync to authenticate.",
                }

            if refresh_expires_at > 0 and now_ts >= (refresh_expires_at - 10):
                return {
                    "ready": False,
                    "status": "reauth_required",
                    "enforcer_running": enforcer_open,
                    "accounts": cfg_fields["cached_accounts_public"],
                    "message": "Schwab 7-day session expired — open Settings > Schwab Sync to re-authenticate.",
                }

            ref_hash = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
            now_mono = time.monotonic()
            with _SHARED_STATE_GUARD:
                latched = _SHARED_REFRESH_INVALID_GRANT.get(lock_key)
                if latched is not None and latched[0] != ref_hash:
                    _SHARED_REFRESH_INVALID_GRANT.pop(lock_key, None)
                    latched = None
            if latched is not None and (now_mono - latched[1]) < _SHARED_INVALID_GRANT_MANUAL_COOLDOWN_SEC:
                return {
                    "ready": False,
                    "status": "reauth_required",
                    "enforcer_running": enforcer_open,
                    "accounts": cfg_fields["cached_accounts_public"],
                    "message": "Schwab 7-day session expired or was revoked — open Settings > Schwab Sync to re-authenticate.",
                }

            with _SHARED_STATE_GUARD:
                backoff_until = _TOKEN_BACKOFF_UNTIL.get(lock_key, 0.0)
            if not force_refresh and now_mono < backoff_until:
                if access_token and expires_at > (now_ts + 15):
                    return {
                        "ready": True,
                        "status": "ready",
                        "enforcer_running": enforcer_open,
                        "access_token": access_token,
                        "selected_hash": cfg_fields["selected_hash"],
                        "cached_label_map": cfg_fields["cached_label_map"],
                        "accounts": cfg_fields["cached_accounts_public"],
                        "message": "Schwab connected.",
                    }
                return {
                    "ready": False,
                    "status": "oauth_transient_error",
                    "enforcer_running": enforcer_open,
                    "accounts": cfg_fields["cached_accounts_public"],
                    "message": "Schwab token refresh paused briefly after a temporary network/server error — try again shortly.",
                }

            ex_res = exchange_schwab_oauth_token(
                grant_type="refresh_token",
                app_key=app_key,
                app_secret=app_secret,
                refresh_token=refresh_token,
                preserve_creation_ts=creation_ts,
                preserve_refresh_expires_at=refresh_expires_at,
                oauth_post_fn=self._oauth_post_fn,
            )
            if not ex_res.get("ok"):
                if ex_res.get("invalid_grant"):
                    with _SHARED_STATE_GUARD:
                        _SHARED_REFRESH_INVALID_GRANT[lock_key] = (ref_hash, time.monotonic())
                elif ex_res.get("transient"):
                    with _SHARED_STATE_GUARD:
                        _TOKEN_BACKOFF_UNTIL[lock_key] = time.monotonic() + 25.0
                    if not force_refresh and access_token and expires_at > (now_ts + 15):
                        return {
                            "ready": True,
                            "status": "ready",
                            "enforcer_running": enforcer_open,
                            "access_token": access_token,
                            "selected_hash": cfg_fields["selected_hash"],
                            "cached_label_map": cfg_fields["cached_label_map"],
                            "accounts": cfg_fields["cached_accounts_public"],
                            "message": "Schwab connected.",
                        }
                return {
                    "ready": False,
                    "status": str(ex_res.get("status") or "reauth_required"),
                    "enforcer_running": enforcer_open,
                    "accounts": cfg_fields["cached_accounts_public"],
                    "message": str(ex_res.get("message") or "Schwab token refresh failed."),
                }

            with _SHARED_STATE_GUARD:
                _TOKEN_BACKOFF_UNTIL.pop(lock_key, None)
                _SHARED_REFRESH_INVALID_GRANT.pop(lock_key, None)
            new_doc = ex_res["token_doc"]
            _write_json_atomic(self.token_path, new_doc, extra_forbidden=self._forbidden_paths)
            new_access = str(new_doc["token"]["access_token"]).strip()
            return {
                "ready": True,
                "status": "ready",
                "enforcer_running": enforcer_open,
                "access_token": new_access,
                "selected_hash": cfg_fields["selected_hash"],
                "cached_label_map": cfg_fields["cached_label_map"],
                "accounts": cfg_fields["cached_accounts_public"],
                "message": "Schwab token refreshed cleanly.",
            }

    def _ensure_shared_enforcer_access_token(
        self,
        force_refresh: bool = False,
        failed_access_token: str = "",
    ) -> Dict[str, Any]:
        """Check-Lock-Recheck shared PnL Enforcer `schwab_token.json` refresh (`owns_token=False`):
          1. Fast read-only path when 30-min `access_token` is valid (zero writes, zero `.lock`).
          2. Enforcer-first wait + legacy no-`.lock` guard when PnL Enforcer is live.
          3. Bounded `<token_path>.lock` -> single pre-POST gate -> recovery promote -> hardened
             Recheck -> pre-flight `O_EXCL` tmp -> `/v1/oauth/token` (~5s soft socket bound) ->
             verbatim envelope merge + `O_RDWR` `os.fsync` + `st_mtime_ns` advance + `os.replace` retry."""
        if self.owns_token:
            return self._ensure_standalone_access_token(
                force_refresh=force_refresh, failed_access_token=failed_access_token
            )
        if not self.allow_shared_token_refresh or self._shared_refresh_disabled_reason:
            return self._load_readonly_credentials(allow_enforcer_wait=True)

        enforcer_open = self._is_enforcer_open()
        cfg_fields = self._read_schwab_config_fields()
        tok_disp = format_home_relative_display_path(self.token_path) or "~/.pnl_enforcer/schwab_token.json"

        if not os.path.isfile(self.token_path):
            return {
                "ready": False,
                "status": "missing_token",
                "enforcer_running": enforcer_open,
                "accounts": cfg_fields["cached_accounts_public"],
                "message": f"Schwab token file ({tok_disp}) not found. Authenticate in PnL Enforcer or import CSVs.",
            }

        lock_key = _canonical_lock_key(self.token_path)
        try:
            cur_disk_mt = int(os.stat(self.token_path).st_mtime_ns)
        except OSError:
            cur_disk_mt = 0

        with _SHARED_STATE_GUARD:
            fb_entry = _SHARED_INMEM_FALLBACK_CACHE.get(lock_key)
            if fb_entry is not None and fb_entry.get("disk_mtime_ns") != cur_disk_mt:
                _SHARED_INMEM_FALLBACK_CACHE.pop(lock_key, None)
                fb_entry = None

        now_ts = int(time.time())
        if fb_entry is not None and not fb_entry.get("needs_recovery_promote"):
            fb_acc = str(fb_entry.get("access_token") or "").strip()
            fb_exp = _parse_epoch_int(fb_entry.get("expires_at"))
            if (
                fb_acc
                and (fb_exp == 0 or now_ts < (fb_exp - 30))
                and (not force_refresh or (failed_access_token and fb_acc != failed_access_token))
            ):
                return {
                    "ready": True,
                    "status": "ready",
                    "enforcer_running": enforcer_open,
                    "access_token": fb_acc,
                    "expires_at": fb_exp,
                    "selected_hash": cfg_fields["selected_hash"],
                    "cached_label_map": cfg_fields["cached_label_map"],
                    "accounts": cfg_fields["cached_accounts_public"],
                    "warning": fb_entry.get("warning"),
                    "write_warning_code": fb_entry.get("write_warning_code"),
                    "message": "Schwab token active (in-memory fallback).",
                }

        # Step 1: Fast Read-Only Check (ZERO `.lock`, ZERO writes)
        try:
            ro_doc = _read_json_one_shot(self.token_path)
        except Exception as exc:
            return {
                "ready": False,
                "status": "token_unreadable",
                "enforcer_running": enforcer_open,
                "accounts": cfg_fields["cached_accounts_public"],
                "message": f"Could not read {tok_disp} ({_redact_sensitive(str(exc))}).",
            }

        try:
            ro_inner, _ = _locate_schwab_token_dict(ro_doc)
        except ValueError:
            # Unfamiliar/hybrid envelope -> fail closed to strictly read-only mode
            return self._load_readonly_credentials(allow_enforcer_wait=True)

        ro_acc = str(ro_inner.get("access_token") or "").strip()
        ro_exp = _parse_epoch_int(ro_inner.get("expires_at"))
        now_ts = int(time.time())
        pending_recovery = bool(fb_entry is not None and fb_entry.get("needs_recovery_promote"))

        if not force_refresh and not pending_recovery and ro_acc and (ro_exp == 0 or now_ts < (ro_exp - 30)):
            return {
                "ready": True,
                "status": "ready",
                "enforcer_running": enforcer_open,
                "access_token": ro_acc,
                "expires_at": ro_exp,
                "seconds_remaining": max(0, ro_exp - now_ts) if ro_exp else None,
                "selected_hash": cfg_fields["selected_hash"],
                "cached_label_map": cfg_fields["cached_label_map"],
                "accounts": cfg_fields["cached_accounts_public"],
                "message": "Schwab token active (PnL Enforcer link).",
            }

        # Step 2: Enforcer-first brief wait + legacy pre-`.lock` live Enforcer guard
        if enforcer_open and not force_refresh and not pending_recovery and self._enforcer_wait_sec > 0:
            time.sleep(self._enforcer_wait_sec)
            enforcer_open = self._is_enforcer_open()
            try:
                ro_doc2 = _read_json_one_shot(self.token_path)
                ro_inner2, _ = _locate_schwab_token_dict(ro_doc2)
                ro_acc2 = str(ro_inner2.get("access_token") or "").strip()
                ro_exp2 = _parse_epoch_int(ro_inner2.get("expires_at"))
                now_ts = int(time.time())
                if ro_acc2 and (ro_exp2 == 0 or now_ts < (ro_exp2 - 30)):
                    return {
                        "ready": True,
                        "status": "ready",
                        "enforcer_running": enforcer_open,
                        "access_token": ro_acc2,
                        "expires_at": ro_exp2,
                        "seconds_remaining": max(0, ro_exp2 - now_ts) if ro_exp2 else None,
                        "selected_hash": cfg_fields["selected_hash"],
                        "cached_label_map": cfg_fields["cached_label_map"],
                        "accounts": cfg_fields["cached_accounts_public"],
                        "message": "Schwab token active (refreshed by PnL Enforcer).",
                    }
            except Exception:
                pass

        if enforcer_open and not os.path.lexists(f"{self.token_path}.lock"):
            return {
                "ready": False,
                "status": "token_expired",
                "enforcer_running": True,
                "expires_at": ro_exp,
                "accounts": cfg_fields["cached_accounts_public"],
                "message": (
                    "Schwab access token is awaiting refresh in PnL Enforcer. "
                    "Try Sync Schwab again in a few seconds once Enforcer's HUD refreshes."
                ),
            }

        # Step 3: Pre-lock gate & write-path symlink/junction safety check (never creates `.lock` if toggle is OFF — L1)
        if self._shared_refresh_gate_fn is not None:
            try:
                pre_resolved_tok = self._shared_refresh_gate_fn()
            except Exception:
                pre_resolved_tok = None
            if not pre_resolved_tok:
                return self._load_readonly_credentials(allow_enforcer_wait=False)
            if not _paths_point_to_same_target_hardened(self.token_path, pre_resolved_tok):
                return {
                    "ready": False,
                    "status": "token_path_changed",
                    "enforcer_running": enforcer_open,
                    "accounts": cfg_fields["cached_accounts_public"],
                    "message": "PnL Enforcer token path changed during sync — click Sync Schwab again.",
                }

        try:
            _assert_allowed_shared_enforcer_token_path(
                self.token_path,
                expected_token_path=self.token_path,
                config_path=self.config_path,
                require_exists=True,
            )
        except PermissionError:
            return self._load_readonly_credentials(allow_enforcer_wait=False)

        # Step 4: Acquire sibling `<token_path>.lock` (bounded timeout)
        try:
            with _shared_schwab_token_lock(
                self.token_path,
                expected_token_path=self.token_path,
                config_path=self.config_path,
                use_enforcer_credentials_enabled=True,
                timeout_sec=self._shared_lock_timeout_sec,
            ):
                # Authoritative in-lock pre-POST gate check (B1 + B3)
                if self._shared_refresh_gate_fn is not None:
                    try:
                        resolved_tok = self._shared_refresh_gate_fn()
                    except Exception:
                        resolved_tok = None
                    if not resolved_tok:
                        return self._load_readonly_credentials(allow_enforcer_wait=False)
                    if not _paths_point_to_same_target_hardened(self.token_path, resolved_tok):
                        return {
                            "ready": False,
                            "status": "token_path_changed",
                            "enforcer_running": enforcer_open,
                            "accounts": cfg_fields["cached_accounts_public"],
                            "message": "PnL Enforcer token path changed during sync — click Sync Schwab again.",
                        }

                try:
                    tok_doc, prev_mtime_ns = _read_shared_token_json_hardened(self.token_path)
                    tok_inner, _ = _locate_schwab_token_dict(tok_doc)
                except Exception:
                    return self._load_readonly_credentials(allow_enforcer_wait=False)

                tok_doc, prev_mtime_ns, did_promote, best_unpromoted_doc = _recover_or_sweep_shared_token_tmps(
                    self.token_path, tok_doc, prev_mtime_ns
                )
                if did_promote:
                    with _SHARED_STATE_GUARD:
                        _SHARED_INMEM_FALLBACK_CACHE.pop(lock_key, None)
                    try:
                        tok_inner, _ = _locate_schwab_token_dict(tok_doc)
                    except ValueError:
                        return self._load_readonly_credentials(allow_enforcer_wait=False)
                elif best_unpromoted_doc is not None:
                    # Audit H1: A valid newer recovery `.tmp` exists on disk, but `os.replace` onto `schwab_token.json`
                    # is STILL blocked! NEVER fall back to POSTing `disk_doc`'s already-rotated/revoked refresh_token!
                    unp_inner, _ = _locate_schwab_token_dict(best_unpromoted_doc)
                    unp_acc = str(unp_inner.get("access_token") or "").strip()
                    unp_exp = _parse_epoch_int(unp_inner.get("expires_at"))
                    now_ts = int(time.time())
                    unp_warn = (
                        "TOKEN WRITE ERROR: Schwab rotated the refresh token, but updating schwab_token.json "
                        "remains blocked by another local process; staged recovery file preserved for next sync."
                    )
                    if (
                        unp_acc
                        and (unp_exp == 0 or now_ts < (unp_exp - 30))
                        and (not force_refresh or (failed_access_token and unp_acc != failed_access_token))
                    ):
                        with _SHARED_STATE_GUARD:
                            _SHARED_INMEM_FALLBACK_CACHE[lock_key] = {
                                "access_token": unp_acc,
                                "expires_at": unp_exp,
                                "disk_mtime_ns": prev_mtime_ns,
                                "needs_recovery_promote": True,
                                "warning": unp_warn,
                                "write_warning_code": "token_write_error",
                            }
                        return {
                            "ready": True,
                            "status": "ready",
                            "enforcer_running": enforcer_open,
                            "access_token": unp_acc,
                            "expires_at": unp_exp,
                            "selected_hash": cfg_fields["selected_hash"],
                            "cached_label_map": cfg_fields["cached_label_map"],
                            "accounts": cfg_fields["cached_accounts_public"],
                            "warning": unp_warn,
                            "write_warning_code": "token_write_error",
                            "message": unp_warn,
                        }
                    return {
                        "ready": False,
                        "status": "token_write_error",
                        "enforcer_running": enforcer_open,
                        "accounts": cfg_fields["cached_accounts_public"],
                        "message": (
                            "Cannot refresh shared Schwab token while schwab_token.json is locked by another local "
                            "process (staged rotated token preserved on disk — close conflicting reader and retry)."
                        ),
                    }

                disk_access = str(tok_inner.get("access_token") or "").strip()
                disk_refresh = str(tok_inner.get("refresh_token") or "").strip()
                disk_expires_at = _parse_epoch_int(tok_inner.get("expires_at"))
                now_ts = int(time.time())
                disk_is_fresh = bool(disk_access and (disk_expires_at == 0 or now_ts < (disk_expires_at - 30)))

                # Recheck: if another process/thread already refreshed on disk, reuse with ZERO network I/O!
                if disk_is_fresh and (
                    not force_refresh or (failed_access_token and disk_access != failed_access_token)
                ):
                    with _SHARED_STATE_GUARD:
                        _TOKEN_BACKOFF_UNTIL.pop(lock_key, None)
                    if disk_refresh:
                        d_ref_hash = hashlib.sha256(disk_refresh.encode("utf-8")).hexdigest()
                        with _SHARED_STATE_GUARD:
                            latched_cur = _SHARED_REFRESH_INVALID_GRANT.get(lock_key)
                            if latched_cur is not None and latched_cur[0] != d_ref_hash:
                                _SHARED_REFRESH_INVALID_GRANT.pop(lock_key, None)
                    return {
                        "ready": True,
                        "status": "ready",
                        "enforcer_running": enforcer_open,
                        "access_token": disk_access,
                        "expires_at": disk_expires_at,
                        "selected_hash": cfg_fields["selected_hash"],
                        "cached_label_map": cfg_fields["cached_label_map"],
                        "accounts": cfg_fields["cached_accounts_public"],
                        "message": "Schwab token active.",
                    }

                # 60s cross-sync rate limit on forced 401 refresh for a token THIS process just minted (SF8)
                if force_refresh and disk_access:
                    disk_acc_hash = hashlib.sha256(disk_access.encode("utf-8")).hexdigest()
                    with _SHARED_STATE_GUARD:
                        minted_rec = _SHARED_TOKEN_MINTED_AT.get(lock_key)
                    if (
                        minted_rec is not None
                        and minted_rec[0] == disk_acc_hash
                        and (time.monotonic() - minted_rec[1]) < _SHARED_FORCED_REFRESH_MIN_INTERVAL_SEC
                    ):
                        return {
                            "ready": False,
                            "status": "oauth_auth_rejected",
                            "enforcer_running": enforcer_open,
                            "accounts": cfg_fields["cached_accounts_public"],
                            "message": (
                                "Schwab rejected a freshly refreshed access token (HTTP 401). "
                                "Verify Schwab account permissions in PnL Enforcer or try again in a minute."
                            ),
                        }

                cfg_fields = self._read_schwab_config_fields()
                app_key = cfg_fields["app_key"]
                app_secret = cfg_fields["app_secret"]
                if not app_key or not app_secret or not disk_refresh:
                    return self._load_readonly_credentials(allow_enforcer_wait=False)

                ref_hash = hashlib.sha256(disk_refresh.encode("utf-8")).hexdigest()
                now_mono = time.monotonic()
                with _SHARED_STATE_GUARD:
                    latched = _SHARED_REFRESH_INVALID_GRANT.get(lock_key)
                    if latched is not None and latched[0] != ref_hash:
                        _SHARED_REFRESH_INVALID_GRANT.pop(lock_key, None)
                        latched = None
                if latched is not None and (now_mono - latched[1]) < _SHARED_INVALID_GRANT_MANUAL_COOLDOWN_SEC:
                    return {
                        "ready": False,
                        "status": "reauth_required",
                        "enforcer_running": enforcer_open,
                        "accounts": cfg_fields["cached_accounts_public"],
                        "message": (
                            "RE-AUTH NEEDED: Shared Schwab 7-day refresh token expired or was revoked — "
                            "open PnL Enforcer to re-authenticate (or toggle off 'Use PnL Enforcer Credentials' in Settings)."
                        ),
                    }

                with _SHARED_STATE_GUARD:
                    backoff_until = _TOKEN_BACKOFF_UNTIL.get(lock_key, 0.0)
                if not force_refresh and now_mono < backoff_until:
                    if disk_access and disk_expires_at > (now_ts + 15):
                        return {
                            "ready": True,
                            "status": "ready",
                            "enforcer_running": enforcer_open,
                            "access_token": disk_access,
                            "selected_hash": cfg_fields["selected_hash"],
                            "cached_label_map": cfg_fields["cached_label_map"],
                            "accounts": cfg_fields["cached_accounts_public"],
                            "message": "Schwab token active.",
                        }
                    return {
                        "ready": False,
                        "status": "oauth_transient_error",
                        "enforcer_running": enforcer_open,
                        "accounts": cfg_fields["cached_accounts_public"],
                        "message": "Schwab token refresh paused briefly after a temporary network/server error — try again shortly.",
                    }

                # Pre-flight `O_EXCL` temp file open BEFORE POST so directory/ACL failures never lose a rotated token (B2)
                try:
                    tmp_fd, tmp_path = _open_shared_token_preflight_tmp(self.token_path)
                except OSError as pre_exc:
                    return {
                        "ready": False,
                        "status": "token_write_error",
                        "enforcer_running": enforcer_open,
                        "accounts": cfg_fields["cached_accounts_public"],
                        "message": f"Cannot prepare shared Schwab token file for refresh ({type(pre_exc).__name__}).",
                    }

                # Call-time lookup of `default_schwab_oauth_post` so test-suite tripwires cannot be bypassed (B6)
                eff_post_fn = (
                    self._oauth_post_fn
                    if self._oauth_post_fn is not None
                    else (
                        lambda u, h, f: default_schwab_oauth_post(
                            u, h, f, timeout_sec=_SHARED_OAUTH_POST_TIMEOUT_SEC
                        )
                    )
                )

                ex_res: Optional[Dict[str, Any]] = None
                try:
                    ex_res = exchange_schwab_oauth_token(
                        grant_type="refresh_token",
                        app_key=app_key,
                        app_secret=app_secret,
                        refresh_token=disk_refresh,
                        oauth_post_fn=eff_post_fn,
                    )
                finally:
                    if ex_res is None or not ex_res.get("ok"):
                        try:
                            os.close(tmp_fd)
                        except OSError:
                            pass
                        try:
                            if os.path.lexists(tmp_path) and _is_regular_non_symlink_file(tmp_path):
                                os.remove(tmp_path)
                        except OSError:
                            pass

                if not ex_res.get("ok"):
                    if ex_res.get("invalid_grant"):
                        with _SHARED_STATE_GUARD:
                            _SHARED_REFRESH_INVALID_GRANT[lock_key] = (ref_hash, time.monotonic())
                        return {
                            "ready": False,
                            "status": "reauth_required",
                            "enforcer_running": enforcer_open,
                            "accounts": cfg_fields["cached_accounts_public"],
                            "message": (
                                "RE-AUTH NEEDED: Shared Schwab 7-day refresh token expired or was revoked — "
                                "open PnL Enforcer to re-authenticate (or toggle off 'Use PnL Enforcer Credentials' in Settings)."
                            ),
                        }
                    if ex_res.get("status") == "oauth_client_error":
                        return {
                            "ready": False,
                            "status": "oauth_client_error",
                            "enforcer_running": enforcer_open,
                            "accounts": cfg_fields["cached_accounts_public"],
                            "message": (
                                "Schwab rejected App Key / App Secret from PnL Enforcer config (invalid_client) — "
                                "verify Schwab credentials in PnL Enforcer."
                            ),
                        }
                    if ex_res.get("transient"):
                        with _SHARED_STATE_GUARD:
                            _TOKEN_BACKOFF_UNTIL[lock_key] = time.monotonic() + 25.0
                        if not force_refresh and disk_access and disk_expires_at > (now_ts + 15):
                            return {
                                "ready": True,
                                "status": "ready",
                                "enforcer_running": enforcer_open,
                                "access_token": disk_access,
                                "selected_hash": cfg_fields["selected_hash"],
                                "cached_label_map": cfg_fields["cached_label_map"],
                                "accounts": cfg_fields["cached_accounts_public"],
                                "message": "Schwab token active.",
                            }
                    return {
                        "ready": False,
                        "status": str(ex_res.get("status") or "oauth_transient_error"),
                        "enforcer_running": enforcer_open,
                        "accounts": cfg_fields["cached_accounts_public"],
                        "message": str(ex_res.get("message") or "Schwab token refresh failed."),
                    }

                with _SHARED_STATE_GUARD:
                    _TOKEN_BACKOFF_UNTIL.pop(lock_key, None)
                    _SHARED_REFRESH_INVALID_GRANT.pop(lock_key, None)

                ref_fields = ex_res["refreshed_fields"]
                new_access = str(ref_fields["access_token"]).strip()
                new_refresh = str(ref_fields["refresh_token"]).strip()
                new_exp_at = int(ref_fields["expires_at"])
                refresh_rotated = bool(new_refresh and new_refresh != disk_refresh)

                with _SHARED_STATE_GUARD:
                    _SHARED_TOKEN_MINTED_AT[lock_key] = (
                        hashlib.sha256(new_access.encode("utf-8")).hexdigest(),
                        time.monotonic(),
                    )

                try:
                    merged_doc = _merge_refreshed_schwab_token_envelope(tok_doc, ref_fields)
                    _commit_shared_enforcer_schwab_token_from_tmp(
                        tmp_fd,
                        tmp_path,
                        self.token_path,
                        merged_doc,
                        config_path=self.config_path,
                        existing_doc=tok_doc,
                        prev_mtime_ns=prev_mtime_ns,
                        retries=self._shared_replace_retries,
                        delay_sec=self._shared_replace_delay_sec,
                        preserve_tmp_on_replace_error=refresh_rotated,
                    )
                    with _SHARED_STATE_GUARD:
                        _SHARED_INMEM_FALLBACK_CACHE.pop(lock_key, None)
                    return {
                        "ready": True,
                        "status": "ready",
                        "enforcer_running": enforcer_open,
                        "access_token": new_access,
                        "expires_at": new_exp_at,
                        "selected_hash": cfg_fields["selected_hash"],
                        "cached_label_map": cfg_fields["cached_label_map"],
                        "accounts": cfg_fields["cached_accounts_public"],
                        "message": "Schwab shared token refreshed cleanly.",
                    }
                except Exception as w_exc:
                    tmp_kept = bool(refresh_rotated and os.path.isfile(tmp_path))
                    if tmp_kept:
                        warn_msg = (
                            "TOKEN WRITE ERROR: Schwab rotated the refresh token, but updating schwab_token.json "
                            "was blocked by another local process; staged recovery file preserved for next sync."
                        )
                        warn_code = "token_write_error"
                    else:
                        warn_msg = (
                            f"Schwab token refreshed in memory for this sync, but schwab_token.json "
                            f"could not be updated ({type(w_exc).__name__})."
                        )
                        warn_code = "token_write_error" if refresh_rotated else "token_write_inmem_fallback"

                    with _SHARED_STATE_GUARD:
                        _SHARED_INMEM_FALLBACK_CACHE[lock_key] = {
                            "access_token": new_access,
                            "expires_at": new_exp_at,
                            "disk_mtime_ns": prev_mtime_ns,
                            "needs_recovery_promote": tmp_kept,
                            "warning": warn_msg,
                            "write_warning_code": warn_code,
                        }
                    return {
                        "ready": True,
                        "status": "ready",
                        "enforcer_running": enforcer_open,
                        "access_token": new_access,
                        "expires_at": new_exp_at,
                        "selected_hash": cfg_fields["selected_hash"],
                        "cached_label_map": cfg_fields["cached_label_map"],
                        "accounts": cfg_fields["cached_accounts_public"],
                        "warning": warn_msg,
                        "write_warning_code": warn_code,
                        "message": warn_msg,
                    }
        except TimeoutError:
            return {
                "ready": False,
                "status": "token_lock_busy",
                "enforcer_running": enforcer_open,
                "accounts": cfg_fields["cached_accounts_public"],
                "message": (
                    "Schwab token refresh is currently busy in another process (PnL Enforcer) — "
                    "try Sync Schwab again in a moment."
                ),
            }
        except PermissionError:
            return self._load_readonly_credentials(allow_enforcer_wait=False)
        except OSError as lock_exc:
            if lock_exc.errno in (getattr(errno, "ELOOP", -1), getattr(errno, "EMLINK", -1)):
                return self._load_readonly_credentials(allow_enforcer_wait=False)
            return {
                "ready": False,
                "status": "token_write_error",
                "enforcer_running": enforcer_open,
                "accounts": cfg_fields["cached_accounts_public"],
                "message": f"Cannot open shared Schwab token lock ({type(lock_exc).__name__}).",
            }

    def _record_diag_cache_from_creds(self, creds: Dict[str, Any]) -> None:
        accts = creds.get("accounts")
        self._last_diag_meta = {
            "status": str(creds.get("status") or "unknown")[:48],
            "ready": bool(creds.get("ready")),
            "enforcer_running": bool(creds.get("enforcer_running")),
            "access_expiry_bucket": _bucket_remaining_seconds(creds.get("seconds_remaining")),
            "refresh_expiry_bucket": _bucket_remaining_seconds(creds.get("refresh_seconds_remaining")),
            "account_count": len(accts) if isinstance(accts, list) else 0,
        }

    def _record_refresh_outcome(self, ref_res: Dict[str, Any]) -> None:
        if ref_res.get("ready") and ref_res.get("access_token"):
            raw_code = str(ref_res.get("write_warning_code") or "ok")
        else:
            raw_code = str(ref_res.get("status") or "other")
        code = raw_code if raw_code in _SCHWAB_REFRESH_ERROR_CODES else "other"
        self._last_refresh_outcome = {
            "error_code": code,
            "ok": bool(ref_res.get("ready") and ref_res.get("access_token")),
            "ts_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    def _refresh_access_token_on_401(self, failed_access_token: str) -> Dict[str, Any]:
        if self.owns_token:
            res = self._ensure_standalone_access_token(
                force_refresh=True, failed_access_token=failed_access_token
            )
        elif self.allow_shared_token_refresh and not self._shared_refresh_disabled_reason:
            res = self._ensure_shared_enforcer_access_token(
                force_refresh=True, failed_access_token=failed_access_token
            )
        else:
            res = {"ready": False, "status": "token_expired", "message": "Schwab token expired."}
        self._record_refresh_outcome(res)
        return res

    def get_status(self) -> Dict[str, Any]:
        creds = self._load_readonly_credentials(allow_enforcer_wait=False)
        self._record_diag_cache_from_creds(creds)
        out: Dict[str, Any] = {
            "broker": self.broker_name,
            "ready": creds["ready"],
            "status": creds["status"],
            "enforcer_running": creds["enforcer_running"],
            "seconds_remaining": creds.get("seconds_remaining"),
            "message": creds["message"],
        }
        if "refresh_seconds_remaining" in creds:
            out["refresh_seconds_remaining"] = creds["refresh_seconds_remaining"]
        if "accounts" in creds:
            out["accounts"] = creds["accounts"]
        return out

    def get_diagnostic_snapshot(self) -> Dict[str, Any]:
        """Pure in-memory + `os.stat` diagnostic summary for Support Bundles.
        NEVER opens/reads `schwab_token.json`, NEVER creates `<token>.lock`, NEVER triggers refresh or network."""
        mode = (
            "standalone"
            if self.owns_token
            else ("enforcer_shared_refresh" if self._is_shared_refresh_active() else "enforcer_readonly")
        )
        tok_exists = False
        lock_exists = False
        cfg_exists = False
        try:
            tok_exists = os.path.isfile(self.token_path)
        except OSError:
            tok_exists = False
        try:
            lock_exists = os.path.isfile(f"{self.token_path}.lock")
        except OSError:
            lock_exists = False
        try:
            cfg_exists = os.path.isfile(self.config_path)
        except OSError:
            cfg_exists = False
        cached = dict(self._last_diag_meta)
        snap: Dict[str, Any] = {
            "mode": mode,
            "status": str(cached.get("status") or ("not_checked" if tok_exists else "missing_token")),
            "ready": bool(cached.get("ready", False)),
            "enforcer_running": self._is_enforcer_open(),
            "token_file_exists": tok_exists,
            "lock_file_exists": lock_exists,
            "config_file_exists": cfg_exists,
            "token_path_kind": classify_diagnostic_path_kind(self.token_path),
            "config_path_kind": classify_diagnostic_path_kind(self.config_path),
            "shared_refresh_disabled": bool(self._shared_refresh_disabled_reason),
            "access_expiry_bucket": str(cached.get("access_expiry_bucket") or "unknown"),
            "refresh_expiry_bucket": str(cached.get("refresh_expiry_bucket") or "unknown"),
            "account_count": int(cached.get("account_count") or 0),
        }
        if isinstance(self._last_refresh_outcome, dict):
            snap["last_refresh_outcome"] = dict(self._last_refresh_outcome)
        return snap

    def discover_accounts(self, access_token: str) -> Tuple[bool, List[Dict[str, str]], str]:
        """Fetches `/accounts/accountNumbers` and returns `(ok, cached_account_entries, message)`."""
        tok_s = str(access_token or "").strip()
        if not tok_s:
            return False, [], "Missing Schwab access token."
        try:
            st_code, payload = self._http_get_json(f"{SCHWAB_API_BASE}/accounts/accountNumbers", tok_s)
        except Exception as exc:
            return False, [], f"Schwab account discovery network error: {_redact_sensitive(str(exc), [tok_s])}"
        if st_code != 200 or not isinstance(payload, list):
            return False, [], f"Schwab account discovery returned HTTP {st_code}."
        discovered: List[Dict[str, str]] = []
        seen_hashes: set[str] = set()
        for entry in payload:
            if isinstance(entry, dict) and entry.get("hashValue"):
                hv = str(entry["hashValue"]).strip()
                if not hv or hv in seen_hashes:
                    continue
                seen_hashes.add(hv)
                acct_num = str(entry.get("accountNumber") or "").strip()
                canon_key = canonicalize_account(acct_num or "DEFAULT", "SCHWAB")
                lbl = _mask_account_label("", acct_num, "Schwab") if acct_num else "Schwab Account"
                discovered.append({"id": hv, "account": canon_key, "label": lbl})
        if not discovered:
            return False, [], "No active Schwab brokerage accounts found on this login."
        return True, discovered, f"Discovered {len(discovered)} Schwab account(s)."

    def _http_get_json(
        self,
        url: str,
        access_token: str,
        *,
        allow_marketdata: bool = False,
        retry_429: bool = True,
        retry_transient: bool = False,
        timeout_sec: float = 12.0,
        max_bytes: int = 8 * 1024 * 1024,
        meta_out: Optional[Dict[str, Any]] = None,
    ) -> Tuple[int, Any]:
        if meta_out is not None:
            meta_out.clear()
        is_trader_url = url.startswith(SCHWAB_API_BASE + "/")
        is_md_url = allow_marketdata and url.startswith(SCHWAB_MARKETDATA_BASE + "/pricehistory?")
        if not (is_trader_url or is_md_url):
            raise ValueError("Refusing non-allowlisted Schwab API URL")

        opener = None
        if self._http_get_fn is None:
            ssl_ctx = ssl.create_default_context()
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                urllib.request.HTTPSHandler(context=ssl_ctx),
                _NoRedirectHandler(),
            )

        def _do_single_get(cur_timeout: float) -> Tuple[int, Any, Optional[float]]:
            if self._http_get_fn is not None:
                st_m, pay_m = self._http_get_fn(url, access_token)
                return int(st_m), pay_m, None
            req = urllib.request.Request(
                url,
                method="GET",
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Accept": "application/json",
                    "User-Agent": "PnLJournal/2.1",
                },
            )
            try:
                assert opener is not None
                with opener.open(req, timeout=cur_timeout) as resp:
                    status = int(getattr(resp, "status", 200))
                    raw_b = resp.read(max_bytes + 1)
                    if len(raw_b) > max_bytes:
                        raise _SchwabResponseTooLarge("Schwab API response exceeded size limit.")
                    body = raw_b.decode("utf-8", errors="replace")
                    payload = json.loads(body) if body.strip() else None
                    return status, payload, None
            except urllib.error.HTTPError as he:
                code = int(he.code)
                retry_hdr = he.headers.get("Retry-After") if he.headers else None
                ra_s = _parse_retry_after_sec(retry_hdr, dt.datetime.now(dt.timezone.utc))
                try:
                    he.close()
                except Exception:
                    pass
                return code, None, ra_s

        retries_429 = 0
        transient_retries = 0
        first_transient_err = ""
        base_timeout = max(2.0, float(timeout_sec))

        for _ in range(4):
            cur_timeout = min(base_timeout, 8.0) if transient_retries > 0 else base_timeout
            try:
                status, payload, ra_sec = _do_single_get(cur_timeout)
            except Exception as exc:
                is_trans, err_tag = _is_transient_transport_exc(exc)
                if meta_out is not None:
                    meta_out["error_detail"] = err_tag
                    meta_out["transient_retries"] = transient_retries
                    if first_transient_err:
                        meta_out["first_transient_error"] = first_transient_err
                if retry_transient and is_trans and transient_retries == 0:
                    transient_retries = 1
                    first_transient_err = err_tag
                    if meta_out is not None:
                        meta_out["transient_retries"] = transient_retries
                        meta_out["first_transient_error"] = first_transient_err
                    self._sleep_fn(0.55)
                    continue
                raise

            if meta_out is not None:
                if ra_sec is not None:
                    meta_out["retry_after_sec"] = ra_sec
                else:
                    meta_out.pop("retry_after_sec", None)

            if status == 429 and retry_429 and retries_429 == 0:
                retries_429 = 1
                wait_s = min(3.0, max(0.5, float(ra_sec))) if ra_sec is not None else 1.5
                self._sleep_fn(wait_s)
                continue

            if status in (502, 503, 504) and retry_transient and transient_retries == 0:
                if not (status == 503 and ra_sec is not None and float(ra_sec) > 2.0):
                    transient_retries = 1
                    first_transient_err = f"HTTP_{status}"
                    self._sleep_fn(0.55)
                    continue

            if meta_out is not None:
                meta_out["transient_retries"] = transient_retries
                if first_transient_err:
                    meta_out["first_transient_error"] = first_transient_err
            return status, payload

        return 500, None

    def sync_recent(
        self,
        db: JournalDB,
        lookback_days: int = 7,
        disabled_accounts: Optional[Iterable[str]] = None,
        abort_check_fn: Optional[Callable[[], bool]] = None,
        *,
        adaptive_auto: bool = False,
    ) -> Dict[str, Any]:
        disabled_set = set(normalize_disabled_sync_accounts(disabled_accounts))
        can_auto_refresh = bool(
            self.owns_token or (self.allow_shared_token_refresh and not self._shared_refresh_disabled_reason)
        )
        if self.owns_token:
            creds = self._ensure_standalone_access_token(force_refresh=False)
        elif can_auto_refresh:
            creds = self._ensure_shared_enforcer_access_token(force_refresh=False)
        else:
            creds = self._load_readonly_credentials(allow_enforcer_wait=True)

        self._record_diag_cache_from_creds(creds)
        if can_auto_refresh and (
            creds.get("refreshed")
            or creds.get("write_warning_code")
            or (not creds["ready"] and str(creds.get("status") or "") in _SCHWAB_REFRESH_ERROR_CODES)
        ):
            self._record_refresh_outcome(creds)

        if not creds["ready"]:
            fail_out: Dict[str, Any] = {
                "ok": False,
                "broker": self.broker_name,
                "status": creds["status"],
                "enforcer_running": creds["enforcer_running"],
                "message": creds["message"],
                "new_fills": 0,
                "skipped_fills": 0,
                "upgraded_fills": 0,
            }
            if isinstance(self._last_refresh_outcome, dict):
                fail_out["refresh_outcome"] = dict(self._last_refresh_outcome)
            return fail_out

        access_token: str = creds["access_token"]
        selected_hash: str = creds.get("selected_hash") or ""
        cached_label_map: Dict[str, str] = creds.get("cached_label_map") or {}
        extra_secrets = [access_token, selected_hash]
        did_retry_401 = False
        did_readonly_reread_401 = False
        warnings: List[str] = []
        write_error_code: Optional[str] = (
            str(creds["write_warning_code"]) if creds.get("write_warning_code") else None
        )
        if creds.get("warning"):
            warnings.append(str(creds["warning"]))

        def _reread_readonly_token_on_401(failed_tok: str) -> str:
            re_creds = self._load_readonly_credentials(allow_enforcer_wait=False)
            new_tok = str(re_creds.get("access_token") or "").strip()
            if re_creds.get("ready") and new_tok and new_tok != failed_tok:
                self._record_diag_cache_from_creds(re_creds)
                return new_tok
            if (
                self._is_enforcer_open()
                and self._enforcer_wait_sec > 0
                and ((self._http_get_fn is None) or (self._sleep_fn is not time.sleep))
            ):
                self._sleep_fn(self._enforcer_wait_sec)
                re_creds2 = self._load_readonly_credentials(allow_enforcer_wait=False)
                new_tok2 = str(re_creds2.get("access_token") or "").strip()
                if re_creds2.get("ready") and new_tok2 and new_tok2 != failed_tok:
                    self._record_diag_cache_from_creds(re_creds2)
                    return new_tok2
            return ""

        try:
            st_acc, acc_list = self._http_get_json(f"{SCHWAB_API_BASE}/accounts/accountNumbers", access_token)
        except Exception as exc:
            return {
                "ok": False,
                "broker": self.broker_name,
                "status": "network_error",
                "enforcer_running": creds["enforcer_running"],
                "message": f"Schwab network error: {_redact_sensitive(str(exc), extra_secrets)}",
                "new_fills": 0,
                "skipped_fills": 0,
                "upgraded_fills": 0,
            }

        if st_acc == 401 and can_auto_refresh and not did_retry_401:
            did_retry_401 = True
            ref_creds = self._refresh_access_token_on_401(access_token)
            if ref_creds.get("ready") and ref_creds.get("access_token"):
                access_token = str(ref_creds["access_token"])
                extra_secrets.append(access_token)
                if ref_creds.get("warning"):
                    warnings.append(str(ref_creds["warning"]))
                if ref_creds.get("write_warning_code"):
                    write_error_code = str(ref_creds["write_warning_code"])
                try:
                    st_acc, acc_list = self._http_get_json(f"{SCHWAB_API_BASE}/accounts/accountNumbers", access_token)
                except Exception as exc:
                    return {
                        "ok": False,
                        "broker": self.broker_name,
                        "status": "network_error",
                        "enforcer_running": creds["enforcer_running"],
                        "message": f"Schwab network error: {_redact_sensitive(str(exc), extra_secrets)}",
                        "new_fills": 0,
                        "skipped_fills": 0,
                        "upgraded_fills": 0,
                    }
            else:
                return {
                    "ok": False,
                    "broker": self.broker_name,
                    "status": str(ref_creds.get("status") or "reauth_required"),
                    "enforcer_running": creds["enforcer_running"],
                    "message": str(ref_creds.get("message") or "Schwab session expired — re-authenticate."),
                    "new_fills": 0,
                    "skipped_fills": 0,
                    "upgraded_fills": 0,
                }
        elif st_acc == 401 and (not can_auto_refresh) and (not did_readonly_reread_401):
            did_readonly_reread_401 = True
            new_acc_tok = _reread_readonly_token_on_401(access_token)
            if new_acc_tok:
                access_token = new_acc_tok
                extra_secrets.append(access_token)
                try:
                    st_acc, acc_list = self._http_get_json(f"{SCHWAB_API_BASE}/accounts/accountNumbers", access_token)
                except Exception as exc:
                    return {
                        "ok": False,
                        "broker": self.broker_name,
                        "status": "network_error",
                        "enforcer_running": creds["enforcer_running"],
                        "message": f"Schwab network error: {_redact_sensitive(str(exc), extra_secrets)}",
                        "new_fills": 0,
                        "skipped_fills": 0,
                        "upgraded_fills": 0,
                    }

        if st_acc in (401, 403):
            if self.owns_token:
                unauth_status = "oauth_auth_rejected" if did_retry_401 else "reauth_required"
                unauth_msg = "Schwab rejected the access token (HTTP 401/403). Open Settings > Schwab Sync to re-authenticate."
            elif can_auto_refresh:
                unauth_status = "oauth_auth_rejected"
                unauth_msg = (
                    f"Schwab rejected the current access token (HTTP {st_acc}) despite an active refresh session. "
                    "Verify account permissions in PnL Enforcer or try Sync Schwab again."
                )
            else:
                unauth_status = "token_expired"
                unauth_msg = (
                    "Schwab rejected the current access token (HTTP 401/403). "
                    "Open PnL Enforcer to refresh/re-authenticate, or use Import CSV."
                )
            return {
                "ok": False,
                "broker": self.broker_name,
                "status": unauth_status,
                "enforcer_running": creds["enforcer_running"],
                "message": unauth_msg,
                "new_fills": 0,
                "skipped_fills": 0,
                "upgraded_fills": 0,
            }
        if st_acc != 200 or not isinstance(acc_list, list) or not acc_list:
            return {
                "ok": False,
                "broker": self.broker_name,
                "status": f"http_{st_acc}",
                "enforcer_running": creds["enforcer_running"],
                "message": f"Schwab accountNumbers lookup returned HTTP {st_acc}.",
                "new_fills": 0,
                "skipped_fills": 0,
                "upgraded_fills": 0,
            }

        hash_to_canon: Dict[str, str] = {}
        hash_to_cached_canon: Dict[str, str] = {}
        discovered_public: List[Dict[str, str]] = []
        seen_disc_canons: set[str] = set()
        seen_live_hashes: set[str] = set()

        for entry in acc_list:
            if isinstance(entry, dict) and entry.get("hashValue"):
                hv = str(entry["hashValue"]).strip()
                if not hv or hv in seen_live_hashes:
                    continue
                seen_live_hashes.add(hv)
                extra_secrets.append(hv)
                acct_num = str(entry.get("accountNumber") or "").strip()
                if acct_num:
                    extra_secrets.append(acct_num)
                cached_lbl = cached_label_map.get(hv, "")
                live_canon = canonicalize_account(acct_num or cached_lbl or "DEFAULT", "SCHWAB")
                cached_canon = canonicalize_account(cached_lbl, "SCHWAB") if cached_lbl else ""
                hash_to_canon[hv] = live_canon
                if cached_canon:
                    hash_to_cached_canon[hv] = cached_canon
                pub_lbl = _mask_account_label(cached_lbl, acct_num, "Schwab") if (acct_num or cached_lbl) else "Schwab Account"
                if live_canon not in seen_disc_canons:
                    seen_disc_canons.add(live_canon)
                    discovered_public.append({"account": live_canon, "label": pub_lbl})

        if not hash_to_canon:
            return {
                "ok": False,
                "broker": self.broker_name,
                "status": "no_accounts",
                "enforcer_running": creds["enforcer_running"],
                "discovered_accounts": [],
                "message": "No active Schwab brokerage accounts found on this login.",
                "new_fills": 0,
                "skipped_fills": 0,
                "upgraded_fills": 0,
            }

        # Group ALL discovered hashes by `live_canon` first so duplicate last-3-digit suffixes (`B1`)
        # are ALWAYS detected before per-account filtering (and treat disabled if either live or cached key is unchecked)
        all_hashes_by_canon: Dict[str, List[str]] = collections.defaultdict(list)
        enabled_hashes_by_canon: Dict[str, List[str]] = collections.defaultdict(list)
        disabled_count = 0
        for hv, live_c in hash_to_canon.items():
            all_hashes_by_canon[live_c].append(hv)
            cached_c = hash_to_cached_canon.get(hv, "")
            if (live_c in disabled_set) or (cached_c and cached_c in disabled_set):
                disabled_count += 1
                continue
            enabled_hashes_by_canon[live_c].append(hv)

        if disabled_count == len(hash_to_canon):
            return {
                "ok": False,
                "broker": self.broker_name,
                "status": "all_accounts_disabled",
                "enforcer_running": creds["enforcer_running"],
                "discovered_accounts": discovered_public,
                "message": "All Schwab accounts are unchecked for sync — enable at least one account in Accounts or Settings.",
                "new_fills": 0,
                "skipped_fills": 0,
                "upgraded_fills": 0,
            }

        target_hashes: List[str] = []
        for live_c, h_group in enabled_hashes_by_canon.items():
            total_sharing_suffix = len(all_hashes_by_canon.get(live_c) or h_group)
            if total_sharing_suffix == 1 and len(h_group) == 1:
                target_hashes.append(h_group[0])
            else:
                # B1 guard: >1 Schwab account shares identical last-3-digit canonical bucket `SCHWAB_xxx`.
                # Never merge two distinct account hashes into one FIFO bucket; allow ONLY `selected_hash` if enabled.
                if selected_hash and selected_hash in h_group:
                    target_hashes.append(selected_hash)
                    warnings.append(
                        f"Multiple Schwab accounts share suffix {live_c}; synced only the active Enforcer account for {live_c} to prevent cross-account fill mixing."
                    )
                else:
                    warnings.append(
                        f"Skipped {total_sharing_suffix} Schwab accounts sharing suffix {live_c} to prevent cross-account fill mixing."
                    )

        if not target_hashes:
            return {
                "ok": False,
                "broker": self.broker_name,
                "status": "account_suffix_collision",
                "enforcer_running": creds["enforcer_running"],
                "discovered_accounts": discovered_public,
                "warnings": warnings,
                "warnings_count": len(warnings),
                "message": warnings[0] if warnings else "No non-colliding Schwab accounts available to sync.",
                "new_fills": 0,
                "skipped_fills": 0,
                "upgraded_fills": 0,
            }

        # Anchor lookback window strictly to ET midnight (`00:00:00 ET` -> UTC) so the oldest day is NEVER partial
        now_utc = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        sync_started_utc = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        today_et_str = now_et_date_str()
        today_et_d = dt.date.fromisoformat(today_et_str)
        yesterday_et_str = (today_et_d - dt.timedelta(days=1)).isoformat()
        target_canon_list = [hash_to_canon[h] for h in target_hashes if h in hash_to_canon]
        if adaptive_auto:
            plan = db.resolve_adaptive_auto_sync_plan(
                target_canon_list,
                today_et_str=today_et_str,
                app_version=self._app_version,
            )
            days_clamped = max(1, min(7, int(plan["lookback_days"])))
        else:
            days_clamped = max(1, min(58, int(lookback_days or 7)))
        start_et_d = today_et_d - dt.timedelta(days=days_clamped - 1)
        start_et_str = start_et_d.isoformat()
        global_start_utc = _et_midnight_to_utc(start_et_d)
        end_utc = now_utc + dt.timedelta(minutes=5)

        # Decouple `/orders` lookback to a 7-day ET GTC cushion (B2/F7): `/orders` filters on entry time,
        # so short 1d/2d syncs still capture GTC orders entered up to 7 ET days earlier that filled in-window.
        ord_days = max(1, int(self.ORDERS_LOOKBACK_CAP_DAYS))
        ord_start_et_d = today_et_d - dt.timedelta(days=ord_days - 1)
        ord_global_start_utc = _et_midnight_to_utc(ord_start_et_d)

        enforcer_open = bool(creds["enforcer_running"])
        should_pace = (self._http_get_fn is None) or (self._sleep_fn is not time.sleep)
        pace_sec = 1.0 if enforcer_open else 0.2
        max_chunks_per_ep = int(self.MAX_CHUNKS_ENFORCER if enforcer_open else self.MAX_CHUNKS_IDLE)
        overlap_td = dt.timedelta(seconds=max(0, int(self.BOUNDARY_OVERLAP_SECONDS)))

        token_state: Dict[str, Any] = {
            "access_token": access_token,
            "did_retry_401": did_retry_401,
            "did_readonly_reread_401": did_readonly_reread_401,
            "write_error_code": write_error_code,
            "reauth_abort": None,
        }

        all_execs: List[Dict[str, Any]] = []
        all_quarantined: List[Dict[str, Any]] = []
        tx_fills_parsed = 0
        order_fills_parsed = 0
        accounts_succeeded = 0
        tx_http_last = 0
        ord_http_last = 0
        chunks_fetched = 0
        cap_splits = 0
        oversize_splits = 0
        max_raw_tx_rows = 0
        max_raw_order_rows = 0
        out_of_window_rows = 0
        skipped_incomplete_days_total = 0
        rate_limited = False
        abort_all_accounts = False
        partial_reasons: List[str] = []
        partial_reason_codes: List[str] = []
        synced_accounts_clean: List[str] = []
        queried_canon_accounts: List[str] = []
        skipped_accounts_keys: List[str] = []
        http_calls_made = 0

        def _add_sc_partial_code(acct_ord: str, code: str) -> None:
            tag = f"{acct_ord}:{code}" if acct_ord else code
            if tag not in partial_reason_codes and len(partial_reason_codes) < 20:
                partial_reason_codes.append(tag)

        def _raw_item_dedup_key(item: Dict[str, Any], endpoint: str) -> str:
            if endpoint == "transactions":
                k_val = str(item.get("activityId") or item.get("transactionId") or "").strip()
                if k_val:
                    return f"tx:{k_val}"
            else:
                k_val = str(item.get("orderId") or "").strip()
                if k_val:
                    return f"ord:{k_val}"
            try:
                blob = json.dumps(item, sort_keys=True, separators=(",", ":"), default=str)
            except Exception:
                blob = repr(item)
            return f"h:{hashlib.sha256(blob.encode('utf-8', errors='replace')).hexdigest()}"

        def _fetch_endpoint_chunked(
            *,
            acct_hash: str,
            canon_acct: str,
            acct_ord: str,
            endpoint: str,
            initial_windows: List[Tuple[dt.datetime, dt.datetime]],
            ep_global_start: dt.datetime,
            cap_threshold: int,
        ) -> Dict[str, Any]:
            nonlocal chunks_fetched, cap_splits, oversize_splits, rate_limited, abort_all_accounts, http_calls_made
            nonlocal max_raw_tx_rows, max_raw_order_rows, tx_http_last, ord_http_last

            raw_items: "collections.OrderedDict[str, Dict[str, Any]]" = collections.OrderedDict()
            incomplete_days: set[str] = set()
            stack: List[Tuple[dt.datetime, dt.datetime]] = list(initial_windows)
            ep_chunks = 0
            ep_cap_splits = 0
            ep_oversize_splits = 0
            ep_max_rows = 0
            ep_any_200 = False
            ep_aborted = False
            budget_warned = False
            ep_prefix = "tx" if endpoint == "transactions" else "orders"

            def _record_budget_exhausted() -> None:
                nonlocal budget_warned
                if not budget_warned:
                    budget_warned = True
                    partial_reasons.append(f"Schwab {endpoint} hit {max_chunks_per_ep}-chunk safety budget")
                    warnings.append(
                        f"Schwab {endpoint} hit {max_chunks_per_ep}-chunk safety budget; withheld incomplete day(s) — export a TOS CSV for ultra-high-volume backfill."
                    )
                    _add_sc_partial_code(acct_ord, f"{ep_prefix}_chunk_budget")

            while stack:
                if abort_check_fn is not None:
                    try:
                        if abort_check_fn():
                            ep_aborted = True
                            abort_all_accounts = True
                            for rem_s, rem_e in stack:
                                incomplete_days.update(_et_dates_overlapping_utc_range(rem_s, rem_e))
                            stack.clear()
                            _add_sc_partial_code(acct_ord, f"{ep_prefix}_aborted")
                            partial_reasons.append(f"Schwab {endpoint} sync aborted during shutdown")
                            break
                    except Exception:
                        pass

                # Hard cap check BEFORE popping/requesting so learned-span rechunking or pre-chunking
                # can NEVER exceed `max_chunks_per_ep` (HIGH #1).
                if ep_chunks >= max_chunks_per_ep:
                    for rem_s, rem_e in stack:
                        incomplete_days.update(_et_dates_overlapping_utc_range(rem_s, rem_e))
                    stack.clear()
                    _record_budget_exhausted()
                    break

                win_s, win_e = stack.pop()
                if should_pace and http_calls_made > 0:
                    self._sleep_fn(pace_sec)

                q_s = max(ep_global_start, win_s - overlap_td)
                q_e = min(end_utc, win_e + overlap_td)
                q_s_iso = q_s.strftime("%Y-%m-%dT%H:%M:%S.000Z")
                q_e_iso = q_e.strftime("%Y-%m-%dT%H:%M:%S.000Z")

                if endpoint == "transactions":
                    q_str = urllib.parse.urlencode({"startDate": q_s_iso, "endDate": q_e_iso, "types": "TRADE"})
                else:
                    q_str = urllib.parse.urlencode(
                        {
                            "fromEnteredTime": q_s_iso,
                            "toEnteredTime": q_e_iso,
                            "maxResults": int(self.ORDERS_MAX_RESULTS),
                        }
                    )
                req_url = f"{SCHWAB_API_BASE}/accounts/{acct_hash}/{endpoint}?{q_str}"

                ep_chunks += 1
                chunks_fetched += 1
                http_calls_made += 1

                def _call_once() -> Tuple[int, Any, bool, Optional[Exception]]:
                    try:
                        st_c, pay_c = self._http_get_json(
                            req_url,
                            token_state["access_token"],
                            max_bytes=int(self.CHUNK_MAX_BYTES),
                        )
                        return int(st_c or 0), pay_c, False, None
                    except _SchwabResponseTooLarge as sz_exc:
                        return 0, None, True, sz_exc
                    except Exception as g_exc:
                        return 0, None, False, g_exc

                st_code, payload, is_oversize, call_exc = _call_once()

                if st_code == 401 and not is_oversize:
                    if can_auto_refresh and not token_state["did_retry_401"]:
                        token_state["did_retry_401"] = True
                        ref_res = self._refresh_access_token_on_401(token_state["access_token"])
                        if ref_res.get("ready") and ref_res.get("access_token"):
                            token_state["access_token"] = str(ref_res["access_token"])
                            extra_secrets.append(token_state["access_token"])
                            if ref_res.get("warning"):
                                warnings.append(str(ref_res["warning"]))
                            if ref_res.get("write_warning_code"):
                                token_state["write_error_code"] = str(ref_res["write_warning_code"])
                            st_code, payload, is_oversize, call_exc = _call_once()
                        else:
                            abort_doc: Dict[str, Any] = {
                                "ok": False,
                                "broker": self.broker_name,
                                "status": str(ref_res.get("status") or "reauth_required"),
                                "enforcer_running": enforcer_open,
                                "lookback_days": days_clamped,
                                "message": str(ref_res.get("message") or "Schwab session expired — re-authenticate."),
                                "new_fills": 0,
                                "skipped_fills": 0,
                                "upgraded_fills": 0,
                            }
                            if isinstance(self._last_refresh_outcome, dict):
                                abort_doc["refresh_outcome"] = dict(self._last_refresh_outcome)
                            token_state["reauth_abort"] = abort_doc
                            return {
                                "raw_items": raw_items,
                                "incomplete_days": incomplete_days,
                                "any_200": ep_any_200,
                                "max_rows": ep_max_rows,
                                "cap_splits": ep_cap_splits,
                                "oversize_splits": ep_oversize_splits,
                                "aborted": True,
                            }
                    elif (not can_auto_refresh) and (not token_state["did_readonly_reread_401"]):
                        token_state["did_readonly_reread_401"] = True
                        new_disk_tok = _reread_readonly_token_on_401(token_state["access_token"])
                        if new_disk_tok:
                            token_state["access_token"] = new_disk_tok
                            extra_secrets.append(new_disk_tok)
                            st_code, payload, is_oversize, call_exc = _call_once()

                if endpoint == "transactions":
                    tx_http_last = int(st_code or 0)
                else:
                    ord_http_last = int(st_code or 0)

                hit_raw_cap = (
                    (not is_oversize)
                    and st_code == 200
                    and isinstance(payload, list)
                    and len(payload) >= int(cap_threshold)
                )
                if st_code == 200 and isinstance(payload, list):
                    ep_max_rows = max(ep_max_rows, len(payload))
                    if endpoint == "transactions":
                        max_raw_tx_rows = max(max_raw_tx_rows, len(payload))
                    else:
                        max_raw_order_rows = max(max_raw_order_rows, len(payload))

                if is_oversize or hit_raw_cap:
                    # Never ingest a potentially truncated/oversized slice — bisect on ET midnight first, then UTC seconds
                    s_et_d = utc_naive_to_et(win_s.astimezone(dt.timezone.utc).replace(tzinfo=None)).date()
                    eff_end_u = (win_e - dt.timedelta(seconds=1)) if win_e > win_s else win_s
                    e_et_d = utc_naive_to_et(eff_end_u.astimezone(dt.timezone.utc).replace(tzinfo=None)).date()
                    span_days_cur = (e_et_d - s_et_d).days + 1
                    mid_utc: Optional[dt.datetime] = None
                    new_learned_span: Optional[int] = None

                    if span_days_cur > 1:
                        half_d = max(1, span_days_cur // 2)
                        cand_mid = _et_midnight_to_utc(s_et_d + dt.timedelta(days=half_d))
                        if win_s < cand_mid < win_e:
                            mid_utc = cand_mid
                            new_learned_span = half_d
                    if mid_utc is None:
                        span_sec = int((win_e - win_s).total_seconds())
                        if span_sec > int(self.MIN_SLICE_SECONDS):
                            cand_mid = win_s + dt.timedelta(seconds=span_sec // 2)
                            if win_s < cand_mid < win_e:
                                mid_utc = cand_mid

                    if mid_utc is not None and (ep_chunks + 2) <= max_chunks_per_ep:
                        if is_oversize:
                            oversize_splits += 1
                            ep_oversize_splits += 1
                        else:
                            cap_splits += 1
                            ep_cap_splits += 1
                        if endpoint == "transactions" and new_learned_span is not None:
                            with self._span_lock:
                                prev_sp = self._learned_tx_span_days.get(canon_acct, int(self.PRECHUNK_SPAN_DAYS))
                                eff_learned = max(1, min(prev_sp, new_learned_span))
                                self._learned_tx_span_days[canon_acct] = eff_learned
                            if stack:
                                stack = _rechunk_schwab_stack_by_span(stack, eff_learned)
                        # Push older half first so LIFO pops newer half first
                        stack.append((win_s, mid_utc))
                        stack.append((mid_utc, win_e))
                        continue

                    # Irreducible cap/oversize or chunk budget exhausted -> withhold overlapping ET days
                    incomplete_days.update(_et_dates_overlapping_utc_range(win_s, win_e))
                    if mid_utc is not None:
                        for rem_s, rem_e in stack:
                            incomplete_days.update(_et_dates_overlapping_utc_range(rem_s, rem_e))
                        stack.clear()
                        _record_budget_exhausted()
                        break
                    elif is_oversize:
                        code_tag = f"{ep_prefix}_irreducible_oversize"
                        partial_reasons.append(f"Schwab {endpoint} irreducible payload size cap")
                        warnings.append(
                            f"Schwab {endpoint} exceeded payload size limit on minimum window; withheld incomplete day(s)."
                        )
                        _add_sc_partial_code(acct_ord, code_tag)
                    else:
                        code_tag = f"{ep_prefix}_irreducible_cap"
                        partial_reasons.append(f"Schwab {endpoint} irreducible cap")
                        warnings.append(
                            f"Schwab {endpoint} hit irreducible cap on minimum {self.MIN_SLICE_SECONDS}s window; withheld incomplete day(s)."
                        )
                        _add_sc_partial_code(acct_ord, code_tag)
                    continue

                if st_code == 200 and isinstance(payload, list):
                    ep_any_200 = True
                    for item in payload:
                        if isinstance(item, dict):
                            raw_items[_raw_item_dedup_key(item, endpoint)] = item
                    continue

                # Non-200 or transport error -> withhold overlapping ET days
                incomplete_days.update(_et_dates_overlapping_utc_range(win_s, win_e))
                if st_code == 429:
                    rate_limited = True
                    for rem_s, rem_e in stack:
                        incomplete_days.update(_et_dates_overlapping_utc_range(rem_s, rem_e))
                    stack.clear()
                    _add_sc_partial_code(acct_ord, f"{ep_prefix}_rate_limited")
                    rl_sfx = " to protect live PnL Enforcer" if enforcer_open else ""
                    partial_reasons.append(f"Schwab {endpoint} HTTP 429 rate limit")
                    warnings.append(
                        f"Schwab {endpoint} rate limit reached (HTTP 429); stopped remaining chunks{rl_sfx}."
                    )
                    break
                if call_exc is not None:
                    _add_sc_partial_code(acct_ord, f"{ep_prefix}_network_error")
                    partial_reasons.append(f"Schwab {endpoint} network error")
                    warnings.append(
                        f"Schwab {endpoint} network error: {_redact_sensitive(str(call_exc), extra_secrets)}"
                    )
                else:
                    _add_sc_partial_code(acct_ord, f"{ep_prefix}_http_{st_code}")
                    partial_reasons.append(f"Schwab {endpoint} HTTP {st_code}")
                    warnings.append(f"Schwab {endpoint} endpoint returned HTTP {st_code}")
                    if st_code in (401, 403):
                        ep_aborted = True
                        abort_all_accounts = True
                        for rem_s, rem_e in stack:
                            incomplete_days.update(_et_dates_overlapping_utc_range(rem_s, rem_e))
                        stack.clear()
                        break

            return {
                "raw_items": raw_items,
                "incomplete_days": incomplete_days,
                "any_200": ep_any_200,
                "max_rows": ep_max_rows,
                "cap_splits": ep_cap_splits,
                "oversize_splits": ep_oversize_splits,
                "aborted": ep_aborted,
            }

        requested_et_days = {
            (start_et_d + dt.timedelta(days=off)).isoformat() for off in range(days_clamped)
        }

        for acct_idx, acct_hash in enumerate(target_hashes):
            acct_ord = f"acct_{acct_idx + 1}"
            if rate_limited or abort_all_accounts:
                for rem_off, rem_h in enumerate(target_hashes[acct_idx:]):
                    rem_ord = f"acct_{acct_idx + rem_off + 1}"
                    rem_c = hash_to_canon.get(rem_h, "SCHWAB_DEFAULT")
                    if rem_c not in skipped_accounts_keys:
                        skipped_accounts_keys.append(rem_c)
                    _add_sc_partial_code(rem_ord, "rate_limited_skipped" if rate_limited else "aborted_remaining")
                break
            canon_acct = hash_to_canon.get(acct_hash, "SCHWAB_DEFAULT")
            if canon_acct not in queried_canon_accounts:
                queried_canon_accounts.append(canon_acct)

            with self._span_lock:
                learned_span = self._learned_tx_span_days.get(canon_acct)
            if learned_span is not None and learned_span < days_clamped:
                init_tx_span = max(1, int(learned_span))
            elif days_clamped <= int(self.PRECHUNK_THRESHOLD_DAYS):
                init_tx_span = days_clamped
            else:
                init_tx_span = max(1, int(self.PRECHUNK_SPAN_DAYS))

            tx_windows = _build_schwab_et_windows(start_et_d, today_et_d, end_utc, init_tx_span)
            tx_res = _fetch_endpoint_chunked(
                acct_hash=acct_hash,
                canon_acct=canon_acct,
                acct_ord=acct_ord,
                endpoint="transactions",
                initial_windows=tx_windows,
                ep_global_start=global_start_utc,
                cap_threshold=int(self.TX_CAP_THRESHOLD),
            )
            if token_state["reauth_abort"] is not None:
                return token_state["reauth_abort"]

            # Gradually relax learned span if this full sync stayed well below cap
            if (
                tx_res["any_200"]
                and not tx_res["incomplete_days"]
                and tx_res["cap_splits"] == 0
                and tx_res["oversize_splits"] == 0
                and tx_res["max_rows"] < max(1, int(self.TX_CAP_THRESHOLD) // 3)
            ):
                with self._span_lock:
                    cur_l = self._learned_tx_span_days.get(canon_acct)
                    if cur_l is not None and days_clamped >= cur_l:
                        nxt_l = cur_l + 1
                        if nxt_l >= int(self.PRECHUNK_SPAN_DAYS):
                            self._learned_tx_span_days.pop(canon_acct, None)
                        else:
                            self._learned_tx_span_days[canon_acct] = nxt_l

            ord_windows = [(ord_global_start_utc, end_utc)]
            if not rate_limited and not abort_all_accounts and not tx_res["aborted"]:
                ord_res = _fetch_endpoint_chunked(
                    acct_hash=acct_hash,
                    canon_acct=canon_acct,
                    acct_ord=acct_ord,
                    endpoint="orders",
                    initial_windows=ord_windows,
                    ep_global_start=ord_global_start_utc,
                    cap_threshold=int(self.ORDERS_CAP_THRESHOLD),
                )
                if token_state["reauth_abort"] is not None:
                    return token_state["reauth_abort"]
            else:
                ord_res = {
                    "raw_items": collections.OrderedDict(),
                    "incomplete_days": _et_dates_overlapping_utc_range(ord_global_start_utc, end_utc),
                    "any_200": False,
                    "max_rows": 0,
                    "cap_splits": 0,
                    "oversize_splits": 0,
                    "aborted": bool(tx_res["aborted"] or abort_all_accounts),
                }

            tx_incomplete_days: set[str] = set(tx_res["incomplete_days"])
            ord_incomplete_days: set[str] = set(ord_res["incomplete_days"])

            # Option B whole-day completeness gate:
            #  - Any day with incomplete `/transactions` is ALWAYS withheld (both tx & orders).
            #  - Any day with incomplete `/orders` is withheld if >= yesterday ET (unsettled window),
            #    while older settled historical days drop only `/orders` and preserve complete `/transactions`.
            skipped_full_days: set[str] = set(tx_incomplete_days)
            for d_ord in ord_incomplete_days:
                if d_ord >= yesterday_et_str:
                    skipped_full_days.add(d_ord)

            cov_info: Dict[str, Any] = {}
            tx_execs_raw, tx_quar_raw, covered_order_ids, tx_warns = _parse_schwab_transactions(
                list(tx_res["raw_items"].values()),
                canon_acct,
                covered_order_days_out=cov_info,
            )
            warnings.extend(tx_warns)

            # Secondary post-parse dedup on `(source, source_key)` so no duplicate can inflate `cand_total_qty`
            seen_tx_keys: set[Tuple[str, str]] = set()
            acct_tx_execs: List[Dict[str, Any]] = []
            actually_withheld_days: set[str] = set()
            for te in tx_execs_raw:
                d_et = str(te.get("trade_date_et") or "")
                if d_et < start_et_str or d_et > today_et_str:
                    out_of_window_rows += 1
                if d_et in skipped_full_days:
                    actually_withheld_days.add(d_et)
                    continue
                sk_pair = (str(te.get("source") or "schwab_tx"), str(te["source_key"]))
                if sk_pair in seen_tx_keys:
                    continue
                seen_tx_keys.add(sk_pair)
                acct_tx_execs.append(te)

            acct_tx_quar = [q for q in tx_quar_raw if str(q.get("trade_date_et") or "") not in skipped_full_days]

            ord_execs_raw, ord_quar_raw, ord_warns = _parse_schwab_orders(
                list(ord_res["raw_items"].values()),
                canon_acct,
                skip_order_ids=cov_info.get("all_days_oids", covered_order_ids),
                skip_order_days=cov_info.get("covered_days"),
                any_tx_covered_oids=cov_info.get("all_oids", covered_order_ids),
                tx_covered_et_bounds=(start_et_str, today_et_str),
                tx_incomplete_et_days=tx_incomplete_days,
            )
            warnings.extend(ord_warns)

            drop_ord_days = skipped_full_days | ord_incomplete_days
            seen_ord_keys: set[Tuple[str, str]] = set()
            acct_ord_filtered: List[Dict[str, Any]] = []
            for oe in ord_execs_raw:
                d_oe = str(oe.get("trade_date_et") or "")
                if days_clamped < ord_days and (d_oe < start_et_str or d_oe > today_et_str):
                    continue
                if d_oe in drop_ord_days:
                    if d_oe in skipped_full_days:
                        actually_withheld_days.add(d_oe)
                    continue
                sk_pair = (str(oe.get("source") or "schwab_orders"), str(oe["source_key"]))
                if sk_pair in seen_ord_keys:
                    continue
                seen_ord_keys.add(sk_pair)
                acct_ord_filtered.append(oe)

            acct_ord_quar = [
                q
                for q in ord_quar_raw
                if not (
                    days_clamped < ord_days
                    and (
                        str(q.get("trade_date_et") or "") < start_et_str
                        or str(q.get("trade_date_et") or "") > today_et_str
                    )
                )
                and str(q.get("trade_date_et") or "") not in drop_ord_days
            ]
            ord_deduped = _dedup_orders_against_transactions(acct_ord_filtered, acct_tx_execs)

            all_req_skipped = requested_et_days.issubset(skipped_full_days)
            acct_ingestible_fills = len(acct_tx_execs) + len(ord_deduped)
            if (not tx_res["any_200"] and not ord_res["any_200"]) or (
                all_req_skipped and acct_ingestible_fills == 0
            ):
                if canon_acct not in skipped_accounts_keys:
                    skipped_accounts_keys.append(canon_acct)
                skipped_incomplete_days_total += len(skipped_full_days)
                continue

            accounts_succeeded += 1
            if not skipped_full_days and not ord_incomplete_days:
                synced_accounts_clean.append(canon_acct)

            tx_fills_parsed += len(acct_tx_execs)
            order_fills_parsed += len(ord_deduped)
            all_execs.extend(acct_tx_execs)
            all_execs.extend(ord_deduped)
            all_quarantined.extend(acct_tx_quar)
            all_quarantined.extend(acct_ord_quar)

            if skipped_full_days:
                skipped_incomplete_days_total += len(skipped_full_days)
            if actually_withheld_days:
                sorted_sk = sorted(actually_withheld_days)
                shown_sk = ", ".join(sorted_sk[:4])
                more_sk = f" (+{len(sorted_sk) - 4} more)" if len(sorted_sk) > 4 else ""
                warnings.append(
                    f"Schwab sync withheld {len(sorted_sk)} incomplete day(s) ({shown_sk}{more_sk}) to prevent partial-day position splits."
                )

        did_retry_401 = bool(token_state["did_retry_401"])
        write_error_code = token_state["write_error_code"]

        clean_partial_reasons: List[str] = []
        for pr in partial_reasons:
            clean_pr = _redact_sensitive(pr, extra_secrets).strip()
            if clean_pr and clean_pr not in clean_partial_reasons:
                clean_partial_reasons.append(clean_pr)

        sc_sync_stats: Dict[str, Any] = {
            "accounts_attempted": len(target_hashes),
            "accounts_succeeded": accounts_succeeded,
            "tx_fills_parsed": tx_fills_parsed,
            "order_fills_parsed": order_fills_parsed,
            "tx_http_last": tx_http_last,
            "orders_http_last": ord_http_last,
            "did_retry_401": bool(did_retry_401),
            "chunks_fetched": chunks_fetched,
            "cap_splits": cap_splits,
            "oversize_splits": oversize_splits,
            "max_raw_tx_rows": max_raw_tx_rows,
            "max_raw_order_rows": max_raw_order_rows,
            "out_of_window_rows": out_of_window_rows,
            "skipped_incomplete_days": skipped_incomplete_days_total,
            "partial_history": bool(skipped_incomplete_days_total > 0 or rate_limited or partial_reason_codes),
            "superseded_days_count": 0,
            "refresh_expiry_bucket": _bucket_remaining_seconds(creds.get("refresh_seconds_remaining")),
        }

        if accounts_succeeded == 0:
            if queried_canon_accounts:
                try:
                    db.record_broker_sync_watermarks(
                        attempted_accounts=queried_canon_accounts,
                        clean_accounts=list(synced_accounts_clean),
                        start_et_str=start_et_str,
                        sync_started_et=today_et_str,
                        sync_started_utc=sync_started_utc,
                        days_clamped=days_clamped,
                        app_version=self._app_version,
                    )
                except Exception:
                    pass
            fail_status = "rate_limited" if rate_limited else "sync_failed"
            fail_msg = warnings[0] if warnings else "Schwab sync failed (no HTTP 200 responses)."
            fail_res: Dict[str, Any] = {
                "ok": False,
                "broker": self.broker_name,
                "status": fail_status,
                "enforcer_running": enforcer_open,
                "lookback_days": days_clamped,
                "discovered_accounts": discovered_public,
                "synced_accounts": [],
                "skipped_accounts": skipped_accounts_keys,
                "partial_reasons": clean_partial_reasons,
                "partial_reason_codes": list(partial_reason_codes),
                "sync_stats": sc_sync_stats,
                "warnings": warnings,
                "warnings_count": len(warnings),
                "message": fail_msg,
                "new_fills": 0,
                "skipped_fills": 0,
                "upgraded_fills": 0,
            }
            if write_error_code:
                fail_res["write_error_code"] = write_error_code
            if isinstance(self._last_refresh_outcome, dict):
                fail_res["refresh_outcome"] = dict(self._last_refresh_outcome)
            self._record_diag_cache_from_creds(creds)
            return fail_res

        all_execs.sort(key=lambda e: e.get("_sort_key") or (0, 0, 0, 0))

        # Bidirectional day-granularity reconciliation against existing `tos_csv` / DB rows
        # Hold `db._write_lock` (RLock) across reconcile -> ingest -> verify -> snapshots -> rebuild -> log
        # so no concurrent DB writer can mutate the same day between snapshot and `pre_delete_exec_ids` (MEDIUM #4).
        day_candidates: Dict[Tuple[str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
        for ex in all_execs:
            day_candidates[(ex["account"], ex["trade_date_et"])].append(ex)

        with db._write_lock:
            deferred_delete_eids: List[str] = []
            (
                chosen_execs,
                pre_skipped,
                pre_upgraded,
                superseded_days,
                expected_supersede,
                rec_warnings,
            ) = db.reconcile_schwab_days(
                day_candidates=day_candidates,
                window_sec=15,
                defer_deletes_out=deferred_delete_eids,
            )
            warnings.extend(rec_warnings)

            summary = db.ingest_executions(
                executions=chosen_execs,
                quarantined=all_quarantined,
                source_label="schwab_api",
                target_ref=f"schwab_sync_{days_clamped}d",
                files_scanned=0,
                warnings=warnings,
                defer_rebuild=True,
                skip_import_log=True,
                pre_delete_exec_ids=deferred_delete_eids,
            )

            if expected_supersede:
                post_warns: List[str] = []
                db._verify_superseded_day_totals(expected_supersede, post_warns)
                if post_warns:
                    summary["warnings"].extend(post_warns)
                    summary["warnings_count"] += len(post_warns)

            if day_candidates:
                db._refresh_tos_day_snapshots(day_candidates.keys())

            did_change = (
                summary["new_fills"] > 0
                or summary["upgraded_fills"] > 0
                or summary.get("price_upgraded_fills", 0) > 0
                or pre_upgraded > 0
                or bool(superseded_days)
            )
            if did_change:
                rb = db.rebuild_trades()
                summary["trades_built"] = rb["closed_trades"]
                summary["open_trades"] = rb["open_trades"]
                summary["orphan_closes"] = rb["orphan_closes"]

            summary["skipped_fills"] += pre_skipped
            summary["upgraded_fills"] += pre_upgraded
            summary["superseded_days"] = superseded_days
            sc_sync_stats["superseded_days_count"] = len(superseded_days)
            db.record_import_log(summary, target_ref=f"schwab_sync_{days_clamped}d")
            if queried_canon_accounts:
                try:
                    db.record_broker_sync_watermarks(
                        attempted_accounts=queried_canon_accounts,
                        clean_accounts=list(synced_accounts_clean),
                        start_et_str=start_et_str,
                        sync_started_et=today_et_str,
                        sync_started_utc=sync_started_utc,
                        days_clamped=days_clamped,
                        app_version=self._app_version,
                    )
                except Exception:
                    pass

        partial_history = bool(sc_sync_stats["partial_history"])
        status_code = "partial_rate_limited" if rate_limited else ("partial_synced" if partial_history else "synced")
        sup_sfx = f" ({len(superseded_days)} partial day(s) upgraded)" if superseded_days else ""
        part_sfx = (
            f" [partial history: {'; '.join(clean_partial_reasons[:2])}]"
            if (partial_history and clean_partial_reasons)
            else (" [partial history — see warnings]" if partial_history else "")
        )
        warn_sfx = f" [{len(summary['warnings'])} warning(s)]" if summary["warnings"] else ""
        out_res: Dict[str, Any] = {
            "ok": True,
            "broker": self.broker_name,
            "status": status_code,
            "enforcer_running": enforcer_open,
            "lookback_days": days_clamped,
            "partial_history": partial_history,
            "discovered_accounts": discovered_public,
            "synced_accounts": synced_accounts_clean if partial_history else [hash_to_canon[h] for h in target_hashes if h in hash_to_canon],
            "skipped_accounts": skipped_accounts_keys,
            "partial_reasons": clean_partial_reasons,
            "partial_reason_codes": list(partial_reason_codes),
            "sync_stats": sc_sync_stats,
            "message": (
                f"Schwab sync complete ({days_clamped}d window): "
                f"{summary['new_fills']} new fills, {summary['upgraded_fills']} fee-upgraded, "
                f"{summary['skipped_fills']} duplicates skipped{sup_sfx}.{part_sfx}{warn_sfx}"
            ),
            **summary,
        }
        if write_error_code:
            out_res["write_error_code"] = write_error_code
        if isinstance(self._last_refresh_outcome, dict):
            out_res["refresh_outcome"] = dict(self._last_refresh_outcome)
        self._record_diag_cache_from_creds(creds)
        return out_res

    def get_marketdata_latch_identity(self) -> str:
        """Computes a secret-free in-memory credential identity hash for Schwab market-data
        circuit-breaker latching. Anchors on `creation_timestamp` (preserved immutably across
        30-minute access-token refreshes) falling back to `sha256(refresh_token)`, so routine
        30-minute refreshes never clear a `401`/`403` scope latch while a full OAuth re-auth
        or app-key/mode switch clears it immediately. Returns `""` when unconfigured/missing."""
        if not self.token_path or not os.path.isfile(self.token_path):
            return ""
        try:
            tok_doc = _read_json_one_shot(self.token_path)
            if not isinstance(tok_doc, dict):
                return ""
            try:
                tok_inner, _ = _locate_schwab_token_dict(tok_doc)
            except ValueError:
                tok_inner = tok_doc.get("token") if isinstance(tok_doc.get("token"), dict) else tok_doc
            ct_i = _parse_epoch_int(tok_doc.get("creation_timestamp"))
            if ct_i <= 0 and isinstance(tok_inner, dict):
                ct_i = _parse_epoch_int(tok_inner.get("creation_timestamp"))
            ref_s = str((tok_inner or {}).get("refresh_token") or "").strip() if isinstance(tok_inner, dict) else ""
            scope_s = str((tok_inner or {}).get("scope") or "").strip() if isinstance(tok_inner, dict) else ""
            if ct_i > 0:
                grant_anchor = f"ct:{ct_i}"
            elif ref_s:
                grant_anchor = f"rt:{hashlib.sha256(ref_s.encode('utf-8')).hexdigest()}"
            else:
                return ""
            cfg_fields = self._read_schwab_config_fields()
            app_key = str(cfg_fields.get("app_key") or "").strip()
            mode_tag = "standalone" if self.owns_token else "shared"
            raw_id = f"{mode_tag}|{app_key}|{grant_anchor}|{scope_s}"
            return hashlib.sha256(raw_id.encode("utf-8")).hexdigest()
        except Exception:
            return ""

    def fetch_intraday_1m_bars(
        self,
        symbol: str,
        trade_date_et: str,
        *,
        manual: bool = False,
        disabled_accounts: Optional[Iterable[str]] = None,
        known_accounts: Optional[Iterable[str]] = None,
        interval_min: int = 1,
        start_date_et: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Fetches intraday (`1m`, `5m`, or `15m`) equity/ETF OHLCV bars from Schwab
        `/marketdata/v1/pricehistory`. When optional `start_date_et < trade_date_et` is given,
        fetches the contiguous multi-day range `[start_date_et 00:00 ET .. trade_date_et 24:00 ET)`
        in a single call for multi-day indicator warmup & scrollable context.
        Safety guarantees:
          - NEVER calls `_refresh_access_token_on_401` (`force_refresh=True`) on market-data 401/403.
          - Auto-fetch (`manual=False`) serves cache-only while live PnL Enforcer runs in shared mode,
            and uses non-blocking `_load_readonly_credentials(allow_enforcer_wait=False)`.
          - Only manual clicks may invoke `_ensure_*_access_token(force_refresh=False)` when locally expired.
          - On 401, re-reads token file once read-only and retries only if on-disk `access_token` changed.
          - For `interval_min > 1`, validates strict grid alignment (`ts % (interval_min*60) == 0`)
            and fails closed rather than floor-snapping misaligned bars."""
        iv_min = int(interval_min)
        if iv_min not in (1, 5, 15):
            raise ValueError(f"Unsupported Schwab bar interval_min={interval_min!r} (expected 1, 5, or 15).")
        sym = normalize_bar_cache_symbol(symbol)
        if (" " in sym) or not is_bar_cache_symbol(sym):
            return {
                "ok": False,
                "entitlement_ok": False,
                "broker": self.broker_name,
                "http_status": 0,
                "reason": "option_contract",
                "enforcer_running": self._is_enforcer_open(),
                "bars": [],
                "is_complete": False,
                "latch_eligible": False,
                "latch_identity": "",
                "retry_after_sec": None,
                "subtitle": "Option contract — showing Execution Map (use Import 1m CSV for option candles).",
            }

        start_utc, end_utc_excl, et_20_05_utc = et_date_utc_bounds(trade_date_et)
        eff_start_utc = start_utc
        if start_date_et is not None and str(start_date_et).strip():
            sd_clean = str(start_date_et).strip()
            win_start_utc, _, _ = et_date_utc_bounds(sd_clean)
            if sd_clean < trade_date_et:
                eff_start_utc = win_start_utc
        disabled_set = set(normalize_disabled_sync_accounts(disabled_accounts))
        if known_accounts is not None:
            known_pub = [str(k).strip().upper() for k in known_accounts if str(k or "").strip()]
        else:
            cfg_fields = self._read_schwab_config_fields()
            known_pub = [str(a["account"]).strip().upper() for a in (cfg_fields.get("cached_accounts_public") or []) if a.get("account")]
        if known_pub and set(known_pub).issubset(disabled_set):
            return {
                "ok": False,
                "entitlement_ok": False,
                "broker": self.broker_name,
                "http_status": 0,
                "reason": "all_accounts_disabled",
                "enforcer_running": self._is_enforcer_open(),
                "bars": [],
                "is_complete": False,
                "latch_eligible": False,
                "latch_identity": "",
                "retry_after_sec": None,
                "subtitle": "Schwab accounts are unchecked for sync — showing Execution Map.",
            }

        enforcer_open = self._is_enforcer_open()
        if not manual and enforcer_open and not self.owns_token:
            return {
                "ok": False,
                "entitlement_ok": False,
                "broker": self.broker_name,
                "http_status": 0,
                "reason": "enforcer_live_shared_skip",
                "enforcer_running": True,
                "bars": [],
                "is_complete": False,
                "latch_eligible": False,
                "latch_identity": "",
                "retry_after_sec": None,
                "subtitle": "Schwab auto-fetch paused while PnL Enforcer is live — click Fetch 1m Bars or use Import 1m CSV.",
            }

        if manual:
            if self.owns_token:
                creds = self._ensure_standalone_access_token(force_refresh=False)
            elif self._is_shared_refresh_active():
                creds = self._ensure_shared_enforcer_access_token(force_refresh=False)
            else:
                creds = self._load_readonly_credentials(allow_enforcer_wait=False)
        else:
            creds = self._load_readonly_credentials(allow_enforcer_wait=False)

        # CRITICAL: `_load_readonly_credentials` returns `ready=True, status='ready_auto_refresh'` with an
        # EXPIRED 30-min access_token. Auto-fetch MUST NOT send an expired Bearer token (which would 401 and
        # falsely latch `schwab_marketdata_unauthorized` on `creation_timestamp`!).
        is_usable_token = bool(
            creds.get("ready")
            and creds.get("access_token")
            and (manual or str(creds.get("status") or "") == "ready")
        )
        if not is_usable_token:
            raw_st = str(creds.get("status") or "not_configured")
            st_r = "token_expired" if raw_st == "ready_auto_refresh" else raw_st
            sub_map = {
                "missing_token": "Schwab token not found — authenticate in Settings or use Import 1m CSV.",
                "token_expired": "Schwab 30-min access token expired — click Fetch 1m Bars to refresh and load candlesticks.",
                "reauth_required": "Schwab 7-day OAuth session expired — re-authenticate in Settings or PnL Enforcer.",
                "not_configured": "Schwab sync not configured — showing offline Execution Map.",
            }
            return {
                "ok": False,
                "entitlement_ok": False,
                "broker": self.broker_name,
                "http_status": 0,
                "reason": st_r,
                "enforcer_running": bool(creds.get("enforcer_running", enforcer_open)),
                "bars": [],
                "is_complete": False,
                "latch_eligible": False,
                "latch_identity": "",
                "retry_after_sec": None,
                "subtitle": sub_map.get(st_r, str(creds.get("message") or "Schwab credentials unavailable.")),
            }

        access_token = str(creds["access_token"]).strip()
        latch_id = self.get_marketdata_latch_identity()

        def _q_strict(val: str, safe: str = "", encoding: Optional[str] = None, errors: Optional[str] = None) -> str:
            return urllib.parse.quote(val, safe="", encoding=encoding, errors=errors)

        qs = urllib.parse.urlencode(
            [
                ("symbol", sym),
                ("periodType", "day"),
                ("frequencyType", "minute"),
                ("frequency", str(iv_min)),
                ("startDate", str(eff_start_utc * 1000)),
                ("endDate", str(end_utc_excl * 1000 - 1)),
                ("needExtendedHoursData", "true"),
            ],
            quote_via=_q_strict,
        )
        url = f"{SCHWAB_MARKETDATA_BASE}/pricehistory?{qs}"
        req_meta: Dict[str, Any] = {}
        total_trans_retries = 0
        first_trans_err = ""
        try:
            st_code, payload = self._http_get_json(
                url,
                access_token,
                allow_marketdata=True,
                retry_429=False,
                retry_transient=True,
                timeout_sec=12.0,
                max_bytes=6 * 1024 * 1024,
                meta_out=req_meta,
            )
            total_trans_retries += int(req_meta.get("transient_retries") or 0)
            if not first_trans_err and req_meta.get("first_transient_error"):
                first_trans_err = str(req_meta["first_transient_error"])
            # On 401, re-read token file once read-only; retry ONLY if disk access_token rotated.
            # NEVER call `_refresh_access_token_on_401` (`force_refresh=True`) from chart fetches.
            if st_code == 401:
                creds2 = self._load_readonly_credentials(allow_enforcer_wait=False)
                tok2 = (
                    str(creds2.get("access_token") or "").strip()
                    if (creds2.get("ready") and str(creds2.get("status") or "") == "ready")
                    else ""
                )
                if tok2 and tok2 != access_token:
                    access_token = tok2
                    req_meta.clear()
                    st_code, payload = self._http_get_json(
                        url,
                        access_token,
                        allow_marketdata=True,
                        retry_429=False,
                        retry_transient=True,
                        timeout_sec=12.0,
                        max_bytes=6 * 1024 * 1024,
                        meta_out=req_meta,
                    )
                    total_trans_retries += int(req_meta.get("transient_retries") or 0)
                    if not first_trans_err and req_meta.get("first_transient_error"):
                        first_trans_err = str(req_meta["first_transient_error"])
        except Exception as exc:
            err_detail = str(req_meta.get("error_detail") or _is_transient_transport_exc(exc)[1])
            tot_r = total_trans_retries + int(req_meta.get("transient_retries") or 0)
            return {
                "ok": False,
                "entitlement_ok": False,
                "broker": self.broker_name,
                "http_status": 0,
                "reason": "network_error",
                "error_detail": err_detail,
                "transient_retries": tot_r,
                "first_transient_error": first_trans_err or str(req_meta.get("first_transient_error") or ""),
                "enforcer_running": enforcer_open,
                "bars": [],
                "is_complete": False,
                "latch_eligible": False,
                "latch_identity": latch_id,
                "retry_after_sec": None,
                "subtitle": f"Schwab market-data network error ({type(exc).__name__}) — click Retry 1m Fetch or use Import 1m CSV.",
            }

        if st_code in (401, 403):
            return {
                "ok": False,
                "entitlement_ok": False,
                "broker": self.broker_name,
                "http_status": st_code,
                "reason": "schwab_marketdata_unauthorized",
                "enforcer_running": enforcer_open,
                "bars": [],
                "is_complete": False,
                "latch_eligible": True,
                "latch_identity": latch_id,
                "retry_after_sec": None,
                "subtitle": (
                    f"Schwab Market Data returned HTTP {st_code} — enable 'Market Data Production' on your Schwab app "
                    "(and re-authenticate if added after login), or use Import 1m CSV."
                ),
            }

        if st_code == 429:
            ra_s = req_meta.get("retry_after_sec")
            ra_note = f" (retry in ~{int(round(ra_s))}s)" if isinstance(ra_s, (int, float)) else ""
            return {
                "ok": False,
                "entitlement_ok": False,
                "broker": self.broker_name,
                "http_status": 429,
                "reason": "rate_limited",
                "enforcer_running": enforcer_open,
                "bars": [],
                "is_complete": False,
                "latch_eligible": False,
                "latch_identity": latch_id,
                "retry_after_sec": ra_s,
                "subtitle": f"Schwab market-data rate limit reached (HTTP 429){ra_note} — showing Execution Map.",
            }

        if st_code in (400, 404):
            return {
                "ok": False,
                "entitlement_ok": True,
                "broker": self.broker_name,
                "bar_interval_min": iv_min,
                "http_status": st_code,
                "reason": "symbol_not_found",
                "error_detail": f"HTTP_{st_code}",
                "transient_retries": total_trans_retries,
                "first_transient_error": first_trans_err,
                "enforcer_running": enforcer_open,
                "bars": [],
                "is_complete": False,
                "latch_eligible": False,
                "latch_identity": latch_id,
                "retry_after_sec": None,
                "subtitle": f"Schwab market-data could not resolve symbol (HTTP {st_code}) — use Import CSV to load historical candles.",
            }

        if st_code != 200 or not isinstance(payload, dict):
            return {
                "ok": False,
                "entitlement_ok": False,
                "broker": self.broker_name,
                "http_status": st_code,
                "reason": f"http_{st_code}",
                "error_detail": f"HTTP_{st_code}",
                "transient_retries": total_trans_retries,
                "first_transient_error": first_trans_err,
                "enforcer_running": enforcer_open,
                "bars": [],
                "is_complete": False,
                "latch_eligible": False,
                "latch_identity": latch_id,
                "retry_after_sec": req_meta.get("retry_after_sec"),
                "subtitle": f"Schwab market-data returned HTTP {st_code} — click Retry 1m Fetch or use Import 1m CSV.",
            }

        raw_candles = payload.get("candles")
        step_sec = iv_min * 60
        bars_out: List[Dict[str, Any]] = []
        if isinstance(raw_candles, list):
            for c in raw_candles:
                if not isinstance(c, dict):
                    continue
                dt_ms = c.get("datetime")
                if dt_ms is None:
                    continue
                try:
                    raw_sec = int(float(dt_ms) // 1000)
                    ts_sec = (raw_sec // 60) * 60
                    o_f = float(c["open"])
                    h_f = float(c["high"])
                    l_f = float(c["low"])
                    c_f = float(c["close"])
                    v_f = float(c.get("volume") or 0.0)
                except (KeyError, TypeError, ValueError):
                    continue
                if ts_sec < eff_start_utc or ts_sec >= end_utc_excl:
                    continue
                if iv_min > 1 and ((raw_sec % 60) != 0 or (ts_sec % step_sec) != 0):
                    return {
                        "ok": False,
                        "entitlement_ok": True,
                        "broker": self.broker_name,
                        "bar_interval_min": iv_min,
                        "http_status": 200,
                        "reason": "misaligned_bars",
                        "transient_retries": total_trans_retries,
                        "first_transient_error": first_trans_err,
                        "enforcer_running": enforcer_open,
                        "bars": [],
                        "is_complete": False,
                        "latch_eligible": False,
                        "latch_identity": latch_id,
                        "retry_after_sec": None,
                        "subtitle": (
                            f"Schwab returned misaligned {iv_min}m bar timestamps — skipped to prevent chart corruption."
                        ),
                    }
                if not (math.isfinite(o_f) and math.isfinite(h_f) and math.isfinite(l_f) and math.isfinite(c_f)):
                    continue
                if o_f <= 0.0 or h_f <= 0.0 or l_f <= 0.0 or c_f <= 0.0:
                    continue
                if not math.isfinite(v_f) or v_f < 0.0:
                    v_f = 0.0
                bars_out.append(
                    {
                        "bar_ts_utc": ts_sec,
                        "open": o_f,
                        "high": max(h_f, o_f, c_f, l_f),
                        "low": min(l_f, o_f, c_f, h_f),
                        "close": c_f,
                        "volume": v_f,
                    }
                )

        if not bars_out:
            if iv_min == 1:
                empty_sub = (
                    "No 1m bars returned by Schwab (date may be outside Schwab's ~48-day 1m window) — "
                    "use Import CSV to load historical candles."
                )
            elif iv_min == 5:
                empty_sub = (
                    "No 1m/5m bars returned by Schwab (date may be outside Schwab's ~6.5-month 5m window) — "
                    "use Import CSV to load historical candles."
                )
            else:
                empty_sub = (
                    "No intraday bars returned by Schwab (date is outside Schwab's ~9-month intraday retention window) — "
                    "use Import CSV (1m/5m/15m) to load historical candles."
                )
            return {
                "ok": True,
                "entitlement_ok": True,
                "broker": self.broker_name,
                "bar_interval_min": iv_min,
                "http_status": 200,
                "reason": "no_bars_returned",
                "transient_retries": total_trans_retries,
                "first_transient_error": first_trans_err,
                "enforcer_running": enforcer_open,
                "bars": [],
                "is_complete": False,
                "latch_eligible": False,
                "latch_identity": latch_id,
                "retry_after_sec": None,
                "subtitle": empty_sub,
            }

        return {
            "ok": True,
            "entitlement_ok": True,
            "broker": self.broker_name,
            "bar_interval_min": iv_min,
            "http_status": 200,
            "reason": "ok",
            "transient_retries": total_trans_retries,
            "first_transient_error": first_trans_err,
            "enforcer_running": enforcer_open,
            "bars": bars_out,
            "has_volume": any(b["volume"] > 0.0 for b in bars_out),
            "is_complete": bool(int(time.time()) >= et_20_05_utc),
            "latch_eligible": False,
            "latch_identity": latch_id,
            "retry_after_sec": None,
            "subtitle": "",
        }


def _dedup_orders_against_transactions(
    ord_execs: Sequence[Dict[str, Any]],
    tx_execs: Sequence[Dict[str, Any]],
    window_sec: int = 15,
) -> List[Dict[str, Any]]:
    """Removes any provisional `schwab_orders` leg already represented in `schwab_tx`
    even when `orderId` was omitted from `/transactions`, preventing in-batch double counting.
    Indexed by `(symbol, asset_type, side, qty_s)` so large 58-day batches run in near-linear time."""
    if not ord_execs or not tx_execs:
        return list(ord_execs)

    tx_buckets: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
    for i, tx in enumerate(tx_execs):
        q_s = dec_str(tx["qty"], QTY_QUANT) or "0"
        key = (tx["symbol"], tx["asset_type"], tx["side"], q_s)
        tx_buckets[key].append(
            {
                "idx": i,
                "price_s": dec_str(tx["price"], PRICE_QUANT) or "0",
                "dt": dt.datetime.strptime(tx["exec_time_utc"], "%Y-%m-%dT%H:%M:%SZ"),
            }
        )
    claimed_tx: set[int] = set()
    kept: List[Dict[str, Any]] = []

    for oe in ord_execs:
        o_qty = dec_str(oe["qty"], QTY_QUANT) or "0"
        cands = tx_buckets.get((oe["symbol"], oe["asset_type"], oe["side"], o_qty))
        if not cands:
            kept.append(oe)
            continue
        o_prc = dec_str(oe["price"], PRICE_QUANT) or "0"
        o_dt = dt.datetime.strptime(oe["exec_time_utc"], "%Y-%m-%dT%H:%M:%SZ")
        matched_idx: Optional[int] = None
        best_diff: Optional[float] = None
        for tm in cands:
            if tm["idx"] in claimed_tx:
                continue
            if tm["price_s"] == o_prc or _prices_match_ulp(tm["price_s"], o_prc, min_scale=4):
                diff = abs((tm["dt"] - o_dt).total_seconds())
                if diff <= window_sec and (best_diff is None or diff < best_diff):
                    best_diff = diff
                    matched_idx = tm["idx"]
        if matched_idx is not None:
            claimed_tx.add(matched_idx)
        else:
            kept.append(oe)
    return kept


def _extract_schwab_instrument(inst: Dict[str, Any]) -> Tuple[Optional[str], str, str, Decimal]:
    """Returns (supported_asset_type_or_None, canonical_symbol, underlying, multiplier)."""
    asset_raw = str(inst.get("assetType") or "").strip().upper()
    sym_raw = str(inst.get("symbol") or "").strip().upper()
    if asset_raw in ("EQUITY", "COLLECTIVE_INVESTMENT", "ETF"):
        return "EQUITY", sym_raw, sym_raw, DEC_ONE
    if asset_raw == "OPTION":
        canon_sym, underlying = parse_schwab_occ_option_symbol(sym_raw)
        underlying_field = str(inst.get("underlyingSymbol") or "").strip().lstrip("$").upper()
        return "OPTION", canon_sym, (underlying_field or underlying), DEC_HUNDRED
    return None, sym_raw, sym_raw, DEC_ONE


def _normalize_schwab_pos_effect(raw_pe: Any) -> str:
    u = str(raw_pe or "").strip().upper()
    if "OPEN" in u:
        return "TO OPEN"
    if "CLOS" in u:
        return "TO CLOSE"
    return "AUTO"


def _parse_schwab_transactions(
    tx_list: Sequence[Dict[str, Any]],
    canon_acct: str,
    *,
    covered_order_days_out: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], set[str], List[str]]:
    execs: List[Dict[str, Any]] = []
    quarantined: List[Dict[str, Any]] = []
    covered_order_ids: set[str] = set()
    all_days_oids: set[str] = set()
    per_day_pairs: set[Tuple[str, str]] = set()
    warnings: List[str] = []
    raw_block_errors: set[Any] = set()

    def _record_oid_coverage(oid_s: str, has_full_ts_b: bool, d_et_s: str, et_ts_s: str) -> None:
        if not oid_s:
            return
        covered_order_ids.add(oid_s)
        if not has_full_ts_b:
            all_days_oids.add(oid_s)
            return
        per_day_pairs.add((oid_s, d_et_s))
        if len(et_ts_s) >= 19:
            hhmmss = et_ts_s[11:19]
            try:
                if hhmmss <= "00:00:59":
                    adj_d = (dt.date.fromisoformat(d_et_s) - dt.timedelta(days=1)).isoformat()
                    per_day_pairs.add((oid_s, adj_d))
                elif hhmmss >= "23:59:00":
                    adj_d = (dt.date.fromisoformat(d_et_s) + dt.timedelta(days=1)).isoformat()
                    per_day_pairs.add((oid_s, adj_d))
            except ValueError:
                pass

    for tx in tx_list:
        if not isinstance(tx, dict):
            continue
        if str(tx.get("type") or "").strip().upper() != "TRADE":
            continue
        act_id = str(tx.get("activityId") or tx.get("transactionId") or "").strip()
        raw_time_only = str(tx.get("time") or "").strip()
        has_full_ts = bool(raw_time_only and "T" in raw_time_only.upper())
        time_str = str(raw_time_only or tx.get("tradeDate") or "").strip()
        oid = str(tx.get("orderId") or "").strip()
        tx_blk_key = (canon_acct, f"oid|{oid}" if oid else f"act|{act_id}")
        if not act_id or not time_str:
            if oid:
                raw_block_errors.add(tx_blk_key)
            continue
        try:
            utc_iso, et_str, date_et, epoch_us = parse_iso_to_utc_et_and_us(time_str)
        except Exception as exc:
            if oid:
                raw_block_errors.add(tx_blk_key)
            warnings.append(f"Skipped transaction with invalid timestamp ({exc})")
            continue

        act_id_int = int(act_id) if act_id.isdigit() else 0
        tx_seed_base = f"sc_cg1|oid|{oid}" if oid else f"sc_cg1|act|{act_id}"
        items = tx.get("transferItems") or []
        if not isinstance(items, list):
            continue

        comm_total = DEC_ZERO
        reg_fees_total = DEC_ZERO
        top_fees = tx.get("fees")
        used_top_fees = False
        if isinstance(top_fees, dict) and top_fees:
            c_top = abs(to_decimal(top_fees.get("commission"), DEC_ZERO) or DEC_ZERO)
            f_top = DEC_ZERO
            for fk, fv in top_fees.items():
                if fk != "commission":
                    f_top += abs(to_decimal(fv, DEC_ZERO) or DEC_ZERO)
            if c_top > DEC_ZERO or f_top > DEC_ZERO:
                comm_total = c_top
                reg_fees_total = f_top
                used_top_fees = True

        security_legs: List[Tuple[int, Dict[str, Any]]] = []
        for idx_i, it in enumerate(items):
            if not isinstance(it, dict):
                continue
            fee_type = str(it.get("feeType") or "").strip().upper()
            inst = it.get("instrument") if isinstance(it.get("instrument"), dict) else {}
            asset_raw = str(inst.get("assetType") or "").strip().upper()
            if fee_type or asset_raw == "CURRENCY":
                if not used_top_fees and fee_type:
                    val_d = abs(
                        to_decimal(it.get("cost") if it.get("cost") is not None else it.get("amount"), DEC_ZERO)
                        or DEC_ZERO
                    )
                    if fee_type == "COMMISSION":
                        comm_total += val_d
                    else:
                        reg_fees_total += val_d
                continue
            security_legs.append((idx_i, it))

        if not security_legs:
            continue

        leg_qtys = [abs(to_decimal(it.get("amount"), DEC_ZERO) or DEC_ZERO) for _, it in security_legs]
        comm_splits = allocate_pro_rata(comm_total, leg_qtys, FEE_QUANT)
        fees_splits = allocate_pro_rata(reg_fees_total, leg_qtys, FEE_QUANT)

        for pos_idx, ((orig_idx, it), l_qty) in enumerate(zip(security_legs, leg_qtys)):
            inst = it.get("instrument") if isinstance(it.get("instrument"), dict) else {}
            sup_type, canon_sym, underlying, mult = _extract_schwab_instrument(inst)
            pos_eff = _normalize_schwab_pos_effect(it.get("positionEffect"))
            if l_qty <= DEC_ZERO:
                if sup_type == "OPTION":
                    raw_block_errors.add(tx_blk_key)
                continue
            raw_amt = to_decimal(it.get("amount"), DEC_ZERO) or DEC_ZERO
            price_d = to_decimal(it.get("price"))
            allow_zero_opt = bool(sup_type == "OPTION" and (len(security_legs) >= 2 or pos_eff == "TO CLOSE"))
            if price_d is None or price_d < DEC_ZERO or (price_d == DEC_ZERO and not allow_zero_opt):
                if sup_type == "OPTION":
                    raw_block_errors.add(tx_blk_key)
                continue
            side = "BUY" if raw_amt > DEC_ZERO else "SELL"
            act_tail = act_id[-4:] if len(act_id) > 4 else act_id

            if sup_type is None:
                raw_block_errors.add(tx_blk_key)
                _record_oid_coverage(oid, has_full_ts, date_et, et_str)
                quarantined.append(
                    {
                        "account": canon_acct,
                        "exec_time_et": et_str,
                        "trade_date_et": date_et,
                        "symbol": canon_sym or "UNKNOWN",
                        "asset_type": str(inst.get("assetType") or "UNKNOWN").upper(),
                        "side": side,
                        "pos_effect": pos_eff,
                        "qty": l_qty,
                        "price": price_d,
                        "reason": f"unsupported_asset_type:{inst.get('assetType')}",
                        "source": "schwab_tx",
                        "raw_ref": f"schwab_tx:...{act_tail}:{pos_idx}",
                    }
                )
                continue

            l_comm = comm_splits[pos_idx]
            l_fees = fees_splits[pos_idx]

            execs.append(
                {
                    "account": canon_acct,
                    "exec_time_utc": utc_iso,
                    "exec_time_et": et_str,
                    "trade_date_et": date_et,
                    "_sort_key": (epoch_us, 0, act_id_int, pos_idx, 0, 0),
                    "symbol": canon_sym,
                    "underlying": underlying,
                    "asset_type": sup_type,
                    "multiplier": mult,
                    "side": side,
                    "pos_effect": pos_eff,
                    "qty": l_qty,
                    "price": price_d,
                    "commission": l_comm,
                    "fees": l_fees,
                    "fees_status": "final",
                    "source": "schwab_tx",
                    "source_key": f"sc_tx2|{canon_acct}|{act_id}|{pos_idx}",
                    "raw_ref": f"schwab_tx:...{act_tail}:{pos_idx}",
                    "_combo_block_key": tx_blk_key if sup_type == "OPTION" else None,
                    "_combo_seed_base": tx_seed_base if sup_type == "OPTION" else None,
                    "_combo_raw_strategy": None,
                }
            )
            _record_oid_coverage(oid, has_full_ts, date_et, et_str)

    if covered_order_days_out is not None:
        covered_order_days_out.clear()
        covered_order_days_out.update(
            {
                "all_oids": set(covered_order_ids),
                "all_days_oids": set(all_days_oids),
                "covered_days": set(per_day_pairs),
            }
        )
    finalize_parsed_combo_blocks(execs, raw_block_errors, warnings)
    return execs, quarantined, covered_order_ids, warnings


def _walk_schwab_orders_recursive(orders: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Flattens top-level and nested `childOrderStrategies` orders (brackets / OCOs)."""
    flat: List[Dict[str, Any]] = []
    stack = list(orders)
    while stack:
        cur = stack.pop(0)
        if not isinstance(cur, dict):
            continue
        flat.append(cur)
        children = cur.get("childOrderStrategies")
        if isinstance(children, list) and children:
            stack.extend(children)
    return flat


def _parse_schwab_orders(
    orders_payload: Sequence[Dict[str, Any]],
    canon_acct: str,
    skip_order_ids: Optional[set[str]] = None,
    *,
    skip_order_days: Optional[set[Tuple[str, str]]] = None,
    any_tx_covered_oids: Optional[set[str]] = None,
    tx_covered_et_bounds: Optional[Tuple[str, str]] = None,
    tx_incomplete_et_days: Optional[set[str]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
    execs: List[Dict[str, Any]] = []
    quarantined: List[Dict[str, Any]] = []
    warnings: List[str] = []
    skip_ids = skip_order_ids or set()
    raw_block_errors: set[Any] = set()

    for order in _walk_schwab_orders_recursive(orders_payload):
        oid = str(order.get("orderId") or "").strip()
        if not oid or oid in skip_ids:
            continue

        filled_q = to_decimal(order.get("filledQuantity"), DEC_ZERO) or DEC_ZERO
        activities = order.get("orderActivityCollection") or []
        if filled_q <= DEC_ZERO and not activities:
            continue

        ord_blk_key = (canon_acct, f"oid|{oid}")
        ord_seed_base = f"sc_cg1|oid|{oid}"
        raw_complex_strat = str(order.get("complexOrderStrategyType") or "").strip().upper()
        if raw_complex_strat in ("NONE", "SINGLE", "MUTUAL_FUND_SWAP"):
            raw_complex_strat = ""

        leg_meta: Dict[int, Dict[str, Any]] = {}
        for idx_l, oleg in enumerate(order.get("orderLegCollection") or [], start=1):
            if isinstance(oleg, dict):
                lid = int(oleg.get("legId") if oleg.get("legId") is not None else idx_l)
                leg_meta[lid] = oleg

        if not isinstance(activities, list):
            continue

        for act_idx, act in enumerate(activities):
            if not isinstance(act, dict):
                continue
            act_type = str(act.get("activityType") or "").strip().upper()
            if act_type and act_type != "EXECUTION":
                continue
            # Reject CANCELED / EXPIRED / REJECTED order activities (`executionType != "FILL"`),
            # which Schwab populates with `quantity = remaining_unfilled` and `price = 0.0`!
            exec_type = str(act.get("executionType") or "FILL").strip().upper()
            if exec_type != "FILL":
                continue

            act_id = str(act.get("activityId") or f"a{act_idx}").strip()
            ex_legs = act.get("executionLegs") or []
            if not isinstance(ex_legs, list):
                continue

            for ex_idx, eleg in enumerate(ex_legs):
                if not isinstance(eleg, dict):
                    continue
                lid = int(eleg.get("legId") if eleg.get("legId") is not None else 1)
                meta = leg_meta.get(lid) or (next(iter(leg_meta.values())) if len(leg_meta) == 1 else None)
                if not meta:
                    if len(leg_meta) >= 2:
                        raw_block_errors.add(ord_blk_key)
                    continue

                inst = meta.get("instrument") if isinstance(meta.get("instrument"), dict) else {}
                sup_type, canon_sym, underlying, mult = _extract_schwab_instrument(inst)

                qty_d = to_decimal(eleg.get("quantity"))
                price_d = to_decimal(eleg.get("price"))
                time_s = str(eleg.get("time") or "").strip()
                allow_zero_opt_ord = bool(sup_type == "OPTION" and len(leg_meta) >= 2)
                if (
                    qty_d is None
                    or qty_d <= DEC_ZERO
                    or price_d is None
                    or price_d < DEC_ZERO
                    or (price_d == DEC_ZERO and not allow_zero_opt_ord)
                    or not time_s
                ):
                    if sup_type == "OPTION" and len(leg_meta) >= 2:
                        raw_block_errors.add(ord_blk_key)
                    continue

                try:
                    utc_iso, et_str, date_et, epoch_us = parse_iso_to_utc_et_and_us(time_s)
                except Exception as exc:
                    if sup_type == "OPTION" and len(leg_meta) >= 2:
                        raw_block_errors.add(ord_blk_key)
                    warnings.append(f"Skipped order executionLeg with invalid time ({exc})")
                    continue

                if skip_order_days and (oid, date_et) in skip_order_days:
                    continue
                if any_tx_covered_oids and oid in any_tx_covered_oids:
                    if (tx_incomplete_et_days and date_et in tx_incomplete_et_days) or (
                        tx_covered_et_bounds
                        and (date_et < tx_covered_et_bounds[0] or date_et > tx_covered_et_bounds[1])
                    ):
                        continue

                oid_int = int(oid) if oid.isdigit() else 0
                act_id_int = int(act_id) if act_id.isdigit() else act_idx

                instr_raw = str(meta.get("instruction") or "").strip().upper()
                if instr_raw.startswith("BUY"):
                    side = "BUY"
                elif instr_raw.startswith("SELL"):
                    side = "SELL"
                else:
                    if sup_type == "OPTION" and len(leg_meta) >= 2:
                        raw_block_errors.add(ord_blk_key)
                    continue

                if "TO_OPEN" in instr_raw or instr_raw == "SELL_SHORT":
                    pos_eff = "TO OPEN"
                elif "TO_CLOSE" in instr_raw or instr_raw == "BUY_TO_COVER":
                    pos_eff = "TO CLOSE"
                else:
                    pos_eff = _normalize_schwab_pos_effect(meta.get("positionEffect"))

                oid_tail = oid[-4:] if len(oid) > 4 else oid

                if sup_type is None:
                    if len(leg_meta) >= 2:
                        raw_block_errors.add(ord_blk_key)
                    quarantined.append(
                        {
                            "account": canon_acct,
                            "exec_time_et": et_str,
                            "trade_date_et": date_et,
                            "symbol": canon_sym or "UNKNOWN",
                            "asset_type": str(inst.get("assetType") or "UNKNOWN").upper(),
                            "side": side,
                            "pos_effect": pos_eff,
                            "qty": qty_d,
                            "price": price_d,
                            "reason": f"unsupported_asset_type:{inst.get('assetType')}",
                            "source": "schwab_orders",
                            "raw_ref": f"schwab_ord:...{oid_tail}:{act_idx}:{ex_idx}",
                        }
                    )
                    continue

                execs.append(
                    {
                        "account": canon_acct,
                        "exec_time_utc": utc_iso,
                        "exec_time_et": et_str,
                        "trade_date_et": date_et,
                        "_sort_key": (epoch_us, 1, oid_int, act_id_int, lid, ex_idx),
                        "symbol": canon_sym,
                        "underlying": underlying,
                        "asset_type": sup_type,
                        "multiplier": mult,
                        "side": side,
                        "pos_effect": pos_eff,
                        "qty": qty_d,
                        "price": price_d,
                        "commission": None,
                        "fees": None,
                        "fees_status": "provisional",
                        "source": "schwab_orders",
                        "source_key": f"sc_ord1|{canon_acct}|{oid}|{act_id}|{lid}|{ex_idx}",
                        "raw_ref": f"schwab_ord:...{oid_tail}:{act_idx}:{ex_idx}",
                        "_combo_block_key": ord_blk_key if sup_type == "OPTION" else None,
                        "_combo_seed_base": ord_seed_base if sup_type == "OPTION" else None,
                        "_combo_raw_strategy": raw_complex_strat if sup_type == "OPTION" else None,
                    }
                )

    finalize_parsed_combo_blocks(execs, raw_block_errors, warnings)
    return execs, quarantined, warnings


# ==============================================================================
# Pure-Stdlib Read-Only Webull OpenAPI v2/v3 Sync Adapter (Equities + Options)
# ==============================================================================

def _validate_webull_access_token(raw: Any) -> str:
    """Validates a Webull OpenAPI 2FA access token against strict header-safe bounds
    (16..2048 chars of `[A-Za-z0-9._~+/-]` plus optional trailing base64 `=` padding,
    supporting both 32-hex and JWT tokens while preventing HTTP header injection and
    rejecting `key=value` lines)."""
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        s = s[1:-1].strip()
    if len(s) < 16 or len(s) > 2048 or not _WEBULL_ACCESS_TOKEN_RE.fullmatch(s):
        return ""
    return s


_WEBULL_SDK_TOKEN_STATUSES = frozenset({"NORMAL", "PENDING", "EXPIRED", "INVALID"})


def _parse_webull_token_details(raw_text: str, app_key: str = "") -> Tuple[str, str]:
    """Parses Webull SDK `token.txt` content into `(token, sdk_status)` across:
      - Webull SDK 3.1.2 3-line positional format (`<token>\\n<expires>\\n<status>\\n`)
      - Single-line bare token / BOM + multi-line
      - Anchored `key=value` / `key: value` lines
      - JSON objects (with optional per-`app_key` dict & top-level/`data` `app_key` guard)
    `sdk_status` (`NORMAL | PENDING | EXPIRED | INVALID | ""`) is used strictly for
    diagnostics and candidate tie-breaking — never to locally block sending a token."""
    no_bom = str(raw_text or "").lstrip("\ufeff")
    cleaned = no_bom.strip()
    if not cleaned:
        return "", ""

    if cleaned.startswith("{"):
        try:
            doc = json.loads(cleaned)
        except Exception:
            return "", ""
        if not isinstance(doc, dict):
            return "", ""
        cands: List[Any] = []
        status_raw = ""
        ak_clean = sanitize_webull_credential(app_key)
        matched_key_entry: Any = None
        has_matched_key = False
        if ak_clean:
            if ak_clean in doc:
                matched_key_entry = doc[ak_clean]
                has_matched_key = True
            else:
                for dk, dv in doc.items():
                    if isinstance(dk, str) and sanitize_webull_credential(dk) == ak_clean:
                        matched_key_entry = dv
                        has_matched_key = True
                        break
        if has_matched_key:
            entry = matched_key_entry
            if isinstance(entry, dict):
                cands.extend(entry.get(k) for k in ("token", "access_token", "x-access-token", "accessToken"))
                status_raw = str(entry.get("status") or "").strip().upper()
            else:
                cands.append(entry)
        else:
            raw_doc_ak = doc["app_key"] if doc.get("app_key") is not None else doc.get("appKey")
            if raw_doc_ak is not None and not isinstance(raw_doc_ak, str):
                return "", ""
            doc_ak = sanitize_webull_credential(raw_doc_ak)
            if ak_clean and doc_ak and doc_ak != ak_clean:
                return "", ""
            cands.extend(doc.get(k) for k in ("token", "access_token", "x-access-token", "accessToken"))
            status_raw = str(doc.get("status") or "").strip().upper()
            data_sub = doc.get("data")
            if isinstance(data_sub, dict):
                raw_sub_ak = data_sub["app_key"] if data_sub.get("app_key") is not None else data_sub.get("appKey")
                sub_ak_type_ok = raw_sub_ak is None or isinstance(raw_sub_ak, str)
                sub_ak = sanitize_webull_credential(raw_sub_ak) if sub_ak_type_ok else ""
                if sub_ak_type_ok and not (ak_clean and sub_ak and sub_ak != ak_clean):
                    cands.extend(data_sub.get(k) for k in ("token", "access_token", "x-access-token", "accessToken"))
                    if not status_raw:
                        status_raw = str(data_sub.get("status") or "").strip().upper()
        sdk_status = status_raw if status_raw in _WEBULL_SDK_TOKEN_STATUSES else ""
        for cand in cands:
            tok = _validate_webull_access_token(cand)
            if tok:
                return tok, sdk_status
        return "", ""

    raw_lines = no_bom.splitlines()
    non_empty_lines = [ln.strip() for ln in raw_lines if ln.strip()]
    if not non_empty_lines:
        return "", ""

    saw_kv = False
    for ln in non_empty_lines:
        m_kv = re.match(r"^(?:token|access_token|x-access-token|accessToken)\s*[:=]\s*(.+)$", ln, re.IGNORECASE)
        if m_kv:
            saw_kv = True
            tok = _validate_webull_access_token(m_kv.group(1))
            if tok:
                return tok, ""
    if saw_kv:
        return "", ""

    # Positional line-0 check prevents a leading blank line from promoting expiry/metadata lines
    line0 = raw_lines[0].strip() if raw_lines else ""
    if not line0 or re.match(r"^[A-Za-z0-9_.-]+\s*(?::|=\s*[^=\s])", line0):
        return "", ""
    tok = _validate_webull_access_token(line0)
    if not tok:
        return "", ""

    sdk_status = ""
    if len(raw_lines) >= 3:
        cand_st = raw_lines[2].strip().upper()
        if cand_st in _WEBULL_SDK_TOKEN_STATUSES:
            sdk_status = cand_st
    return tok, sdk_status


def _parse_webull_token_text(raw_text: str, app_key: str = "") -> str:
    """Parses Webull SDK `token.txt` content safely and returns the validated token string."""
    tok, _ = _parse_webull_token_details(raw_text, app_key=app_key)
    return tok


def _resolve_webull_token_candidates(explicit_token_path: Optional[str] = None) -> List[Tuple[str, str]]:
    """Returns ordered `(abs_path, privacy_safe_display_label)` candidates for Webull's
    cached 2FA `token.txt`:
      1. Local absolute `WEBULL_OPENAPI_TOKEN_DIR/token.txt` (highest priority)
      2. Dynamic `~/.pnl_enforcer/conf/token.txt`
      3. Dynamic `~/conf/token.txt` (default Webull SDK path)"""
    if explicit_token_path:
        p = os.path.abspath(explicit_token_path)
        return [(p, os.path.basename(p) or "token.txt")]

    out: List[Tuple[str, str]] = []
    seen_norm: set[str] = set()

    env_dir = str(os.environ.get("WEBULL_OPENAPI_TOKEN_DIR") or "").strip()
    if _is_local_abs_dir(env_dir):
        p_env = os.path.abspath(os.path.join(os.path.normpath(env_dir), "token.txt"))
        k_env = os.path.normcase(p_env)
        if k_env not in seen_norm:
            seen_norm.add(k_env)
            out.append((p_env, "WEBULL_OPENAPI_TOKEN_DIR/token.txt"))

    dyn_home = os.path.expanduser("~")
    for p_cand, lbl in (
        (
            os.path.abspath(os.path.join(dyn_home, ENFORCER_DATA_DIR_NAME, "conf", "token.txt")),
            f"~/{ENFORCER_DATA_DIR_NAME}/conf/token.txt",
        ),
        (
            os.path.abspath(os.path.join(dyn_home, "conf", "token.txt")),
            "~/conf/token.txt",
        ),
    ):
        k_cand = os.path.normcase(p_cand)
        if k_cand not in seen_norm:
            seen_norm.add(k_cand)
            out.append((p_cand, lbl))

    return out


def _default_webull_token_display(candidates: Sequence[Tuple[str, str]]) -> str:
    """Chooses the most accurate privacy-safe `token.txt` display path when no valid file is found."""
    if not candidates:
        return "~/conf/token.txt"
    first_lbl = candidates[0][1]
    pnl_lbl = f"~/{ENFORCER_DATA_DIR_NAME}/conf/token.txt"
    if first_lbl != pnl_lbl:
        return first_lbl
    enforcer_conf_dir = os.path.join(os.path.expanduser("~"), ENFORCER_DATA_DIR_NAME, "conf")
    if os.path.isdir(enforcer_conf_dir):
        return pnl_lbl
    return "~/conf/token.txt"


def _read_file_bytes_and_mtime_short_readonly(
    path: str, max_bytes: int = _WEBULL_TOKEN_FILE_MAX_BYTES
) -> Tuple[str, Optional[bytes], int]:
    """Short-lived strictly read-only file reader (`os.open`/`os.read`/`os.close`) that
    never holds open Windows handles, rejects parent/leaf symlinks, junctions/mount points,
    TOCTOU file swaps, and oversized files, retries once on mid-write contention, and
    returns `(state, raw_bytes, mtime_ns)`."""
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    symlink_or_junction_tags = (
        getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
        getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003),
    )
    o_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    abs_path = os.path.abspath(path)
    parent_dir = os.path.dirname(abs_path)

    for attempt in range(2):
        try:
            if parent_dir:
                plst = os.lstat(parent_dir)
                if stat.S_ISLNK(plst.st_mode) or not stat.S_ISDIR(plst.st_mode):
                    return "unreadable", None, 0
                if getattr(plst, "st_file_attributes", 0) & reparse_flag:
                    ptag = getattr(plst, "st_reparse_tag", None)
                    if ptag is None or ptag in symlink_or_junction_tags:
                        return "unreadable", None, 0
            lst = os.lstat(abs_path)
        except FileNotFoundError:
            return "missing", None, 0
        except PermissionError:
            if attempt == 0:
                time.sleep(0.03)
                continue
            return "unreadable", None, 0
        except OSError:
            return "unreadable", None, 0

        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
            return "unreadable", None, 0
        if getattr(lst, "st_file_attributes", 0) & reparse_flag:
            return "unreadable", None, 0

        fd: Optional[int] = None
        retry_open = False
        mtime_ns = 0
        try:
            fd = os.open(abs_path, o_flags)
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                return "unreadable", None, 0
            if lst.st_ino != 0 and (fst.st_dev != lst.st_dev or fst.st_ino != lst.st_ino):
                return "unreadable", None, 0
            if fst.st_size > max_bytes:
                return "bad_format", None, 0
            mtime_ns = int(getattr(fst, "st_mtime_ns", 0) or 0)
            chunks: List[bytes] = []
            total = 0
            while total <= max_bytes:
                chunk = os.read(fd, (max_bytes - total) + 1)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            raw = b"".join(chunks)
        except (PermissionError, FileNotFoundError) as exc:
            if attempt == 0:
                retry_open = True
            elif isinstance(exc, FileNotFoundError):
                return "missing", None, 0
            else:
                return "unreadable", None, 0
        except OSError:
            return "unreadable", None, 0
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass

        if retry_open:
            time.sleep(0.03)
            continue
        if len(raw) > max_bytes:
            return "bad_format", None, 0
        if raw or attempt == 1:
            return "ok", raw, mtime_ns
        time.sleep(0.03)

    return "unreadable", None, 0


def _read_file_bytes_short_readonly(path: str, max_bytes: int = _WEBULL_TOKEN_FILE_MAX_BYTES) -> Tuple[str, Optional[bytes]]:
    """Backwards-compatible wrapper returning `(state, raw_bytes)`."""
    r_state, raw_bytes, _ = _read_file_bytes_and_mtime_short_readonly(path, max_bytes=max_bytes)
    return r_state, raw_bytes


def _read_webull_token_readonly(
    candidates: Sequence[Tuple[str, str]], app_key: str = ""
) -> Dict[str, Any]:
    """Scans ALL Webull SDK `token.txt` candidates strictly read-only so a corrupt/empty
    file in one path never shadows a valid token in the other path:
      - Explicit path or `WEBULL_OPENAPI_TOKEN_DIR/token.txt` wins first if valid.
      - Among home candidates (`~/.pnl_enforcer/conf/token.txt` vs `~/conf/token.txt`),
        ranks valid tokens by `(sdk_status == "NORMAL", mtime_ns, is_pnl_enforcer)` descending.
      - Reports `bad_format` / `unreadable` / `missing` only when NO candidate is valid."""
    default_disp = _default_webull_token_display(candidates)
    pnl_lbl = f"~/{ENFORCER_DATA_DIR_NAME}/conf/token.txt"
    home_lbl = "~/conf/token.txt"

    valid_entries: List[Dict[str, Any]] = []
    first_failure: Optional[Dict[str, Any]] = None

    for idx, (cand_path, disp_lbl) in enumerate(candidates):
        if not os.path.lexists(cand_path):
            continue
        is_explicit_or_env = disp_lbl not in (pnl_lbl, home_lbl)
        r_state, raw_bytes, mtime_ns = _read_file_bytes_and_mtime_short_readonly(
            cand_path, max_bytes=_WEBULL_TOKEN_FILE_MAX_BYTES
        )
        if r_state == "missing":
            continue
        if r_state != "ok" or raw_bytes is None:
            fail_obj = {
                "state": r_state,
                "token": "",
                "sdk_status": "",
                "path": cand_path,
                "display": disp_lbl,
                "raw_bytes": None,
                "alt_entries": [],
            }
            if is_explicit_or_env:
                return fail_obj
            if first_failure is None:
                first_failure = fail_obj
            continue
        text = raw_bytes.decode("utf-8-sig", errors="replace")
        tok, sdk_status = _parse_webull_token_details(text, app_key=app_key)
        if not tok:
            fail_obj = {
                "state": "bad_format",
                "token": "",
                "sdk_status": "",
                "path": cand_path,
                "display": disp_lbl,
                "raw_bytes": raw_bytes,
                "alt_entries": [],
            }
            if is_explicit_or_env:
                return fail_obj
            if first_failure is None:
                first_failure = fail_obj
            continue
        if is_explicit_or_env:
            return {
                "state": "ok",
                "token": tok,
                "sdk_status": sdk_status,
                "path": cand_path,
                "display": disp_lbl,
                "raw_bytes": raw_bytes,
                "mtime_ns": mtime_ns,
                "alt_entries": [],
            }
        is_pnl = disp_lbl == pnl_lbl
        valid_entries.append(
            {
                "state": "ok",
                "token": tok,
                "sdk_status": sdk_status,
                "path": cand_path,
                "display": disp_lbl,
                "raw_bytes": raw_bytes,
                "mtime_ns": mtime_ns,
                "_rank": (
                    1 if sdk_status == "NORMAL" else 0,
                    mtime_ns,
                    1 if is_pnl else 0,
                    -idx,
                ),
            }
        )

    if valid_entries:
        valid_entries.sort(key=lambda e: e["_rank"], reverse=True)
        best = dict(valid_entries[0])
        best.pop("_rank", None)
        best_tok = best["token"]
        alt_entries: List[Dict[str, Any]] = []
        seen_toks = {best_tok}
        for e in valid_entries[1:]:
            if e["token"] not in seen_toks:
                seen_toks.add(e["token"])
                alt = dict(e)
                alt.pop("_rank", None)
                alt_entries.append(alt)
        best["alt_entries"] = alt_entries
        return best

    if first_failure is not None:
        return first_failure

    return {
        "state": "missing",
        "token": "",
        "sdk_status": "",
        "path": candidates[0][0] if candidates else "",
        "display": default_disp,
        "raw_bytes": None,
        "alt_entries": [],
    }


def _standalone_can_reuse_webull_sdk_token(
    app_key: str, enforcer_config_path: Optional[str] = None
) -> bool:
    """In Standalone mode, reuse Webull SDK's `token.txt` ONLY when PnL Enforcer's config
    is absent, has no Webull App Key, or its Webull App Key matches `app_key` identically
    (prevents attaching Enforcer's token for Key A against Standalone Key B)."""
    e_cfg = os.path.abspath(enforcer_config_path or resolve_enforcer_config_path())
    if not os.path.isfile(e_cfg):
        return True
    try:
        e_doc = _read_json_one_shot(e_cfg)
    except Exception:
        return False
    brokers = e_doc.get("brokers") if isinstance(e_doc, dict) else None
    e_wb = brokers.get("WEBULL") if isinstance(brokers, dict) else None
    if not isinstance(e_wb, dict):
        return True
    e_key = sanitize_webull_credential(e_wb.get("app_key"))
    if not e_key:
        return True
    return e_key == sanitize_webull_credential(app_key)


def _probe_enforcer_webull_config_divergence(selected_config_path: str) -> Optional[Dict[str, str]]:
    """Checks strictly read-only whether both `~/.pnl_enforcer/enforcer_config.json` and legacy
    `~/enforcer_config.json` exist on disk with different `brokers.WEBULL.app_key` values.
    Never changes file selection (retired keys are never resurrected); returns masked diagnostic metadata."""
    if not selected_config_path:
        return None
    abs_sel = os.path.abspath(selected_config_path)
    new_p, leg_p = list_enforcer_candidate_paths("enforcer_config.json")
    if _paths_point_to_same_target_hardened(new_p, leg_p):
        return None
    sel_is_new = _paths_point_to_same_target_hardened(abs_sel, new_p)
    sel_is_leg = _paths_point_to_same_target_hardened(abs_sel, leg_p)
    if not (sel_is_new or sel_is_leg):
        return None
    if not (os.path.isfile(new_p) and os.path.isfile(leg_p)):
        return None
    try:
        doc_new = _read_json_one_shot(new_p)
        doc_leg = _read_json_one_shot(leg_p)
    except Exception:
        return None
    wb_new = ((doc_new.get("brokers") or {}).get("WEBULL") or {}) if isinstance(doc_new.get("brokers"), dict) else {}
    wb_leg = ((doc_leg.get("brokers") or {}).get("WEBULL") or {}) if isinstance(doc_leg.get("brokers"), dict) else {}
    k_new = sanitize_webull_credential(wb_new.get("app_key") if isinstance(wb_new, dict) else "")
    k_leg = sanitize_webull_credential(wb_leg.get("app_key") if isinstance(wb_leg, dict) else "")
    if k_new == k_leg:
        return None

    new_lbl = f"~/{ENFORCER_DATA_DIR_NAME}/enforcer_config.json"
    leg_lbl = "~/enforcer_config.json"
    if sel_is_new:
        active_disp, active_mask = new_lbl, (mask_key_tail(k_new) or "none")
        other_disp, other_mask = leg_lbl, (mask_key_tail(k_leg) or "none")
    else:
        active_disp, active_mask = leg_lbl, (mask_key_tail(k_leg) or "none")
        other_disp, other_mask = new_lbl, (mask_key_tail(k_new) or "none")

    return {
        "active_display": active_disp,
        "active_key_masked": active_mask,
        "other_display": other_disp,
        "other_key_masked": other_mask,
        "hint": (
            f"Both {active_disp} (key {active_mask}) and {other_disp} (key {other_mask}) exist "
            f"with different Webull keys; using newer {active_disp}."
        ),
    }


def _measure_http_date_skew_sec(date_hdr: Optional[str], local_utc: Optional[dt.datetime] = None) -> Optional[int]:
    """Computes `int(round((local_utc - server_date_utc).total_seconds()))` from an RFC-7231 HTTP `Date`
    header, failing safe to `None` on missing, malformed, or out-of-range values."""
    s = str(date_hdr or "").strip()
    if not s:
        return None
    try:
        parsed_dt = email.utils.parsedate_to_datetime(s)
        if parsed_dt is None:
            return None
        if parsed_dt.tzinfo is None:
            server_utc = parsed_dt.replace(tzinfo=dt.timezone.utc)
        else:
            server_utc = parsed_dt.astimezone(dt.timezone.utc)
        ref_utc = local_utc if local_utc is not None else dt.datetime.now(dt.timezone.utc)
        diff = (ref_utc - server_utc).total_seconds()
        if not math.isfinite(diff):
            return None
        return int(round(diff))
    except Exception:
        return None


def _parse_retry_after_sec(
    hdr_val: Optional[str], local_utc: Optional[dt.datetime] = None
) -> Optional[float]:
    """Parses an RFC-7231 HTTP `Retry-After` header (delta-seconds or HTTP-date) into non-negative
    seconds, failing safe to `None` on missing, malformed, or negative/NaN values."""
    s = str(hdr_val or "").strip()
    if not s:
        return None
    try:
        val = float(s)
        if math.isfinite(val) and val >= 0.0:
            return float(val)
        return None
    except ValueError:
        pass
    try:
        parsed_dt = email.utils.parsedate_to_datetime(s)
        if parsed_dt is None:
            return None
        target_utc = (
            parsed_dt.replace(tzinfo=dt.timezone.utc)
            if parsed_dt.tzinfo is None
            else parsed_dt.astimezone(dt.timezone.utc)
        )
        ref_utc = local_utc if local_utc is not None else dt.datetime.now(dt.timezone.utc)
        diff = (target_utc - ref_utc).total_seconds()
        if not math.isfinite(diff):
            return None
        return max(0.0, float(diff))
    except Exception:
        return None


def _format_clock_skew_phrase(skew_sec: int) -> str:
    abs_s = abs(int(skew_sec))
    dir_s = "ahead of" if skew_sec > 0 else "behind"
    if abs_s >= 120:
        return f"~{abs_s / 60.0:.1f} min {dir_s} Webull's server"
    return f"{abs_s}s {dir_s} Webull's server"


def _extract_webull_error_info(payload: Any, extra_secrets: Sequence[str] = ()) -> Tuple[str, str]:
    """Extracts sanitized `(error_code, safe_message)` from a Webull OpenAPI JSON error body.
    Supports `error_code`/`err_code`/`errorCode`/`errCode`/`code`/`error` (and nested `error`/`detail`/`data`
    dicts), preferring the first non-numeric error code so HTTP status mirrors (`code: 401`) never shadow
    semantic codes (`INVALID_TOKEN`, `UNAUTHORIZED`)."""
    if not isinstance(payload, dict):
        return "", ""

    raw_codes: List[str] = []
    for ck in ("error_code", "err_code", "errorCode", "errCode", "code", "error"):
        cv = payload.get(ck)
        if isinstance(cv, (str, int)) and not isinstance(cv, bool):
            cs = str(cv).strip()
            if cs:
                raw_codes.append(cs)
    for nk in ("error", "detail", "data"):
        nested = payload.get(nk)
        if isinstance(nested, dict):
            for ck in ("error_code", "err_code", "errorCode", "errCode", "code", "type"):
                cv = nested.get(ck)
                if isinstance(cv, (str, int)) and not isinstance(cv, bool):
                    cs = str(cv).strip()
                    if cs:
                        raw_codes.append(cs)

    valid_codes: List[str] = []
    for rc in raw_codes:
        red_c = _redact_sensitive(rc, extra_secrets)
        if red_c == rc and _WEBULL_ERROR_CODE_RE.fullmatch(rc):
            valid_codes.append(rc)

    non_numeric_codes = [c for c in valid_codes if not c.isdigit()]
    numeric_non_http = [c for c in valid_codes if c.isdigit() and c not in ("401", "403")]
    err_code = non_numeric_codes[0] if non_numeric_codes else (numeric_non_http[0] if numeric_non_http else "")

    raw_msg = ""
    for mk in ("message", "msg", "err_msg", "errorMsg", "error_description", "detail"):
        mv = payload.get(mk)
        if isinstance(mv, str) and mv.strip():
            raw_msg = mv.strip()
            break
    if not raw_msg:
        for nk in ("error", "detail", "data"):
            nested = payload.get(nk)
            if isinstance(nested, dict):
                for mk in ("message", "msg", "err_msg", "errorMsg", "detail"):
                    mv = nested.get(mk)
                    if isinstance(mv, str) and mv.strip():
                        raw_msg = mv.strip()
                        break
                if raw_msg:
                    break

    if raw_msg:
        red = _redact_sensitive(raw_msg, extra_secrets)
        safe_msg = re.sub(r"[^A-Za-z0-9 .,_:()/\[\]-]", "", red).strip()[:160]
    else:
        safe_msg = ""
    return err_code, safe_msg


def _is_webull_invalid_token_401(
    status: int, payload: Any, extra_secrets: Sequence[str] = ()
) -> bool:
    """Matches Webull HTTP 401 token rejections via sanitized `error_code` (`INVALID_TOKEN`,
    `EXPIRED_TOKEN`, `TOKEN_EXPIRED`, `MISSING_TOKEN`, etc.) or explicit `x-access-token` / `access token`
    message when signature errors are absent."""
    if status != 401:
        return False
    err_code, err_msg = _extract_webull_error_info(payload, extra_secrets)
    if err_code and ("TOKEN" in err_code.upper()):
        return True
    msg_up = err_msg.upper()
    if (
        msg_up
        and ("X-ACCESS-TOKEN" in msg_up or "ACCESS TOKEN" in msg_up)
        and "SIGNATURE" not in msg_up
        and "X-SIGNATURE" not in msg_up
    ):
        return True
    return False


def _is_webull_ip_whitelist_error(code_up: str, msg_up: str) -> bool:
    """Word-bounded IP whitelist detector (`\\bIP\\b` + whitelist/match keyword; never matches
    words like 'description'/'skip' or bare 'access denied')."""
    if code_up and re.search(r"(?:^|[_.-])IP(?:[_.-]|$)", code_up):
        return True
    if not msg_up or not re.search(r"\bIP\b", msg_up):
        return False
    return any(kw in msg_up for kw in ("WHITELIST", "WHITE LIST", "ALLOWLIST", "MATCH", "CONFIGURED", "NOT ALLOWED"))


_WEBULL_BENIGN_CODES = frozenset({"0", "00", "0000", "200", "OK", "SUCCESS"})
_WEBULL_EXPLICIT_ERR_CODE_KEYS: Tuple[str, ...] = ("error_code", "err_code", "errorCode", "errCode", "error")
_WEBULL_ORDER_DATA_LIST_KEYS: Tuple[str, ...] = ("orders", "order_list", "records", "data", "list", "items")
_WEBULL_ACCOUNT_DATA_LIST_KEYS: Tuple[str, ...] = ("data", "accounts", "subscriptions", "list", "items")
_WEBULL_ALL_DATA_LIST_KEYS: Tuple[str, ...] = (
    "orders",
    "order_list",
    "records",
    "accounts",
    "subscriptions",
    "result",
    "bars",
    "data",
    "list",
    "items",
)
_WEBULL_HTTP_MIRROR_CODES = frozenset({"400", "401", "403", "404", "429", "500", "502", "503"})
_WEBULL_GENUINE_RECORD_KEYS = frozenset(
    {
        "order_id",
        "client_order_id",
        "combo_order_id",
        "orderId",
        "clientOrderId",
        "comboOrderId",
        "account_id",
        "subscription_id",
        "filled_qty",
        "filled_quantity",
        "total_filled_quantity",
        "filledQuantity",
        "totalFilledQuantity",
        "order_status",
        "legs",
        "orders",
        "sub_orders",
        "child_orders",
        "open",
        "high",
        "low",
        "close",
        "o",
        "h",
        "l",
        "c",
    }
)


def _is_webull_bare_error_only_dict(d: Dict[str, Any]) -> bool:
    """Returns True ONLY when `d` is a bare error/envelope DTO carrying an explicit error indicator
    and zero genuine order, account, or non-empty bar-record fields."""
    if any(k in d for k in _WEBULL_GENUINE_RECORD_KEYS):
        return False
    if "id" in d and any(k in d for k in ("account_type", "type", "status", "symbol", "side")):
        return False
    if "status" in d and any(k in d for k in ("symbol", "side", "action", "qty", "quantity")):
        return False
    for lk in ("bars", "data", "list", "items", "candles", "kline", "result"):
        lv = d.get(lk)
        if isinstance(lv, list) and len(lv) > 0:
            return False
    if d.get("success") is False:
        return True
    for ek in ("error_code", "err_code", "errorCode", "errCode", "error", "err_msg", "errorMsg", "error_description"):
        ev = d.get(ek)
        if isinstance(ev, dict) and ev:
            return True
        if isinstance(ev, (str, int)) and not isinstance(ev, bool):
            es = str(ev).strip().upper()
            if es and es not in _WEBULL_BENIGN_CODES:
                return True
    if "code" in d:
        cv = d.get("code")
        if isinstance(cv, (str, int)) and not isinstance(cv, bool):
            cs = str(cv).strip().upper()
            if cs and cs not in _WEBULL_BENIGN_CODES:
                return True
    for mk in ("message", "msg", "detail"):
        mv = d.get(mk)
        if isinstance(mv, str) and mv.strip().upper() not in ("", *_WEBULL_BENIGN_CODES):
            if "code" not in d:
                return True
            cv_m = d.get("code")
            is_benign_c = (
                isinstance(cv_m, (str, int))
                and not isinstance(cv_m, bool)
                and str(cv_m).strip().upper() in _WEBULL_BENIGN_CODES
            )
            if not is_benign_c:
                return True
    return False


def _inspect_webull_http200_business_error(
    payload: Any,
    *,
    data_keys: Sequence[str],
    extra_secrets: Sequence[str] = (),
) -> Optional[Dict[str, Any]]:
    """Inspects an HTTP-200 Webull JSON response for business-error DTOs (`INVALID_TOKEN`,
    `TOO_MANY_REQUESTS`, IP whitelist, `SYSTEM_ERROR`, `{"success": false}`, etc.) while
    guaranteeing zero false positives on non-empty data lists or benign empty pages."""
    if isinstance(payload, list):
        if payload and all(isinstance(el, dict) and _is_webull_bare_error_only_dict(el) for el in payload):
            return _inspect_webull_http200_business_error(
                payload[0], data_keys=(), extra_secrets=extra_secrets
            )
        return None
    if not isinstance(payload, dict):
        return None

    inner_data = payload.get("data") if isinstance(payload.get("data"), dict) else None
    containers: List[Dict[str, Any]] = [payload]
    if inner_data is not None:
        containers.append(inner_data)
    first_bare_list_err: Optional[Dict[str, Any]] = None
    for cont in containers:
        for dk in data_keys:
            dv = cont.get(dk)
            if isinstance(dv, list) and dv:
                dict_els = [el for el in dv if isinstance(el, dict)]
                if any(not _is_webull_bare_error_only_dict(el) for el in dict_els):
                    return None
                if dict_els and first_bare_list_err is None:
                    first_bare_list_err = dict_els[0]

    explicit_fail = (payload.get("success") is False) or (
        inner_data is not None and inner_data.get("success") is False
    )

    has_distinct_err_code = False
    err_dicts: List[Dict[str, Any]] = [payload]
    for nk in ("error", "detail", "data"):
        nv = payload.get(nk)
        if isinstance(nv, dict):
            err_dicts.append(nv)
    for ed in err_dicts:
        for ek in _WEBULL_EXPLICIT_ERR_CODE_KEYS:
            ev = ed.get(ek)
            if isinstance(ev, dict):
                if _is_webull_bare_error_only_dict(ev):
                    has_distinct_err_code = True
                    break
                continue
            if isinstance(ev, (str, int)) and not isinstance(ev, bool):
                es = str(ev).strip().upper()
                if es and es not in _WEBULL_BENIGN_CODES:
                    has_distinct_err_code = True
                    break
        if has_distinct_err_code:
            break
    if not has_distinct_err_code:
        for nk in ("error", "detail"):
            nd = payload.get(nk)
            if isinstance(nd, dict):
                nc = nd.get("code")
                if isinstance(nc, (str, int)) and not isinstance(nc, bool):
                    ncs = str(nc).strip().upper()
                    if ncs and ncs not in _WEBULL_BENIGN_CODES:
                        has_distinct_err_code = True
                        break

    has_explicit_err_msg = False
    for mk in ("err_msg", "errorMsg", "error_description"):
        mv = payload.get(mk)
        if isinstance(mv, str):
            ms = mv.strip().upper()
            if ms and ms not in _WEBULL_BENIGN_CODES:
                has_explicit_err_msg = True
                break
    if not has_explicit_err_msg:
        for nk in ("error", "detail"):
            nd = payload.get(nk)
            if isinstance(nd, dict):
                for mk in ("err_msg", "errorMsg", "error_description", "message", "msg", "detail"):
                    mv = nd.get(mk)
                    if isinstance(mv, str):
                        ms = mv.strip().upper()
                        if ms and ms not in _WEBULL_BENIGN_CODES:
                            has_explicit_err_msg = True
                            break
            if has_explicit_err_msg:
                break

    top_raw_c = payload.get("code")
    data_raw_c = inner_data.get("code") if inner_data is not None else None
    raw_benign_c = top_raw_c if top_raw_c is not None else data_raw_c
    inner_code_conflict = (
        data_raw_c is not None
        and isinstance(data_raw_c, (int, str))
        and not isinstance(data_raw_c, bool)
        and str(data_raw_c).strip().upper() not in ("", *_WEBULL_BENIGN_CODES)
    )
    if (
        not explicit_fail
        and not has_distinct_err_code
        and not has_explicit_err_msg
        and not inner_code_conflict
        and isinstance(raw_benign_c, (int, str))
        and not isinstance(raw_benign_c, bool)
        and str(raw_benign_c).strip().upper() in _WEBULL_BENIGN_CODES
    ):
        if first_bare_list_err is not None:
            return _inspect_webull_http200_business_error(
                first_bare_list_err, data_keys=(), extra_secrets=extra_secrets
            )
        return None

    err_code, err_msg = _extract_webull_error_info(payload, extra_secrets)
    if err_code and err_code.strip().upper() in _WEBULL_BENIGN_CODES:
        err_code = ""

    # Guard `data.type` false positives (Council M1): e.g. `{"data": {"type": "MARGIN", "orders": []}}`
    top_c_benign = (
        top_raw_c is None
        or (
            isinstance(top_raw_c, (int, str))
            and not isinstance(top_raw_c, bool)
            and str(top_raw_c).strip().upper() in ("", *_WEBULL_BENIGN_CODES)
        )
    )
    data_c_benign = (
        data_raw_c is None
        or (
            isinstance(data_raw_c, (int, str))
            and not isinstance(data_raw_c, bool)
            and str(data_raw_c).strip().upper() in ("", *_WEBULL_BENIGN_CODES)
        )
    )
    if (
        err_code
        and not has_distinct_err_code
        and top_c_benign
        and data_c_benign
        and err_msg.upper() in ("", "OK", "SUCCESS")
        and not explicit_fail
        and inner_data is not None
        and inner_data.get("type") is not None
    ):
        err_code = ""

    mirror_code = ""
    if not err_code:
        mirror_cands: List[Any] = [payload.get("code")]
        for nk in ("error", "detail", "data"):
            nd = payload.get(nk)
            if isinstance(nd, dict):
                mirror_cands.append(nd.get("code"))
        for raw_c in mirror_cands:
            if isinstance(raw_c, (int, str)) and not isinstance(raw_c, bool):
                cs = str(raw_c).strip()
                if cs in _WEBULL_HTTP_MIRROR_CODES:
                    mirror_code = cs
                    break

    eff_code = err_code or mirror_code
    code_up = eff_code.upper()
    msg_up = err_msg.upper()

    is_benign = (
        code_up in ("", *_WEBULL_BENIGN_CODES)
        and msg_up in ("", "OK", "SUCCESS")
        and not explicit_fail
    )
    if is_benign or (not eff_code and not err_msg and not explicit_fail):
        if first_bare_list_err is not None:
            return _inspect_webull_http200_business_error(
                first_bare_list_err, data_keys=(), extra_secrets=extra_secrets
            )
        return None

    if (
        code_up == "429"
        or any(
            t in code_up
            for t in ("TOO_MANY_REQUEST", "RATE_LIMIT", "QUOTA_EXCEED", "FREQUENCY_LIMIT", "THROTTL")
        )
        or any(t in msg_up for t in ("TOO MANY REQUEST", "RATE LIMIT", "EXCEEDED FREQUENCY"))
    ):
        return {
            "kind": "rate_limited",
            "virtual_status": 429,
            "err_code": err_code,
            "mirror_code": mirror_code,
            "err_msg": err_msg,
        }

    is_explicit_tok_or_sig = bool(
        "TOKEN" in code_up
        or "SIGNATURE" in code_up
        or "X-ACCESS-TOKEN" in msg_up
        or "ACCESS TOKEN" in msg_up
        or "SIGNATURE" in msg_up
        or "X-SIGNATURE" in msg_up
    )
    if (
        _is_webull_ip_whitelist_error(code_up, msg_up)
        or code_up == "403"
        or any(
            t in code_up
            for t in (
                "FORBIDDEN",
                "ACCESS_DENIED",
                "NO_PERMISSION",
                "PERMISSION_DENIED",
                "INSUFFICIENT_PERMISSION",
                "NO_AUTHORITY",
            )
        )
        or (
            not is_explicit_tok_or_sig
            and any(t in msg_up for t in ("ACCESS DENIED", "FORBIDDEN", "NO PERMISSION", "NOT AUTHORIZED"))
        )
    ):
        return {
            "kind": "auth_failed",
            "virtual_status": 403,
            "err_code": err_code,
            "mirror_code": mirror_code,
            "err_msg": err_msg,
        }

    if (
        "TOKEN" in code_up
        or (
            ("X-ACCESS-TOKEN" in msg_up or "ACCESS TOKEN" in msg_up)
            and "SIGNATURE" not in msg_up
            and "X-SIGNATURE" not in msg_up
        )
        or "SIGNATURE" in code_up
        or "SIGNATURE" in msg_up
        or "TIMESTAMP" in code_up
        or "CLOCK" in code_up
        or code_up
        in (
            "401",
            "UNAUTHORIZED",
            "UNAUTHENTICATED",
            "INVALID_APP_KEY",
            "AUTH_FAILED",
            "SIGN_IN_REQUIRED",
        )
    ):
        return {
            "kind": "auth_failed",
            "virtual_status": 401,
            "err_code": err_code,
            "mirror_code": mirror_code,
            "err_msg": err_msg,
        }

    return {
        "kind": "api_error",
        "virtual_status": 200,
        "err_code": err_code,
        "mirror_code": mirror_code,
        "err_msg": err_msg,
    }


def _is_webull_invalid_token_error(
    status: int,
    payload: Any,
    extra_secrets: Sequence[str] = (),
    *,
    allow_http200: bool = False,
) -> bool:
    """Matches Webull token rejections on HTTP 401 (always) and optionally on HTTP-200 business-error
    DTOs (`allow_http200=True`), keeping `_is_webull_invalid_token_401` strictly 401-only."""
    if status == 401:
        return _is_webull_invalid_token_401(401, payload, extra_secrets)
    if status == 200 and allow_http200:
        biz = _inspect_webull_http200_business_error(
            payload,
            data_keys=_WEBULL_ALL_DATA_LIST_KEYS,
            extra_secrets=extra_secrets,
        )
        if biz is None:
            return False
        c_up = str(biz.get("err_code") or "").upper()
        m_up = str(biz.get("err_msg") or "").upper()
        return bool(
            ("TOKEN" in c_up)
            or (
                m_up
                and ("X-ACCESS-TOKEN" in m_up or "ACCESS TOKEN" in m_up)
                and "SIGNATURE" not in m_up
                and "X-SIGNATURE" not in m_up
            )
        )
    return False


_WEBULL_SYMBOL_WIRE_MEMO_LOCK = threading.Lock()
_WEBULL_SYMBOL_WIRE_MEMO: "collections.OrderedDict[str, Tuple[str, str]]" = collections.OrderedDict()
_WEBULL_SYMBOL_WIRE_MEMO_CAP = 512

_WEBULL_MD_PERM_CODE_TERMS: Tuple[str, ...] = (
    "NO_QUOTE_PERMISSION",
    "SUBSCRIPTION_REQUIRED",
    "NOT_SUBSCRIBED",
    "INSUFFICIENT_PERMISSION",
    "ACCESS_DENIED",
    "FORBIDDEN",
    "UNAUTHORIZED",
    "NO_PERMISSION",
    "PERMISSION_DENIED",
    "UNENTITLED",
    "UNAUTHORIZED_QUOTE",
    "NO_AUTHORITY",
    "QUOTE_PERMISSION",
    "MARKET_DATA_PERMISSION",
    "PLAN_REQUIRED",
)
_WEBULL_MD_QUOTE_SPECIFIC_PERM_CODES: Tuple[str, ...] = (
    "NO_QUOTE_PERMISSION",
    "SUBSCRIPTION_REQUIRED",
    "NOT_SUBSCRIBED",
    "INSUFFICIENT_PERMISSION",
    "NO_PERMISSION",
    "PERMISSION_DENIED",
    "UNENTITLED",
    "UNAUTHORIZED_QUOTE",
    "NO_AUTHORITY",
    "QUOTE_PERMISSION",
    "MARKET_DATA_PERMISSION",
    "PLAN_REQUIRED",
)
_WEBULL_MD_PERM_MSG_TERMS: Tuple[str, ...] = (
    "PERMISSION",
    "SUBSCRIPTION",
    "SUBSCRIBE",
    "QUOTE PLAN",
    "MARKET DATA PLAN",
    "AUTHORITY",
    "ENTITLEMENT",
    "UNENTITLED",
    "NOT SUBSCRIBED",
    "ACCESS DENIED",
    "FORBIDDEN",
)
_WEBULL_MD_MISS_ENTITY_RE = re.compile(
    r"(?<![A-Z0-9])(?:SYMBOLS?|INSTRUMENT|TICKER|CATEGORY|SECURITY|STOCK|ETF)(?![A-Z0-9])"
)
_WEBULL_MD_NON_MISS_CODE_TERMS: Tuple[str, ...] = (
    "PATH_NOT_FOUND",
    "ROUTE_NOT_FOUND",
    "ENDPOINT_NOT_FOUND",
    "METHOD_NOT_ALLOWED",
)
_WEBULL_MD_NON_MISS_PARAM_RE = re.compile(
    r"(?<![A-Z0-9])(?:COUNT|TIMESPAN|END_TIME|START_TIME|TRADING_SESSIONS|REAL_TIME_REQUIRED)(?![A-Z0-9])"
)
_WEBULL_MD_PATH_FRAGMENT_RE = re.compile(r"/[A-Za-z0-9._~:/-]+")
_WEBULL_MD_MISS_ACTION_TERMS: Tuple[str, ...] = (
    "NOT_FOUND",
    "NOT FOUND",
    "INVALID",
    "MISMATCH",
    "NOT_EXIST",
    "NOT EXIST",
    "DOES NOT EXIST",
    "UNKNOWN",
    "UNSUPPORTED",
    "UNRECOGNIZED",
)
_WEBULL_MD_MISS_EXACT_CODES: frozenset[str] = frozenset({
    "SYMBOL_NOT_FOUND",
    "INSTRUMENT_NOT_FOUND",
    "INVALID_SYMBOL",
    "INVALID_CATEGORY",
    "CATEGORY_MISMATCH",
    "UNKNOWN_SYMBOL",
    "TICKER_NOT_FOUND",
    "SECURITY_NOT_FOUND",
})


def _normalize_webull_match_sym(s: str) -> str:
    """Normalizes a symbol for Webull batch-wrapper matching (`BRK-B` == `BRK.B` == `BRKB`)."""
    return re.sub(r"[./\-\s]+", "", str(s or "").upper())


_WEBULL_BAR_PRICE_KEYS: Tuple[str, ...] = ("open", "close")
_WEBULL_BAR_TIME_KEYS: Tuple[str, ...] = ("time", "timestamp", "bar_time", "timestring")
_WEBULL_WRAPPER_ID_KEYS: Tuple[str, ...] = ("symbol", "ticker", "instrument_id")
_WEBULL_WRAPPER_INNER_LIST_KEYS: Tuple[str, ...] = ("bars", "result", "data", "items", "list")
_WEBULL_WRAPPER_BENIGN_META_KEYS: frozenset[str] = frozenset({
    "symbol", "ticker", "instrument_id", "code", "msg", "message", "status", "category", "timespan",
})
_WEBULL_RESERVED_CONTAINER_KEYS: frozenset[str] = frozenset({
    "result", "data", "bars", "items", "list", "records", "candles", "rows", "klines",
})
_WEBULL_SYMBOL_MAP_KEY_RE = re.compile(r"^[A-Za-z0-9./-]{1,16}$")


def _webull_bars_have_valid_item_shape(bars: List[Any]) -> bool:
    """Returns True iff at least one item in a non-empty bar array is a dict containing both
    a price key (`open`/`close`) and a time key (`time`/`timestamp`/`bar_time`/`timestring`)."""
    return any(
        isinstance(d, dict)
        and any(k in d for k in _WEBULL_BAR_PRICE_KEYS)
        and any(k in d for k in _WEBULL_BAR_TIME_KEYS)
        for d in bars
    )


def _inspect_webull_bars_list(
    cand_l: List[Any],
    wire_sym: str,
    extra_secrets: Sequence[str] = (),
) -> Tuple[Optional[List[Any]], str, Any, str]:
    """Inspects a JSON list container from Webull market-data responses, distinguishing
    per-symbol batch wrappers (`batch_list`), flat bar arrays (`flat_list`), empty arrays
    (`empty_list`), symbol mismatches (`symbol_mismatch`), per-symbol business errors
    (`business_error`), and unrecognized payloads (`list_unknown`)."""
    if not cand_l:
        return [], "ok", None, "empty_list"
    dict_items = [x for x in cand_l if isinstance(x, dict)]
    if not dict_items:
        return None, "unrecognized", None, "list_unknown"

    has_any_bar_price = any(any(k in d for k in _WEBULL_BAR_PRICE_KEYS) for d in dict_items)
    has_any_wrapper = any(
        (not any(k in d for k in _WEBULL_BAR_PRICE_KEYS))
        and (
            any(k in d for k in _WEBULL_WRAPPER_ID_KEYS)
            or any(k in d for k in _WEBULL_WRAPPER_INNER_LIST_KEYS)
        )
        for d in dict_items
    )

    if has_any_wrapper and not has_any_bar_price:
        target_norm = _normalize_webull_match_sym(wire_sym)
        matched_bars: List[Any] = []
        matched_any = False
        saw_other_symbol = False
        saw_unrecognized_wrapper = False

        for entry in dict_items:
            entry_sym_raw = entry.get("symbol")
            if entry_sym_raw is None or not str(entry_sym_raw).strip():
                entry_sym_raw = entry.get("ticker")
            if entry_sym_raw is not None and str(entry_sym_raw).strip():
                if _normalize_webull_match_sym(str(entry_sym_raw)) != target_norm:
                    saw_other_symbol = True
                    continue
            elif len(dict_items) != 1:
                continue

            matched_any = True
            inner_list_found = False
            entry_bars: List[Any] = []
            for ik in _WEBULL_WRAPPER_INNER_LIST_KEYS:
                iv = entry.get(ik)
                if isinstance(iv, list):
                    entry_bars.extend(iv)
                    inner_list_found = True
                    break
            if not inner_list_found:
                for ik in _WEBULL_WRAPPER_INNER_LIST_KEYS:
                    if ik in entry and entry.get(ik) is None:
                        inner_list_found = True
                        break
            if entry_bars:
                if not _webull_bars_have_valid_item_shape(entry_bars):
                    return None, "unrecognized", None, "list_unknown"
                matched_bars.extend(entry_bars)
            else:
                # Always inspect per-item error DTOs even when `"bars": []` or `"bars": None` is present!
                ec, em = _extract_webull_error_info(entry, extra_secrets)
                is_benign_e = (
                    ec.upper() in ("", "0", "200", "OK", "SUCCESS")
                    and em.upper() in ("", "OK", "SUCCESS")
                )
                if (ec or em) and not is_benign_e:
                    return None, "business_error", entry, "business_error"
                if not inner_list_found and not set(entry.keys()).issubset(_WEBULL_WRAPPER_BENIGN_META_KEYS):
                    saw_unrecognized_wrapper = True

        if matched_any:
            if saw_unrecognized_wrapper and not matched_bars:
                return None, "unrecognized", None, "list_unknown"
            return matched_bars, "ok", None, "batch_list"
        if saw_other_symbol:
            return [], "ok", None, "symbol_mismatch"
        return None, "unrecognized", None, "list_unknown"

    if _webull_bars_have_valid_item_shape(dict_items):
        return cand_l, "ok", None, "flat_list"

    return None, "unrecognized", None, "list_unknown"


def _extract_webull_bars_from_payload(
    payload: Any,
    wire_sym: str,
    extra_secrets: Sequence[str] = (),
) -> Tuple[Optional[List[Any]], str, Any, str]:
    """Deterministically unwraps HTTP 200 Webull batch/flat candlestick payloads into
    `(raw_bars, kind, err_obj, shape_code)` where `kind` is one of `('ok', 'business_error',
    'unrecognized')` and `shape_code` is strictly closed enum:
      `batch_list`, `flat_list`, `symbol_map`, `empty_list`, `benign_null`, `business_error`,
      `dict_unknown`, `list_unknown`, `symbol_mismatch`, `empty`, `scalar_unknown`."""
    if payload is None:
        return [], "ok", None, "empty"
    if isinstance(payload, list):
        return _inspect_webull_bars_list(payload, wire_sym, extra_secrets)
    if isinstance(payload, dict):
        top_ec, top_em = _extract_webull_error_info(payload, extra_secrets)
        top_benign = (
            top_ec.upper() in ("", "0", "200", "OK", "SUCCESS")
            and top_em.upper() in ("", "OK", "SUCCESS")
        )
        top_has_err = bool((top_ec or top_em) and not top_benign)
        for cont_k in ("result", "data", "bars", "items"):
            cand = payload.get(cont_k)
            if isinstance(cand, list):
                bars_l, kind_l, err_l, shape_l = _inspect_webull_bars_list(cand, wire_sym, extra_secrets)
                if kind_l == "ok" and not bars_l and top_has_err:
                    return None, "business_error", payload, "business_error"
                return bars_l, kind_l, err_l, shape_l
            if isinstance(cand, dict):
                if not cand:
                    if top_has_err:
                        return None, "business_error", payload, "business_error"
                    return [], "ok", None, "symbol_map"
                target_norm = _normalize_webull_match_sym(wire_sym)
                matched_val = None
                matched_key = False
                for mk, mv in cand.items():
                    if _normalize_webull_match_sym(str(mk)) == target_norm:
                        matched_key = True
                        matched_val = mv
                        break
                if matched_key:
                    if isinstance(matched_val, list):
                        if not matched_val:
                            if top_has_err:
                                return None, "business_error", payload, "business_error"
                            return [], "ok", None, "symbol_map"
                        if not _webull_bars_have_valid_item_shape(matched_val):
                            return None, "unrecognized", None, "dict_unknown"
                        return matched_val, "ok", None, "symbol_map"
                    if matched_val is None:
                        if top_has_err:
                            return None, "business_error", payload, "business_error"
                        return [], "ok", None, "symbol_map"
                    return None, "unrecognized", None, "dict_unknown"
                # Unwrap 2-level nested list container (e.g. `{"data": {"result": [...]}}`) before symbol_mismatch
                for nested_k in ("result", "bars", "items", "list", "data"):
                    nested_v = cand.get(nested_k)
                    if isinstance(nested_v, list):
                        bars_n, kind_n, err_n, shape_n = _inspect_webull_bars_list(nested_v, wire_sym, extra_secrets)
                        if kind_n == "ok" and not bars_n and top_has_err:
                            return None, "business_error", payload, "business_error"
                        return bars_n, kind_n, err_n, shape_n
                if top_has_err:
                    return None, "business_error", payload, "business_error"
                if (
                    all((isinstance(v, list) or v is None) for v in cand.values())
                    and all(
                        isinstance(k, str)
                        and k.strip().lower() not in _WEBULL_RESERVED_CONTAINER_KEYS
                        and _WEBULL_SYMBOL_MAP_KEY_RE.fullmatch(k.strip()) is not None
                        for k in cand.keys()
                    )
                ):
                    return [], "ok", None, "symbol_mismatch"
                return None, "unrecognized", None, "dict_unknown"

        has_null_container = any((k in payload and payload.get(k) is None) for k in ("result", "data", "bars", "items"))
        if top_benign and has_null_container:
            return [], "ok", None, "benign_null"
        if top_has_err:
            return None, "business_error", payload, "business_error"
        return None, "unrecognized", None, "dict_unknown"

    return None, "unrecognized", None, "scalar_unknown"


def _get_webull_wire_memo(sym_key: str) -> Optional[Tuple[str, str]]:
    with _WEBULL_SYMBOL_WIRE_MEMO_LOCK:
        val = _WEBULL_SYMBOL_WIRE_MEMO.get(sym_key)
        if val is not None:
            _WEBULL_SYMBOL_WIRE_MEMO.move_to_end(sym_key)
        return val


def _set_webull_wire_memo(sym_key: str, wire_sym: str, category: str) -> None:
    with _WEBULL_SYMBOL_WIRE_MEMO_LOCK:
        _WEBULL_SYMBOL_WIRE_MEMO[sym_key] = (wire_sym, category)
        _WEBULL_SYMBOL_WIRE_MEMO.move_to_end(sym_key)
        while len(_WEBULL_SYMBOL_WIRE_MEMO) > _WEBULL_SYMBOL_WIRE_MEMO_CAP:
            _WEBULL_SYMBOL_WIRE_MEMO.popitem(last=False)


def _evict_webull_wire_memo(sym_key: str) -> None:
    with _WEBULL_SYMBOL_WIRE_MEMO_LOCK:
        _WEBULL_SYMBOL_WIRE_MEMO.pop(sym_key, None)


def _clear_webull_wire_memo() -> None:
    with _WEBULL_SYMBOL_WIRE_MEMO_LOCK:
        _WEBULL_SYMBOL_WIRE_MEMO.clear()


WEBULL_MD_SETUP_HINT = (
    "If no Webull charts load on any ticker, verify 'Market Data' is checked on your API key "
    "and free 'Nasdaq Basic Non-Display' is claimed in Webull Developer Console (live) -> "
    "Overview -> Advanced Quotes -> Market Data (OpenAPI quotes are separate from Desktop/Mobile app subscriptions)."
)

WEBULL_MD_RENEWAL_HINT = (
    "Your free 'Nasdaq Basic Non-Display' authorization may have reached Webull's 1-year expiration — "
    "re-claim it in Webull Developer Console (live) -> Overview -> Advanced Quotes -> Market Data "
    "(and confirm 'Market Data' is checked on your API key)."
)


def _classify_webull_md_failure(
    st_code: int,
    payload: Any,
    extra_secrets: Sequence[str] = (),
) -> Dict[str, Any]:
    """4-bucket precedence classifier for Webull market-data non-success responses:
      1. `token_401` / `ip_whitelist` -> latching (`token_401` or `entitlement`)
      2. `symbol_or_category_miss` -> non-latching (`reason='symbol_not_found'`), triggers category/alias fallback
      3. `entitlement` -> latching (`reason='webull_marketdata_unentitled'`)
      4. `unknown_non_latching` -> non-latching (`reason='webull_marketdata_error'`)."""
    err_c, err_m = _extract_webull_error_info(payload, extra_secrets)
    code_up = err_c.upper()
    msg_up = err_m.upper()

    # Bucket 1: token_401 or ip_whitelist
    if _is_webull_invalid_token_error(st_code, payload, extra_secrets, allow_http200=True):
        return {
            "bucket": "token_401",
            "reason": "webull_token_rejected",
            "latch_eligible": True,
            "latch_kind": "token_401",
            "err_code": err_c,
            "err_msg": err_m,
        }
    if _is_webull_ip_whitelist_error(code_up, msg_up):
        return {
            "bucket": "ip_whitelist",
            "reason": "webull_ip_rejected",
            "latch_eligible": True,
            "latch_kind": "entitlement",
            "err_code": err_c,
            "err_msg": err_m,
        }

    has_code_perm = any(t in code_up for t in _WEBULL_MD_PERM_CODE_TERMS)
    has_msg_perm = any(t in msg_up for t in _WEBULL_MD_PERM_MSG_TERMS)
    has_perm = has_code_perm or has_msg_perm

    # Strip URL `/path/...` fragments before checking miss terms so dead-route 404 echoes never look like a symbol miss
    msg_no_path = _WEBULL_MD_PATH_FRAGMENT_RE.sub(" ", msg_up)
    comb_for_miss = f"{code_up} {msg_no_path}"
    is_route_or_param_err = (
        any(t in code_up for t in _WEBULL_MD_NON_MISS_CODE_TERMS)
        or bool(_WEBULL_MD_NON_MISS_PARAM_RE.search(comb_for_miss))
    )
    has_miss = (
        not is_route_or_param_err
        and (
            code_up in _WEBULL_MD_MISS_EXACT_CODES
            or (
                bool(_WEBULL_MD_MISS_ENTITY_RE.search(comb_for_miss))
                and any(a in comb_for_miss for a in _WEBULL_MD_MISS_ACTION_TERMS)
            )
        )
    )

    # Bucket 2: strict symbol_or_category_miss (never fires on dead-route 404, generic 400 parameter error, 401, or 5xx)
    if not has_perm and st_code in (200, 400, 403, 404) and has_miss:
        return {
            "bucket": "symbol_or_category_miss",
            "reason": "symbol_not_found",
            "latch_eligible": False,
            "latch_kind": "",
            "err_code": err_c,
            "err_msg": err_m,
        }

    # Bucket 3: entitlement (HTTP 403 without Bucket 2, HTTP 200/400 with permission terms, or
    # HTTP 401 with explicit permission/subscription message or quote-specific code — keeping generic 401 bad-signature in Bucket 4)
    if (
        st_code == 403
        or (st_code in (200, 400) and has_perm)
        or (
            st_code == 401
            and (
                has_msg_perm
                or any(t in code_up for t in _WEBULL_MD_QUOTE_SPECIFIC_PERM_CODES)
            )
        )
    ):
        return {
            "bucket": "entitlement",
            "reason": "webull_marketdata_unentitled",
            "latch_eligible": True,
            "latch_kind": "entitlement",
            "err_code": err_c,
            "err_msg": err_m,
        }

    # Bucket 4: unknown_non_latching (non-token 401 signature/clock skew, dead-route 404, unclassified HTTP 200/400 error, or 5xx)
    return {
        "bucket": "unknown_non_latching",
        "reason": f"http_{st_code}" if st_code >= 500 else "webull_marketdata_error",
        "latch_eligible": False,
        "latch_kind": "",
        "err_code": err_c,
        "err_msg": err_m,
    }


def _build_webull_auth_diagnostics(
    *,
    http_code: int,
    payload: Any,
    transport_meta: Optional[Dict[str, Any]],
    standalone_mode: bool,
    app_key_masked: str,
    config_display: str,
    token_info: Optional[Dict[str, Any]],
    dual_config_diverged: bool,
    extra_secrets: Sequence[str] = (),
) -> Dict[str, Any]:
    """Builds a strictly allowlisted, secret-free diagnostic summary exclusively for local Tier-1
    `pnl_journal_diagnostics.jsonl` (stripped by `journal_server.py` before browser JSON serialization).
    Never copies raw `token`, `raw_bytes`, `alt_entries`, or raw OS paths from `token_info`."""
    err_code, err_msg = _extract_webull_error_info(payload, extra_secrets)
    t_meta = transport_meta if isinstance(transport_meta, dict) else {}
    tok_meta = token_info if isinstance(token_info, dict) else {}

    inferred_shape = "json_dict" if isinstance(payload, dict) else ("empty" if payload is None else "json_other")
    body_shape = str(t_meta.get("body_shape") or inferred_shape)[:32]
    uri_p = str(t_meta.get("uri_path") or "")
    safe_ep = uri_p if uri_p in _WEBULL_ALLOWED_PATHS else ""
    raw_skew = t_meta.get("clock_skew_sec")
    skew_val = int(raw_skew) if (isinstance(raw_skew, int) and not isinstance(raw_skew, bool)) else None
    tok_state = str(tok_meta.get("state") or "missing")[:24]
    tok_allowed = bool(tok_meta.get("allow_token", True))
    if "sent_access_token" in t_meta:
        sent_tok = bool(t_meta.get("sent_access_token"))
    else:
        sent_tok = bool(tok_state == "ok" and tok_allowed)

    return {
        "http_status": int(http_code),
        "webull_error_code": err_code,
        "webull_error_msg": err_msg,
        "body_shape": body_shape,
        "failed_endpoint": safe_ep,
        "api_version": str(t_meta.get("api_version") or "")[:8],
        "sent_access_token": sent_tok,
        "clock_skew_sec": skew_val,
        "mode": "standalone" if standalone_mode else "enforcer_readonly",
        "app_key_masked": str(app_key_masked or "")[:16],
        "config_display": str(config_display or "")[:120],
        "token_state": tok_state,
        "token_sdk_status": str(tok_meta.get("sdk_status") or "").upper()[:24],
        "token_display": str(tok_meta.get("display") or "~/conf/token.txt")[:120],
        "token_allowed": tok_allowed,
        "token_retried": bool(tok_meta.get("retried", False)),
        "dual_config_diverged": bool(dual_config_diverged),
    }


def _format_webull_auth_error(
    http_code: int,
    payload: Any,
    *,
    standalone_mode: bool,
    token_info: Optional[Dict[str, Any]],
    extra_secrets: Sequence[str] = (),
    transport_meta: Optional[Dict[str, Any]] = None,
    app_key_masked: str = "",
    config_display: str = "",
    app_version: str = "",
    divergence_hint: str = "",
) -> str:
    """Formats a clear, non-misleading, secret-safe Webull HTTP 401/403 status message."""
    err_code, err_msg = _extract_webull_error_info(payload, extra_secrets)
    where_hint = "Settings > Webull Sync" if standalone_mode else "PnL Enforcer"
    tok_meta = token_info or {}
    tok_disp = str(tok_meta.get("display") or "~/conf/token.txt")
    tok_state = str(tok_meta.get("state") or "missing")
    tok_sdk_status = str(tok_meta.get("sdk_status") or "").upper()
    tok_allowed = bool(tok_meta.get("allow_token", True))
    code_up = err_code.upper()
    msg_up = err_msg.upper()
    code_sfx = f" {err_code}" if err_code else ""
    code_lbl = f"HTTP {http_code}{code_sfx}"

    t_meta = transport_meta if isinstance(transport_meta, dict) else {}
    raw_skew = t_meta.get("clock_skew_sec")
    skew_sec: Optional[int] = int(raw_skew) if (isinstance(raw_skew, int) and not isinstance(raw_skew, bool)) else None
    large_clock_skew = skew_sec is not None and abs(skew_sec) >= _WEBULL_CLOCK_SKEW_LEAD_SEC
    clock_looks_synced = skew_sec is not None and abs(skew_sec) < _WEBULL_CLOCK_SYNCED_MAX_SEC

    ctx_parts: List[str] = []
    if app_key_masked:
        ctx_parts.append(f"key {app_key_masked}")
    if config_display:
        ctx_parts.append(f"source {config_display}")
    if app_key_masked or config_display or app_version:
        if not tok_allowed:
            ctx_parts.append("2FA token: skipped")
        elif tok_state == "ok":
            st_sfx = f" ({tok_sdk_status})" if tok_sdk_status else ""
            ctx_parts.append(f"2FA token: cached{st_sfx}")
        else:
            ctx_parts.append(f"2FA token: {tok_state}")
    if app_version:
        clean_ver = str(app_version).strip().lstrip("vV")
        if clean_ver:
            ctx_parts.append(f"v{clean_ver}")

    def _finalize(base_msg: str, *, led_with_clock: bool = False) -> str:
        out = base_msg
        if large_clock_skew and not led_with_clock and skew_sec is not None:
            out += f" Note: Local Windows clock is {_format_clock_skew_phrase(skew_sec)} — sync your system clock."
        if divergence_hint:
            out += f" Note: {divergence_hint}"
        if ctx_parts:
            out += f" [{' | '.join(ctx_parts)}]"
        return out

    if ("TOKEN" in code_up) or _is_webull_invalid_token_401(http_code, payload, extra_secrets):
        searched_lbls = [
            str(c[1])
            for c in (tok_meta.get("candidates") or [])
            if isinstance(c, (list, tuple)) and len(c) >= 2 and c[1]
        ]
        where_searched = " or ".join(searched_lbls) if len(searched_lbls) > 1 else tok_disp
        env_hint = " (or WEBULL_OPENAPI_TOKEN_DIR/token.txt)" if "WEBULL_OPENAPI_TOKEN_DIR" not in where_searched else ""
        if not standalone_mode:
            if tok_state == "ok":
                if tok_sdk_status == "PENDING":
                    return _finalize(
                        f"Webull 2FA token in {tok_disp} is still PENDING approval ({code_lbl}). "
                        "Approve the 2FA prompt in the Webull app and reopen PnL Enforcer, or use Import CSV."
                    )
                if tok_sdk_status in ("EXPIRED", "INVALID"):
                    return _finalize(
                        f"Webull cached 2FA token in {tok_disp} is marked {tok_sdk_status} ({code_lbl}). "
                        "Open PnL Enforcer to re-authenticate, or use Import CSV."
                    )
                return _finalize(
                    f"Webull rejected the cached 2FA access token in {tok_disp} ({code_lbl}). "
                    "Open PnL Enforcer to refresh it, or use Import CSV."
                )
            if tok_state == "bad_format":
                return _finalize(
                    f"Webull requires a 2FA access token ({code_lbl}), and {tok_disp} could not be parsed. "
                    "Open PnL Enforcer to refresh it, or use Import CSV."
                )
            if tok_state == "unreadable":
                return _finalize(
                    f"Webull requires a 2FA access token ({code_lbl}), and {tok_disp} was unreadable. "
                    "Open PnL Enforcer to refresh it, or use Import CSV."
                )
            return _finalize(
                f"Webull requires a 2FA access token ({code_lbl}), and none was found in {where_searched}{env_hint}. "
                "Open PnL Enforcer once to refresh it, or use Import CSV."
            )
        if tok_state == "ok":
            if tok_sdk_status == "PENDING":
                return _finalize(
                    f"Webull 2FA token in {tok_disp} is still PENDING approval ({code_lbl}). "
                    "Approve the 2FA prompt in the Webull app via PnL Enforcer or the Webull OpenAPI SDK, or use Import CSV / Folder right away (no API token needed)."
                )
            if tok_sdk_status in ("EXPIRED", "INVALID"):
                return _finalize(
                    f"Webull cached 2FA token in {tok_disp} is marked {tok_sdk_status} ({code_lbl}). "
                    "Re-authenticate via PnL Enforcer or the Webull OpenAPI SDK if you use them, or use Import CSV / Folder right away (no API token needed)."
                )
            return _finalize(
                f"Webull rejected the cached 2FA access token in {tok_disp} ({code_lbl}). "
                "Refresh it via PnL Enforcer or the Webull OpenAPI SDK if you use them, or use Import CSV / Folder right away (no API token needed)."
            )
        if tok_state == "bad_format":
            return _finalize(
                f"Webull requires a 2FA access token ({code_lbl}), and {tok_disp} could not be parsed. "
                "Refresh it via PnL Enforcer or the Webull OpenAPI SDK if you use them, or use Import CSV / Folder right away (no API token needed)."
            )
        if tok_state == "unreadable":
            return _finalize(
                f"Webull requires a 2FA access token ({code_lbl}), and {tok_disp} was unreadable. "
                "Refresh it via PnL Enforcer or the Webull OpenAPI SDK if you use them, or use Import CSV / Folder right away (no API token needed)."
            )
        return _finalize(
            f"Webull requires a 2FA access token ({code_lbl}) not yet cached in {where_searched}{env_hint}. "
            "Refresh it via PnL Enforcer or the Webull OpenAPI SDK if you use them, or use Import CSV / Folder right away (no API token needed)."
        )

    if "TIMESTAMP" in code_up or "CLOCK" in code_up:
        skew_detail = (
            f" (local clock is {_format_clock_skew_phrase(skew_sec)})"
            if (skew_sec is not None and abs(skew_sec) >= 30)
            else ""
        )
        return _finalize(
            f"Webull rejected request timestamp ({code_lbl}){skew_detail}. "
            "Sync your Windows system clock and retry.",
            led_with_clock=True,
        )

    if _is_webull_ip_whitelist_error(code_up, msg_up):
        detail = f" ({err_code}: {err_msg})" if (err_code and err_msg) else (f" ({err_msg})" if err_msg else (f" ({err_code})" if err_code else ""))
        return _finalize(
            f"Webull rejected your current public IP address (HTTP {http_code}){detail}. "
            "Check the IP Whitelist setting on your API key in the Webull Developer Portal."
        )

    if "SIGNATURE" in code_up or "X-SIGNATURE" in msg_up or "SIGNATURE" in msg_up:
        if large_clock_skew and skew_sec is not None:
            return _finalize(
                f"Webull rejected OpenAPI signature ({code_lbl}) — your Windows system clock is "
                f"{_format_clock_skew_phrase(skew_sec)}. Sync your Windows system clock and retry.",
                led_with_clock=True,
            )
        clock_clause = "" if clock_looks_synced else " and check system clock sync"
        return _finalize(
            f"Webull rejected OpenAPI signature ({code_lbl}). "
            f"Verify Webull App Key & App Secret in {where_hint}{clock_clause}."
        )

    if not err_code:
        if err_msg:
            if large_clock_skew and skew_sec is not None:
                return _finalize(
                    f"Webull rejected OpenAPI request (HTTP {http_code}: {err_msg}) — your Windows system clock is "
                    f"{_format_clock_skew_phrase(skew_sec)}. Sync your Windows system clock and verify credentials in {where_hint}.",
                    led_with_clock=True,
                )
            return _finalize(
                f"Webull rejected OpenAPI request (HTTP {http_code}: {err_msg}). "
                f"Verify your Webull credentials in {where_hint}."
            )
        body_shape = str(t_meta.get("body_shape") or "empty")
        shape_lbl = "non-JSON response" if body_shape == "non_json" else "no error code"
        if large_clock_skew and skew_sec is not None:
            return _finalize(
                f"Webull returned HTTP {http_code} ({shape_lbl}) and your Windows system clock is "
                f"{_format_clock_skew_phrase(skew_sec)}. Sync your Windows system clock and retry.",
                led_with_clock=True,
            )
        clock_hint = "" if clock_looks_synced else ", or Windows system clock drift"
        return _finalize(
            f"Webull rejected OpenAPI authentication (HTTP {http_code}, {shape_lbl}). "
            f"Check Webull App Key & App Secret in {where_hint}, 2FA token cache ({tok_disp}), "
            f"Webull Developer Portal IP Whitelist{clock_hint}."
        )

    detail = f" ({err_code}: {err_msg})" if err_msg else f" ({err_code})"
    return _finalize(
        f"Webull rejected OpenAPI request (HTTP {http_code}){detail}. Verify your Webull credentials in {where_hint}."
    )


def build_webull_signed_headers(
    uri_path: str,
    query_params: Optional[Dict[str, Any]],
    app_key: str,
    app_secret: str,
    api_version: Optional[str] = "v2",
    timestamp_iso: Optional[str] = None,
    nonce: Optional[str] = None,
    *,
    access_token: Optional[str] = None,
    body_bytes: Optional[bytes] = None,
) -> Dict[str, str]:
    """Computes byte-for-byte identical GET/POST HMAC-SHA256 headers matching Webull OpenAPI SDK 3.0.4:
      - Signs strictly the 6 lowercase signature headers (`host`, `x-app-key`,
        `x-signature-algorithm`, `x-signature-nonce`, `x-signature-version`, `x-timestamp`)
        merged with sorted `query_params`.
      - When `body_bytes is not None` (read-only POST queries), appends `&<UPPER_SHA256_HEX>` of
        the exact serialized UTF-8 request body bytes to `raw_sign_str` before URL-quoting.
      - URL-quotes `<uri_path>&<sorted_k=v>[&<BODY_SHA256_UPPER>]` with `safe=''` and signs with
        `HMAC-SHA256(app_secret + '&')`.
      - Attaches `x-version` (`v2`/`v3`) and optional `x-access-token` strictly as unsigned HTTP
        headers (`Content-Type` and `Content-Length` remain unsigned and attached by transport)."""
    ts_val = timestamp_iso or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    nonce_val = nonce or str(uuid.uuid4())

    sign_params: Dict[str, str] = {
        "host": WEBULL_API_HOST,
        "x-app-key": app_key,
        "x-signature-algorithm": "HMAC-SHA256",
        "x-signature-nonce": nonce_val,
        "x-signature-version": "1.0",
        "x-timestamp": ts_val,
    }
    if query_params:
        for k, v in query_params.items():
            if v is None:
                continue
            k_s = str(k)
            v_s = str(v)
            if k_s in sign_params:
                sign_params[k_s] = f"{sign_params[k_s]}&{v_s}"
            else:
                sign_params[k_s] = v_s

    sorted_kv = [f"{k}={v}" for k, v in sorted(sign_params.items(), key=lambda kv: kv[0])]
    raw_sign_str = f"{uri_path}&" + "&".join(sorted_kv) if uri_path else "&".join(sorted_kv)
    if body_bytes is not None:
        body_hash = hashlib.sha256(body_bytes).hexdigest().upper()
        raw_sign_str = f"{raw_sign_str}&{body_hash}"
    string_to_sign = urllib.parse.quote(raw_sign_str, safe="")
    secret_bytes = (app_secret + "&").encode("utf-8")
    digest = hmac.new(secret_bytes, string_to_sign.encode("utf-8"), hashlib.sha256).digest()
    signature = base64.b64encode(digest).decode("ascii").strip()

    headers: Dict[str, str] = {
        "x-app-key": app_key,
        "x-timestamp": ts_val,
        "x-signature-version": "1.0",
        "x-signature-algorithm": "HMAC-SHA256",
        "x-signature-nonce": nonce_val,
        "x-signature": signature,
        "Accept": "application/json",
        "User-Agent": "PnLJournal/2.1",
    }
    if api_version:
        headers["x-version"] = api_version
    tok_clean = _validate_webull_access_token(access_token)
    if tok_clean:
        headers["x-access-token"] = tok_clean
    return headers


def _decode_http_body_bounded(
    raw_bytes: bytes,
    content_encoding: str,
    max_bytes: int,
    *,
    raise_on_overflow: bool,
) -> bytes:
    """Decodes optional gzip/deflate HTTP bodies with strict output capping so gzipped
    200/401 JSON payloads still parse while gzip bombs are rejected safely."""
    if not raw_bytes:
        return b""
    if len(raw_bytes) > max_bytes:
        if raise_on_overflow:
            raise ValueError("Webull API response exceeded 10 MB safety limit.")
        raw_bytes = raw_bytes[:max_bytes]
    enc = str(content_encoding or "").strip().lower()
    if "gzip" in enc or "deflate" in enc:
        wbits = (16 + zlib.MAX_WBITS) if "gzip" in enc else zlib.MAX_WBITS
        dobj = zlib.decompressobj(wbits)
        out = dobj.decompress(raw_bytes, max_bytes + 1)
        if len(out) <= max_bytes and not dobj.unconsumed_tail:
            out += dobj.flush(max_bytes + 1 - len(out))
        if len(out) > max_bytes or dobj.unconsumed_tail:
            if raise_on_overflow:
                raise ValueError("Webull API response exceeded 10 MB safety limit.")
            return out[:max_bytes]
        return out
    return raw_bytes


def _format_transport_exc(exc: Exception, extra_secrets: Sequence[str] = ()) -> str:
    """Formats a transport exception cleanly even when `str(exc)` is empty (e.g. `TimeoutError()`)."""
    msg = str(exc).strip()
    raw = f"{type(exc).__name__}: {msg}" if msg else type(exc).__name__
    return _redact_sensitive(raw, extra_secrets)


class WebullSyncAdapter(BrokerSyncAdapter):
    broker_name = "WEBULL"
    MAX_TOTAL_PAGES_IDLE = 120
    MAX_TOTAL_PAGES_ENFORCER = 30
    WINDOW_DAYS = 7
    OLDER_WINDOW_DAYS = 6
    SINGLE_WINDOW_MAX_DAYS = 8
    W0_OMITTED_FLOOR_DAYS = 14
    FRONTIER_TTL_SEC = 14 * 86400
    ROLLING_QUOTA_MAX_REQS = 9
    ROLLING_QUOTA_WINDOW_SEC = 31.0
    IDLE_PAGE_RAMP_SEC = (1.55, 1.55, 1.95, 2.40, 2.85)
    POST_429_PACE_FLOOR_SEC = 3.45
    MAX_PAGE_429_RETRIES_IDLE = 3
    IDLE_429_BACKOFF_SCHEDULE_SEC = (12.0, 32.0, 62.0)
    MAX_RETRY_AFTER_IDLE_SEC = 65.0
    MAX_COOLDOWN_SLEEP_TOTAL_SEC = 150.0
    MAX_SYNC_WALL_SEC_IDLE = 360.0
    FEE_ATTEMPT_TTL_SEC = 86400
    FEE_ATTEMPT_SETTLED_TTL_SEC = 60 * 86400
    FRONTIER_MAX_ENTRIES = 80

    def __init__(
        self,
        config_path: Optional[str] = None,
        http_get_fn: Optional[Callable[[str, Dict[str, Any], Dict[str, str]], Tuple[int, Any]]] = None,
        enforcer_running_fn: Optional[Callable[[], bool]] = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
        *,
        http_post_fn: Optional[Callable[[str, Dict[str, Any], Dict[str, str]], Tuple[int, Any]]] = None,
        standalone_mode: bool = False,
        webull_token_path: Optional[str] = None,
        enforcer_config_path: Optional[str] = None,
        http_conn_factory: Optional[Callable[[str, int, float, ssl.SSLContext], http.client.HTTPConnection]] = None,
        app_version: str = "",
    ):
        self.standalone_mode = bool(standalone_mode)
        default_cfg = resolve_journal_config_path() if self.standalone_mode else resolve_enforcer_config_path()
        self.config_path = os.path.abspath(config_path or default_cfg)
        self._http_get_fn = http_get_fn
        self._http_post_fn = http_post_fn
        self._http_conn_factory = http_conn_factory
        self._enforcer_running_fn = enforcer_running_fn or is_pnl_enforcer_running
        self._sleep_fn = sleep_fn or time.sleep
        self._webull_token_path = os.path.abspath(webull_token_path) if webull_token_path else None
        self._enforcer_config_path = os.path.abspath(enforcer_config_path) if enforcer_config_path else None
        self._app_version = str(app_version or "").strip()
        self.last_auth_diagnostics: Optional[Dict[str, Any]] = None
        self._diag_meta_lock = threading.Lock()
        self._last_diag_meta: Dict[str, Any] = {}

    def _has_mock_transport(self) -> bool:
        return self._http_get_fn is not None or self._http_post_fn is not None

    def _is_enforcer_open(self) -> bool:
        try:
            return bool(self._enforcer_running_fn())
        except Exception:
            return False

    def _config_display_label(self) -> str:
        return format_home_relative_display_path(self.config_path) or "custom config path"

    def _load_readonly_credentials(self) -> Dict[str, Any]:
        """Reads `brokers.WEBULL` (`app_key`, `app_secret`, `selected_account_id`, `cached_accounts`)
        strictly read-only from `self.config_path`. Never writes to any file."""
        enforcer_open = self._is_enforcer_open()
        cfg_disp = self._config_display_label()
        if not os.path.isfile(self.config_path):
            msg = (
                "Webull sync is not configured. Open Settings > Webull Sync or use Import CSV / Folder."
                if self.standalone_mode
                else f"Enforcer config ({cfg_disp}) not found. Configure Webull in PnL Enforcer or import Webull CSVs."
            )
            return {
                "ready": False,
                "status": "not_configured" if self.standalone_mode else "missing_config",
                "enforcer_running": enforcer_open,
                "config_display": cfg_disp,
                "message": msg,
            }

        try:
            cfg_doc = _read_json_one_shot(self.config_path)
        except Exception as exc:
            cfg_lbl = "standalone config" if self.standalone_mode else cfg_disp
            return {
                "ready": False,
                "status": "config_unreadable",
                "enforcer_running": enforcer_open,
                "config_display": cfg_disp,
                "message": f"Could not read {cfg_lbl} ({_redact_sensitive(str(exc))}).",
            }

        wb_cfg = ((cfg_doc.get("brokers") or {}).get("WEBULL") or {})
        if not isinstance(wb_cfg, dict):
            wb_cfg = {}

        raw_ak = wb_cfg.get("app_key")
        raw_as = wb_cfg.get("app_secret")
        ak_bad_type = raw_ak is not None and not isinstance(raw_ak, str)
        as_bad_type = raw_as is not None and not isinstance(raw_as, str)
        app_key = sanitize_webull_credential(raw_ak)
        app_secret = sanitize_webull_credential(raw_as)
        if not ak_bad_type and not as_bad_type and (not app_key or not app_secret):
            msg = (
                "Webull sync is not configured. Open Settings > Webull Sync or use Import CSV / Folder."
                if self.standalone_mode
                else f"Webull OpenAPI keys are not configured in {cfg_disp}. Import Webull CSVs or configure keys in PnL Enforcer."
            )
            return {
                "ready": False,
                "status": "not_configured",
                "enforcer_running": enforcer_open,
                "config_display": cfg_disp,
                "message": msg,
            }

        key_ok = (not ak_bad_type) and is_valid_webull_credential(app_key)
        sec_ok = (not as_bad_type) and is_valid_webull_credential(app_secret)
        if not key_ok or not sec_ok:
            bad_lbl = (
                "App Key and App Secret"
                if (not key_ok and not sec_ok)
                else ("App Key" if not key_ok else "App Secret")
            )
            where_lbl = "Settings > Webull Sync" if self.standalone_mode else cfg_disp
            return {
                "ready": False,
                "status": "invalid_credentials_format",
                "enforcer_running": enforcer_open,
                "config_display": cfg_disp,
                "message": (
                    f"Webull {bad_lbl} in {where_lbl} contains invalid whitespace, control, or non-ASCII characters. "
                    "Re-paste clean ASCII credentials without spaces."
                ),
            }

        selected_id = str(wb_cfg.get("selected_account_id") or "").strip()
        raw_accounts: List[Dict[str, str]] = []
        seen_ids: set[str] = set()
        for item in (wb_cfg.get("cached_accounts") or []):
            if isinstance(item, dict) and item.get("id"):
                rid = str(item["id"]).strip()
                if rid and rid not in seen_ids:
                    seen_ids.add(rid)
                    raw_accounts.append(
                        {
                            "raw_id": rid,
                            "account": canonicalize_webull_account(rid),
                            "label": _mask_account_label(str(item.get("label") or ""), rid, "Webull"),
                        }
                    )
        if selected_id and selected_id not in seen_ids:
            seen_ids.add(selected_id)
            raw_accounts.append(
                {
                    "raw_id": selected_id,
                    "account": canonicalize_webull_account(selected_id),
                    "label": _mask_account_label("", selected_id, "Webull"),
                }
            )

        return {
            "ready": True,
            "status": "ready",
            "enforcer_running": enforcer_open,
            "config_display": cfg_disp,
            "app_key": app_key,
            "app_secret": app_secret,
            "selected_id": selected_id,
            "accounts": raw_accounts,
            "message": "Webull OpenAPI keys ready (read-only).",
        }

    def get_status(self) -> Dict[str, Any]:
        creds = self._load_readonly_credentials()
        public_accts = [
            {"account": a["account"], "label": a["label"]}
            for a in (creds.get("accounts") or [])
        ]
        with self._diag_meta_lock:
            merged = dict(self._last_diag_meta)
            merged.update(
                {
                    "status": str(creds.get("status") or "unknown")[:48],
                    "ready": bool(creds.get("ready")),
                    "enforcer_running": bool(creds.get("enforcer_running")),
                    "account_count": len(public_accts),
                }
            )
            self._last_diag_meta = merged
        return {
            "broker": self.broker_name,
            "ready": creds["ready"],
            "status": creds["status"],
            "enforcer_running": creds["enforcer_running"],
            "accounts": public_accts,
            "message": creds["message"],
        }

    def get_diagnostic_snapshot(self) -> Dict[str, Any]:
        """Pure in-memory + `os.stat` diagnostic summary for Support Bundles.
        NEVER triggers network calls, NEVER writes files, and never holds open handles on Enforcer files."""
        cfg_exists = False
        try:
            cfg_exists = os.path.isfile(self.config_path)
        except OSError:
            cfg_exists = False
        with self._diag_meta_lock:
            cached = dict(self._last_diag_meta)
        snap: Dict[str, Any] = {
            "mode": "standalone" if self.standalone_mode else "enforcer_readonly",
            "status": str(cached.get("status") or ("not_checked" if cfg_exists else "not_configured")),
            "ready": bool(cached.get("ready", False)),
            "enforcer_running": self._is_enforcer_open(),
            "config_file_exists": cfg_exists,
            "config_path_kind": classify_diagnostic_path_kind(self.config_path),
            "account_count": int(cached.get("account_count") or 0),
        }
        if cached.get("token_state"):
            snap["token_state"] = str(cached["token_state"])[:24]
        if cached.get("token_sdk_status"):
            snap["token_sdk_status"] = str(cached["token_sdk_status"])[:24]
        if "dual_config_diverged" in cached:
            snap["dual_config_diverged"] = bool(cached["dual_config_diverged"])
        return snap

    def _init_token_context(self, app_key: str, extra_secrets: List[str]) -> Dict[str, Any]:
        """Builds per-call read-only Webull 2FA `x-access-token` context bound to `app_key`."""
        candidates = _resolve_webull_token_candidates(self._webull_token_path)
        allow_token = True
        if self.standalone_mode and not self._webull_token_path:
            allow_token = _standalone_can_reuse_webull_sdk_token(
                app_key, enforcer_config_path=self._enforcer_config_path
            )
        if allow_token:
            info = _read_webull_token_readonly(candidates, app_key=app_key)
        else:
            info = {
                "state": "missing",
                "token": "",
                "sdk_status": "",
                "path": "",
                "display": _default_webull_token_display(candidates),
                "raw_bytes": None,
                "alt_entries": [],
            }
        if info["token"]:
            extra_secrets.append(info["token"])
        for alt in (info.get("alt_entries") or []):
            if alt.get("token"):
                extra_secrets.append(str(alt["token"]))
        return {
            "allow_token": allow_token,
            "candidates": candidates,
            "state": info["state"],
            "token": info["token"],
            "sdk_status": str(info.get("sdk_status") or ""),
            "path": info["path"],
            "display": info["display"],
            "raw_bytes": info["raw_bytes"],
            "alt_entries": list(info.get("alt_entries") or []),
            "retried": False,
            "stale_ignored": False,
            "warnings": [],
        }

    def _http_request_signed(
        self,
        uri_path: str,
        query_params: Optional[Dict[str, Any]],
        app_key: str,
        app_secret: str,
        api_version: str = "v2",
        *,
        method: str = "GET",
        body_params: Optional[Dict[str, Any]] = None,
        access_token: Optional[str] = None,
        meta_out: Optional[Dict[str, Any]] = None,
        retry_transient: bool = False,
        abort_on_enforcer_live: bool = False,
        on_http_dispatch_fn: Optional[Callable[[], None]] = None,
    ) -> Tuple[int, Any]:
        if meta_out is not None:
            meta_out.clear()
        method_u = str(method or "").strip().upper()
        if not uri_path.startswith("/"):
            raise ValueError("Webull URI path must start with '/'")
        if method_u == "GET":
            if uri_path not in _WEBULL_ALLOWED_GET_PATHS:
                raise ValueError(f"Refusing non-allowlisted Webull OpenAPI GET path: {uri_path!r}")
            if body_params is not None:
                raise ValueError("Webull OpenAPI GET request must not include body_params")
        elif method_u == "POST":
            if uri_path not in _WEBULL_ALLOWED_POST_PATHS:
                raise ValueError(f"Refusing non-allowlisted Webull OpenAPI POST path: {uri_path!r}")
            if query_params:
                raise ValueError("Webull OpenAPI POST request must not include query_params")
            if not isinstance(body_params, dict):
                raise ValueError("Webull OpenAPI POST request requires dict body_params")
        else:
            raise ValueError(f"Refusing unsupported Webull OpenAPI HTTP method: {method!r}")

        clean_params = {str(k): str(v) for k, v in (query_params or {}).items() if v is not None}
        qs = urllib.parse.urlencode(sorted(clean_params.items(), key=lambda kv: kv[0]))
        full_url = f"{WEBULL_API_BASE}{uri_path}" + (f"?{qs}" if qs else "")
        parsed = urllib.parse.urlparse(full_url)
        if parsed.scheme != "https" or parsed.hostname != WEBULL_API_HOST:
            raise ValueError("Refusing non-Webull OpenAPI host")

        body_bytes: Optional[bytes] = None
        if method_u == "POST":
            body_json = json.dumps(body_params, ensure_ascii=False, separators=(",", ":"))
            body_bytes = body_json.encode("utf-8")

        target_path = f"{uri_path}?{qs}" if qs else uri_path
        max_attempts = 2 if retry_transient else 1
        transient_retries = 0
        first_transient_err = ""

        for attempt in range(max_attempts):
            if attempt > 0:
                self._sleep_fn(0.55)
            if abort_on_enforcer_live and self._is_enforcer_open():
                raise _WebullEnforcerLiveAbort("PnL Enforcer became active before Webull HTTP dispatch.")

            # Rebuild signed HMAC headers inside each attempt so attempt 2 gets a fresh timestamp & nonce
            headers = build_webull_signed_headers(
                uri_path=uri_path,
                query_params=clean_params,
                app_key=app_key,
                app_secret=app_secret,
                api_version=api_version,
                access_token=access_token,
                body_bytes=body_bytes,
            )
            sent_has_tok = bool(headers.get("x-access-token"))

            if callable(on_http_dispatch_fn):
                on_http_dispatch_fn()

            mock_fn = (
                (self._http_post_fn if self._http_post_fn is not None else self._http_get_fn)
                if method_u == "POST"
                else self._http_get_fn
            )
            if mock_fn is not None:
                mock_payload_arg = copy.deepcopy(body_params) if method_u == "POST" else clean_params
                try:
                    st_m, pay_m = mock_fn(uri_path, mock_payload_arg, headers)
                except Exception as exc:
                    is_trans, err_tag = _is_transient_transport_exc(exc)
                    if meta_out is not None:
                        meta_out["error_detail"] = err_tag
                        meta_out["transient_retries"] = transient_retries
                        if first_transient_err:
                            meta_out["first_transient_error"] = first_transient_err
                    if retry_transient and is_trans and attempt == 0:
                        transient_retries = 1
                        first_transient_err = err_tag
                        continue
                    raise
                st_m = int(st_m)
                if st_m in (502, 503, 504) and retry_transient and attempt == 0:
                    transient_retries = 1
                    first_transient_err = f"HTTP_{st_m}"
                    continue
                if meta_out is not None:
                    meta_out.update(
                        {
                            "transport": "mock",
                            "method": method_u,
                            "uri_path": uri_path,
                            "api_version": api_version,
                            "sent_access_token": sent_has_tok,
                            "body_shape": (
                                "empty"
                                if pay_m is None
                                else ("json_dict" if isinstance(pay_m, dict) else "json_other")
                            ),
                            "clock_skew_sec": None,
                            "retry_after_sec": None,
                            "transient_retries": transient_retries,
                            "first_transient_error": first_transient_err,
                        }
                    )
                return st_m, pay_m

            req_headers = dict(headers)
            req_headers.setdefault("Host", WEBULL_API_HOST)
            req_headers.setdefault("Accept-Encoding", "identity")
            req_headers.setdefault("Connection", "close")
            if method_u == "POST":
                assert body_bytes is not None
                req_headers["Content-Type"] = "application/json"
                req_headers["Content-Length"] = str(len(body_bytes))
            ssl_ctx = ssl.create_default_context()
            cur_timeout = 8.0 if attempt > 0 else 14.0
            if self._http_conn_factory is not None:
                conn = self._http_conn_factory(WEBULL_API_HOST, 443, cur_timeout, ssl_ctx)
            else:
                conn = http.client.HTTPSConnection(WEBULL_API_HOST, 443, timeout=cur_timeout, context=ssl_ctx)
            try:
                # Use http.client directly so lowercase `x-access-token` / `x-signature` headers
                # are transmitted verbatim (urllib.request capitalizes them to `X-access-token`),
                # with zero env-proxy routing and zero automatic redirects.
                if method_u == "POST":
                    conn.request("POST", target_path, body=body_bytes, headers=req_headers)
                else:
                    conn.request("GET", target_path, headers=req_headers)
                resp = conn.getresponse()
                resp_local_utc = dt.datetime.now(dt.timezone.utc)
                status = int(resp.status)
                content_enc = str(resp.getheader("Content-Encoding") or "")
                skew_sec = _measure_http_date_skew_sec(resp.getheader("Date"), resp_local_utc)
                if 200 <= status < 300:
                    raw_bytes = resp.read(_WEBULL_MAX_SUCCESS_BYTES + 1)
                    dec_bytes = _decode_http_body_bounded(
                        raw_bytes,
                        content_enc,
                        _WEBULL_MAX_SUCCESS_BYTES,
                        raise_on_overflow=True,
                    )
                    body = dec_bytes.decode("utf-8", errors="replace")
                    if not body.strip():
                        if meta_out is not None:
                            meta_out.update(
                                {
                                    "transport": "https",
                                    "method": method_u,
                                    "uri_path": uri_path,
                                    "api_version": api_version,
                                    "sent_access_token": sent_has_tok,
                                    "body_shape": "empty",
                                    "clock_skew_sec": skew_sec,
                                    "retry_after_sec": None,
                                    "transient_retries": transient_retries,
                                    "first_transient_error": first_transient_err,
                                }
                            )
                        return status, None
                    try:
                        parsed_body = json.loads(body)
                        if meta_out is not None:
                            meta_out.update(
                                {
                                    "transport": "https",
                                    "method": method_u,
                                    "uri_path": uri_path,
                                    "api_version": api_version,
                                    "sent_access_token": sent_has_tok,
                                    "body_shape": "json_dict" if isinstance(parsed_body, dict) else "json_other",
                                    "clock_skew_sec": skew_sec,
                                    "retry_after_sec": None,
                                    "transient_retries": transient_retries,
                                    "first_transient_error": first_transient_err,
                                }
                            )
                        return status, parsed_body
                    except json.JSONDecodeError as je:
                        raise ValueError(f"Webull API returned non-JSON response (HTTP {status}).") from je

                retry_after_sec = _parse_retry_after_sec(resp.getheader("Retry-After"), resp_local_utc)
                err_payload = None
                body_shape = "empty"
                try:
                    raw_err = resp.read(_WEBULL_MAX_ERROR_BYTES)
                    dec_err = _decode_http_body_bounded(
                        raw_err,
                        content_enc,
                        _WEBULL_MAX_ERROR_BYTES,
                        raise_on_overflow=False,
                    )
                    err_txt = dec_err.decode("utf-8", errors="replace")
                    if err_txt.strip():
                        try:
                            err_payload = json.loads(err_txt)
                            body_shape = "json_dict" if isinstance(err_payload, dict) else "json_other"
                        except json.JSONDecodeError:
                            body_shape = "non_json"
                except Exception:
                    pass
                if status in (502, 503, 504) and retry_transient and attempt == 0:
                    if not (status == 503 and retry_after_sec is not None and float(retry_after_sec) > 2.0):
                        transient_retries = 1
                        first_transient_err = f"HTTP_{status}"
                        continue
                if meta_out is not None:
                    meta_out.update(
                        {
                            "transport": "https",
                            "method": method_u,
                            "uri_path": uri_path,
                            "api_version": api_version,
                            "sent_access_token": sent_has_tok,
                            "body_shape": body_shape,
                            "clock_skew_sec": skew_sec,
                            "retry_after_sec": retry_after_sec,
                            "transient_retries": transient_retries,
                            "first_transient_error": first_transient_err,
                        }
                    )
                return status, err_payload
            except Exception as exc:
                is_trans, err_tag = _is_transient_transport_exc(exc)
                if meta_out is not None:
                    meta_out["error_detail"] = err_tag
                    meta_out["transient_retries"] = transient_retries
                    if first_transient_err:
                        meta_out["first_transient_error"] = first_transient_err
                if retry_transient and is_trans and attempt == 0:
                    transient_retries = 1
                    first_transient_err = err_tag
                    continue
                raise
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
        return 500, None

    def _http_get_signed(
        self,
        uri_path: str,
        query_params: Dict[str, Any],
        app_key: str,
        app_secret: str,
        api_version: str = "v2",
        *,
        access_token: Optional[str] = None,
        meta_out: Optional[Dict[str, Any]] = None,
        retry_transient: bool = False,
        abort_on_enforcer_live: bool = False,
        on_http_dispatch_fn: Optional[Callable[[], None]] = None,
    ) -> Tuple[int, Any]:
        return self._http_request_signed(
            uri_path,
            query_params,
            app_key,
            app_secret,
            api_version=api_version,
            method="GET",
            body_params=None,
            access_token=access_token,
            meta_out=meta_out,
            retry_transient=retry_transient,
            abort_on_enforcer_live=abort_on_enforcer_live,
            on_http_dispatch_fn=on_http_dispatch_fn,
        )

    def _http_request_with_token_retry(
        self,
        uri_path: str,
        query_params: Optional[Dict[str, Any]],
        app_key: str,
        app_secret: str,
        api_version: str,
        token_ctx: Dict[str, Any],
        pace_sec: float,
        extra_secrets: List[str],
        *,
        method: str = "GET",
        body_params: Optional[Dict[str, Any]] = None,
        meta_out: Optional[Dict[str, Any]] = None,
        retry_transient: bool = False,
        abort_on_enforcer_live: bool = False,
        on_http_dispatch_fn: Optional[Callable[[], None]] = None,
    ) -> Tuple[int, Any]:
        """Executes a signed Webull GET/POST with optional `x-access-token` and performs a strictly
        bounded paced recovery once per sync/discovery call on HTTP 401 token errors:
          1. Re-reads `token.txt` candidates read-only — if Enforcer rotated the token OR flipped
             its SDK status from non-NORMAL to NORMAL, retries once with the refreshed token.
          2. Otherwise, if a distinct alternate candidate file (`~/.pnl_enforcer/conf/token.txt`
             vs `~/conf/token.txt`) exists, tries that single alternate token once.
          3. Otherwise retries once without `x-access-token` so non-2FA keys with a stale cache
             file keep succeeding cleanly (latching the outcome on 2xx, or GET 404 only so a POST
             404 never masks an initial 401).
        Always keeps `meta_out` paired with the exact `(status, payload)` returned."""
        method_u = str(method or "GET").strip().upper()

        def _commit_meta(chosen: Dict[str, Any]) -> None:
            if meta_out is not None:
                meta_out.clear()
                meta_out.update(chosen)

        def _send(tok: Optional[str], m_out: Dict[str, Any]) -> Tuple[int, Any]:
            return self._http_request_signed(
                uri_path,
                query_params,
                app_key,
                app_secret,
                api_version=api_version,
                method=method_u,
                body_params=body_params,
                access_token=tok,
                meta_out=m_out,
                retry_transient=retry_transient,
                abort_on_enforcer_live=abort_on_enforcer_live,
                on_http_dispatch_fn=on_http_dispatch_fn,
            )

        def _biz_on_2xx(st_c: int, pay_c: Any) -> Optional[Dict[str, Any]]:
            if 200 <= st_c < 300:
                return _inspect_webull_http200_business_error(
                    pay_c,
                    data_keys=_WEBULL_ALL_DATA_LIST_KEYS,
                    extra_secrets=extra_secrets,
                )
            return None

        def _is_post_auth_get_route_or_param_200(biz_d: Optional[Dict[str, Any]]) -> bool:
            if biz_d is None or biz_d.get("kind") != "api_error":
                return False
            mc = str(biz_d.get("mirror_code") or "").strip()
            if mc in ("400", "404"):
                return True
            cu = str(biz_d.get("err_code") or "").upper()
            return any(
                t in cu
                for t in (
                    "PATH_NOT_FOUND",
                    "ROUTE_NOT_FOUND",
                    "ENDPOINT_NOT_FOUND",
                    "PARAM",
                    "DATE",
                    "INVALID_ARGUMENT",
                    "BAD_REQUEST",
                )
            )

        def _is_post_md_miss(st_c: int, pay_c: Any, biz_d: Optional[Dict[str, Any]]) -> bool:
            if st_c not in (200, 400):
                return False
            cls_pay = (
                {"error_code": biz_d.get("err_code") or "", "message": biz_d.get("err_msg") or ""}
                if (st_c == 200 and biz_d is not None)
                else pay_c
            )
            return _classify_webull_md_failure(st_c, cls_pay, extra_secrets)["bucket"] == "symbol_or_category_miss"

        sent_tok = str(token_ctx.get("token") or "")
        meta1: Dict[str, Any] = {}
        try:
            st, payload = _send(sent_tok or None, meta1)
        except Exception:
            _commit_meta(meta1)
            raise
        if (
            sent_tok
            and not token_ctx.get("retried")
            and _is_webull_invalid_token_error(st, payload, extra_secrets, allow_http200=True)
        ):
            token_ctx["retried"] = True
            if (not self._has_mock_transport()) or self._sleep_fn is not time.sleep:
                self._sleep_fn(pace_sec)
            if abort_on_enforcer_live and self._is_enforcer_open():
                raise _WebullEnforcerLiveAbort("PnL Enforcer became active before Webull 401 token recovery.")

            re_info = (
                _read_webull_token_readonly(token_ctx["candidates"], app_key=app_key)
                if token_ctx.get("allow_token")
                else {"state": "missing", "token": "", "sdk_status": "", "raw_bytes": None, "alt_entries": []}
            )
            re_tok = str(re_info.get("token") or "")
            re_sdk_status = str(re_info.get("sdk_status") or "")
            prev_sdk_status = str(token_ctx.get("sdk_status") or "")
            status_promoted_normal = (
                re_info.get("raw_bytes") != token_ctx.get("raw_bytes")
                and prev_sdk_status != "NORMAL"
                and re_sdk_status == "NORMAL"
            )
            if (
                re_info.get("state") == "ok"
                and re_tok
                and (
                    (re_info.get("raw_bytes") != token_ctx.get("raw_bytes") and re_tok != sent_tok)
                    or status_promoted_normal
                )
            ):
                token_ctx["token"] = re_tok
                token_ctx["sdk_status"] = re_sdk_status
                token_ctx["raw_bytes"] = re_info["raw_bytes"]
                token_ctx["state"] = "ok"
                token_ctx["display"] = re_info.get("display") or token_ctx.get("display")
                extra_secrets.append(re_tok)
                token_ctx["retry_gets"] = int(token_ctx.get("retry_gets") or 0) + 1
                meta_rot: Dict[str, Any] = {}
                try:
                    st_rot, pay_rot = _send(re_tok, meta_rot)
                except Exception:
                    _commit_meta(meta_rot)
                    raise
                _commit_meta(meta_rot)
                return st_rot, pay_rot

            alt_pool = list(re_info.get("alt_entries") or []) or list(token_ctx.get("alt_entries") or [])
            alt_cand = next((a for a in alt_pool if a.get("token") and str(a["token"]) != sent_tok), None)
            if alt_cand is not None:
                alt_tok = str(alt_cand["token"])
                extra_secrets.append(alt_tok)
                token_ctx["retry_gets"] = int(token_ctx.get("retry_gets") or 0) + 1
                meta_alt: Dict[str, Any] = {}
                try:
                    st_alt, payload_alt = _send(alt_tok, meta_alt)
                except Exception:
                    _commit_meta(meta_alt)
                    raise
                biz_alt = _biz_on_2xx(st_alt, payload_alt)
                if (
                    ((200 <= st_alt < 300) and biz_alt is None)
                    or (method_u == "GET" and st_alt == 404)
                    or (method_u == "GET" and st_alt == 200 and _is_post_auth_get_route_or_param_200(biz_alt))
                    or (method_u == "POST" and _is_post_md_miss(st_alt, payload_alt, biz_alt))
                ):
                    token_ctx["token"] = alt_tok
                    token_ctx["sdk_status"] = str(alt_cand.get("sdk_status") or "")
                    token_ctx["raw_bytes"] = alt_cand.get("raw_bytes")
                    token_ctx["state"] = "ok"
                    token_ctx["display"] = alt_cand.get("display") or token_ctx.get("display")
                    _commit_meta(meta_alt)
                    return st_alt, payload_alt
                if not _is_webull_invalid_token_error(st_alt, payload_alt, extra_secrets, allow_http200=True):
                    if biz_alt is not None:
                        if biz_alt["kind"] == "auth_failed":
                            _commit_meta(meta1)
                            return st, payload
                        _commit_meta(meta_alt)
                        return st_alt, payload_alt
                    if st_alt in (401, 403) or (method_u != "GET" and st_alt == 404):
                        _commit_meta(meta1)
                        return st, payload
                    _commit_meta(meta_alt)
                    return st_alt, payload_alt
                if (not self._has_mock_transport()) or self._sleep_fn is not time.sleep:
                    self._sleep_fn(pace_sec)
                if abort_on_enforcer_live and self._is_enforcer_open():
                    raise _WebullEnforcerLiveAbort("PnL Enforcer became active before Webull no-token fallback.")

            token_ctx["retry_gets"] = int(token_ctx.get("retry_gets") or 0) + 1
            meta2: Dict[str, Any] = {}
            try:
                st2, payload2 = _send(None, meta2)
            except Exception:
                _commit_meta(meta2)
                raise
            biz2 = _biz_on_2xx(st2, payload2)
            if (
                ((200 <= st2 < 300) and biz2 is None)
                or (method_u == "GET" and st2 == 404)
                or (method_u == "GET" and st2 == 200 and _is_post_auth_get_route_or_param_200(biz2))
                or (method_u == "POST" and _is_post_md_miss(st2, payload2, biz2))
            ):
                token_ctx["token"] = ""
                token_ctx["stale_ignored"] = True
                if "Ignored stale Webull SDK token cache." not in token_ctx["warnings"]:
                    token_ctx["warnings"].append("Ignored stale Webull SDK token cache.")
                _commit_meta(meta2)
                return st2, payload2
            if biz2 is not None and biz2["kind"] == "auth_failed":
                _commit_meta(meta1)
                return st, payload
            if st2 in (401, 403) or (method_u != "GET" and st2 == 404):
                _commit_meta(meta1)
                return st, payload
            _commit_meta(meta2)
            return st2, payload2

        _commit_meta(meta1)
        return st, payload

    def _http_get_with_token_retry(
        self,
        uri_path: str,
        query_params: Dict[str, Any],
        app_key: str,
        app_secret: str,
        api_version: str,
        token_ctx: Dict[str, Any],
        pace_sec: float,
        extra_secrets: List[str],
        *,
        meta_out: Optional[Dict[str, Any]] = None,
        retry_transient: bool = False,
        abort_on_enforcer_live: bool = False,
        on_http_dispatch_fn: Optional[Callable[[], None]] = None,
    ) -> Tuple[int, Any]:
        return self._http_request_with_token_retry(
            uri_path,
            query_params,
            app_key,
            app_secret,
            api_version,
            token_ctx,
            pace_sec,
            extra_secrets,
            method="GET",
            body_params=None,
            meta_out=meta_out,
            retry_transient=retry_transient,
            abort_on_enforcer_live=abort_on_enforcer_live,
            on_http_dispatch_fn=on_http_dispatch_fn,
        )

    def _discover_accounts_readonly(
        self,
        app_key: str,
        app_secret: str,
        pace_sec: float,
        extra_secrets: List[str],
        token_ctx: Optional[Dict[str, Any]] = None,
        *,
        config_display: str = "",
        divergence_info: Optional[Dict[str, str]] = None,
        auth_diag_out: Optional[Dict[str, Any]] = None,
        abort_on_enforcer_live: bool = False,
        before_request_fn: Optional[Callable[[], str]] = None,
        on_dispatch_fn: Optional[Callable[[], None]] = None,
    ) -> Tuple[List[Dict[str, str]], Optional[Tuple[int, str]]]:
        """Discovers Webull account IDs read-only using pure-stdlib HMAC-SHA256."""
        tok_ctx = token_ctx if token_ctx is not None else self._init_token_context(app_key, extra_secrets)
        key_masked = mask_key_tail(app_key)
        div_hint = str((divergence_info or {}).get("hint") or "")
        last_err_status: Optional[int] = None
        last_biz_err: Optional[str] = None
        for uri, ver in (("/trading/accounts/list", "v3"), ("/app/subscriptions/list", "v2")):
            if before_request_fn is not None:
                ab_why = before_request_fn()
                if ab_why == "enforcer_became_live":
                    raise _WebullEnforcerLiveAbort("PnL Enforcer became active during Webull account discovery.")
                if ab_why:
                    return [], (0, "Webull account discovery aborted.")
            elif not self._has_mock_transport():
                self._sleep_fn(pace_sec)
            if on_dispatch_fn is not None:
                on_dispatch_fn()
            was_tok_retried = bool(tok_ctx.get("retried"))
            req_meta: Dict[str, Any] = {}
            st, payload = self._http_get_with_token_retry(
                uri,
                {},
                app_key,
                app_secret,
                ver,
                tok_ctx,
                pace_sec,
                extra_secrets,
                meta_out=req_meta,
                abort_on_enforcer_live=abort_on_enforcer_live,
            )
            if on_dispatch_fn is not None and not was_tok_retried and tok_ctx.get("retried"):
                on_dispatch_fn()
            if st == 429:
                return [], (429, "Webull rate limit reached (HTTP 429); sync paused briefly.")
            if st in (401, 403):
                if auth_diag_out is not None:
                    auth_diag_out.clear()
                    auth_diag_out.update(
                        _build_webull_auth_diagnostics(
                            http_code=st,
                            payload=payload,
                            transport_meta=req_meta,
                            standalone_mode=self.standalone_mode,
                            app_key_masked=key_masked,
                            config_display=config_display,
                            token_info=tok_ctx,
                            dual_config_diverged=bool(divergence_info),
                            extra_secrets=extra_secrets,
                        )
                    )
                return [], (
                    st,
                    _format_webull_auth_error(
                        st,
                        payload,
                        standalone_mode=self.standalone_mode,
                        token_info=tok_ctx,
                        extra_secrets=extra_secrets,
                        transport_meta=req_meta,
                        app_key_masked=key_masked,
                        config_display=config_display,
                        app_version=self._app_version,
                        divergence_hint=div_hint,
                    ),
                )
            if st == 200:
                biz = _inspect_webull_http200_business_error(
                    payload,
                    data_keys=_WEBULL_ACCOUNT_DATA_LIST_KEYS,
                    extra_secrets=extra_secrets,
                )
                if biz is not None:
                    if biz["kind"] == "rate_limited":
                        return [], (429, "Webull rate limit reached (HTTP 429); sync paused briefly.")
                    if biz["kind"] == "auth_failed":
                        v_st = int(biz["virtual_status"])
                        if auth_diag_out is not None:
                            auth_diag_out.clear()
                            auth_diag_out.update(
                                _build_webull_auth_diagnostics(
                                    http_code=200,
                                    payload=payload,
                                    transport_meta=req_meta,
                                    standalone_mode=self.standalone_mode,
                                    app_key_masked=key_masked,
                                    config_display=config_display,
                                    token_info=tok_ctx,
                                    dual_config_diverged=bool(divergence_info),
                                    extra_secrets=extra_secrets,
                                )
                            )
                        return [], (
                            v_st,
                            _format_webull_auth_error(
                                v_st,
                                payload,
                                standalone_mode=self.standalone_mode,
                                token_info=tok_ctx,
                                extra_secrets=extra_secrets,
                                transport_meta=req_meta,
                                app_key_masked=key_masked,
                                config_display=config_display,
                                app_version=self._app_version,
                                divergence_hint=div_hint,
                            ),
                        )
                    ec_b = str(biz.get("err_code") or biz.get("mirror_code") or "").strip()
                    em_b = str(biz.get("err_msg") or "").strip()
                    if ec_b and em_b:
                        last_biz_err = f"{ec_b}: {em_b}"
                    elif ec_b or em_b:
                        last_biz_err = ec_b or em_b
                    else:
                        last_biz_err = "HTTP 200 business error"
                    continue
            if st == 200 and payload:
                items = payload if isinstance(payload, list) else (
                    payload.get("data") or payload.get("accounts") or payload.get("subscriptions") or []
                )
                found: List[Dict[str, str]] = []
                seen_rids: set[str] = set()
                if isinstance(items, list):
                    for it in items:
                        if isinstance(it, dict):
                            aid = str(it.get("account_id") or it.get("id") or "").strip()
                            if aid and aid not in seen_rids:
                                seen_rids.add(aid)
                                extra_secrets.append(aid)
                                atype = str(it.get("account_type") or it.get("type") or "").strip()
                                found.append(
                                    {
                                        "raw_id": aid,
                                        "account": canonicalize_webull_account(aid),
                                        "label": _mask_account_label(
                                            f"Webull {atype}".strip() if atype else "", aid, "Webull"
                                        ),
                                    }
                                )
                if found:
                    return found, None
            elif st not in (200, 404):
                last_err_status = st
        if last_err_status is not None:
            return [], (last_err_status, f"Webull account discovery failed (HTTP {last_err_status}).")
        if last_biz_err is not None:
            return [], (502, f"Webull account discovery failed ({last_biz_err}).")
        return [], (404, "No active Webull accounts discovered from OpenAPI.")

    def discover_accounts(self, app_key: str, app_secret: str) -> Tuple[bool, List[Dict[str, str]], str, int]:
        """Discovers Webull accounts for standalone Settings (`(ok, entries, message, http_status)`).
        Populates `self.last_auth_diagnostics` on HTTP 401/403 (reset at call start)."""
        self.last_auth_diagnostics = None
        key_s = sanitize_webull_credential(app_key)
        sec_s = sanitize_webull_credential(app_secret)
        if not key_s or not sec_s:
            return False, [], "Webull App Key and App Secret are required.", 400
        if not is_valid_webull_credential(key_s):
            return False, [], "Valid ASCII Webull App Key is required.", 400
        if not is_valid_webull_credential(sec_s):
            return False, [], "Valid ASCII Webull App Secret is required.", 400
        enforcer_open = self._is_enforcer_open()
        pace_sec = 1.65 if enforcer_open else 0.35
        extra_secrets = [key_s, sec_s]
        token_ctx = self._init_token_context(key_s, extra_secrets)
        auth_diag_box: Dict[str, Any] = {}
        try:
            found, err_tup = self._discover_accounts_readonly(
                key_s,
                sec_s,
                pace_sec,
                extra_secrets,
                token_ctx=token_ctx,
                config_display="Settings > Webull Sync" if self.standalone_mode else self._config_display_label(),
                auth_diag_out=auth_diag_box,
            )
        except Exception as exc:
            return (
                False,
                [],
                f"Webull network error: {_format_transport_exc(exc, extra_secrets)}",
                0,
            )
        if auth_diag_box:
            self.last_auth_diagnostics = auth_diag_box
        if err_tup is not None:
            code, msg = err_tup
            return False, [], msg, code
        cached_entries = [
            {"id": a["raw_id"], "account": a["account"], "label": a["label"]}
            for a in found
        ]
        return True, cached_entries, f"Discovered {len(cached_entries)} Webull account(s).", 200

    def sync_recent(
        self,
        db: JournalDB,
        lookback_days: int = 7,
        disabled_accounts: Optional[Iterable[str]] = None,
        abort_check_fn: Optional[Callable[[], bool]] = None,
        *,
        fee_backfill: bool = False,
        progress_fn: Optional[Callable[[str], None]] = None,
        adaptive_auto: bool = False,
    ) -> Dict[str, Any]:
        fee_backfill = bool(fee_backfill)
        disabled_set = set(normalize_disabled_sync_accounts(disabled_accounts))
        creds = self._load_readonly_credentials()
        if not creds["ready"]:
            return {
                "ok": False,
                "broker": self.broker_name,
                "status": creds["status"],
                "enforcer_running": creds["enforcer_running"],
                "message": creds["message"],
                "new_fills": 0,
                "skipped_fills": 0,
                "upgraded_fills": 0,
            }

        app_key: str = creds["app_key"]
        app_secret: str = creds["app_secret"]
        selected_id: str = creds["selected_id"]
        started_with_enforcer_open: bool = bool(creds["enforcer_running"])
        enforcer_open: bool = started_with_enforcer_open
        cfg_disp: str = str(creds.get("config_display") or self._config_display_label())
        key_masked: str = mask_key_tail(app_key)
        divergence_info = (
            None if self.standalone_mode else _probe_enforcer_webull_config_divergence(self.config_path)
        )
        div_hint = str((divergence_info or {}).get("hint") or "")
        pace_sec = 1.65 if started_with_enforcer_open else 1.55
        extra_secrets: List[str] = [app_key, app_secret]
        if selected_id:
            extra_secrets.append(selected_id)

        configured_accounts: List[Dict[str, str]] = list(creds["accounts"])
        for a in configured_accounts:
            extra_secrets.append(a["raw_id"])

        token_ctx = self._init_token_context(app_key, extra_secrets)
        should_pace = (not self._has_mock_transport()) or (self._sleep_fn is not time.sleep)
        vclock_sec = 0.0
        req_timestamps: "collections.deque[float]" = collections.deque(
            maxlen=max(1, int(self.ROLLING_QUOTA_MAX_REQS))
        )
        dispatched_req_count = 0
        post_429_pace_floor = 0.0
        cooldown_sleep_sec_total = 0.0
        retried_429_count = 0
        first_429_page_idx: Optional[int] = None
        explicit_floor_stops = 0

        def _emit_progress(msg: str) -> None:
            if progress_fn is not None:
                try:
                    progress_fn(msg)
                except Exception:
                    pass

        def _check_abort() -> str:
            if abort_check_fn is not None:
                try:
                    if abort_check_fn():
                        return "aborted"
                except Exception:
                    pass
            if not started_with_enforcer_open and self._is_enforcer_open():
                return "enforcer_became_live"
            return ""

        def _sleep_interruptible(wait_sec: float) -> str:
            nonlocal vclock_sec
            abort_why = _check_abort()
            if abort_why:
                return abort_why
            if wait_sec <= 0.0:
                return ""
            if not should_pace:
                vclock_sec += float(wait_sec)
                return ""
            if self._sleep_fn is time.sleep:
                remaining = float(wait_sec)
                while remaining > 0.0:
                    chunk = min(0.5, remaining)
                    t0 = time.monotonic()
                    time.sleep(chunk)
                    elapsed = max(0.0, time.monotonic() - t0)
                    vclock_sec += elapsed if elapsed > 0.0 else chunk
                    remaining -= chunk
                    abort_why = _check_abort()
                    if abort_why:
                        return abort_why
                return ""
            self._sleep_fn(float(wait_sec))
            vclock_sec += float(wait_sec)
            return _check_abort()

        def _pace_before_request(win_progress_label: str = "") -> str:
            abort_why = _check_abort()
            if abort_why:
                return abort_why
            if len(req_timestamps) == 0:
                return ""
            if started_with_enforcer_open:
                ramp_wait = float(pace_sec)
            else:
                ramp_seq = self.IDLE_PAGE_RAMP_SEC or (1.55,)
                ramp_idx = min(max(0, dispatched_req_count - 1), len(ramp_seq) - 1)
                ramp_wait = max(float(ramp_seq[ramp_idx]), float(post_429_pace_floor))
            window_wait = 0.0
            max_reqs = max(1, int(self.ROLLING_QUOTA_MAX_REQS))
            win_sec = float(self.ROLLING_QUOTA_WINDOW_SEC)
            if len(req_timestamps) >= max_reqs:
                window_wait = max(0.0, (req_timestamps[0] + win_sec) - vclock_sec)
                if window_wait > 0.0 and ((vclock_sec + window_wait) - req_timestamps[0]) < win_sec:
                    window_wait += 1e-6
            wait_sec = max(ramp_wait, window_wait)
            if not started_with_enforcer_open and window_wait >= 4.0 and progress_fn is not None:
                w_sfx = f" ({win_progress_label})" if win_progress_label else ""
                _emit_progress(f"Pacing Webull API quota — waiting {int(round(wait_sec))}s{w_sfx}...")
            return _sleep_interruptible(wait_sec)

        def _record_dispatch() -> None:
            nonlocal dispatched_req_count
            req_timestamps.append(vclock_sec)
            dispatched_req_count += 1

        if not configured_accounts:
            disc_auth_diag: Dict[str, Any] = {}
            try:
                discovered, disc_err = self._discover_accounts_readonly(
                    app_key,
                    app_secret,
                    pace_sec,
                    extra_secrets,
                    token_ctx=token_ctx,
                    config_display=cfg_disp,
                    divergence_info=divergence_info,
                    auth_diag_out=disc_auth_diag,
                    abort_on_enforcer_live=(not started_with_enforcer_open),
                    before_request_fn=_pace_before_request,
                    on_dispatch_fn=_record_dispatch,
                )
            except _WebullEnforcerLiveAbort:
                return {
                    "ok": False,
                    "broker": self.broker_name,
                    "status": "enforcer_live",
                    "enforcer_running": True,
                    "message": "PnL Enforcer opened during Webull account discovery — sync paused safely.",
                    "new_fills": 0,
                    "skipped_fills": 0,
                    "upgraded_fills": 0,
                }
            except Exception as exc:
                return {
                    "ok": False,
                    "broker": self.broker_name,
                    "status": "network_error",
                    "enforcer_running": enforcer_open,
                    "message": f"Webull network error: {_format_transport_exc(exc, extra_secrets)}",
                    "new_fills": 0,
                    "skipped_fills": 0,
                    "upgraded_fills": 0,
                }
            if disc_err is not None:
                code, msg = disc_err
                disc_status = (
                    "rate_limited"
                    if code == 429
                    else ("auth_failed" if code in (401, 403) else ("aborted" if code == 0 else f"http_{code}"))
                )
                fail_res: Dict[str, Any] = {
                    "ok": False,
                    "broker": self.broker_name,
                    "status": disc_status,
                    "enforcer_running": enforcer_open,
                    "message": msg,
                    "new_fills": 0,
                    "skipped_fills": 0,
                    "upgraded_fills": 0,
                }
                if disc_auth_diag:
                    fail_res["auth_diagnostics"] = disc_auth_diag
                if divergence_info:
                    fail_res["dual_config_divergence"] = {
                        "active_display": divergence_info["active_display"],
                        "active_key_masked": divergence_info["active_key_masked"],
                        "other_display": divergence_info["other_display"],
                        "other_key_masked": divergence_info["other_key_masked"],
                    }
                return fail_res
            configured_accounts = discovered

        discovered_public: List[Dict[str, str]] = []
        seen_wb_canons: set[str] = set()
        for a in configured_accounts:
            c_key = str(a["account"]).strip().upper()
            if c_key and c_key not in seen_wb_canons:
                seen_wb_canons.add(c_key)
                discovered_public.append({"account": c_key, "label": a.get("label") or c_key})

        # Sync all configured Webull accounts EXCEPT any unchecked in `disabled_sync_accounts`
        target_accounts = [
            a for a in configured_accounts if str(a["account"]).strip().upper() not in disabled_set
        ]
        if configured_accounts and not target_accounts:
            return {
                "ok": False,
                "broker": self.broker_name,
                "status": "all_accounts_disabled",
                "enforcer_running": enforcer_open,
                "discovered_accounts": discovered_public,
                "message": "All Webull accounts are unchecked for sync — enable at least one account in Accounts or Settings.",
                "new_fills": 0,
                "skipped_fills": 0,
                "upgraded_fills": 0,
            }

        existing_db_accts = set(db.list_accounts())

        # Automatic atomic unification if user previously imported Webull CSVs under `WEBULL_DEFAULT`
        # before configuring their single Webull account (guarded on `len(configured_accounts) == 1`
        # AFTER `all_accounts_disabled` so a disabled account never triggers a DB backup/rekey)
        rekeyed_info: Optional[Dict[str, Any]] = None
        pre_warnings: List[str] = []
        if len(configured_accounts) == 1:
            only_canon = configured_accounts[0]["account"]
            other_wb_hex = {
                a for a in existing_db_accts
                if a.startswith("WEBULL_") and a not in ("WEBULL_DEFAULT", only_canon)
            }
            if "WEBULL_DEFAULT" in existing_db_accts and only_canon not in existing_db_accts:
                if not other_wb_hex:
                    rekeyed_info = db.rekey_account("WEBULL_DEFAULT", only_canon)
                else:
                    pre_warnings.append(
                        f"Skipped automatic WEBULL_DEFAULT rekey to {only_canon} because another Webull account bucket already exists in DB."
                    )

        # Stably prioritize Enforcer's active selected account, then accounts already present in SQLite
        if len(target_accounts) > 1:
            target_accounts.sort(
                key=lambda a: (
                    1 if (selected_id and a["raw_id"] == selected_id) else 0,
                    1 if (str(a["account"]).strip().upper() in existing_db_accts) else 0,
                ),
                reverse=True,
            )

        today_et_str = now_et_date_str()
        today_et_d = dt.date.fromisoformat(today_et_str)
        yesterday_et_d = today_et_d - dt.timedelta(days=1)
        yesterday_et_str = yesterday_et_d.isoformat()
        now_utc_dt = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        sync_started_utc = now_utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        now_utc_d = now_utc_dt.date()
        now_epoch = int(now_utc_dt.timestamp())
        plan: Dict[str, Any] = (
            db.resolve_adaptive_auto_sync_plan(
                [a["account"] for a in target_accounts],
                today_et_str=today_et_str,
                app_version=self._app_version,
            )
            if not fee_backfill
            else {}
        )
        days_clamped = (
            58
            if fee_backfill
            else (
                max(1, min(7, int(plan["lookback_days"])))
                if adaptive_auto
                else max(1, min(58, int(lookback_days or 7)))
            )
        )
        end_query_d = max(today_et_d, now_utc_d)
        max_api_start_str = (today_et_d - dt.timedelta(days=57)).isoformat()
        start_et_d = (
            dt.date.fromisoformat(max_api_start_str)
            if fee_backfill
            else (today_et_d - dt.timedelta(days=days_clamped - 1))
        )
        start_et_str = start_et_d.isoformat()
        floor_7d_str = (today_et_d - dt.timedelta(days=6)).isoformat()
        settled_cutoff_str = (today_et_d - dt.timedelta(days=2)).isoformat()
        floor_14d_str = (today_et_d - dt.timedelta(days=max(7, int(self.W0_OMITTED_FLOOR_DAYS)))).isoformat()

        # Build newest-first logical inclusive ET windows:
        #   - Window 0 covers the trailing live week (queried on v2 with omitted start_date/end_date
        #     so Webull returns live intraday fills right up to `now()` without exclusive-midnight cutoff).
        #   - Older windows (`win_idx >= 1`) use 6-day logical slices so a +2d UTC-exclusive end_date pad
        #     never exceeds the proven 7-day `end_date - start_date` span while leaving zero seam gaps.
        windows: List[Tuple[str, str]] = []
        if not fee_backfill:
            span_utc_days = (end_query_d - start_et_d).days + 1
            if span_utc_days <= int(self.SINGLE_WINDOW_MAX_DAYS):
                w_start = (end_query_d - dt.timedelta(days=1)) if start_et_d == end_query_d else start_et_d
                windows.append((w_start.strftime("%Y-%m-%d"), end_query_d.strftime("%Y-%m-%d")))
            else:
                w0_start = max(start_et_d, today_et_d - dt.timedelta(days=max(2, int(self.WINDOW_DAYS)) - 1))
                windows.append((w0_start.strftime("%Y-%m-%d"), end_query_d.strftime("%Y-%m-%d")))
                older_span = max(2, int(self.OLDER_WINDOW_DAYS))
                w_end = w0_start - dt.timedelta(days=1)
                while w_end >= start_et_d:
                    w_start = max(start_et_d, w_end - dt.timedelta(days=older_span - 1))
                    windows.append((w_start.strftime("%Y-%m-%d"), w_end.strftime("%Y-%m-%d")))
                    if w_start <= start_et_d:
                        break
                    w_end = w_start - dt.timedelta(days=1)

        # Load per-account settled-window resume frontier (`webull_synced_windows_v1`), incomplete
        # multi-window backfill ranges (`webull_incomplete_backfill_v1`), and attempt-time TTL fee-attempt
        # ledger (`webull_fee_attempted_dates_v1`: 24h recent / 60d settled on verified API accounts).
        frontier_ttl = max(60, int(self.FRONTIER_TTL_SEC))
        frontier_max_entries = max(40, int(self.FRONTIER_MAX_ENTRIES))
        fee_attempt_ttl = max(60, int(self.FEE_ATTEMPT_TTL_SEC))
        fee_attempt_settled_ttl = max(fee_attempt_ttl, int(self.FEE_ATTEMPT_SETTLED_TTL_SEC))

        def _parse_window_meta_dict(raw_val: Any) -> Dict[str, List[List[Any]]]:
            parsed_out: Dict[str, List[List[Any]]] = {}
            if not raw_val:
                return parsed_out
            try:
                raw_obj = json.loads(str(raw_val))
            except Exception:
                return parsed_out
            if not isinstance(raw_obj, dict):
                return parsed_out
            for fa_k, fa_list in raw_obj.items():
                if not isinstance(fa_k, str) or not isinstance(fa_list, list):
                    continue
                kept: List[List[Any]] = []
                for ent in fa_list:
                    if (
                        isinstance(ent, list)
                        and len(ent) == 3
                        and isinstance(ent[0], str)
                        and isinstance(ent[1], str)
                        and isinstance(ent[2], (int, float))
                        and not isinstance(ent[2], bool)
                    ):
                        ts_i = int(ent[2])
                        if 0 <= (now_epoch - ts_i) <= frontier_ttl:
                            try:
                                d0 = dt.date.fromisoformat(ent[0])
                                d1 = dt.date.fromisoformat(ent[1])
                                span_d = (d1 - d0).days + 1
                                if 1 <= span_d <= 7:
                                    kept.append([ent[0], ent[1], ts_i])
                            except ValueError:
                                pass
                if kept:
                    parsed_out[fa_k] = kept[-frontier_max_entries:]
            return parsed_out

        def _coalesce_window_entries(entries: List[List[Any]]) -> List[List[Any]]:
            parsed_items: List[Tuple[dt.date, dt.date, int]] = []
            for ent in entries:
                try:
                    d0 = dt.date.fromisoformat(str(ent[0]))
                    d1 = dt.date.fromisoformat(str(ent[1]))
                    ts_i = int(ent[2])
                    if d0 <= d1 and (d1 - d0).days + 1 <= 7:
                        parsed_items.append((d0, d1, ts_i))
                except Exception:
                    continue
            if not parsed_items:
                return []
            parsed_items.sort(key=lambda t: (t[0], t[1]))
            merged: List[List[Any]] = []
            for d0, d1, ts_i in parsed_items:
                if merged:
                    p_s, p_e, p_ts = merged[-1]
                    if d0 <= p_e + dt.timedelta(days=1):
                        cand_end = max(p_e, d1)
                        if (cand_end - p_s).days + 1 <= 7:
                            merged[-1][1] = cand_end
                            merged[-1][2] = max(p_ts, ts_i)
                            continue
                merged.append([d0, d1, ts_i])
            merged.sort(key=lambda it: (it[2], it[0], it[1]))
            return [
                [it[0].isoformat(), it[1].isoformat(), int(it[2])]
                for it in merged[-frontier_max_entries:]
            ]

        def _parse_fee_attempted_meta_dict(
            raw_val: Any,
            verified_api_accounts: Optional[Iterable[str]] = None,
        ) -> Dict[str, Dict[str, int]]:
            return parse_active_webull_fee_attempted_dates(
                raw_val,
                now_epoch,
                verified_api_accounts=verified_api_accounts,
                recent_ttl_sec=fee_attempt_ttl,
                settled_ttl_sec=fee_attempt_settled_ttl,
            )

        def _is_window_covered_by_ranges(ws_s: str, we_s: str, ranges: Iterable[Tuple[str, str]]) -> bool:
            range_set = list(ranges)
            if (ws_s, we_s) in range_set:
                return True
            if not range_set:
                return False
            try:
                d_cur = dt.date.fromisoformat(ws_s)
                d_end = dt.date.fromisoformat(we_s)
            except ValueError:
                return False
            parsed_rngs: List[Tuple[dt.date, dt.date]] = []
            for r_s, r_e in range_set:
                try:
                    parsed_rngs.append((dt.date.fromisoformat(r_s), dt.date.fromisoformat(r_e)))
                except ValueError:
                    continue
            if not parsed_rngs:
                return False
            while d_cur <= d_end:
                if not any(rs <= d_cur <= re_d for rs, re_d in parsed_rngs):
                    return False
                d_cur += dt.timedelta(days=1)
            return True

        frontier_cache: Dict[str, List[List[Any]]] = {}
        incomplete_cache: Dict[str, List[List[Any]]] = {}
        attempted_fee_cache: Dict[str, Dict[str, int]] = {}
        needs_att_ver_reset = False
        try:
            f_conn = db._connect()
            try:
                f_row = f_conn.execute(
                    "SELECT meta_value FROM journal_meta WHERE meta_key = 'webull_synced_windows_v1'"
                ).fetchone()
                if f_row and f_row["meta_value"]:
                    frontier_cache = _parse_window_meta_dict(f_row["meta_value"])
                inc_row = f_conn.execute(
                    "SELECT meta_value FROM journal_meta WHERE meta_key = 'webull_incomplete_backfill_v1'"
                ).fetchone()
                if inc_row and inc_row["meta_value"]:
                    incomplete_cache = _parse_window_meta_dict(inc_row["meta_value"])
                if fee_backfill:
                    att_ver_row = f_conn.execute(
                        "SELECT meta_value FROM journal_meta WHERE meta_key = 'webull_fee_attempted_app_ver'"
                    ).fetchone()
                    stored_att_ver = str(att_ver_row["meta_value"] or "").strip() if att_ver_row else ""
                    if self._app_version and stored_att_ver != self._app_version:
                        attempted_fee_cache = {}
                        needs_att_ver_reset = True
                    else:
                        att_row = f_conn.execute(
                            "SELECT meta_value FROM journal_meta WHERE meta_key = 'webull_fee_attempted_dates_v1'"
                        ).fetchone()
                        if att_row and att_row["meta_value"]:
                            verified_wb_api_accts = db._query_active_webull_api_accounts(f_conn)
                            attempted_fee_cache = _parse_fee_attempted_meta_dict(
                                att_row["meta_value"],
                                verified_api_accounts=verified_wb_api_accts,
                            )
            finally:
                f_conn.close()
        except Exception:
            frontier_cache = {}
            incomplete_cache = {}
            attempted_fee_cache = {}

        if fee_backfill and needs_att_ver_reset and self._app_version:
            try:
                with db._write_lock:
                    rv_conn = db._connect()
                    try:
                        rv_conn.execute("BEGIN IMMEDIATE;")
                        rv_conn.execute(
                            "DELETE FROM journal_meta WHERE meta_key = 'webull_fee_attempted_dates_v1'"
                        )
                        rv_conn.execute(
                            """
                            INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc)
                            VALUES ('webull_fee_attempted_app_ver', ?, ?)
                            """,
                            (self._app_version, now_utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")),
                        )
                        rv_conn.execute("COMMIT;")
                    except Exception:
                        try:
                            if rv_conn.in_transaction:
                                rv_conn.execute("ROLLBACK;")
                        except Exception:
                            pass
                    finally:
                        rv_conn.close()
            except Exception:
                pass

        # Targeted 58d fee backfill: keep targeted fill dates (`include_placed_dates=False`) strictly
        # separated from query cluster dates (which include each unattempted fill's placed_et_d or
        # `max(max_api_start_d, td - 1d)` fallback even when placed_et_d itself is in `att_active_set`,
        # strictly clamped to `[max_api_start_str .. yesterday_et_str]`).
        fee_target_dates_by_acct: Dict[str, List[str]] = {}
        fee_required_query_dates_by_acct: Dict[str, Dict[str, set[str]]] = {}
        fee_clusters_by_acct: Dict[str, List[Tuple[str, str]]] = {}
        fee_backfill_dates_targeted = 0
        fee_backfill_dates_remaining = 0
        if fee_backfill:
            missing_fill_by_acct = db.get_missing_webull_fee_dates(
                max_api_start_str, yesterday_et_str, include_placed_dates=False
            )
            fill_to_query_by_acct = db.get_missing_webull_fee_fill_to_placed_dates(
                max_api_start_str, yesterday_et_str
            )
            for a_ent in target_accounts:
                c_key = str(a_ent["account"]).strip().upper()
                att_active_set = set(attempted_fee_cache.get(c_key, {}).keys())
                target_fill_ds = sorted(
                    d for d in missing_fill_by_acct.get(c_key, set())
                    if max_api_start_str <= d <= yesterday_et_str and d not in att_active_set
                )
                fee_target_dates_by_acct[c_key] = target_fill_ds
                fee_backfill_dates_targeted += len(target_fill_ds)
                query_ds_set: set[str] = set()
                req_map: Dict[str, set[str]] = {}
                acct_qmap = fill_to_query_by_acct.get(c_key, {})
                for td in target_fill_ds:
                    q_for_td = {
                        qd
                        for qd in (set(acct_qmap.get(td, ())) | {td})
                        if max_api_start_str <= qd <= yesterday_et_str
                    }
                    req_map[td] = q_for_td
                    query_ds_set.update(q_for_td)
                fee_required_query_dates_by_acct[c_key] = req_map
                clusters: List[Tuple[str, str]] = []
                c_start_d: Optional[dt.date] = None
                c_end_d: Optional[dt.date] = None
                for ds in sorted(query_ds_set):
                    d_obj = dt.date.fromisoformat(ds)
                    if c_start_d is None:
                        c_start_d = d_obj
                        c_end_d = d_obj
                    elif (d_obj - c_start_d).days <= 5:
                        c_end_d = d_obj
                    else:
                        clusters.append((c_start_d.isoformat(), c_end_d.isoformat()))
                        c_start_d = d_obj
                        c_end_d = d_obj
                if c_start_d is not None and c_end_d is not None:
                    clusters.append((c_start_d.isoformat(), c_end_d.isoformat()))
                fee_clusters_by_acct[c_key] = clusters
            fee_backfill_dates_remaining = fee_backfill_dates_targeted

            if fee_backfill_dates_targeted == 0:
                zero_stats: Dict[str, Any] = {
                    "accounts_attempted": 0,
                    "accounts_succeeded": 0,
                    "accounts_skipped": 0,
                    "orders_fetched": 0,
                    "pages_fetched": 0,
                    "windows_count": 0,
                    "skipped_incomplete_windows": 0,
                    "skipped_incomplete_days": 0,
                    "resumed_skipped_windows": 0,
                    "prioritized_incomplete_windows": 0,
                    "api_version": "unknown",
                    "w0_mode": "explicit_backfill",
                    "w0_floor_stopped": False,
                    "w0_includes_today_et": False,
                    "rate_limited": False,
                    "partial_history": False,
                    "pending_partials_count": 0,
                    "token_state": str(token_ctx.get("state") or "missing")[:24],
                    "token_sdk_status": str(token_ctx.get("sdk_status") or "").upper()[:24],
                    "fee_backfill": True,
                    "retried_429_count": 0,
                    "first_429_page_idx": -1,
                    "cooldown_sleep_sec_total": 0.0,
                    "fee_backfill_dates_targeted": 0,
                    "fee_backfill_dates_remaining": 0,
                    "explicit_floor_stops": 0,
                }
                zero_res: Dict[str, Any] = {
                    "ok": True,
                    "broker": self.broker_name,
                    "status": "synced",
                    "enforcer_running": enforcer_open,
                    "lookback_days": days_clamped,
                    "discovered_accounts": discovered_public,
                    "synced_accounts": [],
                    "skipped_accounts": [],
                    "partial_history": False,
                    "partial_reasons": [],
                    "partial_reason_codes": [],
                    "sync_stats": zero_stats,
                    "message": "Webull 58d fee backfill: no eligible missing-fee dates remain to fetch.",
                    "new_fills": 0,
                    "upgraded_fills": 0,
                    "price_upgraded_fills": 0,
                    "skipped_fills": 0,
                    "quarantined_added": 0,
                    "warnings": list(pre_warnings),
                    "warnings_count": len(pre_warnings),
                    "pending_partials": [],
                    "pending_partials_count": 0,
                }
                if rekeyed_info:
                    zero_res["rekeyed_account"] = rekeyed_info
                return zero_res

        newly_completed_frontier: Dict[str, List[Tuple[str, str]]] = collections.defaultdict(list)
        incomplete_updates_by_acct: Dict[str, List[Tuple[str, str]]] = {}
        clean_fee_days_by_acct: Dict[str, set[str]] = {}
        acct_fee_partial_by_acct: Dict[str, bool] = {}
        resumed_skipped_windows = 0
        prioritized_incomplete_windows = 0
        any_w0_floor_stopped = False
        w0_last_mode = "explicit_backfill" if fee_backfill else "omitted_dates"

        all_execs: List[Dict[str, Any]] = []
        all_quarantined: List[Dict[str, Any]] = []
        all_pending_partials: List[Dict[str, Any]] = []
        warnings: List[str] = list(pre_warnings)
        partial_history = False
        rate_limited = False
        enforcer_became_live_flag = False
        any_http_200 = False
        accounts_attempted_cnt = 0
        succeeded_accounts = 0
        auth_failed_accounts = 0
        last_auth_code = 401
        last_auth_raw_code = 401
        last_auth_payload: Any = None
        last_auth_meta: Dict[str, Any] = {}
        abort_all_accounts = False

        confirmed_api_ver: Optional[str] = None
        retry_429_budget_enforcer: int = 1
        synced_account_keys: List[str] = []
        skipped_account_keys: List[str] = []
        queried_accounts: List[str] = []
        auth_failed_account_keys: set[str] = set()
        enforcer_yielded_accounts: set[str] = set()
        pending_from_by_acct: Dict[str, str] = {}
        obs_open_floor_by_acct: Dict[str, str] = {}
        scanned_open_floor_by_acct: Dict[str, str] = {}
        rate_limited_skipped_labels: List[str] = []
        partial_reasons: List[str] = []
        partial_reason_codes: List[str] = []
        stale_400_404_candidates: List[Tuple[str, int, str]] = []
        total_pages_fetched = 0
        total_orders_fetched = 0
        completed_windows_total = 0
        skipped_incomplete_windows = 0
        skipped_incomplete_days_wb = 0
        max_total_pages = int(
            self.MAX_TOTAL_PAGES_ENFORCER if started_with_enforcer_open else self.MAX_TOTAL_PAGES_IDLE
        )
        windows_planned_count = (
            sum(len(v) for v in fee_clusters_by_acct.values()) if fee_backfill else len(windows)
        )

        def _add_partial_code(acct_ord: str, reason_code: str) -> None:
            tag = f"{acct_ord}:{reason_code}" if acct_ord else reason_code
            if tag not in partial_reason_codes and len(partial_reason_codes) < 20:
                partial_reason_codes.append(tag)

        for acct_idx, acct_entry in enumerate(target_accounts):
            acct_ord = f"acct_{acct_idx + 1}"
            raw_aid = acct_entry["raw_id"]
            canon_acct = acct_entry["account"]
            acct_label = acct_entry.get("label") or canon_acct

            if fee_backfill and not fee_clusters_by_acct.get(canon_acct):
                # Skip accounts with zero missing-fee target dates without marking them skipped
                continue

            if abort_all_accounts or rate_limited:
                rem_abort_labels: List[str] = []
                for rem_off, rem_a in enumerate(target_accounts[acct_idx:]):
                    rem_k = rem_a["account"]
                    if fee_backfill and not fee_clusters_by_acct.get(rem_k):
                        continue
                    rem_ord = f"acct_{acct_idx + rem_off + 1}"
                    rem_lbl = rem_a.get("label") or rem_k
                    if rem_k not in skipped_account_keys:
                        skipped_account_keys.append(rem_k)
                    if rate_limited:
                        if rem_lbl not in rate_limited_skipped_labels:
                            rate_limited_skipped_labels.append(rem_lbl)
                        _add_partial_code(rem_ord, "rate_limited_skipped")
                    elif abort_all_accounts and succeeded_accounts > 0:
                        if rem_lbl not in rem_abort_labels:
                            rem_abort_labels.append(rem_lbl)
                        _add_partial_code(rem_ord, "aborted_remaining")
                if rem_abort_labels:
                    shown_ab = ", ".join(rem_abort_labels[:3])
                    more_ab = f" (+{len(rem_abort_labels) - 3} more)" if len(rem_abort_labels) > 3 else ""
                    partial_reasons.append(f"skipped {shown_ab}{more_ab}")
                break

            accounts_attempted_cnt += 1
            if canon_acct not in queried_accounts:
                queried_accounts.append(canon_acct)
            acct_open_floor = str(
                (plan.get("per_account_open_floor_et") or {}).get(str(canon_acct).strip().upper()) or ""
            ).strip()
            if days_clamped >= int(self.WINDOW_DAYS):
                acct_w0_floor_et_str = floor_14d_str
            elif acct_open_floor:
                acct_w0_floor_et_str = max(floor_14d_str, min(start_et_str, acct_open_floor))
            else:
                acct_w0_floor_et_str = start_et_str
            w0_eff_scanned_floor = ""
            raw_orders_by_key: "collections.OrderedDict[str, Dict[str, Any]]" = collections.OrderedDict()
            anon_idx = 0
            api_ver = confirmed_api_ver or "v2"
            acct_failed_auth = False
            acct_had_200 = False
            acct_completed_cleanly = True
            acct_non200_code: Optional[int] = None
            acct_biz_err_label: Optional[str] = None
            acct_budget_exhausted = False
            acct_time_budget_exhausted = False
            acct_enforcer_became_live = False
            acct_rate_limited = False
            incomplete_win_ranges: List[Tuple[str, str]] = []
            acct_completed_settled: List[Tuple[str, str]] = []
            acct_completed_fee_windows: List[Tuple[str, str]] = []
            acct_completed_frontier = {
                (ent[0], ent[1]) for ent in frontier_cache.get(canon_acct, [])
            }

            if fee_backfill:
                acct_windows: List[Tuple[str, str]] = list(fee_clusters_by_acct.get(canon_acct, []))
            else:
                # For multi-window backfills (e.g. 58d), prioritize previously incomplete older windows
                # immediately after Window 0 so interrupted backfills finish older gaps first on resume,
                # deduplicating by date-range coverage so multi-day shifted windows never amplify 429s.
                acct_windows = list(windows)
                if len(windows) > 1:
                    w0_pair = windows[0]
                    raw_prio_cands: List[Tuple[str, str]] = []
                    for inc_ent in incomplete_cache.get(canon_acct, []):
                        i_ws, i_we = str(inc_ent[0]), str(inc_ent[1])
                        if i_we > settled_cutoff_str or i_we < start_et_str or i_we >= w0_pair[0]:
                            continue
                        eff_ws = max(i_ws, start_et_str)
                        if eff_ws > i_we:
                            continue
                        raw_prio_cands.append((eff_ws, i_we))
                    raw_prio_cands.sort(key=lambda p: (p[1], p[0]), reverse=True)
                    prio_older: List[Tuple[str, str]] = []
                    prio_cov: List[Tuple[str, str]] = list(acct_completed_frontier)
                    for eff_ws, i_we in raw_prio_cands:
                        if _is_window_covered_by_ranges(eff_ws, i_we, prio_cov):
                            continue
                        prio_older.append((eff_ws, i_we))
                        prio_cov.append((eff_ws, i_we))
                    if prio_older:
                        prioritized_incomplete_windows += len(prio_older)
                        tail_wins = [
                            w_pair
                            for w_pair in windows[1:]
                            if not _is_window_covered_by_ranges(w_pair[0], w_pair[1], prio_older)
                        ]
                        acct_windows = [w0_pair] + prio_older + tail_wins

            for win_idx, (win_start, win_end) in enumerate(acct_windows):
                covered_now = acct_completed_frontier | set(acct_completed_settled)
                if (
                    not fee_backfill
                    and win_idx >= 1
                    and win_end <= settled_cutoff_str
                    and _is_window_covered_by_ranges(win_start, win_end, covered_now)
                ):
                    resumed_skipped_windows += 1
                    continue

                if (
                    rate_limited
                    or acct_failed_auth
                    or abort_all_accounts
                    or acct_budget_exhausted
                    or acct_time_budget_exhausted
                ):
                    for rem_ws, rem_we in acct_windows[win_idx:]:
                        if (
                            not fee_backfill
                            and rem_we <= settled_cutoff_str
                            and _is_window_covered_by_ranges(rem_ws, rem_we, covered_now)
                        ):
                            resumed_skipped_windows += 1
                            continue
                        incomplete_win_ranges.append((rem_ws, rem_we))
                        skipped_incomplete_windows += 1
                    break

                if not started_with_enforcer_open and vclock_sec >= float(self.MAX_SYNC_WALL_SEC_IDLE):
                    acct_time_budget_exhausted = True
                    abort_all_accounts = True
                    partial_history = True
                    acct_completed_cleanly = False
                    _add_partial_code(acct_ord, "time_budget")
                    prog_msg = (
                        f"Saved progress through {completed_windows_total} window(s) — click again to continue older history."
                    )
                    partial_reasons.append(prog_msg)
                    warnings.append(
                        f"Webull sync reached {int(self.MAX_SYNC_WALL_SEC_IDLE)}s time budget. {prog_msg}"
                    )
                    for rem_ws, rem_we in acct_windows[win_idx:]:
                        if (
                            not fee_backfill
                            and rem_we <= settled_cutoff_str
                            and _is_window_covered_by_ranges(rem_ws, rem_we, covered_now)
                        ):
                            resumed_skipped_windows += 1
                            continue
                        incomplete_win_ranges.append((rem_ws, rem_we))
                        skipped_incomplete_windows += 1
                    break

                win_lbl = f"window {win_idx + 1}/{len(acct_windows)}"
                if fee_backfill:
                    _emit_progress(f"Backfilling Webull fees — {win_lbl} ({win_start}..{win_end})...")
                elif len(acct_windows) > 1:
                    _emit_progress(f"Syncing Webull history — {win_lbl} ({win_start}..{win_end})...")

                win_orders: "collections.OrderedDict[str, Dict[str, Any]]" = collections.OrderedDict()
                win_complete = False
                w0_last_has_more = True
                cursor: Optional[str] = None
                seen_cursors: set[str] = set()
                page_idx = 0
                page_429_retries = 0
                w0_fallback_stage = 0
                skip_next_pre_wait = False

                while True:
                    abort_why = _check_abort()
                    if abort_why:
                        partial_history = True
                        acct_completed_cleanly = False
                        abort_all_accounts = True
                        if abort_why == "enforcer_became_live":
                            enforcer_became_live_flag = True
                            acct_enforcer_became_live = True
                            partial_reasons.append("PnL Enforcer opened — paused Webull sync")
                            warnings.append(
                                "PnL Enforcer became active mid-sync; paused Webull sync and saved completed window(s)."
                            )
                        else:
                            partial_reasons.append(f"{acct_label} sync aborted")
                        _add_partial_code(acct_ord, abort_why)
                        break

                    if total_pages_fetched >= max_total_pages:
                        acct_budget_exhausted = True
                        abort_all_accounts = True
                        partial_history = True
                        acct_completed_cleanly = False
                        _add_partial_code(acct_ord, "page_cap")
                        if completed_windows_total > 0:
                            prog_cap = (
                                f"Saved progress through {completed_windows_total} window(s) — click again to continue older history."
                            )
                            partial_reasons.append(f"{acct_label} hit {max_total_pages}-page budget ({prog_cap})")
                            warnings.append(
                                f"Webull window {win_start}..{win_end} on {acct_label} hit {max_total_pages}-page safety budget. {prog_cap}"
                            )
                        else:
                            partial_reasons.append(f"{acct_label} hit {max_total_pages}-page budget")
                            warnings.append(
                                f"Webull window {win_start}..{win_end} on {acct_label} hit {max_total_pages}-page safety budget; "
                                "withheld incomplete window(s) — export a Webull CSV for ultra-high-frequency backfill."
                            )
                        break

                    if skip_next_pre_wait:
                        skip_next_pre_wait = False
                    else:
                        pace_abort = _pace_before_request(
                            win_lbl if (fee_backfill or len(acct_windows) > 1) else ""
                        )
                        if pace_abort:
                            partial_history = True
                            acct_completed_cleanly = False
                            abort_all_accounts = True
                            if pace_abort == "enforcer_became_live":
                                enforcer_became_live_flag = True
                                acct_enforcer_became_live = True
                                partial_reasons.append("PnL Enforcer opened — paused Webull sync")
                                warnings.append(
                                    "PnL Enforcer became active mid-sync; paused Webull sync and saved completed window(s)."
                                )
                            else:
                                partial_reasons.append(f"{acct_label} sync aborted")
                            _add_partial_code(acct_ord, pace_abort)
                            break

                    req_w0_mode: Optional[str] = None
                    if api_ver == "v2":
                        if not fee_backfill and win_idx == 0:
                            if w0_fallback_stage == 0:
                                q_params: Dict[str, Any] = {
                                    "account_id": raw_aid,
                                    "page_size": 100,
                                }
                                req_w0_mode = "omitted_dates"
                            elif w0_fallback_stage == 1:
                                pad1_s = (dt.date.fromisoformat(win_end) + dt.timedelta(days=1)).isoformat()
                                q_params = {
                                    "account_id": raw_aid,
                                    "page_size": 100,
                                    "start_date": win_start,
                                    "end_date": pad1_s,
                                }
                                req_w0_mode = "fallback_explicit"
                            else:
                                q_params = {
                                    "account_id": raw_aid,
                                    "page_size": 100,
                                    "start_date": win_start,
                                    "end_date": win_end,
                                }
                                req_w0_mode = "fallback_explicit"
                        else:
                            ws_d = dt.date.fromisoformat(win_start)
                            we_d = dt.date.fromisoformat(win_end)
                            pad_end_d = min(today_et_d, we_d + dt.timedelta(days=2))
                            if pad_end_d <= ws_d:
                                pad_end_d = ws_d + dt.timedelta(days=1)
                            q_params = {
                                "account_id": raw_aid,
                                "page_size": 100,
                                "start_date": ws_d.isoformat(),
                                "end_date": pad_end_d.isoformat(),
                            }
                        if cursor:
                            q_params["last_client_order_id"] = cursor
                    else:
                        if fee_backfill or win_idx >= 1:
                            v3_pad_end = f"{(dt.date.fromisoformat(win_end) + dt.timedelta(days=1)).isoformat()}T05:59:59Z"
                            v3_end_s = min(v3_pad_end, now_utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ"))
                        else:
                            v3_end_s = f"{win_end}T23:59:59Z"
                            req_w0_mode = "v3_iso"
                        q_params = {
                            "account_id": raw_aid,
                            "start_time": f"{win_start}T00:00:00Z",
                            "end_time": v3_end_s,
                        }
                        if cursor:
                            q_params["pagination_key"] = cursor

                    req_meta: Dict[str, Any] = {}
                    _record_dispatch()
                    was_tok_retried = bool(token_ctx.get("retried"))
                    t_call0 = time.monotonic() if (self._sleep_fn is time.sleep and should_pace) else None
                    try:
                        st_code, payload = self._http_get_with_token_retry(
                            "/trading/orders/historical-orders/list",
                            q_params,
                            app_key,
                            app_secret,
                            api_ver,
                            token_ctx,
                            pace_sec,
                            extra_secrets,
                            meta_out=req_meta,
                            abort_on_enforcer_live=(not started_with_enforcer_open),
                        )
                    except _WebullEnforcerLiveAbort:
                        if t_call0 is not None:
                            vclock_sec += max(0.0, time.monotonic() - t_call0)
                        partial_history = True
                        acct_completed_cleanly = False
                        abort_all_accounts = True
                        enforcer_became_live_flag = True
                        acct_enforcer_became_live = True
                        partial_reasons.append("PnL Enforcer opened — paused Webull sync")
                        warnings.append(
                            "PnL Enforcer became active mid-sync; paused Webull sync and saved completed window(s)."
                        )
                        _add_partial_code(acct_ord, "enforcer_became_live")
                        break
                    except Exception as exc:
                        if t_call0 is not None:
                            vclock_sec += max(0.0, time.monotonic() - t_call0)
                        warnings.append(
                            f"Webull orders network error on {acct_label} ({win_start}..{win_end}): {_format_transport_exc(exc, extra_secrets)}"
                        )
                        partial_history = True
                        acct_completed_cleanly = False
                        partial_reasons.append(f"{acct_label} network error")
                        _add_partial_code(acct_ord, "network_error")
                        break
                    if t_call0 is not None:
                        vclock_sec += max(0.0, time.monotonic() - t_call0)
                    if not was_tok_retried and token_ctx.get("retried"):
                        _record_dispatch()

                    raw_http_code = st_code
                    if st_code == 200:
                        biz = _inspect_webull_http200_business_error(
                            payload,
                            data_keys=_WEBULL_ORDER_DATA_LIST_KEYS,
                            extra_secrets=extra_secrets,
                        )
                        if biz is not None:
                            if biz["kind"] == "rate_limited":
                                st_code = 429
                            elif biz["kind"] == "auth_failed":
                                st_code = int(biz["virtual_status"])
                            else:
                                code_u = str(biz.get("err_code") or "").upper()
                                mirror_c = str(biz.get("mirror_code") or "").strip()
                                if (
                                    api_ver == "v2"
                                    and page_idx == 0
                                    and confirmed_api_ver is None
                                    and (
                                        mirror_c == "404"
                                        or any(
                                            t in code_u
                                            for t in ("PATH_NOT_FOUND", "ROUTE_NOT_FOUND", "ENDPOINT_NOT_FOUND")
                                        )
                                    )
                                ):
                                    api_ver = "v3"
                                    continue
                                if (
                                    not fee_backfill
                                    and api_ver == "v2"
                                    and win_idx == 0
                                    and page_idx == 0
                                    and w0_fallback_stage < 2
                                    and (
                                        mirror_c == "400"
                                        or any(
                                            t in code_u
                                            for t in ("PARAM", "DATE", "INVALID_ARGUMENT", "BAD_REQUEST")
                                        )
                                    )
                                ):
                                    w0_fallback_stage += 1
                                    continue
                                ec_b = str(biz.get("err_code") or biz.get("mirror_code") or "").strip()
                                em_b = str(biz.get("err_msg") or "").strip()
                                if ec_b and em_b:
                                    det = f" ({_redact_sensitive(f'{ec_b}: {em_b}', extra_secrets)})"
                                elif ec_b or em_b:
                                    det = f" ({_redact_sensitive(ec_b or em_b, extra_secrets)})"
                                else:
                                    det = ""
                                warnings.append(
                                    f"Webull historical-orders returned API error{det} on {acct_label} for {win_start}..{win_end}"
                                )
                                partial_history = True
                                acct_completed_cleanly = False
                                acct_biz_err_label = f"{acct_label} returned Webull API error"
                                _add_partial_code(acct_ord, "api_error_200")
                                break

                    if st_code == 404 and api_ver == "v2" and page_idx == 0 and confirmed_api_ver is None:
                        # Automatic one-time fallback to Webull OpenAPI v3 historical orders contract
                        api_ver = "v3"
                        continue

                    if (
                        not fee_backfill
                        and api_ver == "v2"
                        and win_idx == 0
                        and page_idx == 0
                        and st_code in (400, 417)
                        and w0_fallback_stage < 2
                    ):
                        # Automatic paced fallback if a gateway rejects omitted dates (or tomorrow end_date)
                        w0_fallback_stage += 1
                        continue

                    if st_code == 429:
                        if first_429_page_idx is None:
                            first_429_page_idx = total_pages_fetched
                        raw_ra = req_meta.get("retry_after_sec")
                        ra_val = (
                            float(raw_ra)
                            if (isinstance(raw_ra, (int, float)) and not isinstance(raw_ra, bool))
                            else None
                        )
                        if started_with_enforcer_open:
                            max_ra_cap = 8.0
                            can_retry_enforcer = (
                                retry_429_budget_enforcer > 0
                                and acct_idx == 0
                                and not (ra_val is not None and ra_val > max_ra_cap)
                            )
                            if can_retry_enforcer:
                                retry_429_budget_enforcer -= 1
                                retried_429_count += 1
                                min_backoff = 2.0 * float(pace_sec)
                                backoff_wait = max(ra_val if ra_val is not None else 0.0, min_backoff)
                                win_wait_429 = (
                                    max(0.0, (req_timestamps[0] + float(self.ROLLING_QUOTA_WINDOW_SEC)) - vclock_sec)
                                    if len(req_timestamps) >= max(1, int(self.ROLLING_QUOTA_MAX_REQS))
                                    else 0.0
                                )
                                sleep_wait = max(backoff_wait, win_wait_429)
                                v_before_cd = vclock_sec
                                cd_abort = _sleep_interruptible(sleep_wait)
                                cooldown_sleep_sec_total += max(0.0, vclock_sec - v_before_cd)
                                if cd_abort:
                                    partial_history = True
                                    acct_completed_cleanly = False
                                    abort_all_accounts = True
                                    partial_reasons.append(f"{acct_label} sync aborted")
                                    _add_partial_code(acct_ord, cd_abort)
                                    break
                                skip_next_pre_wait = True
                                continue
                        else:
                            max_ra_cap = float(self.MAX_RETRY_AFTER_IDLE_SEC)
                            max_retries_idle = max(0, int(self.MAX_PAGE_429_RETRIES_IDLE))
                            if page_429_retries < max_retries_idle and (ra_val is None or ra_val <= max_ra_cap):
                                sched = self.IDLE_429_BACKOFF_SCHEDULE_SEC or (12.0, 32.0, 62.0)
                                sched_wait = float(sched[min(page_429_retries, len(sched) - 1)])
                                if page_429_retries == 0 and ra_val is not None and 0.0 < ra_val <= max_ra_cap:
                                    backoff_wait = max(ra_val, 2.5)
                                else:
                                    backoff_wait = max(ra_val if ra_val is not None else 0.0, sched_wait)
                                win_wait_429 = (
                                    max(0.0, (req_timestamps[0] + float(self.ROLLING_QUOTA_WINDOW_SEC)) - vclock_sec)
                                    if len(req_timestamps) >= max(1, int(self.ROLLING_QUOTA_MAX_REQS))
                                    else 0.0
                                )
                                sleep_wait = max(backoff_wait, win_wait_429)
                                if (cooldown_sleep_sec_total + sleep_wait) <= float(self.MAX_COOLDOWN_SLEEP_TOTAL_SEC):
                                    page_429_retries += 1
                                    retried_429_count += 1
                                    post_429_pace_floor = max(
                                        post_429_pace_floor, float(self.POST_429_PACE_FLOOR_SEC)
                                    )
                                    _emit_progress(
                                        f"Webull rate-limit cooldown — waiting {int(round(sleep_wait))}s "
                                        f"(retry {page_429_retries}/{max_retries_idle})..."
                                    )
                                    v_before_cd = vclock_sec
                                    cd_abort = _sleep_interruptible(sleep_wait)
                                    cooldown_sleep_sec_total += max(0.0, vclock_sec - v_before_cd)
                                    if cd_abort:
                                        partial_history = True
                                        acct_completed_cleanly = False
                                        abort_all_accounts = True
                                        if cd_abort == "enforcer_became_live":
                                            enforcer_became_live_flag = True
                                            acct_enforcer_became_live = True
                                            partial_reasons.append("PnL Enforcer opened — paused Webull sync")
                                            warnings.append(
                                                "PnL Enforcer became active during Webull rate-limit cooldown; paused sync and saved completed window(s)."
                                            )
                                        else:
                                            partial_reasons.append(f"{acct_label} sync aborted")
                                        _add_partial_code(acct_ord, cd_abort)
                                        break
                                    skip_next_pre_wait = True
                                    continue

                        rate_limited = True
                        acct_rate_limited = True
                        partial_history = True
                        acct_completed_cleanly = False
                        _add_partial_code(acct_ord, "rate_limited_pagination")
                        rl_sfx = " to protect live PnL Enforcer" if started_with_enforcer_open else ""
                        ra_note = (
                            f" (Retry-After {int(round(ra_val))}s)"
                            if (ra_val is not None and ra_val > max_ra_cap)
                            else ""
                        )
                        warnings.append(
                            f"Webull rate limit reached (HTTP 429{ra_note}); stopped pagination immediately{rl_sfx}."
                        )
                        break

                    if st_code in (401, 403):
                        acct_failed_auth = True
                        acct_completed_cleanly = False
                        auth_failed_accounts += 1
                        last_auth_code = st_code
                        last_auth_raw_code = raw_http_code
                        last_auth_payload = payload
                        last_auth_meta = dict(req_meta)
                        if _is_webull_invalid_token_error(
                            raw_http_code, payload, extra_secrets, allow_http200=True
                        ):
                            # Key-level 2FA token failure: abort immediately rather than firing redundant 401s per account
                            abort_all_accounts = True
                            if succeeded_accounts > 0:
                                partial_history = True
                                partial_reasons.append(f"{acct_label} returned HTTP {st_code}")
                                _add_partial_code(acct_ord, f"http_{st_code}")
                                warnings.append(
                                    _format_webull_auth_error(
                                        st_code,
                                        payload,
                                        standalone_mode=self.standalone_mode,
                                        token_info=token_ctx,
                                        extra_secrets=extra_secrets,
                                        transport_meta=last_auth_meta,
                                        app_key_masked=key_masked,
                                        config_display=cfg_disp,
                                        app_version=self._app_version,
                                        divergence_hint=div_hint,
                                    )
                                )
                        elif len(target_accounts) > 1:
                            partial_history = True
                            partial_reasons.append(f"{acct_label} returned HTTP {st_code}")
                            _add_partial_code(acct_ord, f"http_{st_code}")
                            warnings.append(
                                f"Webull returned HTTP {st_code} on {acct_label}; skipped that account."
                            )
                        break

                    if st_code != 200:
                        warnings.append(
                            f"Webull historical-orders returned HTTP {st_code} on {acct_label} for {win_start}..{win_end}"
                        )
                        partial_history = True
                        acct_completed_cleanly = False
                        acct_non200_code = st_code
                        break

                    page_429_retries = 0
                    any_http_200 = True
                    acct_had_200 = True
                    total_pages_fetched += 1
                    if confirmed_api_ver is None:
                        confirmed_api_ver = api_ver
                    if not fee_backfill and win_idx == 0 and req_w0_mode:
                        w0_last_mode = req_w0_mode
                    orders_page, next_cursor, has_more = _extract_webull_orders_page(
                        payload, api_version=api_ver, page_size=100
                    )
                    w0_last_has_more = bool(has_more)
                    for ord_obj in orders_page:
                        if not isinstance(ord_obj, dict):
                            continue
                        oid_k = _extract_webull_container_key_or_cursor(ord_obj)
                        if oid_k:
                            win_orders[oid_k] = ord_obj
                        else:
                            anon_idx += 1
                            win_orders[f"_anon_{anon_idx}"] = ord_obj

                    cur_page_idx = page_idx
                    page_idx += 1
                    if not has_more:
                        win_complete = True
                        break
                    if (
                        not fee_backfill
                        and win_idx == 0
                        and api_ver == "v2"
                        and w0_fallback_stage == 0
                        and orders_page
                    ):
                        # Safeguard #1: If Webull v2 omitted-date default returns > requested lookback of
                        # newest-first history with more pages remaining, stop cleanly once an entire page
                        # has max activity date older than `acct_w0_floor_et_str` so we commit in-window fills
                        # without paging into HTTP 429 or page_cap.
                        unwrapped_pg = _unwrap_webull_orders([x for x in orders_page if isinstance(x, dict)])
                        if unwrapped_pg:
                            all_below_floor = True
                            for uo in unwrapped_pg:
                                max_et = _max_webull_order_activity_et_date(uo)
                                if not max_et or max_et >= acct_w0_floor_et_str:
                                    all_below_floor = False
                                    break
                            if all_below_floor:
                                any_w0_floor_stopped = True
                                win_complete = True
                                break
                    if (
                        api_ver == "v2"
                        and (fee_backfill or win_idx >= 1 or w0_fallback_stage > 0)
                        and cur_page_idx >= 1
                        and orders_page
                    ):
                        # Explicit-window v2 overflow floor-stop: if Webull ignores start_date and
                        # overflows past `win_start - 1d` on page 1+, stop cleanly and commit the window.
                        exp_floor_str = (dt.date.fromisoformat(win_start) - dt.timedelta(days=1)).isoformat()
                        unwrapped_exp = _unwrap_webull_orders([x for x in orders_page if isinstance(x, dict)])
                        if unwrapped_exp:
                            all_below_exp = True
                            for uo in unwrapped_exp:
                                max_et = _max_webull_order_activity_et_date(uo)
                                if not max_et or max_et >= exp_floor_str:
                                    all_below_exp = False
                                    break
                            if all_below_exp:
                                explicit_floor_stops += 1
                                win_complete = True
                                break
                    if not next_cursor:
                        partial_history = True
                        acct_completed_cleanly = False
                        partial_reasons.append(f"{acct_label} missing pagination cursor")
                        _add_partial_code(acct_ord, "missing_cursor")
                        warnings.append(
                            f"Webull window {win_start}..{win_end} on {acct_label} reported more pages with no cursor; withheld incomplete window."
                        )
                        break
                    if next_cursor in seen_cursors:
                        partial_history = True
                        acct_completed_cleanly = False
                        partial_reasons.append(f"{acct_label} pagination cursor loop")
                        _add_partial_code(acct_ord, "cursor_loop")
                        warnings.append(
                            f"Webull window {win_start}..{win_end} on {acct_label} returned a repeated pagination cursor; withheld incomplete window."
                        )
                        break
                    seen_cursors.add(next_cursor)
                    cursor = next_cursor

                if win_complete:
                    completed_windows_total += 1
                    for wk, wv in win_orders.items():
                        raw_orders_by_key[wk] = wv
                    if not fee_backfill and win_idx == 0:
                        if api_ver == "v2" and w0_fallback_stage == 0:
                            w0_eff_scanned_floor = (
                                floor_14d_str if (not w0_last_has_more) else acct_w0_floor_et_str
                            )
                        else:
                            w0_eff_scanned_floor = max(win_start, start_et_str)
                    if fee_backfill:
                        acct_completed_fee_windows.append((win_start, win_end))
                    if (fee_backfill or win_idx >= 1) and win_end <= settled_cutoff_str:
                        acct_completed_settled.append((win_start, win_end))
                else:
                    # Never ingest half-paginated orders from an incomplete/capped/errored window
                    skipped_incomplete_windows += 1
                    if (
                        not fee_backfill
                        and len(windows) > 1
                        and page_idx >= 3
                        and win_end <= settled_cutoff_str
                    ):
                        ws_bi = dt.date.fromisoformat(win_start)
                        we_bi = dt.date.fromisoformat(win_end)
                        if ws_bi < we_bi:
                            mid_bi = ws_bi + dt.timedelta(days=(we_bi - ws_bi).days // 2)
                            incomplete_win_ranges.append(((mid_bi + dt.timedelta(days=1)).isoformat(), win_end))
                            incomplete_win_ranges.append((win_start, mid_bi.isoformat()))
                        else:
                            incomplete_win_ranges.append((win_start, win_end))
                    else:
                        incomplete_win_ranges.append((win_start, win_end))

            if acct_failed_auth:
                auth_failed_account_keys.add(canon_acct)
                if canon_acct not in skipped_account_keys:
                    skipped_account_keys.append(canon_acct)
                continue

            if not acct_had_200:
                if (
                    (started_with_enforcer_open or enforcer_became_live_flag)
                    and (acct_enforcer_became_live or acct_budget_exhausted or acct_rate_limited)
                ):
                    enforcer_yielded_accounts.add(canon_acct)
                if canon_acct not in skipped_account_keys:
                    skipped_account_keys.append(canon_acct)
                if rate_limited and acct_label not in rate_limited_skipped_labels:
                    rate_limited_skipped_labels.append(acct_label)
                elif acct_biz_err_label is not None:
                    if acct_biz_err_label not in partial_reasons:
                        partial_reasons.append(acct_biz_err_label)
                elif acct_non200_code in (400, 404):
                    stale_400_404_candidates.append((acct_label, acct_non200_code, acct_ord))
                elif acct_non200_code is not None:
                    partial_reasons.append(f"{acct_label} returned HTTP {acct_non200_code}")
                    _add_partial_code(acct_ord, f"http_{acct_non200_code}")
                continue

            total_orders_fetched += len(raw_orders_by_key)
            succeeded_accounts += 1
            if acct_biz_err_label is not None and acct_biz_err_label not in partial_reasons:
                partial_reasons.append(acct_biz_err_label)
            if acct_non200_code is not None:
                partial_reasons.append(f"{acct_label} returned HTTP {acct_non200_code}")
                _add_partial_code(acct_ord, f"http_{acct_non200_code}")

            parsed_execs, parsed_quar, parsed_partials, parse_warns, had_ord_err = _parse_webull_api_orders(
                list(raw_orders_by_key.values()),
                canon_acct=canon_acct,
                min_trade_date_et=start_et_str,
                today_et_str=today_et_str,
            )
            parsed_quar = [q for q in parsed_quar if str(q.get("trade_date_et") or "") >= start_et_str]

            # Exclude ET dates overlapping any incomplete UTC window `[ws - 1d .. we]` so 00:00Z prior-evening
            # fills split across a failed window boundary never ingest a half-sliced day.
            wb_incomplete_et_days: set[str] = set()
            for ws_s, we_s in incomplete_win_ranges:
                try:
                    d_lo = dt.date.fromisoformat(ws_s) - dt.timedelta(days=1)
                    d_hi = dt.date.fromisoformat(we_s)
                    cur_d = d_lo
                    while cur_d <= d_hi:
                        wb_incomplete_et_days.add(cur_d.isoformat())
                        cur_d += dt.timedelta(days=1)
                except ValueError:
                    pass

            if wb_incomplete_et_days:
                withheld_et_days = {
                    str(e.get("trade_date_et") or "")
                    for e in parsed_execs
                    if str(e.get("trade_date_et") or "") in wb_incomplete_et_days
                }
                if withheld_et_days:
                    skipped_incomplete_days_wb += len(withheld_et_days)
                    sorted_wd = sorted(withheld_et_days)
                    shown_wd = ", ".join(sorted_wd[:4])
                    more_wd = f" (+{len(sorted_wd) - 4} more)" if len(sorted_wd) > 4 else ""
                    warnings.append(
                        f"Webull sync withheld {len(sorted_wd)} boundary incomplete day(s) on {acct_label} ({shown_wd}{more_wd}) to prevent partial-day position splits."
                    )
                parsed_execs = [e for e in parsed_execs if str(e.get("trade_date_et") or "") not in wb_incomplete_et_days]
                parsed_quar = [q for q in parsed_quar if str(q.get("trade_date_et") or "") not in wb_incomplete_et_days]
                parsed_partials = [
                    p for p in parsed_partials if str(p.get("trade_date_et") or "") not in wb_incomplete_et_days
                ]

            if fee_backfill:
                # H4 Seam Isolation: keep ONLY fills/quarantines/partials whose ET date falls strictly
                # inside cleanly completed `[ws .. we]` fee-backfill clusters (minus any withheld days),
                # preventing `ws - 1d` or `we + 1d..2d` pad-day bleed when neighboring dates were skipped.
                completed_fee_et_days: set[str] = set()
                for fw_s, fw_e in acct_completed_fee_windows:
                    try:
                        fd_cur = dt.date.fromisoformat(fw_s)
                        fd_end = dt.date.fromisoformat(fw_e)
                        while fd_cur <= fd_end:
                            completed_fee_et_days.add(fd_cur.isoformat())
                            fd_cur += dt.timedelta(days=1)
                    except ValueError:
                        pass
                completed_fee_et_days -= wb_incomplete_et_days
                parsed_execs = [
                    e for e in parsed_execs if str(e.get("trade_date_et") or "") in completed_fee_et_days
                ]
                parsed_quar = [
                    q for q in parsed_quar if str(q.get("trade_date_et") or "") in completed_fee_et_days
                ]
                parsed_partials = [
                    p for p in parsed_partials if str(p.get("trade_date_et") or "") in completed_fee_et_days
                ]
                if not had_ord_err and completed_fee_et_days:
                    clean_fee_days_by_acct[canon_acct] = set(completed_fee_et_days)
                    acct_fee_partial_by_acct[canon_acct] = bool(incomplete_win_ranges)

            if had_ord_err:
                partial_history = True
                partial_reasons.append(f"{acct_label} skipped malformed order(s)")
                _add_partial_code(acct_ord, "malformed_orders")
            else:
                for sw_s, sw_e in acct_completed_settled:
                    # Only advance frontier for settled logical windows `(sw_s, sw_e)` (never pad days)
                    # whose ET footprint survived `wb_incomplete_et_days` with zero boundary withholding!
                    overlap_incomp = False
                    if wb_incomplete_et_days:
                        try:
                            sd_cur = (
                                dt.date.fromisoformat(sw_s)
                                if fee_backfill
                                else (dt.date.fromisoformat(sw_s) - dt.timedelta(days=1))
                            )
                            sd_end = dt.date.fromisoformat(sw_e)
                            while sd_cur <= sd_end:
                                if sd_cur.isoformat() in wb_incomplete_et_days:
                                    overlap_incomp = True
                                    break
                                sd_cur += dt.timedelta(days=1)
                        except ValueError:
                            overlap_incomp = True
                    if not overlap_incomp:
                        newly_completed_frontier[canon_acct].append((sw_s, sw_e))
            if not fee_backfill and len(windows) > 1:
                raw_older_incomp = sorted(
                    [(i_ws, i_we) for i_ws, i_we in incomplete_win_ranges if i_we <= settled_cutoff_str],
                    key=lambda p: (p[1], p[0]),
                    reverse=True,
                )
                older_incomp_dedup: List[Tuple[str, str]] = []
                for i_ws, i_we in raw_older_incomp:
                    if not _is_window_covered_by_ranges(i_ws, i_we, older_incomp_dedup):
                        older_incomp_dedup.append((i_ws, i_we))
                if not had_ord_err or older_incomp_dedup:
                    incomplete_updates_by_acct[canon_acct] = older_incomp_dedup
            if acct_completed_cleanly and not had_ord_err and canon_acct not in synced_account_keys:
                synced_account_keys.append(canon_acct)
            if not fee_backfill:
                open_dates_acct: List[str] = []
                for uo_open in _unwrap_webull_orders(list(raw_orders_by_key.values())):
                    if not isinstance(uo_open, dict):
                        continue
                    st_u = normalize_webull_status(uo_open.get("status") or uo_open.get("order_status"))
                    if st_u in WEBULL_TERMINAL_STATUSES or st_u in WEBULL_REPLACED_STATUSES:
                        continue
                    cand_open_ds: List[str] = []
                    p_ts_open = _first_parseable_webull_timestamp(uo_open, _WEBULL_PLACE_TIME_KEYS)
                    if p_ts_open is not None and p_ts_open[2]:
                        cand_open_ds.append(p_ts_open[2])
                    for sub_k in ("legs", "items"):
                        sub_lst = uo_open.get(sub_k)
                        if isinstance(sub_lst, list):
                            for sub_el in sub_lst:
                                if isinstance(sub_el, dict):
                                    sp_ts = _first_parseable_webull_timestamp(sub_el, _WEBULL_PLACE_TIME_KEYS)
                                    if sp_ts is not None and sp_ts[2]:
                                        cand_open_ds.append(sp_ts[2])
                    if not cand_open_ds:
                        act_d = _max_webull_order_activity_et_date(uo_open)
                        if act_d:
                            cand_open_ds.append(act_d)
                    if cand_open_ds:
                        oldest_uo_d = min(cand_open_ds)
                        if oldest_uo_d <= today_et_str:
                            open_dates_acct.append(max(floor_14d_str, oldest_uo_d))
                if open_dates_acct:
                    obs_open_floor_by_acct[canon_acct] = min(open_dates_acct)

                pend_dates_acct = [
                    str(p.get("trade_date_et") or "").strip()
                    for p in parsed_partials
                    if str(p.get("trade_date_et") or "").strip()
                    and floor_7d_str <= str(p.get("trade_date_et") or "").strip() <= today_et_str
                    and not (
                        str(p.get("trade_date_et") or "").strip() < today_et_str
                        and normalize_webull_status(p.get("status")) in WEBULL_REPLACED_STATUSES
                    )
                ]
                if pend_dates_acct:
                    pending_from_by_acct[canon_acct] = min(pend_dates_acct)

                if w0_eff_scanned_floor and not had_ord_err:
                    scanned_open_floor_by_acct[canon_acct] = w0_eff_scanned_floor

                if (
                    not (acct_completed_cleanly and not had_ord_err)
                    and (started_with_enforcer_open or enforcer_became_live_flag)
                    and (acct_enforcer_became_live or acct_budget_exhausted or acct_rate_limited)
                ):
                    enforcer_yielded_accounts.add(canon_acct)
            all_execs.extend(parsed_execs)
            all_quarantined.extend(parsed_quar)
            all_pending_partials.extend(parsed_partials)
            warnings.extend([_redact_sensitive(w, extra_secrets) for w in parse_warns])

        wb_sync_stats: Dict[str, Any] = {
            "accounts_attempted": accounts_attempted_cnt if fee_backfill else len(target_accounts),
            "accounts_succeeded": succeeded_accounts,
            "accounts_skipped": len(skipped_account_keys),
            "orders_fetched": total_orders_fetched,
            "pages_fetched": total_pages_fetched,
            "windows_count": windows_planned_count,
            "skipped_incomplete_windows": skipped_incomplete_windows,
            "skipped_incomplete_days": skipped_incomplete_days_wb,
            "resumed_skipped_windows": resumed_skipped_windows,
            "prioritized_incomplete_windows": prioritized_incomplete_windows,
            "api_version": str(confirmed_api_ver or "unknown"),
            "w0_mode": "explicit_backfill" if fee_backfill else ("v3_iso" if confirmed_api_ver == "v3" else w0_last_mode),
            "w0_floor_stopped": bool(any_w0_floor_stopped),
            "w0_includes_today_et": bool(
                any(str(e.get("trade_date_et") or "") == today_et_str for e in all_execs)
            ),
            "rate_limited": bool(rate_limited),
            "partial_history": bool(partial_history),
            "pending_partials_count": len(all_pending_partials),
            "token_state": str(token_ctx.get("state") or "missing")[:24],
            "token_sdk_status": str(token_ctx.get("sdk_status") or "").upper()[:24],
            "fee_backfill": bool(fee_backfill),
            "retried_429_count": int(retried_429_count),
            "first_429_page_idx": int(first_429_page_idx) if first_429_page_idx is not None else -1,
            "cooldown_sleep_sec_total": round(float(cooldown_sleep_sec_total), 2),
            "fee_backfill_dates_targeted": int(fee_backfill_dates_targeted),
            "fee_backfill_dates_remaining": int(fee_backfill_dates_remaining),
            "explicit_floor_stops": int(explicit_floor_stops),
        }
        with self._diag_meta_lock:
            merged_wb = dict(self._last_diag_meta)
            merged_wb.update(
                {
                    "token_state": wb_sync_stats["token_state"],
                    "token_sdk_status": wb_sync_stats["token_sdk_status"],
                    "dual_config_diverged": bool(divergence_info),
                    "account_count": len(discovered_public),
                }
            )
            self._last_diag_meta = merged_wb

        if token_ctx["warnings"]:
            for tw in token_ctx["warnings"]:
                if tw not in warnings:
                    warnings.append(tw)

        if succeeded_accounts == 0 and auth_failed_accounts > 0:
            auth_res: Dict[str, Any] = {
                "ok": False,
                "broker": self.broker_name,
                "status": "auth_failed",
                "enforcer_running": enforcer_open,
                "lookback_days": days_clamped,
                "sync_stats": wb_sync_stats,
                "message": _format_webull_auth_error(
                    last_auth_code,
                    last_auth_payload,
                    standalone_mode=self.standalone_mode,
                    token_info=token_ctx,
                    extra_secrets=extra_secrets,
                    transport_meta=last_auth_meta,
                    app_key_masked=key_masked,
                    config_display=cfg_disp,
                    app_version=self._app_version,
                    divergence_hint=div_hint,
                ),
                "auth_diagnostics": _build_webull_auth_diagnostics(
                    http_code=last_auth_raw_code,
                    payload=last_auth_payload,
                    transport_meta=last_auth_meta,
                    standalone_mode=self.standalone_mode,
                    app_key_masked=key_masked,
                    config_display=cfg_disp,
                    token_info=token_ctx,
                    dual_config_diverged=bool(divergence_info),
                    extra_secrets=extra_secrets,
                ),
                "new_fills": 0,
                "skipped_fills": 0,
                "upgraded_fills": 0,
            }
            if divergence_info:
                auth_res["dual_config_divergence"] = {
                    "active_display": divergence_info["active_display"],
                    "active_key_masked": divergence_info["active_key_masked"],
                    "other_display": divergence_info["other_display"],
                    "other_key_masked": divergence_info["other_key_masked"],
                }
            return auth_res

        attempted_for_wm = [
            a
            for a in queried_accounts
            if a not in auth_failed_account_keys and a not in enforcer_yielded_accounts
        ]

        if not any_http_200:
            if not fee_backfill and attempted_for_wm:
                try:
                    db.record_broker_sync_watermarks(
                        attempted_accounts=attempted_for_wm,
                        clean_accounts=[],
                        start_et_str=start_et_str,
                        sync_started_et=today_et_str,
                        sync_started_utc=sync_started_utc,
                        days_clamped=days_clamped,
                        app_version=self._app_version,
                    )
                except Exception:
                    pass
            fail_status = (
                "enforcer_live"
                if enforcer_became_live_flag
                else ("rate_limited" if rate_limited else "network_error")
            )
            sync_warns = warnings[len(pre_warnings):]
            first_warn = (
                sync_warns[0]
                if sync_warns
                else (warnings[0] if warnings else "Webull historical-orders sync failed (no HTTP 200 responses).")
            )
            return {
                "ok": False,
                "broker": self.broker_name,
                "status": fail_status,
                "enforcer_running": enforcer_open or enforcer_became_live_flag,
                "lookback_days": days_clamped,
                "discovered_accounts": discovered_public,
                "synced_accounts": [],
                "skipped_accounts": skipped_account_keys,
                "partial_reason_codes": list(partial_reason_codes),
                "sync_stats": wb_sync_stats,
                "message": first_warn,
                "new_fills": 0,
                "skipped_fills": 0,
                "upgraded_fills": 0,
                "warnings": warnings,
                "warnings_count": len(warnings),
            }

        if stale_400_404_candidates:
            for s_lbl, s_code, s_ord in stale_400_404_candidates:
                warnings.append(
                    f"{s_lbl} returned HTTP {s_code} while other Webull account(s) succeeded — "
                    "looks like a stale PnL Enforcer account entry; uncheck it in Settings > Webull Sync."
                )
                partial_reasons.append(
                    f"{s_lbl} HTTP {s_code} (looks like a stale PnL Enforcer account entry — uncheck in Settings > Webull Sync)"
                )
                _add_partial_code(s_ord, "stale_enforcer_entry")

        if rate_limited:
            if rate_limited_skipped_labels:
                shown_skips = ", ".join(rate_limited_skipped_labels[:3])
                more_sfx = (
                    f" (+{len(rate_limited_skipped_labels) - 3} more)"
                    if len(rate_limited_skipped_labels) > 3
                    else ""
                )
                partial_reasons.insert(0, f"HTTP 429 rate limit — skipped {shown_skips}{more_sfx}")
            else:
                partial_reasons.insert(0, "HTTP 429 rate limit — stopped pagination early")

        clean_partial_reasons: List[str] = []
        for pr in partial_reasons:
            clean_pr = _redact_sensitive(pr, extra_secrets).strip()
            if clean_pr and clean_pr not in clean_partial_reasons:
                clean_partial_reasons.append(clean_pr)

        all_execs.sort(key=lambda e: e.get("_sort_key") or (0, 0, ""))

        # Warn if any incoming Webull API fill already exists under a DIFFERENT `WEBULL_*` account bucket
        cross_acct_warns = db.check_cross_account_webull_twins(all_execs)
        if cross_acct_warns:
            warnings.extend(cross_acct_warns)

        summary = db.ingest_executions(
            executions=all_execs,
            quarantined=all_quarantined,
            source_label="webull_api",
            target_ref=f"webull_sync_{days_clamped}d",
            files_scanned=0,
            warnings=warnings,
        )

        post_heal_info = summary.pop("webull_post_heal", None)
        if isinstance(post_heal_info, dict) and int(post_heal_info.get("healed_duplicates") or 0) > 0:
            for hk in (
                "healed_duplicates",
                "tier0_placed_matches",
                "tier0b_placed_fallback_matches",
                "tier1_exec_time_matches",
                "tier1a_exec_time_matches",
                "tier1b_exec_time_matches",
                "tier1c_subpenny_60s_matches",
                "tier1d_amended_60s_matches",
                "tier2_same_day_matches",
                "subpenny_price_matches",
            ):
                hv = int(post_heal_info.get(hk) or 0)
                if hv > 0:
                    wb_sync_stats[hk] = hv

        # Re-query remaining missing-fee dates after ingest (and post-ingest heal) over the exact
        # targeted fill-date set so targeted -> remaining is strictly apples-to-apples.
        remaining_missing_after_ingest: Dict[str, set[str]] = {}
        if fee_backfill:
            remaining_missing_after_ingest = db.get_missing_webull_fee_dates(
                max_api_start_str, yesterday_et_str, include_placed_dates=False
            )
            fee_backfill_dates_remaining = sum(
                len(set(fee_target_dates_by_acct.get(a_k, ())) & remaining_missing_after_ingest.get(a_k, set()))
                for a_k in fee_target_dates_by_acct.keys()
            )
            wb_sync_stats["fee_backfill_dates_remaining"] = int(fee_backfill_dates_remaining)

        if newly_completed_frontier or (not fee_backfill and incomplete_updates_by_acct) or (fee_backfill and clean_fee_days_by_acct):
            try:
                with db._write_lock:
                    fw_conn = db._connect()
                    try:
                        fw_conn.execute("BEGIN IMMEDIATE;")
                        ts_meta_iso = now_utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                        cur_f_row = fw_conn.execute(
                            "SELECT meta_value FROM journal_meta WHERE meta_key = 'webull_synced_windows_v1'"
                        ).fetchone()
                        fresh_frontier = _parse_window_meta_dict(cur_f_row["meta_value"]) if cur_f_row else {}
                        for fa_k, win_pairs in newly_completed_frontier.items():
                            existing_map = {
                                (ent[0], ent[1]): int(ent[2])
                                for ent in fresh_frontier.get(fa_k, [])
                            }
                            for f_ws, f_we in win_pairs:
                                existing_map[(f_ws, f_we)] = now_epoch
                            raw_f_entries = [[k[0], k[1], ts_v] for k, ts_v in existing_map.items()]
                            fresh_frontier[fa_k] = _coalesce_window_entries(raw_f_entries)
                        if newly_completed_frontier:
                            fw_conn.execute(
                                """
                                INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc)
                                VALUES ('webull_synced_windows_v1', ?, ?)
                                """,
                                (json.dumps(fresh_frontier, separators=(",", ":")), ts_meta_iso),
                            )

                        if not fee_backfill and (incomplete_updates_by_acct or newly_completed_frontier):
                            cur_inc_row = fw_conn.execute(
                                "SELECT meta_value FROM journal_meta WHERE meta_key = 'webull_incomplete_backfill_v1'"
                            ).fetchone()
                            fresh_incomplete = _parse_window_meta_dict(cur_inc_row["meta_value"]) if cur_inc_row else {}
                            for fa_k, inc_pairs in incomplete_updates_by_acct.items():
                                done_ranges = {(ent[0], ent[1]) for ent in fresh_frontier.get(fa_k, [])}
                                # Preserve saved incomplete ranges strictly older than this sync's lookback
                                # ONLY while still inside Webull's 58-day max API horizon (`>= max_api_start_str`),
                                # so a 30d sync keeps unfinished days 31..58 gaps while a clean 58d sync prunes rolled-off days.
                                preserved_older = [
                                    ent
                                    for ent in fresh_incomplete.get(fa_k, [])
                                    if max_api_start_str <= str(ent[1]) < start_et_str
                                    and not _is_window_covered_by_ranges(str(ent[0]), str(ent[1]), done_ranges)
                                ]
                                combined_cands: List[List[Any]] = [
                                    [ws, we, now_epoch]
                                    for ws, we in inc_pairs
                                    if not _is_window_covered_by_ranges(ws, we, done_ranges)
                                ] + preserved_older
                                combined_cands.sort(key=lambda e: (str(e[1]), str(e[0])), reverse=True)
                                dedup_kept: List[List[Any]] = []
                                kept_pairs: List[Tuple[str, str]] = []
                                for ent in combined_cands:
                                    ew_s, ew_e = str(ent[0]), str(ent[1])
                                    if not _is_window_covered_by_ranges(ew_s, ew_e, kept_pairs):
                                        dedup_kept.append(ent)
                                        kept_pairs.append((ew_s, ew_e))
                                if dedup_kept:
                                    fresh_incomplete[fa_k] = dedup_kept[:frontier_max_entries]
                                else:
                                    fresh_incomplete.pop(fa_k, None)
                            for fa_k in list(fresh_incomplete.keys()):
                                if fa_k in newly_completed_frontier and fa_k not in incomplete_updates_by_acct:
                                    done_ranges = {(ent[0], ent[1]) for ent in fresh_frontier.get(fa_k, [])}
                                    pruned = [
                                        ent
                                        for ent in fresh_incomplete[fa_k]
                                        if not _is_window_covered_by_ranges(ent[0], ent[1], done_ranges)
                                    ]
                                    if pruned:
                                        fresh_incomplete[fa_k] = pruned[:frontier_max_entries]
                                    else:
                                        fresh_incomplete.pop(fa_k, None)
                            fw_conn.execute(
                                """
                                INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc)
                                VALUES ('webull_incomplete_backfill_v1', ?, ?)
                                """,
                                (json.dumps(fresh_incomplete, separators=(",", ":")), ts_meta_iso),
                            )

                        if fee_backfill and clean_fee_days_by_acct:
                            verified_wb_api_accts_post = db._query_active_webull_api_accounts(fw_conn)
                            cur_att_row = fw_conn.execute(
                                "SELECT meta_value FROM journal_meta WHERE meta_key = 'webull_fee_attempted_dates_v1'"
                            ).fetchone()
                            fresh_attempted = (
                                _parse_fee_attempted_meta_dict(
                                    cur_att_row["meta_value"],
                                    verified_api_accounts=verified_wb_api_accts_post,
                                )
                                if cur_att_row
                                else {}
                            )
                            for fa_k, clean_days in clean_fee_days_by_acct.items():
                                target_set = set(fee_target_dates_by_acct.get(fa_k, ()))
                                req_q_map = fee_required_query_dates_by_acct.get(fa_k, {})
                                rem_for_acct = remaining_missing_after_ingest.get(fa_k, set())
                                acct_att = dict(fresh_attempted.get(fa_k, {}))
                                for d_c in clean_days:
                                    if d_c not in target_set:
                                        continue
                                    if d_c in rem_for_acct:
                                        req_ds = req_q_map.get(d_c) or {d_c}
                                        if req_ds.issubset(clean_days):
                                            acct_att[d_c] = now_epoch
                                    else:
                                        acct_att.pop(d_c, None)
                                if acct_att:
                                    fresh_attempted[fa_k] = acct_att
                                else:
                                    fresh_attempted.pop(fa_k, None)
                            if fresh_attempted:
                                fw_conn.execute(
                                    """
                                    INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc)
                                    VALUES ('webull_fee_attempted_dates_v1', ?, ?)
                                    """,
                                    (json.dumps(fresh_attempted, separators=(",", ":")), ts_meta_iso),
                                )
                            else:
                                fw_conn.execute(
                                    "DELETE FROM journal_meta WHERE meta_key = 'webull_fee_attempted_dates_v1'"
                                )
                            if self._app_version:
                                fw_conn.execute(
                                    """
                                    INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc)
                                    VALUES ('webull_fee_attempted_app_ver', ?, ?)
                                    """,
                                    (self._app_version, ts_meta_iso),
                                )

                        fw_conn.execute("COMMIT;")
                    except Exception:
                        try:
                            if fw_conn.in_transaction:
                                fw_conn.execute("ROLLBACK;")
                        except Exception:
                            pass
                    finally:
                        fw_conn.close()
            except Exception:
                pass

        if not fee_backfill and attempted_for_wm:
            try:
                db.record_broker_sync_watermarks(
                    attempted_accounts=attempted_for_wm,
                    clean_accounts=list(synced_account_keys),
                    start_et_str=start_et_str,
                    sync_started_et=today_et_str,
                    sync_started_utc=sync_started_utc,
                    days_clamped=days_clamped,
                    app_version=self._app_version,
                    pending_from_by_acct=pending_from_by_acct,
                    obs_open_floor_by_acct=obs_open_floor_by_acct,
                    scanned_open_floor_by_acct=scanned_open_floor_by_acct,
                )
            except Exception:
                pass
        summary["partial_history"] = partial_history
        summary["pending_partials"] = all_pending_partials[:25]
        summary["pending_partials_count"] = len(all_pending_partials)
        if rekeyed_info:
            summary["rekeyed_account"] = rekeyed_info

        partial_sfx = (
            f" ({len(all_pending_partials)} working partial order(s) deferred until terminal)"
            if all_pending_partials
            else ""
        )
        if partial_history:
            if clean_partial_reasons:
                reason_joined = "; ".join(clean_partial_reasons)
                if len(reason_joined) > 160:
                    reason_joined = reason_joined[:157].rstrip() + "..."
                trunc_sfx = f" [partial history: {reason_joined}]"
            else:
                trunc_sfx = " [partial history — see warnings]"
        else:
            trunc_sfx = ""
        warn_sfx = f" [{len(summary['warnings'])} warning(s)]" if summary["warnings"] else ""
        status_code = "partial_rate_limited" if rate_limited else ("partial_synced" if partial_history else "synced")
        fee_upg_parts = [f"{summary['upgraded_fills']} fee-upgraded"]
        if summary.get("price_upgraded_fills"):
            fee_upg_parts.append(f"{summary['price_upgraded_fills']} price-upgraded")
        ok_res: Dict[str, Any] = {
            "ok": not (rate_limited and summary["new_fills"] == 0 and not all_execs),
            "broker": self.broker_name,
            "status": status_code,
            "enforcer_running": enforcer_open or enforcer_became_live_flag,
            "lookback_days": days_clamped,
            "discovered_accounts": discovered_public,
            "synced_accounts": synced_account_keys,
            "skipped_accounts": skipped_account_keys,
            "partial_reasons": clean_partial_reasons,
            "partial_reason_codes": list(partial_reason_codes),
            "sync_stats": wb_sync_stats,
            "message": (
                f"Webull sync complete ({days_clamped}d window): "
                f"{summary['new_fills']} new fills, "
                f"{', '.join(fee_upg_parts)}, "
                f"{summary['skipped_fills']} duplicates skipped{partial_sfx}.{trunc_sfx}{warn_sfx}"
            ),
            **summary,
        }
        if divergence_info:
            ok_res["dual_config_divergence"] = {
                "active_display": divergence_info["active_display"],
                "active_key_masked": divergence_info["active_key_masked"],
                "other_display": divergence_info["other_display"],
                "other_key_masked": divergence_info["other_key_masked"],
            }
        return ok_res

    def get_marketdata_latch_identities(self) -> Tuple[str, str]:
        """Returns `(entitlement_hash, token_401_hash)` for Webull market-data circuit breaking:
          - `entitlement_hash` keys on `(mode, app_key, app_secret)` only, so routine 2FA `token.txt`
            rotations do NOT reset a missing-quote-plan `403` latch.
          - `token_401_hash` additionally incorporates `sha256(active_2fa_token)` so refreshing
            `token.txt` clears a 2FA `401` latch immediately."""
        creds = self._load_readonly_credentials()
        if not creds.get("ready"):
            return "", ""
        app_key = str(creds.get("app_key") or "")
        app_secret = str(creds.get("app_secret") or "")
        if not app_key or not app_secret:
            return "", ""
        mode_tag = "standalone" if self.standalone_mode else "enforcer_readonly"
        ent_hash = hashlib.sha256(f"{mode_tag}|{app_key}|{app_secret}".encode("utf-8")).hexdigest()
        tok_ctx = self._init_token_context(app_key, [])
        tok_val = str(tok_ctx.get("token") or "")
        tok_digest = hashlib.sha256(tok_val.encode("utf-8")).hexdigest() if tok_val else "none"
        tok_401_hash = hashlib.sha256(f"{mode_tag}|{app_key}|{app_secret}|{tok_digest}".encode("utf-8")).hexdigest()
        return ent_hash, tok_401_hash

    def fetch_intraday_1m_bars(
        self,
        symbol: str,
        trade_date_et: str,
        *,
        manual: bool = False,
        disabled_accounts: Optional[Iterable[str]] = None,
        known_accounts: Optional[Iterable[str]] = None,
        interval_min: int = 1,
        start_date_et: Optional[str] = None,
        symbol_candidates: Optional[Sequence[str]] = None,
        probe_budget: Optional[List[int]] = None,
        bar_count: Optional[int] = None,
        max_pages: int = 3,
        categories: Optional[Sequence[str]] = None,
        end_utc_override: Optional[int] = None,
        on_http_dispatch_fn: Optional[Callable[[], None]] = None,
        accept_any_entitled_bar: bool = False,
    ) -> Dict[str, Any]:
        """Fetches intraday (`1m`, `5m`, or `15m`) US equity/ETF bars via Webull OpenAPI v3
        read-only batch query `POST /market-data/stocks/bars/list`.
        Safety guarantees:
          - Hard live PnL Enforcer guard checked BEFORE any HTTP call, retry, probe, and page.
          - Fresh isolated per-call `token_ctx` (never mutates trade-sync state).
          - Zero HTTP calls on cash-index symbols (`$SPX`, `$NDX`, etc.).
          - Non-starving `probe_budget` (default `[4]`): caps unproductive probes only; productive
            `HTTP 200` multi-page backward pagination (`max_pages = 3`, ms `end_time` cursor) is
            never starved and immediately memoizes `(wire_sym, category)` in `_WEBULL_SYMBOL_WIRE_MEMO`.
          - Historical `end_time` anchoring (`end_utc_excl <= now`) with single `count="1"`
            existence probe disambiguation on unmemoized `0`-bar responses.
          - Hardened 4-bucket failure precedence (`token_401`/`ip_whitelist` -> strict
            `symbol_or_category_miss` -> `entitlement` -> `unknown_non_latching` with non-stranding
            page-0 category fallback).
          - Accepts ISO-8601 (`+0000` / `Z`) and Unix `s`/`ms` timestamps (`time`/`timestamp`/
            `bar_time`/`timestring`) + string OHLCV numbers across batch/flat/symbol-map envelopes.
          - Keeps `"bars"` strictly `[start_utc, end_utc_excl)` (`trade_date_et`), while also
            collecting multi-day `"lookback_bars"` + `"incomplete_prior_dates"` when `start_date_et < trade_date_et`."""
        iv_min = int(interval_min)
        if iv_min not in (1, 5, 15):
            raise ValueError(f"Unsupported Webull bar interval_min={interval_min!r} (expected 1, 5, or 15).")
        wb_timespan, default_bar_count_limit = {1: ("M1", 1200), 5: ("M5", 1200), 15: ("M15", 1200)}[iv_min]
        bar_count_limit = (
            max(1, min(1200, int(bar_count)))
            if bar_count is not None
            else default_bar_count_limit
        )
        eff_max_pages = max(1, min(3, int(max_pages)))
        step_sec = iv_min * 60
        if self._is_enforcer_open():
            return {
                "ok": False,
                "entitlement_ok": False,
                "broker": self.broker_name,
                "http_status": 0,
                "reason": "enforcer_live_paused",
                "enforcer_running": True,
                "bars": [],
                "lookback_bars": [],
                "incomplete_prior_dates": [],
                "is_complete": False,
                "latch_eligible": False,
                "latch_kind": "",
                "latch_identity": "",
                "retry_after_sec": None,
                "subtitle": "Webull 1m bars paused while PnL Enforcer is live — showing Execution Map.",
            }

        sym = normalize_bar_cache_symbol(symbol)
        if sym.startswith("$") or sym in _ALLOWED_INDEX_CACHE_SYMBOLS:
            idx_name = sym.lstrip("$")
            return {
                "ok": False,
                "entitlement_ok": False,
                "broker": self.broker_name,
                "bar_interval_min": iv_min,
                "http_status": 0,
                "reason": "webull_index_unsupported",
                "enforcer_running": False,
                "bars": [],
                "lookback_bars": [],
                "incomplete_prior_dates": [],
                "is_complete": False,
                "latch_eligible": False,
                "latch_kind": "",
                "latch_identity": "",
                "retry_after_sec": None,
                "subtitle": f"Webull OpenAPI does not serve cash-index ({sym}) bars — import an {idx_name} CSV once or connect Schwab.",
            }

        if (" " in sym) or not is_equity_chart_symbol(sym):
            return {
                "ok": False,
                "entitlement_ok": False,
                "broker": self.broker_name,
                "http_status": 0,
                "reason": "option_contract",
                "enforcer_running": False,
                "bars": [],
                "lookback_bars": [],
                "incomplete_prior_dates": [],
                "is_complete": False,
                "latch_eligible": False,
                "latch_kind": "",
                "latch_identity": "",
                "retry_after_sec": None,
                "subtitle": "Option contract — showing Execution Map (use Import 1m CSV for option candles).",
            }

        start_utc, end_utc_excl, et_20_05_utc = et_date_utc_bounds(trade_date_et)
        win_start_utc = start_utc
        has_lookback_window = False
        if start_date_et is not None and str(start_date_et).strip():
            sd_clean = str(start_date_et).strip()
            ws_u, _, _ = et_date_utc_bounds(sd_clean)
            if sd_clean < trade_date_et:
                win_start_utc = ws_u
                has_lookback_window = True

        creds = self._load_readonly_credentials()
        if not creds.get("ready"):
            st_r = str(creds.get("status") or "not_configured")
            return {
                "ok": False,
                "entitlement_ok": False,
                "broker": self.broker_name,
                "http_status": 0,
                "reason": st_r,
                "enforcer_running": bool(creds.get("enforcer_running")),
                "bars": [],
                "lookback_bars": [],
                "incomplete_prior_dates": [],
                "is_complete": False,
                "latch_eligible": False,
                "latch_kind": "",
                "latch_identity": "",
                "retry_after_sec": None,
                "subtitle": str(creds.get("message") or "Webull OpenAPI keys not configured."),
            }

        disabled_set = set(normalize_disabled_sync_accounts(disabled_accounts))
        if known_accounts is not None:
            cfg_accts = [str(k).strip().upper() for k in known_accounts if str(k or "").strip()]
        else:
            cfg_accts = [str(a["account"]).strip().upper() for a in (creds.get("accounts") or []) if a.get("account")]
        if cfg_accts and set(cfg_accts).issubset(disabled_set):
            return {
                "ok": False,
                "entitlement_ok": False,
                "broker": self.broker_name,
                "http_status": 0,
                "reason": "all_accounts_disabled",
                "enforcer_running": False,
                "bars": [],
                "lookback_bars": [],
                "incomplete_prior_dates": [],
                "is_complete": False,
                "latch_eligible": False,
                "latch_kind": "",
                "latch_identity": "",
                "retry_after_sec": None,
                "subtitle": "Webull accounts are unchecked for sync — showing Execution Map.",
            }

        app_key: str = creds["app_key"]
        app_secret: str = creds["app_secret"]
        md_cred_tag = compute_webull_md_cred_tag(app_key, app_secret)
        cfg_disp: str = str(creds.get("config_display") or self._config_display_label())
        key_masked: str = mask_key_tail(app_key)
        extra_secrets: List[str] = [app_key, app_secret]
        token_ctx = self._init_token_context(app_key, extra_secrets)
        with self._diag_meta_lock:
            self._last_diag_meta["token_state"] = str(token_ctx.get("state") or "none")
            if token_ctx.get("sdk_status"):
                self._last_diag_meta["token_sdk_status"] = str(token_ctx["sdk_status"])
        ent_hash, _tok_401_hash = self.get_marketdata_latch_identities()

        def _finalize_res(res_d: Dict[str, Any]) -> Dict[str, Any]:
            tok_st_final = str(token_ctx.get("state") or "none")
            with self._diag_meta_lock:
                self._last_diag_meta["token_state"] = tok_st_final
                if token_ctx.get("sdk_status"):
                    self._last_diag_meta["token_sdk_status"] = str(token_ctx["sdk_status"])
            res_d["md_cred_tag"] = md_cred_tag
            res_d.setdefault("token_state", tok_st_final)
            return res_d

        # Build ordered `(wire_sym, category)` probes (`US_STOCK` first, then `US_ETF`, then share-class fallback)
        wire_syms: List[str] = []
        if symbol_candidates:
            for c_raw in symbol_candidates:
                c_s = str(c_raw or "").strip().upper()
                if c_s and is_equity_chart_symbol(c_s) and c_s not in wire_syms:
                    wire_syms.append(c_s)
        if not wire_syms:
            m_sc = re.fullmatch(r"([A-Z]{1,4})[./-]([A-Z])", sym)
            if m_sc:
                wire_syms = [f"{m_sc.group(1)}-{m_sc.group(2)}", f"{m_sc.group(1)}.{m_sc.group(2)}"]
            else:
                wire_syms = [sym]

        eff_categories: List[str] = []
        if categories:
            for raw_cat in categories:
                c_up = str(raw_cat or "").strip().upper()
                if c_up and c_up not in eff_categories:
                    eff_categories.append(c_up)
        if not eff_categories:
            eff_categories = ["US_STOCK", "US_ETF"]

        candidate_pairs: List[Tuple[str, str]] = []
        for ws in wire_syms:
            for cat in eff_categories:
                if (ws, cat) not in candidate_pairs:
                    candidate_pairs.append((ws, cat))

        memo_pair = _get_webull_wire_memo(sym)
        used_memo_pair: Optional[Tuple[str, str]] = None
        if memo_pair is not None and memo_pair in candidate_pairs:
            candidate_pairs.remove(memo_pair)
            candidate_pairs.insert(0, memo_pair)
            used_memo_pair = memo_pair

        budget_box: List[int] = (
            probe_budget
            if (isinstance(probe_budget, list) and len(probe_budget) >= 1)
            else [4]
        )

        def _spend_unproductive(cost: int = 1) -> None:
            budget_box[0] = max(0, int(budget_box[0]) - max(1, int(cost)))

        now_sec = int(time.time())
        anchor_historical = bool(end_utc_override is not None or end_utc_excl <= now_sec)
        should_pace = (not self._has_mock_transport()) or (self._sleep_fn is not time.sleep)
        day_bars_by_ts: Dict[int, Dict[str, Any]] = {}
        any_entitled_bars_by_ts: Dict[int, Dict[str, Any]] = {}
        lookback_bars_by_ts: Dict[int, Dict[str, Any]] = {}
        global_oldest_ts_sec: Optional[int] = None
        last_page_len = 0
        reached_before_day_start = False
        total_trans_retries = 0
        first_trans_err = ""
        saw_entitled_200 = False
        confirmed_category = False
        last_miss_http_status = 0
        last_miss_err_code = ""
        last_miss_body_shape = ""
        last_body_shape = ""
        last_bucket4_failure: Optional[Dict[str, Any]] = None
        any_http_sent = False

        for probe_idx, (wire_sym, wire_cat) in enumerate(candidate_pairs):
            if int(budget_box[0]) <= 0:
                break

            if any_http_sent:
                if should_pace:
                    self._sleep_fn(0.45)
                if self._is_enforcer_open():
                    return _finalize_res({
                        "ok": False,
                        "entitlement_ok": False,
                        "broker": self.broker_name,
                        "http_status": 0,
                        "reason": "enforcer_live_paused",
                        "enforcer_running": True,
                        "bars": [],
                        "lookback_bars": [],
                        "incomplete_prior_dates": [],
                        "is_complete": False,
                        "latch_eligible": False,
                        "latch_kind": "",
                        "latch_identity": "",
                        "retry_after_sec": None,
                        "subtitle": "Webull 1m bars paused while PnL Enforcer is live — showing Execution Map.",
                    })

            prev_oldest_us: Optional[int] = None
            next_end_time_ms: Optional[int] = None
            probe_got_bars = False
            probe_continue_next_pair = False

            for page_idx in range(eff_max_pages):
                if page_idx > 0:
                    if should_pace:
                        self._sleep_fn(0.45)
                    if self._is_enforcer_open():
                        return _finalize_res({
                            "ok": False,
                            "entitlement_ok": False,
                            "broker": self.broker_name,
                            "http_status": 0,
                            "reason": "enforcer_live_paused",
                            "enforcer_running": True,
                            "bars": [],
                            "lookback_bars": [],
                            "incomplete_prior_dates": [],
                            "is_complete": False,
                            "latch_eligible": False,
                            "latch_kind": "",
                            "latch_identity": "",
                            "retry_after_sec": None,
                            "subtitle": "Webull 1m bars paused while PnL Enforcer is live — showing Execution Map.",
                        })

                body_params: Dict[str, Any] = {
                    "symbols": [wire_sym],
                    "category": wire_cat,
                    "timespan": wb_timespan,
                    "count": str(bar_count_limit),
                    "trading_sessions": "PRE,RTH,ATH",
                }
                if page_idx == 0:
                    if end_utc_override is not None:
                        body_params["end_time"] = int(end_utc_override) * 1000
                    elif anchor_historical:
                        body_params["end_time"] = int(end_utc_excl * 1000 - 1)
                elif next_end_time_ms is not None:
                    body_params["end_time"] = int(next_end_time_ms)

                req_meta: Dict[str, Any] = {}
                prev_retry_gets = int(token_ctx.get("retry_gets") or 0)
                any_http_sent = True
                try:
                    st_code, payload = self._http_request_with_token_retry(
                        "/market-data/stocks/bars/list",
                        None,
                        app_key,
                        app_secret,
                        "v3",
                        token_ctx,
                        0.35,
                        extra_secrets,
                        method="POST",
                        body_params=body_params,
                        meta_out=req_meta,
                        retry_transient=True,
                        abort_on_enforcer_live=True,
                        on_http_dispatch_fn=on_http_dispatch_fn,
                    )
                except _WebullEnforcerLiveAbort:
                    return _finalize_res({
                        "ok": False,
                        "entitlement_ok": False,
                        "broker": self.broker_name,
                        "http_status": 0,
                        "reason": "enforcer_live_paused",
                        "enforcer_running": True,
                        "bars": [],
                        "lookback_bars": [],
                        "incomplete_prior_dates": [],
                        "is_complete": False,
                        "latch_eligible": False,
                        "latch_kind": "",
                        "latch_identity": "",
                        "retry_after_sec": None,
                        "subtitle": "Webull 1m bars paused while PnL Enforcer is live — showing Execution Map.",
                    })
                except Exception as exc:
                    err_detail = str(req_meta.get("error_detail") or _is_transient_transport_exc(exc)[1])
                    tot_r = total_trans_retries + int(req_meta.get("transient_retries") or 0)
                    return _finalize_res({
                        "ok": False,
                        "entitlement_ok": False,
                        "broker": self.broker_name,
                        "bar_interval_min": iv_min,
                        "http_status": 0,
                        "reason": "network_error",
                        "error_detail": err_detail,
                        "transient_retries": tot_r,
                        "first_transient_error": first_trans_err or str(req_meta.get("first_transient_error") or ""),
                        "enforcer_running": False,
                        "bars": [],
                        "lookback_bars": [],
                        "incomplete_prior_dates": [],
                        "is_complete": False,
                        "latch_eligible": False,
                        "latch_kind": "",
                        "latch_identity": "",
                        "retry_after_sec": None,
                        "subtitle": f"Webull market-data network error ({_format_transport_exc(exc, extra_secrets)}) — click Retry 1m Fetch or use Import 1m CSV.",
                    })
                delta_retry_gets = int(token_ctx.get("retry_gets") or 0) - prev_retry_gets
                if delta_retry_gets > 0:
                    _spend_unproductive(delta_retry_gets)
                total_trans_retries += int(req_meta.get("transient_retries") or 0)
                if not first_trans_err and req_meta.get("first_transient_error"):
                    first_trans_err = str(req_meta["first_transient_error"])

                if st_code == 429:
                    ra_s = req_meta.get("retry_after_sec")
                    ra_note = f" (retry in ~{int(round(ra_s))}s)" if isinstance(ra_s, (int, float)) else ""
                    return _finalize_res({
                        "ok": False,
                        "entitlement_ok": False,
                        "broker": self.broker_name,
                        "bar_interval_min": iv_min,
                        "http_status": 429,
                        "reason": "rate_limited",
                        "enforcer_running": False,
                        "bars": [],
                        "lookback_bars": [],
                        "incomplete_prior_dates": [],
                        "is_complete": False,
                        "latch_eligible": False,
                        "latch_kind": "",
                        "latch_identity": "",
                        "retry_after_sec": ra_s,
                        "subtitle": f"Webull market-data rate limit reached (HTTP 429){ra_note} — showing Execution Map.",
                    })

                raw_bars: Optional[List[Any]] = None
                unpack_kind = "ok"
                unpack_err_obj: Any = None
                if st_code == 200:
                    raw_bars, unpack_kind, unpack_err_obj, shape_code = _extract_webull_bars_from_payload(
                        payload, wire_sym, extra_secrets
                    )
                    last_body_shape = shape_code
                    if unpack_kind == "unrecognized":
                        _spend_unproductive(1)
                        return _finalize_res({
                            "ok": False,
                            "entitlement_ok": True,
                            "broker": self.broker_name,
                            "bar_interval_min": iv_min,
                            "http_status": 200,
                            "reason": "webull_unrecognized_payload",
                            "body_shape": shape_code,
                            "transient_retries": total_trans_retries,
                            "first_transient_error": first_trans_err,
                            "enforcer_running": False,
                            "bars": [],
                            "lookback_bars": [],
                            "incomplete_prior_dates": [],
                            "is_complete": False,
                            "latch_eligible": False,
                            "latch_kind": "",
                            "latch_identity": "",
                            "retry_after_sec": None,
                            "subtitle": (
                                "Webull returned an unrecognized market-data payload format — "
                                "click Retry 1m Fetch or use Import CSV."
                            ),
                        })

                if st_code != 200 or unpack_kind == "business_error":
                    err_payload_for_cls = (
                        unpack_err_obj
                        if (st_code == 200 and unpack_err_obj is not None)
                        else payload
                    )
                    cls_f = _classify_webull_md_failure(st_code, err_payload_for_cls, extra_secrets)
                    bucket = cls_f["bucket"]
                    key_tag = f" [key {key_masked}]" if key_masked else ""

                    if bucket == "symbol_or_category_miss":
                        _spend_unproductive(1)
                        if (wire_sym, wire_cat) == used_memo_pair:
                            _evict_webull_wire_memo(sym)
                        last_miss_http_status = st_code
                        last_miss_err_code = str(cls_f.get("err_code") or "")
                        last_miss_body_shape = str(
                            (last_body_shape if st_code == 200 else req_meta.get("body_shape"))
                            or req_meta.get("body_shape")
                            or last_body_shape
                            or ""
                        )
                        if page_idx == 0:
                            probe_continue_next_pair = True
                            break
                        break

                    if bucket in ("token_401", "ip_whitelist", "entitlement"):
                        auth_diag = _build_webull_auth_diagnostics(
                            http_code=st_code,
                            payload=err_payload_for_cls,
                            transport_meta=req_meta,
                            standalone_mode=self.standalone_mode,
                            app_key_masked=key_masked,
                            config_display=cfg_disp,
                            token_info=token_ctx,
                            dual_config_diverged=False,
                            extra_secrets=extra_secrets,
                        )
                        if bucket == "token_401":
                            tok_err_lbl = (
                                "HTTP 401"
                                if st_code == 401
                                else (f"HTTP 200, {cls_f['err_code']}" if cls_f.get("err_code") else "HTTP 200")
                            )
                            sub_txt = (
                                f"Webull 2FA access token rejected for market data ({tok_err_lbl}){key_tag} — "
                                "refresh token via PnL Enforcer or use Import 1m CSV."
                            )
                            post_tok = str(token_ctx.get("token") or "")
                            post_tok_dig = hashlib.sha256(post_tok.encode("utf-8")).hexdigest() if post_tok else "none"
                            mode_tag_wb = "standalone" if self.standalone_mode else "enforcer_readonly"
                            l_id = hashlib.sha256(
                                f"{mode_tag_wb}|{app_key}|{app_secret}|{post_tok_dig}".encode("utf-8")
                            ).hexdigest()
                        elif bucket == "ip_whitelist":
                            sub_txt = (
                                f"Webull rejected public IP for market data (HTTP {st_code}){key_tag} — "
                                "check Webull Developer Portal IP Whitelist or use Import 1m CSV."
                            )
                            l_id = ent_hash
                        else:
                            err_c_s = cls_f["err_code"]
                            err_m_s = cls_f["err_msg"]
                            if st_code == 200:
                                detail_s = (
                                    f" ({err_c_s}: {err_m_s})"
                                    if (err_c_s and err_m_s)
                                    else (f" ({err_c_s or err_m_s})" if (err_c_s or err_m_s) else " (HTTP 200)")
                                )
                            else:
                                detail_s = f" (HTTP {st_code}, {err_c_s})" if err_c_s else f" (HTTP {st_code})"
                            sub_txt = (
                                f"Webull OpenAPI market data not enabled{detail_s}{key_tag} — "
                                "in webull.com/developer/center (live mode): (1) Access Credentials -> API Keys -> check Market Data alongside Trading, "
                                "and (2) Overview -> Advanced Quotes -> Market Data (?mode=openApi) -> claim free Nasdaq Basic Non-Display. "
                                "Trade Sync still works; or use Import CSV."
                            )
                            l_id = ent_hash
                        return _finalize_res({
                            "ok": False,
                            "entitlement_ok": False,
                            "broker": self.broker_name,
                            "bar_interval_min": iv_min,
                            "http_status": st_code,
                            "reason": cls_f["reason"],
                            "error_code": str(cls_f.get("err_code") or ""),
                            "body_shape": str(req_meta.get("body_shape") or last_body_shape or ""),
                            "enforcer_running": False,
                            "bars": [],
                            "lookback_bars": [],
                            "incomplete_prior_dates": [],
                            "is_complete": False,
                            "latch_eligible": True,
                            "latch_kind": cls_f["latch_kind"],
                            "latch_identity": l_id,
                            "retry_after_sec": None,
                            "auth_diagnostics": auth_diag,
                            "subtitle": sub_txt,
                        })

                    # Bucket 4: unknown_non_latching
                    _spend_unproductive(1)
                    b4_code = str(cls_f.get("err_code") or "")
                    b4_shape = str(
                        (last_body_shape if st_code == 200 else req_meta.get("body_shape"))
                        or req_meta.get("body_shape")
                        or last_body_shape
                        or ""
                    )
                    code_note = f" ({b4_code})" if b4_code else ""
                    sub_u = (
                        f"Webull market-data returned HTTP {st_code}{code_note} — click Retry 1m Fetch or use Import 1m CSV."
                        if st_code != 200
                        else f"Webull market-data returned a temporary error{code_note} — click Retry 1m Fetch or use Import 1m CSV."
                    )
                    b4_res: Dict[str, Any] = {
                        "ok": False,
                        "entitlement_ok": False,
                        "broker": self.broker_name,
                        "bar_interval_min": iv_min,
                        "http_status": st_code,
                        "reason": cls_f["reason"],
                        "error_code": b4_code,
                        "body_shape": b4_shape,
                        "error_detail": f"HTTP_{st_code}",
                        "transient_retries": total_trans_retries,
                        "first_transient_error": first_trans_err,
                        "enforcer_running": False,
                        "bars": [],
                        "lookback_bars": [],
                        "incomplete_prior_dates": [],
                        "is_complete": False,
                        "latch_eligible": False,
                        "latch_kind": "",
                        "latch_identity": "",
                        "retry_after_sec": req_meta.get("retry_after_sec"),
                        "subtitle": sub_u,
                    }
                    # Non-stranding Page-0 fallback: on structured JSON 400/404 (not empty/HTML dead route),
                    # try remaining category/alias pairs while recording Bucket 4 so a later Bucket 2 never hides it.
                    has_next_pair = (probe_idx + 1) < len(candidate_pairs)
                    if (
                        page_idx == 0
                        and st_code in (400, 404)
                        and req_meta.get("body_shape") not in ("empty", "non_json")
                        and has_next_pair
                        and int(budget_box[0]) > 0
                    ):
                        last_bucket4_failure = b4_res
                        probe_continue_next_pair = True
                        break
                    return _finalize_res(b4_res)

                assert raw_bars is not None
                saw_entitled_200 = True
                last_page_len = len(raw_bars)

                # Page-0 empty (`0` raw bars): disambiguate historical retention cliff vs wrong category
                if page_idx == 0 and last_page_len == 0:
                    if anchor_historical and (wire_sym, wire_cat) == used_memo_pair:
                        # Keep good memo intact and do not probe sibling category so 5m/15m retain budget
                        _spend_unproductive(1)
                        confirmed_category = True
                        probe_continue_next_pair = False
                        break
                    elif anchor_historical and used_memo_pair is None and int(budget_box[0]) > 1:
                        _spend_unproductive(1)
                        if should_pace:
                            self._sleep_fn(0.45)
                        if self._is_enforcer_open():
                            return _finalize_res({
                                "ok": False,
                                "entitlement_ok": False,
                                "broker": self.broker_name,
                                "http_status": 0,
                                "reason": "enforcer_live_paused",
                                "enforcer_running": True,
                                "bars": [],
                                "lookback_bars": [],
                                "incomplete_prior_dates": [],
                                "is_complete": False,
                                "latch_eligible": False,
                                "latch_kind": "",
                                "latch_identity": "",
                                "retry_after_sec": None,
                                "subtitle": "Webull 1m bars paused while PnL Enforcer is live — showing Execution Map.",
                            })
                        ex_body: Dict[str, Any] = {
                            "symbols": [wire_sym],
                            "category": wire_cat,
                            "timespan": wb_timespan,
                            "count": "1",
                            "trading_sessions": "PRE,RTH,ATH",
                        }
                        ex_meta: Dict[str, Any] = {}
                        prev_ex_retry = int(token_ctx.get("retry_gets") or 0)
                        try:
                            ex_st, ex_pay = self._http_request_with_token_retry(
                                "/market-data/stocks/bars/list",
                                None,
                                app_key,
                                app_secret,
                                "v3",
                                token_ctx,
                                0.35,
                                extra_secrets,
                                method="POST",
                                body_params=ex_body,
                                meta_out=ex_meta,
                                retry_transient=True,
                                abort_on_enforcer_live=True,
                                on_http_dispatch_fn=on_http_dispatch_fn,
                            )
                        except _WebullEnforcerLiveAbort:
                            return _finalize_res({
                                "ok": False,
                                "entitlement_ok": False,
                                "broker": self.broker_name,
                                "http_status": 0,
                                "reason": "enforcer_live_paused",
                                "enforcer_running": True,
                                "bars": [],
                                "lookback_bars": [],
                                "incomplete_prior_dates": [],
                                "is_complete": False,
                                "latch_eligible": False,
                                "latch_kind": "",
                                "latch_identity": "",
                                "retry_after_sec": None,
                                "subtitle": "Webull 1m bars paused while PnL Enforcer is live — showing Execution Map.",
                            })
                        except Exception as exc:
                            err_detail = str(ex_meta.get("error_detail") or _is_transient_transport_exc(exc)[1])
                            tot_r = total_trans_retries + int(ex_meta.get("transient_retries") or 0)
                            return _finalize_res({
                                "ok": False,
                                "entitlement_ok": False,
                                "broker": self.broker_name,
                                "bar_interval_min": iv_min,
                                "http_status": 0,
                                "reason": "network_error",
                                "error_detail": err_detail,
                                "transient_retries": tot_r,
                                "first_transient_error": first_trans_err or str(ex_meta.get("first_transient_error") or ""),
                                "enforcer_running": False,
                                "bars": [],
                                "lookback_bars": [],
                                "incomplete_prior_dates": [],
                                "is_complete": False,
                                "latch_eligible": False,
                                "latch_kind": "",
                                "latch_identity": "",
                                "retry_after_sec": None,
                                "subtitle": f"Webull market-data network error ({_format_transport_exc(exc, extra_secrets)}) — click Retry 1m Fetch or use Import 1m CSV.",
                            })
                        delta_ex_retry = int(token_ctx.get("retry_gets") or 0) - prev_ex_retry
                        if delta_ex_retry > 0:
                            _spend_unproductive(delta_ex_retry)
                        total_trans_retries += int(ex_meta.get("transient_retries") or 0)
                        if not first_trans_err and ex_meta.get("first_transient_error"):
                            first_trans_err = str(ex_meta["first_transient_error"])
                        if ex_st == 429:
                            ra_s = ex_meta.get("retry_after_sec")
                            ra_note = f" (retry in ~{int(round(ra_s))}s)" if isinstance(ra_s, (int, float)) else ""
                            return _finalize_res({
                                "ok": False,
                                "entitlement_ok": False,
                                "broker": self.broker_name,
                                "bar_interval_min": iv_min,
                                "http_status": 429,
                                "reason": "rate_limited",
                                "enforcer_running": False,
                                "bars": [],
                                "lookback_bars": [],
                                "incomplete_prior_dates": [],
                                "is_complete": False,
                                "latch_eligible": False,
                                "latch_kind": "",
                                "latch_identity": "",
                                "retry_after_sec": ra_s,
                                "subtitle": f"Webull market-data rate limit reached (HTTP 429){ra_note} — showing Execution Map.",
                            })
                        ex_hit = False
                        ex_bars_parsed: List[Any] = []
                        if ex_st == 200:
                            ex_bars, ex_kind, _ex_err, _ex_shape = _extract_webull_bars_from_payload(
                                ex_pay, wire_sym, extra_secrets
                            )
                            if ex_kind == "ok" and ex_bars:
                                ex_hit = True
                                ex_bars_parsed = ex_bars
                        if ex_hit:
                            # Productive existence hit: 0 additional budget charge; memoize and stop sibling probes
                            _set_webull_wire_memo(sym, wire_sym, wire_cat)
                            confirmed_category = True
                            if accept_any_entitled_bar:
                                for ex_item in ex_bars_parsed:
                                    if not isinstance(ex_item, dict):
                                        continue
                                    ex_raw_t = None
                                    for tk in _WEBULL_BAR_TIME_KEYS:
                                        cand_t = ex_item.get(tk)
                                        if cand_t is not None and str(cand_t).strip():
                                            ex_raw_t = cand_t
                                            break
                                    if ex_raw_t is None:
                                        continue
                                    try:
                                        _, _, _, ex_ep_us = _parse_webull_api_timestamp(ex_raw_t)
                                        ex_ts = (int(ex_ep_us // 1_000_000) // 60) * 60
                                        eo, eh, el, ec = float(ex_item["open"]), float(ex_item["high"]), float(ex_item["low"]), float(ex_item["close"])
                                        ev = float(ex_item.get("volume") or 0.0)
                                    except (KeyError, TypeError, ValueError):
                                        continue
                                    if not (math.isfinite(eo) and math.isfinite(eh) and math.isfinite(el) and math.isfinite(ec)):
                                        continue
                                    if eo <= 0.0 or eh <= 0.0 or el <= 0.0 or ec <= 0.0:
                                        continue
                                    if not math.isfinite(ev) or ev < 0.0:
                                        ev = 0.0
                                    any_entitled_bars_by_ts[ex_ts] = {
                                        "bar_ts_utc": ex_ts,
                                        "open": eo,
                                        "high": max(eh, eo, ec, el),
                                        "low": min(el, eo, ec, eh),
                                        "close": ec,
                                        "volume": ev,
                                    }
                            probe_continue_next_pair = False
                            break
                        _spend_unproductive(1)
                        probe_continue_next_pair = True
                        break
                    else:
                        _spend_unproductive(1)
                        if (not anchor_historical) and (wire_sym, wire_cat) == used_memo_pair:
                            _evict_webull_wire_memo(sym)
                        probe_continue_next_pair = True
                        break

                parsed_page: List[Dict[str, Any]] = []
                for item in raw_bars:
                    if not isinstance(item, dict):
                        continue
                    raw_t = None
                    for tk in _WEBULL_BAR_TIME_KEYS:
                        cand_t = item.get(tk)
                        if cand_t is not None and str(cand_t).strip():
                            raw_t = cand_t
                            break
                    if raw_t is None:
                        continue
                    try:
                        _, _, _, ep_us = _parse_webull_api_timestamp(raw_t)
                        ts_sec = int(ep_us // 1_000_000)
                        o_f = float(item["open"])
                        h_f = float(item["high"])
                        l_f = float(item["low"])
                        c_f = float(item["close"])
                        v_f = float(item.get("volume") or 0.0)
                    except (KeyError, TypeError, ValueError):
                        continue
                    if not (math.isfinite(o_f) and math.isfinite(h_f) and math.isfinite(l_f) and math.isfinite(c_f)):
                        continue
                    if o_f <= 0.0 or h_f <= 0.0 or l_f <= 0.0 or c_f <= 0.0:
                        continue
                    if not math.isfinite(v_f) or v_f < 0.0:
                        v_f = 0.0
                    bar_ts = (ts_sec // 60) * 60
                    if start_utc <= bar_ts < end_utc_excl and iv_min > 1:
                        if (ts_sec % 60) != 0 or (bar_ts % step_sec) != 0:
                            return _finalize_res({
                                "ok": False,
                                "entitlement_ok": True,
                                "broker": self.broker_name,
                                "bar_interval_min": iv_min,
                                "http_status": 200,
                                "reason": "misaligned_bars",
                                "transient_retries": total_trans_retries,
                                "first_transient_error": first_trans_err,
                                "enforcer_running": False,
                                "bars": [],
                                "lookback_bars": [],
                                "incomplete_prior_dates": [],
                                "is_complete": False,
                                "latch_eligible": False,
                                "latch_kind": "",
                                "latch_identity": "",
                                "retry_after_sec": None,
                                "subtitle": (
                                    f"Webull returned misaligned {iv_min}m bar timestamps — skipped to prevent chart corruption."
                                ),
                            })
                    raw_time_str = str(raw_t).strip()
                    bar_dict = {
                        "bar_ts_utc": bar_ts,
                        "open": o_f,
                        "high": max(h_f, o_f, c_f, l_f),
                        "low": min(l_f, o_f, c_f, h_f),
                        "close": c_f,
                        "volume": v_f,
                    }
                    parsed_page.append(
                        {
                            "epoch_us": ep_us,
                            "ts_sec": ts_sec,
                            "bar_ts_utc": bar_ts,
                            "raw_time": raw_time_str,
                        }
                    )
                    if accept_any_entitled_bar:
                        any_entitled_bars_by_ts[bar_ts] = bar_dict
                    if start_utc <= bar_ts < end_utc_excl:
                        day_bars_by_ts[bar_ts] = bar_dict
                    if has_lookback_window and win_start_utc <= bar_ts < end_utc_excl:
                        if iv_min == 1 or ((ts_sec % 60) == 0 and (bar_ts % step_sec) == 0):
                            lookback_bars_by_ts[bar_ts] = bar_dict

                if not parsed_page:
                    if page_idx == 0 and last_page_len > 0:
                        _spend_unproductive(1)
                        return _finalize_res({
                            "ok": False,
                            "entitlement_ok": True,
                            "broker": self.broker_name,
                            "bar_interval_min": iv_min,
                            "http_status": 200,
                            "reason": "webull_unrecognized_payload",
                            "body_shape": last_body_shape or "list_unknown",
                            "transient_retries": total_trans_retries,
                            "first_transient_error": first_trans_err,
                            "enforcer_running": False,
                            "bars": [],
                            "lookback_bars": [],
                            "incomplete_prior_dates": [],
                            "is_complete": False,
                            "latch_eligible": False,
                            "latch_kind": "",
                            "latch_identity": "",
                            "retry_after_sec": None,
                            "subtitle": (
                                "Webull returned an unrecognized market-data payload format — "
                                "click Retry 1m Fetch or use Import CSV."
                            ),
                        })
                    break

                if page_idx == 0:
                    probe_got_bars = True
                    confirmed_category = True
                    _set_webull_wire_memo(sym, wire_sym, wire_cat)

                oldest_item = min(parsed_page, key=lambda x: x["epoch_us"])
                if global_oldest_ts_sec is None or oldest_item["ts_sec"] < global_oldest_ts_sec:
                    global_oldest_ts_sec = oldest_item["ts_sec"]
                if anchor_historical and oldest_item["ts_sec"] >= end_utc_excl:
                    # H1: Server ignored historical end_time and returned only bars >= end_utc_excl
                    break
                if oldest_item["ts_sec"] < start_utc:
                    reached_before_day_start = True
                    break
                if last_page_len < bar_count_limit:
                    break
                if prev_oldest_us is not None and oldest_item["epoch_us"] >= prev_oldest_us:
                    # Strict backward-progress guard prevents looping on repeated cursors
                    break
                prev_oldest_us = oldest_item["epoch_us"]
                next_end_time_ms = (oldest_item["epoch_us"] // 1000) - 1

            if probe_got_bars or not probe_continue_next_pair:
                break

        day_bars = [day_bars_by_ts[k] for k in sorted(day_bars_by_ts.keys())]
        if accept_any_entitled_bar and not day_bars and any_entitled_bars_by_ts:
            day_bars = [any_entitled_bars_by_ts[k] for k in sorted(any_entitled_bars_by_ts.keys())]
        lookback_bars = [lookback_bars_by_ts[k] for k in sorted(lookback_bars_by_ts.keys())] if has_lookback_window else []

        if not day_bars:
            if anchor_historical and global_oldest_ts_sec is not None and global_oldest_ts_sec >= end_utc_excl:
                _spend_unproductive(1)
                return _finalize_res({
                    "ok": False,
                    "entitlement_ok": True,
                    "broker": self.broker_name,
                    "bar_interval_min": iv_min,
                    "http_status": 200,
                    "reason": "webull_endtime_ignored",
                    "body_shape": last_body_shape,
                    "transient_retries": total_trans_retries,
                    "first_transient_error": first_trans_err,
                    "enforcer_running": False,
                    "bars": [],
                    "lookback_bars": [],
                    "incomplete_prior_dates": [],
                    "is_complete": False,
                    "latch_eligible": False,
                    "latch_kind": "",
                    "latch_identity": "",
                    "retry_after_sec": None,
                    "subtitle": (
                        f"Webull ignored historical end_time filter for {iv_min}m bars — "
                        "click Retry or use Import CSV (1m/5m/15m) to load historical candles."
                    ),
                })
            if (not anchor_historical) and global_oldest_ts_sec is not None and global_oldest_ts_sec >= end_utc_excl:
                _spend_unproductive(1)
                return _finalize_res({
                    "ok": True,
                    "entitlement_ok": True,
                    "broker": self.broker_name,
                    "bar_interval_min": iv_min,
                    "http_status": 200,
                    "reason": "webull_lookback_exceeded",
                    "transient_retries": total_trans_retries,
                    "first_transient_error": first_trans_err,
                    "enforcer_running": False,
                    "bars": [],
                    "lookback_bars": [],
                    "incomplete_prior_dates": [],
                    "is_complete": False,
                    "latch_eligible": False,
                    "latch_kind": "",
                    "latch_identity": "",
                    "retry_after_sec": None,
                    "subtitle": (
                        f"Date is older than Webull's recent {iv_min}m bar window — "
                        "use Import CSV (1m/5m/15m) to load historical candles."
                    ),
                })
            if not saw_entitled_200 and last_bucket4_failure is not None:
                last_bucket4_failure["transient_retries"] = total_trans_retries
                if first_trans_err and not last_bucket4_failure.get("first_transient_error"):
                    last_bucket4_failure["first_transient_error"] = first_trans_err
                return _finalize_res(last_bucket4_failure)
            if not saw_entitled_200 and last_miss_http_status:
                return _finalize_res({
                    "ok": False,
                    "entitlement_ok": True,
                    "broker": self.broker_name,
                    "bar_interval_min": iv_min,
                    "http_status": last_miss_http_status,
                    "reason": "symbol_not_found",
                    "error_code": last_miss_err_code,
                    "body_shape": last_miss_body_shape,
                    "transient_retries": total_trans_retries,
                    "first_transient_error": first_trans_err,
                    "enforcer_running": False,
                    "bars": [],
                    "lookback_bars": [],
                    "incomplete_prior_dates": [],
                    "is_complete": False,
                    "latch_eligible": False,
                    "latch_kind": "",
                    "latch_identity": "",
                    "retry_after_sec": None,
                    "subtitle": "Webull market-data could not resolve symbol — use Import CSV (1m/5m/15m) to load candles.",
                })
            if anchor_historical and confirmed_category and global_oldest_ts_sec is None:
                age_days_approx = max(0, (now_sec - start_utc) // 86400)
                if (iv_min == 1 and age_days_approx >= 50) or age_days_approx >= 170:
                    return _finalize_res({
                        "ok": True,
                        "entitlement_ok": True,
                        "broker": self.broker_name,
                        "bar_interval_min": iv_min,
                        "http_status": 200,
                        "reason": "webull_lookback_exceeded",
                        "transient_retries": total_trans_retries,
                        "first_transient_error": first_trans_err,
                        "enforcer_running": False,
                        "bars": [],
                        "lookback_bars": [],
                        "incomplete_prior_dates": [],
                        "is_complete": False,
                        "latch_eligible": False,
                        "latch_kind": "",
                        "latch_identity": "",
                        "retry_after_sec": None,
                        "subtitle": (
                            f"Date is older than Webull's recent {iv_min}m bar window — "
                            "use Import CSV (1m/5m/15m) to load historical candles."
                        ),
                    })
            return _finalize_res({
                "ok": True,
                "entitlement_ok": True,
                "broker": self.broker_name,
                "bar_interval_min": iv_min,
                "http_status": 200,
                "reason": "no_bars_returned",
                "body_shape": last_body_shape,
                "transient_retries": total_trans_retries,
                "first_transient_error": first_trans_err,
                "enforcer_running": False,
                "bars": [],
                "lookback_bars": lookback_bars,
                "incomplete_prior_dates": [],
                "is_complete": False,
                "latch_eligible": False,
                "latch_kind": "",
                "latch_identity": "",
                "retry_after_sec": None,
                "subtitle": f"No {iv_min}m bars returned by Webull for this date — use Import CSV (1m/5m/15m) to load candles.",
            })

        incomplete_prior_dates: List[str] = []
        if has_lookback_window and lookback_bars and last_page_len >= bar_count_limit and global_oldest_ts_sec is not None:
            prior_dates_seen: set[str] = set()
            for b in lookback_bars:
                b_ts = int(b["bar_ts_utc"])
                if b_ts < start_utc:
                    et_d = utc_naive_to_et(
                        dt.datetime.fromtimestamp(b_ts, tz=dt.timezone.utc).replace(tzinfo=None)
                    ).strftime("%Y-%m-%d")
                    if et_d < trade_date_et:
                        prior_dates_seen.add(et_d)
            for p_d in sorted(prior_dates_seen):
                p_start_u, _, _ = et_date_utc_bounds(p_d)
                if p_start_u <= global_oldest_ts_sec:
                    incomplete_prior_dates.append(p_d)

        # Prevent locking in a mid-day truncated session (or a 180-day retention-edge morning cutoff)
        near_retention_edge = bool(anchor_historical and (now_sec - start_utc) >= 165 * 86400)
        day_complete = bool(
            now_sec >= et_20_05_utc
            and (
                reached_before_day_start
                or (last_page_len < bar_count_limit and not near_retention_edge)
            )
        )
        return _finalize_res({
            "ok": True,
            "entitlement_ok": True,
            "broker": self.broker_name,
            "bar_interval_min": iv_min,
            "http_status": 200,
            "reason": "ok",
            "body_shape": last_body_shape,
            "transient_retries": total_trans_retries,
            "first_transient_error": first_trans_err,
            "enforcer_running": False,
            "bars": day_bars,
            "lookback_bars": lookback_bars,
            "incomplete_prior_dates": incomplete_prior_dates,
            "has_volume": any(b["volume"] > 0.0 for b in day_bars),
            "is_complete": day_complete,
            "latch_eligible": False,
            "latch_kind": "",
            "latch_identity": "",
            "retry_after_sec": None,
            "subtitle": "",
        })

    def probe_marketdata_entitlement(
        self,
        trade_date_et: str,
        *,
        symbol: str = "SPY",
        disabled_accounts: Optional[Iterable[str]] = None,
        known_accounts: Optional[Iterable[str]] = None,
        on_http_dispatch_fn: Optional[Callable[[], None]] = None,
    ) -> Dict[str, Any]:
        """Dedicated single-page read-only entitlement probe (`SPY`, `US_ETF` first, `count="5"`,
        `max_pages=1`) anchored to `16:00 ET` of `trade_date_et`. Guarantees 1 HTTP request in the
        normal `SPY` (`US_ETF`) case (at most 2 on Bucket 2 fallback, or 3 if silent 0-bar rescue
        probes `US_ETF` then `US_STOCK`), live PnL Enforcer abort before dispatch, and zero SQLite
        `ohlcv_days` writes."""
        d = dt.date.fromisoformat(str(trade_date_et or "").strip())
        rth_close_u = et_naive_to_utc(dt.datetime(d.year, d.month, d.day, 16, 0, 0))
        rth_close_utc = int(rth_close_u.replace(tzinfo=dt.timezone.utc).timestamp())
        return self.fetch_intraday_1m_bars(
            symbol,
            d.isoformat(),
            manual=True,
            disabled_accounts=disabled_accounts,
            known_accounts=known_accounts,
            interval_min=1,
            bar_count=5,
            max_pages=1,
            categories=("US_ETF", "US_STOCK"),
            end_utc_override=rth_close_utc,
            probe_budget=[3],
            on_http_dispatch_fn=on_http_dispatch_fn,
            accept_any_entitled_bar=True,
        )


_WEBULL_SUBORDER_LIST_KEYS: Tuple[str, ...] = (
    "orders",
    "sub_orders",
    "child_orders",
    "order_list",
    "records",
)


def _first_nonblank_webull_id(obj: Dict[str, Any], keys: Sequence[str]) -> str:
    for k in keys:
        v = obj.get(k)
        if v is not None and not isinstance(v, (bool, dict, list, tuple, set)):
            s = str(v).strip()
            if s:
                return s
    return ""


def _extract_webull_container_key_or_cursor(
    ord_obj: Dict[str, Any], for_cursor: bool = False, _depth: int = 0
) -> str:
    """Extracts an order's deduplication key or `last_client_order_id` cursor (legacy snake_case keys
    strictly before camelCase), falling back across `_WEBULL_SUBORDER_LIST_KEYS` for container envelopes."""
    if not isinstance(ord_obj, dict):
        return ""
    if for_cursor:
        top_c = _first_nonblank_webull_id(
            ord_obj, ("client_order_id", "order_id", "clientOrderId", "orderId")
        )
        if top_c:
            return top_c
        if _depth < 4:
            for sk in _WEBULL_SUBORDER_LIST_KEYS:
                sub = ord_obj.get(sk)
                if isinstance(sub, list) and sub:
                    for cand in (sub[-1], sub[0]):
                        if isinstance(cand, dict):
                            sub_c = _extract_webull_container_key_or_cursor(
                                cand, for_cursor=True, _depth=_depth + 1
                            )
                            if sub_c:
                                return sub_c
        return _first_nonblank_webull_id(ord_obj, ("combo_order_id", "comboOrderId"))

    top_k = _first_nonblank_webull_id(
        ord_obj,
        ("order_id", "client_order_id", "combo_order_id", "orderId", "clientOrderId", "comboOrderId"),
    )
    if top_k:
        return top_k
    if _depth < 4:
        for sk in _WEBULL_SUBORDER_LIST_KEYS:
            sub = ord_obj.get(sk)
            if isinstance(sub, list) and sub:
                for cand in sub:
                    if isinstance(cand, dict):
                        sub_k = _extract_webull_container_key_or_cursor(
                            cand, for_cursor=False, _depth=_depth + 1
                        )
                        if sub_k:
                            return sub_k
    return ""


def _extract_webull_orders_page(
    payload: Any, api_version: str = "v2", page_size: int = 100
) -> Tuple[List[Dict[str, Any]], Optional[str], bool]:
    """Extracts `(orders_list, next_cursor, has_more)` across Webull v2/v3 response envelopes."""
    if isinstance(payload, list):
        orders = [x for x in payload if isinstance(x, dict)]
        if len(orders) < page_size:
            return orders, None, False
        last_c = _extract_webull_container_key_or_cursor(orders[-1], for_cursor=True)
        return orders, (last_c or None), True

    if not isinstance(payload, dict):
        return [], None, False

    inner = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    raw_list: Optional[List[Any]] = None
    for top_lk in ("orders", "data", "order_list", "records"):
        tv = payload.get(top_lk)
        if isinstance(tv, list):
            raw_list = tv
            break
    if raw_list is None:
        for in_lk in ("orders", "list", "items", "order_list", "records"):
            iv = inner.get(in_lk)
            if isinstance(iv, list):
                raw_list = iv
                break

    orders = [x for x in (raw_list or []) if isinstance(x, dict)]
    if not orders:
        return [], None, False

    has_next_flag: Optional[bool] = None
    for hn_cand in (
        inner.get("has_next"),
        payload.get("has_next"),
        inner.get("hasNext"),
        payload.get("hasNext"),
    ):
        if isinstance(hn_cand, bool):
            has_next_flag = hn_cand
            break
    if has_next_flag is False:
        return orders, None, False

    if api_version == "v3":
        p_key = ""
        for pk in ("pagination_key", "next_pagination_key", "paginationKey", "nextPaginationKey"):
            raw_pk = inner.get(pk) if inner.get(pk) not in (None, "") else payload.get(pk)
            if raw_pk is not None and not isinstance(raw_pk, (bool, dict, list)):
                s_pk = str(raw_pk).strip()
                if s_pk:
                    p_key = s_pk
                    break
        if p_key:
            return orders, p_key, True
        if has_next_flag is True:
            return orders, None, True
        return orders, None, False

    explicit_cursor = ""
    for ck in ("last_client_order_id", "lastClientOrderId"):
        raw_ck = inner.get(ck) if inner.get(ck) not in (None, "") else payload.get(ck)
        if raw_ck is not None and not isinstance(raw_ck, (bool, dict, list)):
            s_ck = str(raw_ck).strip()
            if s_ck:
                explicit_cursor = s_ck
                break
    if explicit_cursor:
        has_more = True if has_next_flag is True else (len(orders) >= page_size)
        return orders, explicit_cursor if has_more else None, has_more

    if has_next_flag is None and len(orders) < page_size:
        return orders, None, False

    tail_cursor = _extract_webull_container_key_or_cursor(orders[-1], for_cursor=True)
    if tail_cursor:
        return orders, tail_cursor, True
    if has_next_flag is True or len(orders) >= page_size:
        return orders, None, True
    return orders, None, False


def _parse_webull_api_timestamp(raw_ts: Any) -> Tuple[str, str, str, int]:
    """Parses Webull OpenAPI timestamp (epoch ms, epoch s, ISO-8601, or 'MM/DD/YYYY HH:MM:SS TZ')
    into `(utc_iso, et_str, trade_date_et, epoch_us)`."""
    if raw_ts is None:
        raise ValueError("Missing timestamp")
    if isinstance(raw_ts, (int, float)):
        val_f = float(raw_ts)
        sec_f = (val_f / 1_000_000.0) if val_f > 1e14 else ((val_f / 1000.0) if val_f > 1e11 else val_f)
        utc_dt = dt.datetime.fromtimestamp(sec_f, tz=dt.timezone.utc)
        naive_utc = utc_dt.replace(tzinfo=None)
        naive_et = utc_naive_to_et(naive_utc)
        return (
            naive_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            naive_et.strftime("%Y-%m-%d %H:%M:%S"),
            naive_et.strftime("%Y-%m-%d"),
            int(round(sec_f * 1_000_000)),
        )

    s = str(raw_ts).strip()
    if not s:
        raise ValueError("Empty timestamp")
    if re.fullmatch(r"\d{9,16}(?:\.\d+)?", s):
        val_f = float(s)
        if not math.isfinite(val_f):
            raise ValueError("Non-finite epoch timestamp")
        if val_f > 1e14:
            sec_f = val_f / 1_000_000.0
        elif val_f > 1e11:
            sec_f = val_f / 1000.0
        else:
            sec_f = val_f
        utc_dt = dt.datetime.fromtimestamp(sec_f, tz=dt.timezone.utc)
        naive_utc = utc_dt.replace(tzinfo=None)
        naive_et = utc_naive_to_et(naive_utc)
        return (
            naive_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            naive_et.strftime("%Y-%m-%d %H:%M:%S"),
            naive_et.strftime("%Y-%m-%d"),
            int(round(sec_f * 1_000_000)),
        )

    if "/" in s and re.search(r"[A-Za-z]{2,4}$", s):
        utc_iso, et_str, date_et = parse_webull_csv_timestamp(s)
        dt_u = dt.datetime.strptime(utc_iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
        return utc_iso, et_str, date_et, int(dt_u.timestamp() * 1_000_000)

    return parse_iso_to_utc_et_and_us(s)


def _classify_webull_api_instrument(
    item: Dict[str, Any]
) -> Tuple[Optional[str], str, str, Decimal, Optional[str]]:
    """Classifies a Webull OpenAPI order or leg dict into `(asset_type, canon_sym, underlying, mult, quarantine_reason)`."""
    ticker_dict = item.get("ticker") if isinstance(item.get("ticker"), dict) else {}
    sym_raw = str(
        item.get("symbol")
        or ticker_dict.get("symbol")
        or item.get("ticker_symbol")
        or ""
    ).strip().upper()
    name_raw = str(
        item.get("instrument_name")
        or item.get("name")
        or ticker_dict.get("name")
        or ""
    ).strip()
    inst_type = str(
        item.get("instrument_type")
        or item.get("category")
        or item.get("asset_type")
        or ""
    ).strip().upper()

    if inst_type and inst_type not in ("EQUITY", "STOCK", "ETF", "OPTION"):
        return None, (sym_raw or "UNKNOWN"), (sym_raw or "UNKNOWN"), DEC_ONE, f"unsupported_asset_type:{inst_type}"

    # OCC-first classification: check explicit contract-symbol fields (then sym_raw) against
    # `_WEBULL_STRICT_OCC_RE` BEFORE synthesizing from `(sym_raw, expire, strike, type)` so
    # roots like `SPXW` vs `SPX` (and 6-letter roots) are preserved verbatim.
    for occ_cand in (
        item.get("occ_symbol"),
        item.get("option_symbol"),
        item.get("contract_symbol"),
        ticker_dict.get("occ_symbol"),
        ticker_dict.get("option_symbol"),
        ticker_dict.get("contract_symbol"),
        sym_raw,
    ):
        cand_s = str(occ_cand or "").strip().upper()
        if cand_s and _WEBULL_STRICT_OCC_RE.match(cand_s):
            asset_t, canon_s, und_s, mult_d, q_reason = classify_webull_symbol_fail_closed(cand_s, name_raw)
            if asset_t == "OPTION" and q_reason is None:
                return asset_t, canon_s, und_s, mult_d, None

    # Fallback: synthesize option symbol from explicit option fields when symbol is underlying rather than OCC
    opt_type = str(item.get("option_type") or item.get("right") or "").strip().upper()
    opt_exp = str(item.get("option_expire_date") or item.get("expiration_date") or item.get("expire_date") or "").strip()
    opt_strike = to_decimal(item.get("option_exercise_price") or item.get("strike_price") or item.get("strike"))
    if (inst_type == "OPTION" or opt_type in ("CALL", "PUT", "C", "P")) and opt_exp and opt_strike and opt_strike > DEC_ZERO:
        m_exp = re.match(r"^(\d{4})-(\d{2})-(\d{2})$", opt_exp) or re.match(r"^(\d{2})(\d{2})(\d{2})$", opt_exp)
        if m_exp and sym_raw:
            yy = m_exp.group(1)[-2:]
            yymmdd = f"{yy}{m_exp.group(2)}{m_exp.group(3)}"
            und_root = sym_raw.split()[0][:6]
            if re.match(r"^[A-Z]{1,6}$", und_root):
                canon_opt, und = format_canonical_option_symbol(und_root, yymmdd, opt_type[0], opt_strike)
                return "OPTION", canon_opt, und, DEC_HUNDRED, None

    asset_t, canon_s, und_s, mult_d, q_reason = classify_webull_symbol_fail_closed(sym_raw, name_raw)
    if asset_t == "EQUITY" and inst_type == "OPTION":
        # Never allow an option lacking strike/expiry/OCC format to masquerade as 1x equity!
        return None, canon_s, und_s, DEC_HUNDRED, "webull_option_missing_occ_details"
    return asset_t, canon_s, und_s, mult_d, q_reason


def _first_parseable_webull_timestamp(
    obj: Dict[str, Any], keys: Sequence[str]
) -> Optional[Tuple[str, str, str, int]]:
    """Tries candidate timestamp fields in priority order ('first parseable wins'),
    preferring epoch-ms strings (`filled_time`, `place_time`) ahead of ISO `_at` strings."""
    for k in keys:
        v = obj.get(k)
        if v is None or (isinstance(v, str) and not v.strip()):
            continue
        try:
            return _parse_webull_api_timestamp(v)
        except Exception:
            continue
    return None


def _max_webull_order_activity_et_date(uo: Dict[str, Any]) -> Optional[str]:
    """Returns the newest parseable ET date across placement, true-fill, and update timestamps
    on `uo` and any nested `legs`/`items` dicts so multi-leg fills or `update_time` activity
    never trigger premature pagination floor-stops."""
    if not isinstance(uo, dict):
        return None
    objs: List[Dict[str, Any]] = [uo]
    for container_k in ("legs", "items"):
        sub = uo.get(container_k)
        if isinstance(sub, list):
            for elem in sub:
                if isinstance(elem, dict):
                    objs.append(elem)
    et_dates: List[str] = []
    for d_obj in objs:
        for key_group in (_WEBULL_PLACE_TIME_KEYS, _WEBULL_TRUE_FILL_TIME_KEYS, _WEBULL_UPDATE_TIME_KEYS):
            ts = _first_parseable_webull_timestamp(d_obj, key_group)
            if ts is not None and ts[2]:
                et_dates.append(ts[2])
    return max(et_dates) if et_dates else None


_WEBULL_KNOWN_FEE_VALUE_KEYS: Tuple[str, ...] = (
    "actual_value",
    "receivable_value",
    "value",
    "amount",
    "fee_amount",
)


def _parse_webull_fee_dict(
    d_obj: Dict[str, Any],
) -> Tuple[Optional[Decimal], bool, Optional[str]]:
    """Parses a single Webull v2 `commission` or `fees[]` dict fail-closed.
    Returns `(amount_or_None, must_stay_provisional, unknown_keys_csv_or_None)`."""
    if not d_obj:
        return DEC_ZERO, False, None

    has_act = "actual_value" in d_obj and d_obj.get("actual_value") not in (None, "") and not (
        isinstance(d_obj.get("actual_value"), str) and not d_obj.get("actual_value").strip()
    )
    has_rec = "receivable_value" in d_obj and d_obj.get("receivable_value") not in (None, "") and not (
        isinstance(d_obj.get("receivable_value"), str) and not d_obj.get("receivable_value").strip()
    )
    if has_act or has_rec:
        try:
            act_raw = to_decimal(d_obj.get("actual_value")) if has_act else None
            rec_raw = to_decimal(d_obj.get("receivable_value")) if has_rec else None
        except ValueError:
            return None, True, None
        if (has_act and act_raw is None) or (has_rec and rec_raw is None):
            return None, True, None
        act_d = abs(act_raw) if act_raw is not None else None
        rec_d = abs(rec_raw) if rec_raw is not None else None
        if act_d is not None and act_d > DEC_ZERO:
            differ = bool(rec_d is not None and rec_d > DEC_ZERO and act_d != rec_d)
            return act_d, differ, None
        if rec_d is not None and rec_d > DEC_ZERO:
            # `actual_value` is 0/missing while `receivable_value > 0` -> use receivable but keep provisional
            return rec_d, True, None
        return DEC_ZERO, False, None

    for k in ("value", "amount", "fee_amount"):
        raw_v = d_obj.get(k)
        if k in d_obj and raw_v not in (None, "") and not (isinstance(raw_v, str) and not raw_v.strip()):
            try:
                val_d = to_decimal(raw_v)
            except ValueError:
                return None, True, None
            if val_d is not None:
                return abs(val_d), False, None
            return None, True, None

    # Recognized Webull value key(s) present, all null/empty -> explicit $0.00 (caller handles intraday provisional)
    present_known = [k for k in _WEBULL_KNOWN_FEE_VALUE_KEYS if k in d_obj]
    if present_known and all(
        d_obj.get(k) is None or (isinstance(d_obj.get(k), str) and not d_obj.get(k).strip())
        for k in present_known
    ):
        return DEC_ZERO, False, None

    unk_keys = ",".join(sorted(str(k) for k in d_obj.keys())[:8])
    return None, True, unk_keys


def _extract_webull_api_commission_and_fees(
    item: Dict[str, Any],
    trade_date_et: str,
    today_et_str: str,
    warnings_out: List[str],
    seen_warn_keys: set[str],
    *,
    asset_type: str = "",
    side: str = "",
    parse_abort_out: Optional[List[bool]] = None,
) -> Tuple[Optional[Decimal], Optional[Decimal], str]:
    """Fail-closed extractor for Webull OpenAPI v2/v3 structured `commission` (`dict` or scalar)
    and `fees` (`list` of fee dicts, `dict`, or scalar):
      - `{}` / `[]` -> explicit `$0.00`.
      - Scalar `commission: ""` / `fees: ""` -> treated as absent without aborting sibling field.
      - Non-empty dicts with zero recognized value keys -> `(None, None, 'provisional')` + 1 key-only warning.
      - Sums `COMMISSION`-typed entries in `fees[]` separately so they never leak into `fees_d` or double-count.
      - Marks `'final'` ONLY when `trade_date_et < today_et_str` (historical settled days) and no receivable/actual mismatch exists;
        absent/null/blank fee fields remain `(None, None, 'provisional')` so leg/order/parent-container allocation and
        batch-level settled `$0.00` `EQUITY` `BUY` finalization run in `_parse_webull_api_orders()`."""
    def _mark_abort() -> None:
        if parse_abort_out is not None:
            parse_abort_out[:] = [True]

    def _is_present_nonblank(val: Any) -> bool:
        if val is None:
            return False
        if isinstance(val, str) and not val.strip():
            return False
        return True

    has_comm = "commission" in item and _is_present_nonblank(item.get("commission"))
    if "fees" in item and _is_present_nonblank(item.get("fees")):
        raw_fees_field: Any = item.get("fees")
        has_fees = True
    elif "regulatory_fees" in item and _is_present_nonblank(item.get("regulatory_fees")):
        raw_fees_field = item.get("regulatory_fees")
        has_fees = True
    else:
        raw_fees_field = None
        has_fees = False

    if not has_comm and not has_fees:
        return None, None, "provisional"

    force_prov = False
    comm_from_field: Optional[Decimal] = None

    if has_comm:
        rc = item.get("commission")
        if isinstance(rc, dict):
            c_val, c_prov, unk_k = _parse_webull_fee_dict(rc)
            if unk_k is not None or c_val is None:
                sig = f"comm:{unk_k}"
                if unk_k and sig not in seen_warn_keys:
                    seen_warn_keys.add(sig)
                    warnings_out.append(
                        f"Unrecognized Webull commission dict keys [{unk_k}]; keeping fees provisional."
                    )
                _mark_abort()
                return None, None, "provisional"
            comm_from_field = c_val
            if c_prov:
                force_prov = True
        elif isinstance(rc, (int, float, str, Decimal)) and not isinstance(rc, bool):
            try:
                c_parsed = to_decimal(rc)
            except ValueError:
                c_parsed = None
            if c_parsed is None:
                _mark_abort()
                return None, None, "provisional"
            comm_from_field = abs(c_parsed)
        else:
            _mark_abort()
            return None, None, "provisional"

    list_comm_d = DEC_ZERO
    has_list_comm = False
    reg_fees_d: Optional[Decimal] = None

    if has_fees:
        if isinstance(raw_fees_field, list):
            reg_fees_d = DEC_ZERO
            for fe in raw_fees_field:
                if isinstance(fe, dict):
                    f_val, f_prov, unk_fk = _parse_webull_fee_dict(fe)
                    if unk_fk is not None or f_val is None:
                        sig = f"fee:{unk_fk}"
                        if unk_fk and sig not in seen_warn_keys:
                            seen_warn_keys.add(sig)
                            warnings_out.append(
                                f"Unrecognized Webull fee dict keys [{unk_fk}]; keeping fees provisional."
                            )
                        _mark_abort()
                        return None, None, "provisional"
                    if f_prov:
                        force_prov = True
                    ftype = str(fe.get("type") or fe.get("fee_type") or "").strip().upper()
                    if "COMMISSION" in ftype:
                        list_comm_d += f_val
                        has_list_comm = True
                    else:
                        reg_fees_d += f_val
                elif isinstance(fe, (int, float, str, Decimal)) and not isinstance(fe, bool):
                    try:
                        f_parsed = to_decimal(fe)
                    except ValueError:
                        f_parsed = None
                    if f_parsed is None:
                        _mark_abort()
                        return None, None, "provisional"
                    reg_fees_d += abs(f_parsed)
                else:
                    _mark_abort()
                    return None, None, "provisional"
        elif isinstance(raw_fees_field, dict):
            f_val, f_prov, unk_fk = _parse_webull_fee_dict(raw_fees_field)
            if unk_fk is not None or f_val is None:
                sig = f"fee:{unk_fk}"
                if unk_fk and sig not in seen_warn_keys:
                    seen_warn_keys.add(sig)
                    warnings_out.append(
                        f"Unrecognized Webull fee dict keys [{unk_fk}]; keeping fees provisional."
                    )
                _mark_abort()
                return None, None, "provisional"
            if f_prov:
                force_prov = True
            reg_fees_d = f_val
        elif isinstance(raw_fees_field, (int, float, str, Decimal)) and not isinstance(raw_fees_field, bool):
            try:
                f_parsed = to_decimal(raw_fees_field)
            except ValueError:
                f_parsed = None
            if f_parsed is None:
                _mark_abort()
                return None, None, "provisional"
            reg_fees_d = abs(f_parsed)
        else:
            _mark_abort()
            return None, None, "provisional"

    if comm_from_field is not None and comm_from_field > DEC_ZERO:
        final_comm = comm_from_field
        if has_list_comm and list_comm_d > DEC_ZERO and list_comm_d != comm_from_field:
            force_prov = True
    elif has_list_comm:
        final_comm = list_comm_d
    else:
        final_comm = comm_from_field if comm_from_field is not None else DEC_ZERO

    final_fees = reg_fees_d if reg_fees_d is not None else DEC_ZERO
    is_settled_past_day = bool(trade_date_et and today_et_str and trade_date_et < today_et_str)
    f_status = "final" if (is_settled_past_day and not force_prov) else "provisional"
    return final_comm, final_fees, f_status


_WEBULL_FILL_PRICE_KEYS: Tuple[str, ...] = (
    "filled_price",
    "avg_filled_price",
    "avg_fill_price",
    "filled_avg_price",
    "avg_price",
)

_WEBULL_FILLED_QTY_KEYS: Tuple[str, ...] = (
    "filled_qty",
    "filled_quantity",
    "total_filled_quantity",
    "filledQuantity",
    "totalFilledQuantity",
)


def _extract_webull_filled_qty(
    obj: Any,
    *,
    warnings_out: Optional[List[str]] = None,
    seen_warn_keys: Optional[set[str]] = None,
    strict: bool = False,
) -> Optional[Decimal]:
    """Explicit numeric Webull fill-quantity extractor across `_WEBULL_FILLED_QTY_KEYS`
    (never `qty`/`quantity`/`total_quantity`). Treats `"0"` numerically rather than via
    Python truthy `or` chaining so `"0"` never masks a later positive fill-quantity key."""
    if not isinstance(obj, dict):
        return None
    pos_pairs: List[Tuple[str, Decimal]] = []
    saw_zero = False
    for k in _WEBULL_FILLED_QTY_KEYS:
        if k not in obj:
            continue
        raw_v = obj.get(k)
        if raw_v is None:
            continue
        if isinstance(raw_v, str):
            s_strip = raw_v.strip()
            if s_strip in ("", "-", "--") or s_strip.lower() in ("null", "none", "n/a"):
                continue
        if isinstance(raw_v, (bool, dict, list, tuple, set)) or (
            isinstance(raw_v, float) and not math.isfinite(raw_v)
        ):
            if strict:
                raise ValueError(f"Invalid Webull fill quantity in {k}")
            continue
        try:
            d_val = to_decimal(raw_v)
        except ValueError:
            if strict:
                raise
            continue
        if d_val is None:
            if strict:
                raise ValueError(f"Non-finite Webull fill quantity in {k}")
            continue
        if d_val < DEC_ZERO:
            if strict:
                raise ValueError(f"Negative Webull fill quantity in {k}")
            continue
        if d_val == DEC_ZERO:
            saw_zero = True
            continue
        pos_pairs.append((k, d_val))

    if pos_pairs:
        if warnings_out is not None and len({v for _, v in pos_pairs}) > 1:
            conflict_keys = ",".join(k for k, _ in pos_pairs)
            sig = f"wb_fq_conflict:{conflict_keys}"
            if seen_warn_keys is None or sig not in seen_warn_keys:
                if seen_warn_keys is not None:
                    seen_warn_keys.add(sig)
                warnings_out.append(
                    f"Conflicting positive Webull fill-quantity keys [{conflict_keys}]; using {pos_pairs[0][0]}."
                )
        return pos_pairs[0][1]
    if saw_zero:
        return DEC_ZERO
    return None


def _webull_dict_has_nonblank_fee(obj: Dict[str, Any]) -> bool:
    for k in ("commission", "fees", "regulatory_fees"):
        v = obj.get(k)
        if v is not None and not (isinstance(v, str) and not v.strip()):
            return True
    return False


def _extract_webull_best_fill_price(item: Dict[str, Any], allow_zero: bool = False) -> Optional[Decimal]:
    """Extracts the highest-precision valid positive fill price from a Webull order/leg dict
    checking `_WEBULL_FILL_PRICE_KEYS`. Anchors to the first positive key (`filled_price` when
    present) and accepts a higher-scale sibling key ONLY when consistent within
    `< 10^-max(2, scale(anchor_price))` and `< 10^-max(2, scale(best_price))` (skipping
    non-numeric secondary placeholders like `"-"` or `"MARKET"` without dropping the order).
    When `allow_zero=True`, returns `DEC_ZERO` if no positive fill price exists and an explicit
    numeric `0` fill price is present (still returning `None` for missing/blank/unparseable)."""
    if not isinstance(item, dict):
        return None
    anchor_d: Optional[Decimal] = None
    anchor_scale: int = 0
    best_d: Optional[Decimal] = None
    best_scale: int = 0
    tol: Optional[Decimal] = None
    saw_explicit_zero = False

    for k in _WEBULL_FILL_PRICE_KEYS:
        try:
            d_val = to_decimal(item.get(k))
        except ValueError:
            continue
        if d_val is None or d_val < DEC_ZERO:
            continue
        if d_val == DEC_ZERO:
            saw_explicit_zero = True
            continue
        norm_s = dec_str(d_val, PRICE_QUANT) or str(d_val)
        sc = _decimal_frac_scale(norm_s)
        if anchor_d is None:
            anchor_d = d_val
            anchor_scale = sc
            best_d = d_val
            best_scale = sc
            tol = Decimal(10) ** (-max(2, anchor_scale))
        else:
            assert tol is not None and best_d is not None
            best_tol = Decimal(10) ** (-max(2, best_scale))
            if sc > best_scale and abs(d_val - anchor_d) < tol and abs(d_val - best_d) < best_tol:
                best_d = d_val
                best_scale = sc
    if best_d is not None:
        return best_d
    if allow_zero and saw_explicit_zero:
        return DEC_ZERO
    return None


def _parent_has_explicit_occ(obj: Dict[str, Any]) -> bool:
    tkr = obj.get("ticker") if isinstance(obj.get("ticker"), dict) else {}
    for raw_occ in (
        obj.get("occ_symbol"),
        obj.get("option_symbol"),
        obj.get("contract_symbol"),
        obj.get("symbol"),
        tkr.get("occ_symbol"),
        tkr.get("option_symbol"),
        tkr.get("contract_symbol"),
        tkr.get("symbol"),
    ):
        s_occ = str(raw_occ or "").strip().upper()
        if s_occ and _WEBULL_STRICT_OCC_RE.match(s_occ):
            return True
    return False


def _webull_child_is_actionable(c: Any) -> bool:
    if not isinstance(c, dict):
        return False
    for sk in _WEBULL_SUBORDER_LIST_KEYS:
        sv = c.get(sk)
        if isinstance(sv, list) and any(isinstance(x, dict) for x in sv):
            return True
    for lk in ("legs", "items"):
        lv = c.get(lk)
        if isinstance(lv, list) and any(isinstance(x, dict) for x in lv):
            return True
    ctkr = c.get("ticker") if isinstance(c.get("ticker"), dict) else {}
    has_sym = any(
        bool(str(raw_s or "").strip())
        for raw_s in (
            c.get("symbol"),
            c.get("occ_symbol"),
            c.get("option_symbol"),
            c.get("contract_symbol"),
            ctkr.get("symbol"),
            ctkr.get("occ_symbol"),
            ctkr.get("option_symbol"),
            ctkr.get("contract_symbol"),
        )
    )
    if not has_sym:
        return False
    if _extract_webull_filled_qty(c) is not None or any(fk in c for fk in _WEBULL_FILLED_QTY_KEYS):
        return True
    c_stat_u = normalize_webull_status(c.get("status") or c.get("order_status"))
    if c_stat_u and c_stat_u not in WEBULL_TERMINAL_STATUSES:
        return True
    return False


_WB_NON_SPREAD_PARENTS = frozenset(
    {
        "",
        "OTO",
        "OCO",
        "OTOCO",
        "BRACKET",
        "MASTER",
        "STOP LOSS",
        "STOP PROFIT",
        "STOP LOSS PROFIT",
        "ONE TRIGGERS OTHER",
        "ONE CANCELS OTHER",
        "FIRST TRIGGERS OCO",
        "SINGLE",
        "NORMAL",
        "EQUITY",
        "NONE",
    }
)
_WB_EXPLICIT_CUSTOM_COMBOS = frozenset(
    {"CUSTOM", "COMBO", "SPREAD", "MULTI LEG", "MULTILEG", "OPTION COMBO", "ROLL"}
)


def _unwrap_webull_orders(
    orders: Sequence[Dict[str, Any]],
    warnings_out: Optional[List[str]] = None,
    seen_warn_keys: Optional[set[str]] = None,
) -> List[Dict[str, Any]]:
    """Recursively unwraps (`max_depth = 4`) Webull combo/OTO/bracket container orders whose
    sub-order list (`_WEBULL_SUBORDER_LIST_KEYS`) holds executable sub-orders, while preserving
    H4-safe `legs[]` parent containers (`parentOid` + `wb_api1|acct|parentOid|leg` source keys)
    and propagating status, timestamps, `_parent_combo_group`, and innermost `_parent_fee_group`."""
    max_depth = 4
    flat: List[Dict[str, Any]] = []

    def _subtree_has_terminal_filled(sub_list: Sequence[Any], inh_status: Any, rem_d: int) -> bool:
        for ch in sub_list:
            if not isinstance(ch, dict):
                continue
            ch_raw_st = ch.get("status") or ch.get("order_status") or inh_status
            ch_sub = None
            if rem_d > 0:
                for sk in _WEBULL_SUBORDER_LIST_KEYS:
                    sv = ch.get(sk)
                    if isinstance(sv, list) and any(isinstance(x, dict) for x in sv):
                        ch_sub = sv
                        break
            if ch_sub is not None and _subtree_has_terminal_filled(ch_sub, ch_raw_st, rem_d - 1):
                return True
            if normalize_webull_status(ch_raw_st) not in WEBULL_TERMINAL_STATUSES:
                continue
            c_fq = _extract_webull_filled_qty(ch) or DEC_ZERO
            c_legs = (
                ch.get("legs")
                if isinstance(ch.get("legs"), list) and ch.get("legs")
                else (ch.get("items") if isinstance(ch.get("items"), list) and ch.get("items") else None)
            )
            if c_fq <= DEC_ZERO and c_legs:
                pos_lqs = [
                    q
                    for q in (_extract_webull_filled_qty(lg) for lg in c_legs if isinstance(lg, dict))
                    if q is not None and q > DEC_ZERO
                ]
                if pos_lqs:
                    c_fq = max(pos_lqs)
            if c_fq > DEC_ZERO:
                return True
        return False

    def _subtree_any_terminal_filled_has_fee(sub_list: Sequence[Any], inh_status: Any, rem_d: int) -> bool:
        for ch in sub_list:
            if not isinstance(ch, dict):
                continue
            ch_raw_st = ch.get("status") or ch.get("order_status") or inh_status
            ch_sub = None
            if rem_d > 0:
                for sk in _WEBULL_SUBORDER_LIST_KEYS:
                    sv = ch.get(sk)
                    if isinstance(sv, list) and any(isinstance(x, dict) for x in sv):
                        ch_sub = sv
                        break
            if ch_sub is not None:
                if _webull_dict_has_nonblank_fee(ch) and _subtree_has_terminal_filled(
                    ch_sub, ch_raw_st, rem_d - 1
                ):
                    return True
                if _subtree_any_terminal_filled_has_fee(ch_sub, ch_raw_st, rem_d - 1):
                    return True
            if normalize_webull_status(ch_raw_st) not in WEBULL_TERMINAL_STATUSES:
                continue
            c_fq = _extract_webull_filled_qty(ch) or DEC_ZERO
            c_legs = (
                ch.get("legs")
                if isinstance(ch.get("legs"), list) and ch.get("legs")
                else (ch.get("items") if isinstance(ch.get("items"), list) and ch.get("items") else None)
            )
            if c_fq <= DEC_ZERO and c_legs:
                pos_lqs = [
                    q
                    for q in (_extract_webull_filled_qty(lg) for lg in c_legs if isinstance(lg, dict))
                    if q is not None and q > DEC_ZERO
                ]
                if pos_lqs:
                    c_fq = max(pos_lqs)
            if c_fq <= DEC_ZERO:
                continue
            if _webull_dict_has_nonblank_fee(ch) or (
                c_legs and any(isinstance(lg, dict) and _webull_dict_has_nonblank_fee(lg) for lg in c_legs)
            ):
                return True
        return False

    def _subtree_has_actionable_option_child(sub_list: Sequence[Any], rem_d: int) -> bool:
        for ch in sub_list:
            if not isinstance(ch, dict) or not _webull_child_is_actionable(ch):
                continue
            ch_legs = (
                ch.get("legs")
                if isinstance(ch.get("legs"), list) and ch.get("legs")
                else (ch.get("items") if isinstance(ch.get("items"), list) and ch.get("items") else None)
            )
            if ch_legs:
                if any(
                    isinstance(lg, dict) and _classify_webull_api_instrument(lg)[0] == "OPTION"
                    for lg in ch_legs
                ):
                    return True
            elif _classify_webull_api_instrument(ch)[0] == "OPTION":
                return True
            if rem_d > 0:
                for sk in _WEBULL_SUBORDER_LIST_KEYS:
                    sv = ch.get(sk)
                    if isinstance(sv, list) and any(isinstance(x, dict) for x in sv):
                        if _subtree_has_actionable_option_child(sv, rem_d - 1):
                            return True
                        break
        return False

    def _visit(ord_obj: Dict[str, Any], idx_path: str, depth: int) -> None:
        sub_orders: Optional[List[Any]] = None
        if depth < max_depth:
            for sk in _WEBULL_SUBORDER_LIST_KEYS:
                sv = ord_obj.get(sk)
                if isinstance(sv, list) and any(isinstance(x, dict) for x in sv):
                    sub_orders = sv
                    break

        own_legs = (
            ord_obj.get("legs")
            if isinstance(ord_obj.get("legs"), list) and ord_obj.get("legs")
            else (
                ord_obj.get("items")
                if isinstance(ord_obj.get("items"), list) and ord_obj.get("items")
                else None
            )
        )
        parent_has_own_legs = own_legs is not None
        raw_top_filled = _extract_webull_filled_qty(ord_obj)
        if raw_top_filled is not None and raw_top_filled > DEC_ZERO:
            eff_top_filled = raw_top_filled
        else:
            pos_own_leg_qs = [
                q
                for q in (_extract_webull_filled_qty(lg) for lg in (own_legs or []) if isinstance(lg, dict))
                if q is not None and q > DEC_ZERO
            ]
            eff_top_filled = max(pos_own_leg_qs) if pos_own_leg_qs else DEC_ZERO

        top_pos_price = _extract_webull_best_fill_price(ord_obj, allow_zero=False)
        top_sym = str(ord_obj.get("symbol") or "").strip()
        top_side = normalize_webull_side_fail_closed(ord_obj.get("side") or ord_obj.get("action"))
        top_asset_t = _classify_webull_api_instrument(ord_obj)[0] if not parent_has_own_legs else None

        raw_parent_combo = str(
            ord_obj.get("combo_type")
            or ord_obj.get("option_strategy")
            or ord_obj.get("strategy_type")
            or ""
        ).strip().upper()
        raw_parent_combo_norm = " ".join(re.sub(r"[_-]+", " ", raw_parent_combo).split())
        parent_is_spread_combo = False
        if raw_parent_combo_norm and raw_parent_combo_norm not in _WB_NON_SPREAD_PARENTS:
            norm_parent_strat = normalize_raw_combo_strategy(raw_parent_combo_norm)
            if (norm_parent_strat and norm_parent_strat != "CUSTOM") or (
                raw_parent_combo_norm in _WB_EXPLICIT_CUSTOM_COMBOS
            ):
                parent_is_spread_combo = True

        should_unwrap = False
        if sub_orders is not None and any(_webull_child_is_actionable(c) for c in sub_orders):
            if parent_has_own_legs:
                should_unwrap = eff_top_filled <= DEC_ZERO
            else:
                parent_has_occ = _parent_has_explicit_occ(ord_obj)
                should_unwrap = (
                    (eff_top_filled <= DEC_ZERO)
                    or (top_pos_price is None)
                    or (not top_sym)
                    or (top_side is None)
                    or (top_asset_t is None)
                    or (
                        not parent_has_occ
                        and (
                            top_asset_t == "OPTION"
                            or parent_is_spread_combo
                            or _subtree_has_actionable_option_child(sub_orders, max_depth - depth - 1)
                        )
                    )
                )

        if should_unwrap and sub_orders is not None:
            parent_status = ord_obj.get("status") or ord_obj.get("order_status")
            parent_has_fee_keys = any(k in ord_obj for k in ("commission", "fees", "regulatory_fees"))
            any_terminal_filled_child_has_fee = False
            if parent_has_fee_keys:
                any_terminal_filled_child_has_fee = _subtree_any_terminal_filled_has_fee(
                    sub_orders, parent_status, max_depth - depth - 1
                )

            p_oid = (
                _first_nonblank_webull_id(
                    ord_obj,
                    (
                        "order_id",
                        "client_order_id",
                        "combo_order_id",
                        "orderId",
                        "clientOrderId",
                        "comboOrderId",
                    ),
                )
                or idx_path
            )
            pfg_descriptor: Optional[Dict[str, Any]] = None
            if parent_has_fee_keys and not any_terminal_filled_child_has_fee:
                pfg_descriptor = {
                    "group_id": f"pfg|{idx_path}|{p_oid}",
                    "parent_fee_carrier": {
                        k: ord_obj[k] for k in ("commission", "fees", "regulatory_fees") if k in ord_obj
                    },
                }
            inherited_pfg = (
                ord_obj.get("_parent_fee_group")
                if isinstance(ord_obj.get("_parent_fee_group"), dict)
                else None
            )
            eff_pfg = pfg_descriptor if pfg_descriptor is not None else inherited_pfg

            pcg_descriptor: Optional[Dict[str, Any]] = (
                {
                    "effective_oid": p_oid,
                    "raw_strategy": raw_parent_combo,
                }
                if parent_is_spread_combo
                else None
            )
            inherited_pcg = (
                ord_obj.get("_parent_combo_group")
                if isinstance(ord_obj.get("_parent_combo_group"), dict)
                else None
            )
            eff_pcg = pcg_descriptor if pcg_descriptor is not None else inherited_pcg

            for c_idx, child in enumerate(sub_orders):
                if not isinstance(child, dict):
                    continue
                merged = dict(child)
                if not (merged.get("status") or merged.get("order_status")) and parent_status:
                    merged["status"] = parent_status
                if not any(merged.get(k) not in (None, "") for k in _WEBULL_PLACE_TIME_KEYS):
                    for k in _WEBULL_PLACE_TIME_KEYS:
                        if ord_obj.get(k) not in (None, ""):
                            merged[k] = ord_obj[k]
                            break
                if not any(merged.get(k) not in (None, "") for k in _WEBULL_TRUE_FILL_TIME_KEYS):
                    copied_true_ft = False
                    for k in _WEBULL_TRUE_FILL_TIME_KEYS:
                        if ord_obj.get(k) not in (None, ""):
                            merged[k] = ord_obj[k]
                            copied_true_ft = True
                            break
                    if not copied_true_ft and not any(
                        merged.get(k) not in (None, "") for k in _WEBULL_UPDATE_TIME_KEYS
                    ):
                        for k in _WEBULL_UPDATE_TIME_KEYS:
                            if ord_obj.get(k) not in (None, ""):
                                merged[k] = ord_obj[k]
                                break
                if eff_pfg is not None:
                    merged["_parent_fee_group"] = eff_pfg
                if eff_pcg is not None:
                    merged["_parent_combo_group"] = eff_pcg
                _visit(merged, f"{idx_path}.{c_idx}", depth + 1)
            return

        if (
            sub_orders is not None
            and len(sub_orders) > 1
            and eff_top_filled > DEC_ZERO
            and top_pos_price is not None
            and top_sym
            and warnings_out is not None
        ):
            sig_c = "container_with_top_fill_and_suborders"
            if seen_warn_keys is None or sig_c not in seen_warn_keys:
                if seen_warn_keys is not None:
                    seen_warn_keys.add(sig_c)
                top_keys = ",".join(
                    sorted(
                        str(k)
                        for k in ord_obj.keys()
                        if k not in ("_parent_fee_group", "_parent_combo_group")
                    )[:10]
                )
                warnings_out.append(
                    f"Webull container_with_top_fill_and_suborders detected (keys=[{top_keys}]); keeping parent order."
                )
        flat.append(ord_obj)

    for ord_idx, ord_obj in enumerate(orders):
        if not isinstance(ord_obj, dict):
            continue
        _visit(ord_obj, str(ord_idx), 0)
    return flat


def _resolve_webull_fill_ts_preferring_true(
    *objs: Optional[Dict[str, Any]],
) -> Tuple[Optional[Tuple[str, str, str, int]], bool]:
    """Tries `_WEBULL_TRUE_FILL_TIME_KEYS` across `objs` in order first; falls back to
    `_WEBULL_UPDATE_TIME_KEYS` only when no true fill timestamp exists, returning `(parsed_ts, used_update_fallback)`."""
    for obj in objs:
        if isinstance(obj, dict):
            ts = _first_parseable_webull_timestamp(obj, _WEBULL_TRUE_FILL_TIME_KEYS)
            if ts is not None:
                return ts, False
    for obj in objs:
        if isinstance(obj, dict):
            ts = _first_parseable_webull_timestamp(obj, _WEBULL_UPDATE_TIME_KEYS)
            if ts is not None:
                return ts, True
    return None, False


def _parse_webull_api_orders(
    orders: Sequence[Dict[str, Any]],
    canon_acct: str,
    min_trade_date_et: Optional[str] = None,
    today_et_str: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[str], bool]:
    raw_emitted_execs: List[Dict[str, Any]] = []
    quarantined: List[Dict[str, Any]] = []
    pending_partials: List[Dict[str, Any]] = []
    warnings: List[str] = []
    seen_warn_keys: set[str] = set()
    had_order_errors = False
    eff_today_et = today_et_str or now_et_date_str()
    try:
        settled_cutoff_2d = (dt.date.fromisoformat(eff_today_et) - dt.timedelta(days=2)).isoformat()
    except Exception:
        settled_cutoff_2d = ""

    parent_fee_groups: Dict[str, Dict[str, Any]] = {}
    batch_any_explicit_fee_key = False
    aborted_exec_ids_local: set[int] = set()
    raw_combo_block_errors: set[Any] = set()
    partial_pcg_blocks: set[Any] = set()

    def _get_or_init_pfg(pfg: Dict[str, Any]) -> Dict[str, Any]:
        gid = str(pfg["group_id"])
        return parent_fee_groups.setdefault(
            gid,
            {
                "carrier": pfg["parent_fee_carrier"],
                "execs": [],
                "any_child_own_fee": False,
                "any_child_fee_abort": False,
                "has_unemitted_filled_sibling": False,
            },
        )

    for order in _unwrap_webull_orders(orders, warnings_out=warnings, seen_warn_keys=seen_warn_keys):
        oid = _first_nonblank_webull_id(
            order,
            ("order_id", "client_order_id", "combo_order_id", "orderId", "clientOrderId", "comboOrderId"),
        )
        pfg_info = order.get("_parent_fee_group") if isinstance(order.get("_parent_fee_group"), dict) else None
        pcg_info = order.get("_parent_combo_group") if isinstance(order.get("_parent_combo_group"), dict) else None
        pcg_blk_key = (canon_acct, f"wb_oid|{pcg_info['effective_oid']}") if pcg_info is not None else None
        if not oid:
            if pfg_info is not None or pcg_blk_key is not None:
                no_oid_fq = _extract_webull_filled_qty(order) or DEC_ZERO
                no_oid_legs = (
                    order.get("legs")
                    if isinstance(order.get("legs"), list) and order.get("legs")
                    else (
                        order.get("items")
                        if isinstance(order.get("items"), list) and order.get("items")
                        else None
                    )
                )
                if no_oid_fq <= DEC_ZERO and no_oid_legs:
                    no_oid_pos_lqs = [
                        q
                        for q in (_extract_webull_filled_qty(lg) for lg in no_oid_legs if isinstance(lg, dict))
                        if q is not None and q > DEC_ZERO
                    ]
                    if no_oid_pos_lqs:
                        no_oid_fq = max(no_oid_pos_lqs)
                if no_oid_fq > DEC_ZERO:
                    if pfg_info is not None:
                        _get_or_init_pfg(pfg_info)["has_unemitted_filled_sibling"] = True
                    if pcg_blk_key is not None:
                        raw_combo_block_errors.add(pcg_blk_key)
            continue
        oid_tail = oid[-6:] if len(oid) > 6 else oid

        try:
            status_u = normalize_webull_status(order.get("status") or order.get("order_status"))
            sub_legs = (
                order.get("legs")
                if isinstance(order.get("legs"), list) and order.get("legs")
                else (
                    order.get("items")
                    if isinstance(order.get("items"), list) and order.get("items")
                    else None
                )
            )

            top_filled_q = _extract_webull_filled_qty(
                order,
                warnings_out=warnings,
                seen_warn_keys=seen_warn_keys,
                strict=True,
            )
            if (top_filled_q is None or top_filled_q <= DEC_ZERO) and sub_legs:
                pos_leg_qs = [
                    q
                    for q in (
                        _extract_webull_filled_qty(
                            lg,
                            warnings_out=warnings,
                            seen_warn_keys=seen_warn_keys,
                            strict=True,
                        )
                        for lg in sub_legs
                        if isinstance(lg, dict)
                    )
                    if q is not None and q > DEC_ZERO
                ]
                if pos_leg_qs:
                    top_filled_q = max(pos_leg_qs)

            # Terminal-only ingestion rule: working partials are surfaced in `pending_partials`, never frozen early
            if status_u not in WEBULL_TERMINAL_STATUSES:
                if top_filled_q is not None and top_filled_q > DEC_ZERO:
                    if pfg_info is not None:
                        _get_or_init_pfg(pfg_info)["has_unemitted_filled_sibling"] = True
                    if pcg_blk_key is not None:
                        raw_combo_block_errors.add(pcg_blk_key)
                    dict_sub_legs = [lg for lg in (sub_legs or []) if isinstance(lg, dict)]
                    p_ts, _ = _resolve_webull_fill_ts_preferring_true(order, *dict_sub_legs)
                    if p_ts is None:
                        p_ts = _first_parseable_webull_timestamp(order, _WEBULL_PLACE_TIME_KEYS)
                        if p_ts is None:
                            for d_lg in dict_sub_legs:
                                p_ts = _first_parseable_webull_timestamp(d_lg, _WEBULL_PLACE_TIME_KEYS)
                                if p_ts is not None:
                                    break
                    p_date_et = p_ts[2] if p_ts is not None else ""
                    if min_trade_date_et and p_date_et and p_date_et < min_trade_date_et:
                        continue
                    sym_preview = str(order.get("symbol") or "MULTI").strip().upper()
                    partial_entry: Dict[str, Any] = {
                        "symbol": sym_preview,
                        "status": status_u or "WORKING",
                        "filled_qty": dec_str(top_filled_q, QTY_QUANT) or "0",
                    }
                    if p_date_et:
                        partial_entry["trade_date_et"] = p_date_et
                    pending_partials.append(partial_entry)
                continue

            if top_filled_q is None or top_filled_q <= DEC_ZERO:
                if pcg_blk_key is not None:
                    partial_pcg_blocks.add(pcg_blk_key)
                continue

            # Multi-leg order handling (`len(sub_legs) > 1`): partition filled vs unfilled legs and check leg timestamps
            if sub_legs and len(sub_legs) > 1:
                valid_legs = [lg for lg in sub_legs if isinstance(lg, dict)]
                parent_place_ts = _first_parseable_webull_timestamp(order, _WEBULL_PLACE_TIME_KEYS)
                effective_oid = str(pcg_info["effective_oid"]) if pcg_info is not None else oid
                raw_combo_strat = (
                    str(pcg_info.get("raw_strategy") or "")
                    if pcg_info is not None
                    else str(order.get("combo_type") or order.get("option_strategy") or order.get("strategy_type") or "")
                )
                ml_blk_key = (canon_acct, f"wb_oid|{effective_oid}")
                ml_seed_base = f"wb_cg1|oid|{effective_oid}"

                def _quarantine_multileg_order(reason_code: str) -> None:
                    if pfg_info is not None:
                        _get_or_init_pfg(pfg_info)["has_unemitted_filled_sibling"] = True
                    raw_combo_block_errors.add(ml_blk_key)
                    q_fill_ts, _ = _resolve_webull_fill_ts_preferring_true(order, *valid_legs)
                    if q_fill_ts is None:
                        warnings.append(f"Skipped Webull order ...{oid_tail} with missing/invalid filled_time")
                        return
                    _, q_et_str, q_date_et, _ = q_fill_ts
                    if min_trade_date_et and q_date_et < min_trade_date_et:
                        return
                    net_p = _extract_webull_best_fill_price(order) or DEC_ZERO
                    quarantined.append(
                        {
                            "account": canon_acct,
                            "exec_time_et": q_et_str,
                            "trade_date_et": q_date_et,
                            "symbol": str(order.get("symbol") or "COMBO").strip().upper() or "COMBO",
                            "asset_type": "OPTION",
                            "side": str(order.get("side") or "COMBO").strip().upper() or "COMBO",
                            "pos_effect": None,
                            "qty": top_filled_q,
                            "price": abs(net_p),
                            "reason": reason_code,
                            "source": "webull_api",
                            "raw_ref": f"webull_api:...{oid_tail}",
                        }
                    )

                if not valid_legs:
                    _quarantine_multileg_order("webull_multi_leg_no_leg_price")
                    continue

                filled_leg_entries: List[Tuple[int, Dict[str, Any], Decimal, Optional[Decimal], Any]] = []
                ambiguous_partial_qty = False
                for l_idx, lg in enumerate(valid_legs):
                    leg_fq = _extract_webull_filled_qty(
                        lg,
                        warnings_out=warnings,
                        seen_warn_keys=seen_warn_keys,
                        strict=True,
                    )
                    lp_d = _extract_webull_best_fill_price(lg, allow_zero=True)
                    cls_t = _classify_webull_api_instrument(lg)
                    if (leg_fq is not None and leg_fq <= DEC_ZERO) or (
                        status_u != "FILLED" and leg_fq is None and (lp_d is None or lp_d == DEC_ZERO)
                    ):
                        # Unfilled leg on a partially filled terminal multi-leg order: skip cleanly
                        continue
                    if status_u != "FILLED" and leg_fq is None and lp_d is not None and lp_d > DEC_ZERO:
                        ambiguous_partial_qty = True
                        continue
                    if leg_fq is not None:
                        l_qty = leg_fq
                    else:
                        l_qty_ord: Optional[Decimal] = None
                        for qk in ("qty", "quantity"):
                            raw_oq = lg.get(qk)
                            if raw_oq is None or (isinstance(raw_oq, str) and raw_oq.strip() in ("", "-", "--")):
                                continue
                            cand_oq = to_decimal(raw_oq)
                            if cand_oq is not None and cand_oq > DEC_ZERO:
                                l_qty_ord = cand_oq
                                break
                        l_qty = l_qty_ord if l_qty_ord is not None else top_filled_q
                    filled_leg_entries.append((l_idx, lg, l_qty, lp_d, cls_t))

                if ambiguous_partial_qty:
                    _quarantine_multileg_order("webull_multi_leg_partial_ambiguous_qty")
                    continue

                if not filled_leg_entries:
                    _quarantine_multileg_order(
                        "webull_multi_leg_no_leg_price"
                        if any(_extract_webull_filled_qty(lg) is None for lg in valid_legs)
                        else "webull_multi_leg_partial_ambiguous_qty"
                    )
                    continue

                any_missing_or_neg = any(
                    lp_d is None or lp_d < DEC_ZERO for _, _, _, lp_d, _ in filled_leg_entries
                )
                any_pos_leg = any(
                    lp_d is not None and lp_d > DEC_ZERO for _, _, _, lp_d, _ in filled_leg_entries
                )
                allow_zero_wing = (len(filled_leg_entries) >= 2 and any_pos_leg) or (
                    status_u == "FILLED" and any_pos_leg
                )
                invalid_zero_leg = any(
                    (lp_d == DEC_ZERO and (cls_t[0] != "OPTION" or not allow_zero_wing))
                    for _, _, _, lp_d, cls_t in filled_leg_entries
                )
                if any_missing_or_neg or invalid_zero_leg:
                    _quarantine_multileg_order("webull_multi_leg_no_leg_price")
                    continue

                eff_raw_combo_strat = "" if len(filled_leg_entries) < len(valid_legs) else raw_combo_strat

                emitted_legs: List[Dict[str, Any]] = []
                any_leg_has_own_fees = False
                any_leg_fee_abort = False
                any_leg_unemitted = False
                for l_idx, lg, l_qty, lp_d, cls_t in filled_leg_entries:
                    assert lp_d is not None
                    l_id = str(lg.get("leg_id") or lg.get("id") or l_idx).strip()

                    leg_fill_ts, leg_used_upd = _resolve_webull_fill_ts_preferring_true(lg, order)
                    if leg_fill_ts is None:
                        any_leg_unemitted = True
                        warnings.append(f"Skipped Webull order ...{oid_tail}:L{l_id} with missing/invalid filled_time")
                        continue
                    l_utc_iso, l_et_str, l_date_et, l_epoch_us = leg_fill_ts
                    leg_place_ts = _first_parseable_webull_timestamp(lg, _WEBULL_PLACE_TIME_KEYS) or parent_place_ts
                    l_placed_utc = leg_place_ts[0] if leg_place_ts is not None else ""
                    l_placed_sfx = f"|placed={l_placed_utc}" if l_placed_utc else ""
                    l_ft_upd_sfx = "|ft=update" if leg_used_upd else ""

                    l_side = normalize_webull_side_fail_closed(lg.get("side") or lg.get("action"))
                    asset_t, canon_sym, underlying, mult, q_reason = cls_t
                    if l_side is None or asset_t is None:
                        any_leg_unemitted = True
                        if not min_trade_date_et or l_date_et >= min_trade_date_et:
                            quarantined.append(
                                {
                                    "account": canon_acct,
                                    "exec_time_et": l_et_str,
                                    "trade_date_et": l_date_et,
                                    "symbol": canon_sym or "UNKNOWN",
                                    "asset_type": asset_t or "UNKNOWN",
                                    "side": l_side or str(lg.get("side") or "UNKNOWN").upper(),
                                    "pos_effect": None,
                                    "qty": l_qty,
                                    "price": lp_d,
                                    "reason": q_reason or "webull_unrecognized_side",
                                    "source": "webull_api",
                                    "raw_ref": f"webull_api:...{oid_tail}:L{l_id}",
                                }
                            )
                        continue

                    pos_intent = str(lg.get("position_intent") or lg.get("position_effect") or "").strip().upper()
                    pos_eff = "TO OPEN" if "OPEN" in pos_intent else ("TO CLOSE" if "CLOS" in pos_intent else None)
                    lg_abort = [False]
                    lg_c, lg_f, lg_fs = _extract_webull_api_commission_and_fees(
                        lg,
                        l_date_et,
                        eff_today_et,
                        warnings,
                        seen_warn_keys,
                        asset_type=asset_t,
                        side=l_side,
                        parse_abort_out=lg_abort,
                    )
                    if lg_abort[0]:
                        any_leg_fee_abort = True
                    elif any(k in lg for k in ("commission", "fees", "regulatory_fees")):
                        batch_any_explicit_fee_key = True
                    if lg_c is not None or lg_f is not None:
                        any_leg_has_own_fees = True

                    leg_exec = {
                        "account": canon_acct,
                        "exec_time_utc": l_utc_iso,
                        "exec_time_et": l_et_str,
                        "trade_date_et": l_date_et,
                        "_sort_key": (l_epoch_us, l_idx, f"{oid}|{l_id}"),
                        "symbol": canon_sym,
                        "underlying": underlying,
                        "asset_type": asset_t,
                        "multiplier": mult,
                        "side": l_side,
                        "pos_effect": pos_eff,
                        "qty": l_qty,
                        "price": lp_d,
                        "commission": lg_c,
                        "fees": lg_f,
                        "fees_status": lg_fs,
                        "source": "webull_api",
                        "source_key": f"wb_api1|{canon_acct}|{oid}|{l_id}",
                        "raw_ref": f"webull_api:...{oid_tail}:L{l_id}{l_placed_sfx}{l_ft_upd_sfx}",
                        "_combo_block_key": ml_blk_key if asset_t == "OPTION" else None,
                        "_combo_seed_base": ml_seed_base if asset_t == "OPTION" else None,
                        "_combo_raw_strategy": eff_raw_combo_strat if asset_t == "OPTION" else None,
                    }
                    if lg_abort[0]:
                        aborted_exec_ids_local.add(id(leg_exec))
                    emitted_legs.append(leg_exec)

                if any_leg_unemitted:
                    raw_combo_block_errors.add(ml_blk_key)

                ord_allocated_fees = False
                if emitted_legs and not any_leg_has_own_fees and not any_leg_fee_abort:
                    ord_max_date = max(el["trade_date_et"] for el in emitted_legs)
                    ord_all_eq_buy = all(el["asset_type"] == "EQUITY" and el["side"] == "BUY" for el in emitted_legs)
                    ord_fee_abort = [False]
                    ord_c, ord_f, ord_fs = _extract_webull_api_commission_and_fees(
                        order,
                        ord_max_date,
                        eff_today_et,
                        warnings,
                        seen_warn_keys,
                        asset_type=("EQUITY" if ord_all_eq_buy else "OPTION"),
                        side=("BUY" if ord_all_eq_buy else ""),
                        parse_abort_out=ord_fee_abort,
                    )
                    if ord_fee_abort[0]:
                        any_leg_fee_abort = True
                        for el in emitted_legs:
                            aborted_exec_ids_local.add(id(el))
                    else:
                        if any(k in order for k in ("commission", "fees", "regulatory_fees")):
                            batch_any_explicit_fee_key = True
                        if ord_c is not None or ord_f is not None:
                            weights = [el["qty"] for el in emitted_legs]
                            c_splits = allocate_pro_rata(ord_c if ord_c is not None else DEC_ZERO, weights, FEE_QUANT)
                            f_splits = allocate_pro_rata(ord_f if ord_f is not None else DEC_ZERO, weights, FEE_QUANT)
                            for el, cs, fs in zip(emitted_legs, c_splits, f_splits):
                                el["commission"] = cs
                                el["fees"] = fs
                                el["fees_status"] = ord_fs
                            ord_allocated_fees = True

                if pfg_info is not None:
                    g_ent = _get_or_init_pfg(pfg_info)
                    g_ent["execs"].extend(emitted_legs)
                    if any_leg_has_own_fees or ord_allocated_fees:
                        g_ent["any_child_own_fee"] = True
                    if any_leg_fee_abort:
                        g_ent["any_child_fee_abort"] = True
                    if any_leg_unemitted or not emitted_legs:
                        g_ent["has_unemitted_filled_sibling"] = True

                raw_emitted_execs.extend(emitted_legs)
                continue

            # Single-order / 1-leg extraction: merge missing top-level fields from `sub_legs[0]`
            # BEFORE resolving `fill_ts_parsed` and `place_ts_parsed` so single-leg orders carrying
            # timestamps inside `legs[0]`/`items[0]` never miss `filled_time` or `|placed=`.
            eff_item = dict(order)
            eff_item.pop("_parent_fee_group", None)
            eff_item.pop("_parent_combo_group", None)
            single_leg_dict: Optional[Dict[str, Any]] = None
            if sub_legs and len(sub_legs) == 1 and isinstance(sub_legs[0], dict):
                single_leg_dict = sub_legs[0]
                for k_l, v_l in single_leg_dict.items():
                    if eff_item.get(k_l) in (None, "") and v_l not in (None, ""):
                        eff_item[k_l] = v_l
                # Preserve explicit OCC contract symbol from `legs[0]` when parent `order["symbol"]` is
                # only the underlying (e.g. parent "SPX" vs leg "SPXW260515C05500000").
                if not eff_item.get("occ_symbol") and not _WEBULL_STRICT_OCC_RE.match(
                    str(eff_item.get("symbol") or "").strip().upper()
                ):
                    leg_tkr = single_leg_dict.get("ticker") if isinstance(single_leg_dict.get("ticker"), dict) else {}
                    for leg_occ_raw in (
                        single_leg_dict.get("occ_symbol"),
                        single_leg_dict.get("option_symbol"),
                        single_leg_dict.get("contract_symbol"),
                        single_leg_dict.get("symbol"),
                        leg_tkr.get("symbol"),
                    ):
                        leg_occ_s = str(leg_occ_raw or "").strip().upper()
                        if leg_occ_s and _WEBULL_STRICT_OCC_RE.match(leg_occ_s):
                            eff_item["occ_symbol"] = leg_occ_s
                            break

            fill_ts_parsed, used_update_fallback = _resolve_webull_fill_ts_preferring_true(
                eff_item, single_leg_dict
            )
            if fill_ts_parsed is None:
                if pfg_info is not None:
                    _get_or_init_pfg(pfg_info)["has_unemitted_filled_sibling"] = True
                if pcg_blk_key is not None:
                    raw_combo_block_errors.add(pcg_blk_key)
                warnings.append(f"Skipped Webull order ...{oid_tail} with missing/invalid filled_time")
                continue
            utc_iso, et_str, date_et, epoch_us = fill_ts_parsed

            place_ts_parsed = _first_parseable_webull_timestamp(eff_item, _WEBULL_PLACE_TIME_KEYS)
            if place_ts_parsed is None and single_leg_dict is not None:
                place_ts_parsed = _first_parseable_webull_timestamp(single_leg_dict, _WEBULL_PLACE_TIME_KEYS)
            placed_utc = place_ts_parsed[0] if place_ts_parsed is not None else ""
            placed_sfx = f"|placed={placed_utc}" if placed_utc else ""
            ft_upd_sfx = "|ft=update" if used_update_fallback else ""

            side = normalize_webull_side_fail_closed(eff_item.get("side") or eff_item.get("action"))
            asset_t, canon_sym, underlying, mult, q_reason = _classify_webull_api_instrument(eff_item)
            allow_zero_pcg = bool(pcg_info is not None and asset_t == "OPTION" and status_u == "FILLED")
            price_d = _extract_webull_best_fill_price(eff_item, allow_zero=allow_zero_pcg)
            if single_leg_dict is not None:
                leg_best_d = _extract_webull_best_fill_price(single_leg_dict, allow_zero=allow_zero_pcg)
                if price_d is None or (price_d == DEC_ZERO and leg_best_d is not None and leg_best_d > DEC_ZERO):
                    price_d = leg_best_d
                elif leg_best_d is not None and leg_best_d > DEC_ZERO and price_d > DEC_ZERO:
                    p_sc = _decimal_frac_scale(dec_str(price_d, PRICE_QUANT) or str(price_d))
                    l_sc = _decimal_frac_scale(dec_str(leg_best_d, PRICE_QUANT) or str(leg_best_d))
                    if l_sc > p_sc and abs(leg_best_d - price_d) < (Decimal(10) ** (-max(2, p_sc))):
                        price_d = leg_best_d
            if price_d is None or price_d < DEC_ZERO or (price_d == DEC_ZERO and not allow_zero_pcg):
                if pfg_info is not None:
                    _get_or_init_pfg(pfg_info)["has_unemitted_filled_sibling"] = True
                if pcg_blk_key is not None:
                    raw_combo_block_errors.add(pcg_blk_key)
                if not min_trade_date_et or date_et >= min_trade_date_et:
                    warnings.append(
                        f"Skipped filled Webull order ...{oid_tail} with missing/non-positive fill price"
                    )
                continue

            if side is None or asset_t is None:
                if pfg_info is not None:
                    _get_or_init_pfg(pfg_info)["has_unemitted_filled_sibling"] = True
                if pcg_blk_key is not None:
                    raw_combo_block_errors.add(pcg_blk_key)
                if not min_trade_date_et or date_et >= min_trade_date_et:
                    quarantined.append(
                        {
                            "account": canon_acct,
                            "exec_time_et": et_str,
                            "trade_date_et": date_et,
                            "symbol": canon_sym or "UNKNOWN",
                            "asset_type": asset_t or "UNKNOWN",
                            "side": side or str(eff_item.get("side") or "UNKNOWN").upper(),
                            "pos_effect": None,
                            "qty": top_filled_q,
                            "price": price_d,
                            "reason": q_reason or "webull_unrecognized_side",
                            "source": "webull_api",
                            "raw_ref": f"webull_api:...{oid_tail}",
                        }
                    )
                continue

            pos_intent = str(eff_item.get("position_intent") or eff_item.get("position_effect") or "").strip().upper()
            pos_eff = "TO OPEN" if "OPEN" in pos_intent else ("TO CLOSE" if "CLOS" in pos_intent else None)

            ord_abort = [False]
            comm_d, fees_d, fee_status_s = _extract_webull_api_commission_and_fees(
                eff_item,
                date_et,
                eff_today_et,
                warnings,
                seen_warn_keys,
                asset_type=asset_t,
                side=side,
                parse_abort_out=ord_abort,
            )
            if not ord_abort[0] and any(k in eff_item for k in ("commission", "fees", "regulatory_fees")):
                batch_any_explicit_fee_key = True

            single_exec = {
                "account": canon_acct,
                "exec_time_utc": utc_iso,
                "exec_time_et": et_str,
                "trade_date_et": date_et,
                "_sort_key": (epoch_us, 0, oid),
                "symbol": canon_sym,
                "underlying": underlying,
                "asset_type": asset_t,
                "multiplier": mult,
                "side": side,
                "pos_effect": pos_eff,
                "qty": top_filled_q,
                "price": price_d,
                "commission": comm_d,
                "fees": fees_d,
                "fees_status": fee_status_s,
                "source": "webull_api",
                "source_key": f"wb_api1|{canon_acct}|{oid}",
                "raw_ref": f"webull_api:...{oid_tail}{placed_sfx}{ft_upd_sfx}",
                "_combo_block_key": pcg_blk_key if (pcg_info is not None and asset_t == "OPTION") else None,
                "_combo_seed_base": (
                    f"wb_cg1|oid|{pcg_info['effective_oid']}"
                    if (pcg_info is not None and asset_t == "OPTION")
                    else None
                ),
                "_combo_raw_strategy": (
                    str(pcg_info.get("raw_strategy") or "")
                    if (pcg_info is not None and asset_t == "OPTION")
                    else None
                ),
            }
            if ord_abort[0]:
                aborted_exec_ids_local.add(id(single_exec))

            if pfg_info is not None:
                g_ent = _get_or_init_pfg(pfg_info)
                g_ent["execs"].append(single_exec)
                if comm_d is not None or fees_d is not None:
                    g_ent["any_child_own_fee"] = True
                if ord_abort[0]:
                    g_ent["any_child_fee_abort"] = True

            raw_emitted_execs.append(single_exec)
        except Exception as exc:
            had_order_errors = True
            if pfg_info is not None:
                _get_or_init_pfg(pfg_info)["has_unemitted_filled_sibling"] = True
            if pcg_blk_key is not None:
                raw_combo_block_errors.add(pcg_blk_key)
            warnings.append(f"Skipped malformed Webull order ...{oid_tail} ({type(exc).__name__}: {exc})")
            continue

    # Allocate unwrapped parent container fees once pro-rata by filled qty across emitted sibling children
    deferred_pfg_exec_ids: set[int] = set()
    for g_ent in parent_fee_groups.values():
        grp_execs = g_ent["execs"]
        if g_ent.get("has_unemitted_filled_sibling"):
            for e in grp_execs:
                deferred_pfg_exec_ids.add(id(e))
            continue
        if not grp_execs or g_ent["any_child_own_fee"] or g_ent["any_child_fee_abort"]:
            continue
        carrier = g_ent["carrier"]
        grp_max_date = max(e["trade_date_et"] for e in grp_execs)
        grp_all_eq_buy = all(e["asset_type"] == "EQUITY" and e["side"] == "BUY" for e in grp_execs)
        pfg_abort = [False]
        p_c, p_f, p_fs = _extract_webull_api_commission_and_fees(
            carrier,
            grp_max_date,
            eff_today_et,
            warnings,
            seen_warn_keys,
            asset_type=("EQUITY" if grp_all_eq_buy else "OPTION"),
            side=("BUY" if grp_all_eq_buy else ""),
            parse_abort_out=pfg_abort,
        )
        if pfg_abort[0]:
            for e in grp_execs:
                aborted_exec_ids_local.add(id(e))
            continue
        if any(k in carrier for k in ("commission", "fees", "regulatory_fees")):
            batch_any_explicit_fee_key = True
        if p_c is not None or p_f is not None:
            weights = [e["qty"] for e in grp_execs]
            c_splits = allocate_pro_rata(p_c if p_c is not None else DEC_ZERO, weights, FEE_QUANT)
            f_splits = allocate_pro_rata(p_f if p_f is not None else DEC_ZERO, weights, FEE_QUANT)
            for e, cs, fs in zip(grp_execs, c_splits, f_splits):
                e["commission"] = cs
                e["fees"] = fs
                e["fees_status"] = p_fs

    # Data-driven settled $0.00 fee finalization for EQUITY BUY orders ONLY when the same account
    # sync payload proves Webull's fee schema is active and zero Equity BUYs had non-zero fees.
    batch_any_equity_buy_nonzero_fee = False
    for e in raw_emitted_execs:
        if e["asset_type"] == "EQUITY" and e["side"] == "BUY":
            if id(e) in aborted_exec_ids_local:
                batch_any_equity_buy_nonzero_fee = True
                break
            c_v = e.get("commission")
            f_v = e.get("fees")
            if (c_v is not None and c_v > DEC_ZERO) or (f_v is not None and f_v > DEC_ZERO):
                batch_any_equity_buy_nonzero_fee = True
                break

    if batch_any_explicit_fee_key and not batch_any_equity_buy_nonzero_fee and settled_cutoff_2d:
        for e in raw_emitted_execs:
            if (
                e["asset_type"] == "EQUITY"
                and e["side"] == "BUY"
                and e.get("commission") is None
                and e.get("fees") is None
                and e.get("fees_status") == "provisional"
                and id(e) not in aborted_exec_ids_local
                and id(e) not in deferred_pfg_exec_ids
                and e["trade_date_et"] <= settled_cutoff_2d
            ):
                e["commission"] = DEC_ZERO
                e["fees"] = DEC_ZERO
                e["fees_status"] = "final"

    if partial_pcg_blocks:
        for e in raw_emitted_execs:
            if e.get("_combo_block_key") in partial_pcg_blocks:
                e["_combo_raw_strategy"] = ""

    finalize_parsed_combo_blocks(raw_emitted_execs, raw_combo_block_errors, warnings)
    execs = [
        e for e in raw_emitted_execs if not min_trade_date_et or e["trade_date_et"] >= min_trade_date_et
    ]
    return execs, quarantined, pending_partials, warnings, had_order_errors
