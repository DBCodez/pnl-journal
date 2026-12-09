#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""
PnL Journal — Localhost-Only HTTP Server (`127.0.0.1`) & Embedded
Dark-Mode Tradervue-Inspired Dashboard (`journal_server.py`).

Zero external web requests, zero CDNs, Python 3 Standard Library ONLY.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import contextlib
import ctypes
import datetime as dt
import hashlib
import html
import http.client
import http.server
import io
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import zipfile

# ==============================================================================
# Frozen Public Release & Self-Heal Rollback Preamble (Stdlib-Only Before App Imports)
# ==============================================================================
# FROZEN OTA CONTRACT (v2.1.0+):
#   - Release tag: `vX.Y.Z` (stable 3-part semver; pre-releases with `-` are ignored by stable updater)
#   - Release assets: `pnl-journal-vX.Y.Z.zip` and `SHA256SUMS.txt`
#   - Self-check CLI: `python journal_server.py --self-check` -> exit 0 + `{"ok": true, "version": "X.Y.Z"}`
#   - Takeover CLI:   `pythonw journal_server.py --detach --no-browser --port P --db DB --log-file LOG --complete-update-takeover`

_MODULE_DIR = os.path.dirname(os.path.abspath(__file__))
_BUILD_ID_FILES: Tuple[str, ...] = ("journal_server.py", "journal_db.py", "broker_sync.py")


def _compute_build_id(app_dir: str) -> str:
    """Computes an opaque 16-hex-char SHA-256 build fingerprint over the raw bytes of the
    three runtime Python modules in `app_dir` (content-only, single read per file, fail-safe
    returning `""` on any error so read-only or transient-replace paths never break boot)."""
    try:
        h = hashlib.sha256()
        for fname in _BUILD_ID_FILES:
            fpath = os.path.join(app_dir, fname)
            with open(fpath, "rb") as fh:
                raw = fh.read()
            h.update(fname.encode("utf-8"))
            h.update(b"\x00")
            h.update(str(len(raw)).encode("ascii"))
            h.update(b"\x00")
            h.update(raw)
            h.update(b"\x00")
        return h.hexdigest()[:16]
    except Exception:
        return ""


_BOOT_BUILD_ID = _compute_build_id(_MODULE_DIR)

GITHUB_REPO_OWNER = "DBCodez"
GITHUB_REPO_NAME = "pnl-journal"
GITHUB_REPO_HTML_URL = f"https://github.com/{GITHUB_REPO_OWNER}/{GITHUB_REPO_NAME}"
GITHUB_ISSUES_NEW_URL = f"{GITHUB_REPO_HTML_URL}/issues"
GITHUB_LATEST_RELEASE_API_URL = f"https://api.github.com/repos/{GITHUB_REPO_OWNER}/{GITHUB_REPO_NAME}/releases/latest"
SUPPORT_BUYMEACOFFEE_URL = "https://buymeacoffee.com/dbcodez"
DEFAULT_BUG_REPORT_URL = ""  # Empty in v2.1.0; optional local `"bug_report_url"` supported in ~/pnl_journal_config.json

UPDATABLE_FILES: Tuple[str, ...] = (
    "journal_db.py",
    "broker_sync.py",
    "journal_server.py",
    "Launch_Journal.bat",
    "test_journal.py",
    "README.md",
    "CHANGELOG.md",
    "DISCLAIMER.md",
    "LICENSE",
    "sample_trades.csv",
)
REQUIRED_CORE_UPDATE_FILES: Tuple[str, ...] = (
    "journal_db.py",
    "broker_sync.py",
    "journal_server.py",
    "Launch_Journal.bat",
)
_UPDATE_STATE_FILENAME = ".update_state.json"
_LAST_ROLLBACK_FILENAME = ".last_update_rollback.json"


def _purge_app_pycache(app_dir: str) -> None:
    cache_dir = os.path.join(app_dir, "__pycache__")
    if not os.path.isdir(cache_dir):
        return
    prefixes = ("journal_db.", "broker_sync.", "journal_server.", "test_journal.")
    try:
        for entry in os.listdir(cache_dir):
            if entry.startswith(prefixes) and entry.endswith((".pyc", ".pyo")):
                try:
                    os.remove(os.path.join(cache_dir, entry))
                except OSError:
                    pass
    except OSError:
        pass


def _replace_file_with_retry_stdlib(src_path: str, dst_path: str, retries: int = 5, delay_sec: float = 0.05) -> None:
    last_err: Optional[Exception] = None
    for attempt in range(max(1, retries)):
        try:
            os.replace(src_path, dst_path)
            return
        except OSError as exc:
            last_err = exc
            if attempt + 1 < retries:
                time.sleep(delay_sec)
    raise OSError(f"Could not replace {os.path.basename(dst_path)}: {last_err}")


def _rollback_pending_update_state(app_dir: str, reason: str) -> bool:
    """Restores `<file>.prev` backups recorded in `.update_state.json` and deletes newly created files.
    Uses pure stdlib only so it is safe to run before importing sibling application modules."""
    state_path = os.path.join(app_dir, _UPDATE_STATE_FILENAME)
    if not os.path.isfile(state_path):
        return False
    try:
        with open(state_path, "r", encoding="utf-8") as rf:
            st_doc = json.load(rf)
    except Exception:
        st_doc = {}
    if not isinstance(st_doc, dict):
        st_doc = {}

    allowed_set = set(UPDATABLE_FILES)
    backed_up = [f for f in (st_doc.get("files_backed_up") or []) if isinstance(f, str) and f in allowed_set]
    created = [f for f in (st_doc.get("created_files") or []) if isinstance(f, str) and f in allowed_set]

    restored_any = False
    for fname in backed_up:
        prev_p = os.path.join(app_dir, f"{fname}.prev")
        live_p = os.path.join(app_dir, fname)
        if os.path.isfile(prev_p):
            try:
                _replace_file_with_retry_stdlib(prev_p, live_p)
                restored_any = True
            except OSError:
                pass

    for fname in created:
        live_p = os.path.join(app_dir, fname)
        if os.path.isfile(live_p):
            try:
                os.remove(live_p)
                restored_any = True
            except OSError:
                pass

    _purge_app_pycache(app_dir)
    try:
        os.remove(state_path)
    except OSError:
        pass

    notice_doc = {
        "rolled_back_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "from_version": str(st_doc.get("from_version") or ""),
        "to_version": str(st_doc.get("to_version") or ""),
        "reason": str(reason or "Update rollback triggered")[:240],
    }
    notice_tmp = os.path.join(app_dir, f"{_LAST_ROLLBACK_FILENAME}.tmp.{os.getpid()}")
    notice_dst = os.path.join(app_dir, _LAST_ROLLBACK_FILENAME)
    try:
        with open(notice_tmp, "w", encoding="utf-8") as wf:
            json.dump(notice_doc, wf, indent=2)
            wf.flush()
            os.fsync(wf.fileno())
        _replace_file_with_retry_stdlib(notice_tmp, notice_dst)
    except OSError:
        try:
            if os.path.exists(notice_tmp):
                os.remove(notice_tmp)
        except OSError:
            pass
    return restored_any


def _recover_interrupted_update_if_needed(app_dir: str) -> bool:
    """Checks `.update_state.json` on startup for interrupted swaps (`applying`) or stale
    unconfirmed boots (`pending_boot` older than 60s) and restores `.prev` files automatically."""
    state_path = os.path.join(app_dir, _UPDATE_STATE_FILENAME)
    if not os.path.isfile(state_path):
        return False
    try:
        with open(state_path, "r", encoding="utf-8") as rf:
            st_doc = json.load(rf)
    except Exception:
        return _rollback_pending_update_state(app_dir, "Corrupted .update_state.json on startup")
    if not isinstance(st_doc, dict):
        return _rollback_pending_update_state(app_dir, "Invalid .update_state.json on startup")

    status = str(st_doc.get("status") or "")
    started_ts = float(st_doc.get("started_ts") or 0.0)
    age_sec = time.time() - started_ts if started_ts > 0 else 9999.0
    if status == "applying":
        return _rollback_pending_update_state(app_dir, "Interrupted mid-file-swap before completion")
    if status == "pending_boot" and age_sec > 60.0:
        return _rollback_pending_update_state(app_dir, "Updated version did not confirm healthy startup within 60s")
    return False


def _confirm_pending_update_boot(app_dir: str, active_version: str) -> None:
    state_path = os.path.join(app_dir, _UPDATE_STATE_FILENAME)
    if not os.path.isfile(state_path):
        return
    try:
        with open(state_path, "r", encoding="utf-8") as rf:
            st_doc = json.load(rf)
        if isinstance(st_doc, dict) and st_doc.get("status") == "pending_boot":
            if str(st_doc.get("to_version") or "") == str(active_version):
                os.remove(state_path)
    except OSError:
        pass
    except Exception:
        pass


if _recover_interrupted_update_if_needed(_MODULE_DIR):
    if __name__ == "__main__" and os.environ.get("PNL_JOURNAL_ROLLBACK_REEXEC") != "1":
        _re_env = dict(os.environ)
        _re_env["PNL_JOURNAL_ROLLBACK_REEXEC"] = "1"
        sys.exit(subprocess.call([sys.executable] + sys.argv, env=_re_env))

try:
    from broker_sync import (
        BrokerSyncAdapter,
        DEFAULT_ENFORCER_CONFIG_PATH,
        DEFAULT_JOURNAL_CONFIG_PATH,
        DEFAULT_JOURNAL_SCHWAB_TOKEN_PATH,
        DEFAULT_SCHWAB_CALLBACK_URL,
        DEFAULT_SCHWAB_TOKEN_PATH,
        SchwabSyncAdapter,
        WebullSyncAdapter,
        _assert_never_enforcer_path,
        _get_token_lock,
        _mask_account_label,
        _read_json_one_shot,
        _redact_sensitive,
        _remove_file_guarded,
        _write_json_atomic,
        build_schwab_authorize_url,
        exchange_schwab_oauth_token,
        is_valid_webull_credential,
        list_enforcer_candidate_paths,
        mask_key_tail,
        normalize_disabled_sync_accounts,
        parse_schwab_redirect_input,
        read_journal_config_strict,
        resolve_broker_mode,
        resolve_enforcer_config_path,
        resolve_enforcer_schwab_token_path,
        resolve_journal_config_path,
        resolve_journal_schwab_token_path,
        resolve_webull_accounts_info,
        sanitize_webull_credential,
        update_journal_config,
        validate_disabled_sync_account_key,
        validate_schwab_callback_url,
    )
    from journal_db import (
        AI_PROMPT_SCHEMA_VERSION,
        ALLOWED_AI_PROVIDERS,
        ALLOWED_AI_SOURCES,
        ALLOWED_TRACK_STATES,
        DEFAULT_DB_PATH,
        JournalDB,
        JournalDBBusyError,
        MAX_AI_REVIEW_CHARS,
        SCHEMA_VERSION,
        TradeOverrideOpenTradeError,
        _UNSET,
        _paths_point_to_same_target_hardened,
        canonicalize_account,
        commit_legacy_migration,
        ensure_private_dir,
        format_home_relative_display_path,
        has_pending_legacy_migration,
        is_migration_lock_held,
        migration_lock_scope,
        now_et_date_str,
        prepare_legacy_migration,
        resolve_default_db_path,
        resolve_journal_data_dir,
        resolve_v22_legacy_db_path,
        sniff_csv_format,
    )
except Exception as _boot_import_exc:
    if _rollback_pending_update_state(
        _MODULE_DIR,
        f"Post-update module import failed ({type(_boot_import_exc).__name__})",
    ):
        if __name__ == "__main__" and os.environ.get("PNL_JOURNAL_ROLLBACK_REEXEC") != "1":
            _re_env = dict(os.environ)
            _re_env["PNL_JOURNAL_ROLLBACK_REEXEC"] = "1"
            sys.exit(subprocess.call([sys.executable] + sys.argv, env=_re_env))
    raise

APP_SIGNATURE = "pnl-journal"
ACCEPTED_APP_SIGNATURES = frozenset({"pnl-journal", "enforcer-journal"})
APP_VERSION = "2.4.2"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
DEFAULT_OLLAMA_LOOPBACK_URL = "http://127.0.0.1:11434"
DEFAULT_LMSTUDIO_LOOPBACK_URL = "http://127.0.0.1:1234"
MAX_TRADING_RULES_CHARS = 8_000
ALLOWED_AI_CONFIG_PROVIDERS = frozenset({"handoff", "ollama", "lmstudio", "gemini", "anthropic", "openai"})
AI_LOCAL_PROVIDERS = frozenset({"ollama", "lmstudio"})
AI_CLOUD_PROVIDERS = frozenset({"gemini", "anthropic", "openai"})
AI_CLOUD_PROVIDER_HOSTS: Dict[str, str] = {
    "gemini": "generativelanguage.googleapis.com",
    "anthropic": "api.anthropic.com",
    "openai": "api.openai.com",
}
_ALLOWED_AI_CLOUD_HOSTS = frozenset(AI_CLOUD_PROVIDER_HOSTS.values())
AI_CLOUD_TIMEOUT_SEC = 180.0
AI_CLOUD_MODELS_TIMEOUT_SEC = 12.0
AI_LOCAL_TIMEOUT_SEC = 300.0
AI_LOCAL_MODELS_TIMEOUT_SEC = 5.0
MAX_AI_HTTP_RESPONSE_BYTES = 1_048_576
MAX_AI_MODELS_RESPONSE_BYTES = 262_144
MAX_AI_CLOUD_MODELS_RESPONSE_BYTES = 1_048_576
AI_CLOUD_MODELS_PATHS: Dict[str, str] = {
    "gemini": "/v1beta/models?pageSize=1000",
    "anthropic": "/v1/models?limit=1000",
    "openai": "/v1/models",
}
ANTHROPIC_API_VERSION = "2023-06-01"
ANTHROPIC_MAX_TOKENS = 8192
_AI_API_KEY_RE = re.compile(r"^[\x21-\x7e]{16,512}$")
_AI_GEMINI_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
_AI_ANTHROPIC_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
_AI_OPENAI_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,119}$")
_AI_LOCAL_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,119}$")
_AI_LOOPBACK_URL_RE = re.compile(r"^http://(127\.0\.0\.1|localhost):(\d{1,5})(/v1)?/?$", re.IGNORECASE)
_AI_PROMPT_HASH_RE = re.compile(r"^[0-9a-f]{16}$")
_AI_THINK_BLOCK_RE = re.compile(r"^\s*<think>[\s\S]*?</think>\s*", re.IGNORECASE)
_AI_PROVIDER_DISPLAY_LABELS: Dict[str, str] = {
    "handoff": "Thread Handoff (Zero Network)",
    "ollama": "Ollama (Local)",
    "lmstudio": "LM Studio / OpenAI-Compatible (Local)",
    "gemini": "Gemini (Cloud BYOK)",
    "anthropic": "Claude (Cloud BYOK)",
    "openai": "OpenAI (Cloud BYOK)",
}
DEFAULT_LOG_PATH = os.path.join(resolve_journal_data_dir(), "pnl_journal.log")
MAX_LOG_BYTES = 262_144
KEEP_LOG_TAIL_BYTES = 131_072

MAX_JSON_BODY_DEFAULT = 2_000_000
MAX_JSON_BODY_CSV_UPLOAD = 25_000_000
MAX_UPLOAD_FILES = 50
MAX_SINGLE_CSV_BYTES = 15_000_000

_LOG_LOCK = threading.Lock()


class _NullTextIO(io.TextIOBase):
    """Zero-FD in-memory null stream so windowless `pythonw.exe` runs never raise
    `AttributeError` or invalid-handle `OSError` on `sys.stdout` / `sys.stderr`."""

    encoding = "utf-8"
    errors = "replace"

    def write(self, s: str) -> int:
        return len(s) if isinstance(s, str) else 0

    def flush(self) -> None:
        return None

    def isatty(self) -> bool:
        return False


def _ensure_safe_stdio() -> None:
    if sys.stdout is None or getattr(sys.stdout, "closed", False):
        sys.stdout = _NullTextIO()  # type: ignore[assignment]
    if sys.stderr is None or getattr(sys.stderr, "closed", False):
        sys.stderr = _NullTextIO()  # type: ignore[assignment]


def _append_journal_log(message: str, log_path: Optional[str] = None) -> None:
    """Thread-safe, secret-redacted, size-capped (`256 KB` -> `128 KB` tail) log writer.
    Pass `log_path=""` to disable disk logging (used by programmatic/unit-test servers)."""
    if log_path == "":
        return
    target = log_path if log_path is not None else DEFAULT_LOG_PATH
    if not target:
        return
    try:
        _assert_never_enforcer_path(target)
    except (PermissionError, ValueError):
        return
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    clean = _redact_sensitive(str(message or "").rstrip())
    entry = f"[{ts}] [pid={os.getpid()}] {clean}\n".encode("utf-8", errors="replace")
    with _LOG_LOCK:
        try:
            parent = os.path.dirname(os.path.abspath(target))
            if parent and not os.path.isdir(parent):
                ensure_private_dir(parent)
            existing_size = os.path.getsize(target) if os.path.isfile(target) else 0
            if existing_size + len(entry) > MAX_LOG_BYTES and os.path.isfile(target):
                with open(target, "rb") as rf:
                    if existing_size > KEEP_LOG_TAIL_BYTES:
                        rf.seek(existing_size - KEEP_LOG_TAIL_BYTES)
                    tail = rf.read()
                nl_idx = tail.find(b"\n")
                if 0 <= nl_idx < len(tail) - 1:
                    tail = tail[nl_idx + 1:]
                header = b"... [pnl_journal.log rolled to recent 128 KB] ...\n"
                with open(target, "wb") as wf:
                    wf.write(header + tail + entry)
            else:
                with open(target, "ab") as af:
                    af.write(entry)
        except OSError:
            pass


def _compute_db_id(db_path: Optional[str]) -> str:
    norm = os.path.normcase(os.path.abspath(db_path or resolve_default_db_path()))
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def _format_display_path_privacy_safe(target_path: str) -> str:
    """Formats a local file path for the Settings > General UI using `~/` or `./`
    so screenshots and screen-shares never leak the host OS username."""
    return format_home_relative_display_path(target_path)


def _parse_version_tuple(ver_str: Any) -> Tuple[int, ...]:
    s = str(ver_str or "").strip()
    if s[:1] in ("v", "V") and len(s) > 1 and s[1].isdigit():
        s = s[1:]
    parts: List[int] = []
    for tok in s.split("."):
        m = re.match(r"^([0-9]+)", tok.strip())
        parts.append(int(m.group(1)) if m else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


_STRICT_STABLE_SEMVER_RE = re.compile(r"^v?(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$")
_STRICT_ANY_SEMVER_TAG_RE = re.compile(
    r"^v?(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})(?:-([0-9A-Za-z.-]{1,40}))?$"
)


def _parse_strict_semver(ver_str: Any) -> Optional[Tuple[int, int, int]]:
    """Strict ASCII 3-part stable semver parser (`v2.1.1` -> `(2, 1, 1)`).
    Rejects pre-release tags (`v2.2.0-beta.1` -> `None`), partial versions, and non-ASCII digits."""
    if not isinstance(ver_str, str):
        return None
    s = ver_str.strip()
    if not s or not s.isascii():
        return None
    m = _STRICT_STABLE_SEMVER_RE.fullmatch(s)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _parse_any_semver_tag(ver_str: Any) -> Optional[Tuple[Tuple[int, int, int], str]]:
    """Parses either a stable (`v2.2.0`) or pre-release (`v2.2.0-beta.1`) ASCII SemVer string
    into `((major, minor, patch), prerelease_suffix)`."""
    if not isinstance(ver_str, str):
        return None
    s = ver_str.strip()
    if not s or not s.isascii():
        return None
    m = _STRICT_ANY_SEMVER_TAG_RE.fullmatch(s)
    if not m:
        return None
    return ((int(m.group(1)), int(m.group(2)), int(m.group(3))), m.group(4) or "")


def _semver_sort_key(ver_str: Any) -> Tuple[int, int, int, int, Tuple[Tuple[int, Any], ...]]:
    """SemVer 2.0.0 §11 total-order key where stable `(X, Y, Z, 1, ())` strictly outranks
    any pre-release `(X, Y, Z, 0, (...))` of the same base version (`2.1.1 < 2.2.0-beta.1 < 2.2.0`)."""
    parsed = _parse_any_semver_tag(ver_str)
    if parsed is not None:
        (maj, min_v, pat), pre = parsed
        if not pre:
            return (maj, min_v, pat, 1, ())
        pre_tokens = tuple(
            (0, int(tok)) if tok.isdigit() else (1, tok)
            for tok in pre.split(".")
        )
        return (maj, min_v, pat, 0, pre_tokens)
    base = _parse_version_tuple(ver_str)
    return (base[0], base[1], base[2], 1, ())


# ==============================================================================
# Single-Flight Background Job Runner (Non-Blocking CSV Import, Sync & Update Latch)
# ==============================================================================

class SingleFlightJobManager:
    def __init__(self, on_error_log: Optional[Callable[[str], None]] = None) -> None:
        self._lock = threading.Lock()
        self._closing = False
        self._updating = False
        self._update_takeover_ready = False
        self._ai_gen_active = False
        self._on_error_log = on_error_log
        self._state: Dict[str, Any] = {
            "job_id": 0,
            "running": False,
            "kind": None,
            "started_at": None,
            "finished_at": None,
            "ok": None,
            "result": None,
            "error": None,
        }

    def get_state(self) -> Dict[str, Any]:
        with self._lock:
            snap = dict(self._state)
            snap["updating"] = self._updating
            snap["ai_generation_running"] = self._ai_gen_active
            return snap

    def is_closing(self) -> bool:
        with self._lock:
            return self._closing

    def is_updating(self) -> bool:
        with self._lock:
            return self._updating

    def is_ai_generation_running(self) -> bool:
        with self._lock:
            return self._ai_gen_active

    def begin_ai_generation(self) -> Tuple[bool, str, Dict[str, Any]]:
        """Atomically latches exclusive AI inference mode under the same lock as shutdown/update/jobs,
        preventing double-click duplicate paid calls and blocking shutdown/update mid-flight."""
        with self._lock:
            snap = dict(self._state)
            snap["updating"] = self._updating
            snap["ai_generation_running"] = self._ai_gen_active
            if self._closing or self._updating:
                return False, "server_closing_or_updating", snap
            if self._state["running"]:
                return False, "job_running", snap
            if self._ai_gen_active:
                return False, "ai_generation_in_flight", snap
            self._ai_gen_active = True
            snap["ai_generation_running"] = True
            return True, "ok", snap

    def finish_ai_generation(self) -> None:
        with self._lock:
            self._ai_gen_active = False

    def begin_update(self) -> Tuple[bool, Dict[str, Any]]:
        """Atomically latches exclusive OTA update mode so no new CSV import, broker sync, or AI
        generation can collide with port-8765 takeover."""
        with self._lock:
            if self._closing or self._updating or self._state["running"] or self._ai_gen_active:
                snap = dict(self._state)
                snap["updating"] = self._updating
                snap["ai_generation_running"] = self._ai_gen_active
                return False, snap
            self._updating = True
            self._update_takeover_ready = False
            snap = dict(self._state)
            snap["updating"] = True
            snap["ai_generation_running"] = False
            return True, snap

    def mark_update_takeover_ready(self) -> None:
        with self._lock:
            if self._updating:
                self._update_takeover_ready = True

    def finish_update(self) -> None:
        with self._lock:
            self._updating = False
            self._update_takeover_ready = False

    def begin_shutdown(self) -> Tuple[bool, Dict[str, Any]]:
        """Atomically latches shutdown mode if no background job or AI review generation is active
        (or if an in-app update has finished swapping files and marked `_update_takeover_ready`)."""
        with self._lock:
            if self._state["running"] or self._ai_gen_active or (self._updating and not self._update_takeover_ready):
                snap = dict(self._state)
                snap["updating"] = self._updating
                snap["ai_generation_running"] = self._ai_gen_active
                return False, snap
            self._closing = True
            snap = dict(self._state)
            snap["updating"] = self._updating
            snap["ai_generation_running"] = False
            return True, snap

    def start_job(self, kind: str, fn: Callable[[], Dict[str, Any]]) -> Tuple[bool, Dict[str, Any]]:
        with self._lock:
            if self._closing or self._updating or self._state["running"]:
                snap = dict(self._state)
                snap["updating"] = self._updating
                snap["ai_generation_running"] = self._ai_gen_active
                return False, snap
            job_id = int(self._state["job_id"]) + 1
            self._state = {
                "job_id": job_id,
                "running": True,
                "kind": kind,
                "started_at": time.time(),
                "finished_at": None,
                "ok": None,
                "result": None,
                "error": None,
            }
            snap = dict(self._state)
            snap["updating"] = self._updating
            snap["ai_generation_running"] = self._ai_gen_active

        def _worker() -> None:
            try:
                res = fn()
                ok = bool(res.get("ok", True))
                with self._lock:
                    self._state.update(
                        {
                            "running": False,
                            "finished_at": time.time(),
                            "ok": ok,
                            "result": res,
                            "error": None if ok else _redact_sensitive(str(res.get("message") or "Operation reported an issue")),
                        }
                    )
            except Exception as exc:
                tb_txt = traceback.format_exc()
                with self._lock:
                    self._state.update(
                        {
                            "running": False,
                            "finished_at": time.time(),
                            "ok": False,
                            "result": None,
                            "error": _redact_sensitive(str(exc)),
                        }
                    )
                if self._on_error_log is not None:
                    self._on_error_log(f"Background job '{kind}' failed:\n{tb_txt}")

        threading.Thread(target=_worker, name=f"JournalJob-{kind}-{job_id}", daemon=True).start()
        return True, snap


def _is_unc_path(path_str: str) -> bool:
    s = str(path_str or "").strip()
    return s.startswith("\\\\") or s.startswith("//") or s.lower().startswith("\\\\?\\unc\\")


def _strip_matching_quotes(raw_str: str) -> str:
    """Strips matching outer single/double quotes (such as Windows Explorer 'Copy as path')."""
    s = str(raw_str or "").strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        s = s[1:-1].strip()
    return s


def _normalize_local_folder_input(raw_path: Any) -> str:
    """Normalizes user-entered or pasted folder paths:
    - Strips surrounding quotes from Windows 'Copy as path'
    - Preserves UNC prefix semantics without touching network shares
    - Expands leading `~` (`~/Downloads`, `~\\Downloads`) against `USERPROFILE`/`HOME`
    - Rejects empty strings, NUL characters, and relative paths (so relative names never resolve against repo CWD)"""
    s = _strip_matching_quotes(str(raw_path or ""))
    if not s or "\x00" in s:
        return ""
    if _is_unc_path(s):
        return s
    if s == "~" or s.startswith("~/") or s.startswith("~\\"):
        s = os.path.expanduser(s)
    if not os.path.isabs(s):
        return ""
    return os.path.normpath(s)


def _inspect_folder_csv_formats(
    folder_path: str,
    deadline_sec: float = 0.18,
    max_files: int = 600,
) -> Dict[str, Any]:
    """Fast recursive header sniff over `.csv` files in `folder_path` bounded by both
    a wall-clock deadline and file count cap (never reads more than 8 KB per file)."""
    deadline = time.monotonic() + max(0.02, deadline_sec)
    tos_count = 0
    webull_count = 0
    unknown_count = 0
    total_csvs = 0
    truncated = False

    try:
        for root_dir, dirnames, filenames in os.walk(folder_path):
            dirnames.sort()
            filenames.sort()
            if time.monotonic() >= deadline:
                truncated = True
                break
            for fn in filenames:
                if not fn.lower().endswith(".csv"):
                    continue
                if time.monotonic() >= deadline or total_csvs >= max_files:
                    truncated = True
                    break
                total_csvs += 1
                full_p = os.path.join(root_dir, fn)
                try:
                    with open(full_p, "rb") as fh:
                        head = fh.read(8192)
                    fmt = sniff_csv_format(head)
                    if fmt == "tos_csv":
                        tos_count += 1
                    elif fmt == "webull_csv":
                        webull_count += 1
                    else:
                        unknown_count += 1
                except OSError:
                    unknown_count += 1
            if truncated:
                break
    except OSError:
        pass

    return {
        "tos_count": tos_count,
        "webull_count": webull_count,
        "unknown_count": unknown_count,
        "total_csvs": total_csvs,
        "truncated": truncated,
    }


def _folder_contains_any_webull_csv(folder_path: str) -> bool:
    """Authoritative pre-import recursive 8 KB header check that short-circuits on the first Webull CSV."""
    try:
        for root_dir, dirnames, filenames in os.walk(folder_path):
            dirnames.sort()
            filenames.sort()
            for fn in filenames:
                if not fn.lower().endswith(".csv"):
                    continue
                full_p = os.path.join(root_dir, fn)
                try:
                    with open(full_p, "rb") as fh:
                        head = fh.read(8192)
                    if sniff_csv_format(head) == "webull_csv":
                        return True
                except OSError:
                    continue
    except OSError:
        return False
    return False


def _resolve_console_python_executable(exe: Optional[str] = None) -> str:
    """When running under `pythonw.exe`, resolves sibling `python.exe` for captured-stdout
    helper subprocesses (executed with `CREATE_NO_WINDOW` so zero console flashes occur)."""
    cur = exe or sys.executable
    if os.name == "nt" and os.path.basename(cur).lower() == "pythonw.exe":
        cand = os.path.join(os.path.dirname(cur), "python.exe")
        if os.path.isfile(cand):
            return cand
    return cur


def _resolve_windowless_python_executable(exe: Optional[str] = None) -> str:
    """Prefers sibling `pythonw.exe` on Windows when spawning detached background workers."""
    cur = exe or sys.executable
    if os.name == "nt" and os.path.basename(cur).lower() == "python.exe":
        cand = os.path.join(os.path.dirname(cur), "pythonw.exe")
        if os.path.isfile(cand):
            return cand
    return cur


FOLDER_PICKER_TIMEOUT_SEC = 150


class FolderPickerTimeout(Exception):
    """Raised when the native folder picker helper times out waiting for user input."""


class FolderPickerUnavailable(Exception):
    """Raised when the native Tk folder dialog cannot be launched on this Python/OS setup."""


_FOLDER_PICKER_CHILD_SCRIPT = r"""import os
import sys
import threading

try:
    _limit_sec = max(2.0, float(sys.argv[2])) if len(sys.argv) > 2 else 150.0
except Exception:
    _limit_sec = 150.0

# Hard pre-Tk self-termination watchdog so an abandoned or orphaned picker never lingers forever
_watchdog = threading.Timer(_limit_sec, os._exit, (3,))
_watchdog.daemon = True
_watchdog.start()

_arg_dir = sys.argv[1] if len(sys.argv) > 1 else ""
_is_unc = _arg_dir.startswith("\\\\") or _arg_dir.startswith("//") or _arg_dir.lower().startswith("\\\\?\\unc\\")
init_d = _arg_dir if (_arg_dir and not _is_unc and os.path.isdir(_arg_dir)) else os.path.expanduser("~")

try:
    import tkinter as tk
    from tkinter import filedialog
except Exception:
    sys.exit(2)

_stop_poller = threading.Event()


def _compute_win32_active_monitor_anchor():
    import ctypes
    from ctypes import wintypes

    u32 = ctypes.windll.user32

    class POINT(ctypes.Structure):
        _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

    class RECT(ctypes.Structure):
        _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long), ("right", ctypes.c_long), ("bottom", ctypes.c_long)]

    class MONITORINFO(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", RECT), ("rcWork", RECT), ("dwFlags", wintypes.DWORD)]

    u32.GetCursorPos.argtypes = [ctypes.POINTER(POINT)]
    u32.GetCursorPos.restype = wintypes.BOOL
    u32.MonitorFromPoint.argtypes = [POINT, wintypes.DWORD]
    u32.MonitorFromPoint.restype = wintypes.HANDLE
    u32.GetMonitorInfoW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MONITORINFO)]
    u32.GetMonitorInfoW.restype = wintypes.BOOL

    pt = POINT()
    if not u32.GetCursorPos(ctypes.byref(pt)):
        return None
    hmon = u32.MonitorFromPoint(pt, 2)  # MONITOR_DEFAULTTONEAREST
    if not hmon:
        return (int(pt.x), int(pt.y))
    mi = MONITORINFO()
    mi.cbSize = ctypes.sizeof(MONITORINFO)
    if not u32.GetMonitorInfoW(hmon, ctypes.byref(mi)):
        return (int(pt.x), int(pt.y))
    mw = max(200, int(mi.rcWork.right - mi.rcWork.left))
    mh = max(200, int(mi.rcWork.bottom - mi.rcWork.top))
    # Anchor owner so a ~960x600 Common Item Dialog opens centered on the cursor's active monitor
    gx = int(mi.rcWork.left) + max(24, (mw - 960) // 2)
    gy = int(mi.rcWork.top) + max(24, (mh - 600) // 2)
    return (gx, gy)


def _start_win32_dialog_raiser():
    import ctypes
    import time
    from ctypes import wintypes

    def _poll():
        try:
            u32 = ctypes.windll.user32
            k32 = ctypes.windll.kernel32
            k32.GetCurrentProcessId.argtypes = []
            k32.GetCurrentProcessId.restype = wintypes.DWORD
            own_pid = k32.GetCurrentProcessId()

            WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
            u32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
            u32.EnumWindows.restype = wintypes.BOOL
            u32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
            u32.GetWindowThreadProcessId.restype = wintypes.DWORD
            u32.IsWindowVisible.argtypes = [wintypes.HWND]
            u32.IsWindowVisible.restype = wintypes.BOOL
            u32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
            u32.GetClassNameW.restype = ctypes.c_int
            u32.SetForegroundWindow.argtypes = [wintypes.HWND]
            u32.SetForegroundWindow.restype = wintypes.BOOL

            class FLASHWINFO(ctypes.Structure):
                _fields_ = [
                    ("cbSize", wintypes.UINT),
                    ("hwnd", wintypes.HWND),
                    ("dwFlags", wintypes.DWORD),
                    ("uCount", wintypes.UINT),
                    ("dwTimeout", wintypes.DWORD),
                ]

            u32.FlashWindowEx.argtypes = [ctypes.POINTER(FLASHWINFO)]
            u32.FlashWindowEx.restype = wintypes.BOOL

            matched = []

            def _enum_cb(hwnd, _lparam):
                lpdw = wintypes.DWORD(0)
                u32.GetWindowThreadProcessId(hwnd, ctypes.byref(lpdw))
                if lpdw.value == own_pid and u32.IsWindowVisible(hwnd):
                    buf = ctypes.create_unicode_buffer(64)
                    if u32.GetClassNameW(hwnd, buf, 64) > 0 and buf.value == "#32770":
                        matched.append(hwnd)
                        return False
                return True

            cb_ref = WNDENUMPROC(_enum_cb)
            for _ in range(50):
                if _stop_poller.is_set():
                    return
                matched.clear()
                u32.EnumWindows(cb_ref, 0)
                if matched:
                    dlg_hwnd = matched[0]
                    try:
                        u32.SetForegroundWindow(dlg_hwnd)
                    except Exception:
                        pass
                    try:
                        fi = FLASHWINFO(
                            ctypes.sizeof(FLASHWINFO),
                            dlg_hwnd,
                            0x00000003 | 0x0000000C,  # FLASHW_ALL | FLASHW_TIMERNOFG
                            2,
                            0,
                        )
                        u32.FlashWindowEx(ctypes.byref(fi))
                    except Exception:
                        pass
                    return
                time.sleep(0.10)
        except Exception:
            return

    t = threading.Thread(target=_poll, daemon=True)
    t.start()


root = tk.Tk()
sel = ""
try:
    if sys.platform == "win32":
        root.title("Select Trade CSV Folder")
        try:
            root.attributes("-alpha", 0.0)
        except Exception:
            pass
        anchor = None
        try:
            anchor = _compute_win32_active_monitor_anchor()
        except Exception:
            anchor = None
        if anchor is None:
            try:
                px, py = root.winfo_pointerxy()
                if isinstance(px, int) and isinstance(py, int) and -32000 <= px <= 32000 and -32000 <= py <= 32000:
                    anchor = (px, py)
            except Exception:
                anchor = None
        gx, gy = anchor if anchor is not None else (120, 120)
        # Note Tk geometry syntax: `1x1+-1200+120` places at virtual X=-1200 (left monitor), whereas `1x1-1200+120` means right-edge offset!
        root.geometry(f"1x1+{gx}+{gy}")
        try:
            root.attributes("-topmost", True)
        except Exception:
            pass
        root.deiconify()
        root.lift()
        try:
            root.focus_force()
        except Exception:
            pass
        root.update()
        _start_win32_dialog_raiser()
        sel = filedialog.askdirectory(
            parent=root,
            initialdir=init_d,
            title="Select Trade CSV Folder (TOS / Webull)",
        )
    else:
        root.withdraw()
        sel = filedialog.askdirectory(
            initialdir=init_d,
            title="Select Trade CSV Folder (TOS / Webull)",
        )
finally:
    _stop_poller.set()
    _watchdog.cancel()
    try:
        root.destroy()
    except Exception:
        pass

sys.stdout.write(sel or "")
sys.stdout.flush()
"""


def _pick_folder_via_subprocess(
    initial_dir: str = "",
    timeout_sec: int = FOLDER_PICKER_TIMEOUT_SEC,
    on_proc_spawn: Optional[Callable[[Any], None]] = None,
    on_proc_done: Optional[Callable[[], None]] = None,
) -> Optional[str]:
    """Runs `tkinter.filedialog.askdirectory` inside an isolated helper subprocess so Tk runs safely
    on a main thread, centers on the user's active cursor monitor on multi-monitor Windows setups,
    and self-terminates cleanly without leaving orphaned dialogs or raising unhandled 500s."""
    safe_init = "" if _is_unc_path(initial_dir) else initial_dir
    child_timeout = max(5, int(timeout_sec))
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    popen_kwargs: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.DEVNULL,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "env": env,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.Popen(
            [
                _resolve_console_python_executable(sys.executable),
                "-c",
                _FOLDER_PICKER_CHILD_SCRIPT,
                safe_init,
                str(child_timeout),
            ],
            **popen_kwargs,
        )
    except OSError:
        raise FolderPickerUnavailable("Native folder picker unavailable on this Python installation.") from None

    if on_proc_spawn is not None:
        on_proc_spawn(proc)
    try:
        try:
            out_text, _ = proc.communicate(timeout=child_timeout + 5)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.communicate(timeout=3)
            except Exception:
                pass
            raise FolderPickerTimeout("Folder selection window timed out.") from None
    finally:
        if on_proc_done is not None:
            on_proc_done()

    if proc.returncode == 3:
        raise FolderPickerTimeout("Folder selection window timed out.") from None
    if proc.returncode != 0:
        raise FolderPickerUnavailable("Native folder picker unavailable on this Python installation.") from None
    chosen = (out_text or "").strip()
    return chosen or None


# ==============================================================================
# Dual-Layer Changelog, Verified GitHub Updater & Two-Tier Bug Diagnostics
# ==============================================================================

DEFAULT_DIAGNOSTICS_FILENAME = "pnl_journal_diagnostics.jsonl"
DEFAULT_BUG_BUFFER_FILENAME = "pnl_journal_bug_buffer.json"

MAX_RELEASE_JSON_BYTES = 1_000_000
MAX_RELEASE_SUMS_BYTES = 65_536
MAX_RELEASE_ZIP_BYTES = 5_000_000
MAX_SINGLE_UPDATE_FILE_BYTES = 4_000_000
MAX_TOTAL_UNCOMPRESSED_UPDATE_BYTES = 12_000_000
AUTO_UPDATE_CHECK_CACHE_SEC = 21_600.0   # 6 hours
AUTO_UPDATE_ERROR_BACKOFF_SEC = 900.0    # 15 minutes
MANUAL_UPDATE_COOLDOWN_SEC = 5.0

MAX_DIAG_JSONL_BYTES = 524_288           # 512 KB cap
KEEP_DIAG_JSONL_TAIL_BYTES = 262_144     # 256 KB tail on roll
MAX_SINGLE_DIAG_LINE_BYTES = 16_384
MAX_BUG_BUFFER_SIGNATURES = 50
DAILY_BUG_REPORT_INTERVAL_SEC = 86_400.0
DAILY_BUG_REPORT_ERROR_BACKOFF_SEC = 3_600.0
BUG_REPORT_SCHEMA_VERSION = 1

_DIAG_JSONL_HEADER_OBJ: Dict[str, Any] = {
    "_notice": "CONFIDENTIAL_LOCAL_ONLY_DO_NOT_TRANSMIT",
    "schema": 1,
    "purpose": "local_ai_bug_sweep_only",
}
_DIAG_JSONL_HEADER_LINE: bytes = (
    json.dumps(_DIAG_JSONL_HEADER_OBJ, separators=(",", ":"), ensure_ascii=True) + "\n"
).encode("utf-8")

_CONTROL_AND_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)
_MD_INLINE_LINK_RE = re.compile(r"\[([^\]]{1,160})\]\([^)]+\)")

_ALLOWED_GITHUB_INITIAL_HOSTS = frozenset({"api.github.com", "github.com"})
_ALLOWED_GITHUB_REDIRECT_HOSTS = frozenset(
    {
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)

ALLOWED_BUG_CATEGORIES = frozenset(
    {
        "http_5xx",
        "job_crash",
        "csv_parse_warning",
        "fifo_quarantine",
        "broker_sync_error",
        "updater_error",
        "sqlite_error",
    }
)
ALLOWED_BUG_ROUTES = frozenset(
    {
        "internal",
        "/",
        "/api/ping",
        "/api/bootstrap",
        "/api/settings",
        "/api/settings/preferences",
        "/api/settings/ai-review",
        "/api/settings/mode",
        "/api/settings/schwab/save",
        "/api/settings/schwab/auth-url",
        "/api/settings/schwab/exchange",
        "/api/settings/schwab/disconnect",
        "/api/settings/webull/save",
        "/api/settings/webull/disconnect",
        "/api/ai-review/prompt",
        "/api/ai-review/generate",
        "/api/ai-review/local-models",
        "/api/ai-review/cloud-models",
        "/api/ai-reviews",
        "/api/ai-reviews/save",
        "/api/ai-reviews/delete",
        "/api/calendar",
        "/api/day/:date",
        "/api/day/:date/notes",
        "/api/trades/:id/notes",
        "/api/trades/:id/override",
        "/api/swing-rules",
        "/api/stats",
        "/api/import-csv-files",
        "/api/import-csv-folder",
        "/api/import-tos",
        "/api/inspect-csv-folder",
        "/api/sniff-csv-heads",
        "/api/pick-folder",
        "/api/sync-brokers",
        "/api/sync-schwab",
        "/api/job-status",
        "/api/schwab-status",
        "/api/broker-status",
        "/api/changelog",
        "/api/update/check",
        "/api/update/apply",
        "/api/update/status",
        "/api/bug-report/preview",
        "/api/bug-report/send",
        "/api/bug-report/clear",
        "/api/shutdown",
        "other",
    }
)
_SAFE_BUG_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:<>-]{1,64}$")
_APP_MODULE_BASENAMES = frozenset({"journal_db.py", "broker_sync.py", "journal_server.py"})
_SYNC_QUIET_STATUS_TAGS = frozenset(
    {
        "token_expired",
        "awaiting_oauth",
        "enforcer_live_cooldown",
        "reauth_required",
        "token_lock_busy",
        "token_path_changed",
        "oauth_transient_error",
        "oauth_network_error",
        "oauth_client_error",
        "all_accounts_disabled",
        "account_suffix_collision",
        "invalid_credentials_format",
    }
)

_EXPLICIT_NON_GLOBAL_NETS = (
    ipaddress.ip_network("100.64.0.0/10"),    # RFC 6598 Carrier-Grade NAT
    ipaddress.ip_network("198.18.0.0/15"),    # RFC 2544 Benchmarking
    ipaddress.ip_network("169.254.0.0/16"),   # Link-local
    ipaddress.ip_network("127.0.0.0/8"),      # Loopback
    ipaddress.ip_network("10.0.0.0/8"),       # RFC 1918
    ipaddress.ip_network("172.16.0.0/12"),    # RFC 1918
    ipaddress.ip_network("192.168.0.0/16"),   # RFC 1918
    ipaddress.ip_network("fc00::/7"),         # IPv6 Unique Local
    ipaddress.ip_network("fe80::/10"),        # IPv6 Link-Local
)


def _strip_control_and_bidi(text: Any, allow_newlines: bool = False) -> str:
    s = str(text or "")
    if not allow_newlines:
        s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return _CONTROL_AND_BIDI_RE.sub("", s)


def parse_dual_layer_release_notes(md_text: str) -> Dict[str, Any]:
    """Parses `### Friendly Summary` and `### Detailed Summary` markdown sections into
    plain-text bullet arrays (max 15 bullets, 320 chars each, links flattened, bidi/control
    characters stripped) so the browser renders strictly through `esc()` with zero XSS risk."""
    clean_md = _strip_control_and_bidi(md_text or "", allow_newlines=True)
    friendly: List[str] = []
    detailed: List[str] = []
    fallback: List[str] = []
    current_bucket: Optional[str] = None
    in_html_comment = False

    for raw_line in clean_md.splitlines():
        s = raw_line.strip()
        if not s:
            continue
        if "<!--" in s:
            if "-->" not in s:
                in_html_comment = True
            continue
        if in_html_comment:
            if "-->" in s:
                in_html_comment = False
            continue

        low = s.lower()
        if low.startswith("### "):
            heading = low[4:].strip()
            if "friendly summary" in heading:
                current_bucket = "friendly"
            elif "detailed summary" in heading or "detailed technical summary" in heading:
                current_bucket = "detailed"
            else:
                current_bucket = "detailed"
            continue
        if low.startswith("## "):
            if friendly or detailed:
                break
            continue

        item = _MD_INLINE_LINK_RE.sub(r"\1", s)
        if item.startswith(("- ", "* ", "+ ")):
            item = item[2:].strip()
        elif re.match(r"^[0-9]{1,2}\.\s+", item):
            item = re.sub(r"^[0-9]{1,2}\.\s+", "", item).strip()
        item = re.sub(r"\*\*([^*]+)\*\*", r"\1", item)
        item = _strip_control_and_bidi(item, allow_newlines=False).strip()
        if not item:
            continue
        if len(item) > 320:
            item = item[:317].rstrip() + "..."

        if current_bucket == "friendly":
            if len(friendly) < 15:
                friendly.append(item)
        elif current_bucket == "detailed":
            if len(detailed) < 15:
                detailed.append(item)
        else:
            if len(fallback) < 12:
                fallback.append(item)

    has_structured = bool(friendly or detailed)
    if not friendly and fallback:
        friendly = fallback[:6]
    return {
        "friendly_summary": friendly,
        "detailed_summary": detailed,
        "has_structured_sections": has_structured,
    }


def _extract_changelog_version_section(changelog_md: str, target_version: Optional[str] = None) -> Dict[str, Any]:
    """Extracts a `## [X.Y.Z] - YYYY-MM-DD` section from `CHANGELOG.md` (matching `target_version`
    if provided, else returning the topmost release entry)."""
    header_re = re.compile(r"^##\s+\[?v?([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)\]?(?:\s*-\s*(\S+))?", re.MULTILINE)
    matches = list(header_re.finditer(changelog_md or ""))
    if not matches:
        parsed = parse_dual_layer_release_notes(changelog_md or "")
        return {
            "version": target_version or APP_VERSION,
            "date": "",
            "section_markdown": (changelog_md or "").strip(),
            **parsed,
        }

    chosen_idx = 0
    if target_version:
        norm_t = target_version.lstrip("vV").strip()
        base_t = norm_t.split("-", 1)[0]
        for idx, m in enumerate(matches):
            cand = m.group(1).strip()
            if cand == norm_t or cand == base_t:
                chosen_idx = idx
                break

    m_sel = matches[chosen_idx]
    sec_start = m_sel.end()
    sec_end = matches[chosen_idx + 1].start() if (chosen_idx + 1) < len(matches) else len(changelog_md)
    section_body = (changelog_md[sec_start:sec_end] or "").strip()
    parsed = parse_dual_layer_release_notes(section_body)
    return {
        "version": m_sel.group(1).strip(),
        "date": (m_sel.group(2) or "").strip(),
        "section_markdown": section_body,
        **parsed,
    }


def parse_local_changelog_latest(app_dir: str, target_version: Optional[str] = None) -> Dict[str, Any]:
    cl_path = os.path.join(app_dir, "CHANGELOG.md")
    if not os.path.isfile(cl_path):
        return {
            "version": target_version or APP_VERSION,
            "date": "",
            "section_markdown": "",
            "friendly_summary": [],
            "detailed_summary": [],
            "has_structured_sections": False,
        }
    try:
        with open(cl_path, "r", encoding="utf-8", errors="replace") as rf:
            raw = rf.read(262_144)
    except OSError:
        raw = ""
    return _extract_changelog_version_section(raw, target_version=target_version)


def build_verified_release_bundle(
    app_dir: str,
    out_dir: str,
    release_tag: Optional[str] = None,
    expected_app_version: Optional[str] = None,
) -> Dict[str, Any]:
    """Packages the allowlisted runtime/doc files into deterministic `pnl-journal-v<TAG>.zip`,
    `SHA256SUMS.txt` (zip + per-file SHA-256), and `RELEASE_NOTES.md` extracted from `CHANGELOG.md`."""
    eff_ver = expected_app_version or APP_VERSION
    raw_tag = str(release_tag or f"v{eff_ver}").strip()
    if not raw_tag.isascii():
        raise ValueError("Release tag must be ASCII.")
    m_tag = _STRICT_ANY_SEMVER_TAG_RE.fullmatch(raw_tag)
    if not m_tag:
        raise ValueError(f"Invalid semver release tag '{raw_tag}' (expected vX.Y.Z or vX.Y.Z-prerelease).")
    base_ver = f"{int(m_tag.group(1))}.{int(m_tag.group(2))}.{int(m_tag.group(3))}"
    prerelease_suffix = m_tag.group(4) or ""
    norm_tag = f"v{base_ver}-{prerelease_suffix}" if prerelease_suffix else f"v{base_ver}"

    eff_parsed = _parse_any_semver_tag(eff_ver)
    if eff_parsed is None:
        raise ValueError(f"Invalid expected_app_version '{eff_ver}' in journal_server.py.")
    eff_base = f"{eff_parsed[0][0]}.{eff_parsed[0][1]}.{eff_parsed[0][2]}"
    eff_pre = eff_parsed[1]

    if base_ver != eff_base:
        raise ValueError(
            f"Release tag base version '{base_ver}' does not match APP_VERSION '{eff_ver}' in journal_server.py."
        )
    if eff_pre and prerelease_suffix != eff_pre:
        raise ValueError(
            f"Release tag '{norm_tag}' cannot be built from pre-release APP_VERSION '{eff_ver}' unless pre-release suffixes match."
        )

    os.makedirs(out_dir, exist_ok=True)
    zip_name = f"pnl-journal-{norm_tag}.zip"
    zip_path = os.path.join(out_dir, zip_name)
    sums_path = os.path.join(out_dir, "SHA256SUMS.txt")
    notes_path = os.path.join(out_dir, "RELEASE_NOTES.md")

    prepared_files: List[Tuple[str, bytes, str]] = []
    for fname in UPDATABLE_FILES:
        src_p = os.path.join(app_dir, fname)
        if not os.path.isfile(src_p):
            raise FileNotFoundError(f"Missing required public release file: {fname}")
        with open(src_p, "rb") as rf:
            raw_b = rf.read()
        if fname == "LICENSE":
            norm_b = raw_b
        elif fname.lower().endswith(".bat"):
            lf_b = raw_b.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
            norm_b = lf_b.replace(b"\n", b"\r\n")
        else:
            norm_b = raw_b.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        file_sha = hashlib.sha256(norm_b).hexdigest()
        prepared_files.append((fname, norm_b, file_sha))

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname, norm_b, _ in prepared_files:
            zinfo = zipfile.ZipInfo(filename=fname, date_time=(2026, 1, 1, 0, 0, 0))
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.external_attr = 0o644 << 16
            zf.writestr(zinfo, norm_b)
    zip_bytes = zip_buf.getvalue()
    zip_sha = hashlib.sha256(zip_bytes).hexdigest()

    sums_lines = [f"{zip_sha}  {zip_name}"] + [f"{f_sha}  {fname}" for fname, _, f_sha in prepared_files]
    sums_bytes = ("\n".join(sums_lines) + "\n").encode("utf-8")

    cl_info = parse_local_changelog_latest(app_dir, target_version=norm_tag)
    if not cl_info.get("section_markdown") and prerelease_suffix:
        cl_info = parse_local_changelog_latest(app_dir, target_version=base_ver)
    notes_md = cl_info.get("section_markdown") or f"### Friendly Summary\n- PnL Journal {norm_tag} release.\n"
    notes_bytes = (notes_md.strip() + "\n").encode("utf-8")

    with open(zip_path, "wb") as wf:
        wf.write(zip_bytes)
    with open(sums_path, "wb") as wf:
        wf.write(sums_bytes)
    with open(notes_path, "wb") as wf:
        wf.write(notes_bytes)

    return {
        "ok": True,
        "tag": norm_tag,
        "version": base_ver,
        "is_prerelease": bool(prerelease_suffix),
        "zip_name": zip_name,
        "zip_path": zip_path,
        "zip_sha256": zip_sha,
        "sums_path": sums_path,
        "notes_path": notes_path,
        "files_count": len(prepared_files),
    }


def _validate_allowlisted_github_url(url: str, is_redirect: bool = False) -> urllib.parse.SplitResult:
    if not isinstance(url, str) or not url.strip() or not url.isascii():
        raise ValueError("Invalid GitHub release URL.")
    sp = urllib.parse.urlsplit(url.strip())
    if sp.scheme.lower() != "https":
        raise ValueError("Updater requires strict https:// GitHub URLs.")
    if sp.username is not None or sp.password is not None:
        raise ValueError("Credentials in updater URLs are forbidden.")
    if sp.port not in (None, 443):
        raise ValueError("Non-standard HTTPS port forbidden in updater URL.")
    host = (sp.hostname or "").strip().lower()
    allowed_hosts = _ALLOWED_GITHUB_REDIRECT_HOSTS if is_redirect else _ALLOWED_GITHUB_INITIAL_HOSTS
    if host not in allowed_hosts:
        raise ValueError(f"Blocked non-allowlisted updater host: {host or '<empty>'}")
    if not is_redirect:
        api_prefix = f"/repos/{GITHUB_REPO_OWNER.lower()}/{GITHUB_REPO_NAME.lower()}/"
        dl_prefix = f"/{GITHUB_REPO_OWNER.lower()}/{GITHUB_REPO_NAME.lower()}/releases/download/"
        low_path = (sp.path or "").lower()
        if host == "api.github.com" and not low_path.startswith(api_prefix):
            raise ValueError("Blocked unexpected GitHub API repository path.")
        if host == "github.com" and not low_path.startswith(dl_prefix):
            raise ValueError("Blocked unexpected GitHub release download path.")
    return sp


class _GitHubAllowlistRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, max_redirects: int = 3) -> None:
        super().__init__()
        self._max_redirects = max_redirects
        self._hops = 0

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        self._hops += 1
        if self._hops > self._max_redirects:
            raise urllib.error.HTTPError(req.full_url, code, "Too many redirects on GitHub updater fetch", headers, fp)
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        _validate_allowlisted_github_url(resolved, is_redirect=True)
        new_req = super().redirect_request(req, fp, code, msg, headers, resolved)
        if new_req is not None:
            for sensitive_hdr in ("Authorization", "Cookie", "Proxy-Authorization"):
                if new_req.has_header(sensitive_hdr):
                    new_req.remove_header(sensitive_hdr)
                if sensitive_hdr in getattr(new_req, "unredirected_hdrs", {}):
                    del new_req.unredirected_hdrs[sensitive_hdr]
        return new_req


def default_github_https_fetch(url: str, max_bytes: int, timeout_sec: float = 12.0) -> Tuple[int, bytes]:
    """Bare HTTPS-only GitHub release fetcher (zero file:/ftp:/http: handlers, <=3 allowlisted
    HTTPS redirects, zero Authorization headers, wall-clock read deadline, and hard byte cap)."""
    _validate_allowlisted_github_url(url, is_redirect=False)
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    opener.add_handler(_GitHubAllowlistRedirectHandler(max_redirects=3))
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())

    accept_hdr = "application/vnd.github+json" if "api.github.com" in url.lower() else "application/octet-stream"
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "Accept": accept_hdr,
            "User-Agent": f"PnL-Journal/{APP_VERSION}",
        },
    )
    deadline = time.monotonic() + max(1.0, float(timeout_sec))
    try:
        with opener.open(req, timeout=min(10.0, max(1.0, float(timeout_sec)))) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            chunks: List[bytes] = []
            total = 0
            while True:
                if time.monotonic() > deadline:
                    raise TimeoutError("GitHub release download exceeded wall-clock timeout.")
                piece = resp.read(32_768)
                if not piece:
                    break
                total += len(piece)
                if total > max_bytes:
                    raise ValueError(f"GitHub release payload exceeded {max_bytes} byte safety cap.")
                chunks.append(piece)
            return status, b"".join(chunks)
    except urllib.error.HTTPError as he:
        try:
            err_body = he.read(8192)
        except Exception:
            err_body = b""
        finally:
            try:
                he.close()
            except Exception:
                pass
        return int(he.code), err_body


def _parse_sha256sums_manifest(sums_bytes: bytes) -> Dict[str, str]:
    try:
        txt = sums_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("SHA256SUMS.txt is not valid UTF-8.") from exc
    line_re = re.compile(r"^([0-9a-fA-F]{64})\s+\*?([A-Za-z0-9_.-]{1,120})$")
    out: Dict[str, str] = {}
    for raw_line in txt.splitlines():
        s = raw_line.strip()
        if not s:
            continue
        m = line_re.fullmatch(s)
        if not m:
            raise ValueError("Malformed checksum line in SHA256SUMS.txt.")
        digest_hex = m.group(1).lower()
        fname = m.group(2)
        if fname in out:
            raise ValueError(f"Duplicate filename '{fname}' in SHA256SUMS.txt.")
        out[fname] = digest_hex
    if not out:
        raise ValueError("SHA256SUMS.txt is empty.")
    return out


def _normalize_optional_gh_sha256_digest(raw_digest: Any) -> Optional[str]:
    if not isinstance(raw_digest, str) or not raw_digest.strip():
        return None
    s = raw_digest.strip().lower()
    if s.startswith("sha256:"):
        hex_part = s[len("sha256:"):]
        if re.fullmatch(r"[0-9a-f]{64}", hex_part):
            return hex_part
    return None


def _verify_and_extract_release_bundle(
    target_version: str,
    zip_bytes: bytes,
    sums_bytes: bytes,
    expected_zip_api_sha256: Optional[str] = None,
    expected_sums_api_sha256: Optional[str] = None,
) -> Dict[str, bytes]:
    """Verifies `SHA256SUMS.txt` and `pnl-journal-v<VER>.zip` cryptographically, extracts
    ONLY flat `UPDATABLE_FILES` via bounded stream reads (never `extractall()`), verifies
    each file's SHA-256, checks `APP_VERSION`, and compiles all Python modules."""
    if not _parse_strict_semver(target_version):
        raise ValueError(f"Invalid target semver: {target_version}")

    if expected_sums_api_sha256:
        actual_sums_sha = hashlib.sha256(sums_bytes).hexdigest()
        if not secrets.compare_digest(actual_sums_sha.encode("ascii"), expected_sums_api_sha256.encode("ascii")):
            raise ValueError("SHA256SUMS.txt digest mismatch against GitHub Release API metadata.")

    sums_map = _parse_sha256sums_manifest(sums_bytes)
    zip_name = f"pnl-journal-v{target_version}.zip"
    expected_zip_sha = sums_map.get(zip_name)
    if not expected_zip_sha:
        raise ValueError(f"SHA256SUMS.txt does not contain checksum for {zip_name}.")

    actual_zip_sha = hashlib.sha256(zip_bytes).hexdigest()
    if not secrets.compare_digest(actual_zip_sha.encode("ascii"), expected_zip_sha.encode("ascii")):
        raise ValueError(f"SHA-256 verification failed for {zip_name}.")
    if expected_zip_api_sha256 and not secrets.compare_digest(
        actual_zip_sha.encode("ascii"), expected_zip_api_sha256.encode("ascii")
    ):
        raise ValueError(f"{zip_name} SHA-256 mismatch against GitHub Release API metadata.")

    allowed_set = set(UPDATABLE_FILES)
    extracted: Dict[str, bytes] = {}
    total_uncompressed = 0

    try:
        zf_ctx = zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r")
    except zipfile.BadZipFile as exc:
        raise ValueError("Downloaded release archive is not a valid ZIP file.") from exc

    with zf_ctx as zf:
        info_by_name: Dict[str, zipfile.ZipInfo] = {}
        seen_names: set[str] = set()
        for info in zf.infolist():
            name = info.filename
            if name.endswith("/"):
                continue
            if info.flag_bits & 0x1:
                raise ValueError("Encrypted ZIP entries are not permitted in release bundles.")
            if name in seen_names:
                raise ValueError(f"Duplicate ZIP entry '{name}' rejected.")
            seen_names.add(name)
            if "/" in name or "\\" in name:
                if os.path.basename(name) in allowed_set:
                    raise ValueError(f"Non-flat path '{name}' rejected in release ZIP.")
                continue
            if name in allowed_set:
                mode_type = (info.external_attr >> 16) & 0o170000
                if mode_type == 0o120000:
                    raise ValueError(f"Symlink ZIP entry '{name}' rejected.")
                info_by_name[name] = info

        # Iterate strictly over constant UPDATABLE_FILES allowlist (never over untrusted zip names)
        for fname in UPDATABLE_FILES:
            info = info_by_name.get(fname)
            if info is None:
                if fname in REQUIRED_CORE_UPDATE_FILES:
                    raise ValueError(f"Release bundle is missing required core file '{fname}'.")
                continue
            exp_file_sha = sums_map.get(fname)
            if not exp_file_sha:
                raise ValueError(f"SHA256SUMS.txt is missing checksum for '{fname}'.")
            with zf.open(info, "r") as ef:
                data = ef.read(MAX_SINGLE_UPDATE_FILE_BYTES + 1)
            if len(data) > MAX_SINGLE_UPDATE_FILE_BYTES:
                raise ValueError(f"Extracted file '{fname}' exceeds 4 MB per-file safety limit.")
            total_uncompressed += len(data)
            if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_UPDATE_BYTES:
                raise ValueError("Extracted release files exceed 12 MB total uncompressed cap.")
            actual_file_sha = hashlib.sha256(data).hexdigest()
            if not secrets.compare_digest(actual_file_sha.encode("ascii"), exp_file_sha.encode("ascii")):
                raise ValueError(f"SHA-256 checksum mismatch on extracted file '{fname}'.")
            extracted[fname] = data

    for req_core in REQUIRED_CORE_UPDATE_FILES:
        if req_core not in extracted:
            raise ValueError(f"Missing core runtime file '{req_core}'.")

    # Verify extracted journal_server.py declares exact target APP_VERSION and all .py files compile cleanly
    srv_src = extracted["journal_server.py"].decode("utf-8", errors="strict")
    m_ver = re.search(r'^APP_VERSION\s*=\s*"([^"]+)"', srv_src, re.MULTILINE)
    if not m_ver or m_ver.group(1).strip() != target_version:
        found_v = m_ver.group(1).strip() if m_ver else "<missing>"
        raise ValueError(
            f"Release bundle APP_VERSION mismatch: expected '{target_version}', found '{found_v}'."
        )

    for fname, raw_b in extracted.items():
        if fname.endswith(".py"):
            compile(raw_b, fname, "exec")

    return extracted


def _run_staged_self_check(app_dir: str, extracted_files: Dict[str, bytes], target_version: str) -> None:
    """Writes verified update files into an isolated staging directory with a sandboxed temp HOME
    and runs `journal_server.py --self-check` before a single live file is modified."""
    staging_dir = os.path.join(app_dir, f".update_staging_{os.getpid()}_{secrets.token_hex(5)}")
    sandbox_home = os.path.join(staging_dir, "_selfcheck_home")
    os.makedirs(sandbox_home, exist_ok=True)
    try:
        for fname, raw_b in extracted_files.items():
            dst = os.path.join(staging_dir, fname)
            with open(dst, "wb") as wf:
                wf.write(raw_b)

        env = dict(os.environ)
        env["USERPROFILE"] = sandbox_home
        env["HOME"] = sandbox_home
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        run_kwargs: Dict[str, Any] = {
            "cwd": staging_dir,
            "env": env,
            "capture_output": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": 15.0,
        }
        if os.name == "nt":
            run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        py_exe = _resolve_console_python_executable(sys.executable)
        proc = subprocess.run(
            [py_exe, os.path.join(staging_dir, "journal_server.py"), "--self-check"],
            **run_kwargs,
        )
        if proc.returncode != 0:
            stderr_tail = _strip_control_and_bidi((proc.stderr or proc.stdout or "").strip())[-220:]
            raise RuntimeError(
                f"Staged self-check failed (exit {proc.returncode}): {stderr_tail or 'startup check error'}"
            )
        try:
            doc = json.loads((proc.stdout or "").strip().splitlines()[-1])
        except Exception as exc:
            raise RuntimeError("Staged self-check returned invalid health JSON.") from exc
        if not isinstance(doc, dict) or not doc.get("ok") or str(doc.get("version") or "") != target_version:
            raise RuntimeError("Staged self-check version health verification failed.")
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)


def _write_update_state_fsync(app_dir: str, state_doc: Dict[str, Any]) -> None:
    state_dst = os.path.join(app_dir, _UPDATE_STATE_FILENAME)
    state_tmp = f"{state_dst}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    raw = (json.dumps(state_doc, indent=2) + "\n").encode("utf-8")
    with open(state_tmp, "wb") as wf:
        wf.write(raw)
        wf.flush()
        os.fsync(wf.fileno())
    _replace_file_with_retry_stdlib(state_tmp, state_dst)


def _atomic_swap_release_files(
    app_dir: str,
    extracted_files: Dict[str, bytes],
    from_version: str,
    target_version: str,
) -> Dict[str, Any]:
    """Saves coherent `.prev` backups (skipping byte-identical files like unchanged `Launch_Journal.bat`),
    tracks transactional `.update_state.json`, atomically swaps files, and auto-rolls back on any OSError."""
    changed_files: List[Tuple[str, bytes, Optional[bytes]]] = []
    skipped_identical: List[str] = []
    for fname in UPDATABLE_FILES:
        if fname not in extracted_files:
            continue
        new_b = extracted_files[fname]
        live_p = os.path.join(app_dir, fname)
        old_b: Optional[bytes] = None
        if os.path.isfile(live_p):
            with open(live_p, "rb") as rf:
                old_b = rf.read()
            if old_b == new_b:
                skipped_identical.append(fname)
                continue
        changed_files.append((fname, new_b, old_b))

    # Sweep stale .prev and .update_tmp files from any prior update cycle so .prev stays coherent
    for fname in UPDATABLE_FILES:
        stale_prev = os.path.join(app_dir, f"{fname}.prev")
        if os.path.isfile(stale_prev):
            try:
                os.remove(stale_prev)
            except OSError:
                pass
    stale_rollback_notice = os.path.join(app_dir, _LAST_ROLLBACK_FILENAME)
    if os.path.isfile(stale_rollback_notice):
        try:
            os.remove(stale_rollback_notice)
        except OSError:
            pass

    files_backed_up = [fname for fname, _, old_b in changed_files if old_b is not None]
    created_files = [fname for fname, _, old_b in changed_files if old_b is None]
    nonce = secrets.token_hex(5)
    staged_tmps: Dict[str, str] = {}

    try:
        # Phase 1: Write new bytes to temp files and .prev backups to disk with fsync
        for fname, new_b, old_b in changed_files:
            tmp_p = os.path.join(app_dir, f"{fname}.update_tmp.{os.getpid()}.{nonce}")
            with open(tmp_p, "wb") as wf:
                wf.write(new_b)
                wf.flush()
                os.fsync(wf.fileno())
            staged_tmps[fname] = tmp_p

            if old_b is not None:
                prev_p = os.path.join(app_dir, f"{fname}.prev")
                with open(prev_p, "wb") as pf:
                    pf.write(old_b)
                    pf.flush()
                    os.fsync(pf.fileno())

        # Phase 2: Record fsynced `applying` transaction journal BEFORE touching live files
        started_ts = time.time()
        _write_update_state_fsync(
            app_dir,
            {
                "status": "applying",
                "from_version": from_version,
                "to_version": target_version,
                "files_backed_up": files_backed_up,
                "created_files": created_files,
                "started_ts": started_ts,
            },
        )

        # Phase 3: Atomic os.replace across all changed files
        for fname, _, _ in changed_files:
            live_p = os.path.join(app_dir, fname)
            _replace_file_with_retry_stdlib(staged_tmps[fname], live_p)

        _purge_app_pycache(app_dir)

        # Phase 4: Transition to `pending_boot` (cleared once the new server binds & activates)
        _write_update_state_fsync(
            app_dir,
            {
                "status": "pending_boot",
                "from_version": from_version,
                "to_version": target_version,
                "files_backed_up": files_backed_up,
                "created_files": created_files,
                "started_ts": started_ts,
            },
        )
        return {
            "updated_files": [f for f, _, _ in changed_files],
            "skipped_identical": skipped_identical,
            "backed_up_files": files_backed_up,
        }
    except Exception as exc:
        _rollback_pending_update_state(app_dir, f"File swap failed ({type(exc).__name__})")
        raise
    finally:
        for tmp_p in staged_tmps.values():
            if os.path.exists(tmp_p):
                try:
                    os.remove(tmp_p)
                except OSError:
                    pass


# ==============================================================================
# Tier 1 (Confidential Local AI-Sweep JSONL) & Tier 2 (Sanitized Bug Reporter)
# ==============================================================================

_TIER1_RAW_ACCT_DIGITS_RE = re.compile(r"\b[0-9]{8,20}\b")
_TIER1_HASHVAL_JSON_RE = re.compile(r'("hashValue"\s*:\s*")([^"]+)(")', re.IGNORECASE)


def _redact_tier1_confidential(text: str) -> str:
    """Redacts bearer/OAuth tokens, API secrets, Schwab account hashValues, and raw 8+ digit
    account numbers before writing even to the local-only Tier-1 diagnostics file."""
    s = _redact_sensitive(str(text or ""))
    s = _TIER1_HASHVAL_JSON_RE.sub(r"\1[HASH_REDACTED]\3", s)
    s = _TIER1_RAW_ACCT_DIGITS_RE.sub("[ACCT_DIGITS_REDACTED]", s)
    return s


class ConfidentialDiagnosticsLogger:
    """Tier 1 — Strictly Confidential Local-Only JSONL Logger (`~/pnl_journal_diagnostics.jsonl`).
    Captures structured diagnostics for local AI bug sweeps while never holding persistent open
    file handles on Windows and preserving the valid Line-1 JSON `_notice` header across 512KB->256KB rolls.
    HARD SECURITY FENCE: Outbound Tier-2 bug reporting NEVER accesses this class or its file path."""

    def __init__(self, diagnostics_path: str = "") -> None:
        self.diagnostics_path = str(diagnostics_path or "").strip()
        self._lock = threading.Lock()
        self._job_event_counts: Dict[str, int] = {}
        self._job_suppressed_counts: Dict[str, int] = {}

    def begin_job_scope(self) -> None:
        with self._lock:
            self._job_event_counts.clear()
            self._job_suppressed_counts.clear()

    def end_job_scope(self, job_kind: str) -> None:
        if not self.diagnostics_path:
            return
        with self._lock:
            suppressed = dict(self._job_suppressed_counts)
            self._job_event_counts.clear()
            self._job_suppressed_counts.clear()
        if suppressed:
            self.record(
                level="INFO",
                category="job_summary",
                event="suppressed_duplicate_events",
                detail={"job_kind": job_kind, "suppressed_by_key": suppressed},
            )

    def record(
        self,
        level: str,
        category: str,
        event: str,
        detail: Optional[Dict[str, Any]] = None,
        tb_text: Optional[str] = None,
        dedup_job_key: Optional[str] = None,
    ) -> None:
        if not self.diagnostics_path:
            return
        try:
            with self._lock:
                if dedup_job_key:
                    cnt = self._job_event_counts.get(dedup_job_key, 0) + 1
                    self._job_event_counts[dedup_job_key] = cnt
                    if cnt > 20:
                        self._job_suppressed_counts[dedup_job_key] = (
                            self._job_suppressed_counts.get(dedup_job_key, 0) + 1
                        )
                        return

                clean_detail: Dict[str, Any] = {}
                if isinstance(detail, dict):
                    for k, v in list(detail.items())[:25]:
                        ks = _strip_control_and_bidi(str(k))[:64]
                        if isinstance(v, (int, float, bool)) or v is None:
                            clean_detail[ks] = v
                        else:
                            clean_detail[ks] = _redact_tier1_confidential(str(v))[:1200]

                rec: Dict[str, Any] = {
                    "ts_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "pid": os.getpid(),
                    "version": APP_VERSION,
                    "level": str(level or "INFO").upper()[:12],
                    "category": str(category or "general")[:48],
                    "event": str(event or "diagnostic")[:80],
                }
                if clean_detail:
                    rec["detail"] = clean_detail
                if tb_text:
                    rec["traceback"] = _redact_tier1_confidential(tb_text)[:6000]

                line_str = json.dumps(rec, ensure_ascii=False, separators=(",", ":"))
                line_bytes = line_str.encode("utf-8", errors="replace")
                if len(line_bytes) > MAX_SINGLE_DIAG_LINE_BYTES:
                    trunc_rec = {
                        "ts_utc": rec["ts_utc"],
                        "pid": rec["pid"],
                        "version": APP_VERSION,
                        "level": rec["level"],
                        "category": rec["category"],
                        "event": rec["event"],
                        "truncated": True,
                        "preview": _redact_tier1_confidential(line_str[:4000]),
                    }
                    line_bytes = json.dumps(trunc_rec, ensure_ascii=False, separators=(",", ":")).encode(
                        "utf-8", errors="replace"
                    )
                line_bytes += b"\n"
                self._append_bytes_locked(line_bytes)
        except Exception:
            # Diagnostics must NEVER raise into user requests or background jobs
            pass

    def _append_bytes_locked(self, entry_bytes: bytes) -> None:
        target = os.path.abspath(self.diagnostics_path)
        _assert_never_enforcer_path(target)
        parent = os.path.dirname(target)
        if parent and not os.path.isdir(parent):
            ensure_private_dir(parent)

        exists = os.path.isfile(target)
        existing_size = os.path.getsize(target) if exists else 0

        if not exists or existing_size == 0:
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, _DIAG_JSONL_HEADER_LINE + entry_bytes)
            finally:
                os.close(fd)
            return

        if existing_size + len(entry_bytes) > MAX_DIAG_JSONL_BYTES:
            try:
                with open(target, "rb") as rf:
                    if existing_size > KEEP_DIAG_JSONL_TAIL_BYTES:
                        rf.seek(existing_size - KEEP_DIAG_JSONL_TAIL_BYTES)
                    tail = rf.read()
                nl_idx = tail.find(b"\n")
                if 0 <= nl_idx < len(tail) - 1:
                    tail = tail[nl_idx + 1:]
                # Strip duplicate header line if tail happened to start at byte 0
                if tail.startswith(b'{"_notice":'):
                    first_nl = tail.find(b"\n")
                    tail = tail[first_nl + 1:] if first_nl >= 0 else b""
                if tail and not tail.endswith(b"\n"):
                    tail += b"\n"
                roll_marker = (
                    json.dumps(
                        {
                            "ts_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "version": APP_VERSION,
                            "level": "INFO",
                            "category": "diagnostics",
                            "event": "log_rolled_to_256kb_tail",
                        },
                        separators=(",", ":"),
                    )
                    + "\n"
                ).encode("utf-8")
                tmp_roll = f"{target}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
                fd_tmp = os.open(tmp_roll, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    os.write(fd_tmp, _DIAG_JSONL_HEADER_LINE + roll_marker + tail + entry_bytes)
                finally:
                    os.close(fd_tmp)
                try:
                    os.replace(tmp_roll, target)
                    return
                finally:
                    if os.path.exists(tmp_roll):
                        try:
                            os.remove(tmp_roll)
                        except OSError:
                            pass
            except OSError:
                # Non-fatal if roll encounters a transient Windows sharing lock; fall back to normal append
                pass

        needs_leading_nl = False
        try:
            with open(target, "rb") as cf:
                cf.seek(max(0, existing_size - 1))
                last_ch = cf.read(1)
                if last_ch and last_ch != b"\n":
                    needs_leading_nl = True
        except OSError:
            pass

        with open(target, "ab") as af:
            if needs_leading_nl:
                af.write(b"\n")
            af.write(entry_bytes)


def _extract_safe_app_location(tb: Any) -> str:
    """Walks a traceback and returns ONLY `basename:func:lineno` from the innermost frame inside
    `journal_db.py`, `broker_sync.py`, or `journal_server.py` (else `'stdlib'`), never leaking paths."""
    frames = traceback.extract_tb(tb) if tb is not None else []
    for fr in reversed(frames):
        base = os.path.basename(str(fr.filename or ""))
        if base in _APP_MODULE_BASENAMES:
            fn = re.sub(r"[^A-Za-z0-9_<>-]", "_", str(fr.name or "fn"))[:32]
            loc = f"{base}:{fn}:{int(fr.lineno or 0)}"
            if _SAFE_BUG_TOKEN_RE.fullmatch(loc):
                return loc
    return "stdlib"


def _normalize_api_route_for_bug_signature(raw_path: str) -> str:
    p = str(raw_path or "").split("?", 1)[0].strip()
    if p in ALLOWED_BUG_ROUTES:
        return p
    if p.startswith("/api/day/") and p.endswith("/notes"):
        return "/api/day/:date/notes"
    if p.startswith("/api/day/"):
        return "/api/day/:date"
    if p.startswith("/api/trades/") and p.endswith("/notes"):
        return "/api/trades/:id/notes"
    if p.startswith("/api/trades/") and p.endswith("/override"):
        return "/api/trades/:id/override"
    return "other"


def _classify_csv_or_quarantine_code(raw_msg: str, default_code: str = "csv_parse_issue") -> str:
    """Maps internal parser/FIFO warning strings to closed constant ASCII enum codes,
    NEVER copying dynamic substrings (tickers, prices, filenames) from `raw_msg`."""
    low = str(raw_msg or "").lower()
    if "orphan" in low and "close" in low:
        return "orphan_to_close"
    if "utf-16" in low or "utf16" in low:
        return "excel_utf16_encoding"
    if "stripped" in low or "seconds" in low:
        return "excel_stripped_timestamps"
    if "future" in low:
        return "unsupported_instrument_future"
    if "forex" in low:
        return "unsupported_instrument_forex"
    if "multi-leg" in low or "multileg" in low or "per-leg" in low:
        return "multileg_missing_leg_price"
    if "combo" in low or "unrecognized" in low:
        return "unrecognized_option_or_combo_symbol"
    if "avg price" in low or "price" in low:
        return "invalid_fill_price"
    if "qty" in low or "quantity" in low:
        return "invalid_fill_quantity"
    if "header" in low or "unknown" in low or "format" in low:
        return "unrecognized_csv_header"
    return default_code if _SAFE_BUG_TOKEN_RE.fullmatch(default_code) else "csv_parse_issue"


def _bucket_coarse_count(n: int) -> str:
    val = max(0, int(n or 0))
    if val == 0:
        return "0"
    if val == 1:
        return "1"
    if val <= 5:
        return "2-5"
    if val <= 20:
        return "6-20"
    if val <= 100:
        return "21-100"
    if val <= 1000:
        return "101-1000"
    return "1000+"


def _read_tier2_coarse_db_buckets(db: JournalDB) -> Dict[str, Any]:
    """The ONLY permitted SQLite read helper for Tier-2 sanitized bug reports:
    returns schema version and coarse count buckets (zero tickers, dates, notes, or P&L)."""
    conn = db._connect()
    try:
        ver_row = conn.execute("PRAGMA user_version;").fetchone()
        db_ver = int(ver_row[0] if ver_row else SCHEMA_VERSION)
        ex_cnt = int((conn.execute("SELECT COUNT(*) AS c FROM executions").fetchone() or {"c": 0})["c"] or 0)
        q_cnt = int((conn.execute("SELECT COUNT(*) AS c FROM quarantined_fills").fetchone() or {"c": 0})["c"] or 0)
    finally:
        conn.close()
    return {
        "db_schema_version": db_ver,
        "executions_bucket": _bucket_coarse_count(ex_cnt),
        "quarantined_bucket": _bucket_coarse_count(q_cnt),
    }


_NOTE_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:[\\/](?:Users|Documents and Settings)[\\/][^\\/\s\"'<>|]+(?:[\\/][^\s\"'<>|]*)?", re.IGNORECASE)
_NOTE_POSIX_USER_PATH_RE = re.compile(r"/(?:Users|home)/[^/\s\"'<>|]+(?:/[^\s\"'<>|]*)?")
_NOTE_UNC_PATH_RE = re.compile(r"(?:\\\\|//)[A-Za-z0-9_.-]+[\\/][^\s\"'<>|]+")
_NOTE_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_NOTE_QUERY_URL_RE = re.compile(r"https?://[^\s\"'<>]+\?[^\s\"'<>]+", re.IGNORECASE)
_NOTE_DOLLAR_RE = re.compile(r"[+-]?\$[0-9][0-9,]*(?:\.[0-9]+)?")
_NOTE_DECIMAL_PRICE_RE = re.compile(r"(?<![A-Za-z0-9.])[+-]?[0-9]{1,7}\.[0-9]{2,6}(?![0-9.])")
_NOTE_LONG_DIGITS_RE = re.compile(r"\b[0-9]{7,}\b")


def _sanitize_user_bug_note(
    raw_note: Any,
    known_home_dir: Optional[str] = None,
    known_username: Optional[str] = None,
    known_hostname: Optional[str] = None,
) -> Tuple[str, int]:
    """NFKC-normalizes and scrubs an optional manual user bug note:
    - Exact case-insensitive substring redaction for full `USER_HOME` (`\\` and `/` variants)
    - `\\b` word-boundary redaction for standalone OS username (`>=3` chars, preserving words like 'median'/'financial')
    - `\\b` word-boundary redaction for local hostname (`>=3` chars)
    - Token/secret redaction (`_redact_sensitive`), OS paths, emails, query URLs, dollar/decimal amounts, and 7+ digit IDs."""
    if not isinstance(raw_note, str) or not raw_note.strip():
        return "", 0
    s = unicodedata.normalize("NFKC", raw_note)
    s = _strip_control_and_bidi(s, allow_newlines=True).strip()[:500]
    redactions = 0

    def _sub_count(pattern: re.Pattern[str], repl: str, text: str) -> str:
        nonlocal redactions
        new_txt, n = pattern.subn(repl, text)
        redactions += n
        return new_txt

    home_raw = os.path.abspath(known_home_dir or os.path.expanduser("~"))
    for home_variant in {home_raw, home_raw.replace("\\", "/"), home_raw.replace("/", "\\")}:
        hv = home_variant.strip()
        if len(hv) >= 4:
            s = _sub_count(re.compile(re.escape(hv), re.IGNORECASE), "~", s)

    s = _sub_count(_NOTE_WIN_USER_PATH_RE, "~/[PATH_REDACTED]", s)
    s = _sub_count(_NOTE_POSIX_USER_PATH_RE, "~/[PATH_REDACTED]", s)
    s = _sub_count(_NOTE_UNC_PATH_RE, "[UNC_PATH_REDACTED]", s)

    uname = str(known_username if known_username is not None else os.path.basename(home_raw)).strip()
    if len(uname) >= 3:
        s = _sub_count(re.compile(rf"\b{re.escape(uname)}\b", re.IGNORECASE), "[USER_REDACTED]", s)

    hname = str(known_hostname if known_hostname is not None else socket.gethostname()).strip()
    if len(hname) >= 3 and hname.lower() != "localhost":
        s = _sub_count(re.compile(rf"\b{re.escape(hname)}\b", re.IGNORECASE), "[HOST_REDACTED]", s)

    before_sec = s
    s = _redact_sensitive(s)
    if s != before_sec:
        redactions += 1

    s = _sub_count(_NOTE_QUERY_URL_RE, "[URL_REDACTED]", s)
    s = _sub_count(_NOTE_EMAIL_RE, "[EMAIL_REDACTED]", s)
    s = _sub_count(_NOTE_DOLLAR_RE, "$[AMOUNT_REDACTED]", s)
    s = _sub_count(_NOTE_DECIMAL_PRICE_RE, "[NUM_REDACTED]", s)
    s = _sub_count(_NOTE_LONG_DIGITS_RE, "[ID_REDACTED]", s)
    return s.strip(), redactions


_AI_PROSE_SECRET_KV_RE = re.compile(
    r"""(["']?(?:refresh_token|access_token|id_token|client_secret|client_id|x-app-key|x-signature|app_secret|app_key|x-api-key|x-goog-api-key|anthropic-api-key|openai_api_key|api_key)["']?\s*[:=]\s*["']?)[^\s,;\"'&}]+""",
    re.IGNORECASE,
)
_AI_PROSE_BEARER_RE = re.compile(r"\b(?:Bearer|Basic)\s+[A-Za-z0-9._\-~+/]+=*", re.IGNORECASE)
_AI_PROSE_SK_KEY_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[A-Za-z0-9_-]{20,})\b")
_AI_PROSE_ACCT_NUMBER_RE = re.compile(r"\b[0-9]{8,}\b")
_AI_PROSE_DOLLAR_SHORTHAND_RE = re.compile(
    r"(?:[+-]?\s*\$\s*[+-]?\s*(?:[0-9][0-9,]*(?:\.[0-9]+)?|\.[0-9]+)\s*[kKmM]?(?![A-Za-z0-9])|\b[+-]?[0-9][0-9,]*(?:\.[0-9]+)?\s*(?:usd|dollars?|bucks)\b)",
    re.IGNORECASE,
)


def _sanitize_ai_free_text(
    raw_text: Any,
    *,
    mask_dollars: bool = False,
    known_secrets: Sequence[str] = (),
    known_account_tokens: Sequence[str] = (),
    max_chars: int = 1200,
    known_home_dir: Optional[str] = None,
    known_username: Optional[str] = None,
    known_hostname: Optional[str] = None,
) -> Tuple[str, int]:
    """Prose-safe free-text scrubber for user Trading Rules, Daily Notes, and Trade Notes:
      1. NFKC normalizes FIRST (converts fullwidth `＄` -> `$`) and strips control/bidi chars.
      2. Scrubs exact known secrets, account keys/labels, OS paths, `\\b` word-boundary OS username &
         hostname (`len >= 3`, preserving words like 'annual'/'median'), emails, query URLs, and 8+ digit IDs
         BEFORE truncating to `max_chars` (never slicing a secret in half before matching).
      3. Preserves normal trading prose like 'Entry code: A+' or '142.50 VWAP' (when `mask_dollars=False`).
      4. When `mask_dollars=True`, scrubs `$` amounts (`+$1,250.50`, `$1.2k`, `500 USD`) to `$[MASKED]`."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        return "", 0
    s = unicodedata.normalize("NFKC", raw_text)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = _strip_control_and_bidi(s, allow_newlines=True).strip()
    if not s:
        return "", 0
    redactions = 0

    def _sub_count(pattern: re.Pattern[str], repl: str, text: str) -> str:
        nonlocal redactions
        new_txt, n = pattern.subn(repl, text)
        redactions += n
        return new_txt

    # 1. Exact known secrets (longest first)
    seen_sec: set[str] = set()
    for sec in sorted((str(x or "").strip() for x in known_secrets), key=len, reverse=True):
        if len(sec) >= 5 and sec not in seen_sec:
            seen_sec.add(sec)
            s = _sub_count(re.compile(re.escape(sec)), "[SECRET_REDACTED]", s)
            enc = urllib.parse.quote(sec, safe="")
            if enc != sec and len(enc) >= 5:
                s = _sub_count(re.compile(re.escape(enc)), "[SECRET_REDACTED]", s)

    # 2. Exact canonical account keys & masked suffix labels (case-insensitive, longest first)
    seen_acct: set[str] = set()
    for acct_tok in sorted((str(x or "").strip() for x in known_account_tokens), key=len, reverse=True):
        low_tok = acct_tok.lower()
        if len(acct_tok) >= 5 and low_tok not in seen_acct and low_tok not in ("schwab", "webull", "all accounts"):
            seen_acct.add(low_tok)
            if re.match(r"^[A-Za-z0-9_]+$", acct_tok):
                pat = re.compile(rf"\b{re.escape(acct_tok)}\b", re.IGNORECASE)
            else:
                pat = re.compile(re.escape(acct_tok), re.IGNORECASE)
            s = _sub_count(pat, "[ACCT_REDACTED]", s)

    # 3. OS home paths, Windows/POSIX user paths, UNC shares
    home_raw = os.path.abspath(known_home_dir or os.path.expanduser("~"))
    for home_variant in sorted({home_raw, home_raw.replace("\\", "/"), home_raw.replace("/", "\\")}, key=len, reverse=True):
        hv = home_variant.strip()
        if len(hv) >= 4:
            s = _sub_count(re.compile(re.escape(hv), re.IGNORECASE), "~", s)

    s = _sub_count(_NOTE_WIN_USER_PATH_RE, "~/[PATH_REDACTED]", s)
    s = _sub_count(_NOTE_POSIX_USER_PATH_RE, "~/[PATH_REDACTED]", s)
    s = _sub_count(_NOTE_UNC_PATH_RE, "[UNC_PATH_REDACTED]", s)

    # 4. Strict word-boundary OS username & hostname (`len >= 3`)
    uname = str(known_username if known_username is not None else os.path.basename(home_raw)).strip()
    if len(uname) >= 3:
        s = _sub_count(re.compile(rf"\b{re.escape(uname)}\b", re.IGNORECASE), "[USER_REDACTED]", s)

    hname = str(known_hostname if known_hostname is not None else socket.gethostname()).strip()
    if len(hname) >= 3 and hname.lower() != "localhost":
        s = _sub_count(re.compile(rf"\b{re.escape(hname)}\b", re.IGNORECASE), "[HOST_REDACTED]", s)

    # 5. Prose-safe token / key / email / query-URL / 8+ digit account-number patterns
    s = _sub_count(_AI_PROSE_BEARER_RE, "[SECRET_REDACTED]", s)
    s = _sub_count(_AI_PROSE_SK_KEY_RE, "[SECRET_REDACTED]", s)
    s = _sub_count(_AI_PROSE_SECRET_KV_RE, r"\1[SECRET_REDACTED]", s)
    s = _sub_count(_NOTE_QUERY_URL_RE, "[URL_REDACTED]", s)
    s = _sub_count(_NOTE_EMAIL_RE, "[EMAIL_REDACTED]", s)
    s = _sub_count(_AI_PROSE_ACCT_NUMBER_RE, "[ID_REDACTED]", s)

    # 6. Dollar masking in free text when `mask_dollars=True`
    if mask_dollars:
        s = _sub_count(_AI_PROSE_DOLLAR_SHORTHAND_RE, "$[MASKED]", s)

    s = s.strip()
    if len(s) > max_chars:
        s = s[: max(1, max_chars - 1)].rstrip() + "…"
    return s, redactions


def _fmt_hold_compact_py(seconds: Optional[int]) -> str:
    if seconds is None:
        return "multi-day/open"
    s = max(0, int(seconds))
    if s < 60:
        return f"{s}s"
    if s < 3600:
        m, rem = divmod(s, 60)
        return f"{m}m {rem}s" if rem else f"{m}m"
    h, rem = divmod(s, 3600)
    m = rem // 60
    return f"{h}h {m}m" if m else f"{h}h"


def _fmt_money_py(val: Optional[float], signed: bool = True) -> str:
    if val is None:
        return "N/A"
    v = float(val)
    abs_s = f"{abs(v):,.2f}"
    if v < -1e-9:
        return f"-${abs_s}"
    if v > 1e-9 and signed:
        return f"+${abs_s}"
    return f"${abs_s}"


def _fmt_r_multiple_py(val: Optional[float], unit_r: Optional[float], unit_sym: str, signed: bool = True) -> str:
    if val is None or unit_r is None or unit_r <= 0 or not unit_sym:
        return "N/A"
    ratio = float(val) / float(unit_r)
    if abs(ratio) < 0.005:
        return f"0.00{unit_sym}"
    if ratio > 0 and signed:
        return f"+{ratio:.2f}{unit_sym}"
    return f"{ratio:.2f}{unit_sym}"


def build_sanitized_ai_prompt(
    digest: Dict[str, Any],
    *,
    trading_rules: str = "",
    mask_dollars: bool = False,
    exclude_notes: bool = False,
    known_secrets: Sequence[str] = (),
    known_account_tokens: Sequence[str] = (),
    canary_secrets: Sequence[str] = (),
    known_home_dir: Optional[str] = None,
    known_username: Optional[str] = None,
    known_hostname: Optional[str] = None,
) -> Dict[str, Any]:
    """Assembles the structured Behavioral Coaching Digest prompt from typed Python stats +
    prose-sanitized free-text fields, enforcing non-reconstructible `mask_dollars` formatting
    and running a final zero-secret canary check."""
    scope = digest["scope"]
    h = digest["headline"]
    ur = digest["unit_r"]
    unit_val: Optional[float] = ur.get("value")
    unit_sym: str = str(ur.get("symbol") or "")
    unit_lbl: str = str(ur.get("label") or "")

    total_redactions = 0

    def _clean_prose(txt: str, cap: int) -> str:
        nonlocal total_redactions
        if exclude_notes:
            return ""
        cleaned, cnt = _sanitize_ai_free_text(
            txt,
            mask_dollars=mask_dollars,
            known_secrets=known_secrets,
            known_account_tokens=known_account_tokens,
            max_chars=cap,
            known_home_dir=known_home_dir,
            known_username=known_username,
            known_hostname=known_hostname,
        )
        total_redactions += cnt
        return cleaned

    def _fmt_pnl(val: Optional[float], signed: bool = True) -> str:
        if mask_dollars:
            return _fmt_r_multiple_py(val, unit_val, unit_sym, signed=signed)
        money_s = _fmt_money_py(val, signed=signed)
        if unit_val and unit_sym and val is not None:
            return f"{money_s} ({_fmt_r_multiple_py(val, unit_val, unit_sym, signed=signed)})"
        return money_s

    lines: List[str] = []
    lines.append("# Trading Execution & Behavioral Coaching Review Request")
    lines.append("")
    lines.append(
        "You are an objective, evidence-driven trading execution & behavioral coach. "
        "Grade my execution strictly against my playbook rules (if provided) and the pre-computed "
        "behavioral statistics below. Do not invent trades or speculate on market news outside this data."
    )
    lines.append(
        "Structure your response in concise Markdown with: "
        "(1) **Executive Verdict & Rule Adherence**, "
        "(2) **What Worked (2–3 Concrete Edges)**, "
        "(3) **Behavioral Leaks & Tilt / Hold / Timing Diagnosis (2–3 Concrete Findings)**, and "
        "(4) **Next-Session Action Plan (1–2 Measurable Rules)**."
    )
    lines.append("")

    # Playbook section
    rules_clean = _clean_prose(trading_rules, MAX_TRADING_RULES_CHARS)
    if rules_clean:
        lines.append("## My Trading Rules (Playbook)")
        lines.append(rules_clean)
        lines.append("")

    # Scope & Headline Summary
    mode_tag = "Gross P&L" if scope["pnl_mode"] == "gross" else "Net P&L"
    pf_s = "∞" if h.get("profit_factor_infinite") else (
        f"{h['profit_factor']:.2f}" if h.get("profit_factor") is not None else "N/A"
    )
    lines.append(f"## Scope & Headline Summary ({scope['scope_label']} · {mode_tag})")
    if mask_dollars:
        lines.append(f"- **Privacy Mode:** Dollar Amounts Masked — Relative Ratios Only ({unit_lbl})")
    elif unit_val and unit_sym:
        lines.append(
            f"- **Empirical Risk Unit:** {_fmt_money_py(unit_val, signed=False)} = 1.00{unit_sym} ({unit_lbl})"
        )
    lines.append(
        f"- **Trades:** {h['total_trades']} ({h['wins']}W / {h['losses']}L / {h['scratches']}S · "
        f"Win Rate: {h['win_rate']:.1f}% · Profit Factor: {pf_s})"
    )
    lines.append(
        f"- **Headline Result ({mode_tag}):** {_fmt_pnl(h['total_pnl'], signed=True)} "
        f"| Trading Days: {h['trading_days']} ({h['winning_days']}W / {h['losing_days']}L"
        + (f" · Avg Day: {_fmt_pnl(h['avg_daily_pnl'], signed=True)}" if h["trading_days"] > 1 else "")
        + ")"
    )
    if h.get("sqn") is not None or h.get("max_consecutive_wins") is not None:
        sqn_part = f"SQN: {h['sqn']:.2f}" if h.get("sqn") is not None else "SQN: N/A (n<2)"
        strk_part = (
            f"Max Streaks: {h['max_consecutive_wins']}W / {h['max_consecutive_losses']}L"
            if h.get("max_consecutive_wins") is not None
            else ""
        )
        lines.append(f"- **Consistency:** {sqn_part}" + (f" · {strk_part}" if strk_part else ""))
    lines.append("")

    # Time-of-Day Buckets
    lines.append("## Time-of-Day Performance (US Eastern Entry Windows)")
    active_tod = [b for b in digest["time_of_day"] if b["trades"] > 0]
    if not active_tod:
        lines.append("- No trades recorded in this scope.")
    else:
        for b in active_tod:
            pf_b = "∞" if b["profit_factor_infinite"] else (
                f"{b['profit_factor']:.2f}" if b["profit_factor"] is not None else "N/A"
            )
            lines.append(
                f"- **{b['label']}:** {b['trades']} trades ({b['wins']}W/{b['losses']}L, "
                f"WR {b['win_rate']:.1f}%, PF {pf_b}) -> Total: {_fmt_pnl(b['pnl'])} "
                f"(Avg: {_fmt_pnl(b['avg_pnl'])})"
            )
    lines.append("")

    # Post-Loss Tilt Check
    tilt = digest["post_loss_tilt"]
    pl = tilt["post_loss"]
    base = tilt["baseline_non_post_loss"]
    rapid = tilt["rapid_reentry_under_5m"]
    lines.append("## Same-Day Post-Loss Tilt & Sizing Check")
    if pl["trades"] == 0:
        lines.append("- **Post-Loss Entries:** 0 intraday trades taken after a realized red close.")
    else:
        pl_wr = f"{pl['win_rate']:.1f}%" if pl["win_rate"] is not None else "N/A"
        base_wr = f"{base['win_rate']:.1f}%" if base["win_rate"] is not None else "N/A"
        sample_note = "" if tilt["sufficient_sample"] else " *(small sample n<5 — treat rate delta cautiously)*"
        lines.append(
            f"- **Trades After a Same-Day Loss:** n={pl['trades']} ({pl['wins']}W/{pl['losses']}L, WR {pl_wr}, "
            f"P&L {_fmt_pnl(pl['pnl'])}) vs. Baseline Non-Post-Loss n={base['trades']} (WR {base_wr}){sample_note}"
        )
        gap_parts: List[str] = []
        if tilt["median_gap_seconds"] is not None:
            gap_parts.append(f"Median cooldown gap: {_fmt_hold_compact_py(tilt['median_gap_seconds'])}")
            gap_parts.append(f"Fastest re-entry: {_fmt_hold_compact_py(tilt['min_gap_seconds'])}")
        if rapid["trades"] > 0:
            r_wr = f"{rapid['win_rate']:.1f}%" if rapid["win_rate"] is not None else "N/A"
            gap_parts.append(
                f"Rapid re-entries (<5m): n={rapid['trades']} (WR {r_wr}, P&L {_fmt_pnl(rapid['pnl'])})"
            )
        if tilt["same_second_flips"] > 0:
            gap_parts.append(f"Same-second flips (0s gap): {tilt['same_second_flips']}")
        if gap_parts:
            lines.append("- **Cooldown Timing:** " + " · ".join(gap_parts))

        sz_parts: List[str] = []
        if tilt["median_sizing_vs_prior_loss"] is not None:
            sz_parts.append(
                f"Median total entry notional vs prior loss (same asset type): {tilt['median_sizing_vs_prior_loss']:.2f}x "
                f"(Max: {tilt['max_sizing_vs_prior_loss']:.2f}x)"
            )
        if tilt["median_sizing_vs_scope_median"] is not None:
            sz_parts.append(f"vs scope median notional: {tilt['median_sizing_vs_scope_median']:.2f}x")
        if tilt["size_up_over_125pct_count"] > 0:
            sz_parts.append(f"Size-ups >1.25x right after a loss: {tilt['size_up_over_125pct_count']} trade(s)")
        if sz_parts:
            lines.append("- **Post-Loss Sizing:** " + " · ".join(sz_parts))
    lines.append("")

    # Winner vs. Loser Hold Times
    ht = digest["hold_times"]
    lines.append("## Winner vs. Loser Hold Duration")
    lines.append(
        f"- **Winners (n={ht['win_count']}):** Median {_fmt_hold_compact_py(ht['median_win_seconds'])} "
        f"· Mean {_fmt_hold_compact_py(ht['avg_win_seconds'])}"
    )
    lines.append(
        f"- **Losers (n={ht['loss_count']}):** Median {_fmt_hold_compact_py(ht['median_loss_seconds'])} "
        f"· Mean {_fmt_hold_compact_py(ht['avg_loss_seconds'])}"
    )
    if ht["loss_to_win_median_ratio"] is not None or ht["loss_to_win_mean_ratio"] is not None:
        med_r = f"{ht['loss_to_win_median_ratio']:.2f}x" if ht["loss_to_win_median_ratio"] is not None else "N/A"
        mean_r = f"{ht['loss_to_win_mean_ratio']:.2f}x" if ht["loss_to_win_mean_ratio"] is not None else "N/A"
        lines.append(f"- **Loser / Winner Hold Ratio:** {med_r} (median) · {mean_r} (mean)")
    if ht["excluded_multiday_or_open_count"] > 0:
        lines.append(
            f"- *Note:* Excluded {ht['excluded_multiday_or_open_count']} multi-day/partial lot trade(s) from intraday hold averages."
        )
    lines.append("")

    # Commission & Fee Drag
    fd = digest["fee_drag"]
    lines.append("## Commission & Fee Drag")
    if fd["fee_known_trades"] > 0:
        drag_s = (
            f" ({fd['fee_drag_pct_of_abs_gross']:.1f}% of |Gross P&L|)"
            if fd["fee_drag_pct_of_abs_gross"] is not None
            else ""
        )
        lines.append(
            f"- **Fee-Tracked Trades (n={fd['fee_known_trades']}):** Gross {_fmt_pnl(fd['known_gross_pnl'])} "
            f"-> Fees {_fmt_pnl(-abs(fd['known_fees_total']), signed=True) if mask_dollars else _fmt_money_py(fd['known_fees_total'], signed=False)}{drag_s} "
            f"-> Net {_fmt_pnl(fd['known_net_pnl'])}"
            + (
                f" (Avg fee/trade: {_fmt_r_multiple_py(fd['avg_fee_per_known_trade'], unit_val, unit_sym, signed=False) if mask_dollars else _fmt_money_py(fd['avg_fee_per_known_trade'], signed=False)})"
                if fd["avg_fee_per_known_trade"] is not None
                else ""
            )
        )
    if fd["unavailable_fee_trades"] > 0:
        lines.append(
            f"- **Untracked Fees:** {fd['unavailable_fee_trades']} Webull trade(s) report fees as N/A (gross == net on those rows)."
        )
    if fd["provisional_fee_trades"] > 0:
        lines.append(f"- **Provisional Fees:** {fd['provisional_fee_trades']} trade(s) have unsettled provisional fees.")
    lines.append("")

    def _format_trade_bullet(tr: Dict[str, Any]) -> str:
        t_in = tr["entry_time_et"].split(" ")[1] if (scope["scope_type"] == "session" and not tr["carried_in"] and " " in tr["entry_time_et"]) else tr["entry_time_et"]
        t_out = tr["exit_time_et"].split(" ")[1] if (scope["scope_type"] == "session" and " " in tr["exit_time_et"]) else (tr["exit_time_et"] or "OPEN")
        hold_s = "carried-in/partial" if (scope["scope_type"] == "session" and tr["is_partial_multiday"]) else _fmt_hold_compact_py(tr["hold_seconds"])
        if mask_dollars:
            mv_s = f"{tr['price_move_pct']:+.2f}% move" if tr["price_move_pct"] is not None else "move N/A"
            sz_s = f", Size {tr['rel_notional_vs_median']:.2f}x med" if tr["rel_notional_vs_median"] is not None else ""
            res_s = _fmt_r_multiple_py(tr["pnl"], unit_val, unit_sym, signed=True)
            if res_s == "N/A":
                res_s = tr["outcome"]
            core = f"**{tr['symbol']}** ({tr['side']}) | {t_in} -> {t_out} ET ({hold_s}) | {mv_s}{sz_s} | Result: **{res_s}**"
        else:
            qty_f = float(tr["shares"] or 0.0)
            qty_s = f"{int(qty_f):,}" if qty_f.is_integer() else f"{qty_f:,.4f}".rstrip("0").rstrip(".")
            unit_noun = "ct" if tr["asset_type"] == "OPTION" else "sh"
            ex_p = f"${tr['avg_exit']:,.4f}".rstrip("0").rstrip(".") if tr["avg_exit"] is not None else "OPEN"
            en_p = f"${tr['avg_entry']:,.4f}".rstrip("0").rstrip(".")
            core = (
                f"**{tr['symbol']}** ({tr['side']}, {qty_s} {unit_noun}) | {t_in} -> {t_out} ET ({hold_s}) | "
                f"{en_p} -> {ex_p} | P&L: **{_fmt_pnl(tr['pnl'])}**"
            )
        if not exclude_notes:
            tag_items = [_clean_prose(str(tg), 40) for tg in (tr.get("tags") or [])]
            tag_items = [x for x in tag_items if x]
            note_s = _clean_prose(str(tr.get("notes") or ""), 220)
            extras: List[str] = []
            if tag_items:
                extras.append("Tags: " + ", ".join(tag_items[:6]))
            if note_s:
                extras.append(f'Note: "{note_s}"')
            if extras:
                core += " — " + " | ".join(extras)
        return f"- {core}"

    # Chronological session tape (<= 12 trades) + Top Best/Worst
    if digest["chronological_tape"]:
        lines.append(f"## Chronological Session Trade Tape ({len(digest['chronological_tape'])} Trades)")
        for tr in digest["chronological_tape"]:
            lines.append(_format_trade_bullet(tr))
        lines.append("")

    if digest["top_best_trades"] or digest["top_worst_trades"]:
        lines.append("## Best & Worst Outlier Trades")
        if digest["top_best_trades"]:
            lines.append("### Top Winners")
            for tr in digest["top_best_trades"]:
                lines.append(_format_trade_bullet(tr))
        if digest["top_worst_trades"]:
            lines.append("### Top Losers")
            for tr in digest["top_worst_trades"]:
                lines.append(_format_trade_bullet(tr))
        lines.append("")

    if scope["scope_type"] == "range" and (digest["top_tickers_best"] or digest["top_tickers_worst"]):
        lines.append("## Top Best & Worst Symbols in Range")
        if digest["top_tickers_best"]:
            b_syms = [
                f"**{tk['symbol'] if 'symbol' in tk else tk['label']}** ({tk['trades']}t, WR {tk['win_rate']:.1f}%, {_fmt_pnl(tk.get('pnl', tk.get('display_pnl', 0.0)))})"
                for tk in digest["top_tickers_best"]
            ]
            lines.append("- **Best Tickers:** " + " · ".join(b_syms))
        if digest["top_tickers_worst"]:
            w_syms = [
                f"**{tk['symbol'] if 'symbol' in tk else tk['label']}** ({tk['trades']}t, WR {tk['win_rate']:.1f}%, {_fmt_pnl(tk.get('pnl', tk.get('display_pnl', 0.0)))})"
                for tk in digest["top_tickers_worst"]
            ]
            lines.append("- **Worst Tickers:** " + " · ".join(w_syms))
        lines.append("")

    # User Session Notes
    if not exclude_notes and digest["session_notes"]:
        cleaned_day_notes: List[str] = []
        for sn in digest["session_notes"]:
            n_txt = _clean_prose(str(sn.get("notes") or ""), 450)
            m_txt = _clean_prose(str(sn.get("mood_discipline") or ""), 80)
            tg_list = [_clean_prose(str(t), 40) for t in (sn.get("tags") or [])]
            tg_list = [x for x in tg_list if x]
            parts_n: List[str] = []
            if m_txt:
                parts_n.append(f"Mood/Discipline: {m_txt}")
            if tg_list:
                parts_n.append("Tags: " + ", ".join(tg_list[:8]))
            if n_txt:
                parts_n.append(n_txt)
            if parts_n:
                cleaned_day_notes.append(f"- **{sn['date']}:** " + " | ".join(parts_n))
        if cleaned_day_notes:
            lines.append("## My Manual Journal Notes")
            lines.extend(cleaned_day_notes)
            lines.append("")

    prompt_text = "\n".join(lines).strip() + "\n"

    # Final hard safety canary check: refuse output if any known credential/raw account ID survived
    for canary in canary_secrets:
        c_s = str(canary or "").strip()
        if len(c_s) >= 6 and c_s in prompt_text:
            raise RuntimeError("Safety canary blocked prompt assembly due to unredacted credential match.")

    prompt_sha = hashlib.sha256(prompt_text.encode("utf-8")).hexdigest()
    return {
        "prompt_text": prompt_text,
        "prompt_hash": prompt_sha[:16],
        "prompt_version": int(digest["prompt_version"]),
        "scope": scope,
        "trade_count": int(h["total_trades"]),
        "char_count": len(prompt_text),
        "approx_tokens": max(1, (len(prompt_text) + 3) // 4),
        "privacy_status": {
            "pii_stripped": True,
            "redaction_count": total_redactions,
            "mask_dollars": bool(mask_dollars),
            "notes_excluded": bool(exclude_notes),
            "unit_r_label": unit_lbl,
        },
    }


# ==============================================================================
# Pass 2 Hybrid AI Inference Engine (Loopback Ollama/LM Studio + Allowlisted BYOK)
# ==============================================================================

class _AIProviderError(RuntimeError):
    """Closed, privacy-safe AI inference error carrying zero API keys or raw upstream bodies."""

    def __init__(self, code: str, http_status: int, user_message: str, upstream_status: int = 0) -> None:
        super().__init__(user_message)
        self.code = str(code)
        self.http_status = int(http_status)
        self.user_message = str(user_message)
        self.upstream_status = int(upstream_status or 0)


def _is_loopback_ip(ip_str: str) -> bool:
    raw = str(ip_str or "").strip()
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return bool(addr.is_loopback)


def _default_local_base_url(provider: str) -> str:
    return DEFAULT_LMSTUDIO_LOOPBACK_URL if provider == "lmstudio" else DEFAULT_OLLAMA_LOOPBACK_URL


def _validate_local_loopback_url(raw_url: Any, provider: str) -> Tuple[str, str, int]:
    """Strictly validates and canonicalizes a local Ollama / LM Studio loopback URL using a single
    `fullmatch` regex (`127.0.0.1` or `localhost` + explicit port 1..65535; `/v1` suffix permitted
    and stripped for `lmstudio` only). Always canonicalizes `localhost` -> `127.0.0.1` to eliminate
    Windows `::1`-first refused-connect delays and DNS lookups."""
    if provider not in AI_LOCAL_PROVIDERS:
        raise ValueError(f"Unsupported local AI provider: {provider!r}")
    if raw_url is None:
        raw_s = ""
    elif not isinstance(raw_url, str):
        raise ValueError(f"Invalid base_url for '{provider}'.")
    else:
        raw_s = raw_url.strip()

    if not raw_s:
        def_url = _default_local_base_url(provider)
        def_port = 1234 if provider == "lmstudio" else 11434
        return def_url, "127.0.0.1", def_port

    if not raw_s.isascii():
        raise ValueError("Local base URL must contain ASCII characters only.")
    m = _AI_LOOPBACK_URL_RE.fullmatch(raw_s)
    if not m:
        raise ValueError(
            "Local base URL must use http://127.0.0.1:<port> or http://localhost:<port> "
            "with an explicit port (and no credentials, query, or extra path)."
        )
    v1_suffix = m.group(3)
    if v1_suffix and provider != "lmstudio":
        raise ValueError("Ollama base URL must not include a /v1 path suffix.")
    port = int(m.group(2))
    if port < 1 or port > 65535:
        raise ValueError("Local base URL port must be between 1 and 65535.")
    return f"http://127.0.0.1:{port}", "127.0.0.1", port


def _normalize_and_validate_ai_model(provider: str, raw_model: Any, *, required: bool = False) -> str:
    if raw_model is None:
        s = ""
    elif not isinstance(raw_model, str):
        raise ValueError(f"Invalid model string for '{provider}'.")
    else:
        s = raw_model.strip()

    if not s:
        if required:
            raise ValueError(f"Model name is required for '{provider}'.")
        return ""

    if not s.isascii() or _strip_control_and_bidi(s) != s or ".." in s:
        raise ValueError(f"Invalid model identifier for '{provider}'.")

    if provider == "gemini":
        if s.startswith("models/"):
            s = s[len("models/"):]
        if not s or not _AI_GEMINI_MODEL_RE.fullmatch(s):
            raise ValueError("Invalid Gemini model identifier.")
        return s
    if provider == "anthropic":
        if not _AI_ANTHROPIC_MODEL_RE.fullmatch(s):
            raise ValueError("Invalid Anthropic model identifier.")
        return s
    if provider == "openai":
        if not _AI_OPENAI_MODEL_RE.fullmatch(s):
            raise ValueError("Invalid OpenAI model identifier.")
        return s
    if provider in AI_LOCAL_PROVIDERS:
        if not _AI_LOCAL_MODEL_RE.fullmatch(s):
            raise ValueError(f"Invalid local model identifier for '{provider}'.")
        return s
    raise ValueError(f"Unsupported AI provider: {provider!r}")


def _check_ai_api_key_provider_mismatch(clean_key: str, provider: str) -> None:
    """Negative-only cross-provider key prefix guard (never requires a prefix so future key
    formats always pass, and never embeds the secret value in error messages)."""
    lbl = _AI_PROVIDER_DISPLAY_LABELS.get(provider, provider)
    if clean_key.startswith("sk-ant-") and provider != "anthropic":
        raise ValueError(
            f"That looks like an Anthropic (Claude) API key ('sk-ant-...'), not a {lbl} key."
        )
    if clean_key.startswith("AIza") and provider != "gemini":
        raise ValueError(
            f"That looks like a Google Gemini API key ('AIza...'), not a {lbl} key."
        )
    if clean_key.startswith("sk-proj-") and provider != "openai":
        raise ValueError(
            f"That looks like an OpenAI API key ('sk-proj-...'), not a {lbl} key."
        )


def _validate_ai_api_key_for_save(raw_key: Any, provider: str) -> str:
    """Validates a BYOK cloud API key on `POST /api/settings/ai-review` and ephemeral
    `POST /api/ai-review/cloud-models`:
    - Rejects any control characters (including CR/LF/TAB) BEFORE trimming outer spaces.
    - Trims leading/trailing ASCII spaces so an accidental copied space does not fail save.
    - Returns `""` for blank input (treated as a strict no-op by the settings mutator).
    - Enforces `^[\\x21-\\x7e]{16,512}$` (rejects internal spaces or non-ASCII) and blocks
      obvious cross-provider key pastes without ever embedding the key in error text."""
    if not isinstance(raw_key, str):
        raise ValueError(f"Invalid api_key for '{provider}'.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_key):
        raise ValueError(f"API key for '{provider}' must not contain control characters or newlines.")
    trimmed = raw_key.strip(" ")
    if not trimmed:
        return ""
    if not _AI_API_KEY_RE.fullmatch(trimmed):
        raise ValueError(
            f"API key for '{provider}' must be 16–512 printable ASCII characters with no internal spaces."
        )
    _check_ai_api_key_provider_mismatch(trimmed, provider)
    return trimmed


def _validate_ai_api_key_strict(raw_key: Any, provider: str) -> str:
    """Strict read-for-inference validation (no trimming): rejects missing keys, hand-edited
    whitespace/control characters, or mismatched provider prefixes BEFORE building HTTP headers."""
    lbl = _AI_PROVIDER_DISPLAY_LABELS.get(provider, provider)
    if not isinstance(raw_key, str) or not raw_key or not _AI_API_KEY_RE.fullmatch(raw_key):
        raise _AIProviderError(
            "ai_provider_not_configured",
            400,
            f"Saved API key for {lbl} is missing or invalid — re-enter it in Settings > AI Review.",
        )
    try:
        _check_ai_api_key_provider_mismatch(raw_key, provider)
    except ValueError as ve:
        raise _AIProviderError("ai_provider_not_configured", 400, str(ve))
    return raw_key


def _safe_int_opt(val: Any) -> Optional[int]:
    if type(val) is int and val >= 0:
        return val
    return None


def _sanitize_ai_review_meta(raw_meta: Any) -> Dict[str, Any]:
    """Whitelists closed telemetry fields (`int` counters + `bool` flags only) so saved
    `ai_reviews.meta_json` never stores untrusted strings or exceeds SQLite's 16 KB cap."""
    if not isinstance(raw_meta, dict):
        return {}
    out: Dict[str, Any] = {}
    for ik in ("elapsed_ms", "input_tokens", "output_tokens", "total_tokens", "num_ctx"):
        iv = _safe_int_opt(raw_meta.get(ik))
        if iv is not None:
            out[ik] = iv
    for bk in ("truncated", "context_warning"):
        if type(raw_meta.get(bk)) is bool and raw_meta[bk]:
            out[bk] = True
    return out


def _compute_ollama_num_ctx(approx_tokens: int) -> int:
    """Sizes Ollama `options.num_ctx` from prompt estimate + output reserve, rounded to a
    2048-token step and clamped to [8192, 32768] so long range prompts are not silently truncated."""
    raw = max(0, int(approx_tokens)) + 4096
    rounded = ((raw + 2047) // 2048) * 2048
    return max(8192, min(32768, rounded))


def _strip_local_think_prefix(text: str) -> str:
    s = str(text or "")
    while True:
        nxt = _AI_THINK_BLOCK_RE.sub("", s, count=1)
        if nxt == s:
            break
        s = nxt
    return s.strip()


def _read_http_response_bounded(
    conn: http.client.HTTPConnection,
    resp: http.client.HTTPResponse,
    *,
    deadline: float,
    max_bytes: int,
    provider_label: str,
) -> bytes:
    chunks: List[bytes] = []
    total = 0
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            raise _AIProviderError(
                "ai_timeout",
                504,
                f"Request to {provider_label} timed out before completing.",
            )
        sock = getattr(conn, "sock", None)
        if sock is not None:
            try:
                sock.settimeout(max(0.2, rem))
            except OSError:
                pass
        piece = resp.read(32_768)
        if not piece:
            break
        total += len(piece)
        if total > max_bytes:
            raise _AIProviderError(
                "ai_parse_error",
                502,
                f"Response from {provider_label} exceeded the safety size limit.",
            )
        chunks.append(piece)
    return b"".join(chunks)


def _ai_cloud_https_request(
    method: str,
    host: str,
    path: str,
    headers: Dict[str, str],
    payload_bytes: Optional[bytes],
    timeout_sec: float,
    max_bytes: int,
    timeout_context: str = "generation",
) -> Tuple[int, bytes]:
    """Direct stdlib `http.client.HTTPSConnection` GET/POST strictly against server-allowlisted
    cloud AI hosts: zero redirects, zero proxy env vars, post-connect global-IP verification
    BEFORE sending any header or prompt byte, wall-clock deadline, hard response byte cap,
    and zero raw exception or header-value leaks."""
    method_u = str(method or "").strip().upper()
    if method_u not in ("GET", "POST"):
        raise _AIProviderError("ai_bad_request", 400, "Unsupported cloud AI HTTP method.")
    host_norm = str(host or "").strip().lower()
    if host_norm not in _ALLOWED_AI_CLOUD_HOSTS:
        raise _AIProviderError("ai_ssrf_blocked", 502, "Blocked non-allowlisted cloud AI destination.")
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or not path.isascii()
        or any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in path)
    ):
        raise _AIProviderError("ai_bad_request", 400, "Invalid cloud AI request path.")

    total_timeout = max(1.0, float(timeout_sec))
    deadline = time.monotonic() + total_timeout
    conn: Optional[http.client.HTTPSConnection] = None
    try:
        safe_headers: Dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": f"PnL-Journal/{APP_VERSION}",
            "Connection": "close",
        }
        body_b: Optional[bytes] = None
        if method_u == "POST":
            body_b = payload_bytes if payload_bytes is not None else b""
            safe_headers["Content-Type"] = "application/json; charset=utf-8"
            safe_headers["Content-Length"] = str(len(body_b))
        for hk, hv in (headers or {}).items():
            hk_s = str(hk or "")
            hv_s = str(hv or "")
            if (
                not hk_s
                or not hk_s.isascii()
                or not hv_s.isascii()
                or any(ord(c) < 0x20 or ord(c) == 0x7F for c in hk_s)
                or any(ord(c) < 0x20 or ord(c) == 0x7F for c in hv_s)
            ):
                raise _AIProviderError("ai_bad_request", 400, "Invalid AI request header configuration.")
            safe_headers[hk_s] = hv_s

        conn = http.client.HTTPSConnection(
            host_norm,
            port=443,
            timeout=min(15.0, total_timeout),
            context=ssl.create_default_context(),
        )
        conn.connect()
        sock = conn.sock
        if sock is None:
            raise _AIProviderError("ai_network_error", 502, "Could not establish TLS connection to AI provider.")
        peer = sock.getpeername()
        peer_ip = str(peer[0]) if isinstance(peer, tuple) and peer else ""
        if not _is_public_global_ip(peer_ip):
            try:
                conn.close()
            except Exception:
                pass
            raise _AIProviderError("ai_ssrf_blocked", 502, "Blocked non-public network destination for cloud AI.")

        rem = deadline - time.monotonic()
        if rem <= 0.0:
            raise _AIProviderError("ai_timeout", 504, "Cloud AI request timed out during connection.")
        sock.settimeout(max(0.5, rem))
        if method_u == "POST":
            conn.request("POST", path, body=body_b, headers=safe_headers)
        else:
            conn.request("GET", path, headers=safe_headers)
        resp = conn.getresponse()
        status = int(resp.status)
        if 300 <= status < 400:
            raise _AIProviderError(
                "ai_redirect_blocked",
                502,
                "Blocked unexpected HTTP redirect from cloud AI provider.",
                upstream_status=status,
            )
        body = _read_http_response_bounded(
            conn,
            resp,
            deadline=deadline,
            max_bytes=max(1, int(max_bytes)),
            provider_label="cloud AI provider",
        )
        return status, body
    except _AIProviderError:
        raise
    except (socket.timeout, TimeoutError):
        if timeout_context == "models":
            t_msg = (
                f"Model list request timed out after {int(round(total_timeout))}s — "
                "check your internet connection and try again."
            )
        else:
            t_msg = (
                f"Cloud AI request timed out after {int(round(total_timeout))}s — "
                "check your connection or try a faster model."
            )
        raise _AIProviderError("ai_timeout", 504, t_msg)
    except ssl.SSLError:
        raise _AIProviderError(
            "ai_network_error",
            502,
            "TLS certificate verification failed when contacting cloud AI provider.",
        )
    except (OSError, http.client.HTTPException):
        raise _AIProviderError(
            "ai_network_error",
            502,
            "Could not reach cloud AI provider over HTTPS — check your internet connection.",
        )
    except Exception:
        raise _AIProviderError(
            "ai_transport_error",
            502,
            "Cloud AI request failed before receiving a valid response.",
        )
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def default_ai_cloud_https_post(
    host: str,
    path: str,
    headers: Dict[str, str],
    payload_bytes: bytes,
    timeout_sec: float = AI_CLOUD_TIMEOUT_SEC,
) -> Tuple[int, bytes]:
    """Direct stdlib HTTPS POST against server-allowlisted cloud AI hosts."""
    return _ai_cloud_https_request(
        "POST",
        host,
        path,
        headers,
        payload_bytes,
        timeout_sec=timeout_sec,
        max_bytes=MAX_AI_HTTP_RESPONSE_BYTES,
        timeout_context="generation",
    )


def default_ai_cloud_https_get(
    host: str,
    path: str,
    headers: Dict[str, str],
    timeout_sec: float = AI_CLOUD_MODELS_TIMEOUT_SEC,
    max_bytes: int = MAX_AI_CLOUD_MODELS_RESPONSE_BYTES,
) -> Tuple[int, bytes]:
    """Direct stdlib HTTPS GET against server-allowlisted cloud AI hosts (explicit-click model list)."""
    return _ai_cloud_https_request(
        "GET",
        host,
        path,
        headers,
        None,
        timeout_sec=timeout_sec,
        max_bytes=max_bytes,
        timeout_context="models",
    )


def default_ai_local_http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    payload_bytes: Optional[bytes],
    timeout_sec: float,
    max_bytes: int,
    forbidden_port: int = 0,
) -> Tuple[int, bytes]:
    """Direct stdlib `http.client.HTTPConnection` strictly to literal `127.0.0.1:<port>` with
    self-port loop guard, zero proxies, zero redirects, post-connect loopback verification,
    wall-clock deadline, and hard byte cap."""
    host_norm = str(host or "").strip()
    port_i = int(port)
    method_u = str(method or "GET").upper()
    if host_norm != "127.0.0.1" or port_i < 1 or port_i > 65535 or method_u not in ("GET", "POST"):
        raise _AIProviderError("ai_ssrf_blocked", 400, "Local AI requests are strictly restricted to 127.0.0.1.")
    if forbidden_port and port_i == int(forbidden_port):
        raise _AIProviderError(
            "ai_ssrf_blocked",
            400,
            "Local AI base URL cannot point to PnL Journal's own server port.",
        )
    if not isinstance(path, str) or not path.startswith("/") or any(c.isspace() or ord(c) < 0x20 for c in path):
        raise _AIProviderError("ai_bad_request", 400, "Invalid local AI request path.")

    total_timeout = max(1.0, float(timeout_sec))
    deadline = time.monotonic() + total_timeout
    conn = http.client.HTTPConnection(
        host_norm,
        port=port_i,
        timeout=min(5.0, total_timeout),
    )
    try:
        conn.connect()
        sock = conn.sock
        if sock is None:
            raise _AIProviderError(
                "ai_local_offline",
                502,
                f"Could not connect to local AI server at http://127.0.0.1:{port_i} — make sure it is running locally.",
            )
        peer = sock.getpeername()
        peer_ip = str(peer[0]) if isinstance(peer, tuple) and peer else ""
        if not _is_loopback_ip(peer_ip):
            try:
                conn.close()
            except Exception:
                pass
            raise _AIProviderError("ai_ssrf_blocked", 502, "Blocked non-loopback peer IP on local AI request.")

        rem = deadline - time.monotonic()
        if rem <= 0.0:
            raise _AIProviderError("ai_timeout", 504, "Local AI request timed out during connection.")
        sock.settimeout(max(0.5, rem))

        hdrs: Dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": f"PnL-Journal/{APP_VERSION}",
            "Connection": "close",
        }
        if method_u == "POST":
            body_b = payload_bytes or b"{}"
            hdrs["Content-Type"] = "application/json; charset=utf-8"
            hdrs["Content-Length"] = str(len(body_b))
            conn.request("POST", path, body=body_b, headers=hdrs)
        else:
            conn.request("GET", path, headers=hdrs)

        resp = conn.getresponse()
        status = int(resp.status)
        if 300 <= status < 400:
            raise _AIProviderError(
                "ai_redirect_blocked",
                502,
                "Blocked unexpected HTTP redirect from local AI server.",
                upstream_status=status,
            )
        body = _read_http_response_bounded(
            conn,
            resp,
            deadline=deadline,
            max_bytes=max(1024, int(max_bytes)),
            provider_label="local AI server",
        )
        return status, body
    except _AIProviderError:
        raise
    except (socket.timeout, TimeoutError):
        raise _AIProviderError(
            "ai_timeout",
            504,
            f"Local AI request timed out after {int(round(total_timeout))}s — model may still be loading or context is large.",
        )
    except (ConnectionRefusedError, OSError):
        raise _AIProviderError(
            "ai_local_offline",
            502,
            f"Could not connect to local AI server at http://127.0.0.1:{port_i} — make sure Ollama or LM Studio is running.",
        )
    except http.client.HTTPException:
        raise _AIProviderError(
            "ai_transport_error",
            502,
            f"Local AI server at http://127.0.0.1:{port_i} returned an invalid HTTP response.",
        )
    except Exception:
        raise _AIProviderError(
            "ai_transport_error",
            502,
            "Local AI request failed before receiving a valid response.",
        )
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _classify_ai_upstream_error(provider: str, status: int, body_bytes: bytes, model: str) -> _AIProviderError:
    """Maps upstream provider HTTP error codes + closed machine fields into clean, privacy-safe
    user guidance without ever echoing raw upstream error bodies or secrets."""
    lbl = _AI_PROVIDER_DISPLAY_LABELS.get(provider, provider)
    err_obj: Dict[str, Any] = {}
    err_type = ""
    err_code = ""
    err_status = ""
    err_msg_low = ""
    err_reasons: set[str] = set()

    try:
        parsed = json.loads((body_bytes or b"")[:65_536].decode("utf-8", errors="replace"))
        if isinstance(parsed, dict):
            raw_e = parsed.get("error")
            if isinstance(raw_e, dict):
                err_obj = raw_e
                err_type = str(raw_e.get("type") or "").strip().lower()
                err_code = str(raw_e.get("code") or "").strip().lower()
                err_status = str(raw_e.get("status") or "").strip().upper()
                err_msg_low = str(raw_e.get("message") or "").strip().lower()
                details = raw_e.get("details")
                if isinstance(details, list):
                    for d_item in details:
                        if isinstance(d_item, dict) and d_item.get("reason"):
                            err_reasons.add(str(d_item["reason"]).strip().upper())
            elif isinstance(raw_e, str):
                err_msg_low = raw_e.strip().lower()
    except Exception:
        pass

    safe_mod = _strip_control_and_bidi(model or "").strip()[:80]

    if provider == "gemini":
        if status in (401, 403) or (status == 400 and ("API_KEY_INVALID" in err_reasons or "api key not valid" in err_msg_low)):
            return _AIProviderError(
                "ai_auth_failed",
                502,
                "Gemini rejected your API key — check or re-enter your Gemini key in Settings > AI Review.",
                upstream_status=status,
            )
        if status == 404 or err_status == "NOT_FOUND":
            return _AIProviderError(
                "ai_model_not_found",
                502,
                f"Gemini model '{safe_mod}' was not found — verify the model ID in Settings > AI Review.",
                upstream_status=status,
            )
        if status == 429 or err_status == "RESOURCE_EXHAUSTED":
            return _AIProviderError(
                "ai_rate_limited",
                502,
                "Gemini rate limit or quota reached — check your API billing/quota or wait a moment and try again.",
                upstream_status=status,
            )
        if status == 503 or err_status == "UNAVAILABLE":
            return _AIProviderError(
                "ai_provider_overloaded",
                502,
                "Gemini is temporarily overloaded — please try again in a moment.",
                upstream_status=status,
            )
        if status in (400, 422):
            return _AIProviderError(
                "ai_bad_request",
                502,
                "Gemini rejected the request — verify the selected model name in Settings > AI Review.",
                upstream_status=status,
            )
        return _AIProviderError(
            "ai_provider_unavailable",
            502,
            f"Gemini is temporarily unavailable (HTTP {status}) — please try again in a moment.",
            upstream_status=status,
        )

    if provider == "anthropic":
        if status in (401, 403) or err_type in ("authentication_error", "permission_error"):
            return _AIProviderError(
                "ai_auth_failed",
                502,
                "Anthropic rejected your API key — check or re-enter your Claude API key in Settings > AI Review.",
                upstream_status=status,
            )
        if status == 400 and err_type == "invalid_request_error" and (
            "credit" in err_msg_low or "billing" in err_msg_low or "balance" in err_msg_low
        ):
            return _AIProviderError(
                "ai_quota_billing",
                502,
                "Anthropic reported insufficient API credit balance — check your Anthropic billing settings.",
                upstream_status=status,
            )
        if status == 404 or err_type == "not_found_error":
            return _AIProviderError(
                "ai_model_not_found",
                502,
                f"Anthropic model '{safe_mod}' was not found — verify the model ID in Settings > AI Review.",
                upstream_status=status,
            )
        if status == 429 or err_type == "rate_limit_error":
            return _AIProviderError(
                "ai_rate_limited",
                502,
                "Anthropic rate limit reached — wait a moment and try again.",
                upstream_status=status,
            )
        if status == 529 or err_type == "overloaded_error":
            return _AIProviderError(
                "ai_provider_overloaded",
                502,
                "Anthropic is temporarily overloaded — please try again in a moment.",
                upstream_status=status,
            )
        if status in (400, 422):
            return _AIProviderError(
                "ai_bad_request",
                502,
                "Anthropic rejected the request — verify the selected Claude model ID in Settings > AI Review.",
                upstream_status=status,
            )
        return _AIProviderError(
            "ai_provider_unavailable",
            502,
            f"Anthropic is temporarily unavailable (HTTP {status}) — please try again in a moment.",
            upstream_status=status,
        )

    if provider == "openai":
        if status in (401, 403) or err_code in ("invalid_api_key", "account_deactivated"):
            return _AIProviderError(
                "ai_auth_failed",
                502,
                "OpenAI rejected your API key — check or re-enter your OpenAI key in Settings > AI Review.",
                upstream_status=status,
            )
        if status == 429:
            if err_code == "insufficient_quota" or err_type == "insufficient_quota":
                return _AIProviderError(
                    "ai_quota_billing",
                    502,
                    "OpenAI reported insufficient API quota/billing — check your OpenAI billing settings.",
                    upstream_status=status,
                )
            return _AIProviderError(
                "ai_rate_limited",
                502,
                "OpenAI rate limit reached — wait a moment and try again.",
                upstream_status=status,
            )
        if status in (400, 404) and (
            "v1/responses" in err_msg_low
            or "not a chat model" in err_msg_low
            or "only supported in v1/responses" in err_msg_low
        ):
            return _AIProviderError(
                "ai_model_wrong_endpoint",
                502,
                f"OpenAI model '{safe_mod}' is not supported on the Chat Completions endpoint — choose a standard chat model in Settings > AI Review.",
                upstream_status=status,
            )
        if status == 404 or err_code == "model_not_found":
            return _AIProviderError(
                "ai_model_not_found",
                502,
                f"OpenAI model '{safe_mod}' was not found or is not available on your account — verify the model ID in Settings > AI Review.",
                upstream_status=status,
            )
        if status == 503:
            return _AIProviderError(
                "ai_provider_overloaded",
                502,
                "OpenAI is temporarily overloaded — please try again in a moment.",
                upstream_status=status,
            )
        if status in (400, 422):
            return _AIProviderError(
                "ai_bad_request",
                502,
                "OpenAI rejected the request — verify the selected model ID in Settings > AI Review.",
                upstream_status=status,
            )
        return _AIProviderError(
            "ai_provider_unavailable",
            502,
            f"OpenAI is temporarily unavailable (HTTP {status}) — please try again in a moment.",
            upstream_status=status,
        )

    if provider == "ollama":
        if status == 404:
            if "not found" in err_msg_low and safe_mod:
                return _AIProviderError(
                    "ai_model_not_found",
                    502,
                    f"Ollama model '{safe_mod}' is not installed locally — run `ollama pull {safe_mod}` or pick an installed model in Settings > AI Review.",
                    upstream_status=status,
                )
            return _AIProviderError(
                "ai_model_not_found",
                502,
                f"Ollama returned HTTP 404 for '{safe_mod}' — verify Ollama is running on this port (if using LM Studio, select Local — LM Studio instead).",
                upstream_status=status,
            )
        if status in (400, 422):
            return _AIProviderError(
                "ai_bad_request",
                502,
                "Ollama rejected the request — check the selected model name in Settings > AI Review.",
                upstream_status=status,
            )
        return _AIProviderError(
            "ai_provider_unavailable",
            502,
            f"Local Ollama returned HTTP {status} — check that the model loaded cleanly.",
            upstream_status=status,
        )

    # LM Studio / OpenAI-compatible local
    if status == 404:
        return _AIProviderError(
            "ai_model_not_found",
            502,
            f"LM Studio returned HTTP 404 for '{safe_mod}' — ensure the local server is started and the model is loaded.",
            upstream_status=status,
        )
    if status in (400, 422):
        return _AIProviderError(
            "ai_bad_request",
            502,
            "Local LM Studio rejected the request — verify a model is loaded and its context window fits this prompt.",
            upstream_status=status,
        )
    return _AIProviderError(
        "ai_provider_unavailable",
        502,
        f"{lbl} returned HTTP {status} — check your local model server.",
        upstream_status=status,
    )


def _extract_ai_provider_reply(
    provider: str,
    body_bytes: bytes,
    configured_model: str,
    approx_tokens: int,
    ollama_num_ctx: Optional[int] = None,
) -> Dict[str, Any]:
    """Parses a 200 OK provider JSON body into `{"review_md", "model", "meta"}` with strict
    schema guards, reasoning-part filtering, truncation/refusal detection, and integer-only meta."""
    lbl = _AI_PROVIDER_DISPLAY_LABELS.get(provider, provider)
    try:
        data = json.loads((body_bytes or b"").decode("utf-8"))
    except Exception:
        raise _AIProviderError("ai_parse_error", 502, f"Received malformed JSON from {lbl}.")
    if not isinstance(data, dict):
        raise _AIProviderError("ai_parse_error", 502, f"Received unexpected JSON payload from {lbl}.")

    text_out = ""
    resolved_model = configured_model
    meta: Dict[str, Any] = {}
    truncated = False

    if provider == "gemini":
        pf = data.get("promptFeedback") if isinstance(data.get("promptFeedback"), dict) else {}
        block_reason = str(pf.get("blockReason") or "").strip().upper()
        candidates = data.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            if block_reason:
                raise _AIProviderError(
                    "ai_refused",
                    502,
                    "Gemini blocked or refused this request under safety filters — try adjusting notes or switching models.",
                )
            raise _AIProviderError(
                "ai_empty_response",
                502,
                "Gemini returned an empty response — please try again or switch models.",
            )
        cand0 = candidates[0] if isinstance(candidates[0], dict) else {}
        fin_reason = str(cand0.get("finishReason") or "").strip().upper()
        content = cand0.get("content") if isinstance(cand0.get("content"), dict) else {}
        parts = content.get("parts") if isinstance(content.get("parts"), list) else []
        pieces: List[str] = []
        for p in parts:
            if isinstance(p, dict) and isinstance(p.get("text"), str) and p.get("thought") is not True:
                pieces.append(p["text"])
        text_out = "".join(pieces)
        if fin_reason == "MAX_TOKENS":
            truncated = True
        if not text_out.strip():
            if truncated:
                raise _AIProviderError(
                    "ai_empty_truncated",
                    502,
                    "Gemini hit its output/thinking token ceiling before writing the review — try again or use a faster model.",
                )
            if fin_reason in ("SAFETY", "RECITATION", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII") or block_reason:
                raise _AIProviderError(
                    "ai_refused",
                    502,
                    "Gemini refused or safety-filtered this response — try adjusting notes or switching models.",
                )
            raise _AIProviderError("ai_empty_response", 502, "Gemini returned an empty response.")
        um = data.get("usageMetadata") if isinstance(data.get("usageMetadata"), dict) else {}
        in_tok = _safe_int_opt(um.get("promptTokenCount"))
        out_tok = _safe_int_opt(um.get("candidatesTokenCount"))
        tot_tok = _safe_int_opt(um.get("totalTokenCount"))
        if in_tok is not None:
            meta["input_tokens"] = in_tok
        if out_tok is not None:
            meta["output_tokens"] = out_tok
        if tot_tok is not None:
            meta["total_tokens"] = tot_tok
        if isinstance(data.get("modelVersion"), str) and data["modelVersion"].strip():
            resolved_model = data["modelVersion"].strip()

    elif provider == "anthropic":
        stop_reason = str(data.get("stop_reason") or "").strip().lower()
        blocks = data.get("content") if isinstance(data.get("content"), list) else []
        pieces = []
        for blk in blocks:
            if isinstance(blk, dict) and blk.get("type") == "text" and isinstance(blk.get("text"), str):
                pieces.append(blk["text"])
        text_out = "".join(pieces)
        if stop_reason == "max_tokens":
            truncated = True
        if not text_out.strip():
            if stop_reason == "refusal":
                raise _AIProviderError(
                    "ai_refused",
                    502,
                    "Claude declined to generate a response for this request.",
                )
            if truncated:
                raise _AIProviderError(
                    "ai_empty_truncated",
                    502,
                    "Claude reached max_tokens before producing output — try again or shorten the date range.",
                )
            raise _AIProviderError("ai_empty_response", 502, "Claude returned an empty response.")
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        in_tok = _safe_int_opt(usage.get("input_tokens"))
        out_tok = _safe_int_opt(usage.get("output_tokens"))
        if in_tok is not None:
            meta["input_tokens"] = in_tok
        if out_tok is not None:
            meta["output_tokens"] = out_tok
        if in_tok is not None and out_tok is not None:
            meta["total_tokens"] = in_tok + out_tok
        if isinstance(data.get("model"), str) and data["model"].strip():
            resolved_model = data["model"].strip()

    elif provider == "openai":
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise _AIProviderError("ai_empty_response", 502, "OpenAI returned an empty response.")
        ch0 = choices[0]
        msg = ch0.get("message") if isinstance(ch0.get("message"), dict) else {}
        fin_reason = str(ch0.get("finish_reason") or "").strip().lower()
        raw_content = msg.get("content")
        text_out = raw_content if isinstance(raw_content, str) else ""
        refusal_s = msg.get("refusal") if isinstance(msg.get("refusal"), str) else ""
        if fin_reason == "length":
            truncated = True
        if not text_out.strip():
            if refusal_s.strip() or fin_reason == "content_filter":
                raise _AIProviderError(
                    "ai_refused",
                    502,
                    "OpenAI refused or content-filtered this response.",
                )
            if truncated:
                raise _AIProviderError(
                    "ai_empty_truncated",
                    502,
                    "OpenAI reached its output/reasoning limit before producing text — try again or use a different model.",
                )
            raise _AIProviderError("ai_empty_response", 502, "OpenAI returned an empty response.")
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        in_tok = _safe_int_opt(usage.get("prompt_tokens"))
        out_tok = _safe_int_opt(usage.get("completion_tokens"))
        tot_tok = _safe_int_opt(usage.get("total_tokens"))
        if in_tok is not None:
            meta["input_tokens"] = in_tok
        if out_tok is not None:
            meta["output_tokens"] = out_tok
        if tot_tok is not None:
            meta["total_tokens"] = tot_tok
        if isinstance(data.get("model"), str) and data["model"].strip():
            resolved_model = data["model"].strip()

    elif provider == "ollama":
        msg = data.get("message") if isinstance(data.get("message"), dict) else {}
        raw_content = msg.get("content") if isinstance(msg.get("content"), str) else ""
        text_out = _strip_local_think_prefix(raw_content)
        done_reason = str(data.get("done_reason") or "").strip().lower()
        if done_reason == "length":
            truncated = True
        if truncated and text_out.lstrip().lower().startswith("<think>") and "</think>" not in text_out.lower():
            raise _AIProviderError(
                "ai_empty_truncated",
                502,
                "Ollama hit its token limit mid-reasoning before writing a final coaching review — try a larger context or faster model.",
            )
        if not text_out.strip():
            if truncated:
                raise _AIProviderError(
                    "ai_empty_truncated",
                    502,
                    "Ollama hit its token limit before writing a final answer — try a larger context or different model.",
                )
            raise _AIProviderError("ai_empty_response", 502, "Local Ollama returned an empty response.")
        p_eval = _safe_int_opt(data.get("prompt_eval_count"))
        e_cnt = _safe_int_opt(data.get("eval_count"))
        if p_eval is not None:
            meta["input_tokens"] = p_eval
            if approx_tokens >= 2000 and p_eval > 0 and p_eval < int(approx_tokens * 0.55):
                meta["context_warning"] = True
        if e_cnt is not None:
            meta["output_tokens"] = e_cnt
        if p_eval is not None and e_cnt is not None:
            meta["total_tokens"] = p_eval + e_cnt
        if ollama_num_ctx is not None:
            meta["num_ctx"] = int(ollama_num_ctx)
        if isinstance(data.get("model"), str) and data["model"].strip():
            resolved_model = data["model"].strip()

    elif provider == "lmstudio":
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise _AIProviderError("ai_empty_response", 502, "Local LM Studio returned an empty response.")
        ch0 = choices[0]
        msg = ch0.get("message") if isinstance(ch0.get("message"), dict) else {}
        fin_reason = str(ch0.get("finish_reason") or "").strip().lower()
        raw_content = msg.get("content") if isinstance(msg.get("content"), str) else ""
        text_out = _strip_local_think_prefix(raw_content)
        if fin_reason == "length":
            truncated = True
        if truncated and text_out.lstrip().lower().startswith("<think>") and "</think>" not in text_out.lower():
            raise _AIProviderError(
                "ai_empty_truncated",
                502,
                "LM Studio hit its token limit mid-reasoning before writing a final coaching review — increase context length in LM Studio.",
            )
        if not text_out.strip():
            if truncated:
                raise _AIProviderError(
                    "ai_empty_truncated",
                    502,
                    "LM Studio hit its token limit before writing a final answer — increase context length in LM Studio.",
                )
            raise _AIProviderError("ai_empty_response", 502, "Local LM Studio returned an empty response.")
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        in_tok = _safe_int_opt(usage.get("prompt_tokens"))
        out_tok = _safe_int_opt(usage.get("completion_tokens"))
        tot_tok = _safe_int_opt(usage.get("total_tokens"))
        if in_tok is not None:
            meta["input_tokens"] = in_tok
        if out_tok is not None:
            meta["output_tokens"] = out_tok
        if tot_tok is not None:
            meta["total_tokens"] = tot_tok
        if isinstance(data.get("model"), str) and data["model"].strip():
            resolved_model = data["model"].strip()
    else:
        raise _AIProviderError("ai_provider_not_configured", 400, "Unsupported AI provider.")

    clean_md = _strip_control_and_bidi(text_out.replace("\r\n", "\n").replace("\r", "\n"), allow_newlines=True).strip()
    if not clean_md:
        raise _AIProviderError("ai_empty_response", 502, f"{lbl} returned an empty coaching review.")
    if len(clean_md) > MAX_AI_REVIEW_CHARS:
        suffix = "\n\n*(Response truncated to 100,000-character storage limit.)*"
        clean_md = clean_md[: MAX_AI_REVIEW_CHARS - len(suffix)].rstrip() + suffix
        truncated = True
    if truncated:
        meta["truncated"] = True

    clean_model = _strip_control_and_bidi(str(resolved_model or configured_model or "")).strip()[:120]
    return {
        "review_md": clean_md,
        "model": clean_model,
        "meta": meta,
    }


_GEMINI_MODEL_VER_RE = re.compile(r"^(?:gemini|gemma|learnlm)-(\d{1,2})(?:\.(\d{1,2}))?(?=-|$)")
_GEMINI_EXCLUDED_TOKENS = frozenset(
    {"tts", "image", "imagen", "audio", "live", "embedding", "veo", "lyria", "aqa", "robotics", "banana"}
)
_GEMINI_EXCLUDED_SLUGS = ("nano-banana", "computer-use", "deep-research", "native-audio")
_OPENAI_EXCLUDED_TOKENS = frozenset(
    {
        "whisper",
        "tts",
        "embedding",
        "moderation",
        "sora",
        "babbage",
        "davinci",
        "curie",
        "ada",
        "cushman",
        "transcribe",
        "realtime",
        "audio",
        "image",
        "instruct",
        "diarize",
        "codex",
        "search",
        "pro",
    }
)
_OPENAI_EXCLUDED_SLUGS = ("dall-e", "computer-use", "deep-research")


def _classify_ai_models_list_error(provider: str, status: int, body_bytes: bytes) -> _AIProviderError:
    """Dedicated closed-field error classifier for local and cloud model-list endpoints.
    Never echoes raw upstream error bodies or API keys, and distinguishes restricted-key
    403 responses (cannot list models, but may still run inference) from 401 auth errors."""
    lbl = _AI_PROVIDER_DISPLAY_LABELS.get(provider, provider)
    err_type = ""
    err_code = ""
    err_status = ""
    err_msg_low = ""
    err_reasons: set[str] = set()

    try:
        parsed = json.loads((body_bytes or b"")[:65_536].decode("utf-8", errors="replace"))
        if isinstance(parsed, dict):
            raw_e = parsed.get("error")
            if isinstance(raw_e, dict):
                err_type = str(raw_e.get("type") or "").strip().lower()
                err_code = str(raw_e.get("code") or "").strip().lower()
                err_status = str(raw_e.get("status") or "").strip().upper()
                err_msg_low = str(raw_e.get("message") or "").strip().lower()
                details = raw_e.get("details")
                if isinstance(details, list):
                    for d_item in details:
                        if isinstance(d_item, dict) and d_item.get("reason"):
                            err_reasons.add(str(d_item["reason"]).strip().upper())
            elif isinstance(raw_e, str):
                err_msg_low = raw_e.strip().lower()
    except Exception:
        pass

    if provider == "gemini":
        if (
            status == 401
            or (status in (400, 403) and ("API_KEY_INVALID" in err_reasons or "api key not valid" in err_msg_low))
        ):
            return _AIProviderError(
                "ai_auth_failed",
                502,
                "Gemini rejected your API key — check or re-enter your Gemini key in Settings > AI Review.",
                upstream_status=status,
            )
        if status == 403:
            return _AIProviderError(
                "ai_models_list_forbidden",
                502,
                "Gemini key cannot list models (restricted key or permissions). You can still type a model ID manually.",
                upstream_status=status,
            )
        if status == 429 or err_status == "RESOURCE_EXHAUSTED":
            return _AIProviderError(
                "ai_rate_limited",
                502,
                "Gemini rate limit or quota reached while listing models — wait a moment and try again.",
                upstream_status=status,
            )
        if status == 503 or err_status == "UNAVAILABLE":
            return _AIProviderError(
                "ai_provider_overloaded",
                502,
                "Gemini is temporarily overloaded — please try again in a moment.",
                upstream_status=status,
            )
        if status >= 500:
            return _AIProviderError(
                "ai_provider_unavailable",
                502,
                f"Gemini is temporarily unavailable (HTTP {status}) — please try again in a moment.",
                upstream_status=status,
            )
        return _AIProviderError(
            "ai_models_list_failed",
            502,
            f"Could not fetch models from Gemini (HTTP {status}) — you can still type a model ID manually.",
            upstream_status=status,
        )

    if provider == "anthropic":
        if status == 401 or err_type == "authentication_error":
            return _AIProviderError(
                "ai_auth_failed",
                502,
                "Anthropic rejected your API key — check or re-enter your Claude API key in Settings > AI Review.",
                upstream_status=status,
            )
        if status == 403 or err_type == "permission_error":
            return _AIProviderError(
                "ai_models_list_forbidden",
                502,
                "Anthropic key cannot list models (restricted key or permissions). You can still type a model ID manually.",
                upstream_status=status,
            )
        if status == 429 or err_type == "rate_limit_error":
            return _AIProviderError(
                "ai_rate_limited",
                502,
                "Anthropic rate limit reached while listing models — wait a moment and try again.",
                upstream_status=status,
            )
        if status == 529 or err_type == "overloaded_error":
            return _AIProviderError(
                "ai_provider_overloaded",
                502,
                "Anthropic is temporarily overloaded — please try again in a moment.",
                upstream_status=status,
            )
        if status >= 500:
            return _AIProviderError(
                "ai_provider_unavailable",
                502,
                f"Anthropic is temporarily unavailable (HTTP {status}) — please try again in a moment.",
                upstream_status=status,
            )
        return _AIProviderError(
            "ai_models_list_failed",
            502,
            f"Could not fetch models from Anthropic (HTTP {status}) — you can still type a model ID manually.",
            upstream_status=status,
        )

    if provider == "openai":
        if (
            status in (401, 403)
            and err_code not in ("invalid_api_key", "account_deactivated")
            and (
                err_type == "insufficient_permissions"
                or "missing scopes" in err_msg_low
                or "insufficient permissions" in err_msg_low
            )
        ):
            return _AIProviderError(
                "ai_models_list_forbidden",
                502,
                "OpenAI key cannot list models (restricted key missing Models read permission). You can still type a model ID manually.",
                upstream_status=status,
            )
        if status == 401 or err_code in ("invalid_api_key", "account_deactivated"):
            return _AIProviderError(
                "ai_auth_failed",
                502,
                "OpenAI rejected your API key — check or re-enter your OpenAI key in Settings > AI Review.",
                upstream_status=status,
            )
        if status == 403:
            return _AIProviderError(
                "ai_models_list_forbidden",
                502,
                "OpenAI key cannot list models (restricted key missing Models read permission). You can still type a model ID manually.",
                upstream_status=status,
            )
        if status == 429:
            return _AIProviderError(
                "ai_rate_limited",
                502,
                "OpenAI rate limit reached while listing models — wait a moment and try again.",
                upstream_status=status,
            )
        if status == 503:
            return _AIProviderError(
                "ai_provider_overloaded",
                502,
                "OpenAI is temporarily overloaded — please try again in a moment.",
                upstream_status=status,
            )
        if status >= 500:
            return _AIProviderError(
                "ai_provider_unavailable",
                502,
                f"OpenAI is temporarily unavailable (HTTP {status}) — please try again in a moment.",
                upstream_status=status,
            )
        return _AIProviderError(
            "ai_models_list_failed",
            502,
            f"Could not fetch models from OpenAI (HTTP {status}) — you can still type a model ID manually.",
            upstream_status=status,
        )

    if provider == "ollama":
        if status == 404:
            return _AIProviderError(
                "ai_models_list_failed",
                502,
                "Ollama model-list endpoint (/api/tags) returned HTTP 404 — verify Ollama is running on this port (if using LM Studio, select Local — LM Studio instead).",
                upstream_status=status,
            )
        return _AIProviderError(
            "ai_models_list_failed",
            502,
            f"Local Ollama returned HTTP {status} while listing models — check that Ollama is running.",
            upstream_status=status,
        )

    # LM Studio / OpenAI-compatible local
    if status == 404:
        return _AIProviderError(
            "ai_models_list_failed",
            502,
            "LM Studio model-list endpoint (/v1/models) returned HTTP 404 — ensure the local server is started in LM Studio.",
            upstream_status=status,
        )
    return _AIProviderError(
        "ai_models_list_failed",
        502,
        f"{lbl} returned HTTP {status} while listing local models — check your local model server.",
        upstream_status=status,
    )


def _gemini_model_sort_key(model_id: str) -> Tuple[int, int, int, int, int, str]:
    low = model_id.lower()
    tokens = set(t for t in re.split(r"[-._]+", low) if t)
    if low.startswith("gemini-"):
        family_rank = 0
    elif low.startswith("learnlm-"):
        family_rank = 1
    elif low.startswith("gemma-"):
        family_rank = 2
    else:
        family_rank = 3

    m_ver = _GEMINI_MODEL_VER_RE.match(low)
    if m_ver:
        ver_major = int(m_ver.group(1))
        ver_minor = int(m_ver.group(2) or 0)
        is_versionless_latest = 0
    else:
        ver_major = 0
        ver_minor = 0
        is_versionless_latest = 1 if "latest" in tokens else 0

    if "exp" in tokens or "experimental" in tokens:
        stability_rank = 2
    elif "preview" in tokens:
        stability_rank = 1
    else:
        stability_rank = 0

    return (family_rank, is_versionless_latest, -ver_major, -ver_minor, stability_rank, low)


def _parse_cloud_models_response(provider: str, body_bytes: bytes) -> Dict[str, Any]:
    """Total parser/filter/sorter for Gemini, Anthropic, and OpenAI model-list JSON bodies.
    Per-item invalid IDs are skipped silently; only structural/JSON errors raise
    `_AIProviderError("ai_parse_error", 502, ...)` (never raw `ValueError`)."""
    lbl = _AI_PROVIDER_DISPLAY_LABELS.get(provider, provider)
    try:
        data = json.loads((body_bytes or b"").decode("utf-8"))
    except Exception:
        raise _AIProviderError("ai_parse_error", 502, f"Received invalid JSON while listing models from {lbl}.")
    if not isinstance(data, dict):
        raise _AIProviderError("ai_parse_error", 502, f"Unexpected model-list format from {lbl}.")

    if provider == "gemini":
        items = data.get("models")
        if not isinstance(items, list):
            raise _AIProviderError("ai_parse_error", 502, "Unexpected response format from Gemini models endpoint.")
        seen_gem: Dict[str, str] = {}
        for it in items:
            if not isinstance(it, dict):
                continue
            methods = it.get("supportedGenerationMethods")
            if not isinstance(methods, list) or not any(
                isinstance(m, str) and m == "generateContent" for m in methods
            ):
                continue
            raw_name = it.get("name")
            if not isinstance(raw_name, str) or not raw_name.strip():
                continue
            try:
                clean_id = _normalize_and_validate_ai_model("gemini", raw_name, required=True)
            except ValueError:
                continue
            low = clean_id.lower()
            toks = set(t for t in re.split(r"[-._]+", low) if t)
            if (toks & _GEMINI_EXCLUDED_TOKENS) or any(slug in low for slug in _GEMINI_EXCLUDED_SLUGS):
                continue
            dn_raw = it.get("displayName")
            dn = _strip_control_and_bidi(dn_raw).strip()[:80] if isinstance(dn_raw, str) else ""
            if clean_id not in seen_gem or (not seen_gem[clean_id] and dn):
                seen_gem[clean_id] = dn
        sorted_ids = sorted(seen_gem.keys(), key=_gemini_model_sort_key)[:100]
        return {
            "models": [{"id": mid, "display_name": seen_gem[mid]} for mid in sorted_ids],
            "upstream_count": len(items),
            "truncated_catalog": bool(data.get("nextPageToken")) or (len(seen_gem) > 100),
        }

    if provider == "anthropic":
        items = data.get("data")
        if not isinstance(items, list):
            raise _AIProviderError("ai_parse_error", 502, "Unexpected response format from Anthropic models endpoint.")
        ordered_ant: List[Dict[str, str]] = []
        seen_ant: set[str] = set()
        local_truncated = False
        for it in items:
            if not isinstance(it, dict):
                continue
            lc = it.get("lifecycle")
            if isinstance(lc, str) and lc.strip().lower() == "retired":
                continue
            raw_id = it.get("id")
            if not isinstance(raw_id, str) or not raw_id.strip():
                continue
            try:
                clean_id = _normalize_and_validate_ai_model("anthropic", raw_id, required=True)
            except ValueError:
                continue
            if clean_id in seen_ant:
                continue
            seen_ant.add(clean_id)
            if len(ordered_ant) >= 100:
                local_truncated = True
                break
            dn_raw = it.get("display_name")
            dn = _strip_control_and_bidi(dn_raw).strip()[:80] if isinstance(dn_raw, str) else ""
            ordered_ant.append({"id": clean_id, "display_name": dn})
        return {
            "models": ordered_ant,
            "upstream_count": len(items),
            "truncated_catalog": bool(data.get("has_more")) or local_truncated,
        }

    if provider == "openai":
        items = data.get("data")
        if not isinstance(items, list):
            raise _AIProviderError("ai_parse_error", 502, "Unexpected response format from OpenAI models endpoint.")
        seen_oai: Dict[str, int] = {}
        for it in items:
            if not isinstance(it, dict):
                continue
            raw_id = it.get("id")
            if not isinstance(raw_id, str) or not raw_id.strip():
                continue
            try:
                clean_id = _normalize_and_validate_ai_model("openai", raw_id, required=True)
            except ValueError:
                continue
            is_ft = clean_id.startswith("ft:")
            if is_ft:
                parts = clean_id.split(":")
                check_str = parts[1].lower() if len(parts) > 1 else ""
            else:
                check_str = clean_id.lower()
            toks = set(t for t in re.split(r"[-._:]+", check_str) if t)
            if (toks & _OPENAI_EXCLUDED_TOKENS) or any(slug in check_str for slug in _OPENAI_EXCLUDED_SLUGS):
                continue
            c_raw = it.get("created")
            created_i = c_raw if type(c_raw) is int else 0
            if clean_id not in seen_oai or created_i > seen_oai[clean_id]:
                seen_oai[clean_id] = created_i
        sorted_oai = sorted(
            seen_oai.keys(),
            key=lambda mid: (1 if mid.startswith("ft:") else 0, -seen_oai[mid], mid.lower()),
        )[:100]
        return {
            "models": [{"id": mid, "display_name": ""} for mid in sorted_oai],
            "upstream_count": len(items),
            "truncated_catalog": len(seen_oai) > 100,
        }

    raise _AIProviderError("ai_bad_request", 400, "Unsupported cloud AI provider.")


def _parse_local_models_response(provider: str, body_bytes: bytes) -> List[str]:
    lbl = _AI_PROVIDER_DISPLAY_LABELS.get(provider, provider)
    try:
        data = json.loads((body_bytes or b"").decode("utf-8"))
    except Exception:
        raise _AIProviderError("ai_parse_error", 502, f"Received invalid JSON while listing models from {lbl}.")
    if not isinstance(data, dict):
        raise _AIProviderError("ai_parse_error", 502, f"Unexpected model-list format from {lbl}.")

    names: List[str] = []
    if provider == "ollama":
        items = data.get("models")
        if not isinstance(items, list):
            raise _AIProviderError(
                "ai_parse_error",
                502,
                "Unexpected response from Ollama /api/tags (if using LM Studio, select Local — LM Studio instead).",
            )
        for it in items:
            if isinstance(it, dict):
                nm = _strip_control_and_bidi(str(it.get("name") or it.get("model") or "")).strip()[:120]
                if nm and ".." not in nm and _AI_LOCAL_MODEL_RE.fullmatch(nm):
                    names.append(nm)
    else:
        items = data.get("data")
        if not isinstance(items, list):
            raise _AIProviderError(
                "ai_parse_error",
                502,
                "Unexpected response from LM Studio /v1/models.",
            )
        for it in items:
            if isinstance(it, dict):
                nm = _strip_control_and_bidi(str(it.get("id") or "")).strip()[:120]
                if nm and ".." not in nm and _AI_LOCAL_MODEL_RE.fullmatch(nm):
                    names.append(nm)

    return sorted(set(names))[:100]


def _is_public_global_ip(ip_str: str) -> bool:
    """Returns True ONLY for publicly routable global IPv4/IPv6 addresses (unwrapping IPv4-mapped
    IPv6 addresses and blocking loopback, RFC1918, link-local, multicast, reserved, and CGNAT)."""
    raw = str(ip_str or "").strip()
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False
    for net in _EXPLICIT_NON_GLOBAL_NETS:
        if addr in net:
            return False
    return True


def validate_bug_report_relay_url(raw_url: Any) -> Optional[Tuple[str, str, str]]:
    """Validates a config-file HTTPS bug-report relay URL.
    Returns `(normalized_url, host, path_and_query)` or `None` if empty; raises `ValueError` if unsafe."""
    s = str(raw_url or "").strip()
    if not s:
        return None
    if not s.isascii():
        raise ValueError("Bug report relay URL must be ASCII.")
    sp = urllib.parse.urlsplit(s)
    if sp.scheme.lower() != "https":
        raise ValueError("Bug report relay URL must use https://.")
    if sp.username is not None or sp.password is not None:
        raise ValueError("Credentials in bug report relay URL are forbidden.")
    if sp.port not in (None, 443):
        raise ValueError("Bug report relay URL must use standard HTTPS port 443.")
    host = (sp.hostname or "").strip().lower()
    if not host or host == "localhost" or host.endswith((".local", ".internal", ".localhost", ".lan", ".home")):
        raise ValueError("Local/internal hostnames are forbidden for bug report relay URL.")
    # If host is a literal IP, verify global routability immediately as well
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if not _is_public_global_ip(host):
            raise ValueError("Private/loopback IP literals are forbidden for bug report relay URL.")

    path_q = sp.path or "/"
    if sp.query:
        path_q = f"{path_q}?{sp.query}"
    norm_url = f"https://{host}{path_q}"
    return norm_url, host, path_q


def default_bug_report_https_post(relay_url: str, payload_bytes: bytes, timeout_sec: float = 10.0) -> int:
    """Direct `http.client.HTTPSConnection` sender with zero redirects, zero proxy handling,
    and post-connect `getpeername()` global-IP verification BEFORE sending any request bytes
    (eliminating DNS-rebinding SSRF). Never returns relay response bodies."""
    if len(payload_bytes) > 65_536:
        raise ValueError("Sanitized bug report exceeds 64 KB limit.")
    parsed = validate_bug_report_relay_url(relay_url)
    if parsed is None:
        raise ValueError("No bug report relay URL is configured.")
    _, host, path_q = parsed

    conn = http.client.HTTPSConnection(
        host,
        port=443,
        timeout=max(1.0, float(timeout_sec)),
        context=ssl.create_default_context(),
    )
    try:
        conn.connect()
        sock = conn.sock
        if sock is None:
            raise RuntimeError("TLS socket unavailable after connect.")
        peer = sock.getpeername()
        peer_ip = str(peer[0]) if isinstance(peer, tuple) and peer else ""
        if not _is_public_global_ip(peer_ip):
            try:
                conn.close()
            except Exception:
                pass
            raise PermissionError(f"Blocked non-public peer IP on bug report relay: {peer_ip or '<unknown>'}")

        conn.request(
            "POST",
            path_q,
            body=payload_bytes,
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "Content-Length": str(len(payload_bytes)),
                "User-Agent": f"PnL-Journal/{APP_VERSION}",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        status = int(resp.status)
        # Drain up to 4 KB and discard — never reflect relay body to the browser
        try:
            resp.read(4096)
        except Exception:
            pass
        return status
    finally:
        try:
            conn.close()
        except Exception:
            pass


class SanitizedBugBuffer:
    """Tier 2 — Strictly Allowlisted Deduplicated Error Signature Buffer (`~/pnl_journal_bug_buffer.json`).
    HARD CODE FENCE: Never opens or reads Tier-1 diagnostics (`pnl_journal_diagnostics.jsonl`),
    `pnl_journal.log`, or user trade/note records. Accepts primitive closed-enum tokens only."""

    def __init__(
        self,
        buffer_path: str = "",
        forbidden_paths: Any = (),
    ) -> None:
        self.buffer_path = str(buffer_path or "").strip()
        self._forbidden_paths = forbidden_paths
        self._lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._sending = False
        self._dirty = False
        self._last_flush_mono = 0.0
        self._entries: Dict[str, Dict[str, Any]] = {}
        self._last_daily_report_ts: float = 0.0
        self._last_daily_error_mono: float = 0.0
        self._last_sent_report: Optional[Dict[str, Any]] = None
        self._preview_slot: Optional[Dict[str, Any]] = None
        self._load_from_disk_if_present()

    def _load_from_disk_if_present(self) -> None:
        if not self.buffer_path or not os.path.isfile(self.buffer_path):
            return
        try:
            doc = _read_json_one_shot(self.buffer_path)
        except Exception:
            return
        if not isinstance(doc, dict):
            return
        # Purge stale signatures from older APP_VERSION so old errors aren't misattributed after upgrade
        if str(doc.get("app_version") or "") != APP_VERSION:
            self._dirty = True
            return

        try:
            self._last_daily_report_ts = max(0.0, float(doc.get("last_daily_report_ts") or 0.0))
        except (TypeError, ValueError):
            self._last_daily_report_ts = 0.0
        if isinstance(doc.get("last_sent_report"), dict):
            self._last_sent_report = doc["last_sent_report"]

        raw_entries = doc.get("entries")
        if not isinstance(raw_entries, list):
            return
        for item in raw_entries[:MAX_BUG_BUFFER_SIGNATURES]:
            if not isinstance(item, dict):
                continue
            cat = str(item.get("category") or "")
            code = str(item.get("code") or "")
            loc = str(item.get("location") or "")
            route = str(item.get("route") or "internal")
            first_d = str(item.get("first_seen_date") or "")
            last_d = str(item.get("last_seen_date") or "")
            if cat not in ALLOWED_BUG_CATEGORIES or route not in ALLOWED_BUG_ROUTES:
                continue
            if not _SAFE_BUG_TOKEN_RE.fullmatch(code) or not _SAFE_BUG_TOKEN_RE.fullmatch(loc):
                continue
            if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", first_d) or not re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}", last_d
            ):
                continue
            sig_id = self._compute_sig_id(cat, code, loc, route)
            try:
                tot_c = max(1, int(item.get("total_count") or 1))
                uns_c = max(0, int(item.get("unsent_count") or 0))
            except (TypeError, ValueError):
                continue
            self._entries[sig_id] = {
                "sig_id": sig_id,
                "category": cat,
                "code": code,
                "location": loc,
                "route": route,
                "total_count": tot_c,
                "unsent_count": uns_c,
                "first_seen_date": first_d,
                "last_seen_date": last_d,
            }

    @staticmethod
    def _compute_sig_id(category: str, code: str, location: str, route: str) -> str:
        raw = f"{APP_VERSION}|{category}|{code}|{location}|{route}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:12]

    def record_bug_signature(
        self,
        category: str,
        code: str,
        location: str,
        route: str = "internal",
        flush_now: bool = False,
    ) -> bool:
        """Single primitive-only choke point for Tier-2 error signatures.
        Drops any input outside closed sets / strict `[A-Za-z0-9_.:<>-]{1,64}` token syntax."""
        if not isinstance(category, str) or not isinstance(code, str) or not isinstance(location, str):
            return False
        if category not in ALLOWED_BUG_CATEGORIES:
            return False
        norm_route = _normalize_api_route_for_bug_signature(route)
        if norm_route not in ALLOWED_BUG_ROUTES:
            norm_route = "other"
        if not code.isascii() or not _SAFE_BUG_TOKEN_RE.fullmatch(code):
            return False
        if not location.isascii() or not _SAFE_BUG_TOKEN_RE.fullmatch(location):
            return False

        today_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
        sig_id = self._compute_sig_id(category, code, location, norm_route)
        should_flush = False

        with self._lock:
            existing = self._entries.get(sig_id)
            if existing is not None:
                existing["total_count"] = int(existing["total_count"]) + 1
                existing["unsent_count"] = int(existing["unsent_count"]) + 1
                existing["last_seen_date"] = today_utc
            else:
                if len(self._entries) >= MAX_BUG_BUFFER_SIGNATURES:
                    oldest_k = min(
                        self._entries.keys(),
                        key=lambda k: (self._entries[k]["last_seen_date"], self._entries[k]["total_count"]),
                    )
                    self._entries.pop(oldest_k, None)
                self._entries[sig_id] = {
                    "sig_id": sig_id,
                    "category": category,
                    "code": code,
                    "location": location,
                    "route": norm_route,
                    "total_count": 1,
                    "unsent_count": 1,
                    "first_seen_date": today_utc,
                    "last_seen_date": today_utc,
                }
            self._dirty = True
            self._preview_slot = None  # Invalidate frozen preview if buffer changed!
            now_m = time.monotonic()
            if flush_now or (now_m - self._last_flush_mono) >= 2.0:
                should_flush = True

        if should_flush:
            self.flush()
        return True

    def flush(self) -> None:
        if not self.buffer_path:
            return
        with self._lock:
            if not self._dirty:
                return
            payload = {
                "schema_version": 1,
                "app_version": APP_VERSION,
                "last_daily_report_ts": self._last_daily_report_ts,
                "last_sent_report": self._last_sent_report,
                "entries": list(self._entries.values()),
            }
            self._dirty = False
            self._last_flush_mono = time.monotonic()
        try:
            _write_json_atomic(self.buffer_path, payload, extra_forbidden=self._forbidden_paths)
        except Exception:
            pass

    def clear_entries(self) -> None:
        with self._lock:
            self._entries.clear()
            self._preview_slot = None
            self._dirty = True
        self.flush()

    def get_summary_counts(self) -> Dict[str, Any]:
        with self._lock:
            total_sigs = len(self._entries)
            unsent_sigs = sum(1 for e in self._entries.values() if int(e.get("unsent_count") or 0) > 0)
            last_daily_iso = (
                dt.datetime.fromtimestamp(self._last_daily_report_ts, tz=dt.timezone.utc).strftime("%Y-%m-%d")
                if self._last_daily_report_ts > 0
                else ""
            )
            return {
                "buffered_signatures": total_sigs,
                "unsent_signatures": unsent_sigs,
                "last_daily_report_date": last_daily_iso,
                "has_last_sent_report": self._last_sent_report is not None,
                "last_sent_report": self._last_sent_report,
            }

    def build_and_freeze_preview(
        self,
        db: JournalDB,
        broker_mode: str,
        raw_user_note: str = "",
        report_kind: str = "manual",
        only_unsent: bool = False,
    ) -> Dict[str, Any]:
        """Builds the allowlisted sanitized report, freezes exact serialized UTF-8 bytes
        under a SHA-256 `preview_hash` (for manual preview-equals-send guarantee), and returns snapshot."""
        coarse_db = _read_tier2_coarse_db_buckets(db)
        if report_kind == "daily_auto":
            clean_note, redactions = "", 0
        else:
            clean_note, redactions = _sanitize_user_bug_note(raw_user_note)

        today_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
        with self._lock:
            snap_unsent: Dict[str, int] = {}
            events_out: List[Dict[str, Any]] = []
            for sig_id, entry in sorted(
                self._entries.items(),
                key=lambda kv: (kv[1]["last_seen_date"], kv[1]["total_count"]),
                reverse=True,
            ):
                uns = int(entry.get("unsent_count") or 0)
                if only_unsent and uns <= 0:
                    continue
                snap_unsent[sig_id] = uns
                events_out.append(
                    {
                        "sig_id": entry["sig_id"],
                        "category": entry["category"],
                        "code": entry["code"],
                        "location": entry["location"],
                        "route": entry["route"],
                        "count_bucket": _bucket_coarse_count(int(entry.get("total_count") or 1)),
                        "first_seen_date": entry["first_seen_date"],
                        "last_seen_date": entry["last_seen_date"],
                    }
                )

            report_obj: Dict[str, Any] = {
                "schema_version": BUG_REPORT_SCHEMA_VERSION,
                "app": APP_SIGNATURE,
                "app_version": APP_VERSION,
                "generated_date_utc": today_utc,
                "report_kind": "daily_auto" if report_kind == "daily_auto" else "manual",
                "environment": {
                    "os": platform.system(),
                    "os_release": platform.release(),
                    "arch": platform.machine(),
                    "python": platform.python_version(),
                    "broker_mode": str(broker_mode or "csv_only"),
                },
                "counts_bucketed": coarse_db,
                "events": events_out,
                "user_note": clean_note,
            }
            pretty_json = json.dumps(report_obj, indent=2, ensure_ascii=False)
            payload_bytes = (pretty_json + "\n").encode("utf-8")
            preview_hash = hashlib.sha256(payload_bytes).hexdigest()

            if report_kind != "daily_auto":
                self._preview_slot = {
                    "preview_hash": preview_hash,
                    "payload_bytes": payload_bytes,
                    "report": report_obj,
                    "pretty_json": pretty_json,
                    "snap_unsent": snap_unsent,
                    "created_mono": time.monotonic(),
                }

        return {
            "preview_hash": preview_hash,
            "payload_bytes": payload_bytes,
            "pretty_json": pretty_json,
            "report": report_obj,
            "redaction_count": redactions,
            "snap_unsent": snap_unsent,
        }

    def transmit_frozen_preview(
        self,
        preview_hash: str,
        relay_url: str,
        post_fn: Callable[[str, bytes], int],
    ) -> Dict[str, Any]:
        """Transmits ONLY the exact cached bytes matching `preview_hash` (returning 409 if stale)."""
        if not isinstance(preview_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", preview_hash.strip().lower()):
            return {"ok": False, "http_code": 400, "code": "invalid_preview_hash", "error": "Invalid preview_hash."}
        want_hash = preview_hash.strip().lower()

        with self._send_lock:
            if self._sending:
                return {
                    "ok": False,
                    "http_code": 409,
                    "code": "send_in_progress",
                    "error": "A bug report transmission is already in progress.",
                }
            self._sending = True

        try:
            with self._lock:
                slot = self._preview_slot
                if slot is None or not secrets.compare_digest(
                    slot["preview_hash"].encode("ascii"), want_hash.encode("ascii")
                ):
                    return {
                        "ok": False,
                        "http_code": 409,
                        "code": "preview_stale",
                        "error": "Report buffer changed since preview — please review the refreshed JSON preview before sending.",
                    }
                payload_bytes = bytes(slot["payload_bytes"])
                snap_unsent = dict(slot["snap_unsent"])
                report_copy = dict(slot["report"])

            status = int(post_fn(relay_url, payload_bytes))
            if 200 <= status < 300:
                with self._lock:
                    for sig_id, sent_n in snap_unsent.items():
                        ent = self._entries.get(sig_id)
                        if ent is not None:
                            ent["unsent_count"] = max(0, int(ent.get("unsent_count") or 0) - int(sent_n))
                    self._last_sent_report = report_copy
                    self._dirty = True
                self.flush()
                return {"ok": True, "http_code": 200, "relay_status": status}
            return {
                "ok": False,
                "http_code": 502,
                "code": "relay_http_error",
                "error": f"Bug report relay returned HTTP {status}.",
            }
        finally:
            with self._send_lock:
                self._sending = False

    def maybe_send_daily_auto_report(
        self,
        db: JournalDB,
        broker_mode: str,
        relay_url: str,
        post_fn: Callable[[str, bytes], int],
    ) -> Dict[str, Any]:
        """Quiet-inbox 24h auto-sender: transmits ONLY when >=24h elapsed AND >=1 unsent signature exists."""
        now_ts = time.time()
        now_m = time.monotonic()
        with self._lock:
            has_unsent = any(int(e.get("unsent_count") or 0) > 0 for e in self._entries.values())
            if not has_unsent:
                return {"ok": True, "skipped": True, "reason": "no_unsent_events"}
            if self._last_daily_report_ts > 0 and (now_ts - self._last_daily_report_ts) < DAILY_BUG_REPORT_INTERVAL_SEC:
                return {"ok": True, "skipped": True, "reason": "daily_interval_not_elapsed"}
            if self._last_daily_error_mono > 0 and (now_m - self._last_daily_error_mono) < DAILY_BUG_REPORT_ERROR_BACKOFF_SEC:
                return {"ok": True, "skipped": True, "reason": "error_backoff"}

        with self._send_lock:
            if self._sending:
                return {"ok": True, "skipped": True, "reason": "send_in_progress"}
            self._sending = True

        try:
            built = self.build_and_freeze_preview(
                db=db,
                broker_mode=broker_mode,
                raw_user_note="",
                report_kind="daily_auto",
                only_unsent=True,
            )
            if not built["report"]["events"]:
                return {"ok": True, "skipped": True, "reason": "no_unsent_events"}
            status = int(post_fn(relay_url, built["payload_bytes"]))
            if 200 <= status < 300:
                with self._lock:
                    for sig_id, sent_n in built["snap_unsent"].items():
                        ent = self._entries.get(sig_id)
                        if ent is not None:
                            ent["unsent_count"] = max(0, int(ent.get("unsent_count") or 0) - int(sent_n))
                    self._last_daily_report_ts = time.time()
                    self._last_daily_error_mono = 0.0
                    self._last_sent_report = built["report"]
                    self._dirty = True
                self.flush()
                return {"ok": True, "sent": True, "relay_status": status}
            with self._lock:
                self._last_daily_error_mono = time.monotonic()
            return {"ok": False, "sent": False, "relay_status": status}
        except Exception:
            with self._lock:
                self._last_daily_error_mono = time.monotonic()
            return {"ok": False, "sent": False, "reason": "network_error"}
        finally:
            with self._send_lock:
                self._sending = False


# ==============================================================================
# Exclusive-Bind Localhost Threading HTTP Server
# ==============================================================================

_BENIGN_CLIENT_DISCONNECT_WINERRORS = {10053, 10054}


class ExclusiveThreadingHTTPServer(http.server.ThreadingHTTPServer):
    """On Windows (`os.name == "nt"`), disables `SO_REUSEADDR` and enables `SO_EXCLUSIVEADDRUSE`
    so two active processes can NEVER double-bind `127.0.0.1:8765` while allowing immediate `TIME_WAIT`
    rebind. On POSIX (`os.name != "nt"`), enables `SO_REUSEADDR` (never `SO_REUSEPORT`), which strictly
    blocks two active `LISTEN` sockets while allowing immediate port reclaim across `TCP_TIME_WAIT`."""
    allow_reuse_address = os.name != "nt"
    daemon_threads = True
    log_path: str = ""

    def server_bind(self) -> None:
        excl_opt = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if excl_opt is not None:
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, excl_opt, 1)
            except OSError:
                pass
        super().server_bind()

    def handle_error(self, request: Any, client_address: Any) -> None:
        _, exc, _ = sys.exc_info()
        if isinstance(
            exc,
            (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, socket.timeout),
        ):
            return
        if isinstance(exc, OSError) and getattr(exc, "winerror", None) in _BENIGN_CLIENT_DISCONNECT_WINERRORS:
            return
        tb_txt = traceback.format_exc()
        if self.log_path:
            _append_journal_log(f"Unhandled HTTP request exception:\n{tb_txt}", log_path=self.log_path)


class JournalAppContext:
    def __init__(
        self,
        db: JournalDB,
        schwab_adapter: Optional[BrokerSyncAdapter] = None,
        webull_adapter: Optional[BrokerSyncAdapter] = None,
        config_path: Optional[str] = None,
        token_path: Optional[str] = None,
        csrf_token: Optional[str] = None,
        folder_picker_fn: Optional[Callable[[str], Optional[str]]] = None,
        sync_cooldown_sec: float = 12.0,
        log_path: str = "",
        *,
        journal_config_path: Optional[str] = None,
        journal_token_path: Optional[str] = None,
        schwab_http_get_fn: Optional[Callable[[str, str], Tuple[int, Any]]] = None,
        schwab_oauth_post_fn: Optional[Callable[[str, Dict[str, str], Dict[str, str]], Tuple[int, Any]]] = None,
        webull_http_get_fn: Optional[Callable[[str, Dict[str, Any], Dict[str, str]], Tuple[int, Any]]] = None,
        enforcer_running_fn: Optional[Callable[[], bool]] = None,
        browser_open_fn: Optional[Callable[[str], Any]] = None,
        app_dir: Optional[str] = None,
        diagnostics_path: str = "",
        bug_buffer_path: str = "",
        update_fetch_fn: Optional[Callable[[str, int, float], Tuple[int, bytes]]] = None,
        update_spawn_fn: Optional[Callable[[int, str, str, str], Any]] = None,
        bug_report_post_fn: Optional[Callable[[str, bytes], int]] = None,
        ai_cloud_post_fn: Optional[Callable[[str, str, Dict[str, str], bytes, float], Tuple[int, bytes]]] = None,
        ai_cloud_get_fn: Optional[Callable[[str, str, Dict[str, str], float, int], Tuple[int, bytes]]] = None,
        ai_local_request_fn: Optional[
            Callable[[str, int, str, str, Optional[bytes], float, int, int], Tuple[int, bytes]]
        ] = None,
    ) -> None:
        self.db = db
        self.db_id = _compute_db_id(self.db.db_path)
        self.build_id = _BOOT_BUILD_ID
        self.log_path = log_path
        self.app_dir = os.path.abspath(app_dir or _MODULE_DIR)
        self._explicit_enforcer_config_path: Optional[str] = os.path.abspath(config_path) if config_path else None
        self._explicit_enforcer_token_path: Optional[str] = os.path.abspath(token_path) if token_path else None
        self.journal_config_path = os.path.abspath(
            journal_config_path or resolve_journal_config_path()
        )
        self.journal_token_path = os.path.abspath(
            journal_token_path or resolve_journal_schwab_token_path()
        )
        # Keep legacy `.config_path` / `.token_path` attributes pointing to active paths
        init_e_cfg, init_e_tok = self._resolve_enforcer_paths_once()
        self.config_path = init_e_cfg
        self.token_path = init_e_tok
        self._adapter_enforcer_sig: Tuple[str, bool, str, bool] = (
            init_e_cfg,
            os.path.isfile(init_e_cfg),
            init_e_tok,
            os.path.isfile(init_e_tok),
        )
        self.migration_notices: List[str] = []

        self._settings_lock = threading.RLock()
        self._custom_schwab_adapter = schwab_adapter
        self._custom_webull_adapter = webull_adapter
        self._schwab_http_get_fn = schwab_http_get_fn
        self._schwab_oauth_post_fn = schwab_oauth_post_fn
        self._webull_http_get_fn = webull_http_get_fn
        self._enforcer_running_fn = enforcer_running_fn
        self.browser_open_fn = browser_open_fn or webbrowser.open
        self._pending_oauth: Optional[Dict[str, Any]] = None

        # Tier-1 (strictly local confidential JSONL) & Tier-2 (allowlisted sanitized signature buffer)
        self.diagnostics = ConfidentialDiagnosticsLogger(diagnostics_path=diagnostics_path)
        self.bug_buffer = SanitizedBugBuffer(
            buffer_path=bug_buffer_path,
            forbidden_paths=lambda: self.forbidden_enforcer_paths,
        )
        self._bug_report_post_fn = bug_report_post_fn or default_bug_report_https_post
        self._ai_cloud_post_fn = ai_cloud_post_fn or default_ai_cloud_https_post
        self._ai_cloud_get_fn = ai_cloud_get_fn or default_ai_cloud_https_get
        self._ai_local_request_fn = ai_local_request_fn or default_ai_local_http_request
        self._ai_models_lock = threading.Lock()
        self._ai_cloud_models_locks: Dict[str, threading.Lock] = {
            p: threading.Lock() for p in AI_CLOUD_PROVIDERS
        }

        # Opt-in GitHub Release Updater state & injectable hooks
        self._update_fetch_fn = update_fetch_fn or default_github_https_fetch
        self._update_spawn_fn = update_spawn_fn or _spawn_update_takeover_process
        self._update_lock = threading.Lock()
        self._cached_update_check: Optional[Dict[str, Any]] = None
        self._last_update_check_mono: float = 0.0
        self._last_update_error_mono: float = 0.0
        self._last_update_error_msg: str = ""
        self._upgraded_to_version: Optional[str] = None
        self._update_progress: Dict[str, Any] = {
            "running": False,
            "stage": "idle",
            "target_version": "",
            "restarting": False,
            "ok": None,
            "message": "",
            "error": None,
        }

        self.schwab_adapter: BrokerSyncAdapter = schwab_adapter  # type: ignore[assignment]
        self.webull_adapter: BrokerSyncAdapter = webull_adapter  # type: ignore[assignment]
        self.reload_adapters()

        self.csrf_token = csrf_token or secrets.token_urlsafe(32)
        self.jobs = SingleFlightJobManager(
            on_error_log=(lambda msg: _append_journal_log(msg, log_path=self.log_path)) if self.log_path else None
        )
        self._folder_picker_lock = threading.Lock()
        self._active_picker_proc_lock = threading.Lock()
        self._active_picker_proc: Any = None
        self.folder_picker_fn = folder_picker_fn or self._run_tracked_folder_picker
        self.bound_port: int = DEFAULT_PORT
        self.sync_cooldown_sec = max(0.0, float(sync_cooldown_sec))
        self._cooldown_lock = threading.Lock()
        self._last_sync_ts: Dict[str, float] = {}

    def _set_active_picker_proc(self, proc: Any) -> None:
        with self._active_picker_proc_lock:
            self._active_picker_proc = proc

    def _clear_active_picker_proc(self) -> None:
        with self._active_picker_proc_lock:
            self._active_picker_proc = None

    def _run_tracked_folder_picker(self, initial_dir: str = "") -> Optional[str]:
        return _pick_folder_via_subprocess(
            initial_dir=initial_dir,
            timeout_sec=FOLDER_PICKER_TIMEOUT_SEC,
            on_proc_spawn=self._set_active_picker_proc,
            on_proc_done=self._clear_active_picker_proc,
        )

    def cancel_active_folder_picker(self) -> None:
        with self._active_picker_proc_lock:
            proc = self._active_picker_proc
            self._active_picker_proc = None
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.kill()
            except Exception:
                pass

    def _resolve_enforcer_paths_once(self) -> Tuple[str, str]:
        """Resolves active Enforcer `(config_path, token_path)` once per operation so callers
        always see a consistent pair and seamlessly follow Enforcer's move to `~/.pnl_enforcer/`."""
        e_cfg = self._explicit_enforcer_config_path or resolve_enforcer_config_path()
        e_tok = self._explicit_enforcer_token_path or resolve_enforcer_schwab_token_path()
        return (os.path.abspath(e_cfg), os.path.abspath(e_tok))

    @property
    def enforcer_config_path(self) -> str:
        return self._explicit_enforcer_config_path or os.path.abspath(resolve_enforcer_config_path())

    @property
    def enforcer_token_path(self) -> str:
        return self._explicit_enforcer_token_path or os.path.abspath(resolve_enforcer_schwab_token_path())

    @property
    def forbidden_enforcer_paths(self) -> Tuple[str, ...]:
        paths: List[str] = []
        if self._explicit_enforcer_config_path:
            paths.append(self._explicit_enforcer_config_path)
        if self._explicit_enforcer_token_path:
            paths.append(self._explicit_enforcer_token_path)
        for p in (*list_enforcer_candidate_paths("enforcer_config.json"), *list_enforcer_candidate_paths("schwab_token.json")):
            if p not in paths:
                paths.append(p)
        return tuple(paths)

    def get_broker_mode(self) -> Dict[str, Any]:
        e_cfg, e_tok = self._resolve_enforcer_paths_once()
        return resolve_broker_mode(
            journal_config_path=self.journal_config_path,
            journal_token_path=self.journal_token_path,
            enforcer_config_path=e_cfg,
            enforcer_token_path=e_tok,
        )

    @property
    def active_broker_config_path(self) -> str:
        return str(self.get_broker_mode()["active_config_path"])

    def has_active_pending_oauth(self) -> bool:
        with self._settings_lock:
            p = self._pending_oauth
            if p is None:
                return False
            if time.monotonic() >= float(p.get("expires_mono") or 0.0):
                self._pending_oauth = None
                return False
            return True

    def ensure_adapters_current(self) -> None:
        """Refreshes adapters automatically if Enforcer migrated between `~/` and `~/.pnl_enforcer/`
        OR if `~/.pnl_enforcer/enforcer_config.json` / `schwab_token.json` was created or removed
        while PnL Journal was already running (no-op when paths & existence are unchanged)."""
        if self._custom_schwab_adapter is not None and self._custom_webull_adapter is not None:
            return
        e_cfg, e_tok = self._resolve_enforcer_paths_once()
        cur_sig = (e_cfg, os.path.isfile(e_cfg), e_tok, os.path.isfile(e_tok))
        if cur_sig != self._adapter_enforcer_sig:
            self.reload_adapters()

    def _resolve_shared_schwab_refresh_target(self) -> Optional[str]:
        """Returns the freshly resolved active Enforcer `schwab_token.json` path when
        `Use PnL Enforcer Credentials` is active and Enforcer is detected, else `None`."""
        mode_info = self.get_broker_mode()
        if mode_info.get("use_enforcer_credentials") and mode_info.get("enforcer_detected"):
            return str(mode_info["enforcer_token_path"])
        return None

    def reload_adapters(self) -> Dict[str, Any]:
        with self._settings_lock:
            e_cfg, e_tok = self._resolve_enforcer_paths_once()
            self._adapter_enforcer_sig = (e_cfg, os.path.isfile(e_cfg), e_tok, os.path.isfile(e_tok))
            mode_info = resolve_broker_mode(
                journal_config_path=self.journal_config_path,
                journal_token_path=self.journal_token_path,
                enforcer_config_path=e_cfg,
                enforcer_token_path=e_tok,
            )
            self.config_path = str(mode_info["active_config_path"])
            self.token_path = str(mode_info["active_token_path"])
            allow_shared_refresh = bool(mode_info.get("allow_shared_schwab_refresh"))
            if self._custom_schwab_adapter is not None:
                self.schwab_adapter = self._custom_schwab_adapter
            else:
                self.schwab_adapter = SchwabSyncAdapter(
                    token_path=self.token_path,
                    config_path=self.config_path,
                    http_get_fn=self._schwab_http_get_fn,
                    enforcer_running_fn=self._enforcer_running_fn,
                    owns_token=bool(mode_info["owns_schwab_token"]),
                    allow_shared_token_refresh=allow_shared_refresh,
                    shared_refresh_gate_fn=(
                        self._resolve_shared_schwab_refresh_target if allow_shared_refresh else None
                    ),
                    oauth_post_fn=self._schwab_oauth_post_fn,
                    forbidden_write_paths=lambda: self.forbidden_enforcer_paths,
                )
            if self._custom_webull_adapter is not None:
                self.webull_adapter = self._custom_webull_adapter
            else:
                self.webull_adapter = WebullSyncAdapter(
                    config_path=self.config_path,
                    http_get_fn=self._webull_http_get_fn,
                    enforcer_running_fn=self._enforcer_running_fn,
                    standalone_mode=not bool(mode_info["use_enforcer_credentials"]),
                    enforcer_config_path=e_cfg,
                    app_version=APP_VERSION,
                )
            return mode_info

    def clear_sync_cooldown(self, broker: Optional[str] = None) -> None:
        with self._cooldown_lock:
            if broker:
                self._last_sync_cooldown_pop(broker)
            else:
                self._last_sync_ts.clear()

    def _last_sync_cooldown_pop(self, broker: str) -> None:
        self._last_sync_ts.pop(broker.upper(), None)

    def resolve_effective_webull_accounts_info(self) -> Dict[str, Any]:
        """Resolves Webull account metadata from the active config, falling back to existing
        `WEBULL_<8hex>` account buckets in SQLite when active config has 0 Webull accounts
        so switching modes never splits subsequent Webull CSV imports into `WEBULL_DEFAULT`."""
        wb_info = resolve_webull_accounts_info(self.active_broker_config_path)
        if not wb_info["accounts"]:
            db_wb_hex = sorted(
                a for a in self.db.list_accounts()
                if a.startswith("WEBULL_") and a != "WEBULL_DEFAULT"
            )
            if len(db_wb_hex) == 1:
                only_k = db_wb_hex[0]
                wb_info = {
                    "has_api_keys": False,
                    "accounts": [{"account": only_k, "label": f"Webull (#{only_k[len('WEBULL_'):][:4]})"}],
                    "selected_account": only_k,
                    "default_csv_account": only_k,
                }
            elif len(db_wb_hex) > 1:
                wb_info = {
                    "has_api_keys": False,
                    "accounts": [
                        {"account": k, "label": f"Webull (#{k[len('WEBULL_'):][:4]})"}
                        for k in db_wb_hex
                    ],
                    "selected_account": "",
                    "default_csv_account": db_wb_hex[0],
                }
        return wb_info

    def filter_brokers_by_cooldown(
        self, requested_brokers: Sequence[str], is_auto: bool = False
    ) -> Tuple[List[str], List[str]]:
        """Returns `(allowed_brokers, skipped_on_cooldown)` enforcing server-side minimum interval."""
        min_gap = max(30.0, self.sync_cooldown_sec) if is_auto else self.sync_cooldown_sec
        if min_gap <= 0.0:
            return list(requested_brokers), []
        now_t = time.monotonic()
        allowed: List[str] = []
        cooled: List[str] = []
        with self._cooldown_lock:
            for b in requested_brokers:
                prev = self._last_sync_ts.get(b)
                if prev is not None and (now_t - prev) < min_gap:
                    cooled.append(b)
                else:
                    self._last_sync_ts[b] = now_t
                    allowed.append(b)
        return allowed, cooled

    @staticmethod
    def _read_discovered_accounts_cache(doc: Dict[str, Any]) -> Dict[str, List[Dict[str, str]]]:
        """Sanitizes `discovered_accounts_cache` read-only from `pnl_journal_config.json`
        (strictly canonical `SCHWAB_*` / `WEBULL_*` keys and masked display labels)."""
        raw_cache = doc.get("discovered_accounts_cache")
        out: Dict[str, List[Dict[str, str]]] = {"SCHWAB": [], "WEBULL": []}
        if not isinstance(raw_cache, dict):
            return out
        for broker_k in ("SCHWAB", "WEBULL"):
            items = raw_cache.get(broker_k)
            if not isinstance(items, list):
                continue
            seen_c: set[str] = set()
            for it in items:
                if not isinstance(it, dict):
                    continue
                norm_list = normalize_disabled_sync_accounts([it.get("account")])
                if not norm_list:
                    continue
                c_key = norm_list[0]
                if not c_key.startswith(f"{broker_k}_") or c_key in seen_c:
                    continue
                seen_c.add(c_key)
                lbl_s = _strip_control_and_bidi(str(it.get("label") or ""), allow_newlines=False).strip()[:48]
                out[broker_k].append({"account": c_key, "label": lbl_s or c_key})
                if len(out[broker_k]) >= 32:
                    break
        return out

    def persist_discovered_broker_accounts(self, broker: str, entries: Sequence[Dict[str, str]]) -> None:
        """Persists newly discovered public masked accounts for `broker` into
        `~/.pnl_journal/pnl_journal_config.json` (never touching `enforcer_config.json`),
        skipping disk I/O when unchanged."""
        b_up = str(broker or "").strip().upper()
        if b_up not in ("SCHWAB", "WEBULL") or not isinstance(entries, (list, tuple)):
            return
        cleaned: List[Dict[str, str]] = []
        seen_c: set[str] = set()
        for it in entries:
            if not isinstance(it, dict):
                continue
            norm_list = normalize_disabled_sync_accounts([it.get("account")])
            if not norm_list:
                continue
            c_key = norm_list[0]
            if not c_key.startswith(f"{b_up}_") or c_key in seen_c:
                continue
            seen_c.add(c_key)
            lbl_s = _strip_control_and_bidi(str(it.get("label") or ""), allow_newlines=False).strip()[:48]
            cleaned.append({"account": c_key, "label": lbl_s or c_key})
            if len(cleaned) >= 32:
                break
        if not cleaned:
            return
        try:
            cur_doc = read_journal_config_strict(self.journal_config_path)
            cur_cache = self._read_discovered_accounts_cache(cur_doc)
            if cur_cache.get(b_up) == cleaned:
                return

            def _cache_mut(doc: Dict[str, Any]) -> None:
                dc = doc.get("discovered_accounts_cache")
                if not isinstance(dc, dict):
                    dc = {}
                dc[b_up] = cleaned
                doc["discovered_accounts_cache"] = dc

            update_journal_config(
                self.journal_config_path,
                _cache_mut,
                extra_forbidden=self.forbidden_enforcer_paths,
            )
        except Exception:
            pass

    def known_sync_account_keys_for_broker(
        self,
        broker: str,
        st_pre: Optional[Dict[str, Any]] = None,
        disc_cache: Optional[Dict[str, List[Dict[str, str]]]] = None,
    ) -> set[str]:
        """Returns the authoritative set of sync-capable canonical account keys for `broker`:
        - Once live discovery has populated `discovered_accounts_cache[broker]`, that list is
          authoritative for the active credential (preventing phantom non-digit label hashes or
          unrelated historical CSV keys from skewing the `all_accounts_disabled` check).
        - Prior to first live discovery (`discovered_accounts_cache[broker]` empty), unions
          config `cached_accounts` with canonical SQLite DB accounts for `broker` so unchecking
          a single Enforcer-cached account while a second account exists in SQLite never
          falsely short-circuits `all_accounts_disabled` before `/accounts/accountNumbers` runs."""
        b_up = str(broker or "").strip().upper()
        if b_up not in ("SCHWAB", "WEBULL"):
            return set()
        eff_cache = disc_cache if disc_cache is not None else self.read_user_preferences_and_relay()["discovered_accounts_cache"]
        disc_items = eff_cache.get(b_up) or []
        if disc_items:
            return {
                str(a["account"]).strip().upper()
                for a in disc_items
                if isinstance(a, dict) and a.get("account")
            }
        pre_accts = (st_pre.get("accounts") if isinstance(st_pre, dict) and isinstance(st_pre.get("accounts"), list) else [])
        keys = {
            str(a["account"]).strip().upper()
            for a in pre_accts
            if isinstance(a, dict) and a.get("account")
        }
        default_k = f"{b_up}_DEFAULT"
        for db_k in self.db.list_accounts():
            if db_k.startswith(f"{b_up}_") and db_k != default_k and normalize_disabled_sync_accounts([db_k]):
                keys.add(db_k)
        return keys

    def build_accounts_catalog(self) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """Builds friendly masked account selector items + sync-toggle metadata from DB + active config."""
        active_cfg = self.active_broker_config_path
        pref_b = self.read_user_preferences_and_relay()
        disabled_set = set(pref_b["preferences"]["disabled_sync_accounts"])
        disc_cache = pref_b["discovered_accounts_cache"]

        wb_info = self.resolve_effective_webull_accounts_info()
        label_map: Dict[str, str] = {}
        sc_config_keys: set[str] = set()
        wb_config_keys: set[str] = set()
        has_sc_disc = bool(disc_cache.get("SCHWAB"))
        has_wb_disc = bool(disc_cache.get("WEBULL"))

        if has_sc_disc:
            for ca in disc_cache.get("SCHWAB", []):
                sc_config_keys.add(ca["account"])
                label_map[ca["account"]] = ca["label"]
        elif os.path.isfile(active_cfg):
            # Pre-discovery fallback: read Schwab cached account labels & keys read-only if active config exists
            try:
                cfg_doc = _read_json_one_shot(active_cfg)
                sc_cfg = ((cfg_doc.get("brokers") or {}).get("SCHWAB") or {})
                if isinstance(sc_cfg, dict):
                    for item in (sc_cfg.get("cached_accounts") or []):
                        if isinstance(item, dict) and (item.get("label") or item.get("account")):
                            raw_lbl = str(item.get("label") or "")
                            c_key = (
                                str(item.get("account") or "").strip().upper()
                                or canonicalize_account(raw_lbl, "SCHWAB")
                            )
                            if c_key and c_key != "SCHWAB_DEFAULT":
                                sc_config_keys.add(c_key)
                                label_map[c_key] = _mask_account_label(raw_lbl, "", "Schwab")
            except Exception:
                pass

        if has_wb_disc:
            for ca in disc_cache.get("WEBULL", []):
                wb_config_keys.add(ca["account"])
                label_map[ca["account"]] = ca["label"]
        else:
            for wa in wb_info["accounts"]:
                wb_config_keys.add(wa["account"])
                label_map[wa["account"]] = wa["label"]

        db_accounts = self.db.list_accounts()
        all_keys = sorted(set(db_accounts) | sc_config_keys | wb_config_keys)

        catalog: List[Dict[str, Any]] = []
        schwab_keys = [k for k in all_keys if k.startswith("SCHWAB_")]
        webull_keys = [k for k in all_keys if k.startswith("WEBULL_")]
        has_real_sc = any(k != "SCHWAB_DEFAULT" for k in schwab_keys)
        has_real_wb = any(k != "WEBULL_DEFAULT" for k in webull_keys)

        if len(schwab_keys) > 1:
            catalog.append(
                {
                    "account": "SCHWAB",
                    "label": "All Schwab Accounts",
                    "broker": "SCHWAB",
                    "sync_capable": False,
                    "sync_enabled": True,
                }
            )
        if len(webull_keys) > 1:
            catalog.append(
                {
                    "account": "WEBULL",
                    "label": "All Webull Accounts",
                    "broker": "WEBULL",
                    "sync_capable": False,
                    "sync_enabled": True,
                }
            )

        for k in all_keys:
            if k in label_map:
                lbl = label_map[k]
            elif k == "SCHWAB_DEFAULT":
                lbl = "Schwab"
            elif k.startswith("SCHWAB_"):
                sfx = k[len("SCHWAB_"):]
                lbl = f"Schwab (...{sfx})"
            elif k == "WEBULL_DEFAULT":
                lbl = "Webull"
            elif k.startswith("WEBULL_"):
                sfx = k[len("WEBULL_"):][:4]
                lbl = f"Webull (#{sfx})"
            else:
                lbl = k

            if k.startswith("SCHWAB_"):
                b_tag = "SCHWAB"
                if has_sc_disc:
                    sync_cap = bool(k in sc_config_keys)
                else:
                    sync_cap = bool(
                        (k in sc_config_keys)
                        or (bool(normalize_disabled_sync_accounts([k])) and not (k == "SCHWAB_DEFAULT" and has_real_sc))
                    )
            elif k.startswith("WEBULL_"):
                b_tag = "WEBULL"
                if has_wb_disc:
                    sync_cap = bool(k in wb_config_keys)
                else:
                    sync_cap = bool(
                        (k in wb_config_keys)
                        or (bool(normalize_disabled_sync_accounts([k])) and not (k == "WEBULL_DEFAULT" and has_real_wb))
                    )
            else:
                b_tag = "OTHER"
                sync_cap = False

            catalog.append(
                {
                    "account": k,
                    "label": lbl,
                    "broker": b_tag,
                    "sync_capable": sync_cap,
                    "sync_enabled": (k not in disabled_set),
                }
            )

        return catalog, wb_info

    def read_user_preferences_and_relay(self) -> Dict[str, Any]:
        """Reads user preferences and optional config-file-only `bug_report_url` without creating
        `~/pnl_journal_config.json` on disk when absent."""
        doc: Dict[str, Any] = {}
        if os.path.isfile(self.journal_config_path):
            try:
                doc = _read_json_one_shot(self.journal_config_path)
            except Exception:
                doc = {}

        auto_upd = doc.get("auto_check_updates") is True
        dismissed_optin = doc.get("dismissed_update_optin_hint") is True
        hide_support = doc.get("hide_support_prompt") is True
        skipped_ver = str(doc.get("skipped_release_version") or "").strip()
        if skipped_ver and not _parse_strict_semver(skipped_ver):
            skipped_ver = ""

        consent_ver = doc.get("bug_report_schema_consent")
        auto_daily_raw = doc.get("auto_send_daily_bug_report") is True
        auto_daily = bool(auto_daily_raw and consent_ver == BUG_REPORT_SCHEMA_VERSION)
        disabled_sync_accts = normalize_disabled_sync_accounts(doc.get("disabled_sync_accounts"))
        disc_cache = self._read_discovered_accounts_cache(doc)

        raw_relay = str(doc.get("bug_report_url") or DEFAULT_BUG_REPORT_URL or "").strip()
        relay_url = ""
        relay_host = ""
        relay_error = ""
        if raw_relay:
            try:
                parsed_r = validate_bug_report_relay_url(raw_relay)
                if parsed_r is not None:
                    relay_url, relay_host, _ = parsed_r
            except ValueError as ve:
                relay_error = str(ve)

        return {
            "preferences": {
                "auto_check_updates": auto_upd,
                "skipped_release_version": skipped_ver,
                "dismissed_update_optin_hint": dismissed_optin,
                "hide_support_prompt": hide_support,
                "auto_send_daily_bug_report": auto_daily,
                "bug_report_schema_consent": int(consent_ver) if isinstance(consent_ver, int) else 0,
                "disabled_sync_accounts": disabled_sync_accts,
            },
            "discovered_accounts_cache": disc_cache,
            "relay_url": relay_url,
            "relay_host": relay_host,
            "relay_configured": bool(relay_url),
            "relay_error": relay_error,
        }

    def is_git_checkout(self) -> bool:
        return os.path.exists(os.path.join(self.app_dir, ".git"))

    def read_last_rollback_notice(self) -> Optional[Dict[str, Any]]:
        p = os.path.join(self.app_dir, _LAST_ROLLBACK_FILENAME)
        if not os.path.isfile(p):
            return None
        try:
            doc = _read_json_one_shot(p)
            return doc if isinstance(doc, dict) else None
        except Exception:
            return None

    def get_update_status_snapshot(self) -> Dict[str, Any]:
        with self._update_lock:
            prog = dict(self._update_progress)
            cached = dict(self._cached_update_check) if isinstance(self._cached_update_check, dict) else None
        return {
            "progress": prog,
            "cached_check": cached,
            "git_checkout_detected": self.is_git_checkout(),
            "last_rollback_notice": self.read_last_rollback_notice(),
        }

    def check_for_updates(self, is_auto: bool = False) -> Dict[str, Any]:
        """Privacy-first GitHub Release checker: refuses `is_auto=True` with ZERO network calls
        when `auto_check_updates` is false, caches auto-checks for 6 hours, and strictly enforces
        3-part stable semver + allowlisted HTTPS hosts."""
        pref_bundle = self.read_user_preferences_and_relay()
        prefs = pref_bundle["preferences"]
        if is_auto and not prefs["auto_check_updates"]:
            return {
                "ok": True,
                "skipped": True,
                "reason": "auto_check_disabled",
                "current_version": APP_VERSION,
                "update_available": False,
            }

        now_m = time.monotonic()
        with self._update_lock:
            if is_auto:
                if (
                    self._cached_update_check is not None
                    and self._last_update_check_mono > 0
                    and (now_m - self._last_update_check_mono) < AUTO_UPDATE_CHECK_CACHE_SEC
                ):
                    snap = self._strip_internal_update_fields(self._cached_update_check)
                    snap["cached"] = True
                    snap["is_skipped_version"] = bool(
                        prefs["skipped_release_version"]
                        and snap.get("latest_version") == prefs["skipped_release_version"]
                    )
                    return snap
                if (
                    self._last_update_error_mono > 0
                    and (now_m - self._last_update_error_mono) < AUTO_UPDATE_ERROR_BACKOFF_SEC
                ):
                    return {
                        "ok": False,
                        "skipped": True,
                        "reason": "error_backoff",
                        "error": self._last_update_error_msg or "Update check backed off after transient error.",
                        "current_version": APP_VERSION,
                        "update_available": False,
                    }
            else:
                if (
                    self._cached_update_check is not None
                    and self._last_update_check_mono > 0
                    and (now_m - self._last_update_check_mono) < MANUAL_UPDATE_COOLDOWN_SEC
                ):
                    snap = self._strip_internal_update_fields(self._cached_update_check)
                    snap["cached"] = True
                    snap["is_skipped_version"] = False
                    return snap

        try:
            st_code, raw_bytes = self._update_fetch_fn(
                GITHUB_LATEST_RELEASE_API_URL, MAX_RELEASE_JSON_BYTES, 10.0
            )
        except Exception as exc:
            err_s = _redact_sensitive(f"GitHub update check failed: {type(exc).__name__}")
            with self._update_lock:
                self._last_update_error_mono = time.monotonic()
                self._last_update_error_msg = err_s
            self.diagnostics.record("WARN", "updater", "check_network_error", {"error": str(exc)})
            self.bug_buffer.record_bug_signature(
                "updater_error", type(exc).__name__, "journal_server.py:check_for_updates:0", "/api/update/check"
            )
            return {
                "ok": False,
                "error": "Could not reach GitHub Releases — check your internet connection or inspect GitHub directly.",
                "current_version": APP_VERSION,
                "update_available": False,
                "repo_url": GITHUB_REPO_HTML_URL,
            }

        if st_code == 404:
            res_none = {
                "ok": True,
                "current_version": APP_VERSION,
                "latest_version": APP_VERSION,
                "update_available": False,
                "can_auto_install": False,
                "install_disabled_reason": "",
                "is_skipped_version": False,
                "friendly_summary": [],
                "detailed_summary": [],
                "has_structured_sections": False,
                "release_url": f"{GITHUB_REPO_HTML_URL}/releases",
                "repo_url": GITHUB_REPO_HTML_URL,
                "support_url": SUPPORT_BUYMEACOFFEE_URL,
                "checked_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            with self._update_lock:
                self._cached_update_check = dict(res_none)
                self._last_update_check_mono = time.monotonic()
                self._last_update_error_mono = 0.0
            return res_none

        if st_code != 200:
            err_msg = (
                "GitHub API rate limit reached — please wait a bit or inspect Releases on GitHub."
                if st_code in (403, 429)
                else f"GitHub Releases API returned HTTP {st_code}."
            )
            with self._update_lock:
                self._last_update_error_mono = time.monotonic()
                self._last_update_error_msg = err_msg
            self.diagnostics.record("WARN", "updater", "check_http_status", {"http_status": st_code})
            self.bug_buffer.record_bug_signature(
                "updater_error", f"github_http_{int(st_code)}", "journal_server.py:check_for_updates:0", "/api/update/check"
            )
            return {
                "ok": False,
                "error": err_msg,
                "current_version": APP_VERSION,
                "update_available": False,
                "repo_url": GITHUB_REPO_HTML_URL,
            }

        try:
            rel_doc = json.loads(raw_bytes.decode("utf-8"))
        except Exception:
            with self._update_lock:
                self._last_update_error_mono = time.monotonic()
                self._last_update_error_msg = "Malformed JSON from GitHub Releases API."
            return {
                "ok": False,
                "error": "Received malformed JSON from GitHub Releases API.",
                "current_version": APP_VERSION,
                "update_available": False,
                "repo_url": GITHUB_REPO_HTML_URL,
            }

        if not isinstance(rel_doc, dict) or bool(rel_doc.get("draft")) or bool(rel_doc.get("prerelease")):
            return {
                "ok": True,
                "current_version": APP_VERSION,
                "latest_version": APP_VERSION,
                "update_available": False,
                "can_auto_install": False,
                "install_disabled_reason": "",
                "is_skipped_version": False,
                "friendly_summary": [],
                "detailed_summary": [],
                "has_structured_sections": False,
                "release_url": f"{GITHUB_REPO_HTML_URL}/releases",
                "repo_url": GITHUB_REPO_HTML_URL,
                "support_url": SUPPORT_BUYMEACOFFEE_URL,
            }

        raw_tag = str(rel_doc.get("tag_name") or "").strip()
        remote_sem = _parse_strict_semver(raw_tag)
        local_any = _parse_any_semver_tag(APP_VERSION)
        local_sem = local_any[0] if local_any else (2, 1, 0)
        local_is_pre = bool(local_any and local_any[1])
        if remote_sem is None:
            return {
                "ok": True,
                "current_version": APP_VERSION,
                "latest_version": APP_VERSION,
                "update_available": False,
                "can_auto_install": False,
                "install_disabled_reason": "",
                "is_skipped_version": False,
                "friendly_summary": [],
                "detailed_summary": [],
                "has_structured_sections": False,
                "release_url": f"{GITHUB_REPO_HTML_URL}/releases",
                "repo_url": GITHUB_REPO_HTML_URL,
                "support_url": SUPPORT_BUYMEACOFFEE_URL,
            }

        latest_ver = f"{remote_sem[0]}.{remote_sem[1]}.{remote_sem[2]}"
        norm_tag = f"v{latest_ver}"
        update_avail = bool(remote_sem > local_sem or (remote_sem == local_sem and local_is_pre))

        expected_zip_name = f"pnl-journal-{norm_tag}.zip"
        has_zip_asset = False
        has_sums_asset = False
        zip_api_sha: Optional[str] = None
        sums_api_sha: Optional[str] = None
        raw_assets = rel_doc.get("assets")
        if isinstance(raw_assets, list):
            for a_item in raw_assets:
                if not isinstance(a_item, dict):
                    continue
                a_name = str(a_item.get("name") or "").strip()
                if a_name == expected_zip_name:
                    has_zip_asset = True
                    zip_api_sha = _normalize_optional_gh_sha256_digest(a_item.get("digest"))
                elif a_name == "SHA256SUMS.txt":
                    has_sums_asset = True
                    sums_api_sha = _normalize_optional_gh_sha256_digest(a_item.get("digest"))

        git_checkout = self.is_git_checkout()
        if git_checkout:
            can_install = False
            disabled_reason = "Git repository checkout detected — update via 'git pull' (or click Inspect on GitHub) to keep local git history clean."
        elif not (has_zip_asset and has_sums_asset):
            can_install = False
            disabled_reason = "Verified SHA256SUMS.txt / release bundle is not attached to this release — click Inspect on GitHub to review manually."
        else:
            can_install = True
            disabled_reason = ""

        notes_parsed = parse_dual_layer_release_notes(str(rel_doc.get("body") or ""))
        pub_date = _strip_control_and_bidi(str(rel_doc.get("published_at") or ""))[:10]

        # Build ALL external URLs strictly from server constants + validated semver tag
        release_html_url = f"{GITHUB_REPO_HTML_URL}/releases/tag/{norm_tag}"
        zip_dl_url = f"{GITHUB_REPO_HTML_URL}/releases/download/{norm_tag}/{expected_zip_name}"
        sums_dl_url = f"{GITHUB_REPO_HTML_URL}/releases/download/{norm_tag}/SHA256SUMS.txt"

        result_doc: Dict[str, Any] = {
            "ok": True,
            "current_version": APP_VERSION,
            "latest_version": latest_ver,
            "tag_name": norm_tag,
            "published_date": pub_date,
            "update_available": update_avail,
            "can_auto_install": bool(update_avail and can_install),
            "install_disabled_reason": disabled_reason if update_avail else "",
            "git_checkout_detected": git_checkout,
            "has_verified_assets": bool(has_zip_asset and has_sums_asset),
            "is_skipped_version": bool(
                is_auto
                and prefs["skipped_release_version"]
                and latest_ver == prefs["skipped_release_version"]
            ),
            "friendly_summary": notes_parsed["friendly_summary"],
            "detailed_summary": notes_parsed["detailed_summary"],
            "has_structured_sections": notes_parsed["has_structured_sections"],
            "release_url": release_html_url,
            "repo_url": GITHUB_REPO_HTML_URL,
            "support_url": SUPPORT_BUYMEACOFFEE_URL,
            "checked_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "_zip_url": zip_dl_url,
            "_sums_url": sums_dl_url,
            "_zip_api_sha256": zip_api_sha,
            "_sums_api_sha256": sums_api_sha,
        }
        with self._update_lock:
            self._cached_update_check = dict(result_doc)
            self._last_update_check_mono = time.monotonic()
            self._last_update_error_mono = 0.0
            self._last_update_error_msg = ""

        return self._strip_internal_update_fields(result_doc)

    @staticmethod
    def _strip_internal_update_fields(doc: Dict[str, Any]) -> Dict[str, Any]:
        return {k: v for k, v in doc.items() if not k.startswith("_")}

    def start_apply_update(self, requested_version: str) -> Tuple[int, Dict[str, Any]]:
        """Atomically latches exclusive update mode and runs verified download -> SHA-256 check
        -> staged `--self-check` -> `.prev` swap -> port-8765 takeover restart on a worker thread."""
        req_v = str(requested_version or "").strip().lstrip("vV")
        if not _parse_strict_semver(req_v):
            return 400, {"ok": False, "error": "Invalid target version format."}
        if self.is_git_checkout():
            return 409, {
                "ok": False,
                "code": "git_checkout_detected",
                "error": "Auto-install is disabled inside a .git working copy — use 'git pull' instead.",
            }

        with self._update_lock:
            cached = dict(self._cached_update_check) if isinstance(self._cached_update_check, dict) else None

        if (
            cached is None
            or not cached.get("update_available")
            or str(cached.get("latest_version") or "") != req_v
        ):
            return 409, {
                "ok": False,
                "code": "update_check_required",
                "error": "Run 'Check for Updates Now' first to verify the target release metadata.",
            }
        if not cached.get("can_auto_install") or not cached.get("has_verified_assets"):
            return 409, {
                "ok": False,
                "code": "verified_assets_missing",
                "error": str(cached.get("install_disabled_reason") or "Release cannot be auto-installed."),
            }

        latched, job_snap = self.jobs.begin_update()
        if not latched:
            if self.jobs.is_closing():
                return 409, {"ok": False, "code": "job_running", "error": "Server is shutting down.", "job": job_snap}
            if job_snap.get("ai_generation_running") and not job_snap.get("running"):
                return 409, {
                    "ok": False,
                    "code": "ai_generation_running",
                    "error": "Wait for the active AI coaching review generation to finish before installing an update.",
                    "job": job_snap,
                }
            return 409, {
                "ok": False,
                "code": "job_running",
                "error": "Wait for the active import, sync, or update operation to finish first.",
                "job": job_snap,
            }

        zip_url = str(cached["_zip_url"])
        sums_url = str(cached["_sums_url"])
        zip_api_sha = cached.get("_zip_api_sha256")
        sums_api_sha = cached.get("_sums_api_sha256")

        with self._update_lock:
            self._update_progress = {
                "running": True,
                "stage": "downloading",
                "target_version": req_v,
                "restarting": False,
                "ok": None,
                "message": f"Downloading verified PnL Journal v{req_v} release bundle...",
                "error": None,
            }
            prog_snap = dict(self._update_progress)

        def _set_stage(stage: str, message: str, *, running: bool = True, restarting: bool = False, ok: Optional[bool] = None, error: Optional[str] = None) -> None:
            with self._update_lock:
                self._update_progress = {
                    "running": running,
                    "stage": stage,
                    "target_version": req_v,
                    "restarting": restarting,
                    "ok": ok,
                    "message": message,
                    "error": error,
                }

        def _update_worker() -> None:
            swapped = False
            try:
                st_sums, sums_bytes = self._update_fetch_fn(sums_url, MAX_RELEASE_SUMS_BYTES, 12.0)
                if st_sums != 200:
                    raise RuntimeError(f"Failed to download SHA256SUMS.txt (HTTP {st_sums}).")
                st_zip, zip_bytes = self._update_fetch_fn(zip_url, MAX_RELEASE_ZIP_BYTES, 25.0)
                if st_zip != 200:
                    raise RuntimeError(f"Failed to download release archive (HTTP {st_zip}).")

                _set_stage("verifying", f"Verifying SHA-256 checksums for v{req_v}...")
                extracted = _verify_and_extract_release_bundle(
                    target_version=req_v,
                    zip_bytes=zip_bytes,
                    sums_bytes=sums_bytes,
                    expected_zip_api_sha256=zip_api_sha,
                    expected_sums_api_sha256=sums_api_sha,
                )

                _set_stage("self_check", f"Running isolated sandbox boot check for v{req_v}...")
                _run_staged_self_check(self.app_dir, extracted, target_version=req_v)

                _set_stage("swapping", f"Saving .prev backups and installing v{req_v}...")
                swap_info = _atomic_swap_release_files(
                    app_dir=self.app_dir,
                    extracted_files=extracted,
                    from_version=APP_VERSION,
                    target_version=req_v,
                )
                swapped = True
                self.diagnostics.record(
                    "INFO",
                    "updater",
                    "update_swapped_ready_for_takeover",
                    {"from": APP_VERSION, "to": req_v, **swap_info},
                )
                self.bug_buffer.flush()

                # Allow the incoming vX.Y.Z takeover process to call POST /api/shutdown cleanly
                self._upgraded_to_version = req_v
                self.jobs.mark_update_takeover_ready()
                _set_stage(
                    "restarting",
                    f"Restarting PnL Journal into v{req_v} on 127.0.0.1:{self.bound_port}...",
                    running=True,
                    restarting=True,
                    ok=True,
                )

                proc = self._update_spawn_fn(
                    self.bound_port,
                    self.db.db_path,
                    self.log_path,
                    self.app_dir,
                )

                # Old-server safety watchdog: if we are still alive (not shut down) after 20s or child died early,
                # restore `.prev` automatically so the installation never stays half-pending!
                def _takeover_watchdog() -> None:
                    deadline = time.monotonic() + 20.0
                    while time.monotonic() < deadline:
                        if self.jobs.is_closing():
                            return
                        if proc is not None and hasattr(proc, "poll") and proc.poll() not in (None, 0):
                            break
                        time.sleep(0.2)
                    if not self.jobs.is_closing():
                        _rollback_pending_update_state(
                            self.app_dir,
                            f"Takeover process did not complete shutdown of v{APP_VERSION}",
                        )
                        self._upgraded_to_version = None
                        self.jobs.finish_update()
                        _set_stage(
                            "error",
                            "Restart handoff did not complete — automatically restored previous .prev files.",
                            running=False,
                            restarting=False,
                            ok=False,
                            error="Restart handoff failed; automatically rolled back to previous version.",
                        )

                threading.Thread(target=_takeover_watchdog, name="JournalUpdateWatchdog", daemon=True).start()
            except Exception as exc:
                if swapped:
                    _rollback_pending_update_state(self.app_dir, f"Post-swap error ({type(exc).__name__})")
                self._upgraded_to_version = None
                self.jobs.finish_update()
                clean_err = _redact_sensitive(str(exc))
                self.diagnostics.record(
                    "ERROR",
                    "updater",
                    "apply_update_failed",
                    {"target_version": req_v, "error": clean_err},
                    tb_text=traceback.format_exc(),
                )
                self.bug_buffer.record_bug_signature(
                    "updater_error",
                    type(exc).__name__,
                    _extract_safe_app_location(exc.__traceback__),
                    "/api/update/apply",
                    flush_now=True,
                )
                _set_stage(
                    "error",
                    f"Update aborted safely (no user data affected): {clean_err}",
                    running=False,
                    restarting=False,
                    ok=False,
                    error=clean_err,
                )

        threading.Thread(target=_update_worker, name=f"JournalUpdater-{req_v}", daemon=True).start()
        return 202, {"ok": True, "progress": prog_snap}

    def maybe_trigger_daily_auto_bug_report_async(self) -> None:
        """Fast non-blocking check: spawns a quiet-inbox daily report thread ONLY when
        the user explicitly opted into schema v1, a relay URL is configured, >=1 unsent
        signature exists, and no update/shutdown is active."""
        if self.jobs.is_closing() or self.jobs.is_updating():
            return
        pref_bundle = self.read_user_preferences_and_relay()
        if not pref_bundle["preferences"]["auto_send_daily_bug_report"] or not pref_bundle["relay_configured"]:
            return
        summary = self.bug_buffer.get_summary_counts()
        if int(summary.get("unsent_signatures") or 0) <= 0:
            return
        relay_url = pref_bundle["relay_url"]
        mode_s = str(self.get_broker_mode().get("mode") or "csv_only")

        def _bg_daily_send() -> None:
            self.bug_buffer.maybe_send_daily_auto_report(
                db=self.db,
                broker_mode=mode_s,
                relay_url=relay_url,
                post_fn=self._bug_report_post_fn,
            )

        threading.Thread(target=_bg_daily_send, name="JournalDailyBugReport", daemon=True).start()

    def _parse_ai_review_doc(
        self,
        doc: Dict[str, Any],
        *,
        include_raw_secrets: bool = False,
    ) -> Tuple[Dict[str, Any], Dict[str, str]]:
        """Normalizes the `ai_review` block from an already-loaded config dict into a strictly
        secret-redacted public config snapshot plus (optionally) a separate raw-key dict for
        single-snapshot inference. Raw API keys are NEVER placed in the public snapshot."""
        ai_raw = doc.get("ai_review")
        if not isinstance(ai_raw, dict):
            ai_raw = {}

        enabled = ai_raw.get("enabled") is True
        mask_dollars = ai_raw.get("mask_dollars") is True
        preview_before_send = ai_raw.get("preview_before_send") is not False
        raw_rules = ai_raw.get("trading_rules")
        clean_rules = ""
        if isinstance(raw_rules, str):
            clean_rules = _strip_control_and_bidi(
                raw_rules.replace("\r\n", "\n").replace("\r", "\n"),
                allow_newlines=True,
            ).strip()[:MAX_TRADING_RULES_CHARS]

        act_prov = str(ai_raw.get("active_provider") or ai_raw.get("provider") or "handoff").strip().lower()
        if act_prov not in ALLOWED_AI_CONFIG_PROVIDERS:
            act_prov = "handoff"

        raw_provs = ai_raw.get("providers") if isinstance(ai_raw.get("providers"), dict) else {}
        out_provs: Dict[str, Dict[str, Any]] = {}
        raw_secrets_out: Dict[str, str] = {}

        for p_key in ("gemini", "anthropic", "openai"):
            p_doc = raw_provs.get(p_key) if isinstance(raw_provs.get(p_key), dict) else {}
            p_mod_raw = p_doc.get("model")
            p_mod = _strip_control_and_bidi(str(p_mod_raw or "")).strip()[:120] if isinstance(p_mod_raw, str) else ""
            raw_api_val = p_doc.get("api_key")
            p_api = raw_api_val if isinstance(raw_api_val, str) else ""
            has_key = bool(p_api.strip())
            key_valid = bool(p_api and _AI_API_KEY_RE.fullmatch(p_api))
            if key_valid:
                try:
                    _check_ai_api_key_provider_mismatch(p_api, p_key)
                except ValueError:
                    key_valid = False
            out_provs[p_key] = {
                "model": p_mod,
                "has_api_key": has_key,
                "api_key_masked": mask_key_tail(p_api.strip()) if has_key else "",
                "api_key_valid": key_valid if has_key else False,
            }
            if include_raw_secrets and has_key:
                raw_secrets_out[p_key] = p_api

        for l_key in ("ollama", "lmstudio"):
            l_doc = raw_provs.get(l_key) if isinstance(raw_provs.get(l_key), dict) else {}
            l_mod_raw = l_doc.get("model")
            l_mod = _strip_control_and_bidi(str(l_mod_raw or "")).strip()[:120] if isinstance(l_mod_raw, str) else ""
            l_url_raw = l_doc.get("base_url")
            l_url_err: Optional[str] = None
            try:
                norm_url, _, _ = _validate_local_loopback_url(l_url_raw, l_key)
            except ValueError as ve:
                norm_url = _default_local_base_url(l_key)
                l_url_err = str(ve)
            out_provs[l_key] = {
                "model": l_mod,
                "base_url": norm_url,
                "base_url_error": l_url_err,
            }

        active_ready = False
        active_model = ""
        missing_reason = ""
        active_label = _AI_PROVIDER_DISPLAY_LABELS.get(act_prov, act_prov)

        if act_prov == "handoff":
            missing_reason = "Thread Handoff mode is active — select a Local or Cloud provider in AI Settings to enable 1-click generation."
        elif act_prov in AI_LOCAL_PROVIDERS:
            lp = out_provs[act_prov]
            active_model = lp["model"]
            if lp.get("base_url_error"):
                missing_reason = f"Local base URL in config is invalid — fix it in Settings > AI Review."
            elif not active_model:
                missing_reason = f"Select or enter a local model name for {active_label} in Settings > AI Review."
            else:
                try:
                    active_model = _normalize_and_validate_ai_model(act_prov, active_model, required=True)
                    active_ready = True
                except ValueError:
                    missing_reason = f"Configured model name for {active_label} is invalid — update it in Settings > AI Review."
        elif act_prov in AI_CLOUD_PROVIDERS:
            cp = out_provs[act_prov]
            active_model = cp["model"]
            if not cp["has_api_key"]:
                missing_reason = f"Save a {active_label} API key in Settings > AI Review to enable 1-click generation."
            elif not cp["api_key_valid"]:
                missing_reason = f"Saved {active_label} API key has invalid characters — re-enter it in Settings > AI Review."
            elif not active_model:
                missing_reason = f"Enter or choose a model ID for {active_label} in Settings > AI Review."
            else:
                try:
                    active_model = _normalize_and_validate_ai_model(act_prov, active_model, required=True)
                    active_ready = True
                except ValueError:
                    missing_reason = f"Configured model ID for {active_label} is invalid — update it in Settings > AI Review."

        public_cfg = {
            "enabled": enabled,
            "mask_dollars": mask_dollars,
            "preview_before_send": preview_before_send,
            "trading_rules": clean_rules,
            "has_trading_rules": bool(clean_rules),
            "active_provider": act_prov,
            "active_provider_label": active_label,
            "active_provider_ready": active_ready,
            "active_model": active_model,
            "active_provider_missing_reason": missing_reason,
            "providers": out_provs,
            "config_error": None,
        }
        return public_cfg, raw_secrets_out

    def _default_ai_review_config(self, config_error: Optional[str] = None) -> Dict[str, Any]:
        cfg, _ = self._parse_ai_review_doc({}, include_raw_secrets=False)
        cfg["config_error"] = config_error
        return cfg

    def read_ai_review_config(self) -> Dict[str, Any]:
        """Reads `ai_review` block from `~/pnl_journal_config.json` strictly fail-closed:
        - Returns `enabled: False` defaults with ZERO disk writes when config is absent.
        - Returns `enabled: False` + `config_error` (without crashing or wiping) if JSON is corrupt.
        - Never exposes raw `api_key` values in returned dictionaries."""
        if not os.path.isfile(self.journal_config_path):
            return self._default_ai_review_config(config_error=None)
        try:
            doc = read_journal_config_strict(self.journal_config_path)
        except Exception as exc:
            return self._default_ai_review_config(config_error=_redact_sensitive(str(exc)))
        cfg, _ = self._parse_ai_review_doc(doc, include_raw_secrets=False)
        return cfg

    def read_ai_review_snapshot_strict_for_inference(self) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, str]]:
        """Reads `~/pnl_journal_config.json` ONCE strictly for `/api/ai-review/generate` so
        gating, provider/model/key selection, masking, rules, and redaction canaries all share
        one atomic snapshot (raising `RuntimeError` if the config file is unreadable/corrupt)."""
        doc = read_journal_config_strict(self.journal_config_path)
        cfg, raw_secrets = self._parse_ai_review_doc(doc, include_raw_secrets=True)
        return doc, cfg, raw_secrets

    def collect_known_redaction_tokens(
        self,
        *,
        journal_doc_override: Optional[Dict[str, Any]] = None,
    ) -> Tuple[List[str], List[str], List[str]]:
        """Collects `(known_secrets, known_account_tokens, canary_secrets)` from local configs,
        token files (read-only one-shot), and SQLite account catalog so free-text scrubbing and
        the final prompt canary catch any accidental credential or account-ID paste.
        When `journal_doc_override` is supplied (by `/api/ai-review/generate`), reuses that single
        strictly-loaded snapshot instead of re-reading `journal_config_path`."""
        secrets_set: set[str] = set()
        canaries_set: set[str] = set()
        acct_tokens_set: set[str] = set()

        def _add_secret(val: Any, is_canary: bool = True) -> None:
            s = str(val or "").strip()
            if len(s) >= 5:
                secrets_set.add(s)
                if is_canary and len(s) >= 6:
                    canaries_set.add(s)

        def _scan_config_doc(c_doc: Dict[str, Any]) -> None:
            brokers = c_doc.get("brokers") if isinstance(c_doc.get("brokers"), dict) else {}
            for b_name in ("SCHWAB", "WEBULL"):
                b_doc = brokers.get(b_name) if isinstance(brokers.get(b_name), dict) else {}
                _add_secret(b_doc.get("app_key"), is_canary=True)
                _add_secret(b_doc.get("app_secret"), is_canary=True)
                _add_secret(b_doc.get("selected_account_id"), is_canary=True)
                cached_a = b_doc.get("cached_accounts")
                if isinstance(cached_a, list):
                    for item in cached_a:
                        if isinstance(item, dict):
                            _add_secret(item.get("id"), is_canary=True)
                            _add_secret(item.get("hashValue"), is_canary=True)
                            if item.get("account"):
                                acct_tokens_set.add(str(item["account"]).strip())
                            if item.get("label"):
                                acct_tokens_set.add(str(item["label"]).strip())
            ai_d = c_doc.get("ai_review") if isinstance(c_doc.get("ai_review"), dict) else {}
            _add_secret(ai_d.get("api_key"), is_canary=True)
            provs = ai_d.get("providers") if isinstance(ai_d.get("providers"), dict) else {}
            for p_doc in provs.values():
                if isinstance(p_doc, dict):
                    _add_secret(p_doc.get("api_key"), is_canary=True)

        if journal_doc_override is not None:
            _scan_config_doc(journal_doc_override)
        elif self.journal_config_path and os.path.isfile(self.journal_config_path):
            try:
                _scan_config_doc(_read_json_one_shot(self.journal_config_path))
            except Exception:
                pass

        # Scan BOTH ~/.pnl_enforcer/ and ~/ Enforcer config/token locations (plus explicit overrides)
        # so secrets in a non-preferred file never escape AI prompt redaction (H5).
        enf_cfg_scan: List[str] = []
        if self._explicit_enforcer_config_path:
            enf_cfg_scan.append(self._explicit_enforcer_config_path)
        else:
            enf_cfg_scan.extend(list_enforcer_candidate_paths("enforcer_config.json"))
        for cfg_p in enf_cfg_scan:
            if cfg_p and os.path.isfile(cfg_p):
                try:
                    _scan_config_doc(_read_json_one_shot(cfg_p))
                except Exception:
                    pass

        tok_scan: List[str] = [self.journal_token_path]
        if self._explicit_enforcer_token_path:
            tok_scan.append(self._explicit_enforcer_token_path)
        else:
            tok_scan.extend(list_enforcer_candidate_paths("schwab_token.json"))
        for tok_p in tok_scan:
            if tok_p and os.path.isfile(tok_p):
                try:
                    t_doc = _read_json_one_shot(tok_p)
                except Exception:
                    t_doc = {}
                inner = t_doc.get("token") if isinstance(t_doc.get("token"), dict) else t_doc
                if isinstance(inner, dict):
                    _add_secret(inner.get("access_token"), is_canary=True)
                    _add_secret(inner.get("refresh_token"), is_canary=True)

        try:
            catalog, _ = self.build_accounts_catalog()
            for entry in catalog:
                ak = str(entry.get("account") or "").strip()
                al = str(entry.get("label") or "").strip()
                if ak and ak not in ("ALL", "SCHWAB", "WEBULL"):
                    acct_tokens_set.add(ak)
                if al and al not in ("All Accounts", "All Schwab Accounts", "All Webull Accounts", "Schwab", "Webull"):
                    acct_tokens_set.add(al)
                    m_paren = re.search(r"\(([^)]+)\)", al)
                    if m_paren and len(m_paren.group(0)) >= 5:
                        acct_tokens_set.add(m_paren.group(0))
        except Exception:
            pass

        return sorted(secrets_set), sorted(acct_tokens_set), sorted(canaries_set)

    def build_settings_snapshot(self) -> Dict[str, Any]:
        """Builds a secret-redacted settings state snapshot for `GET /api/settings`."""
        with self._settings_lock:
            mode_info = self.reload_adapters()
            sc_status = self.schwab_adapter.get_status()
            wb_status = self.webull_adapter.get_status()

        conn = self.db._connect()
        try:
            ex_cnt = int((conn.execute("SELECT COUNT(*) AS c FROM executions").fetchone() or {"c": 0})["c"] or 0)
            tr_cnt = int(
                (conn.execute("SELECT COUNT(*) AS c FROM trades WHERE status = 'CLOSED' AND is_excluded = 0").fetchone() or {"c": 0})["c"]
                or 0
            )
            excl_cnt = int((conn.execute("SELECT COUNT(*) AS c FROM trades WHERE is_excluded = 1").fetchone() or {"c": 0})["c"] or 0)
        finally:
            conn.close()

        pref_bundle = self.read_user_preferences_and_relay()
        disabled_set = set(pref_bundle["preferences"]["disabled_sync_accounts"])
        disc_cache = pref_bundle["discovered_accounts_cache"]
        accounts_cat, _ = self.build_accounts_catalog()

        sc_meta = mode_info["standalone_schwab"]
        wb_meta = mode_info["standalone_webull"]
        raw_sc_accts = sc_status.get("accounts") if isinstance(sc_status.get("accounts"), list) else []
        raw_wb_accts = wb_status.get("accounts") if isinstance(wb_status.get("accounts"), list) else []

        sc_configured = bool(
            (mode_info["use_enforcer_credentials"] and mode_info["enforcer_detected"])
            or sc_meta["has_app_key"]
            or sc_meta["has_token_file"]
            or sc_status.get("ready")
            or raw_sc_accts
        )
        wb_configured = bool(
            (mode_info["use_enforcer_credentials"] and mode_info["enforcer_detected"])
            or wb_meta["has_app_key"]
            or wb_status.get("ready")
            or raw_wb_accts
        )

        def _format_broker_accts(
            is_cfg: bool,
            live_list: Sequence[Dict[str, Any]],
            cached_list: Sequence[Dict[str, str]],
        ) -> List[Dict[str, Any]]:
            if not is_cfg:
                return []
            chosen_src: Sequence[Dict[str, Any]] = cached_list if cached_list else live_list
            out_a: List[Dict[str, Any]] = []
            seen_a: set[str] = set()
            for item in chosen_src:
                if isinstance(item, dict) and item.get("account"):
                    ak = str(item["account"]).strip().upper()
                    if ak and ak not in seen_a:
                        seen_a.add(ak)
                        out_a.append(
                            {
                                "account": ak,
                                "label": str(item.get("label") or ak),
                                "sync_enabled": (ak not in disabled_set),
                            }
                        )
            return out_a

        sc_accounts = _format_broker_accts(sc_configured, raw_sc_accts, disc_cache.get("SCHWAB", []))
        wb_accounts = _format_broker_accts(wb_configured, raw_wb_accts, disc_cache.get("WEBULL", []))
        swing_snap = self.db.get_swing_rules_snapshot(limit=80)

        upd_snap = self.get_update_status_snapshot()
        cached_chk = upd_snap["cached_check"]
        bug_summary = self.bug_buffer.get_summary_counts()
        ai_cfg = self.read_ai_review_config()

        return {
            "app_version": APP_VERSION,
            "bound_port": self.bound_port,
            "mode": mode_info["mode"],
            "enforcer_detected": mode_info["enforcer_detected"],
            "enforcer_config_display_path": _format_display_path_privacy_safe(mode_info["enforcer_config_path"]),
            "migration_notices": list(self.migration_notices),
            "use_enforcer_credentials": mode_info["use_enforcer_credentials"],
            "broker_sync_configured": bool(
                mode_info["broker_sync_configured"]
                or sc_status.get("ready")
                or wb_status.get("ready")
            ),
            "journal_config_error": mode_info["journal_config_error"],
            "repo_url": GITHUB_REPO_HTML_URL,
            "issues_url": GITHUB_ISSUES_NEW_URL,
            "support_url": SUPPORT_BUYMEACOFFEE_URL,
            "preferences": pref_bundle["preferences"],
            "accounts": accounts_cat,
            "swing_rules": swing_snap,
            "ai_review": ai_cfg,
            "updater": {
                "git_checkout_detected": upd_snap["git_checkout_detected"],
                "last_rollback_notice": upd_snap["last_rollback_notice"],
                "progress": upd_snap["progress"],
                "cached_check": self._strip_internal_update_fields(cached_chk) if cached_chk else None,
            },
            "bug_reporting": {
                "relay_configured": pref_bundle["relay_configured"],
                "relay_host": pref_bundle["relay_host"],
                "relay_error": pref_bundle["relay_error"],
                "schema_version": BUG_REPORT_SCHEMA_VERSION,
                **bug_summary,
            },
            "database": {
                "display_path": _format_display_path_privacy_safe(self.db.db_path),
                "executions_count": ex_cnt,
                "closed_trades_count": tr_cnt,
                "excluded_trades_count": excl_cnt,
            },
            "schwab": {
                "status": sc_status,
                "has_app_key": sc_meta["has_app_key"],
                "app_key_masked": sc_meta["app_key_masked"],
                "has_app_secret": sc_meta["has_app_secret"],
                "callback_url": sc_meta["callback_url"],
                "has_token_file": sc_meta["has_token_file"],
                "oauth_pending": self.has_active_pending_oauth(),
                "accounts": sc_accounts,
            },
            "webull": {
                "status": wb_status,
                "has_app_key": wb_meta["has_app_key"],
                "app_key_masked": wb_meta["app_key_masked"],
                "has_app_secret": wb_meta["has_app_secret"],
                "accounts": wb_accounts,
            },
        }


def make_request_handler(ctx: JournalAppContext):
    class JournalRequestHandler(http.server.BaseHTTPRequestHandler):
        server_version = "PnLJournal/2.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            # Quiet low-noise localhost logging; suppress normal 200 poll chatter
            pass

        def _send_security_headers(self) -> None:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                "connect-src 'self'; font-src 'self'; object-src 'none'; "
                "base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")

        def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self._send_security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, status: int, html_text: str) -> None:
            raw = html_text.encode("utf-8")
            self.send_response(status)
            self._send_security_headers()
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _drain_small_request_body_on_reject(self, max_drain: int = 65_536) -> None:
            """Drains small (`<= 64 KB`) unread `POST` bodies before sending an early `403`/`404`
            so Windows Winsock closes with a clean `FIN` (preserving the HTTP status/JSON for `fetch()`)
            rather than a TCP `RST` (`WinError 10054`), while cutting off oversized bodies immediately."""
            if getattr(self, "command", "GET") == "GET":
                return
            length_s = self.headers.get("Content-Length") or "0"
            try:
                length = int(length_s)
            except ValueError:
                return
            if 0 < length <= max_drain:
                try:
                    self.connection.settimeout(0.5)
                    self.rfile.read(length)
                except Exception:
                    self.close_connection = True
            elif length > max_drain:
                self.close_connection = True

        def _verify_host_and_origin(self) -> bool:
            host_hdr = (self.headers.get("Host") or "").strip().lower()
            allowed_hosts = {f"127.0.0.1:{ctx.bound_port}", "127.0.0.1"}
            if host_hdr not in allowed_hosts:
                self._drain_small_request_body_on_reject()
                self._send_json(403, {"ok": False, "error": "Forbidden Host header (strictly 127.0.0.1 only)"})
                return False

            origin_hdr = (self.headers.get("Origin") or "").strip().lower()
            if origin_hdr and origin_hdr != f"http://127.0.0.1:{ctx.bound_port}":
                self._drain_small_request_body_on_reject()
                self._send_json(403, {"ok": False, "error": "Forbidden Origin header"})
                return False
            return True

        def _verify_api_token(self) -> bool:
            tok = (self.headers.get("X-Journal-Token") or "").strip()
            if not tok or not secrets.compare_digest(tok.encode("utf-8"), ctx.csrf_token.encode("utf-8")):
                self._drain_small_request_body_on_reject()
                self._send_json(403, {"ok": False, "error": "Missing or invalid X-Journal-Token"})
                return False
            return True

        def _read_json_body(self, max_bytes: int = MAX_JSON_BODY_DEFAULT, timeout_sec: float = 10.0) -> Optional[Dict[str, Any]]:
            try:
                self.connection.settimeout(timeout_sec)
            except Exception:
                pass
            length_s = self.headers.get("Content-Length") or "0"
            try:
                length = int(length_s)
            except ValueError:
                self._send_json(400, {"ok": False, "error": "Invalid Content-Length"})
                return None
            if length < 0 or length > max_bytes:
                self.close_connection = True
                self._send_json(
                    413,
                    {"ok": False, "error": f"Request payload too large (limit {max_bytes // 1_000_000} MB)"},
                )
                return None
            try:
                raw = self.rfile.read(length) if length > 0 else b"{}"
            except socket.timeout:
                self.close_connection = True
                self._send_json(408, {"ok": False, "error": "Request body read timed out"})
                return None
            try:
                obj = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json(400, {"ok": False, "error": "Malformed JSON body"})
                return None
            if not isinstance(obj, dict):
                self._send_json(400, {"ok": False, "error": "Expected JSON object body"})
                return None
            return obj

        def do_GET(self) -> None:
            if not self._verify_host_and_origin():
                return

            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            def _q(key: str, default: str = "") -> str:
                vals = qs.get(key)
                return vals[0].strip() if vals else default

            if path in ("/", "/index.html"):
                html_out = (
                    DASHBOARD_HTML_TEMPLATE
                    .replace("__CSRF_TOKEN_HTML__", html.escape(ctx.csrf_token, quote=True))
                    .replace("__CSRF_TOKEN_JSON__", json.dumps(ctx.csrf_token))
                    .replace("__APP_SIGNATURE_JSON__", json.dumps(APP_SIGNATURE))
                    .replace("__APP_VERSION_JSON__", json.dumps(APP_VERSION))
                    .replace("__DB_ID_JSON__", json.dumps(ctx.db_id))
                )
                self._send_html(200, html_out)
                return

            if path == "/favicon.ico":
                self.send_response(204)
                self._send_security_headers()
                self.end_headers()
                return

            if path == "/api/ping":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "app": APP_SIGNATURE,
                        "version": APP_VERSION,
                        "db_id": ctx.db_id,
                        "build_id": ctx.build_id,
                        "closing": ctx.jobs.is_closing(),
                    },
                )
                return

            if not path.startswith("/api/"):
                self._send_json(404, {"ok": False, "error": "Not found"})
                return

            if not self._verify_api_token():
                return

            try:
                if path == "/api/bootstrap":
                    self._handle_bootstrap(account=_q("account") or None)
                elif path == "/api/settings":
                    self._send_json(200, {"ok": True, "settings": ctx.build_settings_snapshot()})
                elif path == "/api/changelog":
                    cl_doc = parse_local_changelog_latest(ctx.app_dir)
                    pref_b = ctx.read_user_preferences_and_relay()
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "version": cl_doc["version"],
                            "date": cl_doc["date"],
                            "friendly_summary": cl_doc["friendly_summary"],
                            "detailed_summary": cl_doc["detailed_summary"],
                            "has_structured_sections": cl_doc["has_structured_sections"],
                            "release_url": f"{GITHUB_REPO_HTML_URL}/releases/tag/v{cl_doc['version']}",
                            "repo_url": GITHUB_REPO_HTML_URL,
                            "support_url": SUPPORT_BUYMEACOFFEE_URL,
                            "hide_support_prompt": pref_b["preferences"]["hide_support_prompt"],
                        },
                    )
                elif path == "/api/update/status":
                    snap_u = ctx.get_update_status_snapshot()
                    cached_u = snap_u["cached_check"]
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "progress": snap_u["progress"],
                            "cached_check": ctx._strip_internal_update_fields(cached_u) if cached_u else None,
                            "git_checkout_detected": snap_u["git_checkout_detected"],
                            "last_rollback_notice": snap_u["last_rollback_notice"],
                        },
                    )
                elif path == "/api/job-status":
                    self._send_json(200, {"ok": True, "job": ctx.jobs.get_state()})
                elif path == "/api/schwab-status":
                    ctx.ensure_adapters_current()
                    self._send_json(200, {"ok": True, "schwab": ctx.schwab_adapter.get_status()})
                elif path == "/api/broker-status":
                    ctx.ensure_adapters_current()
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "schwab": ctx.schwab_adapter.get_status(),
                            "webull": ctx.webull_adapter.get_status(),
                        },
                    )
                elif path == "/api/calendar":
                    today_s = now_et_date_str()
                    yr = int(_q("year", today_s[:4]))
                    mo = int(_q("month", str(int(today_s[5:7]))))
                    if mo < 1 or mo > 12 or yr < 2000 or yr > 2100:
                        self._send_json(400, {"ok": False, "error": "Invalid year or month"})
                        return
                    data = ctx.db.get_calendar_month(
                        year=yr,
                        month=mo,
                        symbol=_q("symbol") or None,
                        date_from=_q("from") or None,
                        date_to=_q("to") or None,
                        pnl_mode=_q("pnl_mode", "net"),
                        account=_q("account") or None,
                    )
                    self._send_json(200, {"ok": True, **data})
                elif path.startswith("/api/day/"):
                    date_s = path[len("/api/day/"):].strip("/")
                    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", date_s):
                        self._send_json(400, {"ok": False, "error": "Invalid date format (expected YYYY-MM-DD)"})
                        return
                    dt.date.fromisoformat(date_s)
                    scratch_t = float(_q("scratch_threshold", "0") or 0.0)
                    data = ctx.db.get_day_detail(
                        trade_date_et=date_s,
                        symbol=_q("symbol") or None,
                        pnl_mode=_q("pnl_mode", "net"),
                        scratch_threshold=scratch_t,
                        account=_q("account") or None,
                    )
                    self._send_json(200, {"ok": True, **data})
                elif path == "/api/stats":
                    scratch_t = float(_q("scratch_threshold", "0") or 0.0)
                    data = ctx.db.get_detailed_stats(
                        symbol=_q("symbol") or None,
                        year=_q("year") or None,
                        date_from=_q("from") or None,
                        date_to=_q("to") or None,
                        pnl_mode=_q("pnl_mode", "net"),
                        scratch_threshold=scratch_t,
                        account=_q("account") or None,
                    )
                    self._send_json(200, {"ok": True, **data})
                elif path == "/api/swing-rules":
                    self._send_json(200, {"ok": True, **ctx.db.get_swing_rules_snapshot(limit=80)})
                elif path == "/api/ai-reviews":
                    ai_cfg_g = ctx.read_ai_review_config()
                    if not ai_cfg_g["enabled"]:
                        self._send_json(
                            403,
                            {
                                "ok": False,
                                "code": "ai_review_disabled",
                                "error": "AI Review is currently turned OFF — enable it in Settings > AI Review (Optional) first.",
                            },
                        )
                        return
                    data = ctx.db.list_ai_reviews(
                        scope_type=_q("scope_type", "session"),
                        trade_date_et=_q("date") or None,
                        year=_q("year") or None,
                        date_from=_q("from") or None,
                        date_to=_q("to") or None,
                        account=_q("account") or None,
                        symbol=_q("symbol") or None,
                        pnl_mode=_q("pnl_mode", "net"),
                        scratch_threshold=_q("scratch_threshold", "0"),  # type: ignore[arg-type]
                        limit=_q("limit", "30"),  # type: ignore[arg-type]
                    )
                    self._send_json(200, {"ok": True, **data})
                else:
                    self._send_json(404, {"ok": False, "error": f"Unknown endpoint: {path}"})
            except ValueError as ve:
                self._send_json(400, {"ok": False, "error": _redact_sensitive(str(ve))})
            except Exception as exc:
                ctx.diagnostics.record(
                    "ERROR",
                    "http_get",
                    "unhandled_exception",
                    {"route": _normalize_api_route_for_bug_signature(path), "exc_type": type(exc).__name__},
                    tb_text=traceback.format_exc(),
                )
                ctx.bug_buffer.record_bug_signature(
                    "http_5xx",
                    type(exc).__name__,
                    _extract_safe_app_location(exc.__traceback__),
                    path,
                    flush_now=True,
                )
                self._send_json(
                    500,
                    {"ok": False, "error": _redact_sensitive(f"Server error: {type(exc).__name__}: {exc}")},
                )

        def do_POST(self) -> None:
            if not self._verify_host_and_origin():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if not path.startswith("/api/"):
                self._drain_small_request_body_on_reject()
                self._send_json(404, {"ok": False, "error": "Not found"})
                return
            if not self._verify_api_token():
                return

            # Path-routed body caps + pre-body single-flight check on large CSV upload endpoint
            if path == "/api/import-csv-files":
                cur_job = ctx.jobs.get_state()
                if ctx.jobs.is_closing() or ctx.jobs.is_updating() or cur_job["running"]:
                    self._drain_small_request_body_on_reject()
                    self.close_connection = True
                    msg = (
                        "Server is shutting down."
                        if ctx.jobs.is_closing()
                        else "Another import, sync, or update operation is already running."
                    )
                    self._send_json(409, {"ok": False, "error": msg, "job": cur_job})
                    return
                body = self._read_json_body(max_bytes=MAX_JSON_BODY_CSV_UPLOAD, timeout_sec=20.0)
            else:
                body = self._read_json_body(max_bytes=MAX_JSON_BODY_DEFAULT, timeout_sec=10.0)

            if body is None:
                return

            try:
                if path == "/api/shutdown":
                    accepted, snap = ctx.jobs.begin_shutdown()
                    if not accepted:
                        is_ai_only = bool(snap.get("ai_generation_running")) and not bool(snap.get("running"))
                        is_upd_only = (
                            bool(snap.get("updating"))
                            and not bool(snap.get("running"))
                            and not bool(snap.get("ai_generation_running"))
                        )
                        if is_upd_only:
                            err_code = "update_in_progress"
                            err_msg = "Cannot shut down while an application update is actively running."
                        elif is_ai_only:
                            err_code = "ai_generation_running"
                            err_msg = "Cannot shut down while an AI coaching review is actively generating."
                        else:
                            err_code = "job_running"
                            err_msg = "Cannot shut down while a CSV import or broker sync job is actively running."
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "code": err_code,
                                "error": err_msg,
                                "job": snap,
                            },
                        )
                        return
                    ctx.cancel_active_folder_picker()
                    ctx.bug_buffer.flush()
                    self.close_connection = True
                    self._send_json(200, {"ok": True, "shutting_down": True})
                    try:
                        self.wfile.flush()
                    except Exception:
                        pass
                    if ctx.log_path:
                        _append_journal_log(
                            f"Graceful shutdown requested on 127.0.0.1:{ctx.bound_port} (v{APP_VERSION}).",
                            log_path=ctx.log_path,
                        )
                    srv_ref = self.server

                    def _deferred_stop() -> None:
                        time.sleep(0.08)
                        try:
                            srv_ref.shutdown()
                        except Exception:
                            pass

                    threading.Thread(target=_deferred_stop, name="JournalServerShutdown", daemon=True).start()
                    return

                elif path == "/api/pick-folder":
                    raw_init = _strip_matching_quotes(str(body.get("initial_dir") or "").strip())
                    init_dir = "" if _is_unc_path(raw_init) else _normalize_local_folder_input(raw_init)
                    if not init_dir or not os.path.isdir(init_dir):
                        dl_dir = os.path.join(os.path.expanduser("~"), "Downloads")
                        init_dir = dl_dir if os.path.isdir(dl_dir) else os.path.expanduser("~")
                    if not ctx._folder_picker_lock.acquire(blocking=False):
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "code": "folder_picker_busy",
                                "error": "A folder selection window is already open — check your active monitor or taskbar.",
                            },
                        )
                        return
                    try:
                        chosen = ctx.folder_picker_fn(init_dir)
                    except FolderPickerTimeout:
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "folder_path": None,
                                "timed_out": True,
                                "timeout_sec": FOLDER_PICKER_TIMEOUT_SEC,
                            },
                        )
                        return
                    except FolderPickerUnavailable:
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "folder_path": None,
                                "unavailable": True,
                            },
                        )
                        return
                    finally:
                        ctx._folder_picker_lock.release()
                    out_folder: Optional[str] = None
                    if chosen:
                        out_folder = chosen if _is_unc_path(chosen) else (_normalize_local_folder_input(chosen) or chosen)
                    self._send_json(200, {"ok": True, "folder_path": out_folder})

                elif path.startswith("/api/settings/"):
                    self._handle_settings_post(path, body)

                elif path == "/api/sniff-csv-heads":
                    raw_heads = body.get("heads")
                    if not isinstance(raw_heads, list) or len(raw_heads) > MAX_UPLOAD_FILES:
                        self._send_json(400, {"ok": False, "error": "Invalid heads list"})
                        return
                    formats_out: List[Dict[str, str]] = []
                    has_wb = False
                    for item in raw_heads:
                        if not isinstance(item, dict):
                            continue
                        safe_name = os.path.basename(str(item.get("name") or "").strip())
                        b64_h = str(item.get("head_b64") or "").strip()
                        try:
                            head_bytes = base64.b64decode(b64_h, validate=True)[:16384] if b64_h else b""
                        except (binascii.Error, ValueError):
                            head_bytes = b""
                        fmt = sniff_csv_format(head_bytes)
                        if fmt == "webull_csv":
                            has_wb = True
                        formats_out.append({"name": safe_name, "format": fmt})
                    self._send_json(200, {"ok": True, "formats": formats_out, "has_webull": has_wb})

                elif path == "/api/inspect-csv-folder":
                    raw_folder = _strip_matching_quotes(str(body.get("folder_path") or "").strip())
                    if not raw_folder:
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "exists": False,
                                "normalized_path": "",
                                "tos_count": 0,
                                "webull_count": 0,
                                "total_csvs": 0,
                                "truncated": False,
                            },
                        )
                        return
                    if _is_unc_path(raw_folder):
                        # Never open outbound SMB connections on input blur; mark truncated=True so multi-account UI stays safe
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "exists": True,
                                "unc_skipped": True,
                                "normalized_path": raw_folder,
                                "tos_count": 0,
                                "webull_count": 0,
                                "total_csvs": 0,
                                "truncated": True,
                            },
                        )
                        return
                    folder_path = _normalize_local_folder_input(raw_folder)
                    if not folder_path or not os.path.isdir(folder_path):
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "exists": False,
                                "normalized_path": "",
                                "relative_rejected": bool(raw_folder and not folder_path),
                                "tos_count": 0,
                                "webull_count": 0,
                                "total_csvs": 0,
                                "truncated": False,
                            },
                        )
                        return
                    counts = _inspect_folder_csv_formats(folder_path)
                    self._send_json(200, {"ok": True, "exists": True, "normalized_path": folder_path, **counts})

                elif path in ("/api/import-csv-folder", "/api/import-tos"):
                    raw_folder = _strip_matching_quotes(str(body.get("folder_path") or "").strip())
                    folder_path = raw_folder if _is_unc_path(raw_folder) else _normalize_local_folder_input(raw_folder)
                    force_rescan = bool(body.get("force_rescan", False))
                    if raw_folder and not folder_path:
                        self._send_json(
                            400,
                            {
                                "ok": False,
                                "error": "Please enter a full absolute folder path (e.g. ~/Downloads or C:\\Trades).",
                            },
                        )
                        return
                    if not folder_path or not os.path.isdir(folder_path):
                        shown_p = _format_display_path_privacy_safe(folder_path) if folder_path else "<empty>"
                        self._send_json(400, {"ok": False, "error": f"Folder not found: {shown_p}"})
                        return
                    wb_acct, gate_err = self._resolve_or_gate_webull_csv_account(
                        explicit_account=body.get("webull_account"),
                        has_webull_fn=lambda: _folder_contains_any_webull_csv(folder_path),
                    )
                    if gate_err is not None:
                        self._send_json(409, gate_err)
                        return
                    assert wb_acct is not None

                    def _run_folder_import() -> Dict[str, Any]:
                        ctx.diagnostics.begin_job_scope()
                        try:
                            self._maybe_rekey_single_webull_default(wb_acct)
                            res = ctx.db.import_csv_folder(
                                folder_path,
                                force_rescan=force_rescan,
                                webull_account=wb_acct,
                            )
                            self._record_import_result_diagnostics(res, "/api/import-csv-folder")
                            return {"ok": True, **res}
                        except Exception as j_exc:
                            ctx.diagnostics.record(
                                "ERROR",
                                "csv_import",
                                "folder_import_crash",
                                {"exc_type": type(j_exc).__name__},
                                tb_text=traceback.format_exc(),
                            )
                            ctx.bug_buffer.record_bug_signature(
                                "job_crash",
                                type(j_exc).__name__,
                                _extract_safe_app_location(j_exc.__traceback__),
                                "/api/import-csv-folder",
                                flush_now=True,
                            )
                            raise
                        finally:
                            ctx.diagnostics.end_job_scope("import_csv_folder")
                            ctx.bug_buffer.flush()
                            ctx.maybe_trigger_daily_auto_bug_report_async()

                    started, snap = ctx.jobs.start_job("import_csv_folder", _run_folder_import)
                    if not started:
                        msg = "Server is shutting down." if ctx.jobs.is_closing() else "Another import or sync job is already running."
                        self._send_json(409, {"ok": False, "error": msg, "job": snap})
                        return
                    self._send_json(202, {"ok": True, "job": snap})

                elif path == "/api/import-csv-files":
                    raw_files = body.get("files")
                    force_rescan = bool(body.get("force_rescan", False))
                    if not isinstance(raw_files, list) or not raw_files:
                        self._send_json(400, {"ok": False, "error": "Please choose at least one .csv file to upload."})
                        return
                    if len(raw_files) > MAX_UPLOAD_FILES:
                        self._send_json(
                            400,
                            {"ok": False, "error": f"Too many files in one upload (max {MAX_UPLOAD_FILES}; use Scan Folder for bulk archives)."},
                        )
                        return

                    decoded_files: List[Tuple[str, bytes]] = []
                    for idx_f, item in enumerate(raw_files, start=1):
                        if not isinstance(item, dict):
                            self._send_json(400, {"ok": False, "error": f"Invalid file entry #{idx_f}"})
                            return
                        safe_name = os.path.basename(str(item.get("name") or "").strip())
                        if not safe_name or not safe_name.lower().endswith(".csv"):
                            self._send_json(
                                400,
                                {"ok": False, "error": f"Only .csv files are supported ({safe_name or f'file #{idx_f}'})."},
                            )
                            return
                        b64_s = item.get("content_b64")
                        if not isinstance(b64_s, str) or not b64_s.strip():
                            self._send_json(400, {"ok": False, "error": f"Empty file content in {safe_name}."})
                            return
                        try:
                            raw_bytes = base64.b64decode(b64_s, validate=True)
                        except (binascii.Error, ValueError):
                            self._send_json(400, {"ok": False, "error": f"Invalid base64 encoding in {safe_name}."})
                            return
                        if len(raw_bytes) == 0:
                            self._send_json(400, {"ok": False, "error": f"File {safe_name} is empty (0 bytes)."})
                            return
                        if len(raw_bytes) > MAX_SINGLE_CSV_BYTES:
                            self._send_json(
                                413,
                                {"ok": False, "error": f"File {safe_name} exceeds 15 MB per-file limit."},
                            )
                            return
                        decoded_files.append((safe_name, raw_bytes))

                    wb_acct, gate_err = self._resolve_or_gate_webull_csv_account(
                        explicit_account=body.get("webull_account"),
                        has_webull_fn=lambda: any(sniff_csv_format(rb) == "webull_csv" for _, rb in decoded_files),
                    )
                    if gate_err is not None:
                        self._send_json(409, gate_err)
                        return
                    assert wb_acct is not None
                    ref_label = (
                        f"upload:{decoded_files[0][0]}"
                        if len(decoded_files) == 1
                        else f"upload:{len(decoded_files)}_files"
                    )

                    def _run_files_import() -> Dict[str, Any]:
                        ctx.diagnostics.begin_job_scope()
                        try:
                            self._maybe_rekey_single_webull_default(wb_acct)
                            res = ctx.db.import_csv_files(
                                files=decoded_files,
                                force_rescan=force_rescan,
                                target_ref=ref_label,
                                webull_account=wb_acct,
                            )
                            self._record_import_result_diagnostics(res, "/api/import-csv-files")
                            return {"ok": True, **res}
                        except Exception as j_exc:
                            ctx.diagnostics.record(
                                "ERROR",
                                "csv_import",
                                "files_import_crash",
                                {"exc_type": type(j_exc).__name__},
                                tb_text=traceback.format_exc(),
                            )
                            ctx.bug_buffer.record_bug_signature(
                                "job_crash",
                                type(j_exc).__name__,
                                _extract_safe_app_location(j_exc.__traceback__),
                                "/api/import-csv-files",
                                flush_now=True,
                            )
                            raise
                        finally:
                            ctx.diagnostics.end_job_scope("import_csv_files")
                            ctx.bug_buffer.flush()
                            ctx.maybe_trigger_daily_auto_bug_report_async()

                    started, snap = ctx.jobs.start_job("import_csv_files", _run_files_import)
                    if not started:
                        msg = "Server is shutting down." if ctx.jobs.is_closing() else "Another import or sync job is already running."
                        self._send_json(409, {"ok": False, "error": msg, "job": snap})
                        return
                    self._send_json(202, {"ok": True, "job": snap})

                elif path == "/api/sync-schwab":
                    lookback = max(1, min(58, int(body.get("lookback_days") or 7)))
                    cur_job = ctx.jobs.get_state()
                    if ctx.jobs.is_closing() or cur_job["running"]:
                        msg = "Server is shutting down." if ctx.jobs.is_closing() else "Another import or sync job is already running."
                        self._send_json(409, {"ok": False, "error": msg, "job": cur_job})
                        return
                    allowed, _ = ctx.filter_brokers_by_cooldown(["SCHWAB"], is_auto=False)
                    if not allowed:
                        self._send_json(
                            429,
                            {"ok": False, "error": "Schwab sync ran just a moment ago — please wait a few seconds."},
                        )
                        return
                    ctx.ensure_adapters_current()
                    pref_sc = ctx.read_user_preferences_and_relay()
                    disabled_sc = set(pref_sc["preferences"]["disabled_sync_accounts"])
                    disc_sc = pref_sc["discovered_accounts_cache"]

                    def _run_sc_only() -> Dict[str, Any]:
                        st_sc_pre = ctx.schwab_adapter.get_status()
                        known_sc_keys = ctx.known_sync_account_keys_for_broker("SCHWAB", st_sc_pre, disc_sc)
                        if known_sc_keys and known_sc_keys.issubset(disabled_sc):
                            return {
                                "ok": False,
                                "broker": "SCHWAB",
                                "status": "all_accounts_disabled",
                                "enforcer_running": bool(st_sc_pre.get("enforcer_running")),
                                "message": "All Schwab accounts are unchecked for sync — enable at least one account in Accounts or Settings.",
                                "new_fills": 0,
                                "skipped_fills": 0,
                                "upgraded_fills": 0,
                            }
                        res_sc = ctx.schwab_adapter.sync_recent(
                            ctx.db, lookback_days=lookback, disabled_accounts=disabled_sc
                        )
                        if isinstance(res_sc.get("discovered_accounts"), list) and res_sc["discovered_accounts"]:
                            ctx.persist_discovered_broker_accounts("SCHWAB", res_sc["discovered_accounts"])
                        return res_sc

                    started, snap = ctx.jobs.start_job("sync_schwab", _run_sc_only)
                    if not started:
                        msg = "Server is shutting down." if ctx.jobs.is_closing() else "Another import or sync job is already running."
                        self._send_json(409, {"ok": False, "error": msg, "job": snap})
                        return
                    self._send_json(202, {"ok": True, "job": snap})

                elif path == "/api/sync-brokers":
                    broker_req = str(body.get("broker") or "ALL").strip().upper()
                    if broker_req not in ("ALL", "SCHWAB", "WEBULL"):
                        self._send_json(400, {"ok": False, "error": f"Invalid broker target: {broker_req}"})
                        return
                    is_auto = bool(body.get("auto", False))
                    lookback = 7 if is_auto else max(1, min(58, int(body.get("lookback_days") or 7)))
                    cur_job = ctx.jobs.get_state()
                    if ctx.jobs.is_closing() or cur_job["running"]:
                        msg = "Server is shutting down." if ctx.jobs.is_closing() else "Another import or sync job is already running."
                        self._send_json(409, {"ok": False, "error": msg, "job": cur_job})
                        return
                    ctx.ensure_adapters_current()
                    targets = ["SCHWAB", "WEBULL"] if broker_req == "ALL" else [broker_req]

                    # Pause auto-sync while a Schwab OAuth login flow is actively awaiting redirect paste
                    if is_auto and ctx.has_active_pending_oauth():
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "skipped": True,
                                "message": "Auto-sync paused while Schwab OAuth authorization is in progress.",
                            },
                        )
                        return

                    pref_sync = ctx.read_user_preferences_and_relay()
                    disabled_sync_set = set(pref_sync["preferences"]["disabled_sync_accounts"])
                    disc_cache_sync = pref_sync["discovered_accounts_cache"]

                    def _all_known_broker_accounts_disabled(b_tag: str, st_doc: Dict[str, Any]) -> bool:
                        known_keys = ctx.known_sync_account_keys_for_broker(b_tag, st_doc, disc_cache_sync)
                        return bool(known_keys and known_keys.issubset(disabled_sync_set))

                    # Never run unprompted auto-sync against Webull while live PnL Enforcer holds its mutex
                    auto_skipped_notes: List[str] = []
                    skipped_brokers: List[Dict[str, str]] = []
                    if is_auto and "WEBULL" in targets:
                        wb_st = ctx.webull_adapter.get_status()
                        if not wb_st.get("ready") or _all_known_broker_accounts_disabled("WEBULL", wb_st):
                            targets = [t for t in targets if t != "WEBULL"]
                        elif wb_st.get("enforcer_running"):
                            targets = [t for t in targets if t != "WEBULL"]
                            auto_skipped_notes.append("Webull auto-sync skipped while PnL Enforcer is live")
                            skipped_brokers.append(
                                {
                                    "broker": "WEBULL",
                                    "reason": "enforcer_live",
                                    "message": "Webull auto-sync paused while PnL Enforcer is open — click 'Sync Now' anytime to pull today's fills.",
                                }
                            )

                    if is_auto and "SCHWAB" in targets:
                        sc_st = ctx.schwab_adapter.get_status()
                        if not sc_st.get("ready") or _all_known_broker_accounts_disabled("SCHWAB", sc_st):
                            targets = [t for t in targets if t != "SCHWAB"]

                    if not targets:
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "skipped": True,
                                "skipped_brokers": list(skipped_brokers),
                                "message": "; ".join(auto_skipped_notes) or "No ready brokers for auto-sync.",
                            },
                        )
                        return

                    allowed, cooled = ctx.filter_brokers_by_cooldown(targets, is_auto=is_auto)
                    if not allowed:
                        if is_auto:
                            self._send_json(
                                200,
                                {
                                    "ok": True,
                                    "skipped": True,
                                    "skipped_brokers": list(skipped_brokers),
                                    "message": "Auto-sync cooldown active.",
                                },
                            )
                        else:
                            self._send_json(
                                429,
                                {"ok": False, "error": "Broker sync ran just a moment ago — please wait a few seconds."},
                            )
                        return

                    def _run_multi_sync() -> Dict[str, Any]:
                        results: Dict[str, Dict[str, Any]] = {}
                        msgs: List[str] = []
                        total_new = 0
                        total_up = 0
                        total_skip = 0
                        any_ok = False
                        any_failed = False
                        any_broker_partial = False
                        ctx.diagnostics.begin_job_scope()
                        try:
                            pref_cur = ctx.read_user_preferences_and_relay()
                            cur_disabled_set = set(pref_cur["preferences"]["disabled_sync_accounts"])
                            cur_disc_cache = pref_cur["discovered_accounts_cache"]
                            for b_name in allowed:
                                adapter = ctx.schwab_adapter if b_name == "SCHWAB" else ctx.webull_adapter
                                st_pre = adapter.get_status()
                                known_b_keys = ctx.known_sync_account_keys_for_broker(b_name, st_pre, cur_disc_cache)
                                if known_b_keys and known_b_keys.issubset(cur_disabled_set):
                                    # Token-safety short-circuit (`Claude Q3`): skip OAuth/API calls entirely when every known account is unchecked
                                    res = {
                                        "ok": False,
                                        "broker": b_name,
                                        "status": "all_accounts_disabled",
                                        "enforcer_running": bool(st_pre.get("enforcer_running")),
                                        "message": f"All {b_name.title()} accounts are unchecked for sync — enable at least one account in Accounts or Settings.",
                                        "new_fills": 0,
                                        "skipped_fills": 0,
                                        "upgraded_fills": 0,
                                    }
                                else:
                                    res = dict(
                                        adapter.sync_recent(
                                            ctx.db, lookback_days=lookback, disabled_accounts=cur_disabled_set
                                        )
                                    )
                                    if isinstance(res.get("discovered_accounts"), list) and res["discovered_accounts"]:
                                        ctx.persist_discovered_broker_accounts(b_name, res["discovered_accounts"])
                                auth_diag = res.pop("auth_diagnostics", None)
                                dual_cfg_div = res.pop("dual_config_divergence", None)
                                results[b_name] = res
                                total_new += int(res.get("new_fills") or 0)
                                total_up += int(res.get("upgraded_fills") or 0) + int(res.get("price_upgraded_fills") or 0)
                                total_skip += int(res.get("skipped_fills") or 0)
                                if res.get("ok"):
                                    any_ok = True
                                    msgs.append(str(res.get("message") or f"{b_name} synced."))
                                    res_st_tag = str(res.get("status") or "")
                                    if bool(res.get("partial_history")) or res_st_tag.startswith("partial_"):
                                        any_broker_partial = True
                                        ctx.diagnostics.record(
                                            "WARN",
                                            "broker_sync",
                                            "adapter_partial_sync",
                                            {
                                                "broker": b_name,
                                                "status": res_st_tag or "partial_synced",
                                                "message": str(res.get("message") or ""),
                                                "partial_reasons": list(res.get("partial_reasons") or [])[:5],
                                            },
                                        )
                                    if isinstance(dual_cfg_div, dict):
                                        ctx.diagnostics.record(
                                            "WARN",
                                            "broker_sync",
                                            "dual_enforcer_config_diverged",
                                            {"broker": b_name, **dual_cfg_div},
                                        )
                                    if res.get("write_error_code") == "token_write_error":
                                        any_failed = True
                                        for w_line in (res.get("warnings") or []):
                                            if "TOKEN WRITE ERROR" in str(w_line):
                                                msgs.append(str(w_line))
                                                break
                                        ctx.diagnostics.record(
                                            "WARN",
                                            "broker_sync",
                                            "shared_token_write_error",
                                            {"broker": b_name, "status": "token_write_error"},
                                        )
                                        ctx.bug_buffer.record_bug_signature(
                                            "broker_sync_error",
                                            f"{b_name.lower()}_token_write_error",
                                            "broker_sync.py:sync_recent:0",
                                            "/api/sync-brokers",
                                        )
                                else:
                                    st_tag = str(res.get("status") or "sync_failed")
                                    # When `ALL` is clicked and one broker isn't configured or all its accounts are unchecked, keep tone non-alarming if the other succeeded
                                    if len(allowed) > 1 and st_tag in ("not_configured", "missing_config", "missing_token"):
                                        msgs.append(f"{b_name}: not configured (skipped).")
                                    elif len(allowed) > 1 and st_tag == "all_accounts_disabled":
                                        msgs.append(f"{b_name}: unchecked for sync (skipped).")
                                    else:
                                        any_failed = True
                                        msgs.append(str(res.get("message") or f"{b_name} unavailable."))
                                        if st_tag not in _SYNC_QUIET_STATUS_TAGS:
                                            safe_st = re.sub(r"[^A-Za-z0-9_.-]", "_", f"{b_name.lower()}_{st_tag}")[:64]
                                            diag_meta: Dict[str, Any] = {
                                                "broker": b_name,
                                                "status": st_tag,
                                                "message": str(res.get("message") or ""),
                                            }
                                            if isinstance(auth_diag, dict):
                                                diag_meta["auth_diagnostics"] = auth_diag
                                            if isinstance(dual_cfg_div, dict):
                                                diag_meta["dual_config_divergence"] = dual_cfg_div
                                            ctx.diagnostics.record(
                                                "WARN",
                                                "broker_sync",
                                                "adapter_sync_issue",
                                                diag_meta,
                                            )
                                            if st_tag not in ("rate_limited", "partial_rate_limited"):
                                                ctx.bug_buffer.record_bug_signature(
                                                    "broker_sync_error",
                                                    safe_st,
                                                    "broker_sync.py:sync_recent:0",
                                                    "/api/sync-brokers",
                                                )
                            if cooled:
                                msgs.append(f"({', '.join(cooled)} skipped — synced moments ago)")
                            if auto_skipped_notes:
                                msgs.extend(auto_skipped_notes)
                            return {
                                "ok": any_ok,
                                "partial": bool((any_ok and any_failed) or (any_ok and any_broker_partial)),
                                "brokers": results,
                                "skipped_brokers": list(skipped_brokers),
                                "new_fills": total_new,
                                "upgraded_fills": total_up,
                                "skipped_fills": total_skip,
                                "message": "  |  ".join(msgs),
                            }
                        finally:
                            ctx.diagnostics.end_job_scope("sync_brokers")
                            ctx.bug_buffer.flush()
                            ctx.maybe_trigger_daily_auto_bug_report_async()

                    started, snap = ctx.jobs.start_job("sync_brokers", _run_multi_sync)
                    if not started:
                        msg = "Server is shutting down." if ctx.jobs.is_closing() else "Another import or sync job is already running."
                        self._send_json(409, {"ok": False, "error": msg, "job": snap})
                        return
                    self._send_json(202, {"ok": True, "job": snap})

                elif path.startswith("/api/day/") and path.endswith("/notes"):
                    date_s = path[len("/api/day/"):-len("/notes")].strip("/")
                    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", date_s):
                        self._send_json(400, {"ok": False, "error": "Invalid date format (expected YYYY-MM-DD)"})
                        return
                    dt.date.fromisoformat(date_s)
                    notes_s = str(body.get("notes") or "")
                    tags_raw = body.get("tags") or []
                    if isinstance(tags_raw, str):
                        tags_list = [t.strip() for t in tags_raw.split(",") if t.strip()]
                    elif isinstance(tags_raw, list):
                        tags_list = [str(t).strip() for t in tags_raw if str(t).strip()]
                    else:
                        tags_list = []
                    mood_s = str(body.get("mood_discipline") or "")
                    saved = ctx.db.save_daily_note(date_s, notes_s, tags_list, mood_s)
                    self._send_json(200, {"ok": True, "daily_note": saved})

                elif path.startswith("/api/trades/") and path.endswith("/notes"):
                    tid = path[len("/api/trades/"):-len("/notes")].strip("/")
                    if not tid:
                        self._send_json(400, {"ok": False, "error": "Missing trade_id"})
                        return
                    notes_s = body.get("notes")
                    tags_raw = body.get("tags")
                    tags_list = None
                    if isinstance(tags_raw, str):
                        tags_list = [t.strip() for t in tags_raw.split(",") if t.strip()]
                    elif isinstance(tags_raw, list):
                        tags_list = [str(t).strip() for t in tags_raw if str(t).strip()]
                    saved = ctx.db.save_trade_annotation(
                        trade_id=tid,
                        notes=str(notes_s) if notes_s is not None else None,
                        tags=tags_list,
                    )
                    self._send_json(200, {"ok": True, "annotation": saved})

                elif path.startswith("/api/trades/") and path.endswith("/override"):
                    tid = path[len("/api/trades/"):-len("/override")].strip("/")
                    if not tid:
                        self._send_json(400, {"ok": False, "error": "Missing trade_id"})
                        return
                    allowed_ov_keys = {"track_state", "custom_commissions", "custom_fees", "reset_fees"}
                    extra_ov = sorted(set(body.keys()) - allowed_ov_keys)
                    if not body or extra_ov:
                        self._send_json(
                            400,
                            {"ok": False, "error": f"Unsupported override field(s): {', '.join(extra_ov) or 'empty'}"},
                        )
                        return
                    try:
                        saved_ov = ctx.db.save_trade_override(
                            trade_id=tid,
                            track_state=body.get("track_state") if "track_state" in body else None,
                            custom_commissions=body["custom_commissions"] if "custom_commissions" in body else _UNSET,
                            custom_fees=body["custom_fees"] if "custom_fees" in body else _UNSET,
                            reset_fees=body.get("reset_fees", False),
                        )
                    except TradeOverrideOpenTradeError as open_err:
                        self._send_json(409, {"ok": False, "code": "trade_open", "error": str(open_err)})
                        return
                    except KeyError as ke:
                        self._send_json(404, {"ok": False, "error": str(ke.args[0]) if ke.args else "Trade not found."})
                        return
                    except JournalDBBusyError as busy_err:
                        self._send_json(503, {"ok": False, "code": "db_busy", "error": str(busy_err)})
                        return
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "override": saved_ov,
                            "swing_rules": ctx.db.get_swing_rules_snapshot(limit=80),
                        },
                    )

                elif path == "/api/swing-rules":
                    act_s = body.get("action")
                    if not isinstance(act_s, str):
                        self._send_json(400, {"ok": False, "error": "Expected string 'action'."})
                        return
                    act_norm = act_s.strip().lower()
                    try:
                        if act_norm == "set_ignore_swings":
                            if set(body.keys()) - {"action", "enabled"}:
                                self._send_json(400, {"ok": False, "error": "Unexpected fields for set_ignore_swings."})
                                return
                            if type(body.get("enabled")) is not bool:
                                self._send_json(400, {"ok": False, "error": "Expected strict boolean 'enabled'."})
                                return
                            ctx.db.set_ignore_swing_trades(body["enabled"])
                        elif act_norm == "add_ticker":
                            if set(body.keys()) - {"action", "symbol", "account_scope"}:
                                self._send_json(400, {"ok": False, "error": "Unexpected fields for add_ticker."})
                                return
                            ctx.db.add_ignored_ticker(
                                symbol=body.get("symbol"),  # type: ignore[arg-type]
                                account_scope=body.get("account_scope", "ALL"),
                            )
                        elif act_norm == "remove_ticker":
                            if set(body.keys()) - {"action", "symbol", "account_scope"}:
                                self._send_json(400, {"ok": False, "error": "Unexpected fields for remove_ticker."})
                                return
                            ctx.db.remove_ignored_ticker(
                                symbol=body.get("symbol"),  # type: ignore[arg-type]
                                account_scope=body.get("account_scope", "ALL"),
                            )
                        else:
                            self._send_json(
                                400,
                                {"ok": False, "error": "Invalid 'action' (expected 'set_ignore_swings', 'add_ticker', or 'remove_ticker')."},
                            )
                            return
                    except JournalDBBusyError as busy_err:
                        self._send_json(503, {"ok": False, "code": "db_busy", "error": str(busy_err)})
                        return
                    self._send_json(200, {"ok": True, **ctx.db.get_swing_rules_snapshot(limit=80)})

                elif path == "/api/update/check":
                    raw_auto = body.get("auto", False)
                    if type(raw_auto) is not bool:
                        self._send_json(400, {"ok": False, "error": "Expected boolean 'auto'."})
                        return
                    chk_res = ctx.check_for_updates(is_auto=raw_auto)
                    http_st = 200 if chk_res.get("ok") else 502
                    self._send_json(http_st, chk_res)

                elif path == "/api/update/apply":
                    extra_keys = set(body.keys()) - {"version"}
                    if extra_keys:
                        self._send_json(400, {"ok": False, "error": "Unexpected fields in /api/update/apply."})
                        return
                    req_ver = body.get("version")
                    if not isinstance(req_ver, str) or not req_ver.strip():
                        self._send_json(400, {"ok": False, "error": "Missing target 'version'."})
                        return
                    st_apply, apply_doc = ctx.start_apply_update(req_ver)
                    self._send_json(st_apply, apply_doc)

                elif path == "/api/bug-report/preview":
                    raw_note = body.get("user_note", "")
                    if not isinstance(raw_note, str):
                        self._send_json(400, {"ok": False, "error": "Expected string 'user_note'."})
                        return
                    mode_s = str(ctx.get_broker_mode().get("mode") or "csv_only")
                    pref_b = ctx.read_user_preferences_and_relay()
                    built = ctx.bug_buffer.build_and_freeze_preview(
                        db=ctx.db,
                        broker_mode=mode_s,
                        raw_user_note=raw_note,
                        report_kind="manual",
                        only_unsent=False,
                    )
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "preview_hash": built["preview_hash"],
                            "pretty_json": built["pretty_json"],
                            "report": built["report"],
                            "redaction_count": built["redaction_count"],
                            "relay_configured": pref_b["relay_configured"],
                            "relay_host": pref_b["relay_host"],
                            "issues_url": GITHUB_ISSUES_NEW_URL,
                        },
                    )

                elif path == "/api/bug-report/send":
                    if ctx.jobs.is_closing() or ctx.jobs.is_updating():
                        self._send_json(409, {"ok": False, "error": "Cannot send bug report during update or shutdown."})
                        return
                    extra_b_keys = set(body.keys()) - {"preview_hash"}
                    if extra_b_keys:
                        self._send_json(400, {"ok": False, "error": "Only 'preview_hash' is accepted by /api/bug-report/send."})
                        return
                    pref_b = ctx.read_user_preferences_and_relay()
                    if not pref_b["relay_configured"]:
                        self._send_json(
                            400,
                            {
                                "ok": False,
                                "code": "relay_not_configured",
                                "error": "No direct bug-report relay URL is configured — use 'Copy Sanitized JSON' and open a GitHub Issue.",
                            },
                        )
                        return
                    p_hash = str(body.get("preview_hash") or "").strip()
                    tx_res = ctx.bug_buffer.transmit_frozen_preview(
                        preview_hash=p_hash,
                        relay_url=pref_b["relay_url"],
                        post_fn=ctx._bug_report_post_fn,
                    )
                    http_code = int(tx_res.pop("http_code", 200 if tx_res.get("ok") else 502))
                    self._send_json(http_code, tx_res)

                elif path == "/api/bug-report/clear":
                    ctx.bug_buffer.clear_entries()
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "message": "Cleared buffered sanitized error signatures.",
                            "bug_reporting": ctx.bug_buffer.get_summary_counts(),
                        },
                    )

                elif path in (
                    "/api/ai-review/prompt",
                    "/api/ai-review/generate",
                    "/api/ai-review/local-models",
                    "/api/ai-review/cloud-models",
                    "/api/ai-reviews/save",
                    "/api/ai-reviews/delete",
                ):
                    self._handle_ai_review_action_post(path, body)

                else:
                    self._send_json(404, {"ok": False, "error": f"Unknown POST endpoint: {path}"})
            except ValueError as ve:
                self._send_json(400, {"ok": False, "error": _redact_sensitive(str(ve))})
            except Exception as exc:
                ctx.diagnostics.record(
                    "ERROR",
                    "http_post",
                    "unhandled_exception",
                    {"route": _normalize_api_route_for_bug_signature(path), "exc_type": type(exc).__name__},
                    tb_text=traceback.format_exc(),
                )
                ctx.bug_buffer.record_bug_signature(
                    "http_5xx",
                    type(exc).__name__,
                    _extract_safe_app_location(exc.__traceback__),
                    path,
                    flush_now=True,
                )
                self._send_json(
                    500,
                    {"ok": False, "error": _redact_sensitive(f"Server error: {type(exc).__name__}: {exc}")},
                )

        def _record_import_result_diagnostics(self, res: Dict[str, Any], route: str) -> None:
            warnings_list = res.get("warnings")
            if isinstance(warnings_list, list):
                for w_msg in warnings_list:
                    ctx.diagnostics.record(
                        "WARN",
                        "csv_import",
                        "csv_warning",
                        {"route": route, "warning": str(w_msg)},
                        dedup_job_key="csv_warning",
                    )
                    ctx.bug_buffer.record_bug_signature(
                        "csv_parse_warning",
                        _classify_csv_or_quarantine_code(str(w_msg), "csv_parse_warning"),
                        "journal_db.py:import_csv:0",
                        route,
                    )
            q_added = int(res.get("quarantined_added") or 0)
            if q_added > 0:
                ctx.diagnostics.record(
                    "WARN",
                    "fifo_quarantine",
                    "quarantined_fills_added",
                    {"route": route, "quarantined_added": q_added},
                    dedup_job_key="fifo_quarantine",
                )
                ctx.bug_buffer.record_bug_signature(
                    "fifo_quarantine",
                    "quarantined_fill_recorded",
                    "journal_db.py:ingest_executions:0",
                    route,
                )

        def _handle_preferences_post(self, body: Dict[str, Any]) -> None:
            """Lightweight UI/privacy preference updater: allowed during background import/sync jobs,
            never takes `_settings_lock` or reloads broker adapters, and rejects unknown keys/coercions."""
            allowed_keys = {
                "auto_check_updates",
                "skipped_release_version",
                "dismissed_update_optin_hint",
                "hide_support_prompt",
                "auto_send_daily_bug_report",
                "disabled_sync_accounts",
                "toggle_sync_account",
            }
            if not body or not set(body.keys()).issubset(allowed_keys):
                unknown = sorted(set(body.keys()) - allowed_keys)
                self._send_json(400, {"ok": False, "error": f"Unsupported preference key(s): {', '.join(unknown) or 'empty'}"})
                return
            if "disabled_sync_accounts" in body and "toggle_sync_account" in body:
                self._send_json(400, {"ok": False, "error": "Specify either 'disabled_sync_accounts' or 'toggle_sync_account', not both."})
                return

            bool_keys = (
                "auto_check_updates",
                "dismissed_update_optin_hint",
                "hide_support_prompt",
                "auto_send_daily_bug_report",
            )
            for bk in bool_keys:
                if bk in body and type(body[bk]) is not bool:
                    self._send_json(400, {"ok": False, "error": f"Expected strict boolean for '{bk}'."})
                    return

            validated_disabled_list: Optional[List[str]] = None
            if "disabled_sync_accounts" in body:
                raw_dsa = body["disabled_sync_accounts"]
                if not isinstance(raw_dsa, list) or len(raw_dsa) > 64:
                    self._send_json(400, {"ok": False, "error": "Expected list (max 64 items) for 'disabled_sync_accounts'."})
                    return
                try:
                    validated_disabled_list = sorted({validate_disabled_sync_account_key(x) for x in raw_dsa})
                except ValueError as ve:
                    self._send_json(400, {"ok": False, "error": str(ve)})
                    return

            validated_delta: Optional[Tuple[str, bool]] = None
            if "toggle_sync_account" in body:
                raw_tog = body["toggle_sync_account"]
                if not isinstance(raw_tog, dict) or set(raw_tog.keys()) != {"account", "sync_enabled"}:
                    self._send_json(
                        400,
                        {"ok": False, "error": "Expected {'account': '<KEY>', 'sync_enabled': bool} for 'toggle_sync_account'."},
                    )
                    return
                if type(raw_tog.get("sync_enabled")) is not bool:
                    self._send_json(400, {"ok": False, "error": "Expected strict boolean for 'sync_enabled'."})
                    return
                try:
                    t_acct = validate_disabled_sync_account_key(raw_tog.get("account"))
                except ValueError as ve:
                    self._send_json(400, {"ok": False, "error": str(ve)})
                    return
                validated_delta = (t_acct, raw_tog["sync_enabled"])

            if "skipped_release_version" in body:
                sv = body["skipped_release_version"]
                if not isinstance(sv, str):
                    self._send_json(400, {"ok": False, "error": "Expected string for 'skipped_release_version'."})
                    return
                sv_clean = sv.strip().lstrip("vV")
                if sv_clean and not _parse_strict_semver(sv_clean):
                    self._send_json(400, {"ok": False, "error": "Invalid semver in 'skipped_release_version'."})
                    return

            if body.get("auto_send_daily_bug_report") is True:
                pref_now = ctx.read_user_preferences_and_relay()
                if not pref_now["relay_configured"]:
                    self._send_json(
                        400,
                        {
                            "ok": False,
                            "error": "Configure a valid HTTPS 'bug_report_url' in ~/.pnl_journal/pnl_journal_config.json before enabling automatic daily sending.",
                        },
                    )
                    return

            changed_disabled_keys: set[str] = set()

            def _pref_mutator(doc: Dict[str, Any]) -> None:
                for bk in bool_keys:
                    if bk in body:
                        doc[bk] = body[bk]
                if "auto_check_updates" in body:
                    doc["dismissed_update_optin_hint"] = True
                if "auto_send_daily_bug_report" in body:
                    doc["bug_report_schema_consent"] = BUG_REPORT_SCHEMA_VERSION if body["auto_send_daily_bug_report"] else 0
                if "skipped_release_version" in body:
                    doc["skipped_release_version"] = str(body["skipped_release_version"]).strip().lstrip("vV")
                if validated_disabled_list is not None or validated_delta is not None:
                    before_set = set(normalize_disabled_sync_accounts(doc.get("disabled_sync_accounts")))
                    if validated_disabled_list is not None:
                        doc["disabled_sync_accounts"] = validated_disabled_list
                    elif validated_delta is not None:
                        d_acct, d_en = validated_delta
                        cur_set = set(before_set)
                        if d_en:
                            cur_set.discard(d_acct)
                        else:
                            if len(cur_set) < 64:
                                cur_set.add(d_acct)
                        doc["disabled_sync_accounts"] = sorted(cur_set)
                    after_set = set(normalize_disabled_sync_accounts(doc.get("disabled_sync_accounts")))
                    changed_disabled_keys.clear()
                    changed_disabled_keys.update(before_set ^ after_set)

            update_journal_config(
                ctx.journal_config_path,
                _pref_mutator,
                extra_forbidden=ctx.forbidden_enforcer_paths,
            )
            pref_after = ctx.read_user_preferences_and_relay()
            if changed_disabled_keys:
                if any(k.startswith("SCHWAB_") for k in changed_disabled_keys):
                    ctx.clear_sync_cooldown("SCHWAB")
                if any(k.startswith("WEBULL_") for k in changed_disabled_keys):
                    ctx.ensure_adapters_current()
                    if not bool(ctx.webull_adapter.get_status().get("enforcer_running")):
                        ctx.clear_sync_cooldown("WEBULL")
            accounts_cat, _ = ctx.build_accounts_catalog()
            self._send_json(
                200,
                {
                    "ok": True,
                    "preferences": pref_after["preferences"],
                    "accounts": accounts_cat,
                    "relay_configured": pref_after["relay_configured"],
                    "relay_host": pref_after["relay_host"],
                },
            )

        def _handle_settings_post(self, path: str, body: Dict[str, Any]) -> None:
            if ctx.jobs.is_closing() or ctx.jobs.is_updating():
                self._send_json(409, {"ok": False, "error": "Server is updating or shutting down."})
                return

            if path == "/api/settings/preferences":
                self._handle_preferences_post(body)
                return

            if path == "/api/settings/ai-review":
                self._handle_ai_review_settings_post(body)
                return

            # `/api/settings/schwab/exchange` is intentionally EXEMPT from `jobs.running` 409 lockout
            # because Schwab authorization codes expire in ~30 seconds!
            if path != "/api/settings/schwab/exchange":
                cur_job = ctx.jobs.get_state()
                if cur_job["running"]:
                    self._send_json(
                        409,
                        {
                            "ok": False,
                            "code": "job_running",
                            "error": "Please wait for the active sync or CSV import job to finish before changing settings.",
                            "job": cur_job,
                        },
                    )
                    return

            if path == "/api/settings/mode":
                raw_toggle = body.get("use_enforcer_credentials")
                if not isinstance(raw_toggle, bool):
                    self._send_json(400, {"ok": False, "error": "Expected boolean use_enforcer_credentials."})
                    return
                with ctx._settings_lock:
                    mode_info = ctx.get_broker_mode()
                    if raw_toggle and not mode_info["enforcer_detected"]:
                        self._send_json(
                            400,
                            {
                                "ok": False,
                                "error": "PnL Enforcer configuration (~/.pnl_enforcer/enforcer_config.json or ~/enforcer_config.json) was not detected on this system.",
                            },
                        )
                        return
                    def _toggle_mode_mut(doc: Dict[str, Any]) -> None:
                        doc["use_enforcer_credentials"] = raw_toggle
                        doc.pop("discovered_accounts_cache", None)

                    update_journal_config(
                        ctx.journal_config_path,
                        _toggle_mode_mut,
                        extra_forbidden=ctx.forbidden_enforcer_paths,
                    )
                    ctx._pending_oauth = None
                    ctx.reload_adapters()
                    ctx.clear_sync_cooldown()
                    snap = ctx.build_settings_snapshot()
                msg = (
                    "Linked to PnL Enforcer credentials (config read-only; lock-coordinated Schwab token refresh)."
                    if raw_toggle
                    else "Switched to standalone PnL Journal configuration."
                )
                self._send_json(200, {"ok": True, "message": msg, "settings": snap})
                return

            if path in ("/api/settings/schwab/save", "/api/settings/schwab/auth-url"):
                with ctx._settings_lock:
                    mode_info = ctx.get_broker_mode()
                    if mode_info["use_enforcer_credentials"]:
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "error": "Turn off 'Use PnL Enforcer Credentials' before editing standalone Schwab keys.",
                            },
                        )
                        return

                    existing_doc = read_journal_config_strict(ctx.journal_config_path)
                    ex_sc = ((existing_doc.get("brokers") or {}).get("SCHWAB") or {})
                    saved_key = str(ex_sc.get("app_key") or "").strip() if isinstance(ex_sc, dict) else ""
                    saved_sec = str(ex_sc.get("app_secret") or "").strip() if isinstance(ex_sc, dict) else ""
                    saved_cb = (
                        str(ex_sc.get("callback_url") or "").strip()
                        if isinstance(ex_sc, dict)
                        else ""
                    ) or DEFAULT_SCHWAB_CALLBACK_URL

                    in_key = str(body.get("app_key") or "").strip()
                    in_sec = str(body.get("app_secret") or "").strip()
                    in_cb = str(body.get("callback_url") or "").strip()

                    eff_key = in_key or saved_key
                    eff_sec = in_sec or saved_sec
                    eff_cb = validate_schwab_callback_url(in_cb or saved_cb)

                    if not eff_key or not eff_key.isascii() or re.search(r"\s", eff_key):
                        self._send_json(400, {"ok": False, "error": "Valid ASCII Schwab App Key is required."})
                        return
                    if not eff_sec or not eff_sec.isascii() or re.search(r"\s", eff_sec):
                        self._send_json(400, {"ok": False, "error": "Valid ASCII Schwab App Secret is required."})
                        return

                    # Guard against reusing PnL Enforcer's live Schwab App Key in standalone OAuth (which could revoke Enforcer's refresh token)
                    enf_sc_key = str(mode_info.get("enforcer_schwab_app_key") or "").strip()
                    if mode_info["enforcer_detected"] and enf_sc_key and secrets.compare_digest(
                        eff_key.encode("utf-8"), enf_sc_key.encode("utf-8")
                    ):
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "code": "enforcer_app_key_collision",
                                "error": (
                                    "This Schwab App Key is already managed by PnL Enforcer. "
                                    "Enable 'Use PnL Enforcer Credentials' above to share its session safely "
                                    "without revoking Enforcer's live token, or enter a separate Schwab Developer App Key."
                                ),
                            },
                        )
                        return

                    key_changed = bool(saved_key and saved_key != eff_key)
                    if key_changed:
                        _remove_file_guarded(ctx.journal_token_path, extra_forbidden=ctx.forbidden_enforcer_paths)

                    def _save_sc_mutator(doc: Dict[str, Any]) -> None:
                        doc["use_enforcer_credentials"] = False
                        if key_changed and isinstance(doc.get("discovered_accounts_cache"), dict):
                            doc["discovered_accounts_cache"].pop("SCHWAB", None)
                        brokers = doc.setdefault("brokers", {})
                        sc_d = brokers.get("SCHWAB")
                        if not isinstance(sc_d, dict) or key_changed:
                            sc_d = {}
                        sc_d["app_key"] = eff_key
                        sc_d["app_secret"] = eff_sec
                        sc_d["callback_url"] = eff_cb
                        brokers["SCHWAB"] = sc_d

                    update_journal_config(
                        ctx.journal_config_path,
                        _save_sc_mutator,
                        extra_forbidden=ctx.forbidden_enforcer_paths,
                    )

                    if path == "/api/settings/schwab/save":
                        ctx.reload_adapters()
                        snap = ctx.build_settings_snapshot()
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "message": "Saved standalone Schwab App Key & Callback URL. Click '1. Open Schwab Login' to authorize.",
                                "settings": snap,
                            },
                        )
                        return

                    state_nonce = secrets.token_urlsafe(24)
                    auth_url = build_schwab_authorize_url(eff_key, eff_cb, state_nonce)
                    ctx._pending_oauth = {
                        "state": state_nonce,
                        "app_key": eff_key,
                        "app_secret": eff_sec,
                        "callback_url": eff_cb,
                        "expires_mono": time.monotonic() + 900.0,
                    }
                    ctx.reload_adapters()
                    snap = ctx.build_settings_snapshot()

                opened_browser = False
                if bool(body.get("open_browser", True)):
                    try:
                        opened_browser = bool(ctx.browser_open_fn(auth_url))
                    except Exception:
                        opened_browser = False

                self._send_json(
                    200,
                    {
                        "ok": True,
                        "auth_url": auth_url,
                        "opened_browser": opened_browser,
                        "message": (
                            "Schwab login opened in your browser. After approving, copy the redirected "
                            "127.0.0.1 address-bar URL within 30 seconds and paste it in Step 2."
                        ),
                        "settings": snap,
                    },
                )
                return

            if path == "/api/settings/schwab/exchange":
                raw_redirect = str(body.get("redirect_url") or body.get("code") or "").strip()
                with ctx._settings_lock:
                    mode_info = ctx.get_broker_mode()
                    if mode_info["use_enforcer_credentials"]:
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "error": "Disable 'Use PnL Enforcer Credentials' before completing standalone Schwab OAuth.",
                            },
                        )
                        return

                    pending = ctx._pending_oauth if ctx.has_active_pending_oauth() else None
                    if pending is not None:
                        eff_key = str(pending["app_key"])
                        eff_sec = str(pending["app_secret"])
                        eff_cb = str(pending["callback_url"])
                        expected_state: Optional[str] = str(pending["state"])
                    else:
                        existing_doc = read_journal_config_strict(ctx.journal_config_path)
                        ex_sc = ((existing_doc.get("brokers") or {}).get("SCHWAB") or {})
                        eff_key = str(ex_sc.get("app_key") or "").strip() if isinstance(ex_sc, dict) else ""
                        eff_sec = str(ex_sc.get("app_secret") or "").strip() if isinstance(ex_sc, dict) else ""
                        eff_cb = (
                            str(ex_sc.get("callback_url") or "").strip()
                            if isinstance(ex_sc, dict)
                            else ""
                        ) or DEFAULT_SCHWAB_CALLBACK_URL
                        expected_state = None
                        if (
                            ("state=" in raw_redirect)
                            or raw_redirect.lower().startswith(("https://", "http://"))
                            or bool(re.match(r"^(?:127\.0\.0\.1|localhost)(?:[:/?]|$)", raw_redirect, re.IGNORECASE))
                        ):
                            self._send_json(
                                400,
                                {
                                    "ok": False,
                                    "error": (
                                        "No active Schwab login session found (or session timed out). "
                                        "Click '1. Open Schwab Login' first, then paste the fresh redirect URL."
                                    ),
                                },
                            )
                            return

                    if not eff_key or not eff_sec:
                        self._send_json(
                            400,
                            {"ok": False, "error": "Save your Schwab App Key and App Secret first."},
                        )
                        return

                    code_val = parse_schwab_redirect_input(raw_redirect, eff_cb, expected_state=expected_state)

                ex_res = exchange_schwab_oauth_token(
                    grant_type="authorization_code",
                    app_key=eff_key,
                    app_secret=eff_sec,
                    code=code_val,
                    callback_url=eff_cb,
                    oauth_post_fn=ctx._schwab_oauth_post_fn,
                )
                if not ex_res.get("ok"):
                    if not ex_res.get("transient"):
                        with ctx._settings_lock:
                            ctx._pending_oauth = None
                    st_http = 502 if ex_res.get("transient") else 400
                    self._send_json(
                        st_http,
                        {"ok": False, "error": str(ex_res.get("message") or "Schwab token exchange failed.")},
                    )
                    return

                tok_doc = ex_res["token_doc"]
                access_tok = str(tok_doc["token"]["access_token"]).strip()
                with _get_token_lock(ctx.journal_token_path):
                    _write_json_atomic(
                        ctx.journal_token_path,
                        tok_doc,
                        extra_forbidden=ctx.forbidden_enforcer_paths,
                    )

                disc_adapter = SchwabSyncAdapter(
                    token_path=ctx.journal_token_path,
                    config_path=ctx.journal_config_path,
                    http_get_fn=ctx._schwab_http_get_fn,
                    enforcer_running_fn=ctx._enforcer_running_fn,
                    owns_token=True,
                    oauth_post_fn=ctx._schwab_oauth_post_fn,
                    forbidden_write_paths=ctx.forbidden_enforcer_paths,
                )
                disc_ok, disc_accounts, disc_msg = disc_adapter.discover_accounts(access_tok)

                with ctx._settings_lock:
                    ctx._pending_oauth = None

                    def _cache_sc_accounts(doc: Dict[str, Any]) -> None:
                        doc["use_enforcer_credentials"] = False
                        dc = doc.get("discovered_accounts_cache")
                        if not isinstance(dc, dict):
                            dc = {}
                        if disc_ok and disc_accounts:
                            dc["SCHWAB"] = [
                                {"account": str(a["account"]), "label": str(a.get("label") or a["account"])}
                                for a in disc_accounts
                                if isinstance(a, dict) and a.get("account")
                            ]
                            doc["discovered_accounts_cache"] = dc
                        else:
                            dc.pop("SCHWAB", None)
                        brokers = doc.setdefault("brokers", {})
                        sc_d = brokers.get("SCHWAB")
                        if not isinstance(sc_d, dict):
                            sc_d = {}
                        sc_d["app_key"] = eff_key
                        sc_d["app_secret"] = eff_sec
                        sc_d["callback_url"] = eff_cb
                        if disc_ok and disc_accounts:
                            sc_d["cached_accounts"] = disc_accounts
                            if len(disc_accounts) == 1:
                                sc_d["selected_account_id"] = disc_accounts[0]["id"]
                        brokers["SCHWAB"] = sc_d

                    update_journal_config(
                        ctx.journal_config_path,
                        _cache_sc_accounts,
                        extra_forbidden=ctx.forbidden_enforcer_paths,
                    )
                    ctx.reload_adapters()
                    ctx.clear_sync_cooldown("SCHWAB")
                    snap = ctx.build_settings_snapshot()

                acct_note = f" ({disc_msg})" if disc_ok else (f" (Token saved; {disc_msg})" if disc_msg else "")
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "message": f"Schwab OAuth connected with 7-day auto-refresh!{acct_note}",
                        "settings": snap,
                    },
                )
                return

            if path == "/api/settings/schwab/disconnect":
                clear_keys = bool(body.get("clear_keys", True))
                with ctx._settings_lock:
                    mode_info = ctx.get_broker_mode()
                    if mode_info["use_enforcer_credentials"]:
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "error": "Cannot modify standalone credentials while linked to PnL Enforcer.",
                            },
                        )
                        return
                    ctx._pending_oauth = None
                    with _get_token_lock(ctx.journal_token_path):
                        _remove_file_guarded(ctx.journal_token_path, extra_forbidden=ctx.forbidden_enforcer_paths)
                    if os.path.isfile(ctx.journal_config_path):
                        def _clear_sc(doc: Dict[str, Any]) -> None:
                            if isinstance(doc.get("discovered_accounts_cache"), dict):
                                doc["discovered_accounts_cache"].pop("SCHWAB", None)
                            if clear_keys:
                                brokers = doc.get("brokers")
                                if isinstance(brokers, dict):
                                    brokers.pop("SCHWAB", None)

                        update_journal_config(
                            ctx.journal_config_path,
                            _clear_sc,
                            extra_forbidden=ctx.forbidden_enforcer_paths,
                        )
                    ctx.reload_adapters()
                    snap = ctx.build_settings_snapshot()
                self._send_json(
                    200,
                    {"ok": True, "message": "Disconnected standalone Schwab credentials.", "settings": snap},
                )
                return

            if path == "/api/settings/webull/save":
                with ctx._settings_lock:
                    mode_info = ctx.get_broker_mode()
                    if mode_info["use_enforcer_credentials"]:
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "error": "Turn off 'Use PnL Enforcer Credentials' before editing standalone Webull keys.",
                            },
                        )
                        return
                    existing_doc = read_journal_config_strict(ctx.journal_config_path)
                    ex_wb = ((existing_doc.get("brokers") or {}).get("WEBULL") or {})
                    saved_key = sanitize_webull_credential(ex_wb.get("app_key")) if isinstance(ex_wb, dict) else ""
                    saved_sec = sanitize_webull_credential(ex_wb.get("app_secret")) if isinstance(ex_wb, dict) else ""
                    prev_sel = str(ex_wb.get("selected_account_id") or "").strip() if isinstance(ex_wb, dict) else ""

                raw_in_key = body.get("app_key")
                raw_in_sec = body.get("app_secret")
                if raw_in_key is not None and not isinstance(raw_in_key, str):
                    self._send_json(400, {"ok": False, "error": "Valid ASCII Webull App Key is required."})
                    return
                if raw_in_sec is not None and not isinstance(raw_in_sec, str):
                    self._send_json(400, {"ok": False, "error": "Valid ASCII Webull App Secret is required."})
                    return
                in_key = sanitize_webull_credential(raw_in_key)
                in_sec = sanitize_webull_credential(raw_in_sec)
                eff_key = in_key or saved_key
                eff_sec = in_sec or saved_sec
                if not is_valid_webull_credential(eff_key):
                    self._send_json(400, {"ok": False, "error": "Valid ASCII Webull App Key is required."})
                    return
                if not is_valid_webull_credential(eff_sec):
                    self._send_json(400, {"ok": False, "error": "Valid ASCII Webull App Secret is required."})
                    return

                probe_wb = WebullSyncAdapter(
                    config_path=ctx.journal_config_path,
                    http_get_fn=ctx._webull_http_get_fn,
                    enforcer_running_fn=ctx._enforcer_running_fn,
                    standalone_mode=True,
                    enforcer_config_path=ctx.enforcer_config_path,
                    app_version=APP_VERSION,
                )
                disc_ok, cached_entries, disc_msg, disc_http = probe_wb.discover_accounts(eff_key, eff_sec)
                if not disc_ok:
                    st_out = 429 if disc_http == 429 else (502 if disc_http == 0 or disc_http >= 500 else 400)
                    self._send_json(st_out, {"ok": False, "error": disc_msg})
                    return

                valid_ids = {e["id"] for e in cached_entries}
                sel_id = (
                    cached_entries[0]["id"]
                    if len(cached_entries) == 1
                    else (prev_sel if prev_sel in valid_ids else "")
                )

                with ctx._settings_lock:
                    def _save_wb_mutator(doc: Dict[str, Any]) -> None:
                        doc["use_enforcer_credentials"] = False
                        dc = doc.get("discovered_accounts_cache")
                        if not isinstance(dc, dict):
                            dc = {}
                        dc["WEBULL"] = [
                            {"account": str(a["account"]), "label": str(a.get("label") or a["account"])}
                            for a in cached_entries
                            if isinstance(a, dict) and a.get("account")
                        ]
                        doc["discovered_accounts_cache"] = dc
                        brokers = doc.setdefault("brokers", {})
                        brokers["WEBULL"] = {
                            "app_key": eff_key,
                            "app_secret": eff_sec,
                            "selected_account_id": sel_id,
                            "cached_accounts": cached_entries,
                        }

                    update_journal_config(
                        ctx.journal_config_path,
                        _save_wb_mutator,
                        extra_forbidden=ctx.forbidden_enforcer_paths,
                    )
                    ctx.reload_adapters()
                    ctx.clear_sync_cooldown("WEBULL")
                    if len(cached_entries) == 1:
                        self._maybe_rekey_single_webull_default(cached_entries[0]["account"])
                    snap = ctx.build_settings_snapshot()

                self._send_json(
                    200,
                    {
                        "ok": True,
                        "message": f"Webull OpenAPI connected! {disc_msg}",
                        "settings": snap,
                    },
                )
                return

            if path == "/api/settings/webull/disconnect":
                with ctx._settings_lock:
                    mode_info = ctx.get_broker_mode()
                    if mode_info["use_enforcer_credentials"]:
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "error": "Cannot modify standalone credentials while linked to PnL Enforcer.",
                            },
                        )
                        return
                    if os.path.isfile(ctx.journal_config_path):
                        def _clear_wb(doc: Dict[str, Any]) -> None:
                            if isinstance(doc.get("discovered_accounts_cache"), dict):
                                doc["discovered_accounts_cache"].pop("WEBULL", None)
                            brokers = doc.get("brokers")
                            if isinstance(brokers, dict):
                                brokers.pop("WEBULL", None)

                        update_journal_config(
                            ctx.journal_config_path,
                            _clear_wb,
                            extra_forbidden=ctx.forbidden_enforcer_paths,
                        )
                    ctx.reload_adapters()
                    snap = ctx.build_settings_snapshot()
                self._send_json(
                    200,
                    {"ok": True, "message": "Disconnected standalone Webull credentials.", "settings": snap},
                )
                return

            self._send_json(404, {"ok": False, "error": f"Unknown settings endpoint: {path}"})

        def _resolve_or_gate_webull_csv_account(
            self,
            explicit_account: Any,
            has_webull_fn: Callable[[], bool],
        ) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
            """Enforces the server-side `409 webull_account_required` safety gate when `>1` Webull
            account exists (in active config or SQLite DB), a Webull CSV is present, and the user
            has not explicitly chosen which Webull account (Margin vs. Cash) to import into."""
            wb_info = ctx.resolve_effective_webull_accounts_info()
            exp_s = str(explicit_account or "").strip().upper()
            if len(wb_info["accounts"]) > 1:
                valid_multi = {a["account"] for a in wb_info["accounts"]}
                if exp_s in valid_multi:
                    return exp_s, None
                if has_webull_fn():
                    return None, {
                        "ok": False,
                        "code": "webull_account_required",
                        "error": "Webull CSV detected — please select which Webull account to import into.",
                    }
                return wb_info["default_csv_account"], None
            if exp_s and re.match(r"^WEBULL_(?:DEFAULT|[0-9A-F]{8})$", exp_s):
                return exp_s, None
            return wb_info["default_csv_account"], None

        def _maybe_rekey_single_webull_default(self, resolved_wb_acct: str) -> None:
            if not resolved_wb_acct or resolved_wb_acct == "WEBULL_DEFAULT":
                return
            wb_info = ctx.resolve_effective_webull_accounts_info()
            if len(wb_info["accounts"]) == 1 and wb_info["accounts"][0]["account"] == resolved_wb_acct:
                existing = set(ctx.db.list_accounts())
                other_wb_hex = {
                    a for a in existing
                    if a.startswith("WEBULL_") and a not in ("WEBULL_DEFAULT", resolved_wb_acct)
                }
                if "WEBULL_DEFAULT" in existing and resolved_wb_acct not in existing and not other_wb_hex:
                    ctx.db.rekey_account("WEBULL_DEFAULT", resolved_wb_acct)

        def _handle_ai_review_settings_post(self, body: Dict[str, Any]) -> None:
            """Updates `ai_review` block in `~/pnl_journal_config.json` atomically without touching
            broker adapters, treating blank `api_key` as a no-op (only explicit `clear_api_key: true`
            removes a saved key), and failing closed if existing JSON is corrupt."""
            allowed_keys = {
                "enabled",
                "mask_dollars",
                "preview_before_send",
                "trading_rules",
                "active_provider",
                "providers",
            }
            if not body or not set(body.keys()).issubset(allowed_keys):
                unknown = sorted(set(body.keys()) - allowed_keys)
                self._send_json(
                    400,
                    {"ok": False, "error": f"Unsupported ai_review key(s): {', '.join(unknown) or 'empty'}"},
                )
                return

            for bk in ("enabled", "mask_dollars", "preview_before_send"):
                if bk in body and type(body[bk]) is not bool:
                    self._send_json(400, {"ok": False, "error": f"Expected strict boolean for '{bk}'."})
                    return

            cleaned_rules: Optional[str] = None
            if "trading_rules" in body:
                raw_r = body["trading_rules"]
                if not isinstance(raw_r, str):
                    self._send_json(400, {"ok": False, "error": "Expected string for 'trading_rules'."})
                    return
                norm_r = _strip_control_and_bidi(
                    raw_r.replace("\r\n", "\n").replace("\r", "\n"),
                    allow_newlines=True,
                ).strip()
                if len(norm_r) > MAX_TRADING_RULES_CHARS:
                    self._send_json(
                        400,
                        {"ok": False, "error": f"Trading Rules exceed {MAX_TRADING_RULES_CHARS:,} character limit."},
                    )
                    return
                cleaned_rules = norm_r

            act_prov_in: Optional[str] = None
            if "active_provider" in body:
                ap = body["active_provider"]
                if not isinstance(ap, str) or ap.strip().lower() not in ALLOWED_AI_CONFIG_PROVIDERS:
                    self._send_json(400, {"ok": False, "error": "Invalid 'active_provider'."})
                    return
                act_prov_in = ap.strip().lower()

            provs_in: Optional[Dict[str, Dict[str, Any]]] = None
            if "providers" in body:
                rp = body["providers"]
                if not isinstance(rp, dict):
                    self._send_json(400, {"ok": False, "error": "Expected object for 'providers'."})
                    return
                provs_in = {}
                for pk, pv in rp.items():
                    if pk not in ("ollama", "lmstudio", "gemini", "anthropic", "openai") or not isinstance(pv, dict):
                        self._send_json(400, {"ok": False, "error": f"Invalid provider entry '{pk}'."})
                        return
                    allowed_subkeys = {"model", "base_url"} if pk in AI_LOCAL_PROVIDERS else {"model", "api_key", "clear_api_key"}
                    extra_sub = sorted(set(pv.keys()) - allowed_subkeys)
                    if extra_sub:
                        self._send_json(
                            400,
                            {"ok": False, "error": f"Unsupported field(s) for provider '{pk}': {', '.join(extra_sub)}"},
                        )
                        return

                    entry_u: Dict[str, Any] = {}
                    if "model" in pv:
                        try:
                            entry_u["model"] = _normalize_and_validate_ai_model(pk, pv["model"], required=False)
                        except ValueError as ve:
                            self._send_json(400, {"ok": False, "error": str(ve)})
                            return

                    if pk in AI_LOCAL_PROVIDERS:
                        if "base_url" in pv:
                            try:
                                norm_bu, _, bu_port = _validate_local_loopback_url(pv["base_url"], pk)
                            except ValueError as ve:
                                self._send_json(400, {"ok": False, "error": str(ve)})
                                return
                            if ctx.bound_port and bu_port == ctx.bound_port:
                                self._send_json(
                                    400,
                                    {"ok": False, "error": "Local AI base URL cannot point to PnL Journal's own server port."},
                                )
                                return
                            entry_u["base_url"] = norm_bu
                    else:
                        clear_flag = False
                        if "clear_api_key" in pv:
                            if type(pv["clear_api_key"]) is not bool:
                                self._send_json(400, {"ok": False, "error": f"Expected strict boolean 'clear_api_key' for '{pk}'."})
                                return
                            clear_flag = pv["clear_api_key"]
                        ak_clean = ""
                        if "api_key" in pv:
                            try:
                                ak_clean = _validate_ai_api_key_for_save(pv["api_key"], pk)
                            except ValueError as ve:
                                self._send_json(400, {"ok": False, "error": str(ve)})
                                return
                        if clear_flag and ak_clean:
                            self._send_json(
                                400,
                                {"ok": False, "error": f"Cannot both set and clear 'api_key' for '{pk}' in the same request."},
                            )
                            return
                        if clear_flag:
                            entry_u["_clear_api_key"] = True
                        elif ak_clean:
                            entry_u["api_key"] = ak_clean
                        # Blank api_key ("") is intentionally treated as a strict no-op so existing keys are preserved.

                    provs_in[pk] = entry_u

            def _ai_mutator(doc: Dict[str, Any]) -> None:
                ai_d = doc.get("ai_review")
                if not isinstance(ai_d, dict):
                    ai_d = {}
                if "enabled" in body:
                    ai_d["enabled"] = body["enabled"]
                elif "enabled" not in ai_d:
                    ai_d["enabled"] = False
                if "mask_dollars" in body:
                    ai_d["mask_dollars"] = body["mask_dollars"]
                elif "mask_dollars" not in ai_d:
                    ai_d["mask_dollars"] = False
                if "preview_before_send" in body:
                    ai_d["preview_before_send"] = body["preview_before_send"]
                elif "preview_before_send" not in ai_d:
                    ai_d["preview_before_send"] = True
                if cleaned_rules is not None:
                    ai_d["trading_rules"] = cleaned_rules
                elif "trading_rules" not in ai_d:
                    ai_d["trading_rules"] = ""
                if act_prov_in is not None:
                    ai_d["active_provider"] = act_prov_in
                elif "active_provider" not in ai_d:
                    ai_d["active_provider"] = "handoff"
                ex_provs = ai_d.get("providers")
                if not isinstance(ex_provs, dict):
                    ex_provs = {}
                if provs_in is not None:
                    for pk, p_upd in provs_in.items():
                        cur_p = ex_provs.get(pk)
                        if not isinstance(cur_p, dict):
                            cur_p = {}
                        for uk, uv in p_upd.items():
                            if uk == "_clear_api_key":
                                cur_p.pop("api_key", None)
                            else:
                                cur_p[uk] = uv
                        ex_provs[pk] = cur_p
                ai_d["providers"] = ex_provs
                doc["ai_review"] = ai_d

            try:
                update_journal_config(
                    ctx.journal_config_path,
                    _ai_mutator,
                    extra_forbidden=ctx.forbidden_enforcer_paths,
                )
            except RuntimeError as rte:
                self._send_json(
                    409,
                    {
                        "ok": False,
                        "code": "corrupt_config",
                        "error": f"Refusing to overwrite unreadable ~/.pnl_journal/pnl_journal_config.json ({_redact_sensitive(str(rte))}).",
                    },
                )
                return

            ai_after = ctx.read_ai_review_config()
            self._send_json(
                200,
                {
                    "ok": True,
                    "message": "Saved AI Review settings.",
                    "ai_review": ai_after,
                },
            )

        def _handle_ai_review_action_post(self, path: str, body: Dict[str, Any]) -> None:
            """Handles `/api/ai-review/prompt`, `/api/ai-review/local-models`, `/api/ai-review/generate`,
            `/api/ai-reviews/save`, and `/api/ai-reviews/delete` with strict privacy isolation
            (zero user text, zero raw API keys, and zero upstream error bodies ever logged or leaked)."""
            if ctx.jobs.is_closing() or ctx.jobs.is_updating():
                self._send_json(409, {"ok": False, "error": "Server is updating or shutting down."})
                return

            if path == "/api/ai-review/generate":
                self._handle_ai_review_generate_post(body)
                return
            if path == "/api/ai-review/cloud-models":
                self._handle_ai_review_cloud_models_post(body)
                return

            ai_cfg = ctx.read_ai_review_config()
            if not ai_cfg["enabled"]:
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "code": "ai_review_disabled",
                        "error": "AI Review is currently turned OFF — enable it in Settings > AI Review (Optional) first.",
                    },
                )
                return

            try:
                if path == "/api/ai-review/local-models":
                    prov_in = str(body.get("provider") or "").strip().lower()
                    if prov_in not in AI_LOCAL_PROVIDERS:
                        self._send_json(
                            400,
                            {"ok": False, "error": "Expected local provider ('ollama' or 'lmstudio')."},
                        )
                        return
                    raw_bu = body.get("base_url")
                    if raw_bu is None:
                        raw_bu = (ai_cfg["providers"].get(prov_in) or {}).get("base_url") or _default_local_base_url(prov_in)
                    norm_url, l_host, l_port = _validate_local_loopback_url(raw_bu, prov_in)
                    if not ctx._ai_models_lock.acquire(blocking=False):
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "code": "ai_models_fetch_in_flight",
                                "error": "Already checking local models — please wait a moment.",
                            },
                        )
                        return
                    try:
                        models_path = "/api/tags" if prov_in == "ollama" else "/v1/models"
                        st_code, resp_bytes = ctx._ai_local_request_fn(
                            l_host,
                            l_port,
                            "GET",
                            models_path,
                            None,
                            AI_LOCAL_MODELS_TIMEOUT_SEC,
                            MAX_AI_MODELS_RESPONSE_BYTES,
                            ctx.bound_port,
                        )
                        if st_code != 200:
                            raise _classify_ai_models_list_error(prov_in, st_code, resp_bytes)
                        models = _parse_local_models_response(prov_in, resp_bytes)
                    finally:
                        ctx._ai_models_lock.release()
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "provider": prov_in,
                            "base_url": norm_url,
                            "models": models,
                        },
                    )
                    return

                if path == "/api/ai-review/prompt":
                    scope_type = str(body.get("scope_type") or "session").strip().lower()
                    exclude_notes = body.get("exclude_notes") is True
                    if "exclude_notes" in body and type(body["exclude_notes"]) is not bool:
                        self._send_json(400, {"ok": False, "error": "Expected strict boolean for 'exclude_notes'."})
                        return
                    digest = ctx.db.build_behavioral_digest(
                        scope_type=scope_type,
                        trade_date_et=str(body.get("date") or "").strip() or None,
                        symbol=str(body.get("symbol") or "").strip() or None,
                        year=str(body.get("year") or "").strip() or None,
                        date_from=str(body.get("from") or "").strip() or None,
                        date_to=str(body.get("to") or "").strip() or None,
                        pnl_mode=str(body.get("pnl_mode") or "net"),
                        scratch_threshold=body.get("scratch_threshold", 0.0),
                        account=str(body.get("account") or "").strip() or None,
                    )
                    known_sec, known_accts, canaries = ctx.collect_known_redaction_tokens()
                    built = build_sanitized_ai_prompt(
                        digest,
                        trading_rules=ai_cfg["trading_rules"],
                        mask_dollars=bool(ai_cfg["mask_dollars"]),
                        exclude_notes=exclude_notes,
                        known_secrets=known_sec,
                        known_account_tokens=known_accts,
                        canary_secrets=canaries,
                    )
                    self._send_json(200, {"ok": True, **built})
                    return

                if path == "/api/ai-reviews/save":
                    raw_rid = body.get("review_id")
                    rid_opt: Optional[int] = None
                    if raw_rid is not None and raw_rid != "":
                        if isinstance(raw_rid, bool) or not isinstance(raw_rid, int) or raw_rid <= 0:
                            self._send_json(400, {"ok": False, "error": "Invalid integer 'review_id'."})
                            return
                        rid_opt = raw_rid

                    raw_md = body.get("review_md")
                    if not isinstance(raw_md, str):
                        self._send_json(400, {"ok": False, "error": "Expected string 'review_md'."})
                        return
                    clean_md = _strip_control_and_bidi(raw_md, allow_newlines=True).strip()
                    mask_flag = (
                        bool(body["mask_dollars"])
                        if isinstance(body.get("mask_dollars"), bool)
                        else bool(ai_cfg["mask_dollars"])
                    )
                    prov_in = str(body.get("provider") or "manual").strip().lower()
                    src_raw = body.get("source")
                    if src_raw is None or src_raw == "":
                        src_norm = "handoff"
                    else:
                        if not isinstance(src_raw, str):
                            self._send_json(400, {"ok": False, "error": "Expected string 'source'."})
                            return
                        src_norm = src_raw.strip().lower()
                        if src_norm not in ALLOWED_AI_SOURCES:
                            self._send_json(400, {"ok": False, "error": "Invalid review 'source'."})
                            return
                        if rid_opt is None:
                            if src_norm == "api" and prov_in not in AI_CLOUD_PROVIDERS:
                                self._send_json(
                                    400,
                                    {"ok": False, "error": "Source 'api' requires a cloud provider ('gemini', 'anthropic', or 'openai')."},
                                )
                                return
                            if src_norm == "local" and prov_in not in AI_LOCAL_PROVIDERS:
                                self._send_json(
                                    400,
                                    {"ok": False, "error": "Source 'local' requires a local provider ('ollama' or 'lmstudio')."},
                                )
                                return

                    meta_in = body.get("meta")
                    if meta_in is not None and not isinstance(meta_in, dict):
                        self._send_json(400, {"ok": False, "error": "Expected object for 'meta'."})
                        return
                    clean_meta = _sanitize_ai_review_meta(meta_in) if isinstance(meta_in, dict) else {}

                    saved = ctx.db.save_ai_review(
                        review_md=clean_md,
                        review_id=rid_opt,
                        scope_type=str(body.get("scope_type") or "session"),
                        trade_date_et=str(body.get("date") or "").strip() or None,
                        year=str(body.get("year") or "").strip() or None,
                        date_from=str(body.get("from") or "").strip() or None,
                        date_to=str(body.get("to") or "").strip() or None,
                        account=str(body.get("account") or "").strip() or None,
                        symbol=str(body.get("symbol") or "").strip() or None,
                        pnl_mode=str(body.get("pnl_mode") or "net"),
                        scratch_threshold=body.get("scratch_threshold", 0.0),
                        source=src_norm,
                        provider=prov_in,
                        model=str(body.get("model") or ""),
                        mask_dollars=mask_flag,
                        prompt_version=body.get("prompt_version", AI_PROMPT_SCHEMA_VERSION),
                        prompt_hash=str(body.get("prompt_hash") or ""),
                        meta=clean_meta,
                    )
                    self._send_json(200, {"ok": True, "review": saved})
                    return

                if path == "/api/ai-reviews/delete":
                    raw_rid = body.get("review_id")
                    if isinstance(raw_rid, bool) or not isinstance(raw_rid, int) or raw_rid <= 0:
                        self._send_json(400, {"ok": False, "error": "Valid positive integer 'review_id' is required."})
                        return
                    deleted = ctx.db.delete_ai_review(raw_rid)
                    if not deleted:
                        self._send_json(404, {"ok": False, "error": f"AI review #{raw_rid} not found."})
                        return
                    self._send_json(200, {"ok": True, "deleted": True, "review_id": raw_rid})
                    return
            except _AIProviderError as pe:
                ctx.diagnostics.record(
                    "WARN",
                    "ai_review",
                    "provider_error",
                    {
                        "route": _normalize_api_route_for_bug_signature(path),
                        "error_code": pe.code,
                        "upstream_status": pe.upstream_status,
                    },
                )
                self._send_json(pe.http_status, {"ok": False, "code": pe.code, "error": pe.user_message})
            except JournalDBBusyError as busy_err:
                self._send_json(503, {"ok": False, "code": "db_busy", "error": str(busy_err)})
            except KeyError as ke:
                self._send_json(404, {"ok": False, "error": str(ke.args[0]) if ke.args else "Review not found."})
            except ValueError as ve:
                self._send_json(400, {"ok": False, "error": _redact_sensitive(str(ve))})
            except Exception as exc:
                # Privacy invariant: log ONLY closed class/route identifiers — NEVER prompt/note/review text
                ctx.diagnostics.record(
                    "ERROR",
                    "ai_review",
                    "endpoint_error",
                    {"route": _normalize_api_route_for_bug_signature(path), "exc_type": type(exc).__name__},
                )
                ctx.bug_buffer.record_bug_signature(
                    "http_5xx",
                    type(exc).__name__,
                    _extract_safe_app_location(exc.__traceback__),
                    path,
                    flush_now=True,
                )
                self._send_json(
                    500,
                    {"ok": False, "error": f"AI Review error ({type(exc).__name__}). No user data was transmitted."},
                )

        def _handle_ai_review_cloud_models_post(self, body: Dict[str, Any]) -> None:
            """Explicit-click cloud model listing (`POST /api/ai-review/cloud-models`):
            - Single strict config read (409 `corrupt_config` on unreadable config, 403 if disabled)
            - Accepts optional ephemeral `api_key` in memory only (never saved, returned, or logged)
              or falls back to the saved key for `provider`
            - Per-provider non-blocking lock, hardcoded constant paths, allowlisted HTTPS GET,
              total parser (skips individual malformed IDs), and closed error mapping."""
            try:
                try:
                    _, ai_cfg, raw_secrets = ctx.read_ai_review_snapshot_strict_for_inference()
                except (RuntimeError, ValueError, UnicodeDecodeError):
                    self._send_json(
                        409,
                        {
                            "ok": False,
                            "code": "corrupt_config",
                            "error": "Could not read ~/.pnl_journal/pnl_journal_config.json cleanly — fix or restore config before listing models.",
                        },
                    )
                    return

                if not ai_cfg["enabled"]:
                    self._send_json(
                        403,
                        {
                            "ok": False,
                            "code": "ai_review_disabled",
                            "error": "AI Review is currently turned OFF — enable it in Settings > AI Review (Optional) first.",
                        },
                    )
                    return

                prov_in = str(body.get("provider") or "").strip().lower()
                if prov_in not in AI_CLOUD_PROVIDERS:
                    self._send_json(
                        400,
                        {"ok": False, "error": "Expected cloud provider ('gemini', 'anthropic', or 'openai')."},
                    )
                    return

                active_key = ""
                key_source = "saved"
                if "api_key" in body and body["api_key"] is not None:
                    try:
                        ephem = _validate_ai_api_key_for_save(body["api_key"], prov_in)
                    except ValueError as ve:
                        self._send_json(400, {"ok": False, "error": str(ve)})
                        return
                    if ephem:
                        active_key = ephem
                        key_source = "request"

                if key_source != "request":
                    saved_raw = raw_secrets.get(prov_in, "")
                    active_key = _validate_ai_api_key_strict(saved_raw, prov_in)

                lock = ctx._ai_cloud_models_locks[prov_in]
                if not lock.acquire(blocking=False):
                    lbl = _AI_PROVIDER_DISPLAY_LABELS.get(prov_in, prov_in)
                    self._send_json(
                        409,
                        {
                            "ok": False,
                            "code": "ai_models_fetch_in_flight",
                            "error": f"Already checking available models for {lbl} — please wait a moment.",
                        },
                    )
                    return
                try:
                    req_path = AI_CLOUD_MODELS_PATHS[prov_in]
                    if prov_in == "gemini":
                        req_hdrs = {"x-goog-api-key": active_key}
                    elif prov_in == "anthropic":
                        req_hdrs = {
                            "x-api-key": active_key,
                            "anthropic-version": ANTHROPIC_API_VERSION,
                        }
                    else:
                        req_hdrs = {"Authorization": f"Bearer {active_key}"}

                    st_code, resp_bytes = ctx._ai_cloud_get_fn(
                        AI_CLOUD_PROVIDER_HOSTS[prov_in],
                        req_path,
                        req_hdrs,
                        AI_CLOUD_MODELS_TIMEOUT_SEC,
                        MAX_AI_CLOUD_MODELS_RESPONSE_BYTES,
                    )
                    if st_code != 200:
                        raise _classify_ai_models_list_error(prov_in, st_code, resp_bytes)
                    parsed = _parse_cloud_models_response(prov_in, resp_bytes)
                finally:
                    lock.release()

                self._send_json(
                    200,
                    {
                        "ok": True,
                        "provider": prov_in,
                        "models": parsed["models"],
                        "upstream_count": parsed["upstream_count"],
                        "truncated_catalog": parsed["truncated_catalog"],
                        "key_source": key_source,
                    },
                )
            except _AIProviderError as pe:
                self._send_json(
                    pe.http_status,
                    {"ok": False, "code": pe.code, "error": pe.user_message},
                )
            except Exception as exc:
                ctx.diagnostics.record(
                    "ERROR",
                    "ai_review",
                    "cloud_models_error",
                    {"route": "/api/ai-review/cloud-models", "exc_type": type(exc).__name__},
                )
                ctx.bug_buffer.record_bug_signature(
                    "http_5xx",
                    type(exc).__name__,
                    _extract_safe_app_location(exc.__traceback__),
                    "/api/ai-review/cloud-models",
                    flush_now=True,
                )
                self._send_json(
                    500,
                    {"ok": False, "error": f"Model list request failed ({type(exc).__name__})."},
                )

        def _handle_ai_review_generate_post(self, body: Dict[str, Any]) -> None:
            """1-click / preview-locked AI coaching generation with:
            - Single strict config snapshot read (fail-closed if unreadable/corrupt)
            - Atomic single-flight lock shared with shutdown/update/import jobs
            - Server-built sanitized prompt (client never supplies prompt text)
            - Destination (`expected_provider` + `expected_model`) + `expected_prompt_hash` lock
            - Zero automatic cloud retries, strict allowlist/loopback transport, closed error mapping
            - Post-spend non-destructive draft fallback if DB save fails for any reason."""
            transmitted = False
            act_prov = ""
            try:
                # 1. Single strict config read per request (zero fail-open redaction gap)
                try:
                    j_doc, ai_cfg, raw_secrets = ctx.read_ai_review_snapshot_strict_for_inference()
                except (RuntimeError, ValueError, UnicodeDecodeError):
                    self._send_json(
                        409,
                        {
                            "ok": False,
                            "code": "corrupt_config",
                            "error": "Could not read ~/.pnl_journal/pnl_journal_config.json cleanly — fix or restore config before generating.",
                        },
                    )
                    return

                if not ai_cfg["enabled"]:
                    self._send_json(
                        403,
                        {
                            "ok": False,
                            "code": "ai_review_disabled",
                            "error": "AI Review is currently turned OFF — enable it in Settings > AI Review (Optional) first.",
                        },
                    )
                    return

                if "exclude_notes" in body and type(body["exclude_notes"]) is not bool:
                    self._send_json(400, {"ok": False, "error": "Expected strict boolean for 'exclude_notes'."})
                    return
                exclude_notes = body.get("exclude_notes") is True

                act_prov = str(ai_cfg["active_provider"] or "handoff")
                if act_prov not in AI_LOCAL_PROVIDERS and act_prov not in AI_CLOUD_PROVIDERS:
                    self._send_json(
                        400,
                        {
                            "ok": False,
                            "code": "ai_provider_not_configured",
                            "error": "Thread Handoff mode is active — select a Local or Cloud provider in Settings > AI Review to use 1-click generation.",
                        },
                    )
                    return

                prov_cfg = ai_cfg["providers"].get(act_prov) or {}
                try:
                    cfg_model = _normalize_and_validate_ai_model(act_prov, prov_cfg.get("model"), required=True)
                except ValueError as ve:
                    self._send_json(
                        400,
                        {
                            "ok": False,
                            "code": "ai_provider_not_configured",
                            "error": f"{ve} Configure a model in Settings > AI Review first.",
                        },
                    )
                    return

                api_key_strict = ""
                local_host = ""
                local_port = 0
                if act_prov in AI_CLOUD_PROVIDERS:
                    api_key_strict = _validate_ai_api_key_strict(raw_secrets.get(act_prov), act_prov)
                else:
                    if prov_cfg.get("base_url_error"):
                        self._send_json(
                            400,
                            {
                                "ok": False,
                                "code": "ai_provider_not_configured",
                                "error": "Saved local AI base URL is invalid — fix it in Settings > AI Review.",
                            },
                        )
                        return
                    _, local_host, local_port = _validate_local_loopback_url(prov_cfg.get("base_url"), act_prov)

                # Validate expected_provider / expected_model / expected_prompt_hash format before taking lock
                exp_prov_raw = body.get("expected_provider")
                exp_mod_raw = body.get("expected_model")
                exp_hash_raw = body.get("expected_prompt_hash")
                if exp_prov_raw is not None and not isinstance(exp_prov_raw, str):
                    self._send_json(400, {"ok": False, "error": "Expected string 'expected_provider'."})
                    return
                if exp_mod_raw is not None and not isinstance(exp_mod_raw, str):
                    self._send_json(400, {"ok": False, "error": "Expected string 'expected_model'."})
                    return
                if exp_hash_raw is not None and not isinstance(exp_hash_raw, str):
                    self._send_json(400, {"ok": False, "error": "Expected string 'expected_prompt_hash'."})
                    return

                exp_prov = (exp_prov_raw or "").strip().lower()
                exp_mod = (exp_mod_raw or "").strip()
                exp_hash = (exp_hash_raw or "").strip().lower()
                if exp_hash and not _AI_PROMPT_HASH_RE.fullmatch(exp_hash):
                    self._send_json(400, {"ok": False, "error": "Invalid 'expected_prompt_hash' format."})
                    return

                # 2. Acquire single-flight lock (blocks double-click paid calls, rejects during import/sync/update/shutdown)
                acquired, acq_reason, job_snap = ctx.jobs.begin_ai_generation()
                if not acquired:
                    if acq_reason == "ai_generation_in_flight":
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "code": "ai_generation_in_flight",
                                "error": "An AI review generation is already running — please wait for it to finish.",
                            },
                        )
                        return
                    if acq_reason == "job_running":
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "code": "job_running",
                                "error": "Wait for the active CSV import or broker sync job to finish before generating an AI review.",
                                "job": job_snap,
                            },
                        )
                        return
                    self._send_json(409, {"ok": False, "error": "Server is updating or shutting down."})
                    return

                try:
                    # 3. Build digest + sanitized prompt strictly server-side from our single config snapshot
                    scope_type = str(body.get("scope_type") or "session").strip().lower()
                    digest = ctx.db.build_behavioral_digest(
                        scope_type=scope_type,
                        trade_date_et=str(body.get("date") or "").strip() or None,
                        symbol=str(body.get("symbol") or "").strip() or None,
                        year=str(body.get("year") or "").strip() or None,
                        date_from=str(body.get("from") or "").strip() or None,
                        date_to=str(body.get("to") or "").strip() or None,
                        pnl_mode=str(body.get("pnl_mode") or "net"),
                        scratch_threshold=body.get("scratch_threshold", 0.0),
                        account=str(body.get("account") or "").strip() or None,
                    )
                    known_sec, known_accts, canaries = ctx.collect_known_redaction_tokens(
                        journal_doc_override=j_doc,
                    )
                    built = build_sanitized_ai_prompt(
                        digest,
                        trading_rules=ai_cfg["trading_rules"],
                        mask_dollars=bool(ai_cfg["mask_dollars"]),
                        exclude_notes=exclude_notes,
                        known_secrets=known_sec,
                        known_account_tokens=known_accts,
                        canary_secrets=canaries,
                    )

                    if int(built["trade_count"]) <= 0:
                        self._send_json(
                            400,
                            {
                                "ok": False,
                                "code": "ai_empty_scope",
                                "error": "No closed trades found in this scope — select a session or date range with closed trades before generating an AI review.",
                            },
                        )
                        return

                    # 4. Destination + preview hash confirmation lock (prevents tab-switch cloud redirect & stale prompt sends)
                    require_confirm = bool(ai_cfg["preview_before_send"])
                    if require_confirm or exp_prov or exp_mod:
                        exp_mod_norm = exp_mod
                        if act_prov == "gemini" and exp_mod_norm.startswith("models/"):
                            exp_mod_norm = exp_mod_norm[len("models/"):]
                        if (exp_prov and exp_prov != act_prov) or (exp_mod and exp_mod_norm != cfg_model) or (
                            require_confirm and (not exp_prov or not exp_mod)
                        ):
                            self._send_json(
                                409,
                                {
                                    "ok": False,
                                    "code": "provider_changed",
                                    "error": f"Active AI provider/model changed to {ai_cfg['active_provider_label']} ({cfg_model}) — confirm the updated destination before sending.",
                                    "active_provider": act_prov,
                                    "active_provider_label": ai_cfg["active_provider_label"],
                                    "active_model": cfg_model,
                                    "preview": built,
                                },
                            )
                            return

                    if require_confirm or exp_hash:
                        if not exp_hash or not secrets.compare_digest(exp_hash, built["prompt_hash"]):
                            self._send_json(
                                409,
                                {
                                    "ok": False,
                                    "code": "prompt_changed",
                                    "error": "Prompt content changed since preview (or has not been previewed yet) — review the updated sanitized prompt before sending.",
                                    "preview": built,
                                },
                            )
                            return

                    # 5. Single-shot inference (ZERO automatic retries on cloud to prevent double-billing)
                    t_start = time.monotonic()
                    prompt_text = str(built["prompt_text"])
                    approx_tokens = int(built["approx_tokens"])
                    ollama_ctx_used: Optional[int] = None

                    transmitted = True
                    try:
                        if act_prov == "gemini":
                            req_payload = json.dumps(
                                {"contents": [{"role": "user", "parts": [{"text": prompt_text}]}]},
                                ensure_ascii=False,
                            ).encode("utf-8")
                            st_code, resp_bytes = ctx._ai_cloud_post_fn(
                                AI_CLOUD_PROVIDER_HOSTS["gemini"],
                                f"/v1beta/models/{cfg_model}:generateContent",
                                {"x-goog-api-key": api_key_strict},
                                req_payload,
                                AI_CLOUD_TIMEOUT_SEC,
                            )
                        elif act_prov == "anthropic":
                            req_payload = json.dumps(
                                {
                                    "model": cfg_model,
                                    "max_tokens": ANTHROPIC_MAX_TOKENS,
                                    "messages": [{"role": "user", "content": prompt_text}],
                                },
                                ensure_ascii=False,
                            ).encode("utf-8")
                            st_code, resp_bytes = ctx._ai_cloud_post_fn(
                                AI_CLOUD_PROVIDER_HOSTS["anthropic"],
                                "/v1/messages",
                                {
                                    "x-api-key": api_key_strict,
                                    "anthropic-version": ANTHROPIC_API_VERSION,
                                },
                                req_payload,
                                AI_CLOUD_TIMEOUT_SEC,
                            )
                        elif act_prov == "openai":
                            req_payload = json.dumps(
                                {
                                    "model": cfg_model,
                                    "messages": [{"role": "user", "content": prompt_text}],
                                },
                                ensure_ascii=False,
                            ).encode("utf-8")
                            st_code, resp_bytes = ctx._ai_cloud_post_fn(
                                AI_CLOUD_PROVIDER_HOSTS["openai"],
                                "/v1/chat/completions",
                                {"Authorization": f"Bearer {api_key_strict}"},
                                req_payload,
                                AI_CLOUD_TIMEOUT_SEC,
                            )
                        elif act_prov == "ollama":
                            ollama_ctx_used = _compute_ollama_num_ctx(approx_tokens)
                            req_payload = json.dumps(
                                {
                                    "model": cfg_model,
                                    "messages": [{"role": "user", "content": prompt_text}],
                                    "stream": False,
                                    "options": {"num_ctx": ollama_ctx_used},
                                },
                                ensure_ascii=False,
                            ).encode("utf-8")
                            st_code, resp_bytes = ctx._ai_local_request_fn(
                                local_host,
                                local_port,
                                "POST",
                                "/api/chat",
                                req_payload,
                                AI_LOCAL_TIMEOUT_SEC,
                                MAX_AI_HTTP_RESPONSE_BYTES,
                                ctx.bound_port,
                            )
                        else:  # lmstudio
                            req_payload = json.dumps(
                                {
                                    "model": cfg_model,
                                    "messages": [{"role": "user", "content": prompt_text}],
                                    "stream": False,
                                },
                                ensure_ascii=False,
                            ).encode("utf-8")
                            st_code, resp_bytes = ctx._ai_local_request_fn(
                                local_host,
                                local_port,
                                "POST",
                                "/v1/chat/completions",
                                req_payload,
                                AI_LOCAL_TIMEOUT_SEC,
                                MAX_AI_HTTP_RESPONSE_BYTES,
                                ctx.bound_port,
                            )
                    except _AIProviderError:
                        raise
                    except Exception:
                        # Hard safety fence (B6): NEVER call str(exc) on transport exceptions
                        raise _AIProviderError(
                            "ai_transport_error",
                            502,
                            f"Request to {ai_cfg['active_provider_label']} failed due to a transport error.",
                        )

                    if st_code != 200:
                        raise _classify_ai_upstream_error(act_prov, st_code, resp_bytes, cfg_model)

                    extracted = _extract_ai_provider_reply(
                        act_prov,
                        resp_bytes,
                        configured_model=cfg_model,
                        approx_tokens=approx_tokens,
                        ollama_num_ctx=ollama_ctx_used,
                    )
                    elapsed_ms = int(round((time.monotonic() - t_start) * 1000.0))
                    meta_clean = dict(extracted["meta"])
                    meta_clean["elapsed_ms"] = max(0, elapsed_ms)

                    # 6. Persist using already-canonicalized digest scope; retry on DB busy;
                    # NEVER discard a completed LLM reply on ANY post-spend DB error!
                    c_scope = digest["scope"]
                    source_tag = "local" if act_prov in AI_LOCAL_PROVIDERS else "api"
                    saved_row: Optional[Dict[str, Any]] = None
                    save_err_type = ""
                    for attempt in range(3):
                        try:
                            saved_row = ctx.db.save_ai_review(
                                review_md=extracted["review_md"],
                                scope_type=c_scope["scope_type"],
                                trade_date_et=c_scope["base_date"] or None,
                                year=c_scope["year"] or None,
                                date_from=c_scope["date_from"] or None,
                                date_to=c_scope["date_to"] or None,
                                account=c_scope["account_filter"] or None,
                                symbol=c_scope["symbol_filter"] or None,
                                pnl_mode=c_scope["pnl_mode"],
                                scratch_threshold=c_scope["scratch_threshold"],
                                source=source_tag,
                                provider=act_prov,
                                model=extracted["model"],
                                mask_dollars=bool(ai_cfg["mask_dollars"]),
                                prompt_version=int(built["prompt_version"]),
                                prompt_hash=str(built["prompt_hash"]),
                                meta=meta_clean,
                                lock_timeout_sec=10.0,
                            )
                            break
                        except JournalDBBusyError as busy_e:
                            save_err_type = type(busy_e).__name__
                            if attempt < 2:
                                continue
                            saved_row = None
                        except Exception as save_exc:
                            save_err_type = type(save_exc).__name__
                            ctx.diagnostics.record(
                                "ERROR",
                                "ai_review",
                                "post_generate_save_failed",
                                {
                                    "route": "/api/ai-review/generate",
                                    "provider": act_prov,
                                    "exc_type": save_err_type,
                                },
                            )
                            saved_row = None
                            break

                    if saved_row is None:
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "saved": False,
                                "save_warning": (
                                    "AI coaching review was generated, but saving to SQLite failed "
                                    f"({save_err_type or 'database busy'}). Your generated review has been placed in the editor below — click Save Review once ready."
                                ),
                                "draft": {
                                    "review_md": extracted["review_md"],
                                    "source": source_tag,
                                    "provider": act_prov,
                                    "model": extracted["model"],
                                    "mask_dollars": bool(ai_cfg["mask_dollars"]),
                                    "prompt_version": int(built["prompt_version"]),
                                    "prompt_hash": str(built["prompt_hash"]),
                                    "scope": c_scope,
                                    "meta": meta_clean,
                                },
                                "preview": built,
                                "elapsed_ms": elapsed_ms,
                            },
                        )
                        return

                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "saved": True,
                            "review": saved_row,
                            "preview": built,
                            "elapsed_ms": elapsed_ms,
                        },
                    )
                    return
                finally:
                    ctx.jobs.finish_ai_generation()
            except _AIProviderError as pe:
                ctx.diagnostics.record(
                    "WARN",
                    "ai_review",
                    "provider_error",
                    {
                        "route": "/api/ai-review/generate",
                        "provider": act_prov or "unknown",
                        "error_code": pe.code,
                        "upstream_status": pe.upstream_status,
                    },
                )
                self._send_json(pe.http_status, {"ok": False, "code": pe.code, "error": pe.user_message})
            except ValueError as ve:
                # Only reachable pre-send (e.g. invalid scope params from digest builder)
                self._send_json(400, {"ok": False, "error": _redact_sensitive(str(ve))})
            except Exception as exc:
                ctx.diagnostics.record(
                    "ERROR",
                    "ai_review",
                    "endpoint_error",
                    {
                        "route": "/api/ai-review/generate",
                        "provider": act_prov or "unknown",
                        "exc_type": type(exc).__name__,
                        "stage": "post_send" if transmitted else "pre_send",
                    },
                )
                ctx.bug_buffer.record_bug_signature(
                    "http_5xx",
                    type(exc).__name__,
                    _extract_safe_app_location(exc.__traceback__),
                    "/api/ai-review/generate",
                    flush_now=True,
                )
                tail = (
                    "The request had already been sent to the AI provider."
                    if transmitted
                    else "No user data was transmitted."
                )
                self._send_json(
                    500,
                    {"ok": False, "error": f"AI Review error ({type(exc).__name__}). {tail}"},
                )

        def _handle_bootstrap(self, account: Optional[str] = None) -> None:
            mode_info = ctx.reload_adapters()
            active_dates = ctx.db.list_active_dates(account=account)
            latest_d = active_dates[-1] if active_dates else None

            conn = ctx.db._connect()
            try:
                yr_rows = conn.execute(
                    "SELECT DISTINCT substr(close_date_et, 1, 4) AS y FROM lot_matches WHERE is_excluded = 0 ORDER BY y ASC"
                ).fetchall()
                total_cnt_row = conn.execute("SELECT COUNT(*) AS cnt FROM lot_matches WHERE is_excluded = 0").fetchone()
                any_trade_row = conn.execute("SELECT COUNT(*) AS cnt FROM trades WHERE exclude_reason != 'deleted'").fetchone()
                last_imp = conn.execute(
                    "SELECT timestamp_utc, source, files_scanned, new_fills, upgraded_fills, skipped_fills, trades_built "
                    "FROM import_log ORDER BY import_id DESC LIMIT 1"
                ).fetchone()
                q_cnt_row = conn.execute("SELECT COUNT(*) AS c FROM quarantined_fills").fetchone()
            finally:
                conn.close()

            accounts_catalog, wb_info = ctx.build_accounts_catalog()
            today_et = now_et_date_str()
            cur_yr = int(today_et[:4])
            avail_years = sorted(
                set([str(y) for y in range(2021, cur_yr + 1)] + [r["y"] for r in yr_rows if r["y"]])
            )
            sc_st = ctx.schwab_adapter.get_status()
            wb_st = ctx.webull_adapter.get_status()
            broker_sync_configured = bool(
                mode_info["broker_sync_configured"]
                or sc_st.get("ready")
                or wb_st.get("ready")
            )
            pref_b = ctx.read_user_preferences_and_relay()
            ai_cfg = ctx.read_ai_review_config()
            ctx.maybe_trigger_daily_auto_bug_report_async()
            self._send_json(
                200,
                {
                    "ok": True,
                    "today_et": today_et,
                    "latest_trade_date": latest_d,
                    "has_trades": bool(
                        (total_cnt_row and int(total_cnt_row["cnt"] or 0) > 0)
                        or (any_trade_row and int(any_trade_row["cnt"] or 0) > 0)
                    ),
                    "available_years": avail_years,
                    "active_dates": active_dates,
                    "accounts": accounts_catalog,
                    "disabled_sync_accounts": pref_b["preferences"]["disabled_sync_accounts"],
                    "ignore_swing_trades": ctx.db.get_ignore_swing_trades(),
                    "ignored_tickers": ctx.db.list_ignored_tickers(),
                    "webull_config": {
                        "accounts": wb_info["accounts"],
                        "default_csv_account": wb_info["default_csv_account"],
                    },
                    "quarantined_count": int(q_cnt_row["c"] if q_cnt_row else 0),
                    "default_tos_folder": "",
                    "broker_mode": mode_info["mode"],
                    "enforcer_detected": mode_info["enforcer_detected"],
                    "use_enforcer_credentials": mode_info["use_enforcer_credentials"],
                    "broker_sync_configured": broker_sync_configured,
                    "auto_check_updates": pref_b["preferences"]["auto_check_updates"],
                    "hide_support_prompt": pref_b["preferences"]["hide_support_prompt"],
                    "ai_review": {
                        "enabled": ai_cfg["enabled"],
                        "mask_dollars": ai_cfg["mask_dollars"],
                        "preview_before_send": ai_cfg["preview_before_send"],
                        "has_trading_rules": ai_cfg["has_trading_rules"],
                        "active_provider": ai_cfg["active_provider"],
                        "active_provider_label": ai_cfg["active_provider_label"],
                        "active_provider_ready": ai_cfg["active_provider_ready"],
                        "active_model": ai_cfg["active_model"],
                        "active_provider_missing_reason": ai_cfg["active_provider_missing_reason"],
                    },
                    "last_rollback_notice": ctx.read_last_rollback_notice(),
                    "schwab": sc_st,
                    "webull": wb_st,
                    "last_import": dict(last_imp) if last_imp else None,
                },
            )

    return JournalRequestHandler


# ==============================================================================
# Embedded Dark-Mode Web Dashboard (Zero External Requests / Zero CDNs)
# ==============================================================================

DASHBOARD_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="journal-csrf" content="__CSRF_TOKEN_HTML__">
<title>PnL Journal</title>
<style>
  :root {
    --bg-base: #0b111b;
    --bg-surface: #111a27;
    --bg-elevated: #162233;
    --bg-control: #1a2636;
    --bg-hover: #1f2e42;
    --border-subtle: #1f2f45;
    --border-focus: #38bdf8;
    --text-primary: #e2e8f0;
    --text-secondary: #cbd5e1;
    --text-muted: #7c8fa6;
    --accent-sky: #7dd3fc;
    --accent-pill-fg: #bae6fd;
    --accent-pill-bg: #1a2636;
    --green-fg: #34d399;
    --green-bg: rgba(16, 185, 129, 0.11);
    --green-border: rgba(52, 211, 153, 0.28);
    --red-fg: #f87171;
    --red-bg: rgba(239, 68, 68, 0.11);
    --red-border: rgba(248, 113, 113, 0.28);
    --amber-fg: #fbbf24;
    --amber-bg: rgba(251, 191, 36, 0.11);
    --font-sans: "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, sans-serif;
    --font-mono: "Cascadia Mono", "Consolas", "SFMono-Regular", monospace;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg-base);
    color: var(--text-primary);
    font-family: var(--font-sans);
    font-size: 14px;
    line-height: 1.45;
    -webkit-font-smoothing: antialiased;
  }
  .num {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
  }
  .pos { color: var(--green-fg); }
  .neg { color: var(--red-fg); }
  .flat { color: var(--text-muted); }

  /* Sticky Top Header & Global Filter Bar */
  .topbar {
    position: sticky;
    top: 0;
    z-index: 30;
    background: rgba(11, 17, 27, 0.96);
    border-bottom: 1px solid var(--border-subtle);
    padding: 9px 20px;
  }
  .topbar-inner {
    max-width: 1480px;
    margin: 0 auto;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .topbar-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .brand-tabs {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 14px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 9px;
    font-weight: 700;
    font-size: 16px;
    letter-spacing: 0.2px;
    color: var(--accent-sky);
  }
  .brand-dot {
    width: 9px;
    height: 9px;
    border-radius: 50%;
    background: var(--accent-sky);
    box-shadow: 0 0 8px rgba(125, 211, 252, 0.55);
    transition: background 0.16s, box-shadow 0.16s;
  }
  .brand-dot.offline {
    background: #64748b;
    box-shadow: none;
  }
  .nav-tabs {
    display: flex;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: 8px;
    padding: 3px;
    gap: 3px;
  }
  .nav-tab {
    border: none;
    background: transparent;
    color: var(--text-muted);
    font-family: inherit;
    font-weight: 600;
    font-size: 13px;
    padding: 5px 13px;
    border-radius: 6px;
    cursor: pointer;
    transition: background 0.14s, color 0.14s;
  }
  .nav-tab:hover { color: var(--text-primary); }
  .nav-tab.active {
    background: var(--bg-control);
    color: var(--accent-pill-fg);
  }

  .action-controls, .filter-controls {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 7px;
  }
  .ctrl-group {
    display: flex;
    align-items: center;
    gap: 5px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: 7px;
    padding: 4px 8px;
  }
  .ctrl-label {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.4px;
  }
  input[type="text"], input[type="number"], input[type="date"], select, textarea {
    background: transparent;
    border: none;
    color: var(--text-primary);
    font-family: inherit;
    font-size: 12.5px;
    outline: none;
  }
  select { cursor: pointer; }
  select option {
    background: var(--bg-elevated);
    color: var(--text-primary);
  }
  input[type="date"]::-webkit-calendar-picker-indicator {
    filter: invert(0.75);
    cursor: pointer;
  }
  .sym-input { width: 74px; text-transform: uppercase; font-weight: 600; }
  .clear-btn {
    border: none;
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    padding: 0 3px;
    font-size: 14px;
  }
  .clear-btn:hover { color: var(--text-primary); }

  .toggle-pill {
    display: inline-flex;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: 7px;
    padding: 2px;
  }
  .toggle-pill button {
    border: none;
    background: transparent;
    color: var(--text-muted);
    font-family: inherit;
    font-size: 12px;
    font-weight: 700;
    padding: 4px 9px;
    border-radius: 5px;
    cursor: pointer;
    transition: background 0.12s, color 0.12s;
  }
  .toggle-pill button:hover { color: var(--text-primary); }
  .toggle-pill button.active {
    background: var(--bg-control);
    color: var(--accent-pill-fg);
  }

  /* Date Preset Strip & Clear All Filters Button */
  .preset-strip {
    display: inline-flex;
    align-items: center;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: 7px;
    padding: 2px;
    gap: 2px;
  }
  .preset-btn {
    border: none;
    background: transparent;
    color: var(--text-muted);
    font-family: inherit;
    font-size: 11.5px;
    font-weight: 600;
    padding: 4px 8px;
    border-radius: 5px;
    cursor: pointer;
    transition: background 0.12s, color 0.12s;
  }
  .preset-btn:hover { color: var(--text-primary); }
  .preset-btn.active {
    background: var(--bg-control);
    color: var(--accent-sky);
  }

  .clear-all-btn {
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-muted);
    font-family: inherit;
    font-size: 12px;
    font-weight: 600;
    padding: 5px 10px;
    border-radius: 7px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    transition: all 0.14s;
  }
  .clear-all-btn.active {
    background: rgba(56, 189, 248, 0.13);
    border-color: rgba(125, 211, 252, 0.55);
    color: var(--accent-sky);
  }
  .clear-all-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .btn {
    border: 1px solid var(--border-subtle);
    background: var(--bg-control);
    color: var(--accent-pill-fg);
    font-family: inherit;
    font-size: 12.5px;
    font-weight: 600;
    padding: 5px 11px;
    border-radius: 7px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    transition: background 0.14s, border-color 0.14s;
  }
  .btn:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: #2e4768;
  }
  .btn:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }
  .btn-subtle {
    background: var(--bg-surface);
    color: var(--text-secondary);
  }

  .wknd-pill {
    border: 1px solid rgba(251, 191, 36, 0.42);
    background: rgba(251, 191, 36, 0.11);
    color: var(--amber-fg);
    font-family: inherit;
    font-size: 12px;
    font-weight: 600;
    padding: 4px 10px;
    border-radius: 999px;
    cursor: pointer;
    display: none;
    align-items: center;
    gap: 5px;
  }
  .wknd-pill.visible { display: inline-flex; }
  .wknd-pill:hover { background: rgba(251, 191, 36, 0.19); }

  /* Status Banner */
  .status-bar {
    max-width: 1480px;
    margin: 10px auto 0;
    padding: 0 20px;
    display: none;
  }
  .status-bar.visible { display: block; }
  .status-box {
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-left: 3px solid var(--accent-sky);
    border-radius: 8px;
    padding: 9px 14px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    color: var(--text-secondary);
    font-size: 13px;
  }
  .status-box.warn { border-left-color: var(--amber-fg); }
  .status-box.err { border-left-color: var(--red-fg); }
  .status-box.ok { border-left-color: var(--green-fg); }

  /* Main Container */
  .container {
    max-width: 1480px;
    margin: 0 auto;
    padding: 16px 20px 44px;
  }
  .view { display: none; }
  .view.active { display: block; }

  /* Calendar Header & Grid */
  .cal-header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 14px;
  }
  .cal-nav {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  .cal-title {
    font-size: 20px;
    font-weight: 700;
    color: var(--text-primary);
    min-width: 180px;
    text-align: center;
  }
  .cal-summary {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 16px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: 9px;
    padding: 8px 16px;
  }
  .cal-stat-lbl {
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    color: var(--text-muted);
    margin-right: 6px;
  }
  .cal-stat-val {
    font-size: 16px;
    font-weight: 700;
  }

  .cal-grid {
    display: grid;
    grid-template-columns: repeat(7, minmax(0, 1fr)) 135px;
    gap: 8px;
  }
  .cal-grid.workweek {
    grid-template-columns: repeat(5, minmax(0, 1fr)) 135px;
  }
  .cal-dow {
    text-align: center;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.6px;
    color: var(--text-muted);
    padding: 6px 0;
  }
  .cal-tile {
    min-height: 104px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: 9px;
    padding: 9px 11px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    transition: transform 0.1s, border-color 0.14s, background 0.14s;
    position: relative;
  }
  .cal-tile.clickable { cursor: pointer; }
  .cal-tile.clickable:hover {
    border-color: #35527a;
    transform: translateY(-1px);
  }
  .cal-tile.out-month {
    opacity: 0.28;
    pointer-events: none;
  }
  .cal-tile.win {
    background: linear-gradient(180deg, var(--green-bg), rgba(17, 26, 39, 0.92));
    border-color: var(--green-border);
  }
  .cal-tile.loss {
    background: linear-gradient(180deg, var(--red-bg), rgba(17, 26, 39, 0.92));
    border-color: var(--red-border);
  }
  .cal-tile-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .cal-day-num {
    font-size: 12px;
    font-weight: 700;
    color: var(--text-muted);
  }
  .cal-note-badge {
    font-size: 12px;
    color: var(--accent-sky);
    background: rgba(125, 211, 252, 0.13);
    padding: 1px 6px;
    border-radius: 5px;
    font-weight: 600;
  }
  .cal-pnl {
    font-size: 16.5px;
    font-weight: 700;
    margin: 8px 0 3px;
  }
  .cal-meta {
    font-size: 11.5px;
    color: var(--text-muted);
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .cal-week-total {
    min-height: 104px;
    background: #0e1622;
    border: 1px solid var(--border-subtle);
    border-radius: 9px;
    padding: 9px 11px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }
  .cal-week-lbl {
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    color: var(--accent-sky);
    letter-spacing: 0.4px;
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  /* Cards & Section Headers */
  .card {
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: 10px;
    padding: 16px 18px;
    margin-bottom: 16px;
  }
  .sec-title {
    font-size: 13px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.6px;
    color: var(--accent-sky);
    margin: 0 0 12px;
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  /* Day Drill-Down */
  .drill-topbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 14px;
  }
  .stat-strip {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 10px;
    margin-bottom: 16px;
  }
  .stat-card {
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: 9px;
    padding: 11px 14px;
  }
  .stat-card .k {
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.4px;
    color: var(--text-muted);
    margin-bottom: 4px;
  }
  .stat-card .v {
    font-size: 18px;
    font-weight: 700;
  }
  .stat-card .sub {
    font-size: 11.5px;
    color: var(--text-muted);
    margin-top: 2px;
  }

  .drill-split {
    display: grid;
    grid-template-columns: 1.35fr 1fr;
    gap: 16px;
  }
  .drill-split > .card { min-width: 0; }
  .day-notes-card {
    display: flex;
    flex-direction: column;
  }
  .day-notes-card #dayNotesInput {
    flex: 1 1 auto;
    min-height: 96px;
  }
  @media (max-width: 1050px) {
    .drill-split { grid-template-columns: 1fr; }
    .cal-grid { grid-template-columns: repeat(7, minmax(0, 1fr)); }
    .cal-grid.workweek { grid-template-columns: repeat(5, minmax(0, 1fr)); }
    .cal-week-total { display: none; }
  }

  /* SVG Chart Container */
  .chart-wrap {
    width: 100%;
    position: relative;
  }
  .chart-tooltip {
    position: absolute;
    pointer-events: none;
    background: rgba(15, 23, 36, 0.96);
    border: 1px solid #35527a;
    border-radius: 7px;
    padding: 6px 10px;
    font-size: 12px;
    color: var(--text-primary);
    display: none;
    z-index: 10;
    white-space: nowrap;
  }

  /* Tables */
  .table-wrap { overflow-x: auto; }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }
  th {
    text-align: left;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.45px;
    color: var(--text-muted);
    padding: 9px 10px;
    border-bottom: 1px solid var(--border-subtle);
  }
  th.r, td.r { text-align: right; }
  td {
    padding: 9px 10px;
    border-bottom: 1px solid rgba(31, 47, 69, 0.6);
    color: var(--text-secondary);
  }
  tr.trade-row { cursor: pointer; }
  tr.trade-row:hover td { background: rgba(31, 46, 66, 0.45); }
  tr.fills-row { display: none; background: #0d1520; }
  tr.fills-row.open { display: table-row; }
  .fills-box {
    padding: 10px 14px 12px 28px;
  }
  tr.ticker-row.expandable { cursor: pointer; }
  tr.ticker-row.expandable:hover td { background: rgba(31, 46, 66, 0.45); }
  .tk-exp-btn {
    border: none;
    background: transparent;
    color: var(--accent-sky);
    font: inherit;
    font-weight: 700;
    cursor: pointer;
    padding: 2px 6px;
    border-radius: 4px;
    line-height: 1;
  }
  .tk-exp-btn:focus-visible {
    outline: 1px solid var(--accent-sky);
    outline-offset: 1px;
  }
  tr.ticker-trades-row { display: none; background: #0d1520; }
  tr.ticker-trades-row.open { display: table-row; }
  tr.ticker-trades-row > td {
    padding: 0;
    border-bottom: 1px solid var(--border-subtle);
  }
  .ticker-trades-box {
    background: #0d1520;
    border-left: 2px solid rgba(125, 211, 252, 0.35);
    padding: 0 12px 10px 24px;
    max-height: min(380px, 55vh);
    overflow-y: auto;
    overflow-x: auto;
  }
  table.tk-sub-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
  }
  table.tk-sub-table th {
    position: sticky;
    top: 0;
    z-index: 1;
    background: #0d1520;
    box-shadow: inset 0 -1px 0 var(--border-subtle);
    border-bottom: none;
    padding: 7px 6px;
    font-size: 10.5px;
  }
  table.tk-sub-table td {
    padding: 6px 6px;
    border-bottom: 1px solid rgba(31, 47, 69, 0.45);
  }
  table.tk-sub-table tbody tr:last-child td {
    border-bottom: none;
  }
  table.tk-sub-table tbody tr:hover td {
    background: rgba(31, 46, 66, 0.32);
  }
  @media (max-width: 1300px) {
    .tk-sub-col-hold { display: none; }
  }
  .tk-jump-btn {
    border: 1px solid rgba(125, 211, 252, 0.25);
    background: rgba(125, 211, 252, 0.08);
    color: var(--accent-sky);
    font-family: inherit;
    font-size: 10.5px;
    font-weight: 600;
    padding: 2px 7px;
    border-radius: 5px;
    cursor: pointer;
    white-space: nowrap;
    transition: background 0.14s, border-color 0.14s;
  }
  .tk-jump-btn:hover {
    background: rgba(125, 211, 252, 0.18);
    border-color: rgba(125, 211, 252, 0.48);
  }
  @keyframes tkTradeFlash {
    0% { background: rgba(125, 211, 252, 0.26); }
    100% { background: transparent; }
  }
  tr.trade-row.trade-row-flash td {
    animation: tkTradeFlash 1.2s ease-out;
  }
  @media (prefers-reduced-motion: reduce) {
    tr.trade-row.trade-row-flash td {
      animation: none;
      background: rgba(125, 211, 252, 0.18);
    }
  }
  .side-pill {
    display: inline-block;
    font-size: 11px;
    font-weight: 700;
    padding: 2px 7px;
    border-radius: 5px;
  }
  .side-long { color: var(--green-fg); background: var(--green-bg); }
  .side-short { color: #fca5a5; background: var(--red-bg); }

  /* Notes Form */
  .note-field,
  input[type="text"].note-field,
  input[type="password"].note-field,
  select.note-field,
  textarea.note-field {
    width: 100%;
    background: #0a111b;
    border: 1px solid #2e4668;
    border-radius: 7px;
    padding: 9px 11px;
    color: var(--text-primary);
    outline: none;
    margin-bottom: 10px;
    resize: vertical;
  }
  .note-field:focus,
  input[type="text"].note-field:focus,
  input[type="password"].note-field:focus,
  select.note-field:focus,
  textarea.note-field:focus { border-color: var(--border-focus); }
  .note-field::placeholder {
    color: var(--text-muted);
    font-family: var(--font-sans);
    font-size: 11.5px;
    opacity: 0.92;
  }
  .ai-model-chip-row {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
    margin-top: 6px;
  }
  .ai-model-chip {
    background: var(--bg-control);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-family: var(--font-mono);
    font-size: 10.5px;
    padding: 2px 8px;
    border-radius: 999px;
    cursor: pointer;
    transition: border-color 0.12s ease, color 0.12s ease, background 0.12s ease;
  }
  .ai-model-chip:hover {
    border-color: rgba(125, 211, 252, 0.55);
    color: var(--text-primary);
    background: var(--bg-hover);
  }
  .ai-model-chip.active {
    border-color: var(--border-focus);
    color: var(--accent-sky);
    background: rgba(56, 189, 248, 0.13);
  }

  /* Detailed Stats Metrics Grid & Tradervue-Style Visual Reports */
  .stats-hdr-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 12px;
  }
  .stats-scope-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11.5px;
    font-weight: 600;
    color: var(--accent-pill-fg);
    background: rgba(56, 189, 248, 0.10);
    border: 1px solid rgba(56, 189, 248, 0.25);
    border-radius: 999px;
    padding: 3px 10px;
  }
  .hero-equity-card {
    margin-bottom: 16px;
  }
  .hero-equity-hdr {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 10px;
  }
  .hero-equity-title {
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.65px;
    text-transform: uppercase;
    color: var(--text-secondary);
  }
  .hero-chips {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  .hero-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    background: var(--bg-base);
    border: 1px solid var(--border-subtle);
    border-radius: 7px;
    padding: 3px 9px;
    font-size: 12px;
  }
  .hero-chip .k {
    color: var(--text-muted);
    font-size: 10.5px;
    text-transform: uppercase;
    letter-spacing: 0.4px;
    font-weight: 600;
  }
  .hero-chip .v {
    font-weight: 700;
  }
  .chart-footnote {
    margin-top: 8px;
    font-size: 11.5px;
    color: var(--text-muted);
    line-height: 1.45;
  }
  .metrics-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(195px, 1fr));
    gap: 10px;
    margin-bottom: 16px;
  }
  .report-tabs-wrap {
    display: flex;
    justify-content: center;
    margin-bottom: 16px;
  }
  .report-tabs-bar {
    display: inline-flex;
    flex-wrap: wrap;
    justify-content: center;
    gap: 4px;
    background: #0c1420;
    border: 1px solid var(--border-subtle);
    border-radius: 9px;
    padding: 4px;
  }
  .report-tab {
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    font-family: inherit;
    font-size: 12.5px;
    font-weight: 600;
    padding: 6px 14px;
    border-radius: 6px;
    cursor: pointer;
    transition: background 0.14s, color 0.14s, border-color 0.14s;
  }
  .report-tab:hover {
    color: var(--text-primary);
    background: rgba(31, 46, 66, 0.45);
  }
  .report-tab.active {
    background: var(--bg-elevated);
    color: var(--accent-pill-fg);
    border-color: #2f4a6d;
  }
  .report-grid-2 {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 14px;
    margin-bottom: 14px;
  }
  @media (max-width: 960px) {
    .report-grid-2 { grid-template-columns: 1fr; }
  }
  .report-chart-card {
    background: #0d1522;
    border: 1px solid var(--border-subtle);
    border-radius: 9px;
    padding: 13px 15px 12px;
    min-width: 0;
  }
  .report-chart-hdr {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    justify-content: space-between;
    gap: 6px;
    margin-bottom: 8px;
  }
  .report-chart-title {
    font-size: 11.5px;
    font-weight: 700;
    letter-spacing: 0.55px;
    text-transform: uppercase;
    color: var(--text-secondary);
  }
  .report-chart-cap {
    font-size: 11px;
    color: var(--text-muted);
  }
  .timeframe-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    margin: 2px 0 12px;
  }
  .timeframe-bar select {
    background: var(--bg-elevated);
    border: 1px solid #2e4668;
    border-radius: 7px;
    padding: 5px 10px;
    color: var(--text-primary);
    font-size: 12.5px;
    font-weight: 600;
  }
  .report-table-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-top: 18px;
    padding-top: 14px;
    border-top: 1px solid var(--border-subtle);
    margin-bottom: 10px;
  }
  .hbar-row-bg {
    fill: transparent;
    transition: fill 0.1s ease;
  }
  .hbar-row-group:hover .hbar-row-bg {
    fill: rgba(56, 189, 248, 0.08);
  }
  .donut-slice {
    transition: opacity 0.12s ease;
    cursor: pointer;
  }
  .donut-slice:hover {
    opacity: 0.85;
  }
  .subtabs {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-bottom: 14px;
  }
  .subtab {
    border: 1px solid var(--border-subtle);
    background: var(--bg-base);
    color: var(--text-muted);
    font-family: inherit;
    font-size: 12px;
    font-weight: 600;
    padding: 5px 11px;
    border-radius: 7px;
    cursor: pointer;
  }
  .subtab.active {
    background: var(--bg-control);
    color: var(--accent-pill-fg);
    border-color: #2f4a6d;
  }

  /* Unified CSV Import Modal (Single/Multi-File Drag & Drop + Folder Scan) */
  .modal-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(5, 9, 15, 0.78);
    display: none;
    align-items: center;
    justify-content: center;
    z-index: 50;
  }
  .modal-backdrop.open { display: flex; }
  .modal {
    background: var(--bg-elevated);
    border: 1px solid #2d4463;
    border-radius: 11px;
    width: 560px;
    max-width: 93vw;
    padding: 20px 22px;
  }
  .modal h3 {
    margin: 0 0 6px;
    color: var(--accent-sky);
    font-size: 16px;
  }
  .dropzone {
    border: 1.5px dashed #35527a;
    background: #0d1520;
    border-radius: 9px;
    padding: 18px 14px;
    text-align: center;
    cursor: pointer;
    transition: border-color 0.14s, background 0.14s;
    margin-bottom: 12px;
  }
  .dropzone:hover, .dropzone.dragover {
    border-color: var(--accent-sky);
    background: rgba(56, 189, 248, 0.07);
  }
  .file-chip-list {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 8px;
    justify-content: center;
  }
  .file-chip {
    font-size: 11.5px;
    background: var(--bg-control);
    color: var(--accent-pill-fg);
    border: 1px solid var(--border-subtle);
    border-radius: 5px;
    padding: 2px 8px;
  }

  /* Tabbed Settings Modal (Structured for Schwab, Webull, General + future AI Review tab) */
  .modal-settings {
    width: 680px;
    max-width: 94vw;
    max-height: 90vh;
    overflow-y: auto;
  }
  .settings-pane { display: none; }
  .settings-pane.active { display: block; }
  .settings-status-card {
    background: #0d1520;
    border: 1px solid var(--border-subtle);
    border-radius: 8px;
    padding: 10px 12px;
    margin-bottom: 12px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }
  .settings-badge {
    display: inline-flex;
    align-items: center;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.45px;
    padding: 2px 8px;
    border-radius: 999px;
    border: 1px solid var(--border-subtle);
    background: var(--bg-control);
    color: var(--text-secondary);
  }
  .settings-badge.ok {
    color: var(--green-fg);
    background: var(--green-bg);
    border-color: var(--green-border);
  }
  .settings-badge.warn {
    color: var(--amber-fg);
    background: var(--amber-bg);
    border-color: rgba(251, 191, 36, 0.36);
  }
  .enforcer-link-card {
    background: rgba(56, 189, 248, 0.08);
    border: 1px solid rgba(125, 211, 252, 0.34);
    border-radius: 8px;
    padding: 10px 12px;
    margin-bottom: 13px;
  }
  .settings-kv-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 9px 0;
    border-bottom: 1px solid rgba(31, 47, 69, 0.6);
    font-size: 12.5px;
  }
  .settings-kv-row:last-child { border-bottom: none; }
  .settings-acct-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 6px;
  }
  .btn-danger-subtle {
    background: rgba(239, 68, 68, 0.1);
    border-color: rgba(248, 113, 113, 0.35);
    color: var(--red-fg);
  }
  .btn-danger-subtle:hover:not(:disabled) {
    background: rgba(239, 68, 68, 0.18);
    border-color: rgba(248, 113, 113, 0.55);
  }
  .btn-quit-topbar {
    min-width: 124px;
    justify-content: center;
  }
  .btn-quit-topbar.armed {
    background: rgba(239, 68, 68, 0.24);
    border-color: rgba(248, 113, 113, 0.8);
    color: #fecaca;
    font-weight: 700;
  }
  .btn-quit-topbar.force-armed {
    background: rgba(245, 158, 11, 0.22);
    border-color: rgba(251, 191, 36, 0.82);
    color: #fde68a;
    font-weight: 700;
  }
  .alert-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--amber-fg);
    display: none;
  }
  .alert-dot.visible { display: inline-block; }

  .update-pill {
    display: none;
    align-items: center;
    gap: 6px;
    background: rgba(56, 189, 248, 0.14);
    border: 1px solid rgba(125, 211, 252, 0.45);
    color: var(--accent-sky);
    font-size: 12px;
    font-weight: 700;
    padding: 5px 10px;
    border-radius: 999px;
    cursor: pointer;
    transition: background 0.15s, border-color 0.15s;
  }
  .update-pill.visible { display: inline-flex; }
  .update-pill:hover {
    background: rgba(56, 189, 248, 0.24);
    border-color: rgba(125, 211, 252, 0.75);
  }
  .support-card {
    background: rgba(15, 25, 38, 0.92);
    border: 1px solid var(--border-subtle);
    border-radius: 8px;
    padding: 10px 12px;
    margin-top: 10px;
    font-size: 12px;
    color: var(--text-secondary);
  }
  .support-link {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    color: var(--amber-fg);
    font-weight: 700;
    text-decoration: none;
  }
  .support-link:hover { text-decoration: underline; }
  .changelog-list {
    margin: 6px 0 12px;
    padding-left: 18px;
    color: var(--text-secondary);
    font-size: 12.5px;
    line-height: 1.55;
  }
  .changelog-list li { margin-bottom: 5px; }
  .json-preview-pre {
    background: #080e17;
    border: 1px solid var(--border-subtle);
    border-radius: 8px;
    padding: 10px 12px;
    font-size: 11.5px;
    line-height: 1.45;
    color: #cbd5e1;
    max-height: 250px;
    overflow: auto;
    white-space: pre-wrap;
    word-break: break-word;
    margin: 6px 0 10px;
  }

  /* Hybrid AI Coaching Review Drawer & Safe DOM Markdown Styles */
  .ai-drawer-card {
    border-color: rgba(125, 211, 252, 0.28);
    background: linear-gradient(180deg, rgba(16, 26, 40, 0.98) 0%, rgba(12, 20, 31, 0.98) 100%);
  }
  .ai-drawer-hdr {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }
  .ai-drawer-body {
    display: none;
    margin-top: 12px;
    padding-top: 12px;
    border-top: 1px solid var(--border-subtle);
  }
  .ai-drawer-body.open { display: block; }
  .ai-handoff-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px;
  }
  @media (max-width: 960px) {
    .ai-handoff-grid { grid-template-columns: 1fr; }
  }
  .ai-subcard {
    background: #0b131f;
    border: 1px solid var(--border-subtle);
    border-radius: 8px;
    padding: 11px 13px;
  }
  .ai-gen-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    background: rgba(56, 189, 248, 0.06);
    border: 1px solid rgba(125, 211, 252, 0.28);
    border-radius: 8px;
    padding: 9px 12px;
    margin-bottom: 11px;
  }
  .ai-confirm-bar {
    display: none;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    background: rgba(251, 191, 36, 0.08);
    border: 1px solid rgba(251, 191, 36, 0.38);
    border-radius: 8px;
    padding: 9px 12px;
    margin-bottom: 11px;
  }
  .ai-confirm-bar.open { display: flex; }
  .ai-review-item {
    background: #0b131f;
    border: 1px solid rgba(56, 80, 110, 0.65);
    border-radius: 8px;
    padding: 11px 14px;
    margin-bottom: 10px;
  }
  .ai-review-meta {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    margin-bottom: 8px;
    padding-bottom: 7px;
    border-bottom: 1px solid rgba(31, 47, 69, 0.65);
  }
  .ai-md-body {
    color: var(--text-primary);
    font-size: 13px;
    line-height: 1.58;
    word-break: break-word;
  }
  .ai-md-body h3, .ai-md-body h4 {
    margin: 10px 0 5px;
    color: var(--accent-sky);
    font-size: 13.5px;
    font-weight: 700;
  }
  .ai-md-body h3:first-child, .ai-md-body h4:first-child { margin-top: 0; }
  .ai-md-body p { margin: 0 0 8px; }
  .ai-md-body p:last-child { margin-bottom: 0; }
  .ai-md-body ul, .ai-md-body ol {
    margin: 4px 0 9px;
    padding-left: 20px;
  }
  .ai-md-body li { margin-bottom: 4px; }
  .ai-md-body code {
    font-family: Consolas, "SF Mono", Menlo, monospace;
    font-size: 12px;
    background: rgba(30, 46, 68, 0.72);
    border-radius: 4px;
    padding: 1px 5px;
    color: #e2e8f0;
  }
  .ai-md-body pre {
    background: #070c14;
    border: 1px solid var(--border-subtle);
    border-radius: 6px;
    padding: 9px 11px;
    overflow-x: auto;
    margin: 6px 0 9px;
  }
  .ai-md-body pre code {
    background: transparent;
    padding: 0;
  }
  .ai-md-body blockquote {
    margin: 6px 0 9px;
    padding: 5px 10px;
    border-left: 3px solid var(--accent-sky);
    background: rgba(56, 189, 248, 0.06);
    color: var(--text-secondary);
  }
  .ai-md-body hr {
    border: none;
    border-top: 1px solid var(--border-subtle);
    margin: 10px 0;
  }
  .ai-md-body table {
    width: 100%;
    border-collapse: collapse;
    margin: 6px 0 10px;
    font-size: 12px;
  }
  .ai-md-body th, .ai-md-body td {
    border: 1px solid var(--border-subtle);
    padding: 5px 8px;
    text-align: left;
  }
  .ai-md-body th {
    background: rgba(30, 46, 68, 0.55);
    color: var(--text-primary);
  }

  /* Full-Screen Offline / Server Stopped Overlay */
  .offline-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(6, 10, 17, 0.86);
    backdrop-filter: blur(3px);
    display: none;
    align-items: center;
    justify-content: center;
    z-index: 60;
    padding: 20px;
  }
  .offline-backdrop.open { display: flex; }
  .offline-card {
    background: var(--bg-elevated);
    border: 1px solid #2d4463;
    border-radius: 12px;
    width: 520px;
    max-width: 94vw;
    padding: 22px 24px;
    box-shadow: 0 18px 42px rgba(0, 0, 0, 0.55);
  }
  .offline-card.warn {
    border-color: rgba(251, 191, 36, 0.48);
  }
  .offline-badge {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    padding: 3px 9px;
    border-radius: 999px;
    background: rgba(148, 163, 184, 0.14);
    border: 1px solid rgba(148, 163, 184, 0.3);
    color: var(--text-secondary);
    margin-bottom: 10px;
  }
  .offline-badge.warn {
    background: var(--amber-bg);
    border-color: rgba(251, 191, 36, 0.42);
    color: var(--amber-fg);
  }

  /* Multi-Account Sync Popover & Interactive Account Chips */
  .sync-acct-popover-wrap {
    position: relative;
    display: none;
    align-items: center;
  }
  .sync-acct-popover-wrap.visible { display: inline-flex; }
  .sync-acct-trigger {
    background: rgba(56, 189, 248, 0.10);
    border: 1px solid rgba(125, 211, 252, 0.34);
    color: var(--accent-sky);
    border-radius: 5px;
    padding: 2px 7px;
    font-size: 11px;
    font-weight: 700;
    cursor: pointer;
    margin-left: 4px;
    white-space: nowrap;
  }
  .sync-acct-trigger.partial {
    background: var(--amber-bg);
    border-color: rgba(251, 191, 36, 0.42);
    color: var(--amber-fg);
  }
  .sync-acct-popover {
    display: none;
    position: absolute;
    top: calc(100% + 7px);
    left: 0;
    min-width: 245px;
    background: var(--bg-elevated);
    border: 1px solid #2d4463;
    border-radius: 9px;
    padding: 9px 11px;
    box-shadow: 0 14px 32px rgba(0, 0, 0, 0.52);
    z-index: 45;
  }
  .sync-acct-popover.open { display: block; }
  .sync-acct-item {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 5px 4px;
    font-size: 12px;
    color: var(--text-primary);
    cursor: pointer;
    user-select: none;
    border-radius: 5px;
  }
  .sync-acct-item:hover { background: rgba(56, 189, 248, 0.08); }
  .sync-acct-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    user-select: none;
  }
  .sync-acct-chip.unchecked {
    opacity: 0.62;
    border-style: dashed;
  }
  .trade-edit-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    margin-top: 9px;
    padding-top: 9px;
    border-top: 1px solid rgba(31, 47, 69, 0.65);
  }
  .fee-mini-input {
    width: 82px;
    margin: 0;
    padding: 4px 7px;
    font-size: 12px;
  }
</style>
</head>
<body>

<div id="appShell">
<header class="topbar">
  <div class="topbar-inner">
    <!-- ROW 1: Brand, Main Views, Net/Gross, Import CSV, Broker Sync & Settings -->
    <div class="topbar-row">
      <div class="brand-tabs">
        <div class="brand"><span class="brand-dot" id="brandStatusDot"></span>PnL Journal</div>
        <div class="nav-tabs">
          <button class="nav-tab active" id="tabCalendarBtn" type="button">Calendar</button>
          <button class="nav-tab" id="tabStatsBtn" type="button">Detailed Stats &amp; Breakdowns</button>
        </div>
        <div class="toggle-pill" title="Switch Gross vs. Net P&amp;L across all views">
          <button type="button" id="modeNetBtn" class="active">Net P&amp;L</button>
          <button type="button" id="modeGrossBtn">Gross P&amp;L</button>
        </div>
      </div>

      <div class="action-controls">
        <button class="btn" id="openImportModalBtn" type="button">Import CSV / Folder</button>

        <div class="ctrl-group" id="syncControlsGroup" style="display:none;" title="Pull recent executions from configured brokers">
          <span class="ctrl-label">Sync</span>
          <select id="syncBrokerSel" aria-label="Broker to sync">
            <option value="ALL">All Brokers</option>
            <option value="SCHWAB">Schwab</option>
            <option value="WEBULL">Webull</option>
          </select>
          <select id="syncLookbackSel" aria-label="Sync lookback days" class="num">
            <option value="7">7d</option>
            <option value="30">30d</option>
            <option value="58">58d</option>
          </select>
          <button class="btn" id="syncBrokersBtn" type="button" style="padding:3px 10px;">Sync Now</button>
        </div>

        <label class="ctrl-group" id="autoSyncLabelWrap" style="display:none;cursor:pointer;padding:5px 8px;" title="Auto-Sync on Open: runs a 7-day broker sync automatically when opening PnL Journal (pauses Webull auto-sync while PnL Enforcer is open; click Sync Now anytime for an on-demand sync)">
          <input type="checkbox" id="autoSyncOnOpenChk" style="margin:0;cursor:pointer;">
          <span class="ctrl-label">Auto-Sync</span>
        </label>

        <button class="update-pill" id="updateAvailPill" type="button" title="A verified PnL Journal update is available — click to review release notes">
          <span>Update</span>
          <span class="num" id="updateAvailPillVer"></span>
        </button>

        <button class="btn btn-subtle" id="openSettingsModalBtn" type="button" title="Configure optional Schwab or Webull broker sync &amp; local preferences">
          <span>Settings</span>
          <span class="alert-dot" id="settingsAlertDot"></span>
        </button>

        <button class="btn btn-danger-subtle btn-quit-topbar" id="quitServerBtn" type="button" title="Stop the local PnL Journal background server" aria-label="Quit Server">Quit Server</button>
      </div>
    </div>

    <!-- ROW 2: Account, Ticker, Year, Date Range, Quick ET Presets & Highlighted Clear Filters -->
    <div class="topbar-row">
      <div class="filter-controls">
        <div class="ctrl-group">
          <span class="ctrl-label">Account</span>
          <select id="fAccount">
            <option value="ALL">All Accounts</option>
          </select>
          <div class="sync-acct-popover-wrap" id="syncAccountsMenuWrap">
            <button type="button" class="sync-acct-trigger num" id="syncAccountsMenuBtn" aria-expanded="false" aria-controls="syncAccountsPopover" title="Choose which discovered accounts are included when running Broker Sync">Sync Accts &#9662;</button>
            <div class="sync-acct-popover" id="syncAccountsPopover" role="menu">
              <div style="font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:0.4px;color:var(--text-muted);margin-bottom:5px;">Accounts to Sync</div>
              <div id="syncAccountsCheckList"></div>
              <div style="font-size:10.5px;color:var(--text-muted);margin-top:6px;padding-top:5px;border-top:1px solid var(--border-subtle);">Unchecked accounts stay skipped on Sync Now &amp; Auto-Sync.</div>
            </div>
          </div>
        </div>

        <div class="ctrl-group">
          <span class="ctrl-label">Ticker</span>
          <input type="text" id="fSymbol" class="sym-input" placeholder="ALL" maxlength="24">
          <button class="clear-btn" id="clearSymbolBtn" title="Clear ticker" type="button">&times;</button>
        </div>

        <div class="ctrl-group">
          <span class="ctrl-label">Year</span>
          <select id="fYear">
            <option value="ALL">All Years</option>
          </select>
        </div>

        <div class="ctrl-group">
          <span class="ctrl-label">From</span>
          <input type="date" id="fFrom">
          <span class="ctrl-label">To</span>
          <input type="date" id="fTo">
          <button class="clear-btn" id="clearDatesBtn" title="Clear date range" type="button">&times;</button>
        </div>

        <div class="preset-strip" id="datePresetStrip" title="Quick Eastern Time (ET) date range filters">
          <button type="button" class="preset-btn" data-preset="today">Today</button>
          <button type="button" class="preset-btn" data-preset="week">This Week</button>
          <button type="button" class="preset-btn" data-preset="month">This Month</button>
          <button type="button" class="preset-btn" data-preset="last_month">Last Month</button>
          <button type="button" class="preset-btn" data-preset="ytd">YTD</button>
        </div>

        <button type="button" class="clear-all-btn" id="clearAllFiltersBtn" title="Reset Account, Ticker, Year, and Date Range filters">
          &times; Clear Filters
        </button>
      </div>
    </div>
  </div>
</header>

<div class="status-bar" id="statusBar">
  <div class="status-box" id="statusBox">
    <span id="statusText"></span>
    <button class="clear-btn" id="statusCloseBtn" type="button">&times;</button>
  </div>
</div>

<main class="container">
  <!-- VIEW 1: CALENDAR -->
  <section class="view active" id="viewCalendar">
    <!-- Zero-Trade First-Launch Local CSV Onboarding Card (hidden automatically once trades exist) -->
    <div id="emptyCsvOnboardingCard" style="display:none;background:rgba(17,26,39,0.95);border:1px solid rgba(125,211,252,0.36);border-radius:10px;padding:13px 16px;margin-bottom:14px;">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap;">
        <div>
          <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;">
            <span class="settings-badge ok">Local CSV Mode Ready</span>
            <span style="font-weight:700;color:var(--text-primary);font-size:13.5px;">Import Thinkorswim or Webull CSVs (Zero API Keys Required)</span>
          </div>
          <div style="font-size:12px;color:var(--text-muted);">
            Drop exported <code>.csv</code> files directly (or try the included <code>sample_trades.csv</code>), or choose a local CSV folder to scan automatically.
          </div>
        </div>
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          <button class="btn" id="emptyDropCsvBtn" type="button">Drop / Upload CSV File(s)...</button>
          <button class="btn btn-subtle" id="emptyPickFolderBtn" type="button">Scan Local CSV Folder...</button>
        </div>
      </div>
    </div>

    <div class="cal-header">
      <div class="cal-nav">
        <button class="btn btn-subtle" id="calPrevBtn" type="button">&lsaquo; Prev</button>
        <div class="cal-title" id="calMonthTitle">—</div>
        <button class="btn btn-subtle" id="calNextBtn" type="button">Next &rsaquo;</button>
        <button class="btn btn-subtle" id="calTodayBtn" type="button">Latest / Today</button>

        <div class="toggle-pill" title="Toggle Mon-Fri workweek vs. full 7-day calendar">
          <button type="button" id="calModeWorkweekBtn" class="active">Mon&ndash;Fri</button>
          <button type="button" id="calModeFullBtn">7-Day</button>
        </div>

        <button type="button" class="wknd-pill" id="calWeekendNoticeBtn"></button>
      </div>
      <div class="cal-summary">
        <div><span class="cal-stat-lbl">Monthly P&amp;L</span><span class="cal-stat-val num" id="calMonthlyPnl">$0.00</span></div>
        <div><span class="cal-stat-lbl">Days</span><span class="num" id="calDaysSummary">0 (0W / 0L)</span></div>
        <div><span class="cal-stat-lbl">Trades</span><span class="num" id="calMonthlyTrades">0</span></div>
      </div>
    </div>

    <div class="cal-grid workweek" id="calGrid"></div>
  </section>

  <!-- VIEW 2: DAY DRILL-DOWN -->
  <section class="view" id="viewDay">
    <div class="drill-topbar">
      <div style="display:flex;align-items:center;gap:10px;">
        <button class="btn btn-subtle" id="backToCalBtn" type="button">&larr; Back to Calendar</button>
        <h2 style="margin:0;font-size:19px;" id="dayTitle">—</h2>
      </div>
      <div style="display:flex;gap:8px;">
        <button class="btn btn-subtle" id="prevActiveDayBtn" type="button">&lsaquo; Prev Session</button>
        <button class="btn btn-subtle" id="nextActiveDayBtn" type="button">Next Session &rsaquo;</button>
      </div>
    </div>

    <div class="stat-strip" id="dayStatStrip"></div>

    <div class="card">
      <div class="sec-title">
        <span>Intraday Cumulative Realized P&amp;L (ET)</span>
        <span class="num" style="font-size:12px;color:var(--text-muted);" id="dayCurveCaption"></span>
      </div>
      <div class="chart-wrap" id="dayChartWrap">
        <div class="chart-tooltip" id="dayChartTip"></div>
        <div id="daySvgHost"></div>
      </div>
    </div>

    <div class="drill-split">
      <div class="card">
        <div class="sec-title">
          <span>Tickers Traded</span>
          <button class="btn btn-subtle" id="dayTickersExpandAllBtn" type="button" style="display:none;padding:2px 8px;font-size:11px;text-transform:none;letter-spacing:0;">Expand All</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th style="width:26px;padding-right:0;"></th>
                <th>Symbol</th>
                <th class="r">Trades</th>
                <th class="r">Win Rate</th>
                <th class="r">Volume</th>
                <th class="r">Fees</th>
                <th class="r">P&amp;L</th>
              </tr>
            </thead>
            <tbody id="dayTickersBody"></tbody>
          </table>
        </div>
      </div>

      <div class="card day-notes-card">
        <div class="sec-title">
          <span>Daily Journal &amp; Session Notes</span>
          <span id="dayNoteSaveStatus" style="font-size:11.5px;color:var(--text-muted);text-transform:none;"></span>
        </div>
        <label class="ctrl-label" style="display:block;margin-bottom:4px;">Session Notes</label>
        <textarea id="dayNotesInput" class="note-field" rows="4" placeholder="Execution review, setups traded, what went well or needs tightening..."></textarea>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
          <div>
            <label class="ctrl-label" style="display:block;margin-bottom:4px;">Session Tags (comma-separated)</label>
            <input type="text" id="dayTagsInput" class="note-field" style="margin-bottom:0;" placeholder="A+ Setup, Clean Stops">
          </div>
          <div>
            <label class="ctrl-label" style="display:block;margin-bottom:4px;">Mood / Discipline</label>
            <input type="text" id="dayMoodInput" class="note-field" style="margin-bottom:0;" placeholder="Calm, Followed Plan">
          </div>
        </div>
        <div style="margin-top:10px;display:flex;justify-content:flex-end;">
          <button class="btn" id="saveDayNoteBtn" type="button">Save Notes</button>
        </div>
      </div>
    </div>

    <!-- Optional Session AI Coaching Review Drawer (strictly hidden when ai_review.enabled is false) -->
    <div class="card ai-drawer-card" id="dayAiReviewCard" style="display:none;">
      <div class="ai-drawer-hdr">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          <span style="font-weight:700;font-size:13.5px;color:var(--text-primary);">AI Coaching Review</span>
          <span class="settings-badge" id="dayAiScopeBadge">Session</span>
          <span class="settings-badge ok" id="dayAiPrivacyBadge">PII Stripped</span>
          <span class="num" id="dayAiSavedCountText" style="font-size:11.5px;color:var(--text-muted);">0 saved</span>
        </div>
        <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap;">
          <button class="btn btn-subtle" id="dayOpenAiSettingsBtn" type="button" style="padding:4px 9px;font-size:11.5px;">AI Settings</button>
          <button class="btn" id="dayAiToggleBtn" type="button" aria-expanded="false" aria-controls="dayAiDrawerBody" style="padding:4px 11px;font-size:12px;">Open AI Review</button>
        </div>
      </div>

      <div class="ai-drawer-body" id="dayAiDrawerBody">
        <div id="dayAiSavedWrap" style="display:none;margin-bottom:12px;">
          <div class="ctrl-label" style="margin-bottom:6px;color:var(--accent-sky);">Saved Session Coaching Reviews</div>
          <div id="dayAiSavedList"></div>
        </div>

        <!-- 1-Click Direct Generation Bar (Local Ollama/LM Studio or BYOK Cloud; coexists with Thread Handoff below) -->
        <div class="ai-gen-bar" id="dayAiGenBar">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0;flex:1;">
            <span class="settings-badge" id="dayAiEngineBadge">Thread Handoff</span>
            <span id="dayAiEngineHint" style="font-size:11.5px;color:var(--text-secondary);"></span>
          </div>
          <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap;">
            <button class="btn" id="dayAiGenerateBtn" type="button" style="padding:5px 12px;font-size:12px;">Generate AI Review</button>
          </div>
        </div>

        <div class="ai-confirm-bar" id="dayAiConfirmBar">
          <div id="dayAiConfirmText" style="font-size:12px;color:var(--amber-fg);flex:1;min-width:220px;line-height:1.45;"></div>
          <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap;">
            <button class="btn btn-subtle" id="dayAiCancelSendBtn" type="button" style="padding:4px 10px;font-size:11.5px;">Cancel</button>
            <button class="btn" id="dayAiConfirmSendBtn" type="button" style="padding:5px 12px;font-size:12px;">Confirm &amp; Send</button>
          </div>
        </div>

        <div class="ai-handoff-grid">
          <!-- Step 1: Preview & Copy Sanitized Behavioral Prompt -->
          <div class="ai-subcard">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
              <span style="font-weight:700;font-size:12.5px;color:var(--text-primary);">1. Preview &amp; Copy Prompt</span>
              <span class="num" id="dayAiRedactionStatus" style="font-size:11px;color:var(--accent-sky);">Click Preview to build</span>
            </div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:7px;">
              <label style="display:inline-flex;align-items:center;gap:6px;font-size:11.5px;color:var(--text-secondary);cursor:pointer;" title="Omit your manual session/trade notes and Trading Rules text from this prompt">
                <input type="checkbox" id="dayAiExcludeNotesChk" style="margin:0;cursor:pointer;">
                <span>Exclude free-text notes &amp; rules</span>
              </label>
              <div style="display:flex;align-items:center;gap:6px;">
                <button class="btn btn-subtle" id="dayAiPreviewBtn" type="button" style="padding:4px 9px;font-size:11.5px;">Preview Prompt</button>
                <button class="btn" id="dayAiCopyBtn" type="button" style="padding:4px 10px;font-size:11.5px;">Copy Prompt</button>
              </div>
            </div>
            <pre class="json-preview-pre num" id="dayAiPromptPre" style="max-height:230px;margin:0;">Click "Preview Prompt" (or "Copy Prompt") to generate the sanitized Behavioral Coaching Digest for this session.</pre>
          </div>

          <!-- Step 2: Paste & Save Coaching Response -->
          <div class="ai-subcard">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
              <div style="display:flex;align-items:center;gap:6px;">
                <span style="font-weight:700;font-size:12.5px;color:var(--text-primary);">2. Paste &amp; Save Review</span>
                <span class="settings-badge warn" id="dayAiDraftBadge" style="display:none;font-size:10px;padding:1px 6px;">Unsaved Draft</span>
              </div>
              <span class="num" id="dayAiTargetScopeText" style="font-size:11px;color:var(--text-muted);"></span>
            </div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:7px;">
              <div style="display:flex;align-items:center;gap:6px;">
                <span class="ctrl-label" style="font-size:11px;">Thread Source</span>
                <select id="dayAiProviderSel" style="padding:3px 7px;font-size:11.5px;">
                  <option value="claude">Claude</option>
                  <option value="gemini">Gemini</option>
                  <option value="chatgpt">ChatGPT</option>
                  <option value="local">Local LLM</option>
                  <option value="manual">Manual / Other</option>
                </select>
              </div>
              <button class="btn" id="dayAiSaveReviewBtn" type="button" style="padding:4px 11px;font-size:11.5px;">Save Review</button>
            </div>
            <textarea id="dayAiPasteInput" class="note-field" rows="8" style="margin-bottom:0;resize:vertical;font-size:12.5px;" placeholder="Paste the Markdown coaching response from your Claude, Gemini, ChatGPT, or Local LLM thread (auto-saves on paste)..."></textarea>
          </div>
        </div>
        <div id="dayAiDrawerMsg" role="status" aria-live="polite" style="display:none;font-size:12px;border-radius:7px;padding:7px 10px;margin-top:9px;"></div>
      </div>
    </div>

    <div class="card">
      <div class="sec-title">
        <span>Round-Trip Trades (Click Any Trade to Expand Raw Fills, Edit Fees &amp; Manage Tracking)</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style="width:28px;"></th>
              <th>Symbol</th>
              <th>Side</th>
              <th>Entry (ET)</th>
              <th>Exit (ET)</th>
              <th class="r">Hold</th>
              <th class="r">Shares</th>
              <th class="r">Avg Entry</th>
              <th class="r">Avg Exit</th>
              <th class="r">Fees</th>
              <th class="r">P&amp;L</th>
            </tr>
          </thead>
          <tbody id="dayTradesBody"></tbody>
        </table>
      </div>
    </div>

    <!-- Open / Carried Swing Positions Card (auto-hidden when empty) -->
    <div class="card" id="dayOpenPositionsCard" style="display:none;">
      <div class="sec-title">
        <span>Open / Carried Positions (Unclosed Holdings — Not Counted in Realized Day P&amp;L)</span>
        <span class="num" id="dayOpenPositionsCount" style="font-size:12px;color:var(--text-muted);"></span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Symbol</th>
              <th>Side</th>
              <th>Opened (ET)</th>
              <th class="r">Open Shares</th>
              <th class="r">Avg Entry</th>
              <th>Tracking</th>
              <th class="r">Actions</th>
            </tr>
          </thead>
          <tbody id="dayOpenPositionsBody"></tbody>
        </table>
      </div>
    </div>

    <!-- Untracked / Swing Trades Realized on This Date (auto-hidden when empty) -->
    <div class="card" id="dayExcludedTradesCard" style="display:none;">
      <details id="dayExcludedTradesDetails">
        <summary style="cursor:pointer;font-size:12.5px;font-weight:700;color:var(--text-secondary);user-select:none;display:flex;align-items:center;justify-content:space-between;">
          <span id="dayExcludedTradesSummaryText">Untracked / Swing Trades on This Date (0)</span>
          <span style="font-size:11px;font-weight:500;color:var(--text-muted);">Excluded from day-trading P&amp;L &amp; stats</span>
        </summary>
        <div class="table-wrap" style="margin-top:10px;">
          <table>
            <thead>
              <tr>
                <th>Symbol</th>
                <th>Side</th>
                <th>Entry (ET)</th>
                <th>Exit (ET)</th>
                <th class="r">Shares</th>
                <th class="r">Excluded P&amp;L</th>
                <th>Reason</th>
                <th class="r">Actions</th>
              </tr>
            </thead>
            <tbody id="dayExcludedTradesBody"></tbody>
          </table>
        </div>
      </details>
    </div>
  </section>

  <!-- VIEW 3: DETAILED STATS & BREAKDOWNS -->
  <section class="view" id="viewStats">
    <div class="stats-hdr-row">
      <div style="display:flex;flex-wrap:wrap;align-items:center;gap:10px;">
        <h2 style="margin:0;font-size:19px;">Detailed Performance Statistics &amp; Reports</h2>
        <span class="stats-scope-pill num" id="statsScopeBadge">All Accounts · All Dates · Net P&amp;L</span>
      </div>
      <div class="ctrl-group">
        <span class="ctrl-label">Scratch Tolerance ($)</span>
        <input type="number" id="fScratch" value="0.00" min="0" step="0.05" style="width:68px;" class="num">
      </div>
    </div>

    <!-- HERO CUMULATIVE P&L CARD (Reactive to all global filters & timeframes) -->
    <div class="card hero-equity-card" id="heroEquityCard">
      <div class="hero-equity-hdr">
        <div style="display:flex;flex-wrap:wrap;align-items:center;gap:12px;">
          <span class="hero-equity-title">Cumulative P&amp;L</span>
          <div class="hero-chips" id="heroEquityChips"></div>
        </div>
        <div class="toggle-pill" title="Switch between daily closed-trade curve and trade-by-trade curve">
          <button type="button" id="eqModeDateBtn" class="active">By Date</button>
          <button type="button" id="eqModeTradeBtn">By Trade</button>
        </div>
      </div>
      <div class="chart-wrap" id="heroEquityChartHost"></div>
      <div class="chart-footnote" id="heroEquityFootnote" style="display:none;"></div>
    </div>

    <div class="metrics-grid" id="statsMetricsGrid"></div>

    <!-- Optional Filtered Range AI Coaching Review Drawer (strictly hidden when ai_review.enabled is false) -->
    <div class="card ai-drawer-card" id="statsAiReviewCard" style="display:none;">
      <div class="ai-drawer-hdr">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          <span style="font-weight:700;font-size:13.5px;color:var(--text-primary);">AI Range Coaching Review</span>
          <span class="settings-badge" id="statsAiScopeBadge">All Dates</span>
          <span class="settings-badge ok" id="statsAiPrivacyBadge">PII Stripped</span>
          <span class="num" id="statsAiSavedCountText" style="font-size:11.5px;color:var(--text-muted);">0 saved</span>
        </div>
        <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap;">
          <button class="btn btn-subtle" id="statsOpenAiSettingsBtn" type="button" style="padding:4px 9px;font-size:11.5px;">AI Settings</button>
          <button class="btn" id="statsAiToggleBtn" type="button" aria-expanded="false" aria-controls="statsAiDrawerBody" style="padding:4px 11px;font-size:12px;">Open AI Review</button>
        </div>
      </div>

      <div class="ai-drawer-body" id="statsAiDrawerBody">
        <div id="statsAiSavedWrap" style="display:none;margin-bottom:12px;">
          <div class="ctrl-label" style="margin-bottom:6px;color:var(--accent-sky);">Saved Reviews for Active Range</div>
          <div id="statsAiSavedList"></div>
        </div>

        <details id="statsAiOtherSavedWrap" style="display:none;background:#0b131f;border:1px solid var(--border-subtle);border-radius:8px;padding:8px 12px;margin-bottom:12px;">
          <summary id="statsAiOtherSavedSummary" style="cursor:pointer;font-size:12px;font-weight:700;color:var(--text-secondary);user-select:none;">Other Saved Range Reviews</summary>
          <div id="statsAiOtherSavedList" style="margin-top:10px;"></div>
        </details>

        <!-- 1-Click Direct Generation Bar (Local Ollama/LM Studio or BYOK Cloud; coexists with Thread Handoff below) -->
        <div class="ai-gen-bar" id="statsAiGenBar">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0;flex:1;">
            <span class="settings-badge" id="statsAiEngineBadge">Thread Handoff</span>
            <span id="statsAiEngineHint" style="font-size:11.5px;color:var(--text-secondary);"></span>
          </div>
          <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap;">
            <button class="btn" id="statsAiGenerateBtn" type="button" style="padding:5px 12px;font-size:12px;">Generate AI Review</button>
          </div>
        </div>

        <div class="ai-confirm-bar" id="statsAiConfirmBar">
          <div id="statsAiConfirmText" style="font-size:12px;color:var(--amber-fg);flex:1;min-width:220px;line-height:1.45;"></div>
          <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap;">
            <button class="btn btn-subtle" id="statsAiCancelSendBtn" type="button" style="padding:4px 10px;font-size:11.5px;">Cancel</button>
            <button class="btn" id="statsAiConfirmSendBtn" type="button" style="padding:5px 12px;font-size:12px;">Confirm &amp; Send</button>
          </div>
        </div>

        <div class="ai-handoff-grid">
          <div class="ai-subcard">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
              <span style="font-weight:700;font-size:12.5px;color:var(--text-primary);">1. Preview &amp; Copy Range Prompt</span>
              <span class="num" id="statsAiRedactionStatus" style="font-size:11px;color:var(--accent-sky);">Click Preview to build</span>
            </div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:7px;">
              <label style="display:inline-flex;align-items:center;gap:6px;font-size:11.5px;color:var(--text-secondary);cursor:pointer;" title="Omit your manual session/trade notes and Trading Rules text from this prompt">
                <input type="checkbox" id="statsAiExcludeNotesChk" style="margin:0;cursor:pointer;">
                <span>Exclude free-text notes &amp; rules</span>
              </label>
              <div style="display:flex;align-items:center;gap:6px;">
                <button class="btn btn-subtle" id="statsAiPreviewBtn" type="button" style="padding:4px 9px;font-size:11.5px;">Preview Prompt</button>
                <button class="btn" id="statsAiCopyBtn" type="button" style="padding:4px 10px;font-size:11.5px;">Copy Prompt</button>
              </div>
            </div>
            <pre class="json-preview-pre num" id="statsAiPromptPre" style="max-height:230px;margin:0;">Click "Preview Prompt" (or "Copy Prompt") to generate the sanitized Behavioral Coaching Digest for the active filter range.</pre>
          </div>

          <div class="ai-subcard">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
              <div style="display:flex;align-items:center;gap:6px;">
                <span style="font-weight:700;font-size:12.5px;color:var(--text-primary);">2. Paste &amp; Save Range Review</span>
                <span class="settings-badge warn" id="statsAiDraftBadge" style="display:none;font-size:10px;padding:1px 6px;">Unsaved Draft</span>
              </div>
              <span class="num" id="statsAiTargetScopeText" style="font-size:11px;color:var(--text-muted);"></span>
            </div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:7px;">
              <div style="display:flex;align-items:center;gap:6px;">
                <span class="ctrl-label" style="font-size:11px;">Thread Source</span>
                <select id="statsAiProviderSel" style="padding:3px 7px;font-size:11.5px;">
                  <option value="claude">Claude</option>
                  <option value="gemini">Gemini</option>
                  <option value="chatgpt">ChatGPT</option>
                  <option value="local">Local LLM</option>
                  <option value="manual">Manual / Other</option>
                </select>
              </div>
              <button class="btn" id="statsAiSaveReviewBtn" type="button" style="padding:4px 11px;font-size:11.5px;">Save Review</button>
            </div>
            <textarea id="statsAiPasteInput" class="note-field" rows="8" style="margin-bottom:0;resize:vertical;font-size:12.5px;" placeholder="Paste the Markdown coaching response for this filtered date range (auto-saves on paste)..."></textarea>
          </div>
        </div>
        <div id="statsAiDrawerMsg" role="status" aria-live="polite" style="display:none;font-size:12px;border-radius:7px;padding:7px 10px;margin-top:9px;"></div>
      </div>
    </div>

    <div class="card" id="reportTabsCard">
      <div class="report-tabs-wrap">
        <div class="report-tabs-bar" id="reportTabBar" role="tablist" aria-label="Performance Report Categories">
          <button class="report-tab active" data-rtab="days_times" role="tab" aria-selected="true" type="button">Days/Times</button>
          <button class="report-tab" data-rtab="price_volume" role="tab" aria-selected="false" type="button">Price/Volume</button>
          <button class="report-tab" data-rtab="win_loss" role="tab" aria-selected="false" type="button">Win/Loss/Expectation</button>
          <button class="report-tab" data-rtab="instrument" role="tab" aria-selected="false" type="button">Instrument</button>
        </div>
      </div>

      <div id="reportChartsHost"></div>

      <div class="report-table-bar">
        <span class="report-chart-title" id="breakdownTableTitle">Breakdown Table</span>
        <div class="subtabs" id="breakdownTablePills" style="margin-bottom:0;"></div>
      </div>

      <div class="table-wrap">
        <table>
          <thead id="breakdownTableHead">
            <tr>
              <th>Bucket / Category</th>
              <th class="r">Trades</th>
              <th class="r">Wins</th>
              <th class="r">Losses</th>
              <th class="r">Win Rate</th>
              <th class="r">Profit Factor</th>
              <th class="r">Avg Trade</th>
              <th class="r">Volume</th>
              <th class="r">Total P&amp;L</th>
            </tr>
          </thead>
          <tbody id="breakdownTableBody"></tbody>
        </table>
      </div>
    </div>
  </section>
</main>
</div>

<!-- Unified Import CSV Files / Scan Folder Modal (Auto-detects TOS & Webull) -->
<div class="modal-backdrop" id="importModal" role="dialog" aria-modal="true" aria-label="Import Trade CSVs">
  <div class="modal">
    <h3>Import Trade CSVs (Thinkorswim &amp; Webull)</h3>
    <p style="color:var(--text-muted);font-size:12.5px;margin:0 0 12px;">
      Auto-detects Thinkorswim Account Statements and Webull Order Records (Equities + Options), skips duplicates, upgrades settled fees, and rebuilds FIFO round-trips.
    </p>

    <div class="toggle-pill" style="margin-bottom:12px;">
      <button type="button" id="impModeFilesBtn" class="active">Upload File(s)</button>
      <button type="button" id="impModeFolderBtn">Scan Folder</button>
    </div>

    <!-- Pane A: Single or Multi-File Drag & Drop / File Picker -->
    <div id="impFilesPane">
      <input type="file" id="csvFileInput" accept=".csv,text/csv" multiple style="display:none;">
      <div class="dropzone" id="csvDropzone">
        <div style="font-weight:600;color:var(--text-primary);margin-bottom:4px;">
          Drop 1 or more <code>.csv</code> files here, or <span style="color:var(--accent-sky);text-decoration:underline;">Choose File(s)...</span>
        </div>
        <div style="font-size:12px;color:var(--text-muted);">
          Supports single-day TOS statements or overlapping Webull order exports (up to 50 files)
        </div>
        <div class="file-chip-list" id="selectedFilesList"></div>
      </div>
    </div>

    <!-- Pane B: Recursive Folder Scan -->
    <div id="impFolderPane" style="display:none;">
      <div style="display:flex;gap:8px;margin-bottom:6px;">
        <input type="text" id="csvFolderInput" class="note-field" style="margin-bottom:0;flex:1;" placeholder="Select a folder containing Thinkorswim or Webull CSVs...">
        <button class="btn btn-subtle" id="browseFolderBtn" type="button">Browse...</button>
      </div>
      <div id="folderInspectSummary" style="font-size:11.5px;color:var(--text-muted);min-height:16px;margin-bottom:8px;"></div>
    </div>

    <!-- Context-aware Webull target account selector (shown ONLY when >1 Webull account exists AND Webull CSVs are detected) -->
    <div id="wbAccountSelectWrap" style="display:none;margin-bottom:12px;">
      <label class="ctrl-label" style="display:block;margin-bottom:4px;color:var(--accent-sky);">Target Webull Account (Required for Webull CSVs)</label>
      <select id="impWebullAccountSel" class="note-field" style="margin-bottom:0;border-color:rgba(125,211,252,0.45);"></select>
    </div>

    <div id="impModalHint" style="display:none;font-size:12px;color:var(--amber-fg);margin-bottom:10px;"></div>

    <label style="display:flex;align-items:center;gap:7px;color:var(--text-secondary);font-size:12.5px;margin-bottom:16px;cursor:pointer;">
      <input type="checkbox" id="impForceRescan"> Force full re-parse of previously imported files
    </label>

    <div style="display:flex;justify-content:flex-end;gap:8px;">
      <button class="btn btn-subtle" id="cancelImportModalBtn" type="button">Cancel</button>
      <button class="btn" id="startImportBtn" type="button">Import Now</button>
    </div>
  </div>
</div>

<!-- Tabbed Settings Modal (General & Local CSV | Schwab Sync | Webull Sync; future-ready for AI Review tab) -->
<div class="modal-backdrop" id="settingsModal" role="dialog" aria-modal="true" aria-label="PnL Journal Settings">
  <div class="modal modal-settings">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:8px;">
      <h3 style="margin:0;">Settings</h3>
      <button class="clear-btn" id="closeSettingsTopBtn" type="button" title="Close Settings">&times;</button>
    </div>
    <p style="color:var(--text-muted);font-size:12.5px;margin:0 0 12px;">
      PnL Journal runs 100% locally off Thinkorswim &amp; Webull CSV exports with zero API setup. Pick a local CSV folder below, or optionally connect Schwab / Webull API sync (stored locally in <code>~/.pnl_journal/pnl_journal_config.json</code>).
    </p>

    <!-- Conditional PnL Enforcer Link Card (rendered ONLY when PnL Enforcer config is auto-detected) -->
    <div class="enforcer-link-card" id="enforcerLinkCard" style="display:none;">
      <label style="display:flex;align-items:flex-start;gap:9px;cursor:pointer;">
        <input type="checkbox" id="useEnforcerCredsChk" style="margin-top:3px;cursor:pointer;">
        <div>
          <div style="font-weight:700;color:var(--accent-sky);font-size:13px;">Use PnL Enforcer Credentials</div>
          <div style="font-size:11.5px;color:var(--text-muted);margin-top:2px;">
            Auto-detected local <code id="enforcerConfigPathCode">~/.pnl_enforcer/enforcer_config.json</code>. Reads Enforcer config &amp; Webull session strictly read-only; if the 30-min Schwab token expires while Enforcer is closed, silently refreshes <code>schwab_token.json</code> via sibling <code>.lock</code> within the 7-day OAuth window.
          </div>
        </div>
      </label>
    </div>

    <div class="subtabs" id="settingsTabs" role="tablist" style="margin-bottom:12px;">
      <button type="button" class="subtab active" role="tab" aria-selected="true" data-stab="general" id="stabGeneralBtn">General &amp; Local CSV</button>
      <button type="button" class="subtab" role="tab" aria-selected="false" data-stab="schwab" id="stabSchwabBtn">Schwab Sync (Optional)</button>
      <button type="button" class="subtab" role="tab" aria-selected="false" data-stab="webull" id="stabWebullBtn">Webull Sync (Optional)</button>
      <button type="button" class="subtab" role="tab" aria-selected="false" data-stab="ai_review" id="stabAiReviewBtn">AI Review (Optional)</button>
    </div>

    <!-- SETTINGS PANE 1: SCHWAB STANDALONE OAUTH 2.0 -->
    <div class="settings-pane" id="spaneSchwab" data-spane="schwab">
      <div class="settings-status-card" id="scSettingsStatusBox">
        <span class="settings-badge" id="scSettingsStatusBadge">Not Configured</span>
        <span id="scSettingsStatusText" style="font-size:12px;color:var(--text-secondary);flex:1;"></span>
      </div>

      <div id="scEnforcerLinkedNote" style="display:none;font-size:12px;color:var(--text-muted);background:#0d1520;border:1px solid var(--border-subtle);border-radius:8px;padding:10px 12px;margin-bottom:12px;">
        Currently linked to PnL Enforcer (<code>enforcer_config.json</code> read-only; lock-coordinated 30-min <code>schwab_token.json</code> refresh within the 7-day OAuth window). Turn off <strong>Use PnL Enforcer Credentials</strong> above if you prefer to configure a standalone Schwab Developer App in <code>~/.pnl_journal/pnl_journal_schwab_token.json</code>.
      </div>

      <div id="scStandaloneFormWrap">
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:8px;">
          <div>
            <label class="ctrl-label" style="display:block;margin-bottom:4px;">Schwab App Key</label>
            <input type="text" id="scAppKeyInput" class="note-field num" style="margin-bottom:0;" autocomplete="off" spellcheck="false" placeholder="Enter Schwab App Key">
          </div>
          <div>
            <label class="ctrl-label" style="display:block;margin-bottom:4px;">Schwab App Secret</label>
            <input type="password" id="scAppSecretInput" class="note-field num" style="margin-bottom:0;" autocomplete="new-password" placeholder="Enter Schwab App Secret">
          </div>
        </div>

        <div style="margin-bottom:10px;">
          <label class="ctrl-label" style="display:block;margin-bottom:4px;">Callback URL (Must Match Your Schwab App Registration)</label>
          <input type="text" id="scCallbackUrlInput" class="note-field num" style="margin-bottom:0;" autocomplete="off" spellcheck="false" placeholder="Loopback HTTPS callback URI">
        </div>

        <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px;">
          <button class="btn" id="scOpenAuthBtn" type="button">1. Open Schwab Login</button>
          <button class="btn btn-subtle" id="scSaveKeysBtn" type="button">Save Keys Only</button>
        </div>

        <div style="background:#0d1520;border:1px solid var(--border-subtle);border-radius:8px;padding:10px 12px;margin-bottom:10px;">
          <div style="font-size:11.5px;color:var(--text-muted);margin-bottom:7px;">
            After approving in Schwab, your browser redirects to a blank <code>127.0.0.1</code> address (<em>refused to connect</em> is expected). Copy that full address-bar URL within ~30 seconds and paste it here:
          </div>
          <div style="display:flex;gap:8px;">
            <input type="password" id="scRedirectInput" class="note-field num" style="margin-bottom:0;flex:1;" autocomplete="new-password" placeholder="Paste full 127.0.0.1 redirect URL (or code)...">
            <button class="btn" id="scExchangeCodeBtn" type="button">2. Complete Auth</button>
          </div>
        </div>
      </div>

      <div id="scAccountsWrap" style="display:none;margin-bottom:10px;">
        <div class="ctrl-label">Discovered Schwab Accounts</div>
        <div class="settings-acct-chips" id="scAccountsList"></div>
      </div>

      <div id="scDisconnectWrap" style="display:none;margin-bottom:6px;">
        <button class="btn btn-danger-subtle" id="scDisconnectBtn" type="button">Disconnect Standalone Schwab</button>
      </div>
    </div>

    <!-- SETTINGS PANE 2: WEBULL STANDALONE HMAC-SHA256 -->
    <div class="settings-pane" id="spaneWebull" data-spane="webull">
      <div class="settings-status-card" id="wbSettingsStatusBox">
        <span class="settings-badge" id="wbSettingsStatusBadge">Not Configured</span>
        <span id="wbSettingsStatusText" style="font-size:12px;color:var(--text-secondary);flex:1;"></span>
      </div>

      <div id="wbEnforcerLinkedNote" style="display:none;font-size:12px;color:var(--text-muted);background:#0d1520;border:1px solid var(--border-subtle);border-radius:8px;padding:10px 12px;margin-bottom:12px;">
        Currently linked read-only to PnL Enforcer's Webull credentials. Turn off <strong>Use PnL Enforcer Credentials</strong> above if you prefer to configure standalone Webull OpenAPI keys in <code>~/.pnl_journal/pnl_journal_config.json</code>.
      </div>

      <div id="wbStandaloneFormWrap">
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:10px;">
          <div>
            <label class="ctrl-label" style="display:block;margin-bottom:4px;">Webull App Key</label>
            <input type="text" id="wbAppKeyInput" class="note-field num" style="margin-bottom:0;" autocomplete="off" spellcheck="false" placeholder="Enter Webull App Key">
          </div>
          <div>
            <label class="ctrl-label" style="display:block;margin-bottom:4px;">Webull App Secret</label>
            <input type="password" id="wbAppSecretInput" class="note-field num" style="margin-bottom:0;" autocomplete="new-password" placeholder="Enter Webull App Secret">
          </div>
        </div>

        <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px;">
          <button class="btn" id="wbSaveDiscoverBtn" type="button">Save &amp; Discover Accounts</button>
        </div>
      </div>

      <div id="wbAccountsWrap" style="display:none;margin-bottom:10px;">
        <div class="ctrl-label">Discovered Webull Accounts</div>
        <div class="settings-acct-chips" id="wbAccountsList"></div>
      </div>

      <div id="wbDisconnectWrap" style="display:none;margin-bottom:6px;">
        <button class="btn btn-danger-subtle" id="wbDisconnectBtn" type="button">Disconnect Standalone Webull</button>
      </div>
    </div>

    <!-- SETTINGS PANE 3: GENERAL, LOCAL CSV FOLDER, OPT-IN UPDATES, SAFE DIAGNOSTICS & SUPPORT -->
    <div class="settings-pane active" id="spaneGeneral" data-spane="general">
      <div id="genRollbackNoticeBox" style="display:none;font-size:12px;color:var(--amber-fg);background:var(--amber-bg);border:1px solid rgba(251,191,36,0.38);border-radius:8px;padding:9px 11px;margin-bottom:10px;"></div>
      <div id="genMigrationNoticeBox" style="display:none;font-size:12px;color:var(--amber-fg);background:var(--amber-bg);border:1px solid rgba(251,191,36,0.38);border-radius:8px;padding:9px 11px;margin-bottom:10px;"></div>

      <!-- Primary Local CSV Folder & Importer Card (Zero API Keys Required) -->
      <div style="background:rgba(56,189,248,0.06);border:1px solid rgba(125,211,252,0.32);border-radius:8px;padding:11px 14px;margin-bottom:10px;">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:4px;">
          <span style="font-size:13px;font-weight:700;color:var(--text-primary);">Local CSV Files &amp; Folder (No API Keys Needed)</span>
          <span class="settings-badge ok">Works Offline</span>
        </div>
        <div style="font-size:11.5px;color:var(--text-muted);line-height:1.45;margin-bottom:9px;">
          Import Thinkorswim Account Statements and Webull Order Records anytime. Your last-picked CSV folder is remembered locally in this browser (opens <code>~/Downloads</code> when unset; full path is editable inside the Importer).
        </div>
        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;background:#0d1520;border:1px solid var(--border-subtle);border-radius:7px;padding:8px 10px;">
          <div style="min-width:0;flex:1;">
            <div class="ctrl-label" style="font-size:10.5px;margin-bottom:2px;">CSV Folder (Remembered)</div>
            <div class="num" id="genRememberedFolderText" style="font-size:12px;color:var(--text-primary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">Not set (opens ~/Downloads)</div>
          </div>
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <button class="btn btn-subtle" id="settingsPickCsvFolderBtn" type="button" style="padding:4px 10px;font-size:12px;">Choose Folder...</button>
            <button class="btn btn-subtle" id="settingsToggleManualFolderBtn" type="button" aria-expanded="false" aria-controls="settingsManualFolderWrap" style="padding:4px 9px;font-size:11.5px;">Type / Paste Path</button>
            <button class="btn" id="settingsOpenImporterBtn" type="button" style="padding:4px 10px;font-size:12px;">Import / Scan CSV...</button>
            <button class="btn btn-subtle" id="clearRememberedFolderBtn" type="button" style="padding:4px 8px;font-size:11.5px;">Clear</button>
          </div>
        </div>
        <div id="settingsManualFolderWrap" style="display:none;margin-top:8px;padding-top:8px;border-top:1px solid var(--border-subtle);">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <input type="text" id="settingsManualFolderInput" class="note-field num" style="margin-bottom:0;flex:1;min-width:190px;padding:5px 9px;font-size:12px;" autocomplete="off" spellcheck="false" aria-label="Local CSV folder path" placeholder="Paste folder path (e.g. ~/Downloads or C:\Trades\CSVs)">
            <button class="btn" id="settingsSaveManualFolderBtn" type="button" style="padding:5px 10px;font-size:12px;">Save Folder</button>
            <button class="btn btn-subtle" id="settingsCancelManualFolderBtn" type="button" style="padding:5px 9px;font-size:11.5px;">Cancel</button>
          </div>
        </div>
      </div>

      <div style="background:#0d1520;border:1px solid var(--border-subtle);border-radius:8px;padding:8px 14px;margin-bottom:10px;">
        <div class="settings-kv-row">
          <span class="ctrl-label">Application</span>
          <div style="display:flex;align-items:center;gap:8px;">
            <span class="num" id="genAppVersionText" style="color:var(--text-primary);font-weight:600;">PnL Journal</span>
            <button class="btn btn-subtle" id="openWhatsNewBtn" type="button" style="padding:2px 8px;font-size:11px;">What&#39;s New</button>
          </div>
        </div>
        <div class="settings-kv-row">
          <span class="ctrl-label">Active Sync Mode</span>
          <span id="genSyncModeText" style="color:var(--accent-sky);font-weight:600;">CSV-Only Mode</span>
        </div>
        <div class="settings-kv-row">
          <span class="ctrl-label">Active SQLite Database</span>
          <span class="num" id="genDbPathText" style="color:var(--text-primary);">~/.pnl_journal/pnl_journal.db</span>
        </div>
        <div class="settings-kv-row">
          <span class="ctrl-label">Stored Records</span>
          <span class="num" id="genDbCountsText" style="color:var(--text-secondary);">0 executions &middot; 0 closed trades</span>
        </div>
      </div>

      <!-- Swing Trades, Ignored Tickers (e.g. VOO) & Sync-Proof Ignored/Deleted Trades Card -->
      <div style="background:#0d1520;border:1px solid var(--border-subtle);border-radius:8px;padding:10px 14px;margin-bottom:10px;">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:6px;">
          <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-size:12.5px;color:var(--text-primary);font-weight:600;">
            <input type="checkbox" id="ignoreSwingsChk" style="margin:0;cursor:pointer;">
            <span>Auto-ignore overnight / multi-day swing trades</span>
          </label>
          <span class="num" id="genExcludedCountsBadge" style="font-size:11.5px;color:var(--text-muted);">0 untracked</span>
        </div>
        <div style="font-size:11.5px;color:var(--text-muted);margin-bottom:9px;">
          Excludes multi-day swing holdings and parked ETF tickers (like <code>VOO</code>) from day-trading P&amp;L, stats, and AI reviews while keeping sync tombstones so ignored or deleted trades never reappear on Sync.
        </div>
        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:7px;">
          <input type="text" id="ignoreTickerInput" class="note-field num" style="margin:0;width:150px;padding:5px 8px;font-size:12px;text-transform:uppercase;" maxlength="24" placeholder="Ticker (e.g. VOO)">
          <select id="ignoreTickerScopeSel" class="note-field" style="margin:0;width:175px;padding:5px 8px;font-size:12px;">
            <option value="ALL">All Accounts</option>
          </select>
          <button class="btn btn-subtle" id="addIgnoredTickerBtn" type="button" style="padding:5px 10px;font-size:12px;">Always Ignore Ticker</button>
        </div>
        <div class="file-chip-list" id="ignoredTickersChipList" style="margin-top:4px;"></div>
        <details id="manageExcludedTradesWrap" style="display:none;margin-top:9px;padding-top:8px;border-top:1px solid rgba(31,47,69,0.6);">
          <summary id="manageExcludedTradesSummary" style="cursor:pointer;font-size:12px;font-weight:600;color:var(--accent-sky);user-select:none;">Manage Ignored &amp; Deleted Trades (0)</summary>
          <div id="manageExcludedTradesList" style="margin-top:8px;max-height:210px;overflow-y:auto;"></div>
        </details>
      </div>

      <!-- Opt-In Auto-Updater Card (Strictly OFF by default) -->
      <div style="background:#0d1520;border:1px solid var(--border-subtle);border-radius:8px;padding:10px 14px;margin-bottom:10px;">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">
          <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-size:12.5px;color:var(--text-primary);font-weight:600;">
            <input type="checkbox" id="autoCheckUpdatesChk" style="margin:0;cursor:pointer;">
            <span>Automatically check GitHub Releases for updates</span>
          </label>
          <button class="btn btn-subtle" id="checkUpdatesNowBtn" type="button" style="padding:4px 10px;font-size:12px;">Check for Updates Now</button>
        </div>
        <div id="genUpdateStatusText" style="font-size:11.5px;color:var(--text-muted);margin-top:6px;">
          Off by default &mdash; zero background calls unless enabled or checked manually.
        </div>
        <div id="genUpdateOptInHint" style="display:none;margin-top:8px;padding:8px 10px;border-radius:7px;background:rgba(56,189,248,0.08);border:1px solid rgba(125,211,252,0.28);font-size:11.5px;color:var(--text-secondary);">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;">
            <span>Privacy-first default: automatic update checks start <strong>OFF</strong>. Enable the toggle above anytime if you want a quiet topbar badge when a new verified release ships.</span>
            <button class="btn btn-subtle" id="dismissUpdateOptInHintBtn" type="button" style="padding:2px 8px;font-size:11px;white-space:nowrap;">Got it</button>
          </div>
        </div>
      </div>

      <!-- Two-Tier Diagnostics & Safe/Sanitized Bug Reporting Card -->
      <div style="background:#0d1520;border:1px solid var(--border-subtle);border-radius:8px;padding:10px 14px;margin-bottom:10px;">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">
          <div>
            <div style="font-size:12.5px;font-weight:600;color:var(--text-primary);">Safe / Sanitized Bug Reporting</div>
            <div style="font-size:11.5px;color:var(--text-muted);margin-top:2px;">
              Detailed logs stay strictly local (<code>~/.pnl_journal/pnl_journal_diagnostics.jsonl</code>). Outbound reports contain allowlisted error codes only &mdash; never trades, tickers, P&amp;L, notes, or raw logs.
            </div>
          </div>
          <div style="display:flex;align-items:center;gap:8px;">
            <span class="num" id="genBugSigCountText" style="font-size:11.5px;color:var(--text-muted);">0 buffered</span>
            <button class="btn btn-subtle" id="openBugReportModalBtn" type="button" style="padding:4px 10px;font-size:12px;">Preview / Report Issue</button>
          </div>
        </div>
        <div id="genAutoDailyBugWrap" style="display:none;margin-top:9px;padding-top:9px;border-top:1px solid rgba(31,47,69,0.6);">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">
            <label style="display:flex;align-items:flex-start;gap:8px;cursor:pointer;font-size:12px;color:var(--text-secondary);flex:1;">
              <input type="checkbox" id="autoDailyBugChk" style="margin-top:2px;cursor:pointer;">
              <span>Auto-send daily sanitized error summary (only on days with errors) to <code id="genRelayHostText">relay</code> <span style="color:var(--text-muted);">(relay sees request IP)</span></span>
            </label>
            <button class="btn btn-subtle" id="viewLastSentBugBtn" type="button" style="display:none;padding:3px 8px;font-size:11px;">View Last Sent</button>
          </div>
        </div>
      </div>

      <div style="font-size:11.5px;color:var(--text-muted);line-height:1.5;">
        All trades, notes, and optional credentials stay 100% local on your machine (SQLite WAL on <code>127.0.0.1</code> with zero external CDNs or telemetry).
      </div>

      <!-- Quiet, Permanently Dismissible Support Card (Zero Remote Images / Zero Tracking) -->
      <div class="support-card" id="genSupportCard" style="display:none;">
        <div style="margin-bottom:7px;">
          PnL Journal is 100% free &amp; offline. If it saved you a $49/mo journal subscription, feel free to toss a coffee in the jar.
        </div>
        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">
          <a class="support-link" id="genSupportLink" target="_blank" rel="noopener noreferrer">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M17 8h1a4 4 0 1 1 0 8h-1"/><path d="M3 8h14v9a4 4 0 0 1-4 4H7a4 4 0 0 1-4-4Z"/><line x1="6" y1="2" x2="6" y2="4"/><line x1="10" y1="2" x2="10" y2="4"/><line x1="14" y1="2" x2="14" y2="4"/></svg>
            <span>Buy Me a Coffee</span>
          </a>
          <button class="btn btn-subtle" id="hideSupportForeverGenBtn" type="button" style="padding:3px 9px;font-size:11px;color:var(--text-muted);">
            Keep my $5 for commissions &mdash; hide forever
          </button>
        </div>
      </div>
    </div>

    <!-- SETTINGS PANE 4: HYBRID AI COACHING REVIEW (STRICTLY OPT-IN, OFF BY DEFAULT) -->
    <div class="settings-pane" id="spaneAiReview" data-spane="ai_review">
      <div class="settings-status-card" id="aiSettingsStatusCard">
        <div style="display:flex;align-items:center;gap:9px;flex:1;min-width:220px;">
          <span class="settings-badge" id="aiSettingsStatusBadge">Off by Default</span>
          <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-size:13px;font-weight:700;color:var(--text-primary);">
            <input type="checkbox" id="aiReviewEnabledChk" style="margin:0;cursor:pointer;">
            <span>Enable AI Coaching Review Drawers</span>
          </label>
        </div>
      </div>
      <div style="font-size:11.5px;color:var(--text-muted);line-height:1.48;margin:-6px 0 11px;">
        When OFF, all AI buttons and drawers stay completely hidden across Session Review and Detailed Stats, and zero prompts or calls run.
      </div>

      <!-- Privacy & Dollar-Masking Controls -->
      <div style="background:#0d1520;border:1px solid var(--border-subtle);border-radius:8px;padding:10px 13px;margin-bottom:10px;">
        <div style="font-size:12.5px;font-weight:700;color:var(--text-primary);margin-bottom:4px;">Privacy &amp; Redaction Controls</div>
        <div style="font-size:11.5px;color:var(--text-muted);line-height:1.45;margin-bottom:8px;">
          Account numbers, masked suffixes (<code>...123</code>, <code>#A1B2</code>), OS file paths, local usernames/hostnames, and broker secrets are <strong>always</strong> stripped automatically before preview.
        </div>
        <label style="display:flex;align-items:flex-start;gap:8px;cursor:pointer;font-size:12.5px;color:var(--text-primary);">
          <input type="checkbox" id="aiMaskDollarsChk" style="margin-top:2px;cursor:pointer;">
          <div>
            <div style="font-weight:600;">Mask Raw Dollar Amounts (Use Relative <code>R</code> &amp; <code>%</code> Ratios)</div>
            <div style="font-size:11.5px;color:var(--text-muted);margin-top:2px;">
              Replaces structured dollar P&amp;L, fees, share counts, and entry/exit prices with empirical <code>R</code>-multiples, <code>%</code> price moves, and relative sizing, and scrubs <code>$</code>/<code>USD</code> figures in notes. (You can also exclude free-text notes per prompt in the Preview drawer.)
            </div>
          </div>
        </label>
      </div>

      <!-- My Trading Rules Playbook -->
      <div style="background:#0d1520;border:1px solid var(--border-subtle);border-radius:8px;padding:10px 13px;margin-bottom:10px;">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:4px;">
          <label for="aiTradingRulesInput" style="font-size:12.5px;font-weight:700;color:var(--text-primary);">My Trading Rules (Playbook)</label>
          <span class="num" id="aiRulesCharCount" style="font-size:11px;color:var(--text-muted);">0 / 8,000</span>
        </div>
        <div style="font-size:11.5px;color:var(--text-muted);margin-bottom:7px;">
          Included at the top of generated prompts so the AI grades your execution against your own setups, max loss rules, time cutoffs, and sizing limits.
        </div>
        <textarea id="aiTradingRulesInput" class="note-field" rows="5" maxlength="8000" style="margin-bottom:8px;resize:vertical;font-size:12.5px;" placeholder="Example:&#10;1. Only trade A+ Opening Drive or VWAP reclaim setups before 11:00 ET.&#10;2. Hard 15-minute cooldown after any -1R loss; never size up on the trade after a loss.&#10;3. Cut losers fast; never hold a red trade longer than my average winner."></textarea>
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
          <span id="aiRulesDirtyHint" style="font-size:11.5px;color:var(--text-muted);"></span>
          <div style="display:flex;align-items:center;gap:6px;">
            <button class="btn btn-subtle" id="discardAiRulesBtn" type="button" style="display:none;padding:5px 10px;font-size:11.5px;">Discard</button>
            <button class="btn" id="saveAiRulesBtn" type="button" style="padding:5px 12px;font-size:12px;">Save Playbook Rules</button>
          </div>
        </div>
      </div>

      <!-- Pass 2 Execution Engine & Provider Configuration (Zero External URLs in Static HTML) -->
      <div id="aiPass2ProviderSlot" style="background:rgba(56,189,248,0.05);border:1px solid rgba(125,211,252,0.24);border-radius:8px;padding:11px 13px;">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
          <span style="font-size:12.5px;font-weight:700;color:var(--text-primary);">Execution Engine (1-Click Local / BYOK Cloud)</span>
          <span class="settings-badge ok" id="aiActiveProviderBadge">Thread Handoff (Zero Network)</span>
        </div>

        <div style="display:grid;grid-template-columns:1fr;gap:8px;margin-bottom:9px;">
          <div>
            <label for="aiProviderModeSel" class="ctrl-label" style="display:block;margin-bottom:4px;">Active AI Execution Mode</label>
            <select id="aiProviderModeSel" class="note-field" style="margin-bottom:0;padding:6px 9px;font-size:12.5px;">
              <option value="handoff">Thread Handoff Only (Copy / Paste — Zero Network)</option>
              <option value="ollama">Local — Ollama (Loopback Only)</option>
              <option value="lmstudio">Local — LM Studio / OpenAI-Compatible (Loopback Only)</option>
              <option value="gemini">Cloud BYOK — Google Gemini</option>
              <option value="anthropic">Cloud BYOK — Anthropic Claude</option>
              <option value="openai">Cloud BYOK — OpenAI</option>
            </select>
          </div>
          <label style="display:flex;align-items:flex-start;gap:8px;cursor:pointer;font-size:12px;color:var(--text-primary);">
            <input type="checkbox" id="aiPreviewBeforeSendChk" checked style="margin-top:2px;cursor:pointer;">
            <div>
              <div style="font-weight:600;">Preview sanitized prompt &amp; confirm before sending</div>
              <div style="font-size:11px;color:var(--text-muted);margin-top:1px;">
                Locks the exact prompt hash, provider, and model before dispatching. Uncheck for instant 1-click generation.
              </div>
            </div>
          </label>
        </div>

        <!-- Mode A: Thread Handoff Only -->
        <div id="aiCfgHandoffPanel" style="font-size:11.5px;color:var(--text-muted);line-height:1.45;background:#0d1520;border:1px solid var(--border-subtle);border-radius:7px;padding:9px 11px;">
          <strong>Zero Network Mode:</strong> Use 1-click Preview &amp; Copy Prompt + Paste &amp; Save Review inside your Session Review and Detailed Stats drawers with any external chat thread. Switch the dropdown above anytime to enable 1-click local or BYOK cloud generation.
        </div>

        <!-- Mode B: Local Ollama / LM Studio (Strictly Loopback) -->
        <div id="aiCfgLocalPanel" style="display:none;background:#0d1520;border:1px solid var(--border-subtle);border-radius:7px;padding:10px 11px;">
          <div style="display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:9px;margin-bottom:8px;">
            <div>
              <label for="aiLocalBaseUrlInput" id="aiLocalBaseUrlLabel" class="ctrl-label" style="display:block;margin-bottom:4px;">Loopback Base URL</label>
              <input type="text" id="aiLocalBaseUrlInput" class="note-field num" style="margin-bottom:0;font-size:12px;" autocomplete="off" spellcheck="false" placeholder="Loopback URL with port (127.0.0.1:11434)">
            </div>
            <div>
              <label for="aiLocalModelInput" class="ctrl-label" style="display:block;margin-bottom:4px;">Local Model Name</label>
              <input type="text" id="aiLocalModelInput" class="note-field num" style="margin-bottom:0;font-size:12px;" autocomplete="off" spellcheck="false" placeholder="e.g. llama3.1:8b or qwen2.5:14b">
            </div>
          </div>

          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:7px;">
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
              <button class="btn btn-subtle" id="aiFetchLocalModelsBtn" type="button" style="padding:4px 10px;font-size:11.5px;">Fetch Local Models</button>
              <span id="aiLocalModelsStatus" style="font-size:11px;color:var(--text-muted);"></span>
            </div>
            <button class="btn" id="aiSaveLocalProviderBtn" type="button" style="padding:5px 12px;font-size:12px;">Save Local Engine</button>
          </div>

          <div id="aiLocalModelsWrap" style="display:none;margin-bottom:7px;">
            <label for="aiLocalModelsSel" class="ctrl-label" style="display:block;margin-bottom:3px;">Detected Local Models (Click to Select)</label>
            <select id="aiLocalModelsSel" class="note-field num" style="margin-bottom:0;padding:5px 8px;font-size:12px;"></select>
          </div>

          <div style="font-size:11px;color:var(--text-muted);line-height:1.42;">
            Strictly loopback-only (<code>127.0.0.1</code> / <code>localhost</code> with explicit port, zero redirects, zero external traffic). Models are fetched only when you click <strong>Fetch Local Models</strong>.
          </div>
        </div>

        <!-- Mode C: BYOK Cloud APIs (Gemini, Anthropic, OpenAI) -->
        <div id="aiCfgCloudPanel" style="display:none;background:#0d1520;border:1px solid var(--border-subtle);border-radius:7px;padding:10px 11px;">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
            <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap;">
              <span class="settings-badge" id="aiCloudKeyStatusBadge">No Key Saved</span>
              <span class="num" style="font-size:11px;color:var(--text-muted);">Allowlisted HTTPS host: <code id="aiCloudAllowlistHostText"></code></span>
            </div>
          </div>

          <div style="display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:9px;margin-bottom:8px;">
            <div>
              <label for="aiCloudModelInput" class="ctrl-label" style="display:block;margin-bottom:4px;">Model ID (Pick Preset or Type Any)</label>
              <input type="text" id="aiCloudModelInput" class="note-field num" style="margin-bottom:0;font-size:12px;" autocomplete="off" spellcheck="false" placeholder="Select preset or type model ID">
              <div id="aiCloudPresetChips" class="ai-model-chip-row" aria-label="Quick-pick model presets"></div>
            </div>
            <div>
              <label for="aiCloudApiKeyInput" class="ctrl-label" style="display:block;margin-bottom:4px;">API Key (Stored Locally)</label>
              <input type="password" id="aiCloudApiKeyInput" class="note-field num" style="margin-bottom:0;font-size:12px;" autocomplete="new-password" placeholder="Enter API key">
            </div>
          </div>

          <datalist id="aiModelsGeminiList"></datalist>
          <datalist id="aiModelsAnthropicList"></datalist>
          <datalist id="aiModelsOpenaiList"></datalist>
          <datalist id="aiModelsFetchedList"></datalist>

          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
              <button class="btn btn-subtle" id="aiFetchCloudModelsBtn" type="button" style="padding:4px 10px;font-size:11.5px;">Fetch Available Models</button>
              <span id="aiCloudModelsStatus" style="font-size:11px;color:var(--text-muted);"></span>
            </div>
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-left:auto;">
              <button class="btn btn-danger-subtle" id="aiClearCloudKeyBtn" type="button" style="display:none;padding:4px 10px;font-size:11.5px;">Clear Saved Key</button>
              <button class="btn" id="aiSaveCloudProviderBtn" type="button" style="padding:5px 12px;font-size:12px;">Save Cloud Engine</button>
            </div>
          </div>

          <div id="aiCloudModelsWrap" style="display:none;margin-bottom:8px;">
            <label for="aiCloudModelsSel" class="ctrl-label" style="display:block;margin-bottom:3px;">Available Models for Your Key (Click to Select)</label>
            <select id="aiCloudModelsSel" class="note-field num" style="margin-bottom:0;padding:5px 8px;font-size:12px;"></select>
          </div>

          <div id="aiCloudPrivacyNote" style="font-size:11px;color:var(--text-muted);line-height:1.45;">
            Direct HTTPS to the official allowlisted host only (zero redirects, zero custom cloud URLs, zero automatic retries). Models are fetched only when you click <strong>Fetch Available Models</strong>. Your key is saved in plain text inside <code>~/.pnl_journal/pnl_journal_config.json</code> in your OS user profile and is never returned in API responses or logs.
          </div>
          <div id="aiGeminiFreeTierNote" style="display:none;font-size:11px;color:var(--amber-fg);background:rgba(251,191,36,0.08);border:1px solid rgba(251,191,36,0.28);border-radius:6px;padding:6px 8px;margin-top:7px;line-height:1.42;">
            <strong>Gemini Free Tier Privacy Note:</strong> Under Google&#39;s unpaid Gemini API Free Tier, prompts may be used to improve Google products and reviewed by humans. Use a Paid Tier key, turn on Dollar Masking above, or use Local Ollama/LM Studio if privacy is critical.
          </div>
        </div>
      </div>
    </div>

    <div id="settingsModalMsg" role="status" aria-live="polite" style="display:none;font-size:12px;border-radius:7px;padding:8px 10px;margin:10px 0;"></div>

    <div style="display:flex;justify-content:flex-end;margin-top:14px;">
      <button class="btn btn-subtle" id="closeSettingsModalBtn" type="button">Done</button>
    </div>
  </div>
</div>

<!-- Verified Update & Dual-Layer What's New Modal -->
<div class="modal-backdrop" id="updateModal" role="dialog" aria-modal="true" aria-labelledby="updateModalTitle">
  <div class="modal modal-settings">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:6px;">
      <div style="display:flex;align-items:center;gap:8px;">
        <span class="settings-badge ok" id="updateModalBadge">Update Available</span>
        <h3 id="updateModalTitle" style="margin:0;">PnL Journal Update</h3>
      </div>
      <button class="clear-btn" id="closeUpdateModalTopBtn" type="button" title="Close">&times;</button>
    </div>

    <div style="margin-top:10px;">
      <div class="ctrl-label" style="color:var(--accent-sky);margin-bottom:4px;">Friendly Summary</div>
      <ul class="changelog-list" id="updateFriendlyList"></ul>
    </div>

    <details id="updateDetailedWrap" style="background:#0d1520;border:1px solid var(--border-subtle);border-radius:8px;padding:8px 12px;margin-bottom:12px;">
      <summary style="cursor:pointer;font-size:12px;font-weight:700;color:var(--text-secondary);user-select:none;">Detailed Technical Summary</summary>
      <ul class="changelog-list" id="updateDetailedList" style="margin-top:8px;margin-bottom:2px;"></ul>
    </details>

    <div id="updateFallbackNote" style="display:none;font-size:12px;color:var(--text-muted);margin-bottom:10px;">
      Full structured release notes are available on the GitHub Release page below.
    </div>

    <div id="updateDisabledReasonBox" style="display:none;font-size:12px;color:var(--amber-fg);background:var(--amber-bg);border:1px solid rgba(251,191,36,0.36);border-radius:7px;padding:8px 10px;margin-bottom:10px;"></div>

    <div id="updateProgressBox" style="display:none;font-size:12px;border-radius:7px;padding:9px 11px;margin-bottom:10px;background:rgba(56,189,248,0.1);border:1px solid rgba(125,211,252,0.35);color:var(--accent-sky);">
      <span id="updateProgressText"></span>
    </div>

    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-top:12px;">
      <a class="btn btn-subtle" id="inspectReleaseGithubLink" target="_blank" rel="noopener noreferrer" style="text-decoration:none;">Inspect on GitHub</a>
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
        <button class="btn btn-subtle" id="skipUpdateVersionBtn" type="button">Skip This Version</button>
        <button class="btn" id="acceptUpdateBtn" type="button">Accept &amp; Update</button>
        <button class="btn btn-subtle" id="closeUpdateModalBtn" type="button">Close</button>
      </div>
    </div>

    <div id="updateSupportFooter" style="display:none;margin-top:14px;padding-top:10px;border-top:1px solid var(--border-subtle);font-size:11.5px;color:var(--text-muted);">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
        <span>Enjoying the free updates? <a class="support-link" id="updateSupportLink" target="_blank" rel="noopener noreferrer">Buy Me a Coffee</a></span>
        <button class="clear-btn" id="hideSupportForeverModalBtn" type="button" style="font-size:11px;padding:2px 6px;">Keep my $5 for commissions &mdash; hide forever</button>
      </div>
    </div>
  </div>
</div>

<!-- Preview-Locked Sanitized Bug Report Modal -->
<div class="modal-backdrop" id="bugReportModal" role="dialog" aria-modal="true" aria-labelledby="bugModalTitle">
  <div class="modal modal-settings">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:6px;">
      <h3 id="bugModalTitle" style="margin:0;">Sanitized Bug Report Preview</h3>
      <button class="clear-btn" id="closeBugModalTopBtn" type="button" title="Close">&times;</button>
    </div>
    <p style="color:var(--text-muted);font-size:12px;margin:0 0 10px;line-height:1.5;">
      Contains allowlisted error type codes and module line numbers only &mdash; <strong>zero</strong> tickers, P&amp;L, notes, account IDs, or confidential <code>~/.pnl_journal/pnl_journal_diagnostics.jsonl</code> logs.
    </p>

    <div id="bugNoteWrap" style="margin-bottom:8px;">
      <label class="ctrl-label" style="display:block;margin-bottom:4px;">Optional Context Note (Sent as shown in preview below &mdash; do not include tickers, P&amp;L amounts, or account details)</label>
      <textarea id="bugUserNoteInput" class="note-field" rows="2" maxlength="500" style="margin-bottom:0;resize:vertical;" placeholder="Optional: briefly describe what button or CSV format triggered the issue..."></textarea>
    </div>

    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
      <span class="ctrl-label">Exact Outbound JSON Payload (Preview-Locked)</span>
      <span class="num" id="bugRedactionBadge" style="font-size:11px;color:var(--accent-sky);">0 items auto-redacted</span>
    </div>
    <pre class="json-preview-pre num" id="bugJsonPreviewPre">{}</pre>

    <div id="bugModalMsg" style="display:none;font-size:12px;border-radius:7px;padding:8px 10px;margin-bottom:10px;"></div>

    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
      <button class="btn btn-danger-subtle" id="clearBugBufferBtn" type="button" style="padding:5px 10px;font-size:12px;">Clear Buffer</button>
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
        <button class="btn" id="copyBugJsonBtn" type="button">Copy Sanitized JSON</button>
        <a class="btn btn-subtle" id="openGithubIssuesLink" target="_blank" rel="noopener noreferrer" style="text-decoration:none;">Open GitHub Issues (Public)</a>
        <button class="btn" id="sendBugReportNowBtn" type="button" style="display:none;">Send Report Now</button>
        <button class="btn btn-subtle" id="closeBugModalBtn" type="button">Done</button>
      </div>
    </div>
  </div>
</div>

<!-- Full-Screen Offline Overlay (Silent Background Auto-Reconnect) -->
<div class="offline-backdrop" id="offlineOverlay" role="dialog" aria-modal="true" aria-labelledby="offlineTitle" tabindex="-1" style="outline:none;">
  <div class="offline-card warn" id="offlineCard">
    <div class="offline-badge warn" id="offlineBadge">Server Offline</div>
    <h3 id="offlineTitle" style="margin:0 0 8px;color:var(--text-primary);font-size:18px;">Local Journal Server Is Offline</h3>
    <p id="offlineBodyPrimary" style="color:var(--text-secondary);font-size:13px;margin:0;line-height:1.55;">
      Local server is offline &mdash; double-click <code>Launch_Journal.bat</code> to start it, and this tab will wake up automatically once running.
    </p>
    <div id="offlineDraftNotice" style="display:none;font-size:12px;color:var(--accent-sky);background:rgba(56,189,248,0.1);border:1px solid rgba(125,211,252,0.35);border-radius:7px;padding:7px 10px;margin-top:12px;">
      Your unsaved session note draft is preserved in this tab and will restore automatically once the server starts.
    </div>
    <div id="offlineMismatchActions" style="display:none;margin-top:14px;padding-top:12px;border-top:1px solid var(--border-subtle);justify-content:flex-end;">
      <button class="btn" id="openMismatchedDbBtn" type="button">Open Active Session</button>
    </div>
  </div>
</div>

<script>
(function() {
  "use strict";

  const CSRF_TOKEN = __CSRF_TOKEN_JSON__;
  const APP_SIGNATURE = __APP_SIGNATURE_JSON__;
  const APP_VERSION = __APP_VERSION_JSON__;
  const SERVER_DB_ID = __DB_ID_JSON__;

  function safeStorageGet(k, fallback) {
    try {
      const v = window.localStorage.getItem(k);
      return v !== null ? v : fallback;
    } catch (_) {
      return fallback;
    }
  }
  function safeStorageSet(k, v) {
    try { window.localStorage.setItem(k, v); } catch (_) {}
  }
  function safeStorageRemove(k) {
    try { window.localStorage.removeItem(k); } catch (_) {}
  }

  // One-shot seamless preference & draft migration from legacy `ej_*` keys to `pj_*`
  (function migrateLegacyStorageOnce() {
    [["ej_cal_week_mode", "pj_cal_week_mode"], ["ej_auto_sync_open", "pj_auto_sync_open"]].forEach(function(pair) {
      try {
        if (window.localStorage.getItem(pair[1]) === null) {
          const oldVal = window.localStorage.getItem(pair[0]);
          if (oldVal !== null) window.localStorage.setItem(pair[1], oldVal);
        }
      } catch (_) {}
    });
    [["ej_unsaved_day_note_draft", "pj_unsaved_day_note_draft"], ["ej_csrf_reload_ts", "pj_csrf_reload_ts"]].forEach(function(pair) {
      try {
        if (window.sessionStorage.getItem(pair[1]) === null) {
          const oldVal = window.sessionStorage.getItem(pair[0]);
          if (oldVal !== null) window.sessionStorage.setItem(pair[1], oldVal);
        }
      } catch (_) {}
    });
  })();

  const DRAFT_STORAGE_KEY = "pj_unsaved_day_note_draft";
  const AI_PASTE_DRAFT_STORAGE_KEY = "pj_unsaved_ai_paste_drafts";
  const SELECTED_ACCOUNT_STORAGE_KEY = "pj_selected_account";
  const LAST_FOLDER_STORAGE_KEY = "pj_last_import_folder";
  const CSRF_RELOAD_TS_KEY = "pj_csrf_reload_ts";
  const importModal = document.getElementById("importModal");
  const settingsModal = document.getElementById("settingsModal");
  const updateModal = document.getElementById("updateModal");
  const bugReportModal = document.getElementById("bugReportModal");
  const offlineOverlay = document.getElementById("offlineOverlay");
  const csvFileInput = document.getElementById("csvFileInput");
  const csvDropzone = document.getElementById("csvDropzone");
  let symTimer = null;
  let folderInTimer = null;
  let bugNotePreviewTimer = null;

  const state = {
    activeView: "calendar", // 'calendar' | 'day' | 'stats'
    calYear: new Date().getFullYear(),
    calMonth: new Date().getMonth() + 1,
    calWeekMode: safeStorageGet("pj_cal_week_mode", "workweek") === "full" ? "full" : "workweek",
    selectedDate: null,
    activeDates: [],
    latestTradeDate: null,
    todayEt: null,
    pnlMode: "net",
    accountFilter: safeStorageGet(SELECTED_ACCOUNT_STORAGE_KEY, "ALL") || "ALL",
    accountsCatalog: [],
    disabledSyncAccounts: [],
    ignoreSwingTrades: false,
    ignoredTickers: [],
    confirmDeleteTradeId: null,
    expandedDayTickersByDate: new Map(),
    openDayFillsByDate: new Map(),
    currentDayExpandableSymbols: [],
    symbol: "",
    yearFilter: "ALL",
    dateFrom: "",
    dateTo: "",
    activePreset: null,
    scratchThreshold: 0.0,
    reportTab: "days_times",      // 'days_times' | 'price_volume' | 'win_loss' | 'instrument'
    todTimeframe: "1h",           // '1h' | '30m' | '15m' | 'custom'
    equityMode: "date",           // 'date' | 'trade'
    equityModeUserSet: false,
    tableDatasetKey: "day_of_week",
    statsCache: null,
    defaultTosFolder: "",
    brokerSyncConfigured: false,
    enforcerDetected: false,
    useEnforcerCredentials: false,
    brokerAlertTab: "",
    hasTrades: false,
    activeSettingsTab: "general",
    settingsSnap: null,
    importReturnFocusEl: null,
    importMode: "files", // 'files' | 'folder'
    selectedFiles: [],
    selectedFileFormats: {},
    selectedFilesHasWebull: false,
    folderWebullCount: 0,
    folderInspectTruncated: false,
    forceShowWbSelector: false,
    sniffSeq: 0,
    folderInspectSeq: 0,
    folderPickSeq: 0,
    settingsPickInFlightMsg: false,
    webullAccounts: [],
    defaultWebullAccount: "WEBULL_DEFAULT",
    loadedNoteDate: null,
    dayNoteDirty: false,
    noteEditSeq: 0,
    noteSavePromise: null,
    navActionSeq: 0,
    navSid: "",
    renderedNav: null,
    navScrollByKey: {},
    navPopstateInFlightSeq: 0,
    navPopstateEventSeq: 0,
    pendingHistoryBackIdx: null,
    pendingHistoryBackTimer: null,
    popstateListenerBound: false,
    closingSettingsInFlight: false,
    serverStopped: false,
    quitBusy: false,
    shuttingDown: false,
    stoppedByUser: false,
    quitArmMode: "",
    quitArmedAtMs: 0,
    quitArmTimer: null,
    updatingToVersion: "",
    latestUpdateInfo: null,
    activePreviewHash: "",
    activePreviewJson: "",
    hideSupportPrompt: false,
    aiReview: {
      enabled: false,
      mask_dollars: false,
      preview_before_send: true,
      has_trading_rules: false,
      trading_rules: "",
      active_provider: "handoff",
      active_provider_label: "Thread Handoff (Zero Network)",
      active_provider_ready: false,
      active_model: "",
      active_provider_missing_reason: "",
      providers: {
        ollama: { model: "", base_url: "" },
        lmstudio: { model: "", base_url: "" },
        gemini: { model: "", has_api_key: false, api_key_masked: "" },
        anthropic: { model: "", has_api_key: false, api_key_masked: "" },
        openai: { model: "", has_api_key: false, api_key_masked: "" }
      },
      config_error: ""
    },
    aiRulesDirty: false,
    aiCloudModelsFetchSeq: 0,
    aiGenerating: false,
    aiGenScope: "",
    aiGenStartMs: 0,
    aiGenTimer: null,
    aiDay: {
      open: false,
      userToggled: false,
      loadSeq: 0,
      previewSnap: null,
      promptText: "",
      latchedSaveScope: null,
      confirmPending: false,
      confirmTarget: null,
      pendingDraftMeta: null,
      savingInFlight: false,
      wasBlankBeforePaste: true,
      totalSessionReviews: 0,
      reviews: [],
      editingId: null,
      confirmDeleteId: null
    },
    aiStats: {
      open: false,
      userToggled: false,
      loadSeq: 0,
      previewSnap: null,
      promptText: "",
      latchedSaveScope: null,
      confirmPending: false,
      confirmTarget: null,
      pendingDraftMeta: null,
      savingInFlight: false,
      wasBlankBeforePaste: true,
      totalSessionReviews: 0,
      reviews: [],
      otherReviews: [],
      editingId: null,
      confirmDeleteId: null
    },
    offlineSinceMs: 0,
    offlinePollTimer: null,
    offlineProbePromise: null,
    offlineDbMismatch: false
  };

  function syncAppInertState() {
    const shell = document.getElementById("appShell");
    if (!shell) return;
    const modalOrOfflineOpen = Boolean(
      state.serverStopped ||
      (importModal && importModal.classList.contains("open")) ||
      (settingsModal && settingsModal.classList.contains("open")) ||
      (updateModal && updateModal.classList.contains("open")) ||
      (bugReportModal && bugReportModal.classList.contains("open"))
    );
    if (modalOrOfflineOpen) {
      if (document.activeElement && shell.contains(document.activeElement)) {
        try { document.activeElement.blur(); } catch (_) {}
      }
      shell.setAttribute("inert", "");
      shell.setAttribute("aria-hidden", "true");
    } else {
      shell.removeAttribute("inert");
      shell.removeAttribute("aria-hidden");
    }
  }

  function esc(val) {
    const s = String(val === null || val === undefined ? "" : val);
    return s
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtMoney(val, showPlus) {
    if (val === null || val === undefined || Number.isNaN(Number(val))) return "—";
    const n = Number(val);
    const absStr = Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
    if (n < 0) return "-$" + absStr;
    if (n > 0 && showPlus) return "+$" + absStr;
    return "$" + absStr;
  }

  function fmtInt(val) {
    if (val === null || val === undefined) return "—";
    return Math.round(Number(val)).toLocaleString("en-US");
  }

  function fmtShares(val) {
    if (val === null || val === undefined) return "—";
    const n = Number(val);
    return Number.isInteger(n) ? n.toLocaleString("en-US") : n.toLocaleString("en-US", { maximumFractionDigits: 4 });
  }

  function fmtPrice(val) {
    if (val === null || val === undefined) return "—";
    const n = Number(val);
    const dp = n < 1 && n > 0 ? 4 : 2;
    return "$" + n.toLocaleString("en-US", { minimumFractionDigits: dp, maximumFractionDigits: 6 });
  }

  function fmtFeesCell(feeNum, feeStatus) {
    const n = Number(feeNum || 0);
    if (feeStatus === "unavailable" && n === 0) {
      return '<span class="flat" title="Webull order CSV omits regulatory fees (run Sync Webull to upgrade recent fills)">N/A</span>';
    }
    const s = esc(fmtMoney(n, false));
    if (feeStatus === "unavailable" && n > 0) {
      return s + ' <span class="flat" style="font-size:11px;" title="Includes settled fees on API legs; CSV-only legs omit fees">+N/A</span>';
    }
    if (feeStatus === "provisional") {
      return s + ' <span style="color:var(--amber-fg);" title="Provisional unsettled fees">*</span>';
    }
    if (feeStatus === "manual") {
      return s + ' <span style="color:var(--accent-sky);font-size:10.5px;" title="Manually edited commissions/fees">&#9998;</span>';
    }
    return s;
  }

  function fmtHold(sec) {
    if (sec === null || sec === undefined) return "—";
    const s = Math.max(0, Math.round(Number(sec)));
    if (s < 60) return s + "s";
    const m = Math.floor(s / 60);
    const remS = s % 60;
    if (m < 60) return m + "m " + remS + "s";
    const h = Math.floor(m / 60);
    const remM = m % 60;
    return h + "h " + remM + "m";
  }

  function fmtDayTime(etStr, sessionDate) {
    if (!etStr) return "OPEN";
    if (sessionDate && etStr.slice(0, 10) !== sessionDate) {
      return etStr.slice(5);
    }
    return etStr.slice(11);
  }

  function pnlClass(val) {
    const n = Number(val || 0);
    if (n > 0.0001) return "pos";
    if (n < -0.0001) return "neg";
    return "flat";
  }

  /* Pure integer/UTC date arithmetic anchored strictly to `state.todayEt` (never browser local TZ!) */
  function parseIsoDateParts(isoStr) {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(isoStr || ""));
    if (!m) return null;
    return { y: Number(m[1]), m: Number(m[2]), d: Number(m[3]) };
  }

  function formatUtcDateIso(utcMs) {
    const d = new Date(utcMs);
    const y = d.getUTCFullYear();
    const m = String(d.getUTCMonth() + 1).padStart(2, "0");
    const day = String(d.getUTCDate()).padStart(2, "0");
    return y + "-" + m + "-" + day;
  }

  function computeEtPresetRange(presetKey) {
    const anchor = state.todayEt || new Date().toISOString().slice(0, 10);
    const p = parseIsoDateParts(anchor);
    if (!p) return null;
    const todayMs = Date.UTC(p.y, p.m - 1, p.d);
    const dayMs = 86400000;

    if (presetKey === "today") {
      return { from: anchor, to: anchor };
    }
    if (presetKey === "week") {
      // Sun..Sat ET matching Calendar week row
      const dow = new Date(todayMs).getUTCDay(); // 0=Sun .. 6=Sat
      const sunMs = todayMs - dow * dayMs;
      const satMs = sunMs + 6 * dayMs;
      return { from: formatUtcDateIso(sunMs), to: formatUtcDateIso(satMs) };
    }
    if (presetKey === "month") {
      const startIso = p.y + "-" + String(p.m).padStart(2, "0") + "-01";
      const endMs = Date.UTC(p.y, p.m, 0);
      return { from: startIso, to: formatUtcDateIso(endMs) };
    }
    if (presetKey === "last_month") {
      const prevY = p.m === 1 ? p.y - 1 : p.y;
      const prevM = p.m === 1 ? 12 : p.m - 1;
      const startIso = prevY + "-" + String(prevM).padStart(2, "0") + "-01";
      const endMs = Date.UTC(prevY, prevM, 0);
      return { from: startIso, to: formatUtcDateIso(endMs) };
    }
    if (presetKey === "ytd") {
      return { from: p.y + "-01-01", to: anchor };
    }
    return null;
  }

  function hasAnyActiveFilter() {
    return Boolean(
      (state.accountFilter && state.accountFilter !== "ALL") ||
      state.symbol ||
      (state.yearFilter && state.yearFilter !== "ALL") ||
      state.dateFrom ||
      state.dateTo
    );
  }

  function syncFilterBarHighlights() {
    const clearAll = document.getElementById("clearAllFiltersBtn");
    clearAll.classList.toggle("active", hasAnyActiveFilter());
    document.querySelectorAll("#datePresetStrip .preset-btn").forEach(function(btn) {
      btn.classList.toggle("active", btn.getAttribute("data-preset") === state.activePreset);
    });
  }

  function stashDirtyAiPasteDrafts() {
    try {
      const drafts = {};
      let hasAny = false;
      ["session", "range"].forEach(function(sc) {
        const pfx = sc === "session" ? "day" : "stats";
        const slot = sc === "session" ? state.aiDay : state.aiStats;
        const ta = document.getElementById(pfx + "AiPasteInput");
        const provSel = document.getElementById(pfx + "AiProviderSel");
        const val = ta ? ta.value : "";
        if (val && val.trim()) {
          hasAny = true;
          drafts[sc] = {
            text: val,
            provider: provSel ? provSel.value : "claude",
            latchedSaveScope: slot.latchedSaveScope || null,
            pendingDraftMeta: slot.pendingDraftMeta || null,
            selectedDate: state.selectedDate || null,
            activeView: state.activeView
          };
        }
      });
      if (!hasAny) {
        window.sessionStorage.removeItem(AI_PASTE_DRAFT_STORAGE_KEY);
        return false;
      }
      window.sessionStorage.setItem(
        AI_PASTE_DRAFT_STORAGE_KEY,
        JSON.stringify({ db_id: SERVER_DB_ID, ts: Date.now(), drafts: drafts })
      );
      return true;
    } catch (_) {
      return false;
    }
  }

  function clearStashedAiPasteDraft(scopeType) {
    try {
      if (!scopeType) {
        window.sessionStorage.removeItem(AI_PASTE_DRAFT_STORAGE_KEY);
        return;
      }
      const raw = window.sessionStorage.getItem(AI_PASTE_DRAFT_STORAGE_KEY);
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (parsed && parsed.drafts && parsed.drafts[scopeType]) {
        delete parsed.drafts[scopeType];
        if (Object.keys(parsed.drafts).length === 0) {
          window.sessionStorage.removeItem(AI_PASTE_DRAFT_STORAGE_KEY);
        } else {
          window.sessionStorage.setItem(AI_PASTE_DRAFT_STORAGE_KEY, JSON.stringify(parsed));
        }
      }
    } catch (_) {}
  }

  function stashDirtyDayNoteDraft() {
    const hadAi = stashDirtyAiPasteDrafts();
    if (!state.loadedNoteDate || !state.dayNoteDirty) return hadAi;
    try {
      const draft = {
        db_id: SERVER_DB_ID,
        date: state.loadedNoteDate,
        notes: document.getElementById("dayNotesInput").value,
        tags: document.getElementById("dayTagsInput").value,
        mood_discipline: document.getElementById("dayMoodInput").value,
        ts: Date.now()
      };
      window.sessionStorage.setItem(DRAFT_STORAGE_KEY, JSON.stringify(draft));
      return true;
    } catch (_) {
      return hadAi;
    }
  }

  function clearStashedDayNoteDraft(matchDate) {
    try {
      if (!matchDate) {
        window.sessionStorage.removeItem(DRAFT_STORAGE_KEY);
        return;
      }
      const raw = window.sessionStorage.getItem(DRAFT_STORAGE_KEY);
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (parsed && parsed.date === matchDate) {
        window.sessionStorage.removeItem(DRAFT_STORAGE_KEY);
      }
    } catch (_) {}
  }

  async function probeServerPing(timeoutMs) {
    const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
    const tmr = ctrl ? setTimeout(function() { try { ctrl.abort(); } catch (_) {} }, timeoutMs || 1500) : null;
    try {
      const resp = await fetch("/api/ping", {
        method: "GET",
        headers: { "Accept": "application/json" },
        cache: "no-store",
        signal: ctrl ? ctrl.signal : undefined
      });
      if (!resp.ok) return null;
      const data = await resp.json();
      if (data && data.ok && data.closing !== true && (data.app === APP_SIGNATURE || data.app === "enforcer-journal")) {
        return data;
      }
      return null;
    } catch (_) {
      return null;
    } finally {
      if (tmr) clearTimeout(tmr);
    }
  }

  function currentOfflinePollIntervalMs() {
    if (state.offlineDbMismatch) return 10000;
    const elapsedMs = Date.now() - (state.offlineSinceMs || Date.now());
    return elapsedMs < 120000 ? 2500 : 10000;
  }

  function scheduleNextOfflinePoll() {
    if (state.offlinePollTimer) {
      clearTimeout(state.offlinePollTimer);
      state.offlinePollTimer = null;
    }
    if (!state.serverStopped || document.hidden) {
      return;
    }
    const waitMs = currentOfflinePollIntervalMs();
    state.offlinePollTimer = setTimeout(function() {
      state.offlinePollTimer = null;
      checkOfflineReconnect();
    }, waitMs);
  }

  function applyOfflineOverlayCopy(kind, hadDraft) {
    const cardEl = document.getElementById("offlineCard");
    const badge = document.getElementById("offlineBadge");
    const titleEl = document.getElementById("offlineTitle");
    const body1 = document.getElementById("offlineBodyPrimary");
    const draftNotice = document.getElementById("offlineDraftNotice");
    const mismatchWrap = document.getElementById("offlineMismatchActions");
    const mismatchBtn = document.getElementById("openMismatchedDbBtn");

    if (kind === "mismatch") {
      if (cardEl) cardEl.classList.add("warn");
      if (badge) {
        badge.classList.add("warn");
        badge.textContent = "Different Database Active";
      }
      if (titleEl) titleEl.textContent = "Different Journal Database Detected";
      if (body1) {
        body1.textContent = "A different PnL Journal database is now running on this port. Click 'Open Active Session' below if you want to switch this tab to it.";
      }
      if (draftNotice) draftNotice.style.display = "none";
      if (mismatchWrap) mismatchWrap.style.display = "flex";
      if (mismatchBtn) {
        try { mismatchBtn.focus(); } catch (_) {}
      }
      return;
    }

    const isStopped = kind === "stopped";
    document.title = isStopped ? "(Stopped) PnL Journal" : "(Offline) PnL Journal";
    if (cardEl) cardEl.classList.toggle("warn", !isStopped);
    if (badge) {
      badge.classList.toggle("warn", !isStopped);
      badge.textContent = isStopped ? "Server Stopped" : "Server Offline";
    }
    if (titleEl) titleEl.textContent = isStopped ? "PnL Journal Server Stopped" : "Local Journal Server Is Offline";
    if (body1) {
      body1.innerHTML = isStopped
        ? "Background server stopped cleanly. You can close this tab, or double-click <code>Launch_Journal.bat</code> anytime to restart &mdash; this tab will wake up automatically."
        : "Local server is offline &mdash; double-click <code>Launch_Journal.bat</code> to start it, and this tab will wake up automatically once running.";
    }
    if (draftNotice) {
      draftNotice.style.display = hadDraft ? "block" : "none";
    }
    if (mismatchWrap) {
      mismatchWrap.style.display = "none";
    }
  }

  function syncQuitServerBtnState() {
    const btn = document.getElementById("quitServerBtn");
    if (!btn) return;
    if (state.updatingToVersion && state.quitArmMode) {
      disarmQuitServerBtn();
    }
    btn.disabled = Boolean(state.updatingToVersion || state.quitBusy || state.shuttingDown || state.serverStopped);
  }

  function disarmQuitServerBtn() {
    if (state.quitArmTimer) {
      clearTimeout(state.quitArmTimer);
      state.quitArmTimer = null;
    }
    state.quitArmMode = "";
    state.quitArmedAtMs = 0;
    const btn = document.getElementById("quitServerBtn");
    if (!btn) return;
    btn.classList.remove("armed", "force-armed");
    if (!state.shuttingDown && !state.quitBusy) {
      btn.textContent = "Quit Server";
      btn.title = "Stop the local PnL Journal background server";
      btn.setAttribute("aria-label", "Quit Server");
    }
    btn.disabled = Boolean(state.updatingToVersion || state.quitBusy || state.shuttingDown || state.serverStopped);
  }

  function armQuitServerBtn(mode) {
    if (state.quitArmTimer) {
      clearTimeout(state.quitArmTimer);
      state.quitArmTimer = null;
    }
    const isForce = mode === "force";
    state.quitArmMode = isForce ? "force" : "confirm";
    state.quitArmedAtMs = Date.now();
    const btn = document.getElementById("quitServerBtn");
    if (btn) {
      btn.disabled = false;
      btn.classList.remove("armed", "force-armed");
      btn.classList.add(isForce ? "force-armed" : "armed");
      btn.textContent = isForce ? "Quit Anyway?" : "Confirm Quit?";
      btn.title = isForce
        ? "Click again to stop the server without saving unsaved changes"
        : "Click again to stop the local PnL Journal server";
      btn.setAttribute("aria-label", btn.title);
    }
    state.quitArmTimer = setTimeout(function() {
      state.quitArmTimer = null;
      if (!state.shuttingDown) disarmQuitServerBtn();
    }, isForce ? 8000 : 5000);
  }

  async function checkOfflineReconnect() {
    if (!state.serverStopped) return;
    if (state.offlinePollTimer) {
      clearTimeout(state.offlinePollTimer);
      state.offlinePollTimer = null;
    }
    if (!state.offlineProbePromise) {
      state.offlineProbePromise = probeServerPing(1500).finally(function() {
        state.offlineProbePromise = null;
      });
    }
    const ping = await state.offlineProbePromise;
    if (!state.serverStopped) return;

    if (ping) {
      if (ping.db_id && SERVER_DB_ID && ping.db_id !== SERVER_DB_ID) {
        if (!state.offlineDbMismatch) {
          state.offlineDbMismatch = true;
          applyOfflineOverlayCopy("mismatch", false);
        }
        scheduleNextOfflinePoll();
        return;
      }

      stashDirtyDayNoteDraft();
      try { window.sessionStorage.removeItem(CSRF_RELOAD_TS_KEY); } catch (_) {}
      window.location.reload();
      return;
    }
    if (state.offlineDbMismatch) {
      // Mismatched server stopped — restore calm normal overlay & resume fast reconnect polling
      state.offlineDbMismatch = false;
      applyOfflineOverlayCopy(
        state.stoppedByUser ? "stopped" : "offline",
        Boolean(state.loadedNoteDate && state.dayNoteDirty)
      );
      if (offlineOverlay) {
        try { offlineOverlay.focus(); } catch (_) {}
      }
    }
    scheduleNextOfflinePoll();
  }

  function enterOfflineState() {
    if (state.serverStopped || state.updatingToVersion) return;
    const isIntentionalStop = Boolean(state.stoppedByUser || state.shuttingDown);
    if (isIntentionalStop) {
      state.stoppedByUser = true;
    }
    state.shuttingDown = false;
    state.quitBusy = false;
    const hadDraft = stashDirtyDayNoteDraft();
    state.serverStopped = true;
    state.offlineSinceMs = Date.now();
    state.offlineDbMismatch = false;
    disarmQuitServerBtn();

    clearTimeout(symTimer);
    clearTimeout(folderInTimer);
    if (state.offlinePollTimer) {
      clearTimeout(state.offlinePollTimer);
      state.offlinePollTimer = null;
    }
    if (importModal) importModal.classList.remove("open");
    if (settingsModal) settingsModal.classList.remove("open");
    if (updateModal) updateModal.classList.remove("open");
    if (bugReportModal) bugReportModal.classList.remove("open");
    hideStatus();

    const dot = document.getElementById("brandStatusDot");
    if (dot) dot.classList.add("offline");

    applyOfflineOverlayCopy(isIntentionalStop ? "stopped" : "offline", hadDraft);

    if (offlineOverlay) {
      offlineOverlay.classList.add("open");
      try { offlineOverlay.focus(); } catch (_) {}
    }
    syncAppInertState();
    scheduleNextOfflinePoll();
  }

  async function apiCall(path, method, bodyObj) {
    if (state.serverStopped) {
      const offErr = new Error("Local PnL Journal server is offline. Double-click Launch_Journal.bat to start it.");
      offErr.isOffline = true;
      throw offErr;
    }
    const opts = {
      method: method || "GET",
      headers: {
        "X-Journal-Token": CSRF_TOKEN,
        "Accept": "application/json"
      }
    };
    if (bodyObj !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(bodyObj);
    }
    let resp;
    try {
      resp = await fetch(path, opts);
    } catch (netErr) {
      const ping = await probeServerPing(1200);
      if (!ping) {
        enterOfflineState();
        const offErr = new Error("Local PnL Journal server is offline.");
        offErr.isOffline = true;
        throw offErr;
      }
      throw new Error("Local request failed: " + ((netErr && netErr.message) || "Network error"));
    }

    let data = null;
    try {
      data = await resp.json();
    } catch (_) {
      data = null;
    }

    if (resp.status === 403 && String((data && data.error) || "").indexOf("X-Journal-Token") >= 0) {
      // Background server restarted/upgraded with a fresh CSRF token — preserve draft & auto-reload stale tab once
      try {
        const lastReloadTs = Number(window.sessionStorage.getItem(CSRF_RELOAD_TS_KEY) || "0");
        const nowMs = Date.now();
        if (nowMs - lastReloadTs > 10000) {
          stashDirtyDayNoteDraft();
          window.sessionStorage.setItem(CSRF_RELOAD_TS_KEY, String(nowMs));
          window.location.reload();
          return new Promise(function() {});
        }
      } catch (_) {}
    }
    if (!resp.ok || !data || data.ok === false) {
      const err = new Error((data && (data.error || data.message)) || ("HTTP " + resp.status));
      err.status = resp.status;
      err.code = (data && data.code) || null;
      err.data = data;
      throw err;
    }
    return data;
  }

  function showStatus(msg, tone) {
    const bar = document.getElementById("statusBar");
    const box = document.getElementById("statusBox");
    const txt = document.getElementById("statusText");
    box.className = "status-box " + (tone || "");
    txt.textContent = msg;
    bar.classList.add("visible");
  }

  function hideStatus() {
    document.getElementById("statusBar").classList.remove("visible");
  }

  try {
    if (window.history && "scrollRestoration" in window.history) {
      window.history.scrollRestoration = "manual";
    }
  } catch (_) {}

  function mintNavSessionId() {
    return "pj_" + Date.now().toString(36) + "_" + Math.random().toString(36).slice(2, 10);
  }

  function isValidIsoDate(s) {
    if (typeof s !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
    const y = Number(s.slice(0, 4));
    const m = Number(s.slice(5, 7));
    const d = Number(s.slice(8, 10));
    if (!Number.isInteger(y) || y < 2000 || y > 2100) return false;
    if (!Number.isInteger(m) || m < 1 || m > 12) return false;
    if (!Number.isInteger(d) || d < 1 || d > 31) return false;
    const dt = new Date(Date.UTC(y, m - 1, d));
    return (
      dt.getUTCFullYear() === y &&
      (dt.getUTCMonth() + 1) === m &&
      dt.getUTCDate() === d
    );
  }

  function isValidYearMonth(y, m) {
    const yn = Number(y);
    const mn = Number(m);
    return Number.isInteger(yn) && yn >= 2000 && yn <= 2100 && Number.isInteger(mn) && mn >= 1 && mn <= 12;
  }

  function sanitizeScrollY(val) {
    const n = Number(val);
    if (!Number.isFinite(n) || n < 0) return 0;
    return Math.min(Math.round(n), 2000000);
  }

  function buildNavHash(entry) {
    if (entry && entry.view === "day" && isValidIsoDate(entry.date)) {
      return "#day/" + entry.date;
    }
    if (entry && entry.view === "stats") {
      return "#stats";
    }
    const hasEntryYm = entry && isValidYearMonth(entry.calYear, entry.calMonth);
    const y = hasEntryYm ? Number(entry.calYear) : state.calYear;
    const m = hasEntryYm ? Number(entry.calMonth) : state.calMonth;
    if (isValidYearMonth(y, m)) {
      return "#calendar/" + String(y) + "-" + String(m).padStart(2, "0");
    }
    return "#calendar";
  }

  function buildNavUrl(entry) {
    return (window.location.pathname || "/") + (window.location.search || "") + buildNavHash(entry);
  }

  function parseNavHash(hashStr) {
    const raw = typeof hashStr === "string" ? hashStr.trim() : "";
    if (!raw || raw === "#") return null;
    if (raw === "#stats") {
      return { view: "stats", date: null, calYear: null, calMonth: null };
    }
    const dayMatch = /^#day\/(\d{4}-\d{2}-\d{2})$/.exec(raw);
    if (dayMatch) {
      if (!isValidIsoDate(dayMatch[1])) return null;
      return {
        view: "day",
        date: dayMatch[1],
        calYear: Number(dayMatch[1].slice(0, 4)),
        calMonth: Number(dayMatch[1].slice(5, 7))
      };
    }
    if (raw === "#calendar") {
      return { view: "calendar", date: null, calYear: null, calMonth: null };
    }
    const calMatch = /^#calendar\/(\d{4})-(\d{2})$/.exec(raw);
    if (calMatch) {
      const y = Number(calMatch[1]);
      const m = Number(calMatch[2]);
      if (!isValidYearMonth(y, m)) return null;
      return { view: "calendar", date: null, calYear: y, calMonth: m };
    }
    return null;
  }

  function readValidatedHistoryState(rawState) {
    if (!rawState || typeof rawState !== "object" || rawState.pjNav !== 1) return null;
    const sid = (typeof rawState.sid === "string" && /^pj_[a-z0-9_]{4,40}$/i.test(rawState.sid)) ? rawState.sid : null;
    const idx = Number.isInteger(rawState.idx) && rawState.idx >= 0 ? rawState.idx : null;
    if (!sid || idx === null) return null;
    const view = rawState.view;
    if (view === "day") {
      if (!isValidIsoDate(rawState.date)) return null;
      const hasYm = isValidYearMonth(rawState.calYear, rawState.calMonth);
      return {
        pjNav: 1,
        sid: sid,
        idx: idx,
        view: "day",
        date: rawState.date,
        calYear: hasYm ? Number(rawState.calYear) : Number(rawState.date.slice(0, 4)),
        calMonth: hasYm ? Number(rawState.calMonth) : Number(rawState.date.slice(5, 7)),
        fromCal: Boolean(rawState.fromCal),
        scrollY: sanitizeScrollY(rawState.scrollY)
      };
    }
    if (view === "stats" || view === "calendar") {
      const hasYm = isValidYearMonth(rawState.calYear, rawState.calMonth);
      return {
        pjNav: 1,
        sid: sid,
        idx: idx,
        view: view,
        date: null,
        calYear: hasYm ? Number(rawState.calYear) : null,
        calMonth: hasYm ? Number(rawState.calMonth) : null,
        fromCal: false,
        scrollY: sanitizeScrollY(rawState.scrollY)
      };
    }
    return null;
  }

  function getLiveHistoryEntry() {
    try {
      return readValidatedHistoryState(window.history && window.history.state);
    } catch (_) {
      return null;
    }
  }

  function navEntryRouteKey(entry) {
    if (!entry) return "";
    if (entry.view === "day") return "day:" + String(entry.date || "");
    if (entry.view === "stats") return "stats";
    return "calendar";
  }

  function isSameRenderedEntry(a, b) {
    if (!a || !b) return false;
    return (
      a.sid === b.sid &&
      a.idx === b.idx &&
      a.view === b.view &&
      (a.view !== "day" || a.date === b.date)
    );
  }

  function navScrollKey(sid, idx) {
    return String(sid || "") + ":" + String(idx);
  }

  function recordScrollForEntry(entry, yOverride) {
    if (!entry || !entry.sid || !Number.isInteger(entry.idx)) return;
    const y = sanitizeScrollY(yOverride !== undefined ? yOverride : window.scrollY);
    state.navScrollByKey[navScrollKey(entry.sid, entry.idx)] = y;
  }

  function pruneScrollMapAbove(sid, maxIdx) {
    const prefix = String(sid || "") + ":";
    Object.keys(state.navScrollByKey).forEach(function(k) {
      if (k.indexOf(prefix) === 0) {
        const n = Number(k.slice(prefix.length));
        if (Number.isInteger(n) && n > maxIdx) {
          delete state.navScrollByKey[k];
        }
      }
    });
  }

  function getSavedScrollForEntry(entry) {
    if (!entry || !entry.sid || !Number.isInteger(entry.idx)) return 0;
    const key = navScrollKey(entry.sid, entry.idx);
    if (Object.prototype.hasOwnProperty.call(state.navScrollByKey, key)) {
      return sanitizeScrollY(state.navScrollByKey[key]);
    }
    return sanitizeScrollY(entry.scrollY);
  }

  function applyPostNavScroll(targetY) {
    const y = sanitizeScrollY(targetY);
    try { window.scrollTo(0, y); } catch (_) {}
    if (typeof window.requestAnimationFrame === "function") {
      window.requestAnimationFrame(function() {
        try { window.scrollTo(0, y); } catch (_) {}
      });
    }
  }

  function safeHistoryPush(entry, url) {
    try {
      if (window.history && typeof window.history.pushState === "function") {
        window.history.pushState(entry, "", url);
        return true;
      }
    } catch (_) {}
    return false;
  }

  function safeHistoryReplace(entry, url) {
    try {
      if (window.history && typeof window.history.replaceState === "function") {
        window.history.replaceState(entry, "", url);
        return true;
      }
    } catch (_) {}
    return false;
  }

  function makeNavEntry(viewName, sid, idx, opts) {
    const o = opts || {};
    const v = (viewName === "day" || viewName === "stats") ? viewName : "calendar";
    const dt = (v === "day" && isValidIsoDate(o.date || state.selectedDate))
      ? (o.date || state.selectedDate)
      : null;
    const finalView = (v === "day" && !dt) ? "calendar" : v;
    const cy = isValidYearMonth(o.calYear, o.calMonth) ? Number(o.calYear) : state.calYear;
    const cm = isValidYearMonth(o.calYear, o.calMonth) ? Number(o.calMonth) : state.calMonth;
    return {
      pjNav: 1,
      sid: sid || state.navSid,
      idx: Number.isInteger(idx) && idx >= 0 ? idx : 0,
      view: finalView,
      date: finalView === "day" ? dt : null,
      calYear: isValidYearMonth(cy, cm) ? cy : null,
      calMonth: isValidYearMonth(cy, cm) ? cm : null,
      fromCal: finalView === "day" ? Boolean(o.fromCal) : false,
      scrollY: sanitizeScrollY(o.scrollY)
    };
  }

  function commitNavHistory(mode, opts) {
    const o = opts || {};
    const live = getLiveHistoryEntry();
    const liveSameSid = Boolean(live && live.sid === state.navSid);
    const baseIdx = liveSameSid
      ? live.idx
      : (state.renderedNav && state.renderedNav.sid === state.navSid ? state.renderedNav.idx : 0);

    const viewName = o.view || state.activeView;
    const targetRouteKey = navEntryRouteKey({ view: viewName, date: o.date || state.selectedDate });
    const liveRouteKey = liveSameSid ? navEntryRouteKey(live) : "";

    let effectiveMode = mode === "push" ? "push" : "replace";
    if (effectiveMode === "push" && liveSameSid && targetRouteKey === liveRouteKey) {
      effectiveMode = "replace";
    }

    if (effectiveMode === "push") {
      if (liveSameSid && o.departingScrollY !== undefined && isSameRenderedEntry(live, state.renderedNav)) {
        const depY = sanitizeScrollY(o.departingScrollY);
        recordScrollForEntry(live, depY);
        const patchedLive = Object.assign({}, live, { scrollY: depY });
        safeHistoryReplace(patchedLive, buildNavUrl(patchedLive));
      }
      const nextIdx = baseIdx + 1;
      const cameFromCal = (viewName === "day") && (
        o.fromCal !== undefined ? Boolean(o.fromCal) : Boolean(liveSameSid && live.view === "calendar")
      );
      const nextEntry = makeNavEntry(viewName, state.navSid, nextIdx, {
        date: o.date,
        calYear: o.calYear,
        calMonth: o.calMonth,
        fromCal: cameFromCal,
        scrollY: 0
      });
      safeHistoryPush(nextEntry, buildNavUrl(nextEntry));
      const readBack = getLiveHistoryEntry();
      if (readBack && readBack.sid === state.navSid && readBack.idx === nextEntry.idx) {
        pruneScrollMapAbove(state.navSid, readBack.idx);
        recordScrollForEntry(readBack, 0);
        state.renderedNav = readBack;
        return readBack;
      }
      // Browser silently dropped pushState (e.g., rate limit): keep renderedNav matching the actual screen
      const fallbackIdx = (readBack && readBack.sid === state.navSid) ? readBack.idx : nextEntry.idx;
      state.renderedNav = Object.assign({}, nextEntry, { idx: fallbackIdx });
      return state.renderedNav;
    }

    const keepFromCal = (viewName === "day") && (
      o.fromCal !== undefined
        ? Boolean(o.fromCal)
        : Boolean(liveSameSid && live.view === "day" && live.fromCal)
    );
    const keepScrollY = o.scrollY !== undefined
      ? sanitizeScrollY(o.scrollY)
      : (liveSameSid && targetRouteKey === liveRouteKey ? getSavedScrollForEntry(live) : 0);
    const replEntry = makeNavEntry(viewName, state.navSid, baseIdx, {
      date: o.date,
      calYear: o.calYear,
      calMonth: o.calMonth,
      fromCal: keepFromCal,
      scrollY: keepScrollY
    });
    safeHistoryReplace(replEntry, buildNavUrl(replEntry));
    const readBack = getLiveHistoryEntry();
    if (readBack && readBack.sid === state.navSid && readBack.idx === replEntry.idx) {
      recordScrollForEntry(readBack, readBack.scrollY);
      state.renderedNav = readBack;
      return readBack;
    }
    const fallbackIdx = (readBack && readBack.sid === state.navSid) ? readBack.idx : replEntry.idx;
    state.renderedNav = Object.assign({}, replEntry, { idx: fallbackIdx });
    return state.renderedNav;
  }

  function syncCalendarHashIfActive() {
    if (state.activeView !== "calendar" || !state.renderedNav) return;
    const live = getLiveHistoryEntry();
    if (!live || live.sid !== state.navSid || live.view !== "calendar") return;
    const nextHash = buildNavHash({ view: "calendar", calYear: state.calYear, calMonth: state.calMonth });
    if (nextHash !== window.location.hash || live.calYear !== state.calYear || live.calMonth !== state.calMonth) {
      commitNavHistory("replace", {
        view: "calendar",
        calYear: state.calYear,
        calMonth: state.calMonth,
        scrollY: sanitizeScrollY(window.scrollY)
      });
    }
  }

  function closeSyncAccountsPopover() {
    const pop = document.getElementById("syncAccountsPopover");
    const btn = document.getElementById("syncAccountsMenuBtn");
    if (pop) pop.classList.remove("open");
    if (btn) btn.setAttribute("aria-expanded", "false");
  }

  function hasOpenModalLayer() {
    return Boolean(
      (bugReportModal && bugReportModal.classList.contains("open")) ||
      (updateModal && updateModal.classList.contains("open")) ||
      (settingsModal && settingsModal.classList.contains("open")) ||
      (importModal && importModal.classList.contains("open"))
    );
  }

  function dismissTopLayer(includeQuitDisarm) {
    if (bugReportModal && bugReportModal.classList.contains("open")) {
      closeBugReportModal();
      return true;
    }
    if (updateModal && updateModal.classList.contains("open")) {
      closeUpdateModal();
      return true;
    }
    if (settingsModal && settingsModal.classList.contains("open")) {
      closeSettingsModal(true);
      return true;
    }
    if (importModal && importModal.classList.contains("open")) {
      closeImportModal(true);
      return true;
    }
    if (includeQuitDisarm && state.quitArmMode && !state.quitBusy && !state.shuttingDown) {
      disarmQuitServerBtn();
      return true;
    }
    return false;
  }

  function revertPopstateToRendered(rawEvState) {
    const rendered = state.renderedNav;
    if (!rendered) return;
    const evEntry = readValidatedHistoryState(rawEvState);
    if (evEntry && evEntry.sid === rendered.sid && evEntry.idx !== rendered.idx) {
      const delta = rendered.idx - evEntry.idx;
      try {
        window.history.go(delta);
        return;
      } catch (_) {}
    }
    // Null state or foreign sid: mint a fresh sid at idx 0 so we never break the stack-order invariant of an existing sid
    const freshSid = mintNavSessionId();
    state.navSid = freshSid;
    const restored = makeNavEntry(rendered.view, freshSid, 0, {
      date: rendered.date,
      calYear: state.calYear,
      calMonth: state.calMonth,
      fromCal: false,
      scrollY: sanitizeScrollY(window.scrollY)
    });
    safeHistoryReplace(restored, buildNavUrl(restored));
    const readBack = getLiveHistoryEntry();
    state.renderedNav = (readBack && readBack.sid === freshSid) ? readBack : restored;
  }

  async function handlePopstate(ev) {
    const myPopEventSeq = ++state.navPopstateEventSeq;
    state.pendingHistoryBackIdx = null;
    if (state.pendingHistoryBackTimer) {
      clearTimeout(state.pendingHistoryBackTimer);
      state.pendingHistoryBackTimer = null;
    }

    const evEntry = readValidatedHistoryState(ev.state);
    const rendered = state.renderedNav;

    if (evEntry && rendered && isSameRenderedEntry(evEntry, rendered)) {
      if (state.navPopstateInFlightSeq && state.navPopstateInFlightSeq === state.navActionSeq) {
        state.navActionSeq += 1;
        state.navPopstateInFlightSeq = 0;
      }
      if (rendered.view === "calendar") {
        const synced = makeNavEntry("calendar", state.navSid, rendered.idx, {
          calYear: state.calYear,
          calMonth: state.calMonth,
          scrollY: getSavedScrollForEntry(rendered)
        });
        if (buildNavHash(synced) !== window.location.hash) {
          safeHistoryReplace(synced, buildNavUrl(synced));
          state.renderedNav = synced;
        }
      }
      return;
    }

    if (state.serverStopped || state.shuttingDown || state.quitBusy || state.updatingToVersion) {
      revertPopstateToRendered(ev.state);
      return;
    }

    if (hasOpenModalLayer()) {
      dismissTopLayer(false);
      revertPopstateToRendered(ev.state);
      return;
    }

    clearTimeout(symTimer);
    closeSyncAccountsPopover();
    if (state.quitArmMode && !state.quitBusy && !state.shuttingDown) {
      disarmQuitServerBtn();
    }

    if (rendered) {
      recordScrollForEntry(rendered, window.scrollY);
    }

    let target = evEntry;
    let adoptedForeignOrNull = false;
    let targetSidForeign = false;
    let explicitHashMonth = false;
    if (!target) {
      adoptedForeignOrNull = true;
      const parsedHash = parseNavHash(window.location.hash);
      const freshSid = mintNavSessionId();
      if (parsedHash) {
        explicitHashMonth = Boolean(
          parsedHash.view === "calendar" && isValidYearMonth(parsedHash.calYear, parsedHash.calMonth)
        );
        target = makeNavEntry(parsedHash.view, freshSid, 0, {
          date: parsedHash.date,
          calYear: parsedHash.calYear || state.calYear,
          calMonth: parsedHash.calMonth || state.calMonth,
          fromCal: false,
          scrollY: 0
        });
      } else {
        target = makeNavEntry("calendar", freshSid, 0, {
          calYear: state.calYear,
          calMonth: state.calMonth,
          fromCal: false,
          scrollY: 0
        });
      }
    } else if (target.sid !== state.navSid) {
      targetSidForeign = true;
    }

    const sameRenderedRoute = Boolean(
      (adoptedForeignOrNull || targetSidForeign) &&
      rendered &&
      navEntryRouteKey(target) === navEntryRouteKey(rendered) &&
      (!explicitHashMonth || (target.calYear === state.calYear && target.calMonth === state.calMonth))
    );
    if (sameRenderedRoute) {
      if (state.navPopstateInFlightSeq && state.navPopstateInFlightSeq === state.navActionSeq) {
        state.navActionSeq += 1;
        state.navPopstateInFlightSeq = 0;
      }
      state.navSid = target.sid;
      if (adoptedForeignOrNull || (target.view === "calendar" && buildNavHash(makeNavEntry("calendar", target.sid, target.idx, { calYear: state.calYear, calMonth: state.calMonth })) !== window.location.hash)) {
        const normSame = target.view === "calendar"
          ? makeNavEntry("calendar", target.sid, target.idx, {
              calYear: state.calYear,
              calMonth: state.calMonth,
              scrollY: getSavedScrollForEntry(target)
            })
          : target;
        safeHistoryReplace(normSame, buildNavUrl(normSame));
        const rbSame = getLiveHistoryEntry();
        state.renderedNav = (rbSame && rbSame.sid === state.navSid) ? rbSame : normSame;
      } else {
        state.renderedNav = target;
      }
      return;
    }

    let myPopSeq = 0;
    const actionRes = await runUiAction(async function(seq) {
      myPopSeq = seq;
      state.navPopstateInFlightSeq = seq;
      if (target.view === "day") {
        const ok = await openDayView(target.date, seq);
        if (!ok || seq !== state.navActionSeq) return false;
        return true;
      }
      if (target.view === "stats") {
        if (state.activeView === "day") {
          const flushed = await flushDayNote();
          if (!flushed) throw makeNoteFlushAbortError();
        }
        if (seq !== state.navActionSeq) return false;
        const ok = await loadDetailedStats(seq);
        if (!ok || seq !== state.navActionSeq) return false;
        switchView("stats");
        return true;
      }
      if (state.activeView === "day") {
        const flushed = await flushDayNote();
        if (!flushed) throw makeNoteFlushAbortError();
      }
      if (seq !== state.navActionSeq) return false;
      if (explicitHashMonth && isValidYearMonth(target.calYear, target.calMonth)) {
        state.calYear = Number(target.calYear);
        state.calMonth = Number(target.calMonth);
      }
      const ok = await loadCalendar(seq);
      if (!ok || seq !== state.navActionSeq) return false;
      switchView("calendar");
      return true;
    });

    if (state.navPopstateInFlightSeq === myPopSeq) {
      state.navPopstateInFlightSeq = 0;
    }

    if (actionRes.outcome === "superseded") {
      if (myPopEventSeq === state.navPopstateEventSeq && state.renderedNav === rendered) {
        revertPopstateToRendered(ev.state);
      }
      return;
    }

    if (actionRes.outcome === "note_flush_failed" || actionRes.outcome === "offline") {
      revertPopstateToRendered(ev.state);
      return;
    }

    if (actionRes.outcome === "failed") {
      if (target.view !== "calendar") {
        let myDegSeq = 0;
        const degRes = await runUiAction(async function(seq) {
          myDegSeq = seq;
          state.navPopstateInFlightSeq = seq;
          if (state.activeView === "day") {
            const flushed = await flushDayNote();
            if (!flushed) throw makeNoteFlushAbortError();
          }
          if (seq !== state.navActionSeq) return false;
          const ok = await loadCalendar(seq);
          if (!ok || seq !== state.navActionSeq) return false;
          switchView("calendar");
          return true;
        });
        if (state.navPopstateInFlightSeq === myDegSeq) {
          state.navPopstateInFlightSeq = 0;
        }
        if (degRes.outcome === "ok") {
          if (adoptedForeignOrNull || targetSidForeign) state.navSid = target.sid;
          const degraded = makeNavEntry("calendar", target.sid, target.idx, {
            calYear: state.calYear,
            calMonth: state.calMonth,
            scrollY: 0
          });
          safeHistoryReplace(degraded, buildNavUrl(degraded));
          const rbDeg = getLiveHistoryEntry();
          state.renderedNav = (rbDeg && rbDeg.sid === state.navSid) ? rbDeg : degraded;
          applyPostNavScroll(0);
          return;
        }
        if (degRes.outcome === "superseded") {
          if (myPopEventSeq === state.navPopstateEventSeq && state.renderedNav === rendered) {
            revertPopstateToRendered(ev.state);
          }
          return;
        }
      }
      revertPopstateToRendered(ev.state);
      return;
    }

    if (adoptedForeignOrNull || targetSidForeign) {
      state.navSid = target.sid;
    }
    let committed = target;
    if (target.view === "calendar") {
      const targetScroll = getSavedScrollForEntry(target);
      committed = makeNavEntry("calendar", target.sid, target.idx, {
        calYear: state.calYear,
        calMonth: state.calMonth,
        scrollY: targetScroll
      });
      if (adoptedForeignOrNull || buildNavHash(committed) !== window.location.hash || !evEntry) {
        safeHistoryReplace(committed, buildNavUrl(committed));
      }
    } else if (adoptedForeignOrNull) {
      safeHistoryReplace(committed, buildNavUrl(committed));
    }
    const rbFinal = getLiveHistoryEntry();
    state.renderedNav = (rbFinal && rbFinal.sid === state.navSid) ? rbFinal : committed;
    applyPostNavScroll(getSavedScrollForEntry(committed));
  }

  function switchView(viewName) {
    state.activeView = viewName;
    document.getElementById("viewCalendar").classList.toggle("active", viewName === "calendar");
    document.getElementById("viewDay").classList.toggle("active", viewName === "day");
    document.getElementById("viewStats").classList.toggle("active", viewName === "stats");
    document.getElementById("tabCalendarBtn").classList.toggle("active", viewName === "calendar" || viewName === "day");
    document.getElementById("tabStatsBtn").classList.toggle("active", viewName === "stats");
  }

  function buildFilterQuery(extra) {
    const p = new URLSearchParams();
    p.set("pnl_mode", state.pnlMode);
    if (state.accountFilter && state.accountFilter !== "ALL") p.set("account", state.accountFilter);
    if (state.symbol) p.set("symbol", state.symbol);
    if (state.yearFilter && state.yearFilter !== "ALL") p.set("year", state.yearFilter);
    if (state.dateFrom) p.set("from", state.dateFrom);
    if (state.dateTo) p.set("to", state.dateTo);
    p.set("scratch_threshold", String(state.scratchThreshold || 0));
    if (extra) {
      Object.keys(extra).forEach(function(k) {
        if (extra[k] !== null && extra[k] !== undefined && extra[k] !== "") {
          p.set(k, String(extra[k]));
        }
      });
    }
    return p.toString();
  }

  function captureNavFilterSnapshot() {
    return {
      activeView: state.activeView,
      calYear: state.calYear,
      calMonth: state.calMonth,
      calWeekMode: state.calWeekMode,
      selectedDate: state.selectedDate,
      pnlMode: state.pnlMode,
      accountFilter: state.accountFilter,
      symbol: state.symbol,
      yearFilter: state.yearFilter,
      dateFrom: state.dateFrom,
      dateTo: state.dateTo,
      activePreset: state.activePreset,
      scratchThreshold: state.scratchThreshold
    };
  }

  function restoreNavFilterSnapshot(snap) {
    if (!snap) return;
    state.calYear = snap.calYear;
    state.calMonth = snap.calMonth;
    state.calWeekMode = snap.calWeekMode;
    safeStorageSet("pj_cal_week_mode", snap.calWeekMode);
    state.selectedDate = snap.selectedDate;
    state.pnlMode = snap.pnlMode;
    state.accountFilter = snap.accountFilter;
    state.symbol = snap.symbol;
    state.yearFilter = snap.yearFilter;
    state.dateFrom = snap.dateFrom;
    state.dateTo = snap.dateTo;
    state.activePreset = snap.activePreset;
    state.scratchThreshold = snap.scratchThreshold;

    const fAcct = document.getElementById("fAccount");
    if (fAcct) fAcct.value = snap.accountFilter;
    const fSym = document.getElementById("fSymbol");
    if (fSym) fSym.value = snap.symbol;
    const fYr = document.getElementById("fYear");
    if (fYr) fYr.value = snap.yearFilter;
    const fFr = document.getElementById("fFrom");
    if (fFr) fFr.value = snap.dateFrom;
    const fTo = document.getElementById("fTo");
    if (fTo) fTo.value = snap.dateTo;
    const fSc = document.getElementById("fScratch");
    if (fSc) fSc.value = Number(snap.scratchThreshold || 0).toFixed(2);
    document.getElementById("modeNetBtn").classList.toggle("active", snap.pnlMode === "net");
    document.getElementById("modeGrossBtn").classList.toggle("active", snap.pnlMode === "gross");
    applyWeekModeButtons();
    syncFilterBarHighlights();
    switchView(snap.activeView);
  }

  async function runUiAction(fn) {
    if (state.serverStopped) {
      return { outcome: "offline", seq: state.navActionSeq };
    }
    const snap = captureNavFilterSnapshot();
    const mySeq = ++state.navActionSeq;
    try {
      const res = await fn(mySeq);
      if (mySeq !== state.navActionSeq || res === false) {
        return { outcome: "superseded", seq: mySeq };
      }
      return { outcome: "ok", seq: mySeq };
    } catch (e) {
      const isOffline = Boolean(e && e.isOffline) || state.serverStopped;
      const isSuperseded = mySeq !== state.navActionSeq;
      if (!isSuperseded && !isOffline) {
        restoreNavFilterSnapshot(snap);
      }
      if (!e || (!e.isOffline && !e.alreadyShown)) {
        showStatus((e && e.message) || "Request failed.", "err");
      }
      if (isOffline) {
        return { outcome: "offline", seq: mySeq, error: e };
      }
      if (isSuperseded) {
        return { outcome: "superseded", seq: mySeq, error: e };
      }
      if (e && e.isNoteFlushAbort) {
        return { outcome: "note_flush_failed", seq: mySeq, error: e };
      }
      return { outcome: "failed", seq: mySeq, error: e };
    }
  }

  async function refreshCurrentView(actionSeq) {
    syncFilterBarHighlights();
    if (state.activeView === "calendar") {
      const ok = await loadCalendar(actionSeq);
      if (ok) syncCalendarHashIfActive();
    } else if (state.activeView === "day" && state.selectedDate) {
      await loadDayDetail(state.selectedDate, actionSeq);
    } else if (state.activeView === "stats") {
      await loadDetailedStats(actionSeq);
    }
  }

  /* ---------------- CALENDAR VIEW ---------------- */
  function applyWeekModeButtons() {
    const isWw = state.calWeekMode === "workweek";
    document.getElementById("calModeWorkweekBtn").classList.toggle("active", isWw);
    document.getElementById("calModeFullBtn").classList.toggle("active", !isWw);
    document.getElementById("calGrid").classList.toggle("workweek", isWw);
  }

  async function loadCalendar(actionSeq) {
    const seq = (actionSeq !== undefined && actionSeq !== null) ? actionSeq : state.navActionSeq;
    const q = buildFilterQuery({ year: state.calYear, month: state.calMonth });
    const data = await apiCall("/api/calendar?" + q, "GET");
    if (seq !== state.navActionSeq) return false;
    applyWeekModeButtons();

    document.getElementById("calMonthTitle").textContent = data.month_name;
    const mPnlEl = document.getElementById("calMonthlyPnl");
    mPnlEl.textContent = fmtMoney(data.monthly_pnl, true);
    mPnlEl.className = "cal-stat-val num " + pnlClass(data.monthly_pnl);

    document.getElementById("calDaysSummary").textContent =
      data.trading_days + " (" + data.winning_days + "W / " + data.losing_days + "L)";
    document.getElementById("calMonthlyTrades").textContent = fmtInt(data.monthly_trades);

    const isWorkweek = state.calWeekMode === "workweek";
    const wkndBtn = document.getElementById("calWeekendNoticeBtn");
    const wkndCnt = Number(data.weekend_trades || 0);
    if (isWorkweek && wkndCnt > 0) {
      wkndBtn.textContent = "Weekend trades (" + wkndCnt + ") — Show 7-Day";
      wkndBtn.classList.add("visible");
    } else {
      wkndBtn.classList.remove("visible");
    }

    const dows = isWorkweek
      ? ["Mon", "Tue", "Wed", "Thu", "Fri", "Total"]
      : ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Total"];
    let html = dows.map(function(d) { return '<div class="cal-dow">' + esc(d) + '</div>'; }).join("");

    data.weeks.forEach(function(wk) {
      if (isWorkweek && !wk.has_in_month_weekdays && Number(wk.weekend_trade_count || 0) === 0) {
        return; // Skip empty weekend-only edge week in Mon-Fri mode
      }
      wk.days.forEach(function(d) {
        if (isWorkweek && d.is_weekend) {
          return; // Omit Sun/Sat DOM tiles so 6-column CSS grid aligns cleanly
        }
        const hasTrades = d.in_month && d.trade_count > 0;
        const cls = ["cal-tile"];
        if (!d.in_month) cls.push("out-month");
        else cls.push("clickable");
        if (hasTrades) {
          if (d.pnl > 0) cls.push("win");
          else if (d.pnl < 0) cls.push("loss");
        }
        const noteHtml = d.has_note ? '<span class="cal-note-badge" title="Has session note">&#9998;</span>' : '';
        const pnlHtml = hasTrades
          ? '<div class="cal-pnl num ' + pnlClass(d.pnl) + '">' + esc(fmtMoney(d.pnl, true)) + '</div>'
          : '<div class="cal-pnl num flat">' + (d.in_month ? "—" : "") + '</div>';
        const provMark = d.has_provisional_fees ? ' <span style="color:var(--amber-fg);" title="Provisional unsettled fees">*</span>' : '';
        const metaHtml = hasTrades
          ? '<div class="cal-meta"><span>' + esc(d.trade_count) + (d.trade_count === 1 ? ' trade' : ' trades') + provMark + '</span></div>'
          : '<div class="cal-meta"><span></span></div>';

        html += '<div class="' + cls.join(" ") + '" data-date="' + esc(d.date) + '">'
              +   '<div class="cal-tile-top"><span class="cal-day-num">' + esc(d.day) + '</span>' + noteHtml + '</div>'
              +   pnlHtml + metaHtml
              + '</div>';
      });

      const wkCls = pnlClass(wk.total_pnl);
      const wkndTag = (isWorkweek && Number(wk.weekend_trade_count || 0) > 0)
        ? '<span style="color:var(--amber-fg);font-size:10px;text-transform:none;" title="Includes ' + esc(wk.weekend_trade_count) + ' weekend trade(s) (' + esc(fmtMoney(wk.weekend_pnl, true)) + ')">+wknd</span>'
        : '';
      html += '<div class="cal-week-total">'
            +   '<div class="cal-week-lbl"><span>' + esc(wk.label) + '</span>' + wkndTag + '</div>'
            +   '<div class="cal-pnl num ' + wkCls + '" style="font-size:15px;">'
            +     (wk.trade_count > 0 ? esc(fmtMoney(wk.total_pnl, true)) : "—")
            +   '</div>'
            +   '<div class="cal-meta"><span>' + (wk.trade_count > 0 ? esc(wk.trade_count) + ' trades' : '0 trades') + '</span></div>'
            + '</div>';
    });

    const grid = document.getElementById("calGrid");
    grid.innerHTML = html;
    grid.querySelectorAll(".cal-tile.clickable").forEach(function(tile) {
      tile.addEventListener("click", function() {
        const dtStr = tile.getAttribute("data-date");
        if (dtStr) {
          runUiAction(async function(seq) {
            const depY = sanitizeScrollY(window.scrollY);
            const loaded = await openDayView(dtStr, seq);
            if (loaded && seq === state.navActionSeq) {
              commitNavHistory("push", { view: "day", date: state.selectedDate, departingScrollY: depY });
              applyPostNavScroll(0);
            }
          });
        }
      });
    });
    return true;
  }

  /* ---------------- DAY DRILL-DOWN VIEW ---------------- */
  const MAX_TRACKED_DAY_DRAWER_DATES = 30;

  function getBoundedDateSet(mapObj, dateStr, createIfMissing) {
    if (!dateStr) return new Set();
    if (mapObj.has(dateStr)) return mapObj.get(dateStr);
    if (!createIfMissing) return new Set();
    while (mapObj.size >= MAX_TRACKED_DAY_DRAWER_DATES) {
      const oldestKey = mapObj.keys().next().value;
      if (oldestKey === undefined) break;
      mapObj.delete(oldestKey);
    }
    const fresh = new Set();
    mapObj.set(dateStr, fresh);
    return fresh;
  }

  function findElByAttr(root, selector, attrName, targetVal) {
    if (!root) return null;
    const nodes = root.querySelectorAll(selector);
    for (let i = 0; i < nodes.length; i += 1) {
      if (nodes[i].getAttribute(attrName) === targetVal) return nodes[i];
    }
    return null;
  }

  function findAllByAttr(root, selector, attrName, targetVal) {
    const out = [];
    if (!root) return out;
    const nodes = root.querySelectorAll(selector);
    for (let i = 0; i < nodes.length; i += 1) {
      if (nodes[i].getAttribute(attrName) === targetVal) out.push(nodes[i]);
    }
    return out;
  }

  function hasNonEmptyTradeNoteOrTags(notesVal, tagsVal) {
    if (String(notesVal || "").trim().length > 0) return true;
    if (Array.isArray(tagsVal)) {
      return tagsVal.some(function(x) { return String(x || "").trim().length > 0; });
    }
    return String(tagsVal || "").split(",").some(function(x) { return x.trim().length > 0; });
  }

  function syncTradeNoteDots(tid, hasNote) {
    const viewDay = document.getElementById("viewDay");
    findAllByAttr(viewDay, ".tr-note-dot", "data-tid", tid).forEach(function(dotEl) {
      dotEl.style.display = hasNote ? "" : "none";
    });
  }

  function formatTickerExpAriaLabel(sym, count, isOpen) {
    const verb = isOpen ? "Collapse " : "Expand ";
    if (count > 0) {
      return verb + sym + " (" + count + (count === 1 ? " trade)" : " trades)");
    }
    return verb + sym + " trades";
  }

  function syncDayTickersExpandAllBtn() {
    const btn = document.getElementById("dayTickersExpandAllBtn");
    if (!btn) return;
    const items = state.currentDayExpandableSymbols || [];
    if (items.length < 2) {
      btn.style.display = "none";
      btn.setAttribute("aria-expanded", "false");
      return;
    }
    const openSet = getBoundedDateSet(state.expandedDayTickersByDate, state.selectedDate, false);
    const allOpen = items.every(function(it) { return openSet.has(it.symbol); });
    btn.style.display = "inline-flex";
    btn.textContent = allOpen ? "Collapse All" : "Expand All";
    btn.setAttribute("aria-expanded", allOpen ? "true" : "false");
  }

  function setTickerTradesOpen(idx, sym, wantOpen, tradeCount) {
    const tBody = document.getElementById("dayTickersBody");
    const drawerEl = document.getElementById("day-tk-trades-" + idx);
    const rowEl = findElByAttr(tBody, "tr.ticker-row", "data-tk-idx", String(idx));
    if (!drawerEl || !rowEl) return;
    const isOpen = Boolean(wantOpen);
    drawerEl.classList.toggle("open", isOpen);
    rowEl.classList.toggle("open", isOpen);
    const expBtn = rowEl.querySelector(".tk-exp-btn");
    if (expBtn) {
      let cnt = Number(tradeCount || 0);
      if (!cnt) {
        const meta = (state.currentDayExpandableSymbols || []).find(function(x) { return x.idx === idx; });
        if (meta) cnt = meta.count;
      }
      expBtn.setAttribute("aria-expanded", isOpen ? "true" : "false");
      expBtn.innerHTML = isOpen ? "&#9662;" : "&#9656;";
      expBtn.setAttribute("aria-label", formatTickerExpAriaLabel(sym, cnt, isOpen));
    }
    const openSet = getBoundedDateSet(state.expandedDayTickersByDate, state.selectedDate, isOpen);
    if (isOpen) {
      openSet.add(sym);
    } else {
      openSet.delete(sym);
    }
    syncDayTickersExpandAllBtn();
  }

  function setTradeFillsOpen(tid, wantOpen) {
    if (!tid) return;
    const fRow = document.getElementById("fills-" + tid);
    if (!fRow) return;
    const isOpen = Boolean(wantOpen);
    fRow.classList.toggle("open", isOpen);
    const tRow = findElByAttr(document.getElementById("dayTradesBody"), "tr.trade-row", "data-tid", tid);
    if (tRow) {
      const chevEl = tRow.querySelector(".chev");
      if (chevEl) chevEl.innerHTML = isOpen ? "&#9662;" : "&#9656;";
    }
    const openSet = getBoundedDateSet(state.openDayFillsByDate, state.selectedDate, isOpen);
    if (isOpen) {
      openSet.add(tid);
    } else {
      openSet.delete(tid);
    }
  }

  function jumpToDayTradeFills(tid) {
    if (!tid) return;
    setTradeFillsOpen(tid, true);
    const tRow = findElByAttr(document.getElementById("dayTradesBody"), "tr.trade-row", "data-tid", tid);
    if (!tRow) return;
    const prefersReduced = Boolean(
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
    );
    tRow.scrollIntoView({ behavior: prefersReduced ? "auto" : "smooth", block: "center" });
    try { tRow.focus({ preventScroll: true }); } catch (_) {}
    if (tRow._flashTimer) {
      clearTimeout(tRow._flashTimer);
      tRow._flashTimer = null;
    }
    tRow.classList.remove("trade-row-flash");
    void tRow.offsetWidth;
    tRow.classList.add("trade-row-flash");
    tRow._flashTimer = setTimeout(function() {
      tRow.classList.remove("trade-row-flash");
      tRow._flashTimer = null;
    }, 1250);
  }

  function makeNoteFlushAbortError() {
    const err = new Error("Could not save unsaved session notes.");
    err.alreadyShown = true;
    err.isNoteFlushAbort = true;
    return err;
  }

  async function openDayView(dateStr, actionSeq) {
    const seq = (actionSeq !== undefined && actionSeq !== null) ? actionSeq : state.navActionSeq;
    // Fetch & render BEFORE switching view so failed/offline clicks never dump onto a blank Day skeleton
    const loaded = await loadDayDetail(dateStr, seq);
    if (!loaded || seq !== state.navActionSeq) return false;
    switchView("day");
    return true;
  }

  async function loadDayDetail(dateStr, actionSeq) {
    const seq = (actionSeq !== undefined && actionSeq !== null) ? actionSeq : state.navActionSeq;
    const flushed = await flushDayNote();
    if (!flushed) {
      throw makeNoteFlushAbortError();
    }
    if (seq !== state.navActionSeq) return false;
    const q = buildFilterQuery();
    const data = await apiCall("/api/day/" + encodeURIComponent(dateStr) + "?" + q, "GET");
    if (seq !== state.navActionSeq) return false;
    state.selectedDate = data.date;

    document.getElementById("dayTitle").textContent = "Session Review — " + data.date + " (" + (state.pnlMode === "gross" ? "Gross" : "Net") + ")";

    const idx = state.activeDates.indexOf(dateStr);
    document.getElementById("prevActiveDayBtn").disabled = (idx <= 0);
    document.getElementById("nextActiveDayBtn").disabled = (idx < 0 || idx >= state.activeDates.length - 1);

    const s = data.summary;
    const pfStr = s.profit_factor_infinite ? "∞" : (s.profit_factor !== null ? s.profit_factor.toFixed(2) : "—");
    const allUnavail = (data.trades || []).length > 0 && (data.trades || []).every(function(t) { return t.fees_status === "unavailable"; });
    const feeSub = allUnavail ? "Fees N/A (Webull)" : ("Fees " + fmtMoney(s.commissions_and_fees, false));
    const cards = [
      { k: "Day P&L", v: fmtMoney(s.day_pnl, true), cls: pnlClass(s.day_pnl), sub: "Gross " + fmtMoney(s.gross_pnl, true) + " | " + feeSub },
      { k: "Win Rate", v: s.total_trades > 0 ? s.win_rate.toFixed(1) + "%" : "—", cls: "", sub: s.wins + "W / " + s.losses + "L / " + s.scratches + "S" },
      { k: "Profit Factor", v: pfStr, cls: "", sub: s.total_trades + " round-trip trades" },
      { k: "Share Volume", v: fmtShares(s.volume), cls: "", sub: "Bought + sold shares/contracts" },
      { k: "Best Trade", v: s.best_trade !== null ? fmtMoney(s.best_trade, true) : "—", cls: pnlClass(s.best_trade), sub: "Single trade peak" },
      { k: "Worst Trade", v: s.worst_trade !== null ? fmtMoney(s.worst_trade, true) : "—", cls: pnlClass(s.worst_trade), sub: "Single trade trough" }
    ];
    document.getElementById("dayStatStrip").innerHTML = cards.map(function(c) {
      return '<div class="stat-card"><div class="k">' + esc(c.k) + '</div>'
           + '<div class="v num ' + esc(c.cls) + '">' + esc(c.v) + '</div>'
           + '<div class="sub num">' + esc(c.sub) + '</div></div>';
    }).join("");

    renderIntradayCurve(data.intraday_curve || []);

    const tradesBySymbol = new Map();
    (data.trades || []).forEach(function(tr) {
      if (!tradesBySymbol.has(tr.symbol)) tradesBySymbol.set(tr.symbol, []);
      tradesBySymbol.get(tr.symbol).push(tr);
    });

    const tBody = document.getElementById("dayTickersBody");
    state.currentDayExpandableSymbols = [];
    if (!data.tickers || data.tickers.length === 0) {
      tBody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:18px;">No realized trades on this date.</td></tr>';
      syncDayTickersExpandAllBtn();
    } else {
      const openTickersSet = getBoundedDateSet(state.expandedDayTickersByDate, data.date, false);
      let tickerRowsHtml = "";
      data.tickers.forEach(function(tk, idx) {
        const tkTrades = tradesBySymbol.get(tk.symbol) || [];
        const hasChildren = tkTrades.length > 0;
        let tkFeeStatus = allUnavail ? "unavailable" : "settled";
        if (hasChildren) {
          if (tkTrades.some(function(t) { return t.fees_status === "unavailable"; })) {
            tkFeeStatus = "unavailable";
          } else if (tkTrades.some(function(t) { return t.fees_status === "provisional"; })) {
            tkFeeStatus = "provisional";
          } else if (tkTrades.every(function(t) { return t.fees_status === "manual"; })) {
            tkFeeStatus = "manual";
          } else {
            tkFeeStatus = "settled";
          }
        }
        const tkFeesHtml = fmtFeesCell(tk.fees_total, tkFeeStatus);

        if (!hasChildren) {
          tickerRowsHtml += '<tr class="ticker-row">'
            + '<td class="chev" style="padding-right:0;"></td>'
            + '<td style="font-weight:700;color:var(--text-primary);">' + esc(tk.symbol) + '</td>'
            + '<td class="r num">' + esc(tk.trades) + '</td>'
            + '<td class="r num">' + esc(tk.win_rate.toFixed(1)) + '%</td>'
            + '<td class="r num">' + esc(fmtShares(tk.volume)) + '</td>'
            + '<td class="r num">' + tkFeesHtml + '</td>'
            + '<td class="r num ' + pnlClass(tk.display_pnl) + '" style="font-weight:700;">' + esc(fmtMoney(tk.display_pnl, true)) + '</td>'
            + '</tr>';
          return;
        }

        state.currentDayExpandableSymbols.push({ symbol: tk.symbol, idx: idx, count: tkTrades.length });
        const isOpen = openTickersSet.has(tk.symbol);
        const expAria = formatTickerExpAriaLabel(tk.symbol, tkTrades.length, isOpen);

        tickerRowsHtml += '<tr class="ticker-row expandable' + (isOpen ? ' open' : '') + '" data-tk-idx="' + idx + '" data-sym="' + esc(tk.symbol) + '">'
          + '<td class="chev" style="padding-right:0;">'
          + '<button type="button" class="tk-exp-btn" data-tk-idx="' + idx + '" aria-expanded="' + (isOpen ? 'true' : 'false') + '" aria-controls="day-tk-trades-' + idx + '" aria-label="' + esc(expAria) + '">' + (isOpen ? '&#9662;' : '&#9656;') + '</button>'
          + '</td>'
          + '<td style="font-weight:700;color:var(--text-primary);">' + esc(tk.symbol) + '</td>'
          + '<td class="r num">' + esc(tk.trades) + '</td>'
          + '<td class="r num">' + esc(tk.win_rate.toFixed(1)) + '%</td>'
          + '<td class="r num">' + esc(fmtShares(tk.volume)) + '</td>'
          + '<td class="r num">' + tkFeesHtml + '</td>'
          + '<td class="r num ' + pnlClass(tk.display_pnl) + '" style="font-weight:700;">' + esc(fmtMoney(tk.display_pnl, true)) + '</td>'
          + '</tr>';

        const distinctAccts = new Set();
        tkTrades.forEach(function(tr) {
          if (tr.account) distinctAccts.add(tr.account);
        });
        const multiAcctCaption = distinctAccts.size > 1
          ? '<div style="font-size:11px;color:var(--text-muted);padding:6px 6px 2px;">Traded across ' + esc(distinctAccts.size) + ' accounts &mdash; hover a trade row for account</div>'
          : '';

        const subRowsHtml = tkTrades.map(function(tr) {
          const sideCls = tr.side === "Long" ? "side-long" : "side-short";
          const partialBadge = tr.is_partial_multiday ? ' <span style="font-size:10.5px;color:var(--amber-fg);" title="Multi-day / partial exit realized on this date">(partial)</span>' : '';
          const hasNote = hasNonEmptyTradeNoteOrTags(tr.notes, tr.tags);
          const noteDot = ' <span class="tr-note-dot" data-tid="' + esc(tr.trade_id) + '" style="color:var(--accent-sky);' + (hasNote ? '' : 'display:none;') + '" title="Has trade note">&#9998;</span>';
          const rowTitle = tr.account ? (' title="Account: ' + esc(tr.account) + '"') : '';
          return '<tr data-tid="' + esc(tr.trade_id) + '"' + rowTitle + '>'
            + '<td><span class="side-pill ' + sideCls + '">' + esc(tr.side) + '</span>' + partialBadge + noteDot + '</td>'
            + '<td class="num">' + esc(fmtDayTime(tr.entry_time_et, data.date)) + '</td>'
            + '<td class="num">' + esc(tr.exit_time_et ? fmtDayTime(tr.exit_time_et, data.date) : "OPEN") + '</td>'
            + '<td class="r num tk-sub-col-hold">' + esc(fmtHold(tr.hold_seconds)) + '</td>'
            + '<td class="r num">' + esc(fmtShares(tr.day_closed_shares)) + '</td>'
            + '<td class="r num">' + esc(fmtPrice(tr.avg_entry)) + '</td>'
            + '<td class="r num">' + esc(tr.avg_exit !== null ? fmtPrice(tr.avg_exit) : "—") + '</td>'
            + '<td class="r num ' + pnlClass(tr.display_pnl) + '" style="font-weight:700;">' + esc(fmtMoney(tr.display_pnl, true)) + '</td>'
            + '<td class="r"><button type="button" class="tk-jump-btn" data-tid="' + esc(tr.trade_id) + '" title="Open raw fills, trade notes &amp; fee overrides below">Fills &darr;</button></td>'
            + '</tr>';
        }).join("");

        tickerRowsHtml += '<tr class="ticker-trades-row' + (isOpen ? ' open' : '') + '" id="day-tk-trades-' + idx + '">'
          + '<td colspan="7"><div class="ticker-trades-box">'
          + multiAcctCaption
          + '<table class="tk-sub-table"><thead><tr>'
          + '<th>Side</th>'
          + '<th>Entry</th>'
          + '<th>Exit</th>'
          + '<th class="r tk-sub-col-hold">Hold</th>'
          + '<th class="r">Shares</th>'
          + '<th class="r">Avg Entry</th>'
          + '<th class="r">Avg Exit</th>'
          + '<th class="r">P&amp;L</th>'
          + '<th class="r" style="width:58px;"></th>'
          + '</tr></thead><tbody>' + subRowsHtml + '</tbody></table>'
          + '</div></td></tr>';
      });
      tBody.innerHTML = tickerRowsHtml;
      syncDayTickersExpandAllBtn();
    }

    const dn = data.daily_note || {};
    const notesIn = document.getElementById("dayNotesInput");
    const tagsIn = document.getElementById("dayTagsInput");
    const moodIn = document.getElementById("dayMoodInput");
    const preserveLiveNote = (state.loadedNoteDate === data.date && state.dayNoteDirty);
    if (!preserveLiveNote) {
      const nextNotes = dn.notes || "";
      const nextTags = (dn.tags || []).join(", ");
      const nextMood = dn.mood_discipline || "";
      if (state.loadedNoteDate !== data.date || notesIn.value !== nextNotes) notesIn.value = nextNotes;
      if (state.loadedNoteDate !== data.date || tagsIn.value !== nextTags) tagsIn.value = nextTags;
      if (state.loadedNoteDate !== data.date || moodIn.value !== nextMood) moodIn.value = nextMood;
      document.getElementById("dayNoteSaveStatus").textContent = dn.updated_at_utc ? "Saved" : "";
      state.loadedNoteDate = data.date;
      state.dayNoteDirty = false;
      state.noteEditSeq += 1;
    }

    const trBody = document.getElementById("dayTradesBody");
    if (!data.trades || data.trades.length === 0) {
      trBody.innerHTML = '<tr><td colspan="11" style="text-align:center;color:var(--text-muted);padding:20px;">No trades recorded for this session.</td></tr>';
    } else {
      const openFillsSet = getBoundedDateSet(state.openDayFillsByDate, data.date, false);
      let rowsHtml = "";
      data.trades.forEach(function(tr) {
        const sideCls = tr.side === "Long" ? "side-long" : "side-short";
        const feeTot = Number(tr.commissions || 0) + Number(tr.fees || 0);
        const partialBadge = tr.is_partial_multiday ? ' <span style="font-size:11px;color:var(--amber-fg);" title="Multi-day / partial exit realized on this date">(partial)</span>' : '';
        const hasNote = hasNonEmptyTradeNoteOrTags(tr.notes, tr.tags);
        const noteDot = ' <span class="tr-note-dot" data-tid="' + esc(tr.trade_id) + '" style="color:var(--accent-sky);' + (hasNote ? '' : 'display:none;') + '" title="Has trade note">&#9998;</span>';
        const isConfirmDel = state.confirmDeleteTradeId === tr.trade_id;
        if (isConfirmDel) {
          getBoundedDateSet(state.openDayFillsByDate, data.date, true).add(tr.trade_id);
        }
        const isFillOpen = openFillsSet.has(tr.trade_id) || isConfirmDel;

        rowsHtml += '<tr class="trade-row" data-tid="' + esc(tr.trade_id) + '" tabindex="-1">'
                  + '<td class="chev" style="color:var(--accent-sky);font-weight:700;">' + (isFillOpen ? '&#9662;' : '&#9656;') + '</td>'
                  + '<td style="font-weight:700;color:var(--text-primary);">' + esc(tr.symbol) + partialBadge + noteDot + '</td>'
                  + '<td><span class="side-pill ' + sideCls + '">' + esc(tr.side) + '</span></td>'
                  + '<td class="num">' + esc(fmtDayTime(tr.entry_time_et, data.date)) + '</td>'
                  + '<td class="num">' + esc(tr.exit_time_et ? fmtDayTime(tr.exit_time_et, data.date) : "OPEN") + '</td>'
                  + '<td class="r num">' + esc(fmtHold(tr.hold_seconds)) + '</td>'
                  + '<td class="r num">' + esc(fmtShares(tr.day_closed_shares)) + '</td>'
                  + '<td class="r num">' + esc(fmtPrice(tr.avg_entry)) + '</td>'
                  + '<td class="r num">' + esc(tr.avg_exit !== null ? fmtPrice(tr.avg_exit) : "—") + '</td>'
                  + '<td class="r num">' + fmtFeesCell(feeTot, tr.fees_status) + '</td>'
                  + '<td class="r num ' + pnlClass(tr.display_pnl) + '" style="font-weight:700;">' + esc(fmtMoney(tr.display_pnl, true)) + '</td>'
                  + '</tr>';

        const fillsRows = (tr.executions || []).map(function(ex) {
          const exFee = Number(ex.commission || 0) + Number(ex.fees || 0);
          return '<tr>'
               + '<td>' + esc(ex.leg_role) + '</td>'
               + '<td class="num">' + esc(ex.exec_time_et) + '</td>'
               + '<td>' + esc(ex.side) + '</td>'
               + '<td>' + esc(ex.pos_effect) + '</td>'
               + '<td class="r num">' + esc(fmtShares(ex.matched_qty)) + '</td>'
               + '<td class="r num">' + esc(fmtPrice(ex.price)) + '</td>'
               + '<td class="r num">' + fmtFeesCell(exFee, ex.fees_status) + '</td>'
               + '<td>' + esc(ex.fees_status === "unavailable" ? "N/A (Webull)" : ex.fees_status) + '</td>'
               + '</tr>';
        }).join("");

        const fmtFeeEditVal = function(v) {
          const n = Number(v || 0);
          if (!Number.isFinite(n)) return "0.00";
          const s4 = n.toFixed(4);
          return /\.[0-9]{2}00$/.test(s4) ? n.toFixed(2) : s4.replace(/0+$/, "");
        };
        const commValStr = fmtFeeEditVal(tr.trade_total_commissions !== undefined ? tr.trade_total_commissions : (tr.commissions || 0));
        const feesValStr = fmtFeeEditVal(tr.trade_total_fees !== undefined ? tr.trade_total_fees : (tr.fees || 0));
        const hasCustomComm = tr.custom_commissions !== null && tr.custom_commissions !== undefined;
        const hasCustomFees = tr.custom_fees !== null && tr.custom_fees !== undefined;
        const isUnavailFees = tr.fees_status === "unavailable";
        const undSym = tr.underlying || tr.symbol || "";
        let feeEditorHtml = "";
        if (tr.can_edit_fees) {
          feeEditorHtml =
            '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">'
            + '<span class="ctrl-label" style="font-size:11px;">Comm ($)</span>'
            + '<input type="number" step="0.0001" min="0" class="note-field num fee-mini-input tr-comm-in" data-tid="' + esc(tr.trade_id) + '" data-orig="' + esc(commValStr) + '" data-custom="' + (hasCustomComm ? '1' : '0') + '" value="' + esc(commValStr) + '">'
            + '<span class="ctrl-label" style="font-size:11px;">Fees ($)</span>'
            + '<input type="number" step="0.0001" min="0" class="note-field num fee-mini-input tr-fees-in" data-tid="' + esc(tr.trade_id) + '" data-orig="' + esc(feesValStr) + '" data-custom="' + (hasCustomFees ? '1' : '0') + '" value="' + esc(feesValStr) + '">'
            + '<button type="button" class="btn btn-subtle save-tr-fees-btn" data-tid="' + esc(tr.trade_id) + '" data-unavail="' + (isUnavailFees ? '1' : '0') + '" style="padding:4px 9px;font-size:11.5px;">Save Fees</button>'
            + (tr.fees_manual
                ? '<button type="button" class="btn btn-subtle reset-tr-fees-btn" data-tid="' + esc(tr.trade_id) + '" style="padding:4px 8px;font-size:11px;">Reset Fees</button>'
                : '')
            + (tr.is_partial_multiday
                ? '<span style="font-size:10.5px;color:var(--text-muted);" title="Allocated pro-rata across multi-day exits">Full trade total</span>'
                : '')
            + '</div>';
        } else {
          feeEditorHtml = '<span style="font-size:11px;color:var(--text-muted);">Manual fee edit unlocks once position is closed.</span>';
        }

        const delBtnsHtml = isConfirmDel
          ? ('<button type="button" class="btn btn-danger-subtle confirm-del-trade-btn" data-tid="' + esc(tr.trade_id) + '" style="padding:4px 9px;font-size:11.5px;">Confirm Delete</button>'
             + '<button type="button" class="btn btn-subtle cancel-del-trade-btn" data-tid="' + esc(tr.trade_id) + '" style="padding:4px 8px;font-size:11px;">Cancel</button>')
          : ('<button type="button" class="btn btn-danger-subtle arm-del-trade-btn" data-tid="' + esc(tr.trade_id) + '" style="padding:4px 9px;font-size:11.5px;" title="Permanently hide this trade (sync-proof tombstone)">Delete Trade</button>');

        rowsHtml += '<tr class="fills-row' + (isFillOpen ? ' open' : '') + '" id="fills-' + esc(tr.trade_id) + '">'
                  + '<td colspan="11"><div class="fills-box">'
                  + '<div style="font-size:11.5px;font-weight:700;color:var(--accent-sky);margin-bottom:6px;">Underlying Executions (' + esc((tr.executions || []).length) + ' fills — ' + esc(tr.account || "") + ')</div>'
                  + '<table style="margin-bottom:10px;"><thead><tr><th>Role</th><th>Exec Time (ET)</th><th>Side</th><th>Pos Effect</th><th class="r">Qty</th><th class="r">Price</th><th class="r">Broker Alloc Fees</th><th>Fee Status</th></tr></thead>'
                  + '<tbody>' + fillsRows + '</tbody></table>'
                  + '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">'
                  + '<input type="text" class="note-field tr-tags-in" data-tid="' + esc(tr.trade_id) + '" style="margin:0;width:210px;padding:6px 9px;" placeholder="Trade tags (comma-sep)" value="' + esc((tr.tags || []).join(", ")) + '">'
                  + '<input type="text" class="note-field tr-note-in" data-tid="' + esc(tr.trade_id) + '" style="margin:0;flex:1;min-width:220px;padding:6px 9px;" placeholder="Trade note..." value="' + esc(tr.notes || "") + '">'
                  + '<button type="button" class="btn btn-subtle save-tr-note-btn" data-tid="' + esc(tr.trade_id) + '" style="padding:5px 11px;font-size:12px;">Save Trade Note</button>'
                  + '<span class="tr-save-msg" id="trmsg-' + esc(tr.trade_id) + '" style="font-size:11.5px;color:var(--green-fg);"></span>'
                  + '</div>'
                  + '<div class="trade-edit-toolbar">'
                  + feeEditorHtml
                  + '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">'
                  + '<button type="button" class="btn btn-subtle ignore-trade-btn" data-tid="' + esc(tr.trade_id) + '" style="padding:4px 9px;font-size:11.5px;" title="Exclude this swing/non-day-trade from P&amp;L and stats (sync-proof)">Ignore (Swing)</button>'
                  + (undSym ? '<button type="button" class="btn btn-subtle ignore-ticker-quick-btn" data-sym="' + esc(undSym) + '" style="padding:4px 9px;font-size:11.5px;" title="Always ignore all trades on ' + esc(undSym) + '">Always Ignore ' + esc(undSym) + '</button>' : '')
                  + delBtnsHtml
                  + '</div>'
                  + '</div></div></td></tr>';
      });
      trBody.innerHTML = rowsHtml;

      trBody.querySelectorAll(".trade-row").forEach(function(rowEl) {
        rowEl.addEventListener("click", function() {
          const tid = rowEl.getAttribute("data-tid");
          const fRow = document.getElementById("fills-" + tid);
          if (!fRow) return;
          setTradeFillsOpen(tid, !fRow.classList.contains("open"));
        });
      });

      trBody.querySelectorAll(".tr-note-in, .tr-tags-in").forEach(function(inpEl) {
        inpEl.addEventListener("input", function() {
          invalidateAiPromptPreviews("session");
        });
      });

      trBody.querySelectorAll(".save-tr-note-btn").forEach(function(btn) {
        btn.addEventListener("click", async function(ev) {
          ev.stopPropagation();
          const tid = btn.getAttribute("data-tid");
          const noteIn = findElByAttr(trBody, ".tr-note-in", "data-tid", tid);
          const tagsIn = findElByAttr(trBody, ".tr-tags-in", "data-tid", tid);
          const msgEl = document.getElementById("trmsg-" + tid);
          const noteVal = noteIn ? noteIn.value : "";
          const tagsVal = tagsIn ? tagsIn.value : "";
          try {
            await apiCall("/api/trades/" + encodeURIComponent(tid) + "/notes", "POST", {
              notes: noteVal,
              tags: tagsVal
            });
            invalidateAiPromptPreviews("both");
            syncTradeNoteDots(tid, hasNonEmptyTradeNoteOrTags(noteVal, tagsVal));
            if (msgEl) msgEl.textContent = "Saved";
          } catch (e) {
            if (!e || !e.isOffline) {
              showStatus("Could not save trade note: " + e.message, "err");
            }
          }
        });
      });

      wireDayTradeOverrideButtons(trBody);
    }

    renderDayOpenPositionsSection(data.open_positions || [], data.date);
    renderDayExcludedTradesSection(data.excluded_trades || [], data.date);

    if (state.aiReview.enabled) {
      await loadAiReviewsForScope("session");
      if (seq !== state.navActionSeq) return false;
    }
    return true;
  }

  function formatExcludeReasonLabel(reason) {
    if (reason === "ticker_rule") return "Ignored Ticker";
    if (reason === "swing_rule") return "Overnight Swing";
    if (reason === "manual_ignore") return "Ignored (Swing)";
    if (reason === "deleted") return "Deleted";
    return "Untracked";
  }

  async function applyTradeOverrideAction(tid, payload, successMsg) {
    try {
      await apiCall("/api/trades/" + encodeURIComponent(tid) + "/override", "POST", payload);
      state.confirmDeleteTradeId = null;
      invalidateAiPromptPreviews("both");
      if (successMsg) showStatus(successMsg, "ok");
      await reloadBootstrapMeta(false);
      await refreshCurrentView();
    } catch (e) {
      if (!e || !e.isOffline) showStatus("Trade update error: " + e.message, "err");
    }
  }

  async function addQuickIgnoredTicker(sym, scopeAcct) {
    const s = String(sym || "").trim().toUpperCase();
    if (!s) return;
    try {
      await apiCall("/api/swing-rules", "POST", {
        action: "add_ticker",
        symbol: s,
        account_scope: scopeAcct || "ALL"
      });
      invalidateAiPromptPreviews("both");
      showStatus("Added " + s + " to Always-Ignore Tickers (manage anytime in Settings).", "ok");
      await reloadBootstrapMeta(false);
      await refreshCurrentView();
    } catch (e) {
      if (!e || !e.isOffline) showStatus("Could not ignore ticker: " + e.message, "err");
    }
  }

  function wireDayTradeOverrideButtons(hostEl) {
    if (!hostEl) return;
    hostEl.querySelectorAll(".save-tr-fees-btn").forEach(function(btn) {
      btn.addEventListener("click", async function(ev) {
        ev.stopPropagation();
        const tid = btn.getAttribute("data-tid");
        const isUnavail = btn.getAttribute("data-unavail") === "1";
        const cIn = findElByAttr(hostEl, ".tr-comm-in", "data-tid", tid);
        const fIn = findElByAttr(hostEl, ".tr-fees-in", "data-tid", tid);
        const cVal = cIn ? cIn.value.trim() : "0";
        const fVal = fIn ? fIn.value.trim() : "0";
        const cDirty = Boolean(cIn && (cVal !== cIn.getAttribute("data-orig") || cIn.getAttribute("data-custom") === "1"));
        const fDirty = Boolean(fIn && (fVal !== fIn.getAttribute("data-orig") || fIn.getAttribute("data-custom") === "1"));
        const feePayload = {};
        if (cDirty || isUnavail || (!cDirty && !fDirty)) {
          feePayload.custom_commissions = cVal;
        }
        if (fDirty || isUnavail) {
          feePayload.custom_fees = fVal;
        }
        btn.disabled = true;
        await applyTradeOverrideAction(
          tid,
          feePayload,
          "Saved manual commissions & fees (locked across future syncs)."
        );
        btn.disabled = false;
      });
    });
    hostEl.querySelectorAll(".reset-tr-fees-btn").forEach(function(btn) {
      btn.addEventListener("click", async function(ev) {
        ev.stopPropagation();
        const tid = btn.getAttribute("data-tid");
        btn.disabled = true;
        await applyTradeOverrideAction(tid, { reset_fees: true }, "Reset trade commissions & fees back to broker values.");
        btn.disabled = false;
      });
    });
    hostEl.querySelectorAll(".ignore-trade-btn").forEach(function(btn) {
      btn.addEventListener("click", async function(ev) {
        ev.stopPropagation();
        const tid = btn.getAttribute("data-tid");
        btn.disabled = true;
        await applyTradeOverrideAction(tid, { track_state: "ignored" }, "Marked trade as Untracked / Swing (sync-proof).");
        btn.disabled = false;
      });
    });
    hostEl.querySelectorAll(".track-trade-btn").forEach(function(btn) {
      btn.addEventListener("click", async function(ev) {
        ev.stopPropagation();
        const tid = btn.getAttribute("data-tid");
        const nextSt = btn.getAttribute("data-next-state") || "track";
        btn.disabled = true;
        await applyTradeOverrideAction(tid, { track_state: nextSt }, "Restored trade to tracked P&L & stats.");
        btn.disabled = false;
      });
    });
    hostEl.querySelectorAll(".ignore-ticker-quick-btn").forEach(function(btn) {
      btn.addEventListener("click", async function(ev) {
        ev.stopPropagation();
        const sym = btn.getAttribute("data-sym");
        btn.disabled = true;
        await addQuickIgnoredTicker(sym, "ALL");
        btn.disabled = false;
      });
    });
    hostEl.querySelectorAll(".arm-del-trade-btn").forEach(function(btn) {
      btn.addEventListener("click", function(ev) {
        ev.stopPropagation();
        state.confirmDeleteTradeId = btn.getAttribute("data-tid");
        refreshCurrentView();
      });
    });
    hostEl.querySelectorAll(".cancel-del-trade-btn").forEach(function(btn) {
      btn.addEventListener("click", function(ev) {
        ev.stopPropagation();
        state.confirmDeleteTradeId = null;
        refreshCurrentView();
      });
    });
    hostEl.querySelectorAll(".confirm-del-trade-btn").forEach(function(btn) {
      btn.addEventListener("click", async function(ev) {
        ev.stopPropagation();
        const tid = btn.getAttribute("data-tid");
        btn.disabled = true;
        await applyTradeOverrideAction(
          tid,
          { track_state: "deleted" },
          "Deleted trade (sync-proof tombstone saved — restore anytime in Settings)."
        );
        btn.disabled = false;
      });
    });
  }

  function renderDayOpenPositionsSection(openList, sessionDate) {
    const card = document.getElementById("dayOpenPositionsCard");
    const body = document.getElementById("dayOpenPositionsBody");
    const cntEl = document.getElementById("dayOpenPositionsCount");
    if (!card || !body) return;
    if (!openList || openList.length === 0) {
      card.style.display = "none";
      body.innerHTML = "";
      return;
    }
    card.style.display = "block";
    if (cntEl) cntEl.textContent = openList.length + (openList.length === 1 ? " open position" : " open positions");
    body.innerHTML = openList.map(function(op) {
      const sideCls = op.side === "Long" ? "side-long" : "side-short";
      const undSym = op.underlying || op.symbol || "";
      const swTag = op.is_overnight_swing
        ? ' <span class="settings-badge warn" style="font-size:10px;padding:1px 6px;">Swing</span>'
        : ' <span class="settings-badge" style="font-size:10px;padding:1px 6px;">Open</span>';
      const statusBadge = op.is_excluded
        ? ('<span class="settings-badge warn">' + esc(formatExcludeReasonLabel(op.exclude_reason)) + '</span>')
        : '<span class="settings-badge ok">Tracked</span>';
      const nextTrackState = op.exclude_reason === "manual_ignore" ? "default" : "track";
      const toggleBtn = op.is_excluded
        ? ('<button type="button" class="btn btn-subtle track-trade-btn" data-tid="' + esc(op.trade_id) + '" data-next-state="' + esc(nextTrackState) + '" style="padding:3px 8px;font-size:11px;">Track</button>')
        : ('<button type="button" class="btn btn-subtle ignore-trade-btn" data-tid="' + esc(op.trade_id) + '" style="padding:3px 8px;font-size:11px;">Ignore (Swing)</button>');
      const tickerBtn = (!op.is_excluded && undSym)
        ? (' <button type="button" class="btn btn-subtle ignore-ticker-quick-btn" data-sym="' + esc(undSym) + '" style="padding:3px 8px;font-size:11px;">Always Ignore ' + esc(undSym) + '</button>')
        : '';
      return '<tr>'
        + '<td style="font-weight:700;color:var(--text-primary);">' + esc(op.symbol) + swTag + '</td>'
        + '<td><span class="side-pill ' + sideCls + '">' + esc(op.side) + '</span></td>'
        + '<td class="num">' + esc(fmtDayTime(op.entry_time_et, sessionDate)) + '</td>'
        + '<td class="r num">' + esc(fmtShares(op.open_shares)) + '</td>'
        + '<td class="r num">' + esc(fmtPrice(op.avg_entry)) + '</td>'
        + '<td>' + statusBadge + '</td>'
        + '<td class="r">' + toggleBtn + tickerBtn + '</td>'
        + '</tr>';
    }).join("");
    wireDayTradeOverrideButtons(body);
  }

  function renderDayExcludedTradesSection(exclList, sessionDate) {
    const card = document.getElementById("dayExcludedTradesCard");
    const sumEl = document.getElementById("dayExcludedTradesSummaryText");
    const body = document.getElementById("dayExcludedTradesBody");
    if (!card || !body) return;
    if (!exclList || exclList.length === 0) {
      card.style.display = "none";
      body.innerHTML = "";
      return;
    }
    card.style.display = "block";
    if (sumEl) {
      sumEl.textContent = "Untracked / Swing Trades on This Date (" + exclList.length + ")";
    }
    body.innerHTML = exclList.map(function(et) {
      const sideCls = et.side === "Long" ? "side-long" : "side-short";
      const nextTrackState = et.exclude_reason === "manual_ignore" ? "default" : "track";
      const isConfirmDel = state.confirmDeleteTradeId === et.trade_id;
      const delHtml = isConfirmDel
        ? (' <button type="button" class="btn btn-danger-subtle confirm-del-trade-btn" data-tid="' + esc(et.trade_id) + '" style="padding:3px 8px;font-size:11px;">Confirm Delete</button>'
           + ' <button type="button" class="btn btn-subtle cancel-del-trade-btn" data-tid="' + esc(et.trade_id) + '" style="padding:3px 7px;font-size:11px;">Cancel</button>')
        : (' <button type="button" class="btn btn-danger-subtle arm-del-trade-btn" data-tid="' + esc(et.trade_id) + '" style="padding:3px 8px;font-size:11px;">Delete</button>');
      return '<tr>'
        + '<td style="font-weight:700;color:var(--text-secondary);">' + esc(et.symbol) + '</td>'
        + '<td><span class="side-pill ' + sideCls + '">' + esc(et.side) + '</span></td>'
        + '<td class="num">' + esc(fmtDayTime(et.entry_time_et, sessionDate)) + '</td>'
        + '<td class="num">' + esc(et.exit_time_et ? fmtDayTime(et.exit_time_et, sessionDate) : "OPEN") + '</td>'
        + '<td class="r num">' + esc(fmtShares(et.day_closed_shares)) + '</td>'
        + '<td class="r num ' + pnlClass(et.display_pnl) + '">' + esc(fmtMoney(et.display_pnl, true)) + '</td>'
        + '<td><span class="settings-badge warn">' + esc(formatExcludeReasonLabel(et.exclude_reason)) + '</span></td>'
        + '<td class="r"><button type="button" class="btn btn-subtle track-trade-btn" data-tid="' + esc(et.trade_id) + '" data-next-state="' + esc(nextTrackState) + '" style="padding:3px 8px;font-size:11px;">Track Trade</button>' + delHtml + '</td>'
        + '</tr>';
    }).join("");
    wireDayTradeOverrideButtons(body);
  }

  function renderIntradayCurve(points) {
    const host = document.getElementById("daySvgHost");
    const tip = document.getElementById("dayChartTip");
    const cap = document.getElementById("dayCurveCaption");
    tip.style.display = "none";

    if (!points || points.length < 2) {
      cap.textContent = "";
      host.innerHTML = '<div style="padding:28px;text-align:center;color:var(--text-muted);">Not enough intraday exit points to plot curve.</div>';
      return;
    }

    cap.textContent = (points.length - 1) + " exit timestamps";
    const W = 960, H = 220, padL = 68, padR = 20, padT = 16, padB = 28;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    const ys = points.map(function(p) { return Number(p.pnl); });
    const minY = Math.min(0, Math.min.apply(null, ys));
    const maxY = Math.max(0, Math.max.apply(null, ys));
    const spanY = (maxY - minY) || 1;

    function xAt(i) { return padL + (i / (points.length - 1)) * plotW; }
    function yAt(v) { return padT + plotH - ((v - minY) / spanY) * plotH; }

    const zeroY = yAt(0);
    const polyPts = points.map(function(p, i) { return xAt(i).toFixed(1) + "," + yAt(p.pnl).toFixed(1); }).join(" ");
    const endPnl = points[points.length - 1].pnl;
    const strokeCol = endPnl >= 0 ? "#34d399" : "#f87171";
    const fillCol = endPnl >= 0 ? "rgba(52, 211, 153, 0.13)" : "rgba(248, 113, 113, 0.13)";
    const areaPts = xAt(0).toFixed(1) + "," + zeroY.toFixed(1) + " " + polyPts + " " + xAt(points.length - 1).toFixed(1) + "," + zeroY.toFixed(1);

    let yTicksHtml = "";
    [minY, (minY + maxY) / 2, maxY].forEach(function(yv) {
      const yy = yAt(yv).toFixed(1);
      yTicksHtml += '<line x1="' + padL + '" y1="' + yy + '" x2="' + (W - padR) + '" y2="' + yy + '" stroke="#1a2738" stroke-width="1"/>'
                  + '<text x="' + (padL - 8) + '" y="' + (Number(yy) + 4) + '" fill="#7c8fa6" font-size="11" font-family="Consolas, monospace" text-anchor="end">' + esc(fmtMoney(yv, false)) + '</text>';
    });

    let xTicksHtml = "";
    const step = Math.max(1, Math.floor((points.length - 1) / 5));
    for (let i = 0; i < points.length; i += step) {
      const xx = xAt(i).toFixed(1);
      xTicksHtml += '<text x="' + xx + '" y="' + (H - 7) + '" fill="#7c8fa6" font-size="11" font-family="Consolas, monospace" text-anchor="middle">' + esc(points[i].time) + '</text>';
    }

    const circlesHtml = points.map(function(p, i) {
      return '<circle cx="' + xAt(i).toFixed(1) + '" cy="' + yAt(p.pnl).toFixed(1) + '" r="3.5" fill="' + strokeCol + '" data-idx="' + i + '" class="curve-pt"/>';
    }).join("");

    host.innerHTML =
      '<svg viewBox="0 0 ' + W + ' ' + H + '" style="width:100%;height:auto;display:block;" id="dayCurveSvg">'
      + yTicksHtml
      + '<line x1="' + padL + '" y1="' + zeroY.toFixed(1) + '" x2="' + (W - padR) + '" y2="' + zeroY.toFixed(1) + '" stroke="#38506e" stroke-dasharray="4,4" stroke-width="1"/>'
      + '<polygon points="' + areaPts + '" fill="' + fillCol + '"/>'
      + '<polyline points="' + polyPts + '" fill="none" stroke="' + strokeCol + '" stroke-width="2.2" stroke-linejoin="round"/>'
      + circlesHtml
      + xTicksHtml
      + '</svg>';

    const svgEl = document.getElementById("dayCurveSvg");
    svgEl.addEventListener("mousemove", function(ev) {
      const rect = svgEl.getBoundingClientRect();
      const relX = ((ev.clientX - rect.left) / rect.width) * W;
      const ratio = Math.max(0, Math.min(1, (relX - padL) / plotW));
      const idx = Math.round(ratio * (points.length - 1));
      const pt = points[idx];
      if (!pt) return;
      tip.textContent = pt.time + " ET  |  Cum: " + fmtMoney(pt.pnl, true) + "  (Δ " + fmtMoney(pt.delta, true) + ")";
      tip.style.display = "block";
      tip.style.left = Math.min(rect.width - 220, Math.max(8, ev.clientX - rect.left + 12)) + "px";
      tip.style.top = Math.max(6, ev.clientY - rect.top - 28) + "px";
    });
    svgEl.addEventListener("mouseleave", function() { tip.style.display = "none"; });
  }

  /* ---------------- DETAILED STATS & TRADERVUE REPORTS ENGINE ---------------- */
  function formatActiveScopeLabel() {
    const parts = [];
    const acctSel = document.getElementById("fAccount");
    if (state.accountFilter && state.accountFilter !== "ALL") {
      const opt = acctSel && acctSel.options[acctSel.selectedIndex];
      parts.push(opt ? opt.textContent : state.accountFilter);
    } else {
      parts.push("All Accounts");
    }
    if (state.symbol) parts.push(state.symbol);
    if (state.dateFrom || state.dateTo) {
      parts.push((state.dateFrom || "Start") + " to " + (state.dateTo || "Now"));
    } else if (state.yearFilter && state.yearFilter !== "ALL") {
      parts.push(state.yearFilter);
    } else {
      parts.push("All Dates");
    }
    parts.push(state.pnlMode === "gross" ? "Gross P&L" : "Net P&L");
    return parts.join(" · ");
  }

  function computeNiceTicks(minVal, maxVal, targetCount, integerOnly) {
    let lo = Number.isFinite(minVal) ? Number(minVal) : 0;
    let hi = Number.isFinite(maxVal) ? Number(maxVal) : 0;
    if (lo > hi) { const tmp = lo; lo = hi; hi = tmp; }
    if (lo === hi) {
      if (lo === 0) {
        if (integerOnly) return { min: 0, max: 4, ticks: [0, 1, 2, 3, 4] };
        return { min: -10, max: 10, ticks: [-10, -5, 0, 5, 10] };
      }
      if (lo > 0) { hi = lo * 1.15; lo = 0; }
      else { lo = lo * 1.15; hi = 0; }
    }
    const desired = Math.max(2, targetCount || 5);
    const rawStep = (hi - lo) / (desired - 1);
    const mag = Math.pow(10, Math.floor(Math.log10(Math.abs(rawStep) || 1)));
    const norm = rawStep / mag;
    let niceMult = 1;
    if (norm <= 1.0) niceMult = 1;
    else if (norm <= 2.0) niceMult = 2;
    else if (norm <= 2.5) niceMult = (integerOnly && mag === 1) ? 5 : 2.5;
    else if (norm <= 5.0) niceMult = 5;
    else niceMult = 10;
    let step = niceMult * mag;
    if (integerOnly && step < 1) step = 1;

    let niceMin = Math.floor(lo / step) * step;
    let niceMax = Math.ceil(hi / step) * step;
    if (niceMin === niceMax) niceMax = niceMin + step;

    const ticks = [];
    const maxIter = 14;
    for (let i = 0; i <= maxIter; i++) {
      const v = niceMin + i * step;
      const cleanV = Math.abs(v) < step * 1e-9 ? 0 : Number(v.toFixed(6));
      ticks.push(cleanV);
      if (v >= niceMax - step * 1e-6) break;
    }
    if (ticks.length < 2) {
      return { min: niceMin, max: niceMax, ticks: [niceMin, niceMax] };
    }
    return { min: ticks[0], max: ticks[ticks.length - 1], ticks: ticks };
  }

  function fmtAxisMoney(val) {
    const n = Number(val || 0);
    if (Math.abs(n) < 1e-9) return "$0";
    const sign = n < 0 ? "-" : "";
    const abs = Math.abs(n);
    if (abs >= 1000000) {
      const m = abs / 1000000;
      return sign + "$" + (Math.abs(m - Math.round(m)) < 0.05 ? Math.round(m) : m.toFixed(1)) + "M";
    }
    if (abs >= 10000) {
      const k = abs / 1000;
      return sign + "$" + (Math.abs(k - Math.round(k)) < 0.05 ? Math.round(k) : k.toFixed(1)) + "k";
    }
    if (abs >= 100) {
      return sign + "$" + Math.round(abs).toLocaleString("en-US");
    }
    if (abs >= 1) {
      return sign + "$" + (Math.abs(abs - Math.round(abs)) < 0.005 ? Math.round(abs) : abs.toFixed(2));
    }
    return sign + "$" + abs.toFixed(2);
  }

  function fmtAxisCount(val) {
    const n = Math.round(Number(val || 0));
    if (Math.abs(n) >= 10000) {
      const k = n / 1000;
      return (Math.abs(k - Math.round(k)) < 0.05 ? Math.round(k) : k.toFixed(1)) + "k";
    }
    return n.toLocaleString("en-US");
  }

  function truncateLabel(text, maxChars) {
    const s = String(text || "");
    if (s.length <= maxChars) return s;
    return s.slice(0, Math.max(1, maxChars - 1)) + "…";
  }

  function shortDowLabel(lbl) {
    const map = { Monday: "Mon", Tuesday: "Tue", Wednesday: "Wed", Thursday: "Thu", Friday: "Fri", Saturday: "Sat", Sunday: "Sun" };
    return map[lbl] || lbl;
  }

  function formatHourAxisLabel(lbl) {
    const m = /^0(\d):(\d\d)$/.exec(String(lbl || ""));
    return m ? (m[1] + ":" + m[2]) : String(lbl || "");
  }

  function positionChartTooltip(hostEl, tipEl, clientX, clientY) {
    const rect = hostEl.getBoundingClientRect();
    tipEl.style.display = "block";
    const tipW = tipEl.offsetWidth || 190;
    const tipH = tipEl.offsetHeight || 56;
    let left = clientX - rect.left + 14;
    if (left + tipW > rect.width - 6) {
      left = clientX - rect.left - tipW - 14;
    }
    left = Math.max(6, Math.min(Math.max(6, rect.width - tipW - 6), left));
    let top = clientY - rect.top - tipH - 10;
    if (top < 6) {
      top = clientY - rect.top + 14;
    }
    top = Math.max(6, Math.min(Math.max(6, rect.height - tipH - 6), top));
    tipEl.style.left = left.toFixed(0) + "px";
    tipEl.style.top = top.toFixed(0) + "px";
  }

  /* Fritsch-Carlson Monotone Cubic Hermite Spline (zero overshoot past actual peaks/troughs) */
  function buildMonotoneSvgPath(coords) {
    const n = coords.length;
    if (n === 0) return "";
    if (n === 1) return "M " + coords[0].x.toFixed(1) + "," + coords[0].y.toFixed(1);
    if (n === 2 || n > 200) {
      let d = "M " + coords[0].x.toFixed(1) + "," + coords[0].y.toFixed(1);
      for (let i = 1; i < n; i++) {
        d += " L " + coords[i].x.toFixed(1) + "," + coords[i].y.toFixed(1);
      }
      return d;
    }
    const dx = new Array(n - 1);
    const dy = new Array(n - 1);
    const slopes = new Array(n - 1);
    for (let i = 0; i < n - 1; i++) {
      dx[i] = coords[i + 1].x - coords[i].x;
      dy[i] = coords[i + 1].y - coords[i].y;
      slopes[i] = Math.abs(dx[i]) > 1e-9 ? (dy[i] / dx[i]) : 0;
    }
    const m = new Array(n);
    m[0] = slopes[0];
    m[n - 1] = slopes[n - 2];
    for (let i = 1; i < n - 1; i++) {
      if (slopes[i - 1] * slopes[i] <= 0) {
        m[i] = 0;
      } else {
        m[i] = (slopes[i - 1] + slopes[i]) * 0.5;
      }
    }
    for (let i = 0; i < n - 1; i++) {
      if (Math.abs(slopes[i]) < 1e-9) {
        m[i] = 0;
        m[i + 1] = 0;
      } else {
        const a = m[i] / slopes[i];
        const b = m[i + 1] / slopes[i];
        const h = Math.hypot(a, b);
        if (h > 3) {
          const t = 3 / h;
          m[i] = t * a * slopes[i];
          m[i + 1] = t * b * slopes[i];
        }
      }
    }
    let path = "M " + coords[0].x.toFixed(1) + "," + coords[0].y.toFixed(1);
    for (let i = 0; i < n - 1; i++) {
      const h = dx[i] / 3;
      const cp1x = coords[i].x + h;
      const cp1y = coords[i].y + m[i] * h;
      const cp2x = coords[i + 1].x - h;
      const cp2y = coords[i + 1].y - m[i + 1] * h;
      path += " C " + cp1x.toFixed(1) + "," + cp1y.toFixed(1)
            + " " + cp2x.toFixed(1) + "," + cp2y.toFixed(1)
            + " " + coords[i + 1].x.toFixed(1) + "," + coords[i + 1].y.toFixed(1);
    }
    return path;
  }

  function renderHorizontalBarChart(hostEl, rows, opts) {
    if (!hostEl) return;
    const cfg = opts || {};
    const mode = cfg.mode || "pnl"; // 'count' | 'pnl'
    const valueKey = cfg.valueKey || (mode === "count" ? "trades" : "pnl");
    const labelFmt = cfg.labelFormatter || function(l) { return l; };
    const maxChars = cfg.maxLabelChars || 17;

    if (!rows || !rows.length || (cfg.requireNonEmpty !== false && rows.every(function(r) { return Number(r.trades || 0) === 0 && Math.abs(Number(r[valueKey] || 0)) < 1e-9; }))) {
      hostEl.innerHTML = '<div style="padding:26px 12px;text-align:center;color:var(--text-muted);font-size:12.5px;">'
        + esc(cfg.emptyText || "No matching closed trades for this filter.") + '</div>';
      return;
    }

    const W = cfg.width || 480;
    const padL = cfg.padL || 112;
    const padR = cfg.padR || 20;
    const padT = 8;
    const padB = 26;
    const rowH = cfg.rowHeight || (rows.length <= 2 ? 56 : (rows.length <= 5 ? 30 : 23));
    const barH = cfg.barHeight || (rows.length <= 2 ? 32 : (rows.length <= 5 ? 16 : 13));
    const plotW = W - padL - padR;
    const H = Math.max(cfg.minHeight || 0, padT + padB + rows.length * rowH);
    const innerTop = padT + Math.max(0, (H - padT - padB - rows.length * rowH) / 2);

    const vals = rows.map(function(r) { return Number(r[valueKey] || 0); });
    let tickInfo;
    if (mode === "count") {
      const maxC = Math.max.apply(null, vals.concat([0]));
      tickInfo = computeNiceTicks(0, Math.max(1, maxC), 5, true);
    } else {
      const minP = Math.min.apply(null, vals.concat([0]));
      const maxP = Math.max.apply(null, vals.concat([0]));
      if (Math.abs(minP) < 1e-9 && Math.abs(maxP) < 1e-9) {
        tickInfo = { min: -10, max: 10, ticks: [-10, -5, 0, 5, 10] };
      } else {
        tickInfo = computeNiceTicks(minP, maxP, 5, false);
      }
    }
    const span = (tickInfo.max - tickInfo.min) || 1;
    function xAt(v) { return padL + ((v - tickInfo.min) / span) * plotW; }
    const zeroX = Math.max(padL, Math.min(W - padR, xAt(0)));

    let gridSvg = "";
    const tickCount = tickInfo.ticks.length;
    const labelStride = tickCount > 6 ? 2 : 1;
    tickInfo.ticks.forEach(function(tv, ti) {
      const xx = xAt(tv);
      const isZero = Math.abs(tv) < 1e-9;
      gridSvg += '<line x1="' + xx.toFixed(1) + '" y1="' + padT + '" x2="' + xx.toFixed(1) + '" y2="' + (H - padB) + '" stroke="' + (isZero ? "#38506e" : "#1a283b") + '" stroke-width="' + (isZero ? "1.2" : "1") + '"/>';
      if (ti % labelStride === 0 || ti === tickCount - 1) {
        const txt = mode === "count" ? fmtAxisCount(tv) : fmtAxisMoney(tv);
        const anchor = ti === 0 ? "start" : (ti === tickCount - 1 ? "end" : "middle");
        gridSvg += '<text x="' + xx.toFixed(1) + '" y="' + (H - 8) + '" fill="#7c8fa6" font-size="10.5" font-family="Consolas, monospace" text-anchor="' + anchor + '">' + esc(txt) + '</text>';
      }
    });

    let barsSvg = "";
    rows.forEach(function(r, idx) {
      const yTop = innerTop + idx * rowH;
      const barY = yTop + (rowH - barH) / 2;
      const val = Number(r[valueKey] || 0);
      const dispLbl = truncateLabel(labelFmt(r.label), maxChars);
      let barRect = "";
      if (Math.abs(val) > 1e-9) {
        const targetX = xAt(val);
        let bx = Math.min(zeroX, targetX);
        let bw = Math.abs(targetX - zeroX);
        if (bw < 2.5) {
          bw = 2.5;
          bx = val >= 0 ? zeroX : (zeroX - 2.5);
        }
        let col = "#4f8ff7";
        if (cfg.barColorFn) {
          col = cfg.barColorFn(r, val);
        } else if (mode === "pnl") {
          col = val >= 0 ? "#34d399" : "#f87171";
        }
        barRect = '<rect x="' + bx.toFixed(1) + '" y="' + barY.toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + barH + '" rx="2.5" fill="' + col + '"/>';
      }
      barsSvg += '<g class="hbar-row-group" data-idx="' + idx + '">'
        + '<rect class="hbar-row-bg" x="0" y="' + yTop.toFixed(1) + '" width="' + W + '" height="' + rowH + '" rx="3"/>'
        + '<text x="' + (padL - 8) + '" y="' + (yTop + rowH / 2 + 3.5).toFixed(1) + '" fill="#cbd5e1" font-size="11" font-family="Segoe UI, sans-serif" text-anchor="end">' + esc(dispLbl) + '</text>'
        + barRect
        + '</g>';
    });

    hostEl.innerHTML =
      '<svg viewBox="0 0 ' + W + ' ' + H + '" style="width:100%;height:auto;display:block;">'
      + gridSvg
      + barsSvg
      + '</svg>'
      + '<div class="chart-tooltip"></div>';

    const svgEl = hostEl.querySelector("svg");
    const tipEl = hostEl.querySelector(".chart-tooltip");
    if (!svgEl || !tipEl) return;

    svgEl.addEventListener("mousemove", function(ev) {
      const grp = ev.target && ev.target.closest ? ev.target.closest("[data-idx]") : null;
      if (!grp) { tipEl.style.display = "none"; return; }
      const idx = Number(grp.getAttribute("data-idx"));
      const r = rows[idx];
      if (!r) { tipEl.style.display = "none"; return; }
      if (cfg.tooltipHtmlFn) {
        tipEl.innerHTML = cfg.tooltipHtmlFn(r);
      } else {
        const pfTxt = r.profit_factor_infinite ? "∞" : (r.profit_factor !== null && r.profit_factor !== undefined ? Number(r.profit_factor).toFixed(2) : "—");
        const wrTxt = Number(r.trades || 0) > 0 ? (Number(r.win_rate || 0).toFixed(1) + "%") : "—";
        const pnlCls = pnlClass(r.pnl);
        tipEl.innerHTML =
          '<div style="font-weight:700;color:var(--text-primary);margin-bottom:3px;">' + esc(r.label) + '</div>'
          + '<div class="num" style="font-size:11.5px;">Trades: <strong>' + esc(fmtInt(r.trades)) + '</strong> (' + esc(fmtInt(r.wins)) + 'W / ' + esc(fmtInt(r.losses)) + 'L' + (r.scratches ? (' / ' + esc(fmtInt(r.scratches)) + 'S') : '') + ')</div>'
          + '<div class="num" style="font-size:11.5px;">Win Rate: ' + esc(wrTxt) + ' &nbsp;|&nbsp; PF: ' + esc(pfTxt) + '</div>'
          + '<div class="num" style="font-size:11.5px;">P&amp;L: <strong class="' + pnlCls + '">' + esc(fmtMoney(r.pnl, true)) + '</strong> &nbsp;(Avg ' + esc(fmtMoney(r.avg_pnl, true)) + ')</div>';
      }
      positionChartTooltip(hostEl, tipEl, ev.clientX, ev.clientY);
    });
    svgEl.addEventListener("mouseleave", function() {
      tipEl.style.display = "none";
    });
  }

  function renderDonutChart(hostEl, metrics) {
    if (!hostEl) return;
    const total = Number(metrics.total_trades || 0);
    if (total <= 0) {
      hostEl.innerHTML = '<div style="padding:36px 12px;text-align:center;color:var(--text-muted);font-size:12.5px;">No matching closed trades for this filter.</div>';
      return;
    }
    const wins = Number(metrics.winning_trades || 0);
    const losses = Number(metrics.losing_trades || 0);
    const scratches = Number(metrics.scratch_trades || 0);
    const slices = [
      { key: "wins", label: "Wins", count: wins, color: "#22c55e", pnl: Number(metrics.total_winning_pnl || 0), avg: Number(metrics.avg_winning_trade || 0) },
      { key: "losses", label: "Losses", count: losses, color: "#ef4444", pnl: Number(metrics.total_losing_pnl || 0), avg: Number(metrics.avg_losing_trade || 0) }
    ];
    if (scratches > 0) {
      slices.push({ key: "scratches", label: "Scratches", count: scratches, color: "#64748b", pnl: Number(metrics.total_scratch_pnl || 0), avg: scratches > 0 ? Number(metrics.total_scratch_pnl || 0) / scratches : 0 });
    }

    const W = 480, H = 228;
    const cx = 148, cy = 114, R = 74, sw = 28;
    let startFrac = 0;
    let arcsSvg = "";
    let labelsSvg = "";

    slices.forEach(function(sl, idx) {
      if (sl.count <= 0) return;
      const frac = sl.count / total;
      const startAngle = startFrac * 2 * Math.PI - Math.PI / 2;
      const endAngle = (startFrac + frac) * 2 * Math.PI - Math.PI / 2;
      if (frac >= 0.9999) {
        arcsSvg += '<circle class="donut-slice" data-sidx="' + idx + '" cx="' + cx + '" cy="' + cy + '" r="' + R
          + '" fill="none" stroke="' + sl.color + '" stroke-width="' + sw + '"/>';
      } else {
        const x1 = cx + R * Math.cos(startAngle);
        const y1 = cy + R * Math.sin(startAngle);
        const x2 = cx + R * Math.cos(endAngle);
        const y2 = cy + R * Math.sin(endAngle);
        const largeArc = frac > 0.5 ? 1 : 0;
        arcsSvg += '<path class="donut-slice" data-sidx="' + idx + '" d="M ' + x1.toFixed(2) + ',' + y1.toFixed(2)
          + ' A ' + R + ',' + R + ' 0 ' + largeArc + ',1 ' + x2.toFixed(2) + ',' + y2.toFixed(2)
          + '" fill="none" stroke="' + sl.color + '" stroke-width="' + sw + '" stroke-linecap="butt"/>';
      }

      if (frac >= 0.065) {
        const midAngle = (startAngle + endAngle) / 2;
        const lx = cx + R * Math.cos(midAngle);
        const ly = cy + R * Math.sin(midAngle) + 3.5;
        labelsSvg += '<text x="' + lx.toFixed(1) + '" y="' + ly.toFixed(1) + '" fill="#ffffff" font-size="10.5" font-weight="700" font-family="Consolas, monospace" text-anchor="middle" style="pointer-events:none;">' + esc((frac * 100).toFixed(1)) + '%</text>';
      }
      startFrac += frac;
    });

    const centerPct = (100.0 * wins / total).toFixed(1) + "%";
    const centerSub = scratches > 0 ? (Number(metrics.winning_pct_ex_scratch || 0).toFixed(1) + "% ex-scratch") : (fmtInt(total) + " trades");

    let legendSvg = "";
    let legY = 66;
    slices.forEach(function(sl, idx) {
      const pctStr = (100.0 * sl.count / total).toFixed(1) + "%";
      legendSvg += '<g class="donut-slice" data-sidx="' + idx + '">'
        + '<rect x="262" y="' + (legY - 14) + '" width="206" height="36" rx="4" fill="transparent"/>'
        + '<rect x="266" y="' + (legY - 9) + '" width="11" height="11" rx="2.5" fill="' + sl.color + '"/>'
        + '<text x="284" y="' + legY + '" fill="#e2e8f0" font-size="12" font-weight="600">' + esc(sl.label) + '</text>'
        + '<text x="462" y="' + legY + '" fill="#cbd5e1" font-size="11.5" font-family="Consolas, monospace" text-anchor="end">' + esc(fmtInt(sl.count)) + ' (' + esc(pctStr) + ')</text>'
        + '<text x="284" y="' + (legY + 15) + '" fill="#7c8fa6" font-size="10.5" font-family="Consolas, monospace">' + esc(fmtMoney(sl.pnl, true)) + '</text>'
        + '</g>';
      legY += 44;
    });

    hostEl.innerHTML =
      '<svg viewBox="0 0 ' + W + ' ' + H + '" style="width:100%;height:auto;display:block;">'
      + arcsSvg
      + labelsSvg
      + '<text x="' + cx + '" y="' + (cy - 4) + '" fill="#e2e8f0" font-size="18" font-weight="700" font-family="Consolas, monospace" text-anchor="middle">' + esc(centerPct) + '</text>'
      + '<text x="' + cx + '" y="' + (cy + 12) + '" fill="#7c8fa6" font-size="10" font-weight="600" text-anchor="middle">WIN RATE</text>'
      + '<text x="' + cx + '" y="' + (cy + 26) + '" fill="#94a3b8" font-size="10" font-family="Consolas, monospace" text-anchor="middle">' + esc(centerSub) + '</text>'
      + legendSvg
      + '</svg>'
      + '<div class="chart-tooltip"></div>';

    const svgEl = hostEl.querySelector("svg");
    const tipEl = hostEl.querySelector(".chart-tooltip");
    if (!svgEl || !tipEl) return;

    svgEl.addEventListener("mousemove", function(ev) {
      const target = ev.target && ev.target.closest ? ev.target.closest("[data-sidx]") : null;
      if (!target) { tipEl.style.display = "none"; return; }
      const sl = slices[Number(target.getAttribute("data-sidx"))];
      if (!sl) { tipEl.style.display = "none"; return; }
      const pct = (100.0 * sl.count / total).toFixed(2) + "%";
      tipEl.innerHTML =
        '<div style="font-weight:700;color:var(--text-primary);margin-bottom:3px;">' + esc(sl.label) + '</div>'
        + '<div class="num" style="font-size:11.5px;">Count: <strong>' + esc(fmtInt(sl.count)) + '</strong> / ' + esc(fmtInt(total)) + ' (' + esc(pct) + ')</div>'
        + '<div class="num" style="font-size:11.5px;">Total P&amp;L: <strong class="' + pnlClass(sl.pnl) + '">' + esc(fmtMoney(sl.pnl, true)) + '</strong></div>'
        + '<div class="num" style="font-size:11.5px;">Avg: ' + esc(fmtMoney(sl.avg, true)) + '</div>';
      positionChartTooltip(hostEl, tipEl, ev.clientX, ev.clientY);
    });
    svgEl.addEventListener("mouseleave", function() {
      tipEl.style.display = "none";
    });
  }

  function renderEquityCurveChart(hostEl, rawPoints, opts) {
    if (!hostEl) return;
    const cfg = opts || {};
    const mode = cfg.mode || "cumulative"; // 'cumulative' | 'drawdown'
    const granularity = cfg.granularity || "date"; // 'date' | 'trade'

    if (!rawPoints || !rawPoints.length) {
      hostEl.innerHTML = '<div style="padding:32px 12px;text-align:center;color:var(--text-muted);font-size:12.5px;">No closed trades in the selected filter range.</div>';
      return;
    }

    const plotPoints = [{ isBaseline: true, date: "Start", time: "", symbol: "", pnl: 0, cum_pnl: 0, drawdown: 0 }].concat(rawPoints);
    const W = cfg.width || 960;
    const H = cfg.height || 245;
    const padL = cfg.padL || 68;
    const padR = cfg.padR || 20;
    const padT = 16;
    const padB = 30;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    const ys = plotPoints.map(function(p) { return mode === "drawdown" ? Number(p.drawdown || 0) : Number(p.cum_pnl || 0); });
    const rawMinY = Math.min.apply(null, ys.concat([0]));
    const rawMaxY = Math.max.apply(null, ys.concat([0]));
    let tickInfo;
    if (Math.abs(rawMinY) < 1e-9 && Math.abs(rawMaxY) < 1e-9) {
      tickInfo = mode === "drawdown"
        ? { min: -10, max: 0, ticks: [-10, -5, 0] }
        : { min: -10, max: 10, ticks: [-10, -5, 0, 5, 10] };
    } else {
      tickInfo = computeNiceTicks(rawMinY, rawMaxY, 5, false);
    }
    const spanY = (tickInfo.max - tickInfo.min) || 1;
    const denomX = Math.max(1, plotPoints.length - 1);
    const useTradeIdxX = granularity === "trade" && Number(rawPoints[rawPoints.length - 1].idx || 0) > 0;
    const maxTradeIdx = useTradeIdxX ? Number(rawPoints[rawPoints.length - 1].idx) : denomX;
    function xAt(i) {
      if (useTradeIdxX) {
        const ptIdx = plotPoints[i].isBaseline ? 0 : Number(plotPoints[i].idx || i);
        return padL + (ptIdx / maxTradeIdx) * plotW;
      }
      return padL + (i / denomX) * plotW;
    }
    function yAt(v) { return padT + plotH - ((v - tickInfo.min) / spanY) * plotH; }

    const zeroY = Math.max(padT, Math.min(padT + plotH, yAt(0)));
    const coords = plotPoints.map(function(p, i) {
      return { x: xAt(i), y: yAt(ys[i]) };
    });
    const linePath = buildMonotoneSvgPath(coords);
    const areaPath = linePath
      + " L " + coords[coords.length - 1].x.toFixed(1) + "," + zeroY.toFixed(1)
      + " L " + coords[0].x.toFixed(1) + "," + zeroY.toFixed(1) + " Z";

    const uid = String(hostEl.id || "eq").replace(/[^A-Za-z0-9_-]/g, "_");
    const clipPosId = "eq_clip_pos_" + uid;
    const clipNegId = "eq_clip_neg_" + uid;
    const gradPosId = "eq_grad_pos_" + uid;
    const gradNegId = "eq_grad_neg_" + uid;

    let yGridSvg = "";
    tickInfo.ticks.forEach(function(yv) {
      const yy = yAt(yv);
      const isZero = Math.abs(yv) < 1e-9;
      yGridSvg += '<line x1="' + padL + '" y1="' + yy.toFixed(1) + '" x2="' + (W - padR) + '" y2="' + yy.toFixed(1) + '" stroke="' + (isZero ? "#38506e" : "#1a2738") + '" stroke-width="' + (isZero ? "1.2" : "1") + '"' + (isZero ? ' stroke-dasharray="4,4"' : '') + '/>'
        + '<text x="' + (padL - 8) + '" y="' + (yy + 3.5).toFixed(1) + '" fill="#7c8fa6" font-size="10.5" font-family="Consolas, monospace" text-anchor="end">' + esc(fmtAxisMoney(yv)) + '</text>';
    });

    // X-axis ticks (up to 6 evenly spaced labels, avoiding overlap)
    const maxXTicks = W < 560 ? 4 : 6;
    const xIndices = [];
    if (plotPoints.length <= maxXTicks) {
      for (let i = 1; i < plotPoints.length; i++) xIndices.push(i);
    } else {
      for (let t = 0; t < maxXTicks; t++) {
        const idx = Math.round(1 + (t / Math.max(1, maxXTicks - 1)) * (plotPoints.length - 2));
        if (xIndices.indexOf(idx) < 0) xIndices.push(idx);
      }
    }
    const multiDayTrade = granularity === "trade" && rawPoints.length > 1 && rawPoints[0].date !== rawPoints[rawPoints.length - 1].date;
    let xTicksSvg = "";
    xIndices.forEach(function(idx, ti) {
      const pt = plotPoints[idx];
      let lbl = "";
      if (granularity === "date") {
        lbl = String(pt.date || "");
      } else {
        const hhmm = String(pt.time || "").slice(0, 5);
        lbl = multiDayTrade ? (String(pt.date || "").slice(5) + " " + hhmm) : (hhmm || ("#" + pt.idx));
      }
      const anchor = (ti === xIndices.length - 1 && xAt(idx) > W - padR - 45) ? "end" : "middle";
      xTicksSvg += '<text x="' + xAt(idx).toFixed(1) + '" y="' + (H - 8) + '" fill="#7c8fa6" font-size="10.5" font-family="Consolas, monospace" text-anchor="' + anchor + '">' + esc(lbl) + '</text>';
    });

    const clipX = (padL - 3).toFixed(1);
    const clipW = (plotW + 6).toFixed(1);
    const defsSvg =
      '<defs>'
      + '<clipPath id="' + clipPosId + '"><rect x="' + clipX + '" y="' + (padT - 4) + '" width="' + clipW + '" height="' + Math.max(0, zeroY - padT + 4).toFixed(1) + '"/></clipPath>'
      + '<clipPath id="' + clipNegId + '"><rect x="' + clipX + '" y="' + zeroY.toFixed(1) + '" width="' + clipW + '" height="' + Math.max(0, padT + plotH - zeroY + 4).toFixed(1) + '"/></clipPath>'
      + '<linearGradient id="' + gradPosId + '" x1="0" y1="0" x2="0" y2="1">'
      + '<stop offset="0%" stop-color="#34d399" stop-opacity="0.24"/><stop offset="100%" stop-color="#34d399" stop-opacity="0.02"/>'
      + '</linearGradient>'
      + '<linearGradient id="' + gradNegId + '" x1="0" y1="0" x2="0" y2="1">'
      + '<stop offset="0%" stop-color="#f87171" stop-opacity="0.03"/><stop offset="100%" stop-color="#f87171" stop-opacity="0.26"/>'
      + '</linearGradient>'
      + '</defs>';

    let curveLayers = "";
    if (mode === "drawdown") {
      curveLayers = '<path d="' + areaPath + '" fill="url(#' + gradNegId + ')" clip-path="url(#' + clipNegId + ')"/>'
        + '<path d="' + linePath + '" fill="none" stroke="#f87171" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>';
    } else if (rawMinY >= 0) {
      curveLayers = '<path d="' + areaPath + '" fill="url(#' + gradPosId + ')"/>'
        + '<path d="' + linePath + '" fill="none" stroke="#34d399" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round"/>';
    } else if (rawMaxY <= 0) {
      curveLayers = '<path d="' + areaPath + '" fill="url(#' + gradNegId + ')"/>'
        + '<path d="' + linePath + '" fill="none" stroke="#f87171" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round"/>';
    } else {
      curveLayers = '<path d="' + areaPath + '" fill="url(#' + gradPosId + ')" clip-path="url(#' + clipPosId + ')"/>'
        + '<path d="' + areaPath + '" fill="url(#' + gradNegId + ')" clip-path="url(#' + clipNegId + ')"/>'
        + '<path d="' + linePath + '" fill="none" stroke="#34d399" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round" clip-path="url(#' + clipPosId + ')"/>'
        + '<path d="' + linePath + '" fill="none" stroke="#f87171" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round" clip-path="url(#' + clipNegId + ')"/>';
    }

    hostEl.innerHTML =
      '<svg viewBox="0 0 ' + W + ' ' + H + '" style="width:100%;height:auto;display:block;">'
      + defsSvg
      + yGridSvg
      + curveLayers
      + xTicksSvg
      + '<line class="eq-crosshair" x1="0" y1="' + padT + '" x2="0" y2="' + (padT + plotH) + '" stroke="#64748b" stroke-dasharray="3,3" stroke-width="1" style="display:none;pointer-events:none;"/>'
      + '<circle class="eq-hover-dot" cx="0" cy="0" r="4.5" fill="#38bdf8" stroke="#0b111b" stroke-width="1.5" style="display:none;pointer-events:none;"/>'
      + '<rect class="eq-overlay" x="' + padL + '" y="' + padT + '" width="' + plotW + '" height="' + plotH + '" fill="transparent" style="cursor:crosshair;"/>'
      + '</svg>'
      + '<div class="chart-tooltip"></div>';

    const svgEl = hostEl.querySelector("svg");
    const overlay = hostEl.querySelector(".eq-overlay");
    const crosshair = hostEl.querySelector(".eq-crosshair");
    const dot = hostEl.querySelector(".eq-hover-dot");
    const tipEl = hostEl.querySelector(".chart-tooltip");
    if (!svgEl || !overlay || !crosshair || !dot || !tipEl) return;

    overlay.addEventListener("mousemove", function(ev) {
      const rect = svgEl.getBoundingClientRect();
      if (!rect.width) return;
      const relX = ((ev.clientX - rect.left) / rect.width) * W;
      // Binary search nearest data point by X coordinate (exact for both uniform daily & decimated trade curves)
      let lo = 1;
      let hi = coords.length - 1;
      while (lo < hi) {
        const mid = (lo + hi) >> 1;
        if (coords[mid].x < relX) lo = mid + 1;
        else hi = mid;
      }
      let idx = lo;
      if (idx > 1 && Math.abs(coords[idx - 1].x - relX) <= Math.abs(coords[idx].x - relX)) {
        idx = idx - 1;
      }
      const pt = plotPoints[idx];
      const coord = coords[idx];
      if (!pt || !coord) return;

      const val = ys[idx];
      crosshair.setAttribute("x1", coord.x.toFixed(1));
      crosshair.setAttribute("x2", coord.x.toFixed(1));
      crosshair.style.display = "block";
      dot.setAttribute("cx", coord.x.toFixed(1));
      dot.setAttribute("cy", coord.y.toFixed(1));
      dot.setAttribute("fill", mode === "drawdown" ? "#f87171" : (val >= 0 ? "#34d399" : "#f87171"));
      dot.style.display = "block";

      let hdr = "";
      let detailLine = "";
      if (granularity === "date") {
        hdr = esc(String(pt.date || ""));
        detailLine = 'Day P&amp;L: <strong class="' + pnlClass(pt.pnl) + '">' + esc(fmtMoney(pt.pnl, true)) + '</strong>'
          + ' &nbsp;|&nbsp; ' + esc(fmtInt(pt.trades)) + ' tr (' + esc(fmtInt(pt.wins)) + 'W/' + esc(fmtInt(pt.losses)) + 'L)';
      } else {
        hdr = '#' + esc(fmtInt(pt.idx)) + ' · ' + esc(pt.symbol) + ' · ' + esc(pt.date) + ' ' + esc(String(pt.time || "").slice(0, 8));
        detailLine = 'Trade P&amp;L: <strong class="' + pnlClass(pt.pnl) + '">' + esc(fmtMoney(pt.pnl, true)) + '</strong>';
      }
      tipEl.innerHTML =
        '<div style="font-weight:700;color:var(--text-primary);margin-bottom:3px;">' + hdr + '</div>'
        + '<div class="num" style="font-size:11.5px;">' + detailLine + '</div>'
        + '<div class="num" style="font-size:11.5px;">Cumulative P&amp;L: <strong class="' + pnlClass(pt.cum_pnl) + '">' + esc(fmtMoney(pt.cum_pnl, true)) + '</strong></div>'
        + '<div class="num" style="font-size:11.5px;">Drawdown: <span class="' + (Number(pt.drawdown || 0) < 0 ? 'neg' : 'flat') + '">' + esc(fmtMoney(pt.drawdown, false)) + '</span></div>';
      positionChartTooltip(hostEl, tipEl, ev.clientX, ev.clientY);
    });
    overlay.addEventListener("mouseleave", function() {
      crosshair.style.display = "none";
      dot.style.display = "none";
      tipEl.style.display = "none";
    });
  }

  function resolveEffectiveEquityMode() {
    if (!state.statsCache) return "date";
    if (state.equityModeUserSet) return state.equityMode;
    const eq = state.statsCache.equity_curve || {};
    const daily = eq.daily || [];
    const byTrade = eq.by_trade || [];
    if (daily.length === 1 && byTrade.length > 1) return "trade";
    return "date";
  }

  function renderHeroEquityCurve() {
    if (!state.statsCache) return;
    const m = state.statsCache.metrics || {};
    const eq = state.statsCache.equity_curve || {};
    const effMode = resolveEffectiveEquityMode();

    const dateBtn = document.getElementById("eqModeDateBtn");
    const tradeBtn = document.getElementById("eqModeTradeBtn");
    if (dateBtn) dateBtn.classList.toggle("active", effMode === "date");
    if (tradeBtn) tradeBtn.classList.toggle("active", effMode === "trade");

    const pts = effMode === "trade" ? (eq.by_trade || []) : (eq.daily || []);
    const ddVal = effMode === "trade" ? Number(m.max_drawdown || 0) : Number(m.max_drawdown_daily || 0);
    const chipsEl = document.getElementById("heroEquityChips");
    if (chipsEl) {
      chipsEl.innerHTML =
        '<span class="hero-chip"><span class="k">Total</span><span class="v num ' + pnlClass(m.total_pnl) + '">' + esc(fmtMoney(m.total_pnl, true)) + '</span></span>'
        + '<span class="hero-chip"><span class="k">Max DD (in range)</span><span class="v num ' + (ddVal < 0 ? "neg" : "flat") + '">' + esc(fmtMoney(ddVal, false)) + '</span></span>'
        + '<span class="hero-chip"><span class="k">' + (effMode === "trade" ? "Closed Trades" : "Closed-Trade Days") + '</span><span class="v num">' + esc(fmtInt(effMode === "trade" ? (eq.by_trade_total || m.total_trades || 0) : (eq.daily || []).length)) + '</span></span>';
    }

    const host = document.getElementById("heroEquityChartHost");
    renderEquityCurveChart(host, pts, {
      mode: "cumulative",
      granularity: effMode,
      width: 960,
      height: 245,
      padL: 72
    });

    const footEl = document.getElementById("heroEquityFootnote");
    if (footEl) {
      const notes = [];
      const diff = Number(eq.lot_basis_diff || 0);
      if (Math.abs(diff) >= 0.01) {
        notes.push("Closed-trade basis: curve sums trades closing inside this range (Calendar lot-realized P&L is " + fmtMoney(diff, true) + " vs. this closed-trade total due to multi-day or still-open partial exits).");
      }
      if (effMode === "trade" && eq.by_trade_downsampled) {
        notes.push("Showing peak/trough/drawdown-preserving sample of " + fmtInt(pts.length) + " points from " + fmtInt(eq.by_trade_total) + " closed trades.");
      }
      if (notes.length) {
        footEl.textContent = notes.join(" ");
        footEl.style.display = "block";
      } else {
        footEl.style.display = "none";
      }
    }
  }

  function buildTopSymbolsChartRows(allTickers, maxTop) {
    if (!allTickers || !allTickers.length) return [];
    const ranked = allTickers.slice().sort(function(a, b) {
      if (b.trades !== a.trades) return b.trades - a.trades;
      return Math.abs(Number(b.pnl || 0)) - Math.abs(Number(a.pnl || 0));
    });
    if (ranked.length <= maxTop) return ranked;
    const top = ranked.slice(0, maxTop);
    const rest = ranked.slice(maxTop);
    let trades = 0, wins = 0, losses = 0, scratches = 0, pnl = 0, volume = 0;
    rest.forEach(function(r) {
      trades += Number(r.trades || 0);
      wins += Number(r.wins || 0);
      losses += Number(r.losses || 0);
      scratches += Number(r.scratches || 0);
      pnl += Number(r.pnl || 0);
      volume += Number(r.volume || 0);
    });
    const denom = wins + losses;
    top.push({
      label: "Other (" + rest.length + " symbols)",
      trades: trades,
      wins: wins,
      losses: losses,
      scratches: scratches,
      win_rate: denom > 0 ? Number((100.0 * wins / denom).toFixed(1)) : 0.0,
      profit_factor: null,
      profit_factor_infinite: false,
      pnl: Number(pnl.toFixed(2)),
      avg_pnl: trades > 0 ? Number((pnl / trades).toFixed(2)) : 0.0,
      volume: Number(volume.toFixed(2))
    });
    return top;
  }

  function getReportTableSpecs(tabKey) {
    if (tabKey === "days_times") {
      return [
        { key: "day_of_week", label: "Day of Week" },
        { key: "month_of_year", label: "Month of Year" },
        { key: "time_of_day", label: "Time of Day" },
        { key: "hold_duration", label: "Duration" }
      ];
    }
    if (tabKey === "price_volume") {
      return [
        { key: "price_tiers", label: "Price" },
        { key: "volume_tiers", label: "Volume Traded" },
        { key: "fill_price_span", label: "Fill Price Span" }
      ];
    }
    if (tabKey === "win_loss") {
      return [
        { key: "daily_log", label: "Daily P&L Log" }
      ];
    }
    return [
      { key: "ticker", label: "All Symbols" },
      { key: "side", label: "Side (Long / Short)" },
      { key: "asset_type", label: "Asset Type" }
    ];
  }

  function getActiveTodBreakdown(bds) {
    if (state.todTimeframe === "30m") return { rows: bds.time_of_day_30m || [], title: "30-MIN INTERVAL", fmt: formatHourAxisLabel };
    if (state.todTimeframe === "15m") return { rows: bds.time_of_day_15m || [], title: "15-MIN INTERVAL", fmt: function(l) { return l; } };
    if (state.todTimeframe === "custom") return { rows: bds.time_of_day_custom || [], title: "SESSION WINDOW", fmt: function(l) { return l; } };
    return { rows: bds.time_of_day_1h || [], title: "HOUR OF DAY", fmt: formatHourAxisLabel };
  }

  function renderBreakdownTable() {
    if (!state.statsCache) return;
    const bds = state.statsCache.breakdowns || {};
    const eq = state.statsCache.equity_curve || {};
    const specs = getReportTableSpecs(state.reportTab);
    if (!specs.some(function(s) { return s.key === state.tableDatasetKey; })) {
      state.tableDatasetKey = specs[0].key;
    }

    const pillsEl = document.getElementById("breakdownTablePills");
    if (pillsEl) {
      pillsEl.innerHTML = specs.map(function(sp) {
        return '<button type="button" class="subtab' + (sp.key === state.tableDatasetKey ? ' active' : '') + '" data-tkey="' + esc(sp.key) + '">' + esc(sp.label) + '</button>';
      }).join("");
      pillsEl.querySelectorAll(".subtab").forEach(function(btn) {
        btn.addEventListener("click", function() {
          state.tableDatasetKey = btn.getAttribute("data-tkey");
          renderBreakdownTable();
        });
      });
    }

    const headEl = document.getElementById("breakdownTableHead");
    const tbody = document.getElementById("breakdownTableBody");
    const titleEl = document.getElementById("breakdownTableTitle");
    if (!headEl || !tbody) return;

    if (state.tableDatasetKey === "daily_log") {
      if (titleEl) titleEl.textContent = "Daily Closed-Trade P&L Log";
      headEl.innerHTML = '<tr><th>Date (ET)</th><th class="r">Trades</th><th class="r">Wins</th><th class="r">Losses</th><th class="r">Day P&amp;L</th><th class="r">Cumulative P&amp;L</th><th class="r">Drawdown</th></tr>';
      const days = (eq.daily || []).slice().reverse();
      if (!days.length) {
        tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:18px;">No closed trades in this filter range.</td></tr>';
        return;
      }
      tbody.innerHTML = days.map(function(d) {
        return '<tr>'
          + '<td class="num" style="font-weight:600;color:var(--text-primary);">' + esc(d.date) + '</td>'
          + '<td class="r num">' + esc(fmtInt(d.trades)) + '</td>'
          + '<td class="r num pos">' + esc(fmtInt(d.wins)) + '</td>'
          + '<td class="r num neg">' + esc(fmtInt(d.losses)) + '</td>'
          + '<td class="r num ' + pnlClass(d.pnl) + '" style="font-weight:700;">' + esc(fmtMoney(d.pnl, true)) + '</td>'
          + '<td class="r num ' + pnlClass(d.cum_pnl) + '">' + esc(fmtMoney(d.cum_pnl, true)) + '</td>'
          + '<td class="r num ' + (Number(d.drawdown || 0) < 0 ? 'neg' : 'flat') + '">' + esc(fmtMoney(d.drawdown, false)) + '</td>'
          + '</tr>';
      }).join("");
      return;
    }

    const activeSpec = specs.find(function(s) { return s.key === state.tableDatasetKey; }) || specs[0];
    if (titleEl) titleEl.textContent = "Breakdown Table — " + activeSpec.label;
    headEl.innerHTML = '<tr><th>Bucket / Category</th><th class="r">Trades</th><th class="r">Wins</th><th class="r">Losses</th><th class="r">Win Rate</th><th class="r">Profit Factor</th><th class="r">Avg Trade</th><th class="r">Volume</th><th class="r">Total P&amp;L</th></tr>';

    let rows = [];
    if (state.tableDatasetKey === "time_of_day") {
      rows = getActiveTodBreakdown(bds).rows;
    } else {
      rows = bds[state.tableDatasetKey] || [];
    }
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="9" style="text-align:center;color:var(--text-muted);padding:18px;">No matching closed trades for this breakdown.</td></tr>';
      return;
    }
    tbody.innerHTML = rows.map(function(r) {
      const pfS = r.profit_factor_infinite ? "∞" : (r.profit_factor !== null && r.profit_factor !== undefined ? Number(r.profit_factor).toFixed(2) : "—");
      return '<tr>'
        + '<td style="font-weight:600;color:var(--text-primary);">' + esc(r.label) + '</td>'
        + '<td class="r num">' + esc(fmtInt(r.trades)) + '</td>'
        + '<td class="r num pos">' + esc(fmtInt(r.wins)) + '</td>'
        + '<td class="r num neg">' + esc(fmtInt(r.losses)) + '</td>'
        + '<td class="r num">' + (r.trades > 0 ? esc(Number(r.win_rate || 0).toFixed(1)) + '%' : '—') + '</td>'
        + '<td class="r num">' + esc(pfS) + '</td>'
        + '<td class="r num ' + pnlClass(r.avg_pnl) + '">' + (r.trades > 0 ? esc(fmtMoney(r.avg_pnl, true)) : '—') + '</td>'
        + '<td class="r num">' + esc(fmtShares(r.volume)) + '</td>'
        + '<td class="r num ' + pnlClass(r.pnl) + '" style="font-weight:700;">' + (r.trades > 0 ? esc(fmtMoney(r.pnl, true)) : '$0.00') + '</td>'
        + '</tr>';
    }).join("");
  }

  function renderActiveReportTab() {
    if (!state.statsCache) return;
    const m = state.statsCache.metrics || {};
    const bds = state.statsCache.breakdowns || {};
    const eq = state.statsCache.equity_curve || {};
    const host = document.getElementById("reportChartsHost");
    if (!host) return;

    document.querySelectorAll("#reportTabBar .report-tab").forEach(function(btn) {
      const isAct = btn.getAttribute("data-rtab") === state.reportTab;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-selected", isAct ? "true" : "false");
    });

    const optNote = Number(m.non_equity_trades || 0) > 0
      ? " · Includes options (premium & contracts)"
      : "";

    if (state.reportTab === "days_times") {
      const tod = getActiveTodBreakdown(bds);
      host.innerHTML =
        '<div class="report-grid-2">'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Trade Distribution by Day of Week</span><span class="report-chart-cap">Exit date (ET)</span></div><div class="chart-wrap" id="rcDowDist"></div></div>'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Performance by Day of Week</span><span class="report-chart-cap">Exit date (ET)</span></div><div class="chart-wrap" id="rcDowPerf"></div></div>'
        + '</div>'
        + '<div class="report-grid-2">'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Trade Distribution by Month of Year</span><span class="report-chart-cap">Exit date (ET)</span></div><div class="chart-wrap" id="rcMonthDist"></div></div>'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Performance by Month of Year</span><span class="report-chart-cap">Exit date (ET)</span></div><div class="chart-wrap" id="rcMonthPerf"></div></div>'
        + '</div>'
        + '<div class="timeframe-bar">'
        + '<span class="ctrl-label">Timeframe:</span>'
        + '<select id="todTimeframeSel" aria-label="Time of Day interval">'
        + '<option value="1h"' + (state.todTimeframe === "1h" ? ' selected' : '') + '>1 hour</option>'
        + '<option value="30m"' + (state.todTimeframe === "30m" ? ' selected' : '') + '>30 min</option>'
        + '<option value="15m"' + (state.todTimeframe === "15m" ? ' selected' : '') + '>15 min</option>'
        + '<option value="custom"' + (state.todTimeframe === "custom" ? ' selected' : '') + '>Session Buckets</option>'
        + '</select>'
        + '<span class="report-chart-cap">Entry time (ET)</span>'
        + '</div>'
        + '<div class="report-grid-2">'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title" data-tod-dist-title>Trade Distribution by ' + esc(tod.title) + '</span><span class="report-chart-cap">Entry time (ET)</span></div><div class="chart-wrap" id="rcTodDist"></div></div>'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title" data-tod-perf-title>Performance by ' + esc(tod.title) + '</span><span class="report-chart-cap">Entry time (ET)</span></div><div class="chart-wrap" id="rcTodPerf"></div></div>'
        + '</div>'
        + '<div class="report-grid-2">'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Trade Distribution by Intraday Duration</span><span class="report-chart-cap">Entry to final exit</span></div><div class="chart-wrap" id="rcHoldDist"></div></div>'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Performance by Intraday Duration</span><span class="report-chart-cap">Entry to final exit</span></div><div class="chart-wrap" id="rcHoldPerf"></div></div>'
        + '</div>';

      function renderTodPairOnly() {
        const curTod = getActiveTodBreakdown(bds);
        const distTitleEl = host.querySelector("[data-tod-dist-title]");
        const perfTitleEl = host.querySelector("[data-tod-perf-title]");
        if (distTitleEl) distTitleEl.textContent = "Trade Distribution by " + curTod.title;
        if (perfTitleEl) perfTitleEl.textContent = "Performance by " + curTod.title;
        const padL = state.todTimeframe === "custom" ? 136 : (state.todTimeframe === "15m" ? 90 : 58);
        renderHorizontalBarChart(host.querySelector("#rcTodDist"), curTod.rows, { mode: "count", padL: padL, labelFormatter: curTod.fmt, rowHeight: 21, barHeight: 12, maxLabelChars: 22 });
        renderHorizontalBarChart(host.querySelector("#rcTodPerf"), curTod.rows, { mode: "pnl", padL: padL, labelFormatter: curTod.fmt, rowHeight: 21, barHeight: 12, maxLabelChars: 22 });
      }

      const tfSel = host.querySelector("#todTimeframeSel");
      if (tfSel) {
        tfSel.addEventListener("change", function(ev) {
          state.todTimeframe = ev.target.value || "1h";
          renderTodPairOnly();
          renderBreakdownTable();
        });
      }

      const dowRows = bds.day_of_week || [];
      renderHorizontalBarChart(host.querySelector("#rcDowDist"), dowRows, { mode: "count", padL: 58, labelFormatter: shortDowLabel });
      renderHorizontalBarChart(host.querySelector("#rcDowPerf"), dowRows, { mode: "pnl", padL: 58, labelFormatter: shortDowLabel });

      const monRows = bds.month_of_year || [];
      renderHorizontalBarChart(host.querySelector("#rcMonthDist"), monRows, { mode: "count", padL: 52, rowHeight: 20, barHeight: 11 });
      renderHorizontalBarChart(host.querySelector("#rcMonthPerf"), monRows, { mode: "pnl", padL: 52, rowHeight: 20, barHeight: 11 });

      renderTodPairOnly();

      const holdRows = bds.hold_duration || [];
      renderHorizontalBarChart(host.querySelector("#rcHoldDist"), holdRows, { mode: "count", padL: 116, rowHeight: 22, barHeight: 12 });
      renderHorizontalBarChart(host.querySelector("#rcHoldPerf"), holdRows, { mode: "pnl", padL: 116, rowHeight: 22, barHeight: 12 });
    } else if (state.reportTab === "price_volume") {
      host.innerHTML =
        '<div class="report-grid-2">'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Trade Distribution by Price</span><span class="report-chart-cap">Avg entry price' + esc(optNote) + '</span></div><div class="chart-wrap" id="rcPriceDist"></div></div>'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Performance by Price</span><span class="report-chart-cap">Avg entry price' + esc(optNote) + '</span></div><div class="chart-wrap" id="rcPricePerf"></div></div>'
        + '</div>'
        + '<div class="report-grid-2">'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Distribution by Volume Traded</span><span class="report-chart-cap">Buy + sell shares/contracts</span></div><div class="chart-wrap" id="rcVolDist"></div></div>'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Performance by Volume Traded</span><span class="report-chart-cap">Buy + sell shares/contracts</span></div><div class="chart-wrap" id="rcVolPerf"></div></div>'
        + '</div>'
        + '<div class="report-grid-2">'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Trade Distribution by Fill Price Span</span><span class="report-chart-cap" title="Computed strictly from local execution fills (max fill minus min fill); does not use external market tick High-Low bars">Max fill − min fill</span></div><div class="chart-wrap" id="rcSpanDist"></div></div>'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Performance by Fill Price Span</span><span class="report-chart-cap" title="Computed strictly from local execution fills (max fill minus min fill); does not use external market tick High-Low bars">Max fill − min fill</span></div><div class="chart-wrap" id="rcSpanPerf"></div></div>'
        + '</div>';

      const priceRows = bds.price_tiers || [];
      renderHorizontalBarChart(host.querySelector("#rcPriceDist"), priceRows, { mode: "count", padL: 108, rowHeight: 22, barHeight: 12 });
      renderHorizontalBarChart(host.querySelector("#rcPricePerf"), priceRows, { mode: "pnl", padL: 108, rowHeight: 22, barHeight: 12 });

      const volRows = bds.volume_tiers || [];
      renderHorizontalBarChart(host.querySelector("#rcVolDist"), volRows, { mode: "count", padL: 108, rowHeight: 22, barHeight: 12 });
      renderHorizontalBarChart(host.querySelector("#rcVolPerf"), volRows, { mode: "pnl", padL: 108, rowHeight: 22, barHeight: 12 });

      const spanRows = bds.fill_price_span || [];
      renderHorizontalBarChart(host.querySelector("#rcSpanDist"), spanRows, { mode: "count", padL: 108, rowHeight: 24, barHeight: 13 });
      renderHorizontalBarChart(host.querySelector("#rcSpanPerf"), spanRows, { mode: "pnl", padL: 108, rowHeight: 24, barHeight: 13 });
    } else if (state.reportTab === "win_loss") {
      const effMode = resolveEffectiveEquityMode();
      const ddPts = effMode === "trade" ? (eq.by_trade || []) : (eq.daily || []);
      const ddModeCap = effMode === "trade" ? "By Trade (in range)" : "By Date (in range)";

      host.innerHTML =
        '<div class="report-grid-2">'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Win/Loss Ratio</span><span class="report-chart-cap">' + esc(fmtInt(m.total_trades)) + ' closed trades</span></div><div class="chart-wrap" id="rcWlDonut"></div></div>'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Win/Loss P&amp;L Comparison</span><span class="report-chart-cap">PF: ' + esc(m.profit_factor_infinite ? "∞" : (m.profit_factor !== null && m.profit_factor !== undefined ? Number(m.profit_factor).toFixed(2) : "—")) + '</span></div><div class="chart-wrap" id="rcWlPnl"></div></div>'
        + '</div>'
        + '<div class="report-grid-2">'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Trade Expectation</span><span class="report-chart-cap">Expected P&amp;L per closed trade</span></div><div class="chart-wrap" id="rcExpect"></div></div>'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Underwater Drawdown</span><span class="report-chart-cap">' + esc(ddModeCap) + '</span></div><div class="chart-wrap" id="rcDrawdown"></div></div>'
        + '</div>';

      renderDonutChart(host.querySelector("#rcWlDonut"), m);

      const wlCompRows = Number(m.total_trades || 0) > 0 ? [
        { label: "Gain", trades: m.winning_trades, wins: m.winning_trades, losses: 0, scratches: 0, pnl: Number(m.total_winning_pnl || 0), avg_pnl: Number(m.avg_winning_trade || 0) },
        { label: "Loss", trades: m.losing_trades, wins: 0, losses: m.losing_trades, scratches: 0, pnl: Number(m.total_losing_pnl || 0), avg_pnl: Number(m.avg_losing_trade || 0) }
      ] : [];
      renderHorizontalBarChart(host.querySelector("#rcWlPnl"), wlCompRows, {
        mode: "pnl",
        padL: 58,
        minHeight: 228,
        rowHeight: 80,
        barHeight: 46,
        requireNonEmpty: false,
        barColorFn: function(r) { return r.label === "Gain" ? "#22c55e" : "#ef4444"; },
        tooltipHtmlFn: function(r) {
          return '<div style="font-weight:700;color:var(--text-primary);margin-bottom:3px;">Total ' + esc(r.label) + 's</div>'
            + '<div class="num" style="font-size:11.5px;">Trades: <strong>' + esc(fmtInt(r.trades)) + '</strong></div>'
            + '<div class="num" style="font-size:11.5px;">Total P&amp;L: <strong class="' + pnlClass(r.pnl) + '">' + esc(fmtMoney(r.pnl, true)) + '</strong></div>'
            + '<div class="num" style="font-size:11.5px;">Avg Trade: ' + esc(fmtMoney(r.avg_pnl, true)) + '</div>';
        }
      });

      const expRows = Number(m.total_trades || 0) > 0 ? [
        { label: "Expectation", trades: m.total_trades, wins: m.winning_trades, losses: m.losing_trades, scratches: m.scratch_trades, pnl: Number(m.avg_trade_pnl || 0), avg_pnl: Number(m.avg_trade_pnl || 0) }
      ] : [];
      renderHorizontalBarChart(host.querySelector("#rcExpect"), expRows, {
        mode: "pnl",
        padL: 84,
        minHeight: 228,
        rowHeight: 110,
        barHeight: 74,
        requireNonEmpty: false,
        barColorFn: function(_, v) { return v >= 0 ? "#22c55e" : "#ef4444"; },
        tooltipHtmlFn: function(r) {
          const payoffStr = m.payoff_ratio !== null && m.payoff_ratio !== undefined ? Number(m.payoff_ratio).toFixed(2) + "x" : "—";
          return '<div style="font-weight:700;color:var(--text-primary);margin-bottom:3px;">Trade Expectation</div>'
            + '<div class="num" style="font-size:11.5px;">Expected / Trade: <strong class="' + pnlClass(r.pnl) + '">' + esc(fmtMoney(r.pnl, true)) + '</strong></div>'
            + '<div class="num" style="font-size:11.5px;">Win Rate: ' + esc(Number(m.winning_pct || 0).toFixed(1)) + '% &nbsp;|&nbsp; Payoff: ' + esc(payoffStr) + '</div>'
            + '<div class="num" style="font-size:11.5px;">Based on ' + esc(fmtInt(r.trades)) + ' closed trades</div>';
        }
      });

      renderEquityCurveChart(host.querySelector("#rcDrawdown"), ddPts, {
        mode: "drawdown",
        granularity: effMode,
        width: 480,
        height: 228,
        padL: 64
      });
    } else {
      const symRows = buildTopSymbolsChartRows(bds.ticker || [], 15);
      host.innerHTML =
        '<div class="report-grid-2">'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Trade Distribution by Symbol</span><span class="report-chart-cap">Top 15 by trade count</span></div><div class="chart-wrap" id="rcSymDist"></div></div>'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Performance by Symbol</span><span class="report-chart-cap">Same row order</span></div><div class="chart-wrap" id="rcSymPerf"></div></div>'
        + '</div>'
        + '<div class="report-grid-2">'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Trade Distribution by Side</span><span class="report-chart-cap">Long vs. Short</span></div><div class="chart-wrap" id="rcSideDist"></div></div>'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Performance by Side</span><span class="report-chart-cap">Long vs. Short</span></div><div class="chart-wrap" id="rcSidePerf"></div></div>'
        + '</div>'
        + '<div class="report-grid-2">'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Trade Distribution by Asset Type</span><span class="report-chart-cap">Equity vs. Option</span></div><div class="chart-wrap" id="rcAssetDist"></div></div>'
        + '<div class="report-chart-card"><div class="report-chart-hdr"><span class="report-chart-title">Performance by Asset Type</span><span class="report-chart-cap">Equity vs. Option</span></div><div class="chart-wrap" id="rcAssetPerf"></div></div>'
        + '</div>';

      renderHorizontalBarChart(host.querySelector("#rcSymDist"), symRows, { mode: "count", padL: 118, rowHeight: 22, barHeight: 12, maxLabelChars: 16 });
      renderHorizontalBarChart(host.querySelector("#rcSymPerf"), symRows, { mode: "pnl", padL: 118, rowHeight: 22, barHeight: 12, maxLabelChars: 16 });

      const sideRows = bds.side || [];
      renderHorizontalBarChart(host.querySelector("#rcSideDist"), sideRows, { mode: "count", padL: 72, rowHeight: 36, barHeight: 18 });
      renderHorizontalBarChart(host.querySelector("#rcSidePerf"), sideRows, { mode: "pnl", padL: 72, rowHeight: 36, barHeight: 18 });

      const assetRows = bds.asset_type || [];
      renderHorizontalBarChart(host.querySelector("#rcAssetDist"), assetRows, { mode: "count", padL: 72, rowHeight: 36, barHeight: 18 });
      renderHorizontalBarChart(host.querySelector("#rcAssetPerf"), assetRows, { mode: "pnl", padL: 72, rowHeight: 36, barHeight: 18 });
    }

    renderBreakdownTable();
  }

  async function loadDetailedStats(actionSeq) {
    const seq = (actionSeq !== undefined && actionSeq !== null) ? actionSeq : state.navActionSeq;
    const q = buildFilterQuery();
    const data = await apiCall("/api/stats?" + q, "GET");
    if (seq !== state.navActionSeq) return false;
    state.statsCache = data;

    const scopeEl = document.getElementById("statsScopeBadge");
    if (scopeEl) scopeEl.textContent = formatActiveScopeLabel();

    const m = data.metrics;
    const pfVal = m.profit_factor_infinite ? "∞" : (m.profit_factor !== null ? m.profit_factor.toFixed(2) : "—");
    const payoffVal = m.payoff_ratio !== null && m.payoff_ratio !== undefined ? m.payoff_ratio.toFixed(2) + "x" : "—";
    let feeSubStr = "Comm " + fmtMoney(m.total_commissions, false) + " + Reg " + fmtMoney(m.total_fees, false);
    if (m.unavailable_fee_trades > 0) {
      feeSubStr += " · " + m.unavailable_fee_trades + " Webull N/A";
    }
    const items = [
      { k: "Total Gain / Loss", v: fmtMoney(m.total_pnl, true), cls: pnlClass(m.total_pnl), sub: "Gross " + fmtMoney(m.gross_pnl, true) },
      { k: "Avg Daily Gain / Loss", v: fmtMoney(m.avg_daily_pnl, true), cls: pnlClass(m.avg_daily_pnl), sub: m.trading_days + " days (" + m.winning_days + "W / " + m.losing_days + "L)" },
      { k: "Avg Daily Volume", v: fmtShares(m.avg_daily_volume), cls: "", sub: "Shares / contracts per day" },
      { k: "Avg Per-Share Gain / Loss", v: "$" + Number(m.avg_per_share_pnl || 0).toFixed(4), cls: pnlClass(m.avg_per_share_pnl), sub: "Per round-trip share/contract" },
      { k: "Avg Trade / Expectation", v: fmtMoney(m.avg_trade_pnl, true), cls: pnlClass(m.avg_trade_pnl), sub: fmtInt(m.total_trades) + " closed trades" },
      { k: "Avg Winning Trade", v: fmtMoney(m.avg_winning_trade, true), cls: "pos", sub: fmtInt(m.winning_trades) + " winners" },
      { k: "Avg Losing Trade", v: fmtMoney(m.avg_losing_trade, false), cls: "neg", sub: fmtInt(m.losing_trades) + " losers" },
      { k: "Largest Gain", v: fmtMoney(m.largest_gain, true), cls: "pos", sub: "Best closed round-trip" },
      { k: "Largest Loss", v: fmtMoney(m.largest_loss, false), cls: "neg", sub: "Worst closed round-trip" },
      { k: "Total Trades", v: fmtInt(m.total_trades), cls: "", sub: "Closed flat-to-flat" },
      { k: "Winning Trades", v: fmtInt(m.winning_trades) + " (" + m.winning_pct.toFixed(1) + "%)", cls: "pos", sub: m.scratch_trades > 0 ? (m.winning_pct_ex_scratch.toFixed(1) + "% ex-scratch") : "Win rate" },
      { k: "Losing Trades", v: fmtInt(m.losing_trades) + " (" + m.losing_pct.toFixed(1) + "%)", cls: "neg", sub: "Loss rate" },
      { k: "Scratch Trades", v: fmtInt(m.scratch_trades) + " (" + m.scratch_pct.toFixed(1) + "%)", cls: "", sub: "Within tolerance" },
      { k: "Profit Factor", v: pfVal, cls: "", sub: "Gross wins / gross losses" },
      { k: "Payoff Ratio (R:R)", v: payoffVal, cls: "", sub: "Avg win / |avg loss|" },
      { k: "Max Drawdown (in range)", v: fmtMoney(m.max_drawdown, false), cls: Number(m.max_drawdown || 0) < 0 ? "neg" : "flat", sub: "Daily DD: " + fmtMoney(m.max_drawdown_daily, false) },
      { k: "Hold Time (Win / Loss / Scratch)", v: fmtHold(m.avg_hold_win_seconds) + " / " + fmtHold(m.avg_hold_loss_seconds), cls: "", sub: "Scratch: " + fmtHold(m.avg_hold_scratch_seconds) },
      { k: "Max Consecutive Wins / Losses", v: m.max_consecutive_wins + "W / " + m.max_consecutive_losses + "L", cls: "", sub: "Chronological streaks" },
      { k: "Trade P&L Std Dev", v: m.trade_pnl_std_dev !== null ? fmtMoney(m.trade_pnl_std_dev, false) : "—", cls: "", sub: "Sample σ (N-1)" },
      { k: "System Quality Number (SQN)", v: m.sqn !== null ? m.sqn.toFixed(2) : "—", cls: pnlClass(m.sqn), sub: "√N × Mean / StdDev" },
      { k: "Kelly %", v: m.kelly_pct !== null ? m.kelly_pct.toFixed(2) + "%" : "—", cls: pnlClass(m.kelly_pct), sub: "W - (1 - W) / R" },
      { k: "K-Ratio", v: m.k_ratio !== null ? m.k_ratio.toFixed(3) : "—", cls: pnlClass(m.k_ratio), sub: "Equity curve consistency" },
      { k: "Prob. of Random Chance", v: m.prob_random_chance_pct !== null ? m.prob_random_chance_pct.toFixed(2) + "%" : "—", cls: "", sub: "One-tailed Student-t" },
      { k: "Total Commissions & Fees", v: (m.total_trades > 0 && m.unavailable_fee_trades === m.total_trades) ? "N/A" : fmtMoney(m.total_commissions_and_fees, false), cls: "", sub: feeSubStr },
      { k: "Avg Position MAE / MFE", v: (m.avg_mae !== null ? fmtMoney(m.avg_mae, false) : "—") + " / " + (m.avg_mfe !== null ? fmtMoney(m.avg_mfe, true) : "—"), cls: "", sub: "Excursion tracking ready" }
    ];

    document.getElementById("statsMetricsGrid").innerHTML = items.map(function(it) {
      return '<div class="stat-card"><div class="k">' + esc(it.k) + '</div>'
           + '<div class="v num ' + esc(it.cls) + '" style="font-size:16.5px;">' + esc(it.v) + '</div>'
           + '<div class="sub num">' + esc(it.sub) + '</div></div>';
    }).join("");

    renderHeroEquityCurve();
    renderActiveReportTab();
    if (state.aiReview.enabled) {
      await loadAiReviewsForScope("range");
      if (seq !== state.navActionSeq) return false;
    }
    return true;
  }

  /* ---------------- BACKGROUND JOB POLLING & BOOTSTRAP ---------------- */
  async function waitForJob(initialJob) {
    let job = initialJob;
    while (job && job.running && !state.serverStopped) {
      await new Promise(function(r) { setTimeout(r, 320); });
      if (state.serverStopped) break;
      const st = await apiCall("/api/job-status", "GET");
      job = st.job;
    }
    return job;
  }

  function applyBrokerSyncToolbarVisibility(bootOrSnap) {
    const isConfigured = Boolean(bootOrSnap && bootOrSnap.broker_sync_configured);
    state.brokerSyncConfigured = isConfigured;
    state.enforcerDetected = Boolean(bootOrSnap && bootOrSnap.enforcer_detected);
    state.useEnforcerCredentials = Boolean(bootOrSnap && bootOrSnap.use_enforcer_credentials);

    const syncGrp = document.getElementById("syncControlsGroup");
    const autoWrap = document.getElementById("autoSyncLabelWrap");
    if (syncGrp) syncGrp.style.display = isConfigured ? "flex" : "none";
    if (autoWrap) autoWrap.style.display = isConfigured ? "flex" : "none";

    const scSt = bootOrSnap && (bootOrSnap.schwab && bootOrSnap.schwab.status ? bootOrSnap.schwab.status : bootOrSnap.schwab);
    const wbSt = bootOrSnap && (bootOrSnap.webull && bootOrSnap.webull.status ? bootOrSnap.webull.status : bootOrSnap.webull);
    const scNeedsAttn = Boolean(
      isConfigured &&
      scSt &&
      (scSt.status === "reauth_required" || scSt.status === "awaiting_oauth" || scSt.status === "oauth_client_error")
    );
    const wbNeedsAttn = Boolean(isConfigured && wbSt && wbSt.status === "auth_failed");
    state.brokerAlertTab = scNeedsAttn ? "schwab" : (wbNeedsAttn ? "webull" : "");
    const needsAttn = Boolean(scNeedsAttn || wbNeedsAttn);
    const dot = document.getElementById("settingsAlertDot");
    if (dot) dot.classList.toggle("visible", needsAttn);
  }

  async function reloadBootstrapMeta(jumpToLatest) {
    const acctParam = (state.accountFilter && state.accountFilter !== "ALL")
      ? ("?account=" + encodeURIComponent(state.accountFilter))
      : "";
    const boot = await apiCall("/api/bootstrap" + acctParam, "GET");
    state.todayEt = boot.today_et;
    state.latestTradeDate = boot.latest_trade_date;
    state.activeDates = boot.active_dates || [];
    state.hasTrades = Boolean(boot.has_trades);
    state.defaultTosFolder = boot.default_tos_folder || "";
    const emptyCard = document.getElementById("emptyCsvOnboardingCard");
    if (emptyCard) {
      emptyCard.style.display = state.hasTrades ? "none" : "block";
    }
    applyBrokerSyncToolbarVisibility(boot);
    if (boot.ai_review) {
      applyAiReviewConfigToState(boot.ai_review);
    }
    syncAiReviewVisibility();

    const wbCfg = boot.webull_config || {};
    state.webullAccounts = wbCfg.accounts || [];
    state.defaultWebullAccount = wbCfg.default_csv_account || "WEBULL_DEFAULT";
    state.accountsCatalog = boot.accounts || [];
    state.disabledSyncAccounts = boot.disabled_sync_accounts || [];
    state.ignoreSwingTrades = Boolean(boot.ignore_swing_trades);
    state.ignoredTickers = boot.ignored_tickers || [];

    // Populate Account dropdown cleanly while preserving active selection
    const acctSel = document.getElementById("fAccount");
    const prevAcct = state.accountFilter;
    const cat = state.accountsCatalog;
    acctSel.innerHTML = '<option value="ALL">All Accounts</option>' + cat.map(function(a) {
      return '<option value="' + esc(a.account) + '">' + esc(a.label) + '</option>';
    }).join("");
    const validAcctValues = ["ALL"].concat(cat.map(function(a) { return a.account; }));
    if (validAcctValues.indexOf(prevAcct) >= 0) {
      acctSel.value = prevAcct;
    } else {
      state.accountFilter = "ALL";
      acctSel.value = "ALL";
      safeStorageRemove(SELECTED_ACCOUNT_STORAGE_KEY);
      if (prevAcct && prevAcct !== "ALL") {
        // Re-fetch unscoped active_dates / latest_trade_date now that evicted account filter reset to ALL
        const bootAll = await apiCall("/api/bootstrap", "GET");
        state.latestTradeDate = bootAll.latest_trade_date;
        state.activeDates = bootAll.active_dates || [];
      }
    }
    renderTopbarSyncAccountsPopover();

    // Populate Webull account options ONLY (visibility is driven strictly by `updateWbSelectorVisibility()`)
    const wbSel = document.getElementById("impWebullAccountSel");
    if (state.webullAccounts.length > 1) {
      const prevWbChoice = wbSel.value || "";
      wbSel.innerHTML = '<option value="">— Select Webull Account —</option>' + state.webullAccounts.map(function(wa) {
        return '<option value="' + esc(wa.account) + '">' + esc(wa.label) + '</option>';
      }).join("");
      const validWb = state.webullAccounts.map(function(wa) { return wa.account; });
      wbSel.value = validWb.indexOf(prevWbChoice) >= 0 ? prevWbChoice : "";
    } else {
      wbSel.innerHTML = "";
    }
    updateWbSelectorVisibility();

    const yrSel = document.getElementById("fYear");
    const prevYr = state.yearFilter;
    yrSel.innerHTML = '<option value="ALL">All Years</option>' + (boot.available_years || []).map(function(y) {
      return '<option value="' + esc(y) + '">' + esc(y) + '</option>';
    }).join("");
    yrSel.value = (boot.available_years || []).indexOf(prevYr) >= 0 ? prevYr : "ALL";

    if (jumpToLatest) {
      const anchor = boot.latest_trade_date || boot.today_et;
      if (anchor) {
        state.calYear = Number(anchor.slice(0, 4));
        state.calMonth = Number(anchor.slice(5, 7));
      }
    }
    return boot;
  }

  function formatImportSummaryMessage(r) {
    const parts = [];
    parts.push("CSV Import Complete: " + r.files_scanned + " file(s) processed");
    if (r.files_unchanged_skipped) parts[0] += " (" + r.files_unchanged_skipped + " unchanged skipped)";
    parts.push(r.new_fills + " new fills");
    if (r.upgraded_fills) parts.push(r.upgraded_fills + " fee-upgraded");
    if (r.price_upgraded_fills) parts.push(r.price_upgraded_fills + " price-upgraded");
    parts.push(r.skipped_fills + " duplicates skipped");
    if (r.superseded_days && r.superseded_days.length) {
      parts.push(r.superseded_days.length + " partial day(s) upgraded");
    }
    if (r.pending_partials_count) {
      parts.push(r.pending_partials_count + " active partial order(s) deferred until terminal");
    }
    if (r.quarantined_added) {
      parts.push(r.quarantined_added + " unsupported/combo rows quarantined");
    }
    if (r.warnings_count) {
      parts.push("[" + r.warnings_count + " warning(s)]");
    }
    return parts.join(", ") + ".";
  }

  /* ---------------- EVENT WIRING ---------------- */
  document.getElementById("tabCalendarBtn").addEventListener("click", function() {
    runUiAction(async function(seq) {
      const depY = sanitizeScrollY(window.scrollY);
      const wasView = state.activeView;
      if (state.activeView === "day") {
        const flushed = await flushDayNote();
        if (!flushed) throw makeNoteFlushAbortError();
      }
      const ok = await loadCalendar(seq);
      if (ok && seq === state.navActionSeq) {
        switchView("calendar");
        commitNavHistory(wasView === "calendar" ? "replace" : "push", {
          view: "calendar",
          calYear: state.calYear,
          calMonth: state.calMonth,
          departingScrollY: depY
        });
        if (wasView !== "calendar") applyPostNavScroll(0);
      }
    });
  });
  document.getElementById("tabStatsBtn").addEventListener("click", function() {
    runUiAction(async function(seq) {
      const depY = sanitizeScrollY(window.scrollY);
      const wasView = state.activeView;
      if (state.activeView === "day") {
        const flushed = await flushDayNote();
        if (!flushed) throw makeNoteFlushAbortError();
      }
      const ok = await loadDetailedStats(seq);
      if (ok && seq === state.navActionSeq) {
        switchView("stats");
        commitNavHistory(wasView === "stats" ? "replace" : "push", {
          view: "stats",
          departingScrollY: depY
        });
        if (wasView !== "stats") applyPostNavScroll(0);
      }
    });
  });
  document.getElementById("backToCalBtn").addEventListener("click", function() {
    if (state.serverStopped || state.shuttingDown || state.quitBusy || state.updatingToVersion) return;
    const live = getLiveHistoryEntry();
    if (
      live &&
      live.sid === state.navSid &&
      live.view === "day" &&
      live.fromCal === true &&
      live.idx > 0 &&
      window.history &&
      window.history.length > 1
    ) {
      if (state.pendingHistoryBackIdx === live.idx) return;
      state.pendingHistoryBackIdx = live.idx;
      if (state.pendingHistoryBackTimer) clearTimeout(state.pendingHistoryBackTimer);
      state.pendingHistoryBackTimer = setTimeout(function() {
        state.pendingHistoryBackIdx = null;
        state.pendingHistoryBackTimer = null;
      }, 600);
      try {
        window.history.back();
        return;
      } catch (_) {
        state.pendingHistoryBackIdx = null;
        if (state.pendingHistoryBackTimer) {
          clearTimeout(state.pendingHistoryBackTimer);
          state.pendingHistoryBackTimer = null;
        }
      }
    }
    runUiAction(async function(seq) {
      const depY = sanitizeScrollY(window.scrollY);
      const flushed = await flushDayNote();
      if (!flushed) throw makeNoteFlushAbortError();
      const ok = await loadCalendar(seq);
      if (ok && seq === state.navActionSeq) {
        switchView("calendar");
        commitNavHistory("push", {
          view: "calendar",
          calYear: state.calYear,
          calMonth: state.calMonth,
          departingScrollY: depY
        });
        applyPostNavScroll(0);
      }
    });
  });

  document.getElementById("calPrevBtn").addEventListener("click", function() {
    runUiAction(async function(seq) {
      state.calMonth -= 1;
      if (state.calMonth < 1) { state.calMonth = 12; state.calYear -= 1; }
      const ok = await loadCalendar(seq);
      if (ok && seq === state.navActionSeq) syncCalendarHashIfActive();
    });
  });
  document.getElementById("calNextBtn").addEventListener("click", function() {
    runUiAction(async function(seq) {
      state.calMonth += 1;
      if (state.calMonth > 12) { state.calMonth = 1; state.calYear += 1; }
      const ok = await loadCalendar(seq);
      if (ok && seq === state.navActionSeq) syncCalendarHashIfActive();
    });
  });
  document.getElementById("calTodayBtn").addEventListener("click", function() {
    runUiAction(async function(seq) {
      const anchor = state.latestTradeDate || state.todayEt;
      if (anchor) {
        state.calYear = Number(anchor.slice(0, 4));
        state.calMonth = Number(anchor.slice(5, 7));
      }
      const ok = await loadCalendar(seq);
      if (ok && seq === state.navActionSeq) syncCalendarHashIfActive();
    });
  });

  document.getElementById("calModeWorkweekBtn").addEventListener("click", function() {
    runUiAction(async function(seq) {
      state.calWeekMode = "workweek";
      safeStorageSet("pj_cal_week_mode", "workweek");
      await loadCalendar(seq);
    });
  });
  document.getElementById("calModeFullBtn").addEventListener("click", function() {
    runUiAction(async function(seq) {
      state.calWeekMode = "full";
      safeStorageSet("pj_cal_week_mode", "full");
      await loadCalendar(seq);
    });
  });
  document.getElementById("calWeekendNoticeBtn").addEventListener("click", function() {
    runUiAction(async function(seq) {
      state.calWeekMode = "full";
      safeStorageSet("pj_cal_week_mode", "full");
      await loadCalendar(seq);
    });
  });

  document.getElementById("prevActiveDayBtn").addEventListener("click", function() {
    runUiAction(async function(seq) {
      const idx = state.activeDates.indexOf(state.selectedDate);
      if (idx > 0) {
        const loaded = await openDayView(state.activeDates[idx - 1], seq);
        if (loaded && seq === state.navActionSeq) {
          commitNavHistory("replace", { view: "day", date: state.selectedDate, scrollY: 0 });
          applyPostNavScroll(0);
        }
      }
    });
  });
  document.getElementById("nextActiveDayBtn").addEventListener("click", function() {
    runUiAction(async function(seq) {
      const idx = state.activeDates.indexOf(state.selectedDate);
      if (idx >= 0 && idx < state.activeDates.length - 1) {
        const loaded = await openDayView(state.activeDates[idx + 1], seq);
        if (loaded && seq === state.navActionSeq) {
          commitNavHistory("replace", { view: "day", date: state.selectedDate, scrollY: 0 });
          applyPostNavScroll(0);
        }
      }
    });
  });

  // One-time delegated listeners for Session Review Tickers Traded inline expansion & Fills jump
  document.getElementById("dayTickersExpandAllBtn").addEventListener("click", function() {
    const items = state.currentDayExpandableSymbols || [];
    if (items.length < 2) return;
    const openSet = getBoundedDateSet(state.expandedDayTickersByDate, state.selectedDate, false);
    const allOpen = items.every(function(it) { return openSet.has(it.symbol); });
    const nextOpen = !allOpen;
    items.forEach(function(it) {
      setTickerTradesOpen(it.idx, it.symbol, nextOpen, it.count);
    });
  });

  document.getElementById("dayTickersBody").addEventListener("click", function(ev) {
    const jumpBtn = ev.target.closest(".tk-jump-btn");
    if (jumpBtn) {
      ev.stopPropagation();
      const tid = jumpBtn.getAttribute("data-tid");
      jumpToDayTradeFills(tid);
      return;
    }
    if (ev.target.closest("tr.ticker-trades-row")) return;
    const tkRow = ev.target.closest("tr.ticker-row.expandable");
    if (!tkRow) return;
    const idx = Number(tkRow.getAttribute("data-tk-idx"));
    const sym = tkRow.getAttribute("data-sym") || "";
    const drawerEl = document.getElementById("day-tk-trades-" + idx);
    if (!drawerEl) return;
    const meta = (state.currentDayExpandableSymbols || []).find(function(x) { return x.idx === idx; });
    setTickerTradesOpen(idx, sym, !drawerEl.classList.contains("open"), meta ? meta.count : 0);
  });

  // Account filter (persisted in localStorage so refreshing keeps active account selected)
  document.getElementById("fAccount").addEventListener("change", function(ev) {
    runUiAction(async function(seq) {
      if (state.activeView === "day") {
        const flushed = await flushDayNote();
        if (!flushed) throw makeNoteFlushAbortError();
      }
      state.accountFilter = ev.target.value || "ALL";
      if (state.accountFilter === "ALL") {
        safeStorageRemove(SELECTED_ACCOUNT_STORAGE_KEY);
      } else {
        safeStorageSet(SELECTED_ACCOUNT_STORAGE_KEY, state.accountFilter);
      }
      await reloadBootstrapMeta(false);
      await refreshCurrentView(seq);
    });
  });

  function renderTopbarSyncAccountsPopover() {
    const wrap = document.getElementById("syncAccountsMenuWrap");
    const btn = document.getElementById("syncAccountsMenuBtn");
    const listEl = document.getElementById("syncAccountsCheckList");
    if (!wrap || !btn || !listEl) return;
    const syncables = (state.accountsCatalog || []).filter(function(a) { return Boolean(a && a.sync_capable); });
    const showMenu = Boolean(state.brokerSyncConfigured) && syncables.length > 0;
    wrap.classList.toggle("visible", showMenu);
    if (!showMenu) {
      const pop = document.getElementById("syncAccountsPopover");
      if (pop) pop.classList.remove("open");
      btn.setAttribute("aria-expanded", "false");
      return;
    }
    const enabledCnt = syncables.filter(function(a) { return a.sync_enabled !== false; }).length;
    btn.textContent = "Sync " + enabledCnt + "/" + syncables.length + " \u25BE";
    btn.classList.toggle("partial", enabledCnt < syncables.length);

    listEl.textContent = "";
    syncables.forEach(function(a) {
      const lbl = document.createElement("label");
      lbl.className = "sync-acct-item";
      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.style.margin = "0";
      chk.style.cursor = "pointer";
      chk.checked = a.sync_enabled !== false;
      chk.addEventListener("change", function() {
        toggleAccountSyncEnabled(a.account, chk.checked, chk);
      });
      const txt = document.createElement("span");
      txt.textContent = String(a.label || a.account);
      lbl.appendChild(chk);
      lbl.appendChild(txt);
      listEl.appendChild(lbl);
    });
  }

  async function toggleAccountSyncEnabled(accountKey, enabledBool, checkboxEl) {
    if (checkboxEl) checkboxEl.disabled = true;
    try {
      const res = await apiCall("/api/settings/preferences", "POST", {
        toggle_sync_account: { account: accountKey, sync_enabled: Boolean(enabledBool) }
      });
      if (res && Array.isArray(res.accounts)) {
        state.accountsCatalog = res.accounts;
      }
      if (res && res.preferences && Array.isArray(res.preferences.disabled_sync_accounts)) {
        state.disabledSyncAccounts = res.preferences.disabled_sync_accounts;
      }
      renderTopbarSyncAccountsPopover();
      if (state.settingsSnap) {
        const disSet = state.disabledSyncAccounts || [];
        ["schwab", "webull"].forEach(function(bk) {
          if (state.settingsSnap[bk] && Array.isArray(state.settingsSnap[bk].accounts)) {
            state.settingsSnap[bk].accounts.forEach(function(a) {
              a.sync_enabled = disSet.indexOf(a.account) < 0;
            });
          }
        });
        renderAccountChipNodes(document.getElementById("scAccountsList"), (state.settingsSnap.schwab || {}).accounts || []);
        renderAccountChipNodes(document.getElementById("wbAccountsList"), (state.settingsSnap.webull || {}).accounts || []);
      }
    } catch (e) {
      if (checkboxEl) checkboxEl.checked = !enabledBool;
      if (!e || !e.isOffline) showStatus("Could not update account sync toggle: " + e.message, "err");
    } finally {
      if (checkboxEl) checkboxEl.disabled = false;
    }
  }

  document.getElementById("syncAccountsMenuBtn").addEventListener("click", function(ev) {
    ev.stopPropagation();
    const pop = document.getElementById("syncAccountsPopover");
    const btn = document.getElementById("syncAccountsMenuBtn");
    if (!pop || !btn) return;
    const isOpen = pop.classList.toggle("open");
    btn.setAttribute("aria-expanded", isOpen ? "true" : "false");
  });

  document.addEventListener("click", function(ev) {
    const wrap = document.getElementById("syncAccountsMenuWrap");
    const pop = document.getElementById("syncAccountsPopover");
    const btn = document.getElementById("syncAccountsMenuBtn");
    if (pop && pop.classList.contains("open") && wrap && !wrap.contains(ev.target)) {
      pop.classList.remove("open");
      if (btn) btn.setAttribute("aria-expanded", "false");
    }
  });

  // Ticker filter
  document.getElementById("fSymbol").addEventListener("input", function(ev) {
    clearTimeout(symTimer);
    symTimer = setTimeout(function() {
      runUiAction(async function(seq) {
        state.symbol = ev.target.value.trim().toUpperCase();
        await refreshCurrentView(seq);
      });
    }, 220);
  });
  document.getElementById("clearSymbolBtn").addEventListener("click", function() {
    runUiAction(async function(seq) {
      document.getElementById("fSymbol").value = "";
      state.symbol = "";
      await refreshCurrentView(seq);
    });
  });

  // Year filter
  document.getElementById("fYear").addEventListener("change", function(ev) {
    runUiAction(async function(seq) {
      state.yearFilter = ev.target.value;
      state.activePreset = null;
      if (state.yearFilter !== "ALL") {
        state.calYear = Number(state.yearFilter);
      }
      await refreshCurrentView(seq);
    });
  });

  // Date range inputs
  document.getElementById("fFrom").addEventListener("change", function(ev) {
    runUiAction(async function(seq) {
      state.dateFrom = ev.target.value;
      state.activePreset = null;
      if (state.dateFrom) {
        state.yearFilter = "ALL";
        document.getElementById("fYear").value = "ALL";
        state.calYear = Number(state.dateFrom.slice(0, 4));
        state.calMonth = Number(state.dateFrom.slice(5, 7));
      }
      await refreshCurrentView(seq);
    });
  });
  document.getElementById("fTo").addEventListener("change", function(ev) {
    runUiAction(async function(seq) {
      state.dateTo = ev.target.value;
      state.activePreset = null;
      if (state.dateTo) {
        state.yearFilter = "ALL";
        document.getElementById("fYear").value = "ALL";
      }
      await refreshCurrentView(seq);
    });
  });
  document.getElementById("clearDatesBtn").addEventListener("click", function() {
    runUiAction(async function(seq) {
      document.getElementById("fFrom").value = "";
      document.getElementById("fTo").value = "";
      state.dateFrom = "";
      state.dateTo = "";
      state.activePreset = null;
      await refreshCurrentView(seq);
    });
  });

  // 1-Click ET Date Preset Pills
  document.querySelectorAll("#datePresetStrip .preset-btn").forEach(function(btn) {
    btn.addEventListener("click", function() {
      runUiAction(async function(seq) {
        const key = btn.getAttribute("data-preset");
        if (state.activePreset === key) {
          // Clicking the active preset toggles date range off cleanly
          state.activePreset = null;
          state.dateFrom = "";
          state.dateTo = "";
          document.getElementById("fFrom").value = "";
          document.getElementById("fTo").value = "";
          await refreshCurrentView(seq);
          return;
        }
        const range = computeEtPresetRange(key);
        if (!range) return;
        state.activePreset = key;
        state.yearFilter = "ALL";
        document.getElementById("fYear").value = "ALL";
        state.dateFrom = range.from;
        state.dateTo = range.to;
        document.getElementById("fFrom").value = range.from;
        document.getElementById("fTo").value = range.to;

        const focusIso = key === "last_month" ? range.from : (state.todayEt || range.to);
        state.calYear = Number(focusIso.slice(0, 4));
        state.calMonth = Number(focusIso.slice(5, 7));
        await refreshCurrentView(seq);
      });
    });
  });

  // Clear ALL Filters button
  document.getElementById("clearAllFiltersBtn").addEventListener("click", function() {
    runUiAction(async function(seq) {
      if (state.activeView === "day") {
        const flushed = await flushDayNote();
        if (!flushed) throw makeNoteFlushAbortError();
      }
      const acctChanged = state.accountFilter !== "ALL";
      state.accountFilter = "ALL";
      safeStorageRemove(SELECTED_ACCOUNT_STORAGE_KEY);
      state.symbol = "";
      state.yearFilter = "ALL";
      state.dateFrom = "";
      state.dateTo = "";
      state.activePreset = null;

      document.getElementById("fAccount").value = "ALL";
      document.getElementById("fSymbol").value = "";
      document.getElementById("fYear").value = "ALL";
      document.getElementById("fFrom").value = "";
      document.getElementById("fTo").value = "";

      if (acctChanged) {
        await reloadBootstrapMeta(false);
      }
      const anchor = state.latestTradeDate || state.todayEt;
      if (anchor) {
        state.calYear = Number(anchor.slice(0, 4));
        state.calMonth = Number(anchor.slice(5, 7));
      }
      await refreshCurrentView(seq);
    });
  });

  document.getElementById("modeNetBtn").addEventListener("click", function() {
    runUiAction(async function(seq) {
      state.pnlMode = "net";
      document.getElementById("modeNetBtn").classList.add("active");
      document.getElementById("modeGrossBtn").classList.remove("active");
      await refreshCurrentView(seq);
    });
  });
  document.getElementById("modeGrossBtn").addEventListener("click", function() {
    runUiAction(async function(seq) {
      state.pnlMode = "gross";
      document.getElementById("modeGrossBtn").classList.add("active");
      document.getElementById("modeNetBtn").classList.remove("active");
      await refreshCurrentView(seq);
    });
  });

  document.getElementById("fScratch").addEventListener("change", function(ev) {
    runUiAction(async function(seq) {
      state.scratchThreshold = Math.max(0, Number(ev.target.value || 0));
      await refreshCurrentView(seq);
    });
  });

  // Auto-Sync on Open preference
  const autoSyncChk = document.getElementById("autoSyncOnOpenChk");
  autoSyncChk.checked = safeStorageGet("pj_auto_sync_open", "0") === "1";
  autoSyncChk.addEventListener("change", function() {
    safeStorageSet("pj_auto_sync_open", autoSyncChk.checked ? "1" : "0");
  });

  // Single-flight Daily Note persistence (prevents blur vs. button / shutdown races)
  async function persistDayNoteOnce() {
    const targetDate = state.loadedNoteDate;
    if (!targetDate || !state.dayNoteDirty) return true;
    const seqAtStart = state.noteEditSeq;
    const payload = {
      notes: document.getElementById("dayNotesInput").value,
      tags: document.getElementById("dayTagsInput").value,
      mood_discipline: document.getElementById("dayMoodInput").value
    };
    const statusEl = document.getElementById("dayNoteSaveStatus");
    if (statusEl && state.loadedNoteDate === targetDate) {
      statusEl.textContent = "Saving...";
    }
    try {
      await apiCall("/api/day/" + encodeURIComponent(targetDate) + "/notes", "POST", payload);
      if (state.loadedNoteDate === targetDate && state.noteEditSeq === seqAtStart) {
        state.dayNoteDirty = false;
        clearStashedDayNoteDraft(targetDate);
        if (statusEl) statusEl.textContent = "Saved \u2713";
      }
      return true;
    } catch (e) {
      if (state.loadedNoteDate === targetDate) {
        state.dayNoteDirty = true;
        if (statusEl) statusEl.textContent = "Save failed";
      }
      if (!e || !e.isOffline) {
        showStatus("Failed saving daily notes: " + ((e && e.message) || "Request failed"), "err");
      }
      return false;
    }
  }

  function persistDayNote() {
    const run = async function() {
      return await persistDayNoteOnce();
    };
    const chained = state.noteSavePromise
      ? state.noteSavePromise.then(run, run)
      : run();
    const tracked = chained.finally(function() {
      if (state.noteSavePromise === tracked) {
        state.noteSavePromise = null;
      }
    });
    state.noteSavePromise = tracked;
    return tracked;
  }

  async function flushDayNote() {
    if (state.noteSavePromise) {
      const okInFlight = await state.noteSavePromise;
      if (!okInFlight) return false;
    }
    let guard = 0;
    while (state.loadedNoteDate && state.dayNoteDirty && guard < 4) {
      guard += 1;
      const ok = await persistDayNote();
      if (!ok) return false;
    }
    return !state.dayNoteDirty;
  }

  document.getElementById("saveDayNoteBtn").addEventListener("click", function() {
    persistDayNote();
  });
  ["dayNotesInput", "dayTagsInput", "dayMoodInput"].forEach(function(id) {
    const el = document.getElementById(id);
    el.addEventListener("input", function() {
      if (!state.loadedNoteDate) return;
      state.noteEditSeq += 1;
      state.dayNoteDirty = true;
      invalidateAiPromptPreviews("both");
      const statusEl = document.getElementById("dayNoteSaveStatus");
      if (statusEl) statusEl.textContent = "Unsaved...";
    });
    el.addEventListener("blur", function() {
      if (state.dayNoteDirty && state.loadedNoteDate && !state.serverStopped) {
        persistDayNote();
      }
    });
  });

  // Persist current scrollY onto active history entry on reload/navigation away (scrollRestoration = "manual")
  window.addEventListener("pagehide", function() {
    const live = getLiveHistoryEntry();
    if (!live || live.sid !== state.navSid) return;
    const y = sanitizeScrollY(window.scrollY);
    recordScrollForEntry(live, y);
    const updated = Object.assign({}, live, { scrollY: y });
    safeHistoryReplace(updated, buildNavUrl(updated));
  });

  // Best-effort keepalive note flush if user closes tab directly while a note is unblurred & dirty
  window.addEventListener("pagehide", function() {
    if (state.serverStopped || !state.loadedNoteDate || !state.dayNoteDirty) return;
    const payload = JSON.stringify({
      notes: document.getElementById("dayNotesInput").value,
      tags: document.getElementById("dayTagsInput").value,
      mood_discipline: document.getElementById("dayMoodInput").value
    });
    if (payload.length > 60000) return;
    try {
      fetch("/api/day/" + encodeURIComponent(state.loadedNoteDate) + "/notes", {
        method: "POST",
        headers: {
          "X-Journal-Token": CSRF_TOKEN,
          "Content-Type": "application/json"
        },
        body: payload,
        keepalive: true
      }).catch(function() {});
    } catch (_) {}
  });

  // Tradervue Report Tabs & Hero Cumulative P&L Mode Toggle
  document.querySelectorAll("#reportTabBar .report-tab").forEach(function(btn) {
    btn.addEventListener("click", function() {
      state.reportTab = btn.getAttribute("data-rtab") || "days_times";
      const specs = getReportTableSpecs(state.reportTab);
      state.tableDatasetKey = specs[0].key;
      renderActiveReportTab();
    });
  });
  document.getElementById("eqModeDateBtn").addEventListener("click", function() {
    state.equityMode = "date";
    state.equityModeUserSet = true;
    renderHeroEquityCurve();
    if (state.reportTab === "win_loss") renderActiveReportTab();
  });
  document.getElementById("eqModeTradeBtn").addEventListener("click", function() {
    state.equityMode = "trade";
    state.equityModeUserSet = true;
    renderHeroEquityCurve();
    if (state.reportTab === "win_loss") renderActiveReportTab();
  });

  document.getElementById("statusCloseBtn").addEventListener("click", hideStatus);

  /* ---------------- UNIFIED CSV IMPORT MODAL (FILES + FOLDER) ---------------- */
  function openImportModal(returnFocusEl) {
    disarmQuitServerBtn();
    state.importReturnFocusEl = returnFocusEl || document.getElementById("openImportModalBtn");
    importModal.classList.add("open");
    const focusEl = document.getElementById(state.importMode === "folder" ? "csvFolderInput" : "impModeFilesBtn");
    if (focusEl) {
      try { focusEl.focus(); } catch (_) {}
    }
    syncAppInertState();
  }

  function closeImportModal(restoreFocus) {
    importModal.classList.remove("open");
    syncAppInertState();
    const targetBtn = state.importReturnFocusEl || document.getElementById("openImportModalBtn");
    state.importReturnFocusEl = null;
    if (restoreFocus && !state.serverStopped) {
      if (targetBtn && !targetBtn.disabled) {
        try { targetBtn.focus(); } catch (_) {}
      }
    }
  }

  function setImportModalHint(msg) {
    const el = document.getElementById("impModalHint");
    if (!el) return;
    if (msg) {
      el.textContent = msg;
      el.style.display = "block";
    } else {
      el.textContent = "";
      el.style.display = "none";
    }
  }

  function updateWbSelectorVisibility() {
    const wbWrap = document.getElementById("wbAccountSelectWrap");
    if (!wbWrap) return;
    if (state.webullAccounts.length <= 1) {
      wbWrap.style.display = "none";
      return;
    }
    let shouldShow = Boolean(state.forceShowWbSelector);
    if (!shouldShow) {
      if (state.importMode === "files") {
        shouldShow = Boolean(state.selectedFilesHasWebull);
      } else {
        shouldShow = (state.folderWebullCount > 0) || Boolean(state.folderInspectTruncated);
      }
    }
    wbWrap.style.display = shouldShow ? "block" : "none";
  }

  function setImportModalMode(mode) {
    state.importMode = mode;
    setImportModalHint("");
    document.getElementById("impModeFilesBtn").classList.toggle("active", mode === "files");
    document.getElementById("impModeFolderBtn").classList.toggle("active", mode === "folder");
    document.getElementById("impFilesPane").style.display = mode === "files" ? "block" : "none";
    document.getElementById("impFolderPane").style.display = mode === "folder" ? "block" : "none";
    updateWbSelectorVisibility();
    if (mode === "folder") {
      const fVal = document.getElementById("csvFolderInput").value.trim();
      if (fVal) inspectFolderForModal(fVal);
    }
  }

  function fmtChipBadge(fmt) {
    if (fmt === "tos_csv") return " · TOS";
    if (fmt === "webull_csv") return " · Webull";
    if (fmt === "excel_utf16") return " · UTF-16!";
    return "";
  }

  function renderSelectedFiles() {
    const host = document.getElementById("selectedFilesList");
    if (!state.selectedFiles.length) {
      host.innerHTML = "";
      return;
    }
    const preview = state.selectedFiles.slice(0, 8).map(function(f) {
      const badge = fmtChipBadge(state.selectedFileFormats[f.name]);
      return '<span class="file-chip">' + esc(f.name + badge) + '</span>';
    }).join("");
    const extra = state.selectedFiles.length > 8
      ? '<span class="file-chip">+' + (state.selectedFiles.length - 8) + ' more</span>'
      : '';
    host.innerHTML = preview + extra;
  }

  function readBlobAsBase64(blob) {
    return new Promise(function(resolve, reject) {
      const reader = new FileReader();
      reader.onload = function() {
        const res = String(reader.result || "");
        const commaIdx = res.indexOf(",");
        resolve(commaIdx >= 0 ? res.slice(commaIdx + 1) : res);
      };
      reader.onerror = function() { reject(new Error("Could not read local file")); };
      reader.readAsDataURL(blob);
    });
  }

  async function acceptChosenFileList(fileList) {
    const arr = Array.prototype.slice.call(fileList || []).filter(function(f) {
      return f && /\.csv$/i.test(f.name);
    });
    state.selectedFiles = arr;
    state.selectedFileFormats = {};
    state.selectedFilesHasWebull = false;
    state.forceShowWbSelector = false;
    setImportModalHint("");
    renderSelectedFiles();
    updateWbSelectorVisibility();

    if (!arr.length) return;
    const seq = ++state.sniffSeq;
    try {
      const heads = [];
      const capped = arr.slice(0, 50);
      for (let i = 0; i < capped.length; i++) {
        const f = capped[i];
        const b64 = await readBlobAsBase64(f.slice(0, 8192));
        heads.push({ name: f.name, head_b64: b64 });
      }
      const res = await apiCall("/api/sniff-csv-heads", "POST", { heads: heads });
      if (seq !== state.sniffSeq) return; // Drop stale response
      const fmap = {};
      (res.formats || []).forEach(function(it) { fmap[it.name] = it.format; });
      state.selectedFileFormats = fmap;
      state.selectedFilesHasWebull = Boolean(res.has_webull);
      renderSelectedFiles();
      updateWbSelectorVisibility();
    } catch (_) {
      // Server-side 409 gate still guards import even if preview sniff fails
    }
  }

  function formatDetectedCsvCountsText(res) {
    const parts = [];
    if (res && res.tos_count) parts.push(res.tos_count + " Thinkorswim CSV(s)");
    if (res && res.webull_count) parts.push(res.webull_count + " Webull CSV(s)");
    if (!parts.length) parts.push("No TOS or Webull trade CSVs detected yet");
    else parts[0] = "Detected " + parts[0];
    if (res && res.truncated) parts.push("(preview capped)");
    return parts.join(", ");
  }

  async function inspectFolderForModal(folderPath) {
    const sumEl = document.getElementById("folderInspectSummary");
    const trimmed = String(folderPath || "").trim();
    const seq = ++state.folderInspectSeq;
    if (!trimmed) {
      state.folderWebullCount = 0;
      state.folderInspectTruncated = false;
      if (sumEl) sumEl.textContent = "";
      updateWbSelectorVisibility();
      return;
    }
    try {
      const res = await apiCall("/api/inspect-csv-folder", "POST", { folder_path: trimmed });
      if (seq !== state.folderInspectSeq) return; // Drop stale response
      if (!res.exists) {
        state.folderWebullCount = 0;
        state.folderInspectTruncated = false;
        if (sumEl) {
          sumEl.textContent = res.relative_rejected
            ? "Please enter a full folder path (e.g. ~/Downloads or full drive path)."
            : "Folder not found — choose another local folder.";
        }
        updateWbSelectorVisibility();
        return;
      }
      state.folderWebullCount = Number(res.webull_count || 0);
      state.folderInspectTruncated = Boolean(res.truncated);
      if (sumEl) {
        if (res.unc_skipped) {
          sumEl.textContent = "Network folder — select target Webull account below if folder contains Webull CSVs.";
        } else {
          sumEl.textContent = formatDetectedCsvCountsText(res);
        }
      }
      updateWbSelectorVisibility();
    } catch (_) {}
  }

  function launchImportModalWithMode(preferredMode, returnFocusEl) {
    const inp = document.getElementById("csvFolderInput");
    const rememberedFolder = safeStorageGet(LAST_FOLDER_STORAGE_KEY, "");
    if (!inp.value && (rememberedFolder || state.defaultTosFolder)) {
      inp.value = rememberedFolder || state.defaultTosFolder;
    }
    const wbSel = document.getElementById("impWebullAccountSel");
    if (wbSel && state.webullAccounts.length > 1) {
      wbSel.value = "";
    }
    state.forceShowWbSelector = false;
    setImportModalHint("");
    if (preferredMode === "files" || preferredMode === "folder") {
      setImportModalMode(preferredMode);
    } else {
      updateWbSelectorVisibility();
      if (state.importMode === "folder" && inp.value.trim()) {
        inspectFolderForModal(inp.value.trim());
      }
    }
    openImportModal(returnFocusEl);
  }

  document.getElementById("openImportModalBtn").addEventListener("click", function() {
    launchImportModalWithMode(null, document.getElementById("openImportModalBtn"));
  });
  document.getElementById("emptyDropCsvBtn").addEventListener("click", function() {
    launchImportModalWithMode("files", document.getElementById("openImportModalBtn"));
  });
  document.getElementById("emptyPickFolderBtn").addEventListener("click", function() {
    launchImportModalWithMode("folder", document.getElementById("openImportModalBtn"));
  });
  document.getElementById("cancelImportModalBtn").addEventListener("click", function() {
    closeImportModal(true);
  });
  importModal.addEventListener("click", function(ev) {
    if (ev.target === importModal) closeImportModal(true);
  });
  document.getElementById("impModeFilesBtn").addEventListener("click", function() { setImportModalMode("files"); });
  document.getElementById("impModeFolderBtn").addEventListener("click", function() { setImportModalMode("folder"); });
  document.getElementById("impWebullAccountSel").addEventListener("change", function() { setImportModalHint(""); });

  csvDropzone.addEventListener("click", function() { csvFileInput.click(); });
  csvFileInput.addEventListener("change", function(ev) { acceptChosenFileList(ev.target.files); });
  csvDropzone.addEventListener("dragover", function(ev) {
    ev.preventDefault();
    csvDropzone.classList.add("dragover");
  });
  csvDropzone.addEventListener("dragleave", function() { csvDropzone.classList.remove("dragover"); });
  csvDropzone.addEventListener("drop", function(ev) {
    ev.preventDefault();
    csvDropzone.classList.remove("dragover");
    if (ev.dataTransfer && ev.dataTransfer.files) {
      acceptChosenFileList(ev.dataTransfer.files);
    }
  });

  document.getElementById("csvFolderInput").addEventListener("input", function(ev) {
    clearTimeout(folderInTimer);
    state.forceShowWbSelector = false;
    setImportModalHint("");
    const val = ev.target.value;
    folderInTimer = setTimeout(function() { inspectFolderForModal(val); }, 260);
  });
  document.getElementById("csvFolderInput").addEventListener("blur", function(ev) {
    inspectFolderForModal(ev.target.value);
  });

  document.getElementById("browseFolderBtn").addEventListener("click", async function() {
    const btn = document.getElementById("browseFolderBtn");
    const origLabel = btn.textContent;
    const pickSeq = ++state.folderPickSeq;
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    btn.textContent = "Window Open...";
    setImportModalHint("Select your CSV folder in the popup window (or paste a folder path into the box above)...");
    try {
      const inp = document.getElementById("csvFolderInput");
      const res = await apiCall("/api/pick-folder", "POST", { initial_dir: inp.value });
      if (pickSeq !== state.folderPickSeq) return;
      if (res && res.folder_path) {
        state.forceShowWbSelector = false;
        setImportModalHint("");
        inp.value = res.folder_path;
        safeStorageSet(LAST_FOLDER_STORAGE_KEY, res.folder_path);
        await inspectFolderForModal(res.folder_path);
      } else if (res && res.timed_out) {
        setImportModalHint(
          "Folder selection window closed after " + (res.timeout_sec || 150) + "s without a choice — try again or paste your folder path above."
        );
      } else if (res && res.unavailable) {
        setImportModalHint("Native folder dialog unavailable on this Python setup — paste your folder path into the box above.");
      } else {
        setImportModalHint("");
      }
    } catch (e) {
      if (!e || !e.isOffline) {
        if (e && e.code === "folder_picker_busy") {
          setImportModalHint("A folder selection window is already open — check your active monitor or taskbar.");
        } else {
          setImportModalHint("Native folder dialog unavailable — paste your folder path into the box above.");
        }
      }
    } finally {
      btn.textContent = origLabel;
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
  });

  document.getElementById("startImportBtn").addEventListener("click", async function() {
    const force = document.getElementById("impForceRescan").checked;
    const wbWrap = document.getElementById("wbAccountSelectWrap");
    const wbSel = document.getElementById("impWebullAccountSel");
    const wbVisible = wbWrap && wbWrap.style.display !== "none";

    // Only send an explicit `webull_account` when the selector is actually visible (or 1-account setup).
    // When >1 Webull account exists and selector is visible with blank placeholder, prompt right inside the modal!
    let chosenWbAcct = null;
    if (state.webullAccounts.length > 1) {
      if (wbVisible) {
        if (!wbSel || !wbSel.value) {
          setImportModalHint("Please select which Webull account (Margin vs. Cash) to import these Webull CSVs into.");
          if (wbSel) wbSel.focus();
          return;
        }
        chosenWbAcct = wbSel.value;
      } else {
        chosenWbAcct = null; // Server 409 gate catches any unsniffed Webull CSV fail-closed
      }
    } else {
      chosenWbAcct = state.defaultWebullAccount;
    }

    const openBtn = document.getElementById("openImportModalBtn");
    if (state.importMode === "files") {
      if (!state.selectedFiles.length) {
        setImportModalHint("Please drop or choose at least one .csv file.");
        return;
      }
      if (state.selectedFiles.length > 50) {
        setImportModalHint("Maximum 50 files per browser upload — switch to 'Scan Folder' for bulk folder archives.");
        return;
      }
      closeImportModal();
      openBtn.disabled = true;
      showStatus("Uploading " + state.selectedFiles.length + " CSV file(s) and rebuilding FIFO round-trips...", "");
      try {
        const encoded = [];
        for (let i = 0; i < state.selectedFiles.length; i++) {
          const f = state.selectedFiles[i];
          const b64 = await readBlobAsBase64(f);
          encoded.push({ name: f.name, content_b64: b64 });
        }
        const launched = await apiCall("/api/import-csv-files", "POST", {
          files: encoded,
          force_rescan: force,
          webull_account: chosenWbAcct
        });
        const finished = await waitForJob(launched.job);
        if (!finished || !finished.ok) {
          showStatus("CSV Upload failed: " + ((finished && finished.error) || "Unknown error"), "err");
        } else {
          showStatus(formatImportSummaryMessage(finished.result), finished.result.warnings_count ? "warn" : "ok");
          state.selectedFiles = [];
          state.selectedFileFormats = {};
          state.selectedFilesHasWebull = false;
          csvFileInput.value = "";
          renderSelectedFiles();
          updateWbSelectorVisibility();
          await reloadBootstrapMeta(true);
          await refreshCurrentView();
        }
      } catch (e) {
        if (e && e.code === "webull_account_required") {
          state.forceShowWbSelector = true;
          updateWbSelectorVisibility();
          setImportModalHint(e.message);
          hideStatus();
          openImportModal();
          if (wbSel) wbSel.focus();
        } else if (!e || !e.isOffline) {
          showStatus("CSV Upload error: " + e.message, "err");
        }
      } finally {
        if (!state.serverStopped) openBtn.disabled = false;
      }
    } else {
      const folder = document.getElementById("csvFolderInput").value.trim();
      if (!folder) {
        setImportModalHint("Please select or enter a folder path containing TOS or Webull CSVs.");
        return;
      }
      closeImportModal();
      openBtn.disabled = true;
      showStatus("Scanning CSV folder and rebuilding FIFO round-trips...", "");
      try {
        const launched = await apiCall("/api/import-csv-folder", "POST", {
          folder_path: folder,
          force_rescan: force,
          webull_account: chosenWbAcct
        });
        const finished = await waitForJob(launched.job);
        if (!finished || !finished.ok) {
          showStatus("Folder Import failed: " + ((finished && finished.error) || "Unknown error"), "err");
        } else {
          safeStorageSet(LAST_FOLDER_STORAGE_KEY, folder);
          renderRememberedFolderInSettings();
          showStatus(formatImportSummaryMessage(finished.result), finished.result.warnings_count ? "warn" : "ok");
          await reloadBootstrapMeta(true);
          await refreshCurrentView();
        }
      } catch (e) {
        if (e && e.code === "webull_account_required") {
          state.forceShowWbSelector = true;
          updateWbSelectorVisibility();
          setImportModalHint(e.message);
          hideStatus();
          openImportModal();
          if (wbSel) wbSel.focus();
        } else if (!e || !e.isOffline) {
          showStatus("Folder Import error: " + e.message, "err");
        }
      } finally {
        if (!state.serverStopped) openBtn.disabled = false;
      }
    }
  });

  /* ---------------- BROKER SYNC (SCHWAB / WEBULL / ALL) ---------------- */
  const AUTO_QUIET_SYNC_STATUSES = {
    not_configured: 1,
    missing_config: 1,
    missing_token: 1,
    token_expired: 1,
    awaiting_oauth: 1,
    enforcer_live_cooldown: 1,
    reauth_required: 1,
    token_lock_busy: 1,
    token_path_changed: 1,
    oauth_transient_error: 1,
    oauth_network_error: 1,
    oauth_client_error: 1,
    all_accounts_disabled: 1,
    account_suffix_collision: 1,
    invalid_credentials_format: 1
  };

  async function triggerBrokerSync(isAuto) {
    const syncBtn = document.getElementById("syncBrokersBtn");
    if (syncBtn.disabled) return;
    const brokerVal = isAuto ? "ALL" : (document.getElementById("syncBrokerSel").value || "ALL");
    const lookbackVal = isAuto ? 7 : Number(document.getElementById("syncLookbackSel").value || 7);

    syncBtn.disabled = true;
    syncBtn.textContent = "Syncing...";
    syncBtn.setAttribute("aria-busy", "true");
    if (!isAuto) {
      showStatus("Running read-only " + brokerVal + " sync (" + lookbackVal + "d window)...", "");
    }
    try {
      const launched = await apiCall("/api/sync-brokers", "POST", {
        broker: brokerVal,
        lookback_days: lookbackVal,
        auto: Boolean(isAuto)
      });
      if (launched.skipped) {
        const skippedList = Array.isArray(launched.skipped_brokers) ? launched.skipped_brokers : [];
        const enfSkip = skippedList.find(function(sb) { return sb && sb.reason === "enforcer_live"; });
        if (isAuto && enfSkip && enfSkip.message) {
          showStatus(enfSkip.message, "");
        } else if (!isAuto && launched.message) {
          showStatus(launched.message, "");
        }
        return;
      }
      const finished = await waitForJob(launched.job);
      const res = finished ? finished.result : null;
      if (finished && finished.ok && res && res.ok) {
        const resSkipped = (res && Array.isArray(res.skipped_brokers)) ? res.skipped_brokers : [];
        const hasEnfSkip = resSkipped.some(function(sb) { return sb && sb.reason === "enforcer_live"; });
        const tone = res.partial ? "warn" : (hasEnfSkip ? "" : "ok");
        showStatus(res.message, tone);
        await reloadBootstrapMeta(false);
        await refreshCurrentView();
      } else {
        const bMap = (res && res.brokers) || {};
        const scRes = bMap.SCHWAB;
        const wbRes = bMap.WEBULL;
        const hasNewDiscovery = Boolean(
          (scRes && Array.isArray(scRes.discovered_accounts) && scRes.discovered_accounts.length)
          || (wbRes && Array.isArray(wbRes.discovered_accounts) && wbRes.discovered_accounts.length)
        );
        if (
          hasNewDiscovery
          || (scRes && (scRes.status === "reauth_required" || scRes.status === "oauth_client_error"))
        ) {
          await reloadBootstrapMeta(false);
        }
        const msg = (res && res.message) || (finished && finished.error) || "Broker sync unavailable.";
        if (!isAuto) {
          showStatus(msg, "warn");
        } else {
          const brokerEntries = Object.keys(bMap).map(function(k) { return bMap[k]; }).filter(Boolean);
          const hasActionableAutoErr = (!res && Boolean(finished && finished.error)) || brokerEntries.some(function(br) {
            const stTag = String((br && br.status) || "");
            return Boolean(br && !br.ok && (!stTag || !AUTO_QUIET_SYNC_STATUSES[stTag]));
          });
          if (hasActionableAutoErr) {
            showStatus(msg, "warn");
          } else {
            const resSkippedFail = (res && Array.isArray(res.skipped_brokers)) ? res.skipped_brokers : [];
            const enfSkipFail = resSkippedFail.find(function(sb) { return sb && sb.reason === "enforcer_live"; });
            if (enfSkipFail && enfSkipFail.message) {
              showStatus(enfSkipFail.message, "");
            }
          }
        }
      }
    } catch (e) {
      if (!isAuto && (!e || !e.isOffline)) showStatus("Sync error: " + e.message, "err");
    } finally {
      syncBtn.textContent = "Sync Now";
      syncBtn.removeAttribute("aria-busy");
      if (!state.serverStopped) syncBtn.disabled = false;
    }
  }

  document.getElementById("syncBrokersBtn").addEventListener("click", function() {
    triggerBrokerSync(false);
  });

  /* ---------------- TABBED SETTINGS MODAL (SCHWAB / WEBULL / GENERAL) ---------------- */
  function setSettingsModalMsg(msg, tone) {
    state.settingsPickInFlightMsg = false;
    const el = document.getElementById("settingsModalMsg");
    if (!el) return;
    if (!msg) {
      el.textContent = "";
      el.style.display = "none";
      return;
    }
    el.textContent = msg;
    el.style.display = "block";
    if (tone === "ok") {
      el.style.color = "var(--green-fg)";
      el.style.background = "var(--green-bg)";
      el.style.border = "1px solid var(--green-border)";
    } else if (tone === "err") {
      el.style.color = "var(--red-fg)";
      el.style.background = "var(--red-bg)";
      el.style.border = "1px solid var(--red-border)";
    } else if (tone === "info") {
      el.style.color = "var(--accent-sky)";
      el.style.background = "rgba(56, 189, 248, 0.09)";
      el.style.border = "1px solid rgba(125, 211, 252, 0.35)";
    } else {
      el.style.color = "var(--amber-fg)";
      el.style.background = "var(--amber-bg)";
      el.style.border = "1px solid rgba(251, 191, 36, 0.36)";
    }
  }

  function switchSettingsTab(tabKey) {
    state.activeSettingsTab = tabKey;
    document.querySelectorAll("#settingsTabs [data-stab]").forEach(function(btn) {
      const isAct = btn.getAttribute("data-stab") === tabKey;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-selected", isAct ? "true" : "false");
    });
    document.querySelectorAll("#settingsModal [data-spane]").forEach(function(pane) {
      pane.classList.toggle("active", pane.getAttribute("data-spane") === tabKey);
    });
  }

  function maskLocalPathForDisplay(rawPath) {
    const s = String(rawPath || "").trim();
    if (!s) return "";
    const norm = s.replace(/\\/g, "/").replace(/\/+$/, "");
    // Scrub company suffix on OneDrive folders (e.g. "OneDrive - Employer" -> "OneDrive")
    const cleanCorp = norm.replace(/\/OneDrive\s*-\s*[^/]+/gi, "/OneDrive");
    const mWinUser = /^[A-Za-z]:\/(?:Users|Documents and Settings)\/[^/]+(\/.*)?$/i.exec(cleanCorp);
    if (mWinUser) {
      return "~" + (mWinUser[1] || "");
    }
    const mPosixUser = /^\/(?:Users|home)\/[^/]+(\/.*)?$/.exec(cleanCorp);
    if (mPosixUser) {
      return "~" + (mPosixUser[1] || "");
    }
    if (cleanCorp.startsWith("~/") || cleanCorp === "~" || cleanCorp.startsWith("./")) {
      return cleanCorp;
    }
    const parts = cleanCorp.split("/").filter(Boolean);
    const tail = parts.length ? parts[parts.length - 1] : cleanCorp;
    const mDrive = /^([A-Za-z]:)\//.exec(cleanCorp);
    if (mDrive) {
      return parts.length <= 2 ? (mDrive[1] + "/" + tail) : (mDrive[1] + "/.../" + tail);
    }
    if (cleanCorp.startsWith("//")) {
      return "//.../" + tail;
    }
    return parts.length > 1 ? (".../" + tail) : tail;
  }

  function renderAccountChipNodes(hostEl, accounts) {
    if (!hostEl) return;
    hostEl.textContent = "";
    (accounts || []).forEach(function(a) {
      const acctKey = String((a && a.account) || "").trim();
      const canToggle = /^(?:SCHWAB|WEBULL)_(?:DEFAULT|[A-Z0-9]{3,8})$/.test(acctKey);
      const isEnabled = !(a && a.sync_enabled === false) && (state.disabledSyncAccounts || []).indexOf(acctKey) < 0;
      if (canToggle) {
        const chip = document.createElement("label");
        chip.className = "file-chip sync-acct-chip" + (isEnabled ? "" : " unchecked");
        chip.title = "Check/uncheck to include or skip this account during Broker Sync";
        const chk = document.createElement("input");
        chk.type = "checkbox";
        chk.style.margin = "0";
        chk.style.cursor = "pointer";
        chk.checked = isEnabled;
        chk.addEventListener("change", function() {
          toggleAccountSyncEnabled(acctKey, chk.checked, chk);
        });
        const lblSpan = document.createElement("span");
        lblSpan.textContent = String((a && a.label) || acctKey || "Account") + (isEnabled ? " (Sync ON)" : " (Sync OFF)");
        chip.appendChild(chk);
        chip.appendChild(lblSpan);
        hostEl.appendChild(chip);
      } else {
        const chip = document.createElement("span");
        chip.className = "file-chip";
        chip.textContent = String((a && a.label) || acctKey || "Account");
        hostEl.appendChild(chip);
      }
    });
  }

  function renderSwingRulesInSettings(swingSnap, accountsCat) {
    const sw = swingSnap || {};
    const swChk = document.getElementById("ignoreSwingsChk");
    if (swChk) swChk.checked = Boolean(sw.ignore_swing_trades);

    const scopeSel = document.getElementById("ignoreTickerScopeSel");
    if (scopeSel && Array.isArray(accountsCat)) {
      const prevV = scopeSel.value || "ALL";
      const indiv = accountsCat.filter(function(a) { return a && a.account !== "SCHWAB" && a.account !== "WEBULL"; });
      scopeSel.innerHTML = '<option value="ALL">All Accounts</option>' + indiv.map(function(a) {
        return '<option value="' + esc(a.account) + '">' + esc(a.label) + '</option>';
      }).join("");
      const validS = ["ALL"].concat(indiv.map(function(a) { return a.account; }));
      scopeSel.value = validS.indexOf(prevV) >= 0 ? prevV : "ALL";
    }

    const cnts = sw.excluded_counts || {};
    const totExcl = Number(cnts.total || 0);
    const badgeEl = document.getElementById("genExcludedCountsBadge");
    if (badgeEl) {
      badgeEl.textContent = totExcl + (totExcl === 1 ? " untracked trade" : " untracked trades");
    }

    const chipsHost = document.getElementById("ignoredTickersChipList");
    if (chipsHost) {
      chipsHost.textContent = "";
      const tickers = sw.ignored_tickers || [];
      if (tickers.length === 0) {
        const emptyS = document.createElement("span");
        emptyS.style.fontSize = "11.5px";
        emptyS.style.color = "var(--text-muted)";
        emptyS.textContent = "No ignored tickers configured.";
        chipsHost.appendChild(emptyS);
      } else {
        tickers.forEach(function(tk) {
          const chip = document.createElement("span");
          chip.className = "file-chip";
          chip.style.display = "inline-flex";
          chip.style.alignItems = "center";
          chip.style.gap = "6px";
          const lbl = document.createElement("span");
          lbl.textContent = tk.symbol + (tk.account_scope && tk.account_scope !== "ALL" ? (" (" + tk.account_scope + ")") : "");
          const rmBtn = document.createElement("button");
          rmBtn.type = "button";
          rmBtn.className = "clear-btn";
          rmBtn.style.fontSize = "13px";
          rmBtn.style.padding = "0 2px";
          rmBtn.title = "Stop ignoring " + tk.symbol;
          rmBtn.textContent = "\u00D7";
          rmBtn.addEventListener("click", async function() {
            rmBtn.disabled = true;
            try {
              const res = await apiCall("/api/swing-rules", "POST", {
                action: "remove_ticker",
                symbol: tk.symbol,
                account_scope: tk.account_scope || "ALL"
              });
              renderSwingRulesInSettings(res, state.accountsCatalog);
              invalidateAiPromptPreviews("both");
              await reloadBootstrapMeta(false);
              await refreshCurrentView();
            } catch (e) {
              rmBtn.disabled = false;
              if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
            }
          });
          chip.appendChild(lbl);
          chip.appendChild(rmBtn);
          chipsHost.appendChild(chip);
        });
      }
    }

    const exclWrap = document.getElementById("manageExcludedTradesWrap");
    const exclSum = document.getElementById("manageExcludedTradesSummary");
    const exclListEl = document.getElementById("manageExcludedTradesList");
    const exclTrades = sw.excluded_trades || [];
    if (exclWrap && exclListEl) {
      exclListEl.textContent = "";
      if (exclTrades.length === 0) {
        exclWrap.style.display = "none";
      } else {
        exclWrap.style.display = "block";
        if (exclSum) {
          exclSum.textContent = "Manage Ignored & Deleted Trades (" + exclTrades.length + ")";
        }
        exclTrades.forEach(function(tr) {
          const row = document.createElement("div");
          row.style.display = "flex";
          row.style.alignItems = "center";
          row.style.justifyContent = "space-between";
          row.style.gap = "8px";
          row.style.padding = "5px 0";
          row.style.borderBottom = "1px solid rgba(31,47,69,0.5)";
          row.style.fontSize = "12px";

          const left = document.createElement("div");
          left.textContent =
            tr.trade_date_et + " · " + tr.symbol + " (" + tr.side + " " + fmtShares(tr.total_shares) + ") · "
            + fmtMoney(tr.net_pnl, true) + " [" + formatExcludeReasonLabel(tr.exclude_reason) + "]";

          const restBtn = document.createElement("button");
          restBtn.type = "button";
          restBtn.className = "btn btn-subtle";
          restBtn.style.padding = "2px 8px";
          restBtn.style.fontSize = "11px";
          restBtn.textContent = "Restore";
          restBtn.addEventListener("click", async function() {
            restBtn.disabled = true;
            const nextSt = (tr.exclude_reason === "ticker_rule" || tr.exclude_reason === "swing_rule") ? "track" : "default";
            try {
              const res = await apiCall("/api/trades/" + encodeURIComponent(tr.trade_id) + "/override", "POST", {
                track_state: nextSt
              });
              if (res && res.swing_rules) {
                renderSwingRulesInSettings(res.swing_rules, state.accountsCatalog);
              }
              invalidateAiPromptPreviews("both");
              await reloadBootstrapMeta(false);
              await refreshCurrentView();
            } catch (e) {
              restBtn.disabled = false;
              if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
            }
          });
          row.appendChild(left);
          row.appendChild(restBtn);
          exclListEl.appendChild(row);
        });
      }
    }
  }

  function renderRememberedFolderInSettings() {
    const rem = safeStorageGet(LAST_FOLDER_STORAGE_KEY, "");
    const txtEl = document.getElementById("genRememberedFolderText");
    const clrBtn = document.getElementById("clearRememberedFolderBtn");
    if (txtEl) {
      txtEl.textContent = rem ? maskLocalPathForDisplay(rem) : "Not set (opens ~/Downloads)";
      txtEl.removeAttribute("title");
    }
    if (clrBtn) {
      clrBtn.disabled = !rem;
    }
  }

  function applySettingsSnapshotToModal(snap) {
    if (!snap) return;
    state.settingsSnap = snap;
    applyBrokerSyncToolbarVisibility(snap);

    const enfCard = document.getElementById("enforcerLinkCard");
    const enfChk = document.getElementById("useEnforcerCredsChk");
    const enfPathCode = document.getElementById("enforcerConfigPathCode");
    const isLinked = Boolean(snap.enforcer_detected && snap.use_enforcer_credentials);
    if (enfCard) enfCard.style.display = snap.enforcer_detected ? "block" : "none";
    if (enfChk) enfChk.checked = isLinked;
    if (enfPathCode && snap.enforcer_config_display_path) {
      enfPathCode.textContent = snap.enforcer_config_display_path;
    }

    // Schwab Pane
    const sc = snap.schwab || {};
    const scSt = sc.status || {};
    const scBadge = document.getElementById("scSettingsStatusBadge");
    const scText = document.getElementById("scSettingsStatusText");
    if (scBadge) {
      if (scSt.ready) {
        scBadge.className = "settings-badge ok";
        scBadge.textContent = isLinked ? "Connected (Enforcer Link)" : "Connected";
      } else if (scSt.status === "reauth_required") {
        scBadge.className = "settings-badge warn";
        scBadge.textContent = "Re-Auth Needed";
      } else if (scSt.status === "awaiting_oauth") {
        scBadge.className = "settings-badge warn";
        scBadge.textContent = "Awaiting OAuth";
      } else if (scSt.status === "token_expired") {
        scBadge.className = "settings-badge warn";
        scBadge.textContent = "Token Expired";
      } else if (
        scSt.status === "oauth_client_error" ||
        scSt.status === "oauth_request_error" ||
        scSt.status === "oauth_auth_rejected" ||
        scSt.status === "token_write_error"
      ) {
        scBadge.className = "settings-badge warn";
        scBadge.textContent = "Auth Error";
      } else if (
        scSt.status === "token_lock_busy" ||
        scSt.status === "token_path_changed" ||
        scSt.status === "oauth_transient_error" ||
        scSt.status === "oauth_network_error"
      ) {
        scBadge.className = "settings-badge warn";
        scBadge.textContent = "Retry Sync";
      } else {
        scBadge.className = "settings-badge";
        scBadge.textContent = "Not Configured";
      }
    }
    if (scText) scText.textContent = scSt.message || "";

    document.getElementById("scEnforcerLinkedNote").style.display = isLinked ? "block" : "none";
    document.getElementById("scStandaloneFormWrap").style.display = isLinked ? "none" : "block";

    const scKeyIn = document.getElementById("scAppKeyInput");
    const scSecIn = document.getElementById("scAppSecretInput");
    const scCbIn = document.getElementById("scCallbackUrlInput");
    if (scKeyIn) {
      scKeyIn.placeholder = sc.has_app_key
        ? ("Saved (" + sc.app_key_masked + ") — leave blank to keep")
        : "Enter Schwab App Key";
    }
    if (scSecIn) {
      scSecIn.placeholder = sc.has_app_secret
        ? "Saved — leave blank to keep"
        : "Enter Schwab App Secret";
    }
    if (scCbIn && !scCbIn.value && sc.callback_url) {
      scCbIn.value = sc.callback_url;
    }

    const scAccts = sc.accounts || [];
    document.getElementById("scAccountsWrap").style.display = scAccts.length ? "block" : "none";
    renderAccountChipNodes(document.getElementById("scAccountsList"), scAccts);
    document.getElementById("scDisconnectWrap").style.display =
      (!isLinked && (sc.has_app_key || sc.has_token_file)) ? "block" : "none";

    // Webull Pane
    const wb = snap.webull || {};
    const wbSt = wb.status || {};
    const wbBadge = document.getElementById("wbSettingsStatusBadge");
    const wbText = document.getElementById("wbSettingsStatusText");
    if (wbBadge) {
      if (wbSt.ready) {
        wbBadge.className = "settings-badge ok";
        wbBadge.textContent = isLinked ? "Connected (Enforcer Link)" : "Connected";
      } else if (wbSt.status === "auth_failed") {
        wbBadge.className = "settings-badge warn";
        wbBadge.textContent = "Auth Error";
      } else {
        wbBadge.className = "settings-badge";
        wbBadge.textContent = "Not Configured";
      }
    }
    if (wbText) wbText.textContent = wbSt.message || "";

    document.getElementById("wbEnforcerLinkedNote").style.display = isLinked ? "block" : "none";
    document.getElementById("wbStandaloneFormWrap").style.display = isLinked ? "none" : "block";

    const wbKeyIn = document.getElementById("wbAppKeyInput");
    const wbSecIn = document.getElementById("wbAppSecretInput");
    if (wbKeyIn) {
      wbKeyIn.placeholder = wb.has_app_key
        ? ("Saved (" + wb.app_key_masked + ") — leave blank to keep")
        : "Enter Webull App Key";
    }
    if (wbSecIn) {
      wbSecIn.placeholder = wb.has_app_secret
        ? "Saved — leave blank to keep"
        : "Enter Webull App Secret";
    }

    const wbAccts = wb.accounts || [];
    document.getElementById("wbAccountsWrap").style.display = wbAccts.length ? "block" : "none";
    renderAccountChipNodes(document.getElementById("wbAccountsList"), wbAccts);
    document.getElementById("wbDisconnectWrap").style.display =
      (!isLinked && wb.has_app_key) ? "block" : "none";

    // General Pane
    const dbMeta = snap.database || {};
    const verEl = document.getElementById("genAppVersionText");
    if (verEl) {
      verEl.textContent = "PnL Journal v" + (snap.app_version || APP_VERSION) + " · 127.0.0.1:" + (snap.bound_port || "8765");
    }
    const modeEl = document.getElementById("genSyncModeText");
    if (modeEl) {
      if (snap.mode === "enforcer_readonly") modeEl.textContent = "PnL Enforcer Link (Shared Token Refresh)";
      else if (snap.mode === "standalone") modeEl.textContent = "Standalone Broker Sync";
      else modeEl.textContent = "CSV-Only Mode";
    }
    const dbPathEl = document.getElementById("genDbPathText");
    if (dbPathEl) dbPathEl.textContent = dbMeta.display_path || "~/.pnl_journal/pnl_journal.db";
    const dbCntEl = document.getElementById("genDbCountsText");
    if (dbCntEl) {
      const exclN = Number(dbMeta.excluded_trades_count || 0);
      dbCntEl.textContent =
        fmtInt(dbMeta.executions_count || 0) +
        " executions · " +
        fmtInt(dbMeta.closed_trades_count || 0) +
        " closed trades" +
        (exclN > 0 ? (" · " + fmtInt(exclN) + " untracked") : "");
    }
    if (snap.preferences && Array.isArray(snap.preferences.disabled_sync_accounts)) {
      state.disabledSyncAccounts = snap.preferences.disabled_sync_accounts;
    }
    if (Array.isArray(snap.accounts)) {
      state.accountsCatalog = snap.accounts;
      renderTopbarSyncAccountsPopover();
    }
    renderSwingRulesInSettings(snap.swing_rules || {}, snap.accounts || state.accountsCatalog);
    renderRememberedFolderInSettings();

    // Preferences, Opt-In Updater, Safe Bug Reporting & Support visibility
    const prefs = snap.preferences || {};
    const updMeta = snap.updater || {};
    const bugMeta = snap.bug_reporting || {};
    state.hideSupportPrompt = Boolean(prefs.hide_support_prompt);

    const rbBox = document.getElementById("genRollbackNoticeBox");
    if (rbBox) {
      const rb = updMeta.last_rollback_notice;
      if (rb && rb.reason) {
        rbBox.style.display = "block";
        rbBox.textContent = "Previous update attempt to v" + (rb.to_version || "?") + " was automatically rolled back (" + rb.reason + "). Your database and settings were unaffected.";
      } else {
        rbBox.style.display = "none";
        rbBox.textContent = "";
      }
    }
    const migBox = document.getElementById("genMigrationNoticeBox");
    if (migBox) {
      const mNotices = Array.isArray(snap.migration_notices) ? snap.migration_notices.filter(Boolean) : [];
      if (mNotices.length) {
        migBox.style.display = "block";
        migBox.textContent = mNotices.join(" ");
      } else {
        migBox.style.display = "none";
        migBox.textContent = "";
      }
    }

    const autoUpdChk = document.getElementById("autoCheckUpdatesChk");
    if (autoUpdChk) autoUpdChk.checked = Boolean(prefs.auto_check_updates);
    const optInHint = document.getElementById("genUpdateOptInHint");
    if (optInHint) {
      optInHint.style.display = (!prefs.auto_check_updates && !prefs.dismissed_update_optin_hint) ? "block" : "none";
    }
    const updStatTxt = document.getElementById("genUpdateStatusText");
    if (updStatTxt) {
      if (updMeta.git_checkout_detected) {
        updStatTxt.textContent = "Git working copy detected — update checks notify you of new tags while 'git pull' manages local files.";
      } else if (prefs.auto_check_updates) {
        updStatTxt.textContent = "Opted in: checks GitHub Releases quietly in the background (at most once every 6 hours).";
      } else {
        updStatTxt.textContent = "Off by default — zero background calls unless enabled or checked manually.";
      }
    }

    const bugCntEl = document.getElementById("genBugSigCountText");
    if (bugCntEl) {
      const bCnt = Number(bugMeta.buffered_signatures || 0);
      bugCntEl.textContent = bCnt + (bCnt === 1 ? " signature buffered" : " signatures buffered");
    }
    const autoDailyWrap = document.getElementById("genAutoDailyBugWrap");
    if (autoDailyWrap) {
      autoDailyWrap.style.display = bugMeta.relay_configured ? "block" : "none";
    }
    const autoDailyChk = document.getElementById("autoDailyBugChk");
    if (autoDailyChk) autoDailyChk.checked = Boolean(prefs.auto_send_daily_bug_report);
    const relayHostEl = document.getElementById("genRelayHostText");
    if (relayHostEl) relayHostEl.textContent = bugMeta.relay_host || "relay";
    const viewLastBtn = document.getElementById("viewLastSentBugBtn");
    if (viewLastBtn) {
      viewLastBtn.style.display = bugMeta.has_last_sent_report ? "inline-flex" : "none";
    }

    bindSafeExternalAnchor(document.getElementById("genSupportLink"), snap.support_url, "buymeacoffee.com");
    bindSafeExternalAnchor(document.getElementById("updateSupportLink"), snap.support_url, "buymeacoffee.com");
    bindSafeExternalAnchor(document.getElementById("openGithubIssuesLink"), snap.issues_url, "github.com");
    applySupportVisibility(state.hideSupportPrompt);

    // AI Review Pane
    const aiSnap = snap.ai_review || {};
    applyAiReviewConfigToState(aiSnap);
    if (typeof aiSnap.trading_rules === "string" && !state.aiRulesDirty) {
      state.aiReview.trading_rules = aiSnap.trading_rules;
      const rulesEl = document.getElementById("aiTradingRulesInput");
      if (rulesEl) rulesEl.value = aiSnap.trading_rules;
      syncAiRulesDirtyUi();
      updateAiRulesCharCounter();
    }
    const aiEnChk = document.getElementById("aiReviewEnabledChk");
    if (aiEnChk) aiEnChk.checked = state.aiReview.enabled;
    const aiMaskChk = document.getElementById("aiMaskDollarsChk");
    if (aiMaskChk) aiMaskChk.checked = state.aiReview.mask_dollars;
    const aiPrevChk = document.getElementById("aiPreviewBeforeSendChk");
    if (aiPrevChk) aiPrevChk.checked = state.aiReview.preview_before_send;
    const aiBadge = document.getElementById("aiSettingsStatusBadge");
    if (aiBadge) {
      aiBadge.className = state.aiReview.enabled ? "settings-badge ok" : "settings-badge";
      aiBadge.textContent = state.aiReview.enabled ? "Enabled" : "Off by Default";
    }
    const provSel = document.getElementById("aiProviderModeSel");
    if (provSel) provSel.value = state.aiReview.active_provider || "handoff";
    renderAiProviderSettingsPanel(state.aiReview.active_provider || "handoff");
    syncAiReviewVisibility();

    if (snap.journal_config_error) {
      setSettingsModalMsg("Config warning: " + snap.journal_config_error, "err");
    } else if (aiSnap.config_error) {
      setSettingsModalMsg("AI config warning: " + aiSnap.config_error, "err");
    } else if (bugMeta.relay_error) {
      setSettingsModalMsg("Bug report relay URL warning: " + bugMeta.relay_error, "warn");
    }
  }

  function collapseSettingsManualFolderRow(restoreToggleFocus) {
    const wrap = document.getElementById("settingsManualFolderWrap");
    const inp = document.getElementById("settingsManualFolderInput");
    const tog = document.getElementById("settingsToggleManualFolderBtn");
    if (inp) inp.value = "";
    if (wrap) wrap.style.display = "none";
    if (tog) {
      tog.setAttribute("aria-expanded", "false");
      if (restoreToggleFocus && !tog.disabled) {
        try { tog.focus(); } catch (_) {}
      }
    }
  }

  async function openSettingsModal(preferredTab) {
    disarmQuitServerBtn();
    setSettingsModalMsg("", "");
    collapseSettingsManualFolderRow(false);
    document.getElementById("scAppKeyInput").value = "";
    document.getElementById("scAppSecretInput").value = "";
    document.getElementById("scRedirectInput").value = "";
    document.getElementById("wbAppKeyInput").value = "";
    document.getElementById("wbAppSecretInput").value = "";
    const aiKeyIn = document.getElementById("aiCloudApiKeyInput");
    if (aiKeyIn) aiKeyIn.value = "";
    const targetTab = preferredTab || state.brokerAlertTab || "general";
    switchSettingsTab(targetTab);
    renderRememberedFolderInSettings();
    settingsModal.classList.add("open");
    syncAppInertState();
    try {
      const res = await apiCall("/api/settings", "GET");
      if (res && res.settings) {
        document.getElementById("scCallbackUrlInput").value = (res.settings.schwab && res.settings.schwab.callback_url) || "";
        applySettingsSnapshotToModal(res.settings);
        if (!preferredTab && state.brokerAlertTab) {
          switchSettingsTab(state.brokerAlertTab);
        }
      }
    } catch (e) {
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    }
  }

  async function closeSettingsModal(restoreFocus) {
    if (state.closingSettingsInFlight) return;
    state.closingSettingsInFlight = true;
    try {
      if (state.aiRulesDirty && !state.serverStopped && !state.aiReview.config_error) {
        const savedOk = await saveAiTradingRulesFromModal(true);
        if (!savedOk) {
          switchSettingsTab("ai_review");
          return;
        }
      }
      settingsModal.classList.remove("open");
      collapseSettingsManualFolderRow(false);
      document.getElementById("scAppSecretInput").value = "";
      document.getElementById("scRedirectInput").value = "";
      document.getElementById("wbAppSecretInput").value = "";
      const aiKeyClose = document.getElementById("aiCloudApiKeyInput");
      if (aiKeyClose) aiKeyClose.value = "";
      resetAiCloudFetchedModelsUi();
      syncAppInertState();
      if (restoreFocus && !state.serverStopped) {
        const btn = document.getElementById("openSettingsModalBtn");
        if (btn && !btn.disabled) {
          try { btn.focus(); } catch (_) {}
        }
      }
    } finally {
      state.closingSettingsInFlight = false;
    }
  }

  document.getElementById("openSettingsModalBtn").addEventListener("click", function() {
    openSettingsModal();
  });
  document.getElementById("closeSettingsModalBtn").addEventListener("click", function() {
    closeSettingsModal(true);
  });
  document.getElementById("closeSettingsTopBtn").addEventListener("click", function() {
    closeSettingsModal(true);
  });
  settingsModal.addEventListener("click", function(ev) {
    if (ev.target === settingsModal) closeSettingsModal(true);
  });

  document.querySelectorAll("#settingsTabs [data-stab]").forEach(function(btn) {
    btn.addEventListener("click", function() {
      setSettingsModalMsg("", "");
      switchSettingsTab(btn.getAttribute("data-stab"));
    });
  });

  document.getElementById("useEnforcerCredsChk").addEventListener("change", async function(ev) {
    const chk = ev.target;
    const desired = Boolean(chk.checked);
    chk.disabled = true;
    setSettingsModalMsg("Updating credential source...", "");
    try {
      const res = await apiCall("/api/settings/mode", "POST", { use_enforcer_credentials: desired });
      applySettingsSnapshotToModal(res.settings);
      setSettingsModalMsg(res.message || "Updated credential mode.", "ok");
      await reloadBootstrapMeta(false);
      await refreshCurrentView();
    } catch (e) {
      chk.checked = !desired;
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      chk.disabled = false;
    }
  });

  document.getElementById("scSaveKeysBtn").addEventListener("click", async function() {
    const btn = document.getElementById("scSaveKeysBtn");
    btn.disabled = true;
    setSettingsModalMsg("Saving Schwab credentials...", "");
    try {
      const res = await apiCall("/api/settings/schwab/save", "POST", {
        app_key: document.getElementById("scAppKeyInput").value.trim(),
        app_secret: document.getElementById("scAppSecretInput").value,
        callback_url: document.getElementById("scCallbackUrlInput").value.trim()
      });
      document.getElementById("scAppKeyInput").value = "";
      document.getElementById("scAppSecretInput").value = "";
      applySettingsSnapshotToModal(res.settings);
      setSettingsModalMsg(res.message || "Saved Schwab keys.", "ok");
      await reloadBootstrapMeta(false);
    } catch (e) {
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("scOpenAuthBtn").addEventListener("click", async function() {
    const btn = document.getElementById("scOpenAuthBtn");
    btn.disabled = true;
    setSettingsModalMsg("Generating Schwab OAuth authorization session...", "");
    try {
      const res = await apiCall("/api/settings/schwab/auth-url", "POST", {
        app_key: document.getElementById("scAppKeyInput").value.trim(),
        app_secret: document.getElementById("scAppSecretInput").value,
        callback_url: document.getElementById("scCallbackUrlInput").value.trim(),
        open_browser: true
      });
      document.getElementById("scAppKeyInput").value = "";
      document.getElementById("scAppSecretInput").value = "";
      applySettingsSnapshotToModal(res.settings);
      setSettingsModalMsg(res.message || "Schwab login opened — paste the redirect URL in Step 2.", "ok");
      document.getElementById("scRedirectInput").focus();
      await reloadBootstrapMeta(false);
    } catch (e) {
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("scExchangeCodeBtn").addEventListener("click", async function() {
    const btn = document.getElementById("scExchangeCodeBtn");
    const redIn = document.getElementById("scRedirectInput");
    const pasted = redIn.value.trim();
    if (!pasted) {
      setSettingsModalMsg("Paste the full 127.0.0.1 redirect URL from your browser first.", "warn");
      redIn.focus();
      return;
    }
    btn.disabled = true;
    setSettingsModalMsg("Exchanging authorization code with Schwab...", "");
    try {
      const res = await apiCall("/api/settings/schwab/exchange", "POST", { redirect_url: pasted });
      redIn.value = "";
      applySettingsSnapshotToModal(res.settings);
      setSettingsModalMsg(res.message || "Schwab connected!", "ok");
      await reloadBootstrapMeta(false);
      await refreshCurrentView();
    } catch (e) {
      redIn.value = "";
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("scDisconnectBtn").addEventListener("click", async function() {
    const btn = document.getElementById("scDisconnectBtn");
    btn.disabled = true;
    try {
      const res = await apiCall("/api/settings/schwab/disconnect", "POST", { clear_keys: true });
      applySettingsSnapshotToModal(res.settings);
      setSettingsModalMsg(res.message || "Disconnected Schwab.", "ok");
      await reloadBootstrapMeta(false);
      await refreshCurrentView();
    } catch (e) {
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("wbSaveDiscoverBtn").addEventListener("click", async function() {
    const btn = document.getElementById("wbSaveDiscoverBtn");
    btn.disabled = true;
    setSettingsModalMsg("Verifying Webull HMAC-SHA256 signature & discovering accounts...", "");
    try {
      const res = await apiCall("/api/settings/webull/save", "POST", {
        app_key: document.getElementById("wbAppKeyInput").value.trim(),
        app_secret: document.getElementById("wbAppSecretInput").value
      });
      document.getElementById("wbAppKeyInput").value = "";
      document.getElementById("wbAppSecretInput").value = "";
      applySettingsSnapshotToModal(res.settings);
      setSettingsModalMsg(res.message || "Webull connected!", "ok");
      await reloadBootstrapMeta(false);
      await refreshCurrentView();
    } catch (e) {
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("wbDisconnectBtn").addEventListener("click", async function() {
    const btn = document.getElementById("wbDisconnectBtn");
    btn.disabled = true;
    try {
      const res = await apiCall("/api/settings/webull/disconnect", "POST", {});
      applySettingsSnapshotToModal(res.settings);
      setSettingsModalMsg(res.message || "Disconnected Webull.", "ok");
      await reloadBootstrapMeta(false);
      await refreshCurrentView();
    } catch (e) {
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  function hasUnsavedBrokerInputsInSettings() {
    const ids = ["scAppKeyInput", "scAppSecretInput", "scRedirectInput", "wbAppKeyInput", "wbAppSecretInput"];
    for (let i = 0; i < ids.length; i++) {
      const el = document.getElementById(ids[i]);
      if (el && String(el.value || "").trim()) return true;
    }
    return false;
  }

  document.getElementById("settingsPickCsvFolderBtn").addEventListener("click", async function() {
    const btn = document.getElementById("settingsPickCsvFolderBtn");
    const origLabel = btn.textContent;
    const pickSeq = ++state.folderPickSeq;
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    btn.textContent = "Folder Window Open...";
    setSettingsModalMsg(
      "Select your CSV folder in the popup window — or click 'Type / Paste Path' to enter a folder path directly.",
      "info"
    );
    state.settingsPickInFlightMsg = true;
    try {
      const currentSaved = safeStorageGet(LAST_FOLDER_STORAGE_KEY, "");
      const res = await apiCall("/api/pick-folder", "POST", { initial_dir: currentSaved });
      if (pickSeq !== state.folderPickSeq) return;
      if (res && res.folder_path) {
        safeStorageSet(LAST_FOLDER_STORAGE_KEY, res.folder_path);
        const inp = document.getElementById("csvFolderInput");
        if (inp) inp.value = res.folder_path;
        collapseSettingsManualFolderRow(false);
        renderRememberedFolderInSettings();
        setSettingsModalMsg(
          "Saved local CSV folder (" + maskLocalPathForDisplay(res.folder_path) + "). Click 'Import / Scan CSV...' to scan it.",
          "ok"
        );
      } else if (res && res.timed_out) {
        setSettingsModalMsg(
          "Folder selection window closed after " + (res.timeout_sec || 150) + "s without a selection — try again or click 'Type / Paste Path' to paste your folder path.",
          "warn"
        );
      } else if (res && res.unavailable) {
        setSettingsModalMsg(
          "Native folder dialog unavailable on this Python setup — click 'Type / Paste Path' to enter your folder path directly.",
          "warn"
        );
      } else if (state.settingsPickInFlightMsg) {
        setSettingsModalMsg("", "");
      }
    } catch (e) {
      if (!e || !e.isOffline) {
        if (e && e.code === "folder_picker_busy") {
          setSettingsModalMsg("A folder selection window is already open — check your active monitor or taskbar.", "info");
        } else {
          setSettingsModalMsg("Folder dialog unavailable — click 'Type / Paste Path' to paste your folder path directly.", "warn");
        }
      }
    } finally {
      btn.textContent = origLabel;
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
  });

  document.getElementById("settingsToggleManualFolderBtn").addEventListener("click", function() {
    const wrap = document.getElementById("settingsManualFolderWrap");
    const inp = document.getElementById("settingsManualFolderInput");
    const tog = document.getElementById("settingsToggleManualFolderBtn");
    if (!wrap || !inp || !tog) return;
    const isHidden = wrap.style.display === "none";
    if (isHidden) {
      wrap.style.display = "block";
      tog.setAttribute("aria-expanded", "true");
      inp.value = safeStorageGet(LAST_FOLDER_STORAGE_KEY, "");
      try { inp.focus(); inp.select(); } catch (_) {}
    } else {
      collapseSettingsManualFolderRow(false);
    }
  });

  document.getElementById("settingsCancelManualFolderBtn").addEventListener("click", function() {
    collapseSettingsManualFolderRow(true);
  });

  async function saveManualFolderFromSettings() {
    const inp = document.getElementById("settingsManualFolderInput");
    const saveBtn = document.getElementById("settingsSaveManualFolderBtn");
    const rawVal = String((inp && inp.value) || "").trim();
    if (!rawVal) {
      setSettingsModalMsg("Paste or enter a local folder path first (for example ~/Downloads).", "warn");
      if (inp) {
        try { inp.focus(); } catch (_) {}
      }
      return;
    }
    if (saveBtn) saveBtn.disabled = true;
    try {
      const res = await apiCall("/api/inspect-csv-folder", "POST", { folder_path: rawVal });
      if (!res || !res.exists) {
        if (res && res.relative_rejected) {
          setSettingsModalMsg("Please enter a full folder path (for example ~/Downloads or a full drive path).", "warn");
        } else {
          setSettingsModalMsg("Folder not found on disk — check the path and try again.", "warn");
        }
        return;
      }
      const canonical = String(res.normalized_path || rawVal).trim();
      ++state.folderPickSeq; // Ensure any still-open native dialog cannot overwrite this manual choice
      safeStorageSet(LAST_FOLDER_STORAGE_KEY, canonical);
      const modalInp = document.getElementById("csvFolderInput");
      if (modalInp) modalInp.value = canonical;
      collapseSettingsManualFolderRow(true);
      renderRememberedFolderInSettings();
      if (res.unc_skipped) {
        setSettingsModalMsg(
          "Saved network folder (" + maskLocalPathForDisplay(canonical) + " — not pre-scanned over SMB). Click 'Import / Scan CSV...' when ready.",
          "ok"
        );
      } else {
        setSettingsModalMsg(
          "Saved local CSV folder (" + maskLocalPathForDisplay(canonical) + " — " + formatDetectedCsvCountsText(res) + "). Click 'Import / Scan CSV...' to scan it.",
          "ok"
        );
      }
    } catch (e) {
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      if (saveBtn) saveBtn.disabled = false;
    }
  }

  document.getElementById("settingsSaveManualFolderBtn").addEventListener("click", function() {
    saveManualFolderFromSettings();
  });

  document.getElementById("settingsManualFolderInput").addEventListener("keydown", function(ev) {
    if (ev.key === "Enter") {
      ev.preventDefault();
      saveManualFolderFromSettings();
    } else if (ev.key === "Escape") {
      ev.preventDefault();
      ev.stopPropagation();
      collapseSettingsManualFolderRow(true);
    }
  });

  document.getElementById("settingsOpenImporterBtn").addEventListener("click", function() {
    if (hasUnsavedBrokerInputsInSettings()) {
      setSettingsModalMsg("Save or clear your typed API key fields before switching to the CSV Importer.", "warn");
      return;
    }
    const savedFolder = safeStorageGet(LAST_FOLDER_STORAGE_KEY, "");
    const inp = document.getElementById("csvFolderInput");
    if (savedFolder && inp) {
      inp.value = savedFolder;
    }
    const targetMode = savedFolder ? "folder" : "files";
    closeSettingsModal(false);
    launchImportModalWithMode(targetMode, document.getElementById("openSettingsModalBtn"));
  });

  document.getElementById("clearRememberedFolderBtn").addEventListener("click", function() {
    ++state.folderPickSeq;
    collapseSettingsManualFolderRow(false);
    const pickBtn = document.getElementById("settingsPickCsvFolderBtn");
    if (pickBtn && !pickBtn.disabled) {
      try { pickBtn.focus(); } catch (_) {}
    }
    safeStorageRemove(LAST_FOLDER_STORAGE_KEY);
    const inp = document.getElementById("csvFolderInput");
    if (inp) inp.value = "";
    renderRememberedFolderInSettings();
    setSettingsModalMsg("Cleared remembered CSV import folder.", "ok");
  });

  /* ---------------- OPT-IN AUTO-UPDATER, WHAT'S NEW & SANITIZED BUG REPORTER ---------------- */
  function bindSafeExternalAnchor(el, rawUrl, allowedHost) {
    if (!el) return false;
    try {
      const u = new URL(String(rawUrl || ""));
      if (u.protocol === "https:" && u.hostname.toLowerCase() === allowedHost && !u.username && !u.password) {
        el.setAttribute("href", u.toString());
        return true;
      }
    } catch (_) {}
    el.removeAttribute("href");
    return false;
  }

  function applySupportVisibility(hidden) {
    state.hideSupportPrompt = Boolean(hidden);
    const genCard = document.getElementById("genSupportCard");
    const modFoot = document.getElementById("updateSupportFooter");
    if (genCard) genCard.style.display = state.hideSupportPrompt ? "none" : "block";
    if (modFoot) modFoot.style.display = state.hideSupportPrompt ? "none" : "block";
  }

  async function hideSupportPromptsForever() {
    applySupportVisibility(true);
    try {
      await apiCall("/api/settings/preferences", "POST", { hide_support_prompt: true });
      if (settingsModal && settingsModal.classList.contains("open")) {
        setSettingsModalMsg("Support prompt hidden permanently — enjoy the commission savings!", "ok");
      }
    } catch (e) {
      if (!e || !e.isOffline) showStatus(e.message, "err");
    }
  }

  document.getElementById("hideSupportForeverGenBtn").addEventListener("click", hideSupportPromptsForever);
  document.getElementById("hideSupportForeverModalBtn").addEventListener("click", hideSupportPromptsForever);

  function renderBulletArrayIntoList(ulEl, bullets, emptyFallbackText) {
    if (!ulEl) return;
    ulEl.innerHTML = "";
    const items = Array.isArray(bullets) ? bullets : [];
    if (!items.length) {
      if (emptyFallbackText) {
        const li = document.createElement("li");
        li.textContent = emptyFallbackText;
        ulEl.appendChild(li);
      }
      return;
    }
    items.forEach(function(b) {
      const li = document.createElement("li");
      li.textContent = String(b || "");
      ulEl.appendChild(li);
    });
  }

  function setUpdateProgressBanner(msg, tone) {
    const box = document.getElementById("updateProgressBox");
    const txt = document.getElementById("updateProgressText");
    if (!box || !txt) return;
    if (!msg) {
      box.style.display = "none";
      txt.textContent = "";
      return;
    }
    box.style.display = "block";
    txt.textContent = msg;
    if (tone === "err") {
      box.style.background = "var(--red-bg)";
      box.style.borderColor = "var(--red-border)";
      box.style.color = "var(--red-fg)";
    } else if (tone === "ok") {
      box.style.background = "var(--green-bg)";
      box.style.borderColor = "var(--green-border)";
      box.style.color = "var(--green-fg)";
    } else {
      box.style.background = "rgba(56,189,248,0.1)";
      box.style.borderColor = "rgba(125,211,252,0.35)";
      box.style.color = "var(--accent-sky)";
    }
  }

  function openUpdateOrWhatsNewModal(info, mode) {
    const isUpdate = (mode === "update" && Boolean(info && info.update_available));
    state.latestUpdateInfo = info || null;

    const badge = document.getElementById("updateModalBadge");
    const title = document.getElementById("updateModalTitle");
    const detWrap = document.getElementById("updateDetailedWrap");
    const fbNote = document.getElementById("updateFallbackNote");
    const disBox = document.getElementById("updateDisabledReasonBox");
    const acceptBtn = document.getElementById("acceptUpdateBtn");
    const skipBtn = document.getElementById("skipUpdateVersionBtn");
    const inspectLink = document.getElementById("inspectReleaseGithubLink");

    const verLabel = (info && (info.latest_version || info.version)) || APP_VERSION;
    if (badge) {
      badge.className = isUpdate ? "settings-badge ok" : "settings-badge";
      badge.textContent = isUpdate ? "Update Available" : "Release Notes";
    }
    if (title) {
      title.textContent = isUpdate
        ? ("PnL Journal v" + verLabel + " Is Ready")
        : ("What's New in PnL Journal v" + verLabel);
    }

    const friendly = (info && info.friendly_summary) || [];
    const detailed = (info && info.detailed_summary) || [];
    renderBulletArrayIntoList(
      document.getElementById("updateFriendlyList"),
      friendly,
      "See the GitHub Release page below for complete release details."
    );
    if (detWrap) {
      detWrap.open = false;
      detWrap.style.display = detailed.length ? "block" : "none";
    }
    renderBulletArrayIntoList(document.getElementById("updateDetailedList"), detailed, "");
    if (fbNote) {
      fbNote.style.display = (!friendly.length && !detailed.length) ? "block" : "none";
    }

    if (disBox) {
      const reason = isUpdate ? String((info && info.install_disabled_reason) || "") : "";
      disBox.style.display = reason ? "block" : "none";
      disBox.textContent = reason;
    }
    setUpdateProgressBanner("", "");

    if (acceptBtn) {
      acceptBtn.style.display = isUpdate ? "inline-flex" : "none";
      acceptBtn.disabled = !(isUpdate && info && info.can_auto_install);
    }
    if (skipBtn) {
      skipBtn.style.display = isUpdate ? "inline-flex" : "none";
      skipBtn.disabled = false;
    }
    if (inspectLink) {
      const okUrl = bindSafeExternalAnchor(inspectLink, (info && (info.release_url || info.repo_url)) || "", "github.com");
      inspectLink.style.display = okUrl ? "inline-flex" : "none";
    }
    if (info && info.support_url) {
      bindSafeExternalAnchor(document.getElementById("updateSupportLink"), info.support_url, "buymeacoffee.com");
    }
    if (info && typeof info.hide_support_prompt === "boolean") {
      applySupportVisibility(info.hide_support_prompt);
    } else {
      applySupportVisibility(state.hideSupportPrompt);
    }

    disarmQuitServerBtn();
    updateModal.classList.add("open");
    syncAppInertState();
  }

  function closeUpdateModal() {
    if (state.updatingToVersion) return;
    updateModal.classList.remove("open");
    syncAppInertState();
  }

  document.getElementById("closeUpdateModalTopBtn").addEventListener("click", closeUpdateModal);
  document.getElementById("closeUpdateModalBtn").addEventListener("click", closeUpdateModal);
  updateModal.addEventListener("click", function(ev) {
    if (ev.target === updateModal) closeUpdateModal();
  });

  document.getElementById("updateAvailPill").addEventListener("click", function() {
    if (state.latestUpdateInfo) {
      openUpdateOrWhatsNewModal(state.latestUpdateInfo, "update");
    }
  });

  document.getElementById("openWhatsNewBtn").addEventListener("click", async function() {
    const btn = document.getElementById("openWhatsNewBtn");
    btn.disabled = true;
    try {
      const doc = await apiCall("/api/changelog", "GET");
      openUpdateOrWhatsNewModal(doc, "whats_new");
    } catch (e) {
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("autoCheckUpdatesChk").addEventListener("change", async function(ev) {
    const chk = ev.target;
    const desired = Boolean(chk.checked);
    chk.disabled = true;
    try {
      await apiCall("/api/settings/preferences", "POST", { auto_check_updates: desired });
      const optHint = document.getElementById("genUpdateOptInHint");
      if (optHint) optHint.style.display = "none";
      const statTxt = document.getElementById("genUpdateStatusText");
      if (statTxt) {
        statTxt.textContent = desired
          ? "Opted in: checks GitHub Releases quietly in the background (at most once every 6 hours)."
          : "Off by default — zero background calls unless enabled or checked manually.";
      }
      setSettingsModalMsg(
        desired ? "Enabled background GitHub Release checks." : "Disabled automatic GitHub Release checks.",
        "ok"
      );
    } catch (e) {
      chk.checked = !desired;
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      chk.disabled = false;
    }
  });

  document.getElementById("dismissUpdateOptInHintBtn").addEventListener("click", async function() {
    const optHint = document.getElementById("genUpdateOptInHint");
    if (optHint) optHint.style.display = "none";
    try {
      await apiCall("/api/settings/preferences", "POST", { dismissed_update_optin_hint: true });
    } catch (_) {}
  });

  async function runPassiveStartupUpdateCheck() {
    try {
      const chk = await apiCall("/api/update/check", "POST", { auto: true });
      if (chk && chk.ok && chk.update_available && !chk.is_skipped_version) {
        state.latestUpdateInfo = chk;
        const pill = document.getElementById("updateAvailPill");
        const pillVer = document.getElementById("updateAvailPillVer");
        if (pillVer) pillVer.textContent = "v" + chk.latest_version;
        if (pill) pill.classList.add("visible");
      }
    } catch (_) {
      // Silent by design: passive opt-in update check never interrupts trade review
    }
  }

  document.getElementById("checkUpdatesNowBtn").addEventListener("click", async function() {
    const btn = document.getElementById("checkUpdatesNowBtn");
    btn.disabled = true;
    setSettingsModalMsg("Checking GitHub Releases for verified updates...", "");
    try {
      const chk = await apiCall("/api/update/check", "POST", { auto: false });
      const optHint = document.getElementById("genUpdateOptInHint");
      if (optHint && optHint.style.display !== "none") {
        optHint.style.display = "none";
        apiCall("/api/settings/preferences", "POST", { dismissed_update_optin_hint: true }).catch(function() {});
      }
      if (chk.update_available) {
        state.latestUpdateInfo = chk;
        const pill = document.getElementById("updateAvailPill");
        const pillVer = document.getElementById("updateAvailPillVer");
        if (pillVer) pillVer.textContent = "v" + chk.latest_version;
        if (pill) pill.classList.add("visible");
        setSettingsModalMsg("Update v" + chk.latest_version + " is available!", "ok");
        openUpdateOrWhatsNewModal(chk, "update");
      } else {
        setSettingsModalMsg("You're up to date on PnL Journal v" + (chk.current_version || APP_VERSION) + ".", "ok");
      }
    } catch (e) {
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("skipUpdateVersionBtn").addEventListener("click", async function() {
    const info = state.latestUpdateInfo;
    const ver = (info && info.latest_version) || "";
    if (!ver) {
      closeUpdateModal();
      return;
    }
    const btn = document.getElementById("skipUpdateVersionBtn");
    btn.disabled = true;
    try {
      await apiCall("/api/settings/preferences", "POST", { skipped_release_version: ver });
      const pill = document.getElementById("updateAvailPill");
      if (pill) pill.classList.remove("visible");
      closeUpdateModal();
      showStatus("Skipped update notification for v" + ver + " (you can still install it anytime via Settings > Check for Updates Now).", "");
    } catch (e) {
      if (!e || !e.isOffline) setUpdateProgressBanner(e.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  async function pollUntilUpdatedServerReady(targetVer) {
    const deadline = Date.now() + 38000;
    let sawRestarting = false;
    while (Date.now() < deadline) {
      await new Promise(function(r) { setTimeout(r, 420); });
      const ping = await probeServerPing(1200);
      if (ping && ping.version === targetVer && (!ping.db_id || !SERVER_DB_ID || ping.db_id === SERVER_DB_ID)) {
        setUpdateProgressBanner("PnL Journal v" + targetVer + " is live — reloading dashboard...", "ok");
        stashDirtyDayNoteDraft();
        try { window.sessionStorage.removeItem(CSRF_RELOAD_TS_KEY); } catch (_) {}
        window.location.reload();
        return;
      }
      if (!sawRestarting && ping && ping.version === APP_VERSION) {
        try {
          const st = await fetch("/api/update/status", {
            method: "GET",
            headers: { "X-Journal-Token": CSRF_TOKEN, "Accept": "application/json" },
            cache: "no-store"
          });
          if (st.ok) {
            const doc = await st.json();
            const prog = (doc && doc.progress) || {};
            if (prog.message) setUpdateProgressBanner(prog.message, prog.stage === "error" ? "err" : "");
            if (prog.restarting) sawRestarting = true;
            if (prog.stage === "error" && !prog.running) {
              state.updatingToVersion = "";
              syncQuitServerBtnState();
              document.getElementById("acceptUpdateBtn").disabled = false;
              document.getElementById("skipUpdateVersionBtn").disabled = false;
              document.getElementById("closeUpdateModalBtn").disabled = false;
              return;
            }
          }
        } catch (_) {
          sawRestarting = true;
        }
      }
    }
    state.updatingToVersion = "";
    syncQuitServerBtnState();
    document.getElementById("acceptUpdateBtn").disabled = false;
    document.getElementById("skipUpdateVersionBtn").disabled = false;
    document.getElementById("closeUpdateModalBtn").disabled = false;
    const finalPing = await probeServerPing(1500);
    if (finalPing && finalPing.version === APP_VERSION) {
      setUpdateProgressBanner("Update timed out during handoff and automatically rolled back to v" + APP_VERSION + " (.prev restored).", "err");
    } else {
      setUpdateProgressBanner("Restart is taking longer than expected — refresh this tab in a few seconds or double-click Launch_Journal.bat.", "err");
    }
  }

  document.getElementById("acceptUpdateBtn").addEventListener("click", async function() {
    const info = state.latestUpdateInfo;
    const targetVer = (info && info.latest_version) || "";
    if (!targetVer) return;
    const acceptBtn = document.getElementById("acceptUpdateBtn");
    const skipBtn = document.getElementById("skipUpdateVersionBtn");
    const closeBtn = document.getElementById("closeUpdateModalBtn");

    stashDirtyDayNoteDraft();
    state.updatingToVersion = targetVer;
    syncQuitServerBtnState();
    acceptBtn.disabled = true;
    skipBtn.disabled = true;
    closeBtn.disabled = true;
    setUpdateProgressBanner("Downloading & verifying PnL Journal v" + targetVer + " (SHA-256 + sandbox self-check)...", "");

    try {
      await apiCall("/api/update/apply", "POST", { version: targetVer });
      await pollUntilUpdatedServerReady(targetVer);
    } catch (e) {
      state.updatingToVersion = "";
      syncQuitServerBtnState();
      acceptBtn.disabled = false;
      skipBtn.disabled = false;
      closeBtn.disabled = false;
      setUpdateProgressBanner((e && e.message) || "Could not start update.", "err");
    }
  });

  /* ---------------- PREVIEW-LOCKED SANITIZED BUG REPORT MODAL ---------------- */
  function setBugModalMsg(msg, tone) {
    const el = document.getElementById("bugModalMsg");
    if (!el) return;
    if (!msg) {
      el.style.display = "none";
      el.textContent = "";
      return;
    }
    el.style.display = "block";
    el.textContent = msg;
    if (tone === "ok") {
      el.style.color = "var(--green-fg)";
      el.style.background = "var(--green-bg)";
      el.style.border = "1px solid var(--green-border)";
    } else if (tone === "err") {
      el.style.color = "var(--red-fg)";
      el.style.background = "var(--red-bg)";
      el.style.border = "1px solid var(--red-border)";
    } else {
      el.style.color = "var(--amber-fg)";
      el.style.background = "var(--amber-bg)";
      el.style.border = "1px solid rgba(251, 191, 36, 0.36)";
    }
  }

  async function refreshBugReportPreview() {
    const noteVal = document.getElementById("bugUserNoteInput").value || "";
    const res = await apiCall("/api/bug-report/preview", "POST", { user_note: noteVal });
    state.activePreviewHash = res.preview_hash || "";
    state.activePreviewJson = res.pretty_json || "{}";
    document.getElementById("bugJsonPreviewPre").textContent = state.activePreviewJson;
    const redCount = Number(res.redaction_count || 0);
    const badge = document.getElementById("bugRedactionBadge");
    if (badge) {
      badge.textContent = redCount + (redCount === 1 ? " item auto-redacted" : " items auto-redacted");
    }
    const sendBtn = document.getElementById("sendBugReportNowBtn");
    if (sendBtn) {
      sendBtn.style.display = res.relay_configured ? "inline-flex" : "none";
      sendBtn.disabled = !res.relay_configured;
    }
    if (res.issues_url) {
      bindSafeExternalAnchor(document.getElementById("openGithubIssuesLink"), res.issues_url, "github.com");
    }
    return res;
  }

  async function openBugReportModal(viewLastSentOnly) {
    disarmQuitServerBtn();
    setBugModalMsg("", "");
    const titleEl = document.getElementById("bugModalTitle");
    const noteWrap = document.getElementById("bugNoteWrap");
    const sendBtn = document.getElementById("sendBugReportNowBtn");
    const clrBtn = document.getElementById("clearBugBufferBtn");
    const badge = document.getElementById("bugRedactionBadge");

    bugReportModal.classList.add("open");
    syncAppInertState();

    if (viewLastSentOnly && state.settingsSnap && state.settingsSnap.bug_reporting && state.settingsSnap.bug_reporting.last_sent_report) {
      if (titleEl) titleEl.textContent = "Last Auto-Sent Sanitized Report";
      if (noteWrap) noteWrap.style.display = "none";
      if (sendBtn) sendBtn.style.display = "none";
      if (clrBtn) clrBtn.style.display = "none";
      if (badge) badge.textContent = "Historical auto-sent snapshot";
      const pretty = JSON.stringify(state.settingsSnap.bug_reporting.last_sent_report, null, 2);
      state.activePreviewJson = pretty;
      state.activePreviewHash = "";
      document.getElementById("bugJsonPreviewPre").textContent = pretty;
      return;
    }

    if (titleEl) titleEl.textContent = "Sanitized Bug Report Preview";
    if (noteWrap) noteWrap.style.display = "block";
    if (clrBtn) clrBtn.style.display = "inline-flex";
    document.getElementById("bugUserNoteInput").value = "";
    try {
      await refreshBugReportPreview();
    } catch (e) {
      if (!e || !e.isOffline) setBugModalMsg(e.message, "err");
    }
  }

  function closeBugReportModal() {
    clearTimeout(bugNotePreviewTimer);
    bugReportModal.classList.remove("open");
    syncAppInertState();
  }

  document.getElementById("openBugReportModalBtn").addEventListener("click", function() {
    openBugReportModal(false);
  });
  document.getElementById("viewLastSentBugBtn").addEventListener("click", function() {
    openBugReportModal(true);
  });
  document.getElementById("closeBugModalTopBtn").addEventListener("click", closeBugReportModal);
  document.getElementById("closeBugModalBtn").addEventListener("click", closeBugReportModal);
  bugReportModal.addEventListener("click", function(ev) {
    if (ev.target === bugReportModal) closeBugReportModal();
  });

  document.getElementById("bugUserNoteInput").addEventListener("input", function() {
    clearTimeout(bugNotePreviewTimer);
    bugNotePreviewTimer = setTimeout(function() {
      refreshBugReportPreview().catch(function() {});
    }, 220);
  });

  document.getElementById("copyBugJsonBtn").addEventListener("click", async function() {
    const txt = state.activePreviewJson || document.getElementById("bugJsonPreviewPre").textContent || "{}";
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(txt);
      } else {
        const ta = document.createElement("textarea");
        ta.value = txt;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
      }
      setBugModalMsg("Copied sanitized JSON to clipboard — safe to paste into a GitHub Issue.", "ok");
    } catch (_) {
      setBugModalMsg("Select the JSON preview box above and press Ctrl+C to copy.", "warn");
    }
  });

  document.getElementById("sendBugReportNowBtn").addEventListener("click", async function() {
    const btn = document.getElementById("sendBugReportNowBtn");
    btn.disabled = true;
    setBugModalMsg("Sending preview-locked sanitized report...", "");
    try {
      if (!state.activePreviewHash) {
        await refreshBugReportPreview();
      }
      await apiCall("/api/bug-report/send", "POST", { preview_hash: state.activePreviewHash });
      setBugModalMsg("Sanitized bug report sent — thank you!", "ok");
    } catch (e) {
      if (e && e.code === "preview_stale") {
        await refreshBugReportPreview().catch(function() {});
      }
      if (!e || !e.isOffline) setBugModalMsg(e.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("clearBugBufferBtn").addEventListener("click", async function() {
    const btn = document.getElementById("clearBugBufferBtn");
    btn.disabled = true;
    try {
      await apiCall("/api/bug-report/clear", "POST", {});
      await refreshBugReportPreview();
      const cntEl = document.getElementById("genBugSigCountText");
      if (cntEl) cntEl.textContent = "0 signatures buffered";
      setBugModalMsg("Cleared buffered error signatures.", "ok");
    } catch (e) {
      if (!e || !e.isOffline) setBugModalMsg(e.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("autoDailyBugChk").addEventListener("change", async function(ev) {
    const chk = ev.target;
    const desired = Boolean(chk.checked);
    chk.disabled = true;
    try {
      await apiCall("/api/settings/preferences", "POST", { auto_send_daily_bug_report: desired });
      setSettingsModalMsg(
        desired
          ? "Enabled daily quiet-inbox sanitized error summary (sends only on days when an error occurred)."
          : "Disabled automatic daily error summary.",
        "ok"
      );
    } catch (e) {
      chk.checked = !desired;
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      chk.disabled = false;
    }
  });

  /* ---------------- HYBRID AI COACHING REVIEW (THREAD HANDOFF + DOM MARKDOWN) ---------------- */
  function syncAiRulesDirtyUi() {
    const inp = document.getElementById("aiTradingRulesInput");
    const hint = document.getElementById("aiRulesDirtyHint");
    const discBtn = document.getElementById("discardAiRulesBtn");
    const curVal = inp ? inp.value : "";
    const baseVal = state.aiReview.trading_rules || "";
    state.aiRulesDirty = (curVal !== baseVal);
    if (discBtn) {
      discBtn.style.display = state.aiRulesDirty ? "inline-flex" : "none";
    }
    if (hint && !state.aiRulesDirty && hint.textContent === "Unsaved changes...") {
      hint.textContent = "";
    }
  }

  const AI_CLOUD_HOSTS_DISPLAY = {
    gemini: "generativelanguage.googleapis.com",
    anthropic: "api.anthropic.com",
    openai: "api.openai.com"
  };
  const AI_CLOUD_DATALISTS = {
    gemini: "aiModelsGeminiList",
    anthropic: "aiModelsAnthropicList",
    openai: "aiModelsOpenaiList"
  };
  const AI_CLOUD_MODEL_PRESETS = {
    gemini: ["gemini-4-hydrogen", "gemini-4-neon", "gemini-4-carbon", "gemini-3.8-flash"],
    anthropic: ["claude-sonnet-5-5", "claude-opus-5-5", "claude-haiku-5-5", "claude-fable-5-2"],
    openai: ["gpt-6.2-sol", "gpt-6.2-astra", "gpt-6-luna"]
  };

  function initAiCloudStaticDatalists() {
    Object.keys(AI_CLOUD_DATALISTS).forEach(function(prov) {
      const dl = document.getElementById(AI_CLOUD_DATALISTS[prov]);
      if (!dl) return;
      dl.textContent = "";
      (AI_CLOUD_MODEL_PRESETS[prov] || []).forEach(function(mId) {
        const opt = document.createElement("option");
        opt.value = mId;
        dl.appendChild(opt);
      });
    });
  }

  function resetAiCloudFetchedModelsUi() {
    state.aiCloudModelsFetchSeq += 1;
    const fetchBtn = document.getElementById("aiFetchCloudModelsBtn");
    const modWrap = document.getElementById("aiCloudModelsWrap");
    const modSel = document.getElementById("aiCloudModelsSel");
    const modSt = document.getElementById("aiCloudModelsStatus");
    const fetchedDl = document.getElementById("aiModelsFetchedList");
    const modIn = document.getElementById("aiCloudModelInput");
    const provSel = document.getElementById("aiProviderModeSel");
    if (fetchBtn) fetchBtn.disabled = false;
    if (modWrap) modWrap.style.display = "none";
    if (modSel) modSel.textContent = "";
    if (modSt) modSt.textContent = "";
    if (fetchedDl) fetchedDl.textContent = "";
    if (modIn && provSel && AI_CLOUD_DATALISTS[provSel.value]) {
      modIn.setAttribute("list", AI_CLOUD_DATALISTS[provSel.value]);
    }
  }

  function syncAiCloudFetchedSelectSelection() {
    const modSel = document.getElementById("aiCloudModelsSel");
    const modIn = document.getElementById("aiCloudModelInput");
    if (!modSel || !modIn || modSel.options.length === 0) return;
    const cur = (modIn.value || "").trim();
    let matched = false;
    for (let i = 0; i < modSel.options.length; i++) {
      if (modSel.options[i].value && modSel.options[i].value === cur) {
        matched = true;
        break;
      }
    }
    modSel.value = matched ? cur : "";
  }

  function syncAiCloudPresetChipSelection() {
    const host = document.getElementById("aiCloudPresetChips");
    const modIn = document.getElementById("aiCloudModelInput");
    if (!host || !modIn) return;
    const cur = (modIn.value || "").trim();
    host.querySelectorAll(".ai-model-chip").forEach(function(btn) {
      btn.classList.toggle("active", btn.getAttribute("data-model") === cur);
    });
  }

  function renderAiCloudPresetChips(prov) {
    const host = document.getElementById("aiCloudPresetChips");
    const modIn = document.getElementById("aiCloudModelInput");
    if (!host) return;
    host.textContent = "";
    const presets = AI_CLOUD_MODEL_PRESETS[prov] || [];
    presets.forEach(function(mId) {
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = "ai-model-chip";
      chip.setAttribute("data-model", mId);
      chip.textContent = mId;
      chip.addEventListener("click", function() {
        if (modIn) {
          modIn.value = mId;
          modIn.focus();
        }
        syncAiCloudPresetChipSelection();
        syncAiCloudFetchedSelectSelection();
      });
      host.appendChild(chip);
    });
    syncAiCloudPresetChipSelection();
  }

  function applyAiReviewConfigToState(src) {
    if (!src || typeof src !== "object") return;
    if ("enabled" in src) state.aiReview.enabled = Boolean(src.enabled);
    if ("mask_dollars" in src) state.aiReview.mask_dollars = Boolean(src.mask_dollars);
    if ("preview_before_send" in src) state.aiReview.preview_before_send = Boolean(src.preview_before_send);
    if ("has_trading_rules" in src) state.aiReview.has_trading_rules = Boolean(src.has_trading_rules);
    if ("active_provider" in src) state.aiReview.active_provider = src.active_provider || "handoff";
    if ("active_provider_label" in src) state.aiReview.active_provider_label = src.active_provider_label || "Thread Handoff (Zero Network)";
    if ("active_provider_ready" in src) state.aiReview.active_provider_ready = Boolean(src.active_provider_ready);
    if ("active_model" in src) state.aiReview.active_model = src.active_model || "";
    if ("active_provider_missing_reason" in src) state.aiReview.active_provider_missing_reason = src.active_provider_missing_reason || "";
    if ("config_error" in src) state.aiReview.config_error = src.config_error || "";
    if (src.providers && typeof src.providers === "object") {
      state.aiReview.providers = Object.assign({}, state.aiReview.providers, src.providers);
    }
  }

  function clearAiConfirmState(targetScope) {
    const targets = targetScope === "session" ? ["session"] : (targetScope === "range" ? ["range"] : ["session", "range"]);
    targets.forEach(function(sc) {
      const slot = aiSlot(sc);
      const pfx = aiPrefix(sc);
      slot.confirmPending = false;
      slot.confirmTarget = null;
      const bar = document.getElementById(pfx + "AiConfirmBar");
      const txt = document.getElementById(pfx + "AiConfirmText");
      if (bar) bar.classList.remove("open");
      if (txt) txt.textContent = "";
    });
  }

  function invalidateAiPromptPreviews(targetScope, customNotice) {
    const targets = targetScope === "session" ? ["session"] : (targetScope === "range" ? ["range"] : ["session", "range"]);
    clearAiConfirmState(targetScope);
    targets.forEach(function(sc) {
      const slot = aiSlot(sc);
      const pfx = aiPrefix(sc);
      const hadPreview = Boolean(slot.previewSnap || slot.promptText);
      slot.previewSnap = null;
      slot.promptText = "";
      if (hadPreview) {
        const preEl = document.getElementById(pfx + "AiPromptPre");
        const redEl = document.getElementById(pfx + "AiRedactionStatus");
        if (preEl) {
          preEl.textContent = customNotice || 'Settings or notes changed — click "Preview Prompt" (or "Copy Prompt") to rebuild a fresh prompt.';
        }
        if (redEl) {
          redEl.textContent = "Click Preview to build";
        }
      }
    });
  }

  function updateAiRulesCharCounter() {
    const inp = document.getElementById("aiTradingRulesInput");
    const cnt = document.getElementById("aiRulesCharCount");
    if (!inp || !cnt) return;
    cnt.textContent = fmtInt((inp.value || "").length) + " / 8,000";
  }

  function aiPrefix(scopeType) {
    return scopeType === "session" ? "day" : "stats";
  }

  function aiSlot(scopeType) {
    return scopeType === "session" ? state.aiDay : state.aiStats;
  }

  function setAiDrawerMsg(scopeType, msg, tone) {
    const el = document.getElementById(aiPrefix(scopeType) + "AiDrawerMsg");
    if (!el) return;
    if (!msg) {
      el.style.display = "none";
      el.textContent = "";
      return;
    }
    el.style.display = "block";
    el.textContent = msg;
    if (tone === "ok") {
      el.style.color = "var(--green-fg)";
      el.style.background = "var(--green-bg)";
      el.style.border = "1px solid var(--green-border)";
    } else if (tone === "err") {
      el.style.color = "var(--red-fg)";
      el.style.background = "var(--red-bg)";
      el.style.border = "1px solid var(--red-border)";
    } else {
      el.style.color = "var(--amber-fg)";
      el.style.background = "var(--amber-bg)";
      el.style.border = "1px solid rgba(251, 191, 36, 0.36)";
    }
  }

  function setAiDrawerOpen(scopeType, openBool, byUser) {
    const slot = aiSlot(scopeType);
    const pfx = aiPrefix(scopeType);
    slot.open = Boolean(openBool);
    if (byUser) slot.userToggled = true;
    const bodyEl = document.getElementById(pfx + "AiDrawerBody");
    const btnEl = document.getElementById(pfx + "AiToggleBtn");
    if (bodyEl) bodyEl.classList.toggle("open", slot.open);
    if (btnEl) {
      btnEl.setAttribute("aria-expanded", slot.open ? "true" : "false");
      btnEl.textContent = slot.open ? "Collapse" : "Open AI Review";
    }
  }

  function buildFallbackAiScope(scopeType) {
    if (scopeType === "session") {
      const d = state.selectedDate || state.latestTradeDate || state.todayEt || "";
      const lblParts = [d ? ("Session " + d) : "Session"];
      if (state.symbol) lblParts.push(state.symbol);
      return {
        scope_type: "session",
        date: d,
        year: "",
        from: d,
        to: d,
        account: state.accountFilter || "ALL",
        symbol: state.symbol || "",
        pnl_mode: state.pnlMode || "net",
        scratch_threshold: Number(state.scratchThreshold || 0),
        scope_label: lblParts.join(" · "),
        mask_dollars: Boolean(state.aiReview.mask_dollars),
        prompt_version: 1,
        prompt_hash: ""
      };
    }
    let spanLbl = "All Dates";
    if (state.dateFrom && state.dateTo) {
      spanLbl = state.dateFrom === state.dateTo ? state.dateFrom : (state.dateFrom + " to " + state.dateTo);
    } else if (state.dateFrom) {
      spanLbl = "From " + state.dateFrom;
    } else if (state.dateTo) {
      spanLbl = "Through " + state.dateTo;
    } else if (state.yearFilter && state.yearFilter !== "ALL") {
      spanLbl = "Year " + state.yearFilter;
    }
    const rParts = [spanLbl];
    if (state.symbol) rParts.push(state.symbol);
    return {
      scope_type: "range",
      date: "",
      year: (state.yearFilter && state.yearFilter !== "ALL") ? state.yearFilter : "",
      from: state.dateFrom || "",
      to: state.dateTo || "",
      account: state.accountFilter || "ALL",
      symbol: state.symbol || "",
      pnl_mode: state.pnlMode || "net",
      scratch_threshold: Number(state.scratchThreshold || 0),
      scope_label: rParts.join(" · "),
      mask_dollars: Boolean(state.aiReview.mask_dollars),
      prompt_version: 1,
      prompt_hash: ""
    };
  }

  function previewMatchesActiveView(scopeType, snap) {
    if (!snap || snap.scope_type !== scopeType) return false;
    const cur = buildFallbackAiScope(scopeType);
    if (scopeType === "session") {
      return (
        snap.date === cur.date &&
        snap.account === cur.account &&
        snap.symbol === cur.symbol &&
        snap.pnl_mode === cur.pnl_mode &&
        Math.abs(Number(snap.scratch_threshold || 0) - Number(cur.scratch_threshold || 0)) < 1e-6
      );
    }
    return (
      snap.year === cur.year &&
      snap.from === cur.from &&
      snap.to === cur.to &&
      snap.account === cur.account &&
      snap.symbol === cur.symbol &&
      snap.pnl_mode === cur.pnl_mode &&
      Math.abs(Number(snap.scratch_threshold || 0) - Number(cur.scratch_threshold || 0)) < 1e-6
    );
  }

  function resolveEffectiveSaveScope(scopeType) {
    const slot = aiSlot(scopeType);
    if (slot.latchedSaveScope) {
      return slot.latchedSaveScope;
    }
    if (slot.previewSnap && previewMatchesActiveView(scopeType, slot.previewSnap)) {
      return slot.previewSnap;
    }
    return buildFallbackAiScope(scopeType);
  }

  function updateAiTargetScopeCaption(scopeType) {
    const capEl = document.getElementById(aiPrefix(scopeType) + "AiTargetScopeText");
    if (!capEl) return;
    const eff = resolveEffectiveSaveScope(scopeType);
    capEl.textContent = eff && eff.scope_label ? ("Target: " + eff.scope_label) : "";
  }

  function syncAiEngineUi() {
    const prov = state.aiReview.active_provider || "handoff";
    const ready = Boolean(state.aiReview.active_provider_ready);
    const label = state.aiReview.active_provider_label || "Thread Handoff (Zero Network)";
    const model = state.aiReview.active_model || "";
    const missing = state.aiReview.active_provider_missing_reason || "";
    const isBusy = Boolean(state.aiGenerating);

    const activeBadge = document.getElementById("aiActiveProviderBadge");
    if (activeBadge) {
      if (prov === "handoff") {
        activeBadge.className = "settings-badge ok";
        activeBadge.textContent = "Thread Handoff (Zero Network)";
      } else if (ready) {
        activeBadge.className = "settings-badge ok";
        activeBadge.textContent = label + (model ? (" · " + model) : "");
      } else {
        activeBadge.className = "settings-badge warn";
        activeBadge.textContent = label + " · Setup Needed";
      }
    }

    ["session", "range"].forEach(function(sc) {
      const pfx = aiPrefix(sc);
      const badge = document.getElementById(pfx + "AiEngineBadge");
      const hint = document.getElementById(pfx + "AiEngineHint");
      const genBtn = document.getElementById(pfx + "AiGenerateBtn");
      const confBtn = document.getElementById(pfx + "AiConfirmSendBtn");
      const cancBtn = document.getElementById(pfx + "AiCancelSendBtn");

      if (badge) {
        if (prov === "handoff") {
          badge.className = "settings-badge";
          badge.textContent = "Thread Handoff";
        } else if (ready) {
          badge.className = "settings-badge ok";
          badge.textContent = label + (model ? (" · " + model) : "");
        } else {
          badge.className = "settings-badge warn";
          badge.textContent = label + " (Incomplete)";
        }
      }
      if (hint) {
        if (isBusy) {
          const secs = Math.max(0, Math.floor((Date.now() - state.aiGenStartMs) / 1000));
          hint.textContent =
            state.aiGenScope === sc
              ? ("Generating via " + label + (model ? (" (" + model + ")") : "") + "... " + secs + "s")
              : "Another AI review generation is currently running...";
        } else if (ready) {
          hint.textContent = state.aiReview.preview_before_send
            ? "Preview confirmation ON — click Generate to inspect prompt & destination before sending."
            : "1-click direct generation ready (Thread Handoff Copy/Paste remains below).";
        } else {
          hint.textContent = missing || "Configure Local Ollama/LM Studio or a Cloud API key in AI Settings for 1-click generation.";
        }
      }
      if (genBtn) {
        genBtn.disabled = isBusy;
        if (isBusy && state.aiGenScope === sc) {
          genBtn.textContent = "Generating...";
        } else if (ready) {
          genBtn.textContent = "Generate AI Review";
        } else {
          genBtn.textContent = "Configure AI Provider";
        }
      }
      if (confBtn) confBtn.disabled = isBusy;
      if (cancBtn) cancBtn.disabled = isBusy;
    });
  }

  function renderAiProviderSettingsPanel(selectedProv) {
    const prov = selectedProv || state.aiReview.active_provider || "handoff";
    const handoffP = document.getElementById("aiCfgHandoffPanel");
    const localP = document.getElementById("aiCfgLocalPanel");
    const cloudP = document.getElementById("aiCfgCloudPanel");
    const keyInClear = document.getElementById("aiCloudApiKeyInput");
    if (keyInClear) keyInClear.value = "";
    resetAiCloudFetchedModelsUi();

    const isLocal = prov === "ollama" || prov === "lmstudio";
    const isCloud = prov === "gemini" || prov === "anthropic" || prov === "openai";
    if (handoffP) handoffP.style.display = (!isLocal && !isCloud) ? "block" : "none";
    if (localP) localP.style.display = isLocal ? "block" : "none";
    if (cloudP) cloudP.style.display = isCloud ? "block" : "none";

    const provs = state.aiReview.providers || {};
    if (isLocal) {
      const lp = provs[prov] || {};
      const lblEl = document.getElementById("aiLocalBaseUrlLabel");
      const urlIn = document.getElementById("aiLocalBaseUrlInput");
      const modIn = document.getElementById("aiLocalModelInput");
      const modWrap = document.getElementById("aiLocalModelsWrap");
      const modSt = document.getElementById("aiLocalModelsStatus");
      if (lblEl) {
        lblEl.textContent = prov === "lmstudio" ? "LM Studio Loopback URL" : "Ollama Loopback URL";
      }
      if (urlIn) {
        urlIn.value = lp.base_url || "";
        urlIn.placeholder = prov === "lmstudio" ? "Loopback address (127.0.0.1:1234)" : "Loopback address (127.0.0.1:11434)";
      }
      if (modIn) {
        modIn.value = lp.model || "";
        modIn.placeholder = prov === "lmstudio" ? "e.g. qwen2.5-14b-instruct" : "e.g. llama3.1:8b or qwen2.5:14b";
      }
      if (modWrap) modWrap.style.display = "none";
      if (modSt) modSt.textContent = "";
    } else if (isCloud) {
      const cp = provs[prov] || {};
      const keyBadge = document.getElementById("aiCloudKeyStatusBadge");
      const hostEl = document.getElementById("aiCloudAllowlistHostText");
      const modIn = document.getElementById("aiCloudModelInput");
      const keyIn = document.getElementById("aiCloudApiKeyInput");
      const clearBtn = document.getElementById("aiClearCloudKeyBtn");
      const gemNote = document.getElementById("aiGeminiFreeTierNote");
      if (hostEl) hostEl.textContent = AI_CLOUD_HOSTS_DISPLAY[prov] || "";
      if (modIn) {
        modIn.setAttribute("list", AI_CLOUD_DATALISTS[prov] || "");
        modIn.value = cp.model || "";
      }
      renderAiCloudPresetChips(prov);
      if (keyIn) {
        keyIn.value = "";
        keyIn.placeholder = cp.has_api_key
          ? ("Saved (" + (cp.api_key_masked || "****") + ") - blank keeps key")
          : ("Enter " + formatProviderLabel(prov) + " API key");
      }
      if (keyBadge) {
        if (cp.has_api_key && cp.api_key_valid !== false) {
          keyBadge.className = "settings-badge ok";
          keyBadge.textContent = "Key Saved (" + (cp.api_key_masked || "****") + ")";
        } else if (cp.has_api_key && cp.api_key_valid === false) {
          keyBadge.className = "settings-badge warn";
          keyBadge.textContent = "Key Invalid — Re-enter";
        } else {
          keyBadge.className = "settings-badge";
          keyBadge.textContent = "No Key Saved";
        }
      }
      if (clearBtn) {
        clearBtn.style.display = cp.has_api_key ? "inline-flex" : "none";
      }
      if (gemNote) {
        gemNote.style.display = prov === "gemini" ? "block" : "none";
      }
    }
    syncAiEngineUi();
  }

  function syncAiReviewVisibility() {
    const on = Boolean(state.aiReview.enabled);
    const dayCard = document.getElementById("dayAiReviewCard");
    const statsCard = document.getElementById("statsAiReviewCard");
    if (dayCard) dayCard.style.display = on ? "block" : "none";
    if (statsCard) statsCard.style.display = on ? "block" : "none";
    const privTxt = state.aiReview.mask_dollars ? "PII Stripped · $-Masked (R-Mode)" : "PII Stripped · Raw $";
    ["dayAiPrivacyBadge", "statsAiPrivacyBadge"].forEach(function(id) {
      const b = document.getElementById(id);
      if (b) b.textContent = privTxt;
    });
    syncAiEngineUi();
  }

  // Strictly DOM-node Markdown formatter (zero `innerHTML`, zero `<a href>`, zero `<img>`)
  function appendSafeInlineMarkdown(parentEl, rawLine) {
    const flattened = String(rawLine || "").replace(/!?\[([^\]]{0,240})\]\(([^)\n]{0,400})\)/g, function(_, lbl) {
      return lbl || "";
    });
    let idx = 0;
    const n = flattened.length;
    while (idx < n) {
      const nextTick = flattened.indexOf("`", idx);
      const nextBold = flattened.indexOf("**", idx);
      const nextStar = flattened.indexOf("*", idx);

      let bestPos = -1;
      let bestKind = "";
      if (nextTick >= 0) {
        bestPos = nextTick;
        bestKind = "code";
      }
      if (nextBold >= 0 && (bestPos < 0 || nextBold < bestPos)) {
        bestPos = nextBold;
        bestKind = "bold";
      }
      if (nextStar >= 0 && nextStar !== nextBold && (bestPos < 0 || nextStar < bestPos)) {
        bestPos = nextStar;
        bestKind = "em";
      }

      if (bestPos < 0) {
        parentEl.appendChild(document.createTextNode(flattened.slice(idx)));
        break;
      }
      if (bestPos > idx) {
        parentEl.appendChild(document.createTextNode(flattened.slice(idx, bestPos)));
      }

      if (bestKind === "code") {
        const endTick = flattened.indexOf("`", bestPos + 1);
        if (endTick > bestPos + 1 && (endTick - bestPos) <= 300) {
          const codeEl = document.createElement("code");
          codeEl.textContent = flattened.slice(bestPos + 1, endTick);
          parentEl.appendChild(codeEl);
          idx = endTick + 1;
          continue;
        }
        parentEl.appendChild(document.createTextNode("`"));
        idx = bestPos + 1;
      } else if (bestKind === "bold") {
        const endBold = flattened.indexOf("**", bestPos + 2);
        if (endBold > bestPos + 2 && (endBold - bestPos) <= 400) {
          const strongEl = document.createElement("strong");
          strongEl.textContent = flattened.slice(bestPos + 2, endBold);
          parentEl.appendChild(strongEl);
          idx = endBold + 2;
          continue;
        }
        parentEl.appendChild(document.createTextNode("**"));
        idx = bestPos + 2;
      } else {
        const endStar = flattened.indexOf("*", bestPos + 1);
        if (endStar > bestPos + 1 && (endStar - bestPos) <= 300) {
          const emEl = document.createElement("em");
          emEl.textContent = flattened.slice(bestPos + 1, endStar);
          parentEl.appendChild(emEl);
          idx = endStar + 1;
          continue;
        }
        parentEl.appendChild(document.createTextNode("*"));
        idx = bestPos + 1;
      }
    }
  }

  function renderSafeAiMarkdown(hostEl, mdText) {
    if (!hostEl) return;
    hostEl.textContent = "";
    const src = String(mdText || "").slice(0, 100000).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    const lines = src.split("\n");
    let i = 0;

    while (i < lines.length) {
      const line = lines[i];
      const trimmed = line.trim();

      if (!trimmed) {
        i += 1;
        continue;
      }

      // Fenced code block
      if (trimmed.indexOf("```") === 0) {
        const codeLines = [];
        i += 1;
        while (i < lines.length && lines[i].trim().indexOf("```") !== 0) {
          codeLines.push(lines[i]);
          i += 1;
        }
        if (i < lines.length) i += 1;
        const pre = document.createElement("pre");
        const code = document.createElement("code");
        code.textContent = codeLines.join("\n");
        pre.appendChild(code);
        hostEl.appendChild(pre);
        continue;
      }

      // Horizontal rule
      if (/^(?:-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
        hostEl.appendChild(document.createElement("hr"));
        i += 1;
        continue;
      }

      // Heading (# .. #### -> h3/h4)
      const mHead = /^(#{1,4})\s+(.+)$/.exec(trimmed);
      if (mHead) {
        const hTag = mHead[1].length <= 2 ? "h3" : "h4";
        const hEl = document.createElement(hTag);
        appendSafeInlineMarkdown(hEl, mHead[2].trim());
        hostEl.appendChild(hEl);
        i += 1;
        continue;
      }

      // Compact Markdown table (`| col1 | col2 |` followed by `| --- | --- |`)
      if (
        trimmed.indexOf("|") >= 0 &&
        (i + 1) < lines.length &&
        /^\|?[\s:-]+\|[\s|:-]+$/.test(lines[i + 1].trim())
      ) {
        const parseRow = function(rowStr) {
          let s = rowStr.trim();
          if (s.charAt(0) === "|") s = s.slice(1);
          if (s.charAt(s.length - 1) === "|") s = s.slice(0, -1);
          return s.split("|").map(function(c) { return c.trim(); });
        };
        const headers = parseRow(trimmed);
        i += 2;
        const tbl = document.createElement("table");
        const thead = document.createElement("thead");
        const trH = document.createElement("tr");
        headers.forEach(function(hTxt) {
          const th = document.createElement("th");
          appendSafeInlineMarkdown(th, hTxt);
          trH.appendChild(th);
        });
        thead.appendChild(trH);
        tbl.appendChild(thead);

        const tbody = document.createElement("tbody");
        while (i < lines.length && lines[i].trim().indexOf("|") >= 0) {
          const cells = parseRow(lines[i]);
          const trB = document.createElement("tr");
          for (let cIdx = 0; cIdx < headers.length; cIdx++) {
            const td = document.createElement("td");
            appendSafeInlineMarkdown(td, cells[cIdx] || "");
            trB.appendChild(td);
          }
          tbody.appendChild(trB);
          i += 1;
        }
        tbl.appendChild(tbody);
        hostEl.appendChild(tbl);
        continue;
      }

      // Blockquote
      if (trimmed.charAt(0) === ">") {
        const bqLines = [];
        while (i < lines.length && lines[i].trim().charAt(0) === ">") {
          bqLines.push(lines[i].trim().replace(/^>\s?/, ""));
          i += 1;
        }
        const bq = document.createElement("blockquote");
        appendSafeInlineMarkdown(bq, bqLines.join(" "));
        hostEl.appendChild(bq);
        continue;
      }

      // Unordered list
      if (/^[-*+]\s+/.test(trimmed)) {
        const ul = document.createElement("ul");
        while (i < lines.length && /^[-*+]\s+/.test(lines[i].trim())) {
          const li = document.createElement("li");
          appendSafeInlineMarkdown(li, lines[i].trim().replace(/^[-*+]\s+/, ""));
          ul.appendChild(li);
          i += 1;
        }
        hostEl.appendChild(ul);
        continue;
      }

      // Ordered list
      if (/^\d+[.)]\s+/.test(trimmed)) {
        const ol = document.createElement("ol");
        while (i < lines.length && /^\d+[.)]\s+/.test(lines[i].trim())) {
          const li = document.createElement("li");
          appendSafeInlineMarkdown(li, lines[i].trim().replace(/^\d+[.)]\s+/, ""));
          ol.appendChild(li);
          i += 1;
        }
        hostEl.appendChild(ol);
        continue;
      }

      // Paragraph
      const pLines = [trimmed];
      i += 1;
      while (i < lines.length) {
        const nxt = lines[i].trim();
        if (
          !nxt ||
          nxt.indexOf("```") === 0 ||
          /^(#{1,4})\s+/.test(nxt) ||
          /^[-*+]\s+/.test(nxt) ||
          /^\d+[.)]\s+/.test(nxt) ||
          nxt.charAt(0) === ">" ||
          /^(?:-{3,}|\*{3,}|_{3,})$/.test(nxt)
        ) {
          break;
        }
        pLines.push(nxt);
        i += 1;
      }
      const pEl = document.createElement("p");
      appendSafeInlineMarkdown(pEl, pLines.join(" "));
      hostEl.appendChild(pEl);
    }
  }

  function formatProviderLabel(prov) {
    const p = String(prov || "manual").toLowerCase();
    if (p === "claude" || p === "anthropic") return "Claude";
    if (p === "gemini") return "Gemini";
    if (p === "chatgpt" || p === "openai") return "OpenAI";
    if (p === "ollama") return "Ollama";
    if (p === "lmstudio") return "LM Studio";
    if (p === "local") return "Local LLM";
    return "Saved Review";
  }

  function formatReviewTimestamp(isoUtc) {
    const s = String(isoUtc || "").trim();
    if (!s) return "";
    return s.replace("T", " ").replace("Z", " UTC");
  }

  function buildAiReviewDomCard(scopeType, rev, showScopeBadge) {
    const slot = aiSlot(scopeType);
    const card = document.createElement("div");
    card.className = "ai-review-item";

    const metaRow = document.createElement("div");
    metaRow.className = "ai-review-meta";

    const leftMeta = document.createElement("div");
    leftMeta.style.display = "flex";
    leftMeta.style.alignItems = "center";
    leftMeta.style.gap = "6px";
    leftMeta.style.flexWrap = "wrap";

    const provBadge = document.createElement("span");
    provBadge.className = "settings-badge ok";
    provBadge.textContent = formatProviderLabel(rev.provider);
    leftMeta.appendChild(provBadge);

    if (rev.source === "local" || rev.source === "api") {
      const srcBadge = document.createElement("span");
      srcBadge.className = "settings-badge";
      srcBadge.textContent = rev.source === "local" ? "Local" : "API";
      leftMeta.appendChild(srcBadge);
    }
    if (rev.model) {
      const modBadge = document.createElement("span");
      modBadge.className = "settings-badge num";
      modBadge.textContent = String(rev.model).slice(0, 64);
      leftMeta.appendChild(modBadge);
    }
    if (rev.meta && rev.meta.context_warning) {
      const ctxBadge = document.createElement("span");
      ctxBadge.className = "settings-badge warn";
      ctxBadge.textContent = "Context Check";
      ctxBadge.title = "Ollama reported fewer evaluated prompt tokens than estimated — check model context length if output missed early rules.";
      leftMeta.appendChild(ctxBadge);
    }
    if (rev.meta && rev.meta.truncated) {
      const trBadge = document.createElement("span");
      trBadge.className = "settings-badge warn";
      trBadge.textContent = "Truncated";
      leftMeta.appendChild(trBadge);
    }

    if (showScopeBadge && rev.scope_label) {
      const scBadge = document.createElement("span");
      scBadge.className = "settings-badge";
      scBadge.textContent = rev.scope_label;
      leftMeta.appendChild(scBadge);
    }
    if (rev.mask_dollars) {
      const mBadge = document.createElement("span");
      mBadge.className = "settings-badge";
      mBadge.textContent = "$-Masked";
      leftMeta.appendChild(mBadge);
    }

    const tsSpan = document.createElement("span");
    tsSpan.className = "num";
    tsSpan.style.fontSize = "11px";
    tsSpan.style.color = "var(--text-muted)";
    tsSpan.textContent = formatReviewTimestamp(rev.updated_at_utc || rev.created_at_utc);
    leftMeta.appendChild(tsSpan);

    const rightActs = document.createElement("div");
    rightActs.style.display = "flex";
    rightActs.style.alignItems = "center";
    rightActs.style.gap = "6px";

    if (slot.editingId === rev.review_id) {
      const cancelEditBtn = document.createElement("button");
      cancelEditBtn.type = "button";
      cancelEditBtn.className = "btn btn-subtle";
      cancelEditBtn.style.padding = "3px 8px";
      cancelEditBtn.style.fontSize = "11px";
      cancelEditBtn.textContent = "Cancel";
      cancelEditBtn.addEventListener("click", function() {
        slot.editingId = null;
        renderAiReviewsLists(scopeType);
      });
      rightActs.appendChild(cancelEditBtn);
    } else if (slot.confirmDeleteId === rev.review_id) {
      const confirmBtn = document.createElement("button");
      confirmBtn.type = "button";
      confirmBtn.className = "btn btn-danger-subtle";
      confirmBtn.style.padding = "3px 8px";
      confirmBtn.style.fontSize = "11px";
      confirmBtn.textContent = "Confirm Delete";
      confirmBtn.addEventListener("click", async function() {
        confirmBtn.disabled = true;
        try {
          await apiCall("/api/ai-reviews/delete", "POST", { review_id: rev.review_id });
          slot.confirmDeleteId = null;
          setAiDrawerMsg(scopeType, "Deleted saved review.", "ok");
          await loadAiReviewsForScope(scopeType);
        } catch (e) {
          confirmBtn.disabled = false;
          if (!e || !e.isOffline) setAiDrawerMsg(scopeType, e.message, "err");
        }
      });

      const cancelDelBtn = document.createElement("button");
      cancelDelBtn.type = "button";
      cancelDelBtn.className = "btn btn-subtle";
      cancelDelBtn.style.padding = "3px 8px";
      cancelDelBtn.style.fontSize = "11px";
      cancelDelBtn.textContent = "Cancel";
      cancelDelBtn.addEventListener("click", function() {
        slot.confirmDeleteId = null;
        renderAiReviewsLists(scopeType);
      });
      rightActs.appendChild(confirmBtn);
      rightActs.appendChild(cancelDelBtn);
    } else {
      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn btn-subtle";
      editBtn.style.padding = "3px 8px";
      editBtn.style.fontSize = "11px";
      editBtn.textContent = "Edit";
      editBtn.addEventListener("click", function() {
        slot.confirmDeleteId = null;
        slot.editingId = rev.review_id;
        renderAiReviewsLists(scopeType);
      });

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-danger-subtle";
      delBtn.style.padding = "3px 8px";
      delBtn.style.fontSize = "11px";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", function() {
        slot.editingId = null;
        slot.confirmDeleteId = rev.review_id;
        renderAiReviewsLists(scopeType);
      });

      rightActs.appendChild(editBtn);
      rightActs.appendChild(delBtn);
    }

    metaRow.appendChild(leftMeta);
    metaRow.appendChild(rightActs);
    card.appendChild(metaRow);

    if (slot.editingId === rev.review_id) {
      const editTa = document.createElement("textarea");
      editTa.className = "note-field";
      editTa.rows = 7;
      editTa.style.marginBottom = "8px";
      editTa.style.fontSize = "12.5px";
      editTa.value = rev.review_md || "";
      card.appendChild(editTa);

      const saveRow = document.createElement("div");
      saveRow.style.display = "flex";
      saveRow.style.justifyContent = "flex-end";
      const saveEditBtn = document.createElement("button");
      saveEditBtn.type = "button";
      saveEditBtn.className = "btn";
      saveEditBtn.style.padding = "4px 11px";
      saveEditBtn.style.fontSize = "11.5px";
      saveEditBtn.textContent = "Save Changes";
      saveEditBtn.addEventListener("click", async function() {
        const nextMd = (editTa.value || "").trim();
        if (!nextMd) {
          setAiDrawerMsg(scopeType, "Review text cannot be empty.", "warn");
          return;
        }
        saveEditBtn.disabled = true;
        try {
          await apiCall("/api/ai-reviews/save", "POST", {
            review_id: rev.review_id,
            review_md: nextMd
          });
          slot.editingId = null;
          setAiDrawerMsg(scopeType, "Updated saved coaching review.", "ok");
          await loadAiReviewsForScope(scopeType);
        } catch (e) {
          saveEditBtn.disabled = false;
          if (!e || !e.isOffline) setAiDrawerMsg(scopeType, e.message, "err");
        }
      });
      saveRow.appendChild(saveEditBtn);
      card.appendChild(saveRow);
    } else {
      const mdHost = document.createElement("div");
      mdHost.className = "ai-md-body";
      renderSafeAiMarkdown(mdHost, rev.review_md || "");
      card.appendChild(mdHost);
    }

    return card;
  }

  function renderAiReviewsLists(scopeType) {
    const slot = aiSlot(scopeType);
    const pfx = aiPrefix(scopeType);
    const wrap = document.getElementById(pfx + "AiSavedWrap");
    const listEl = document.getElementById(pfx + "AiSavedList");
    const cntEl = document.getElementById(pfx + "AiSavedCountText");

    const exact = slot.reviews || [];
    const others = (scopeType === "range" && slot.otherReviews) ? slot.otherReviews : [];
    if (cntEl) {
      if (exact.length > 0) {
        cntEl.textContent = exact.length + (exact.length === 1 ? " saved review" : " saved reviews");
      } else if (scopeType === "range" && others.length > 0) {
        cntEl.textContent = "0 for filter · " + others.length + " other saved";
      } else if (scopeType === "range" && Number(slot.totalSessionReviews || 0) > 0) {
        cntEl.textContent = "0 range · " + slot.totalSessionReviews + " session saved";
      } else {
        cntEl.textContent = "0 saved reviews";
      }
    }
    if (wrap && listEl) {
      listEl.textContent = "";
      if (exact.length > 0) {
        wrap.style.display = "block";
        exact.forEach(function(rev) {
          const showBadge = Boolean(rev.symbol_filter || (rev.account_filter && rev.account_filter !== "ALL"));
          listEl.appendChild(buildAiReviewDomCard(scopeType, rev, showBadge));
        });
      } else {
        wrap.style.display = "none";
      }
    }

    if (scopeType === "range") {
      const otherWrap = document.getElementById("statsAiOtherSavedWrap");
      const otherSum = document.getElementById("statsAiOtherSavedSummary");
      const otherList = document.getElementById("statsAiOtherSavedList");
      if (otherWrap && otherList) {
        otherList.textContent = "";
        if (others.length > 0) {
          otherWrap.style.display = "block";
          if (exact.length === 0) {
            otherWrap.open = true;
          }
          if (otherSum) {
            otherSum.textContent = "Other Recent Range Reviews (" + others.length + ")";
          }
          others.forEach(function(rev) {
            otherList.appendChild(buildAiReviewDomCard("range", rev, true));
          });
        } else {
          otherWrap.style.display = "none";
        }
      }
    }
  }

  async function loadAiReviewsForScope(scopeType) {
    if (!state.aiReview.enabled) return;
    const slot = aiSlot(scopeType);
    const pfx = aiPrefix(scopeType);
    const curScope = buildFallbackAiScope(scopeType);
    if (scopeType === "session" && !curScope.date) return;
    const mySeq = ++slot.loadSeq;

    // Clear stale prompt preview when view/filter scope moved away from last preview
    if (slot.previewSnap && !previewMatchesActiveView(scopeType, slot.previewSnap)) {
      invalidateAiPromptPreviews(scopeType, 'Scope changed — click "Preview Prompt" (or "Copy Prompt") to build a fresh Behavioral Coaching Digest.');
    }

    const params = new URLSearchParams();
    params.set("scope_type", scopeType);
    if (scopeType === "session") params.set("date", curScope.date);
    if (curScope.year) params.set("year", curScope.year);
    if (curScope.from) params.set("from", curScope.from);
    if (curScope.to) params.set("to", curScope.to);
    if (curScope.account) params.set("account", curScope.account);
    if (curScope.symbol) params.set("symbol", curScope.symbol);
    params.set("pnl_mode", curScope.pnl_mode);
    params.set("scratch_threshold", String(curScope.scratch_threshold));

    try {
      const res = await apiCall("/api/ai-reviews?" + params.toString(), "GET");
      if (mySeq !== slot.loadSeq) return;
      const prevEditId = slot.editingId;
      slot.reviews = res.reviews || [];
      slot.totalSessionReviews = Number(res.total_session_reviews || 0);
      if (scopeType === "range") {
        slot.otherReviews = res.recent_other_reviews || [];
      }
      const allLoadedIds = (slot.reviews || []).concat(slot.otherReviews || []).map(function(r) { return r.review_id; });
      slot.editingId = (prevEditId && allLoadedIds.indexOf(prevEditId) >= 0) ? prevEditId : null;
      slot.confirmDeleteId = null;
      const scopeBadge = document.getElementById(pfx + "AiScopeBadge");
      if (scopeBadge && res.scope && res.scope.scope_label) {
        scopeBadge.textContent = res.scope.scope_label;
      }
      renderAiReviewsLists(scopeType);
      updateAiTargetScopeCaption(scopeType);

      if (!slot.userToggled) {
        const hasVisibleSaved = (slot.reviews.length + ((scopeType === "range" && slot.otherReviews) ? slot.otherReviews.length : 0)) > 0;
        setAiDrawerOpen(scopeType, hasVisibleSaved, false);
      }
    } catch (e) {
      if (!e || !e.isOffline) setAiDrawerMsg(scopeType, e.message, "err");
    }
  }

  async function copyTextToClipboardSafe(txt) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(txt);
      return true;
    }
    const ta = document.createElement("textarea");
    ta.value = txt;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return Boolean(ok);
  }

  async function generateAiPromptPreview(scopeType, copyAfter) {
    const slot = aiSlot(scopeType);
    const pfx = aiPrefix(scopeType);
    setAiDrawerMsg(scopeType, "", "");

    // Flush unsaved manual session notes first so newly typed notes are included in SQLite digest
    if (scopeType === "session" && state.dayNoteDirty) {
      const flushed = await flushDayNote();
      if (!flushed) {
        setAiDrawerMsg("session", "Could not save your unsaved session note — fix note save before building prompt.", "err");
        return;
      }
    }

    const reqScope = buildFallbackAiScope(scopeType);
    if (scopeType === "session" && !reqScope.date) {
      setAiDrawerMsg("session", "Select a trading session date first.", "warn");
      return;
    }
    const exclChk = document.getElementById(pfx + "AiExcludeNotesChk");
    const excludeNotes = Boolean(exclChk && exclChk.checked);

    const prevBtn = document.getElementById(pfx + "AiPreviewBtn");
    const copyBtn = document.getElementById(pfx + "AiCopyBtn");
    if (prevBtn) prevBtn.disabled = true;
    if (copyBtn) copyBtn.disabled = true;

    try {
      const res = await apiCall("/api/ai-review/prompt", "POST", {
        scope_type: scopeType,
        date: reqScope.date,
        year: reqScope.year,
        from: reqScope.from,
        to: reqScope.to,
        account: reqScope.account,
        symbol: reqScope.symbol,
        pnl_mode: reqScope.pnl_mode,
        scratch_threshold: reqScope.scratch_threshold,
        exclude_notes: excludeNotes
      });

      const priv = res.privacy_status || {};
      const srvScope = res.scope || {};
      const snap = {
        scope_type: scopeType,
        date: reqScope.date,
        year: reqScope.year,
        from: reqScope.from,
        to: reqScope.to,
        account: srvScope.account_filter || reqScope.account,
        symbol: srvScope.symbol_filter || reqScope.symbol,
        pnl_mode: srvScope.pnl_mode || reqScope.pnl_mode,
        scratch_threshold: Number(srvScope.scratch_threshold !== undefined ? srvScope.scratch_threshold : reqScope.scratch_threshold),
        scope_label: srvScope.scope_label || reqScope.scope_label,
        mask_dollars: Boolean(priv.mask_dollars),
        prompt_version: Number(res.prompt_version || 1),
        prompt_hash: String(res.prompt_hash || ""),
        trade_count: Number(res.trade_count || 0),
        approx_tokens: Number(res.approx_tokens || 0),
        redaction_count: Number(priv.redaction_count || 0)
      };
      slot.previewSnap = snap;
      slot.promptText = String(res.prompt_text || "");

      const pasteIn = document.getElementById(pfx + "AiPasteInput");
      if (!pasteIn || !pasteIn.value.trim()) {
        slot.latchedSaveScope = null;
        slot.pendingDraftMeta = null;
      }
      updateAiTargetScopeCaption(scopeType);

      const preEl = document.getElementById(pfx + "AiPromptPre");
      if (preEl) preEl.textContent = slot.promptText;

      const redEl = document.getElementById(pfx + "AiRedactionStatus");
      if (redEl) {
        const rCnt = Number(priv.redaction_count || 0);
        const maskLbl = priv.mask_dollars ? "$-Masked" : "Raw $";
        const noteLbl = priv.notes_excluded ? " · Notes excluded" : "";
        redEl.textContent =
          maskLbl + " · " + rCnt + (rCnt === 1 ? " redaction" : " redactions") + noteLbl + " · ~" + fmtInt(res.approx_tokens || 0) + " tok";
      }

      if (copyAfter) {
        try {
          await copyTextToClipboardSafe(slot.promptText);
          setAiDrawerMsg(
            scopeType,
            "Copied sanitized Behavioral Coaching Prompt to clipboard — paste into your AI thread, then paste the reply on the right.",
            "ok"
          );
        } catch (_) {
          setAiDrawerMsg(scopeType, "Prompt generated — select the preview box and press Ctrl+C to copy.", "warn");
        }
      }
      return res;
    } catch (e) {
      if (!e || !e.isOffline) setAiDrawerMsg(scopeType, e.message, "err");
      return null;
    } finally {
      if (prevBtn) prevBtn.disabled = false;
      if (copyBtn) copyBtn.disabled = false;
    }
  }

  function applyPreviewPayloadToDrawer(scopeType, prevRes) {
    if (!prevRes || typeof prevRes !== "object") return;
    const slot = aiSlot(scopeType);
    const pfx = aiPrefix(scopeType);
    const priv = prevRes.privacy_status || {};
    const srvScope = prevRes.scope || {};
    const curScope = buildFallbackAiScope(scopeType);
    slot.previewSnap = {
      scope_type: scopeType,
      date: curScope.date,
      year: curScope.year,
      from: curScope.from,
      to: curScope.to,
      account: srvScope.account_filter || curScope.account,
      symbol: srvScope.symbol_filter || curScope.symbol,
      pnl_mode: srvScope.pnl_mode || curScope.pnl_mode,
      scratch_threshold: Number(srvScope.scratch_threshold !== undefined ? srvScope.scratch_threshold : curScope.scratch_threshold),
      scope_label: srvScope.scope_label || curScope.scope_label,
      mask_dollars: Boolean(priv.mask_dollars),
      prompt_version: Number(prevRes.prompt_version || 1),
      prompt_hash: String(prevRes.prompt_hash || ""),
      trade_count: Number(prevRes.trade_count || 0),
      approx_tokens: Number(prevRes.approx_tokens || 0),
      redaction_count: Number(priv.redaction_count || 0)
    };
    slot.promptText = String(prevRes.prompt_text || "");
    const preEl = document.getElementById(pfx + "AiPromptPre");
    if (preEl) preEl.textContent = slot.promptText;
    const redEl = document.getElementById(pfx + "AiRedactionStatus");
    if (redEl) {
      const rCnt = Number(priv.redaction_count || 0);
      const maskLbl = priv.mask_dollars ? "$-Masked" : "Raw $";
      const noteLbl = priv.notes_excluded ? " · Notes excluded" : "";
      redEl.textContent =
        maskLbl + " · " + rCnt + (rCnt === 1 ? " redaction" : " redactions") + noteLbl + " · ~" + fmtInt(prevRes.approx_tokens || 0) + " tok";
    }
  }

  function openAiConfirmBar(scopeType) {
    const slot = aiSlot(scopeType);
    const pfx = aiPrefix(scopeType);
    const snap = slot.previewSnap;
    if (!snap || !snap.prompt_hash) return;
    const prov = state.aiReview.active_provider || "handoff";
    const lbl = state.aiReview.active_provider_label || prov;
    const mod = state.aiReview.active_model || "";
    slot.confirmPending = true;
    slot.confirmTarget = {
      provider: prov,
      provider_label: lbl,
      model: mod,
      prompt_hash: snap.prompt_hash
    };
    const bar = document.getElementById(pfx + "AiConfirmBar");
    const txt = document.getElementById(pfx + "AiConfirmText");
    if (txt) {
      const maskNote = snap.mask_dollars ? "$-Masked" : "Raw $";
      const redN = Number(snap.redaction_count || 0);
      const tokN = Number(snap.approx_tokens || 0);
      let msg =
        "Ready to send the sanitized prompt below (" +
        maskNote +
        ", " +
        redN +
        (redN === 1 ? " redaction" : " redactions") +
        ", ~" +
        fmtInt(tokN) +
        " tokens) to " +
        lbl +
        " (" +
        mod +
        ").";
      if (prov === "lmstudio") {
        const minCtx = Math.max(4096, tokN + 2048);
        msg += " LM Studio tip: needs loaded context \u2265 " + fmtInt(minCtx) + " tokens.";
      }
      txt.textContent = msg;
    }
    if (bar) bar.classList.add("open");
    syncAiEngineUi();
  }

  function startAiGenerationUiLock(scopeType) {
    state.aiGenerating = true;
    state.aiGenScope = scopeType;
    state.aiGenStartMs = Date.now();
    if (state.aiGenTimer) clearInterval(state.aiGenTimer);
    state.aiGenTimer = setInterval(function() {
      syncAiEngineUi();
    }, 1000);
    syncAiEngineUi();
  }

  function stopAiGenerationUiLock() {
    state.aiGenerating = false;
    state.aiGenScope = "";
    state.aiGenStartMs = 0;
    if (state.aiGenTimer) {
      clearInterval(state.aiGenTimer);
      state.aiGenTimer = null;
    }
    syncAiEngineUi();
  }

  async function triggerAiReviewGenerateClick(scopeType) {
    if (state.aiGenerating) return;
    if (!state.aiReview.active_provider_ready) {
      openSettingsModal("ai_review");
      return;
    }
    setAiDrawerMsg(scopeType, "", "");
    if (scopeType === "session" && state.dayNoteDirty) {
      const flushed = await flushDayNote();
      if (!flushed) {
        setAiDrawerMsg("session", "Could not save your unsaved session note — fix note save before generating.", "err");
        return;
      }
    }
    if (state.aiReview.preview_before_send) {
      const prevRes = await generateAiPromptPreview(scopeType, false);
      if (!prevRes) return;
      if (Number(prevRes.trade_count || 0) <= 0) {
        clearAiConfirmState(scopeType);
        setAiDrawerMsg(
          scopeType,
          "No closed trades found in this scope — select a session or date range with closed trades first.",
          "warn"
        );
        return;
      }
      openAiConfirmBar(scopeType);
      return;
    }
    await executeAiReviewGeneration(scopeType, false);
  }

  async function executeAiReviewGeneration(scopeType, isConfirmed) {
    if (state.aiGenerating) return;
    const slot = aiSlot(scopeType);
    const pfx = aiPrefix(scopeType);
    setAiDrawerMsg(scopeType, "", "");

    if (scopeType === "session" && state.dayNoteDirty) {
      const flushed = await flushDayNote();
      if (!flushed) {
        setAiDrawerMsg("session", "Could not save your unsaved session note — fix note save before generating.", "err");
        return;
      }
    }

    const reqScope = buildFallbackAiScope(scopeType);
    if (scopeType === "session" && !reqScope.date) {
      setAiDrawerMsg("session", "Select a trading session date first.", "warn");
      return;
    }
    const exclChk = document.getElementById(pfx + "AiExcludeNotesChk");
    const excludeNotes = Boolean(exclChk && exclChk.checked);

    const payload = {
      scope_type: scopeType,
      date: reqScope.date,
      year: reqScope.year,
      from: reqScope.from,
      to: reqScope.to,
      account: reqScope.account,
      symbol: reqScope.symbol,
      pnl_mode: reqScope.pnl_mode,
      scratch_threshold: reqScope.scratch_threshold,
      exclude_notes: excludeNotes,
      expected_provider: (isConfirmed && slot.confirmTarget) ? slot.confirmTarget.provider : (state.aiReview.active_provider || ""),
      expected_model: (isConfirmed && slot.confirmTarget) ? slot.confirmTarget.model : (state.aiReview.active_model || "")
    };
    if (isConfirmed && slot.confirmTarget) {
      payload.expected_prompt_hash = slot.confirmTarget.prompt_hash;
    } else if (state.aiReview.preview_before_send) {
      payload.expected_prompt_hash = (slot.previewSnap && slot.previewSnap.prompt_hash) || "";
    }

    startAiGenerationUiLock(scopeType);
    try {
      const res = await apiCall("/api/ai-review/generate", "POST", payload);
      clearAiConfirmState(scopeType);
      const stillOnScope = previewMatchesActiveView(scopeType, reqScope);
      const elapsedSec = ((Number(res.elapsed_ms || 0)) / 1000).toFixed(1);

      if (res.saved === false && res.draft) {
        const d = res.draft;
        const pasteIn = document.getElementById(pfx + "AiPasteInput");
        const canPlaceInEditor = stillOnScope || !pasteIn || !pasteIn.value.trim();
        if (canPlaceInEditor) {
          if (pasteIn) pasteIn.value = d.review_md || "";
          slot.pendingDraftMeta = {
            source: d.source || "handoff",
            provider: d.provider || "manual",
            model: d.model || "",
            mask_dollars: Boolean(d.mask_dollars),
            prompt_version: Number(d.prompt_version || 1),
            prompt_hash: String(d.prompt_hash || ""),
            meta: (d.meta && typeof d.meta === "object") ? d.meta : {}
          };
          slot.latchedSaveScope = Object.assign({}, reqScope, {
            scope_label: (d.scope && d.scope.scope_label) || reqScope.scope_label,
            mask_dollars: Boolean(d.mask_dollars),
            prompt_version: Number(d.prompt_version || 1),
            prompt_hash: String(d.prompt_hash || "")
          });
          updateAiTargetScopeCaption(scopeType);
        }
        if (stillOnScope) {
          setAiDrawerMsg(scopeType, res.save_warning || "Review generated — click Save Review below to store it.", "warn");
        } else if (canPlaceInEditor) {
          showStatus(
            "AI review for " +
              ((d.scope && d.scope.scope_label) || reqScope.scope_label || scopeType) +
              " could not auto-save to SQLite — it is waiting in the AI Review editor; open the drawer and click Save Review.",
            "warn"
          );
        } else {
          showStatus(
            "AI review for " +
              ((d.scope && d.scope.scope_label) || reqScope.scope_label || scopeType) +
              " could not auto-save (editor already had unsaved text).",
            "warn"
          );
        }
        return;
      }

      if (res.preview && stillOnScope) {
        applyPreviewPayloadToDrawer(scopeType, res.preview);
      }

      const savedRev = res.review || {};
      const revMeta = savedRev.meta || {};
      const provLbl = formatProviderLabel(savedRev.provider || state.aiReview.active_provider);
      const modLbl = savedRev.model ? (" (" + savedRev.model + ")") : "";
      let okMsg = "Generated & saved coaching review via " + provLbl + modLbl + " in " + elapsedSec + "s.";
      let tone = "ok";
      if (revMeta.context_warning) {
        okMsg += " Note: Ollama evaluated fewer prompt tokens than estimated — consider a larger model context if early rules look skipped.";
        tone = "warn";
      } else if (revMeta.truncated) {
        okMsg += " Note: Provider output hit its token limit and may be truncated.";
        tone = "warn";
      }

      if (stillOnScope) {
        setAiDrawerMsg(scopeType, okMsg, tone);
        await loadAiReviewsForScope(scopeType);
      } else {
        showStatus("AI coaching review saved for " + (savedRev.scope_label || reqScope.scope_label) + ".", "ok");
      }
    } catch (e) {
      if (e && e.isOffline) return;
      const errCode = e && e.code;
      const errData = (e && e.data) || {};
      const stillOnScope = previewMatchesActiveView(scopeType, reqScope);
      if (errCode === "provider_changed") {
        if (errData.active_provider) state.aiReview.active_provider = errData.active_provider;
        if (errData.active_provider_label) state.aiReview.active_provider_label = errData.active_provider_label;
        if (errData.active_model !== undefined) state.aiReview.active_model = errData.active_model;
        if (stillOnScope && errData.preview) {
          applyPreviewPayloadToDrawer(scopeType, errData.preview);
          openAiConfirmBar(scopeType);
        } else {
          clearAiConfirmState(scopeType);
        }
        setAiDrawerMsg(scopeType, e.message, "warn");
      } else if (errCode === "prompt_changed") {
        if (stillOnScope && errData.preview) {
          applyPreviewPayloadToDrawer(scopeType, errData.preview);
          openAiConfirmBar(scopeType);
        } else {
          clearAiConfirmState(scopeType);
        }
        setAiDrawerMsg(scopeType, e.message, "warn");
      } else {
        if (stillOnScope) {
          setAiDrawerMsg(scopeType, (e && e.message) || "AI review generation failed.", "err");
        } else {
          showStatus("AI review failed: " + ((e && e.message) || "Unknown error"), "err");
        }
      }
    } finally {
      stopAiGenerationUiLock();
    }
  }

  function syncAiPasteDraftBadge(scopeType) {
    const pfx = aiPrefix(scopeType);
    const ta = document.getElementById(pfx + "AiPasteInput");
    const badge = document.getElementById(pfx + "AiDraftBadge");
    if (!badge) return;
    badge.style.display = (ta && ta.value.trim()) ? "inline-flex" : "none";
  }

  async function savePastedAiReview(scopeType, opts) {
    const slot = aiSlot(scopeType);
    if (slot.savingInFlight) return;
    const isAutoPaste = Boolean(opts && opts.isAutoPaste);
    const pfx = aiPrefix(scopeType);
    const pasteIn = document.getElementById(pfx + "AiPasteInput");
    const provSel = document.getElementById(pfx + "AiProviderSel");
    const saveBtn = document.getElementById(pfx + "AiSaveReviewBtn");
    const rawSubmitted = pasteIn ? pasteIn.value : "";
    const rawMd = rawSubmitted.trim();
    if (!rawMd) {
      if (!isAutoPaste) {
        setAiDrawerMsg(scopeType, "Paste the Markdown coaching response from your AI thread first.", "warn");
      }
      return;
    }
    if (rawMd.length > 100000) {
      setAiDrawerMsg(scopeType, "Review text exceeds 100,000 characters — trim slightly before saving.", "warn");
      return;
    }

    const effScope = resolveEffectiveSaveScope(scopeType);
    if (effScope.scope_type === "session" && !effScope.date) {
      setAiDrawerMsg("session", "No active session date selected.", "err");
      return;
    }

    slot.savingInFlight = true;
    if (saveBtn) saveBtn.disabled = true;
    setAiDrawerMsg(scopeType, isAutoPaste ? "Auto-saving pasted coaching review..." : "Saving coaching review...", "");
    const draftMeta = slot.pendingDraftMeta;
    try {
      await apiCall("/api/ai-reviews/save", "POST", {
        scope_type: effScope.scope_type,
        date: effScope.date,
        year: effScope.year,
        from: effScope.from,
        to: effScope.to,
        account: effScope.account,
        symbol: effScope.symbol,
        pnl_mode: effScope.pnl_mode,
        scratch_threshold: effScope.scratch_threshold,
        source: draftMeta ? draftMeta.source : "handoff",
        provider: draftMeta ? draftMeta.provider : (provSel ? provSel.value : "manual"),
        model: draftMeta ? (draftMeta.model || "") : "",
        mask_dollars: Boolean(draftMeta ? draftMeta.mask_dollars : effScope.mask_dollars),
        prompt_version: Number(draftMeta ? draftMeta.prompt_version : (effScope.prompt_version || 1)),
        prompt_hash: String(draftMeta ? draftMeta.prompt_hash : (effScope.prompt_hash || "")),
        meta: (draftMeta && draftMeta.meta) ? draftMeta.meta : {},
        review_md: rawMd
      });
      // Clear textarea ONLY if user did not paste/type new text while save was in flight (`Claude Q4`)
      if (pasteIn && pasteIn.value === rawSubmitted) {
        pasteIn.value = "";
        slot.latchedSaveScope = null;
        slot.pendingDraftMeta = null;
      }
      clearStashedAiPasteDraft(scopeType);
      syncAiPasteDraftBadge(scopeType);
      updateAiTargetScopeCaption(scopeType);
      setAiDrawerMsg(
        scopeType,
        (isAutoPaste ? "Auto-saved pasted AI coaching review (" : "Saved AI coaching review (") +
          (effScope.scope_label || effScope.scope_type) +
          ") — use Edit or Delete on the card above anytime.",
        "ok"
      );
      await loadAiReviewsForScope(scopeType);
    } catch (e) {
      if (!e || !e.isOffline) setAiDrawerMsg(scopeType, e.message, "err");
    } finally {
      slot.savingInFlight = false;
      if (saveBtn) saveBtn.disabled = false;
    }
  }

  ["session", "range"].forEach(function(scType) {
    const pfx = aiPrefix(scType);
    const slot = aiSlot(scType);

    document.getElementById(pfx + "AiToggleBtn").addEventListener("click", function() {
      setAiDrawerOpen(scType, !slot.open, true);
      updateAiTargetScopeCaption(scType);
    });
    document.getElementById(pfx + "OpenAiSettingsBtn").addEventListener("click", function() {
      openSettingsModal("ai_review");
    });
    document.getElementById(pfx + "AiGenerateBtn").addEventListener("click", function() {
      triggerAiReviewGenerateClick(scType);
    });
    document.getElementById(pfx + "AiConfirmSendBtn").addEventListener("click", function() {
      executeAiReviewGeneration(scType, true);
    });
    document.getElementById(pfx + "AiCancelSendBtn").addEventListener("click", function() {
      clearAiConfirmState(scType);
      setAiDrawerMsg(scType, "Cancelled AI send — prompt stays in the preview box if you want to copy it manually.", "warn");
    });
    document.getElementById(pfx + "AiPreviewBtn").addEventListener("click", function() {
      clearAiConfirmState(scType);
      generateAiPromptPreview(scType, false);
    });
    document.getElementById(pfx + "AiCopyBtn").addEventListener("click", async function() {
      if (slot.promptText && slot.previewSnap && previewMatchesActiveView(scType, slot.previewSnap)) {
        try {
          await copyTextToClipboardSafe(slot.promptText);
          setAiDrawerMsg(
            scType,
            "Copied sanitized Behavioral Coaching Prompt to clipboard — paste into your AI thread, then paste the reply on the right.",
            "ok"
          );
        } catch (_) {
          setAiDrawerMsg(scType, "Select the preview box and press Ctrl+C to copy.", "warn");
        }
      } else {
        await generateAiPromptPreview(scType, true);
      }
    });
    document.getElementById(pfx + "AiExcludeNotesChk").addEventListener("change", function() {
      clearAiConfirmState(scType);
      if (slot.previewSnap) {
        generateAiPromptPreview(scType, false);
      }
    });
    const pasteEl = document.getElementById(pfx + "AiPasteInput");
    const capturePrePasteBlankState = function() {
      const curVal = pasteEl.value || "";
      const allSelected = (
        typeof pasteEl.selectionStart === "number" &&
        typeof pasteEl.selectionEnd === "number" &&
        pasteEl.selectionStart === 0 &&
        pasteEl.selectionEnd === curVal.length &&
        curVal.length > 0
      );
      slot.wasBlankBeforePaste = Boolean(curVal.trim() === "" || allSelected);
    };
    pasteEl.addEventListener("beforeinput", capturePrePasteBlankState);
    pasteEl.addEventListener("paste", capturePrePasteBlankState);
    pasteEl.addEventListener("input", function(ev) {
      const trimmed = pasteEl.value.trim();
      if (!trimmed) {
        slot.latchedSaveScope = null;
        slot.pendingDraftMeta = null;
      } else if (!slot.latchedSaveScope) {
        const baseSnap = (slot.previewSnap && previewMatchesActiveView(scType, slot.previewSnap))
          ? slot.previewSnap
          : buildFallbackAiScope(scType);
        slot.latchedSaveScope = Object.assign({}, baseSnap);
      }
      syncAiPasteDraftBadge(scType);
      updateAiTargetScopeCaption(scType);

      if (ev && ev.inputType === "insertFromPaste" && slot.wasBlankBeforePaste && trimmed) {
        if (trimmed.length > 100000) {
          setAiDrawerMsg(scType, "Pasted text exceeds 100,000 characters — trim slightly and click Save Review.", "warn");
        } else if (slot.promptText && trimmed === slot.promptText.trim()) {
          setAiDrawerMsg(
            scType,
            "That looks like the coaching prompt you just copied — paste your AI's reply instead (or click Save Review to save anyway).",
            "warn"
          );
        } else if (trimmed.length >= 40) {
          savePastedAiReview(scType, { isAutoPaste: true });
        }
      }
    });
    document.getElementById(pfx + "AiSaveReviewBtn").addEventListener("click", function() {
      savePastedAiReview(scType, { isAutoPaste: false });
    });
  });

  // Settings Swing & Ignored Tickers wiring
  document.getElementById("ignoreSwingsChk").addEventListener("change", async function(ev) {
    const chk = ev.target;
    const desired = Boolean(chk.checked);
    chk.disabled = true;
    try {
      const res = await apiCall("/api/swing-rules", "POST", {
        action: "set_ignore_swings",
        enabled: desired
      });
      state.ignoreSwingTrades = desired;
      renderSwingRulesInSettings(res, state.accountsCatalog);
      invalidateAiPromptPreviews("both");
      setSettingsModalMsg(
        desired
          ? "Enabled auto-ignore for overnight / multi-day swing trades."
          : "Disabled auto-ignore for overnight / multi-day swing trades.",
        "ok"
      );
      await reloadBootstrapMeta(false);
      await refreshCurrentView();
    } catch (e) {
      chk.checked = !desired;
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      chk.disabled = false;
    }
  });

  async function submitSettingsIgnoredTicker() {
    const inp = document.getElementById("ignoreTickerInput");
    const scopeSel = document.getElementById("ignoreTickerScopeSel");
    const btn = document.getElementById("addIgnoredTickerBtn");
    const sym = inp ? inp.value.trim().toUpperCase() : "";
    if (!sym) {
      setSettingsModalMsg("Enter a ticker symbol (e.g. VOO) to ignore.", "warn");
      return;
    }
    if (btn) btn.disabled = true;
    try {
      const res = await apiCall("/api/swing-rules", "POST", {
        action: "add_ticker",
        symbol: sym,
        account_scope: scopeSel ? scopeSel.value : "ALL"
      });
      if (inp) inp.value = "";
      renderSwingRulesInSettings(res, state.accountsCatalog);
      invalidateAiPromptPreviews("both");
      setSettingsModalMsg("Added " + sym + " to Always-Ignore Tickers.", "ok");
      await reloadBootstrapMeta(false);
      await refreshCurrentView();
    } catch (e) {
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  document.getElementById("addIgnoredTickerBtn").addEventListener("click", function() {
    submitSettingsIgnoredTicker();
  });
  document.getElementById("ignoreTickerInput").addEventListener("keydown", function(ev) {
    if (ev.key === "Enter") {
      ev.preventDefault();
      submitSettingsIgnoredTicker();
    }
  });

  async function saveAiTradingRulesFromModal(silentSuccess) {
    const inp = document.getElementById("aiTradingRulesInput");
    const btn = document.getElementById("saveAiRulesBtn");
    const hint = document.getElementById("aiRulesDirtyHint");
    if (!inp) return true;
    if (btn) btn.disabled = true;
    try {
      const res = await apiCall("/api/settings/ai-review", "POST", {
        trading_rules: inp.value
      });
      if (res && res.ai_review) {
        state.aiReview.trading_rules = res.ai_review.trading_rules || "";
        state.aiReview.has_trading_rules = Boolean(res.ai_review.has_trading_rules);
      }
      state.aiRulesDirty = false;
      syncAiRulesDirtyUi();
      invalidateAiPromptPreviews("both", 'Playbook rules updated — click "Preview Prompt" (or "Copy Prompt") to rebuild prompt.');
      if (hint) hint.textContent = "Saved \u2713";
      if (!silentSuccess) {
        setSettingsModalMsg("Saved My Trading Rules playbook.", "ok");
      }
      return true;
    } catch (e) {
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
      return false;
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  document.getElementById("aiTradingRulesInput").addEventListener("input", function() {
    updateAiRulesCharCounter();
    syncAiRulesDirtyUi();
    const hint = document.getElementById("aiRulesDirtyHint");
    if (hint && state.aiRulesDirty) hint.textContent = "Unsaved changes...";
  });
  document.getElementById("discardAiRulesBtn").addEventListener("click", function() {
    const inp = document.getElementById("aiTradingRulesInput");
    const hint = document.getElementById("aiRulesDirtyHint");
    if (inp) inp.value = state.aiReview.trading_rules || "";
    updateAiRulesCharCounter();
    syncAiRulesDirtyUi();
    if (hint) hint.textContent = "";
    setSettingsModalMsg("Reverted unsaved Trading Rules edits.", "info");
  });
  document.getElementById("saveAiRulesBtn").addEventListener("click", function() {
    saveAiTradingRulesFromModal(false);
  });

  document.getElementById("aiReviewEnabledChk").addEventListener("change", async function(ev) {
    const chk = ev.target;
    const desired = Boolean(chk.checked);
    chk.disabled = true;
    try {
      const res = await apiCall("/api/settings/ai-review", "POST", { enabled: desired });
      if (res && res.ai_review) {
        applyAiReviewConfigToState(res.ai_review);
      } else {
        state.aiReview.enabled = desired;
      }
      const aiBadge = document.getElementById("aiSettingsStatusBadge");
      if (aiBadge) {
        aiBadge.className = state.aiReview.enabled ? "settings-badge ok" : "settings-badge";
        aiBadge.textContent = state.aiReview.enabled ? "Enabled" : "Off by Default";
      }
      syncAiReviewVisibility();
      if (state.aiReview.enabled) {
        if (state.activeView === "day" && state.selectedDate) {
          await loadAiReviewsForScope("session");
        } else if (state.activeView === "stats") {
          await loadAiReviewsForScope("range");
        }
      }
      setSettingsModalMsg(
        state.aiReview.enabled
          ? "Enabled Hybrid AI Coaching Review drawers in Session Review and Detailed Stats."
          : "Disabled AI Coaching Review (all AI drawers hidden).",
        "ok"
      );
    } catch (e) {
      chk.checked = !desired;
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      chk.disabled = false;
    }
  });

  document.getElementById("aiMaskDollarsChk").addEventListener("change", async function(ev) {
    const chk = ev.target;
    const desired = Boolean(chk.checked);
    chk.disabled = true;
    try {
      const res = await apiCall("/api/settings/ai-review", "POST", { mask_dollars: desired });
      if (res && res.ai_review) {
        applyAiReviewConfigToState(res.ai_review);
      } else {
        state.aiReview.mask_dollars = desired;
      }
      invalidateAiPromptPreviews(
        "both",
        'Privacy mode updated — click "Preview Prompt" (or "Copy Prompt") to rebuild with ' +
          (state.aiReview.mask_dollars ? "masked R-ratios." : "raw dollar values.")
      );
      syncAiReviewVisibility();
      setSettingsModalMsg(
        state.aiReview.mask_dollars
          ? "Enabled dollar masking — prompts will use relative R-multiples, % price moves, and relative sizing."
          : "Disabled dollar masking — prompts will include raw dollar P&L alongside R-multiples.",
        "ok"
      );
    } catch (e) {
      chk.checked = !desired;
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      chk.disabled = false;
    }
  });

  document.getElementById("aiPreviewBeforeSendChk").addEventListener("change", async function(ev) {
    const chk = ev.target;
    const desired = Boolean(chk.checked);
    chk.disabled = true;
    try {
      const res = await apiCall("/api/settings/ai-review", "POST", { preview_before_send: desired });
      if (res && res.ai_review) {
        applyAiReviewConfigToState(res.ai_review);
      } else {
        state.aiReview.preview_before_send = desired;
      }
      clearAiConfirmState("both");
      syncAiEngineUi();
      setSettingsModalMsg(
        state.aiReview.preview_before_send
          ? "Preview confirmation enabled — you will inspect the exact prompt & provider before sending."
          : "Preview confirmation disabled — Generate AI Review will run in 1 click.",
        "ok"
      );
    } catch (e) {
      chk.checked = !desired;
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      chk.disabled = false;
    }
  });

  document.getElementById("aiProviderModeSel").addEventListener("change", async function(ev) {
    const sel = ev.target;
    const chosen = sel.value || "handoff";
    renderAiProviderSettingsPanel(chosen);
    if (chosen === "handoff") {
      sel.disabled = true;
      try {
        const res = await apiCall("/api/settings/ai-review", "POST", { active_provider: "handoff" });
        if (res && res.ai_review) applyAiReviewConfigToState(res.ai_review);
        clearAiConfirmState("both");
        renderAiProviderSettingsPanel("handoff");
        setSettingsModalMsg("Switched AI Execution Engine to Thread Handoff Only (Zero Network).", "ok");
      } catch (e) {
        sel.value = state.aiReview.active_provider || "handoff";
        renderAiProviderSettingsPanel(sel.value);
        if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
      } finally {
        sel.disabled = false;
      }
    }
  });

  document.getElementById("aiFetchLocalModelsBtn").addEventListener("click", async function() {
    const prov = document.getElementById("aiProviderModeSel").value;
    if (prov !== "ollama" && prov !== "lmstudio") return;
    const btn = document.getElementById("aiFetchLocalModelsBtn");
    const urlIn = document.getElementById("aiLocalBaseUrlInput");
    const modSt = document.getElementById("aiLocalModelsStatus");
    const modWrap = document.getElementById("aiLocalModelsWrap");
    const modSel = document.getElementById("aiLocalModelsSel");
    const modIn = document.getElementById("aiLocalModelInput");

    btn.disabled = true;
    if (modSt) modSt.textContent = "Checking local loopback...";
    try {
      const res = await apiCall("/api/ai-review/local-models", "POST", {
        provider: prov,
        base_url: urlIn ? urlIn.value.trim() : ""
      });
      if (document.getElementById("aiProviderModeSel").value !== prov) return;
      const models = Array.isArray(res.models) ? res.models : [];
      if (urlIn && res.base_url) urlIn.value = res.base_url;
      if (modSel) {
        modSel.textContent = "";
        models.forEach(function(mName) {
          const opt = document.createElement("option");
          opt.value = mName;
          opt.textContent = mName;
          modSel.appendChild(opt);
        });
      }
      if (models.length > 0) {
        if (modWrap) modWrap.style.display = "block";
        if (modIn && !modIn.value.trim()) modIn.value = models[0];
        if (modSel && modIn && modIn.value.trim() && models.indexOf(modIn.value.trim()) >= 0) {
          modSel.value = modIn.value.trim();
        }
        if (modSt) modSt.textContent = "Found " + models.length + (models.length === 1 ? " model" : " models") + ".";
        setSettingsModalMsg("Loaded " + models.length + " local model(s) from " + formatProviderLabel(prov) + ".", "ok");
      } else {
        if (modWrap) modWrap.style.display = "none";
        if (modSt) modSt.textContent = "Connected, but no models reported.";
        setSettingsModalMsg(
          prov === "ollama"
            ? "Connected to Ollama, but no models are installed yet (run `ollama pull` first)."
            : "Connected to LM Studio, but no models are currently loaded.",
          "warn"
        );
      }
    } catch (e) {
      if (document.getElementById("aiProviderModeSel").value !== prov) return;
      if (modWrap) modWrap.style.display = "none";
      if (modSt) modSt.textContent = "Offline / unavailable";
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("aiLocalModelsSel").addEventListener("change", function(ev) {
    const modIn = document.getElementById("aiLocalModelInput");
    if (modIn && ev.target && ev.target.value) {
      modIn.value = ev.target.value;
    }
  });

  document.getElementById("aiSaveLocalProviderBtn").addEventListener("click", async function() {
    const prov = document.getElementById("aiProviderModeSel").value;
    if (prov !== "ollama" && prov !== "lmstudio") return;
    const btn = document.getElementById("aiSaveLocalProviderBtn");
    const urlIn = document.getElementById("aiLocalBaseUrlInput");
    const modIn = document.getElementById("aiLocalModelInput");
    btn.disabled = true;
    try {
      const provPayload = {};
      provPayload[prov] = {
        base_url: urlIn ? urlIn.value.trim() : "",
        model: modIn ? modIn.value.trim() : ""
      };
      const res = await apiCall("/api/settings/ai-review", "POST", {
        active_provider: prov,
        providers: provPayload
      });
      if (res && res.ai_review) applyAiReviewConfigToState(res.ai_review);
      clearAiConfirmState("both");
      renderAiProviderSettingsPanel(prov);
      if (state.aiReview.active_provider_ready) {
        setSettingsModalMsg(
          "Saved " + formatProviderLabel(prov) + " local execution engine (" + state.aiReview.active_model + ").",
          "ok"
        );
      } else {
        setSettingsModalMsg(
          "Saved partial " + formatProviderLabel(prov) + " settings — " + (state.aiReview.active_provider_missing_reason || "enter a model name to finish setup."),
          "warn"
        );
      }
    } catch (e) {
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("aiCloudModelInput").addEventListener("input", function() {
    syncAiCloudPresetChipSelection();
    syncAiCloudFetchedSelectSelection();
  });

  document.getElementById("aiFetchCloudModelsBtn").addEventListener("click", async function() {
    const prov = document.getElementById("aiProviderModeSel").value;
    if (prov !== "gemini" && prov !== "anthropic" && prov !== "openai") return;
    const btn = document.getElementById("aiFetchCloudModelsBtn");
    const keyIn = document.getElementById("aiCloudApiKeyInput");
    const modIn = document.getElementById("aiCloudModelInput");
    const modSt = document.getElementById("aiCloudModelsStatus");
    const modWrap = document.getElementById("aiCloudModelsWrap");
    const modSel = document.getElementById("aiCloudModelsSel");
    const fetchedDl = document.getElementById("aiModelsFetchedList");

    const seq = ++state.aiCloudModelsFetchSeq;
    btn.disabled = true;
    if (modSt) modSt.textContent = "Fetching available models...";
    try {
      const payload = { provider: prov };
      const rawKey = keyIn ? keyIn.value : "";
      if (rawKey.trim()) {
        payload.api_key = rawKey;
      }
      const res = await apiCall("/api/ai-review/cloud-models", "POST", payload);
      if (state.aiCloudModelsFetchSeq !== seq || document.getElementById("aiProviderModeSel").value !== prov) {
        return;
      }
      const models = Array.isArray(res.models) ? res.models : [];
      if (modSel) {
        modSel.textContent = "";
        const ph = document.createElement("option");
        ph.value = "";
        ph.textContent = "-- Choose a fetched model (" + models.length + " found) --";
        modSel.appendChild(ph);
        models.forEach(function(item) {
          const mId = item && typeof item.id === "string" ? item.id : "";
          if (!mId) return;
          const dn = item && typeof item.display_name === "string" ? item.display_name : "";
          const opt = document.createElement("option");
          opt.value = mId;
          opt.textContent = (dn && dn !== mId) ? (mId + " — " + dn) : mId;
          modSel.appendChild(opt);
        });
      }
      if (fetchedDl) {
        fetchedDl.textContent = "";
        models.forEach(function(item) {
          const mId = item && typeof item.id === "string" ? item.id : "";
          if (!mId) return;
          const opt = document.createElement("option");
          opt.value = mId;
          fetchedDl.appendChild(opt);
        });
      }
      if (models.length > 0) {
        if (modWrap) modWrap.style.display = "block";
        if (modIn) modIn.setAttribute("list", "aiModelsFetchedList");
        // Never auto-fill models[0] on paid cloud providers; pre-select only if current input matches.
        syncAiCloudFetchedSelectSelection();
        if (modSt) {
          modSt.textContent =
            "Found " + models.length + (models.length === 1 ? " model" : " models") +
            (res.truncated_catalog ? " (partial)" : "") + ".";
        }
        if (res.key_source === "request") {
          setSettingsModalMsg(
            "Loaded " + models.length + " available " + formatProviderLabel(prov) +
            " model(s) using the entered key — pick a model and click Save Cloud Engine to save your key.",
            "ok"
          );
        } else {
          setSettingsModalMsg(
            "Loaded " + models.length + " available " + formatProviderLabel(prov) + " model(s) for your saved key.",
            "ok"
          );
        }
      } else {
        if (modWrap) modWrap.style.display = "none";
        if (modIn) modIn.setAttribute("list", AI_CLOUD_DATALISTS[prov] || "");
        if (modSt) modSt.textContent = "No chat-ready models matched.";
        setSettingsModalMsg(
          "Connected to " + formatProviderLabel(prov) +
          ", but no chat-ready models matched the filter — you can still type a model ID manually.",
          "warn"
        );
      }
    } catch (e) {
      if (state.aiCloudModelsFetchSeq !== seq || document.getElementById("aiProviderModeSel").value !== prov) {
        return;
      }
      if (modWrap) modWrap.style.display = "none";
      if (modSel) modSel.textContent = "";
      if (fetchedDl) fetchedDl.textContent = "";
      if (modIn) modIn.setAttribute("list", AI_CLOUD_DATALISTS[prov] || "");
      if (modSt) modSt.textContent = "Fetch failed";
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      if (state.aiCloudModelsFetchSeq === seq) {
        btn.disabled = false;
      }
    }
  });

  document.getElementById("aiCloudModelsSel").addEventListener("change", function(ev) {
    const modIn = document.getElementById("aiCloudModelInput");
    if (modIn && ev.target && ev.target.value) {
      modIn.value = ev.target.value;
      syncAiCloudPresetChipSelection();
    }
  });

  document.getElementById("aiSaveCloudProviderBtn").addEventListener("click", async function() {
    const prov = document.getElementById("aiProviderModeSel").value;
    if (prov !== "gemini" && prov !== "anthropic" && prov !== "openai") return;
    const btn = document.getElementById("aiSaveCloudProviderBtn");
    const modIn = document.getElementById("aiCloudModelInput");
    const keyIn = document.getElementById("aiCloudApiKeyInput");
    btn.disabled = true;
    try {
      const entry = {
        model: modIn ? modIn.value.trim() : ""
      };
      const rawKey = keyIn ? keyIn.value : "";
      if (rawKey.trim()) {
        entry.api_key = rawKey;
      }
      const provPayload = {};
      provPayload[prov] = entry;
      const res = await apiCall("/api/settings/ai-review", "POST", {
        active_provider: prov,
        providers: provPayload
      });
      if (keyIn) keyIn.value = "";
      if (res && res.ai_review) applyAiReviewConfigToState(res.ai_review);
      clearAiConfirmState("both");
      renderAiProviderSettingsPanel(prov);
      if (state.aiReview.active_provider_ready) {
        setSettingsModalMsg(
          "Saved " + formatProviderLabel(prov) + " BYOK engine (" + state.aiReview.active_model + ").",
          "ok"
        );
      } else {
        setSettingsModalMsg(
          "Saved partial " + formatProviderLabel(prov) + " settings — " + (state.aiReview.active_provider_missing_reason || "finish setup before generating."),
          "warn"
        );
      }
    } catch (e) {
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("aiClearCloudKeyBtn").addEventListener("click", async function() {
    const prov = document.getElementById("aiProviderModeSel").value;
    if (prov !== "gemini" && prov !== "anthropic" && prov !== "openai") return;
    const btn = document.getElementById("aiClearCloudKeyBtn");
    const keyIn = document.getElementById("aiCloudApiKeyInput");
    btn.disabled = true;
    try {
      const provPayload = {};
      provPayload[prov] = { clear_api_key: true };
      const res = await apiCall("/api/settings/ai-review", "POST", {
        providers: provPayload
      });
      if (keyIn) keyIn.value = "";
      if (res && res.ai_review) applyAiReviewConfigToState(res.ai_review);
      clearAiConfirmState("both");
      renderAiProviderSettingsPanel(prov);
      setSettingsModalMsg("Cleared saved " + formatProviderLabel(prov) + " API key.", "ok");
    } catch (e) {
      if (!e || !e.isOffline) setSettingsModalMsg(e.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  /* ---------------- TOPBAR QUIT SERVER (2-CLICK INLINE CONFIRM + UNSAVED PREFLIGHT) ---------------- */
  function collectUnsavedQuitBlockers() {
    const blockers = [];
    const dayPaste = document.getElementById("dayAiPasteInput");
    if (
      (dayPaste && String(dayPaste.value || "").trim()) ||
      (state.aiDay && (state.aiDay.pendingDraftMeta || state.aiDay.editingId !== null))
    ) {
      blockers.push("unsaved Session AI review draft");
    }
    const statsPaste = document.getElementById("statsAiPasteInput");
    if (
      (statsPaste && String(statsPaste.value || "").trim()) ||
      (state.aiStats && (state.aiStats.pendingDraftMeta || state.aiStats.editingId !== null))
    ) {
      blockers.push("unsaved Detailed Stats AI review draft");
    }
    const aiKeyIn = document.getElementById("aiCloudApiKeyInput");
    if (hasUnsavedBrokerInputsInSettings() || (aiKeyIn && String(aiKeyIn.value || "").trim())) {
      blockers.push("unsaved API key fields in Settings");
    }
    if (state.aiRulesDirty && state.aiReview && state.aiReview.config_error) {
      blockers.push("unsaved Trading Rules (config file has an error)");
    }
    return blockers;
  }

  document.getElementById("quitServerBtn").addEventListener("click", async function() {
    if (state.serverStopped || state.quitBusy || state.shuttingDown || state.updatingToVersion) return;
    if (!state.quitArmMode) {
      armQuitServerBtn("confirm");
      return;
    }
    // 500ms arm cooldown prevents accidental double-click or held Enter/Space kills
    if ((Date.now() - state.quitArmedAtMs) < 500) {
      return;
    }

    const forceQuit = state.quitArmMode === "force";
    if (state.quitArmTimer) {
      clearTimeout(state.quitArmTimer);
      state.quitArmTimer = null;
    }
    state.quitArmMode = "";
    state.quitArmedAtMs = 0;
    state.quitBusy = true;

    const btn = document.getElementById("quitServerBtn");
    if (btn) {
      btn.classList.remove("armed", "force-armed");
      btn.textContent = "Stopping...";
      btn.disabled = true;
    }

    if (!forceQuit) {
      const blockers = collectUnsavedQuitBlockers();
      if (blockers.length > 0) {
        state.quitBusy = false;
        armQuitServerBtn("force");
        showStatus(
          "Unsaved changes (" + blockers.join(", ") + ") would be lost on reload — save or clear them first, or click 'Quit Anyway?' to stop without saving.",
          "warn"
        );
        return;
      }
      if (state.dayNoteDirty && state.loadedNoteDate) {
        const okNote = await flushDayNote();
        if (state.serverStopped) return;
        if (state.updatingToVersion) {
          state.quitBusy = false;
          disarmQuitServerBtn();
          return;
        }
        if (!okNote) {
          state.quitBusy = false;
          armQuitServerBtn("force");
          showStatus(
            "Could not save your daily session note before quitting — fix/retry saving, or click 'Quit Anyway?' to stop without saving.",
            "err"
          );
          return;
        }
      }
      if (state.aiRulesDirty) {
        const okRules = await saveAiTradingRulesFromModal(true);
        if (state.serverStopped) return;
        if (state.updatingToVersion) {
          state.quitBusy = false;
          disarmQuitServerBtn();
          return;
        }
        if (!okRules) {
          state.quitBusy = false;
          armQuitServerBtn("force");
          showStatus(
            "Could not save your Trading Rules before quitting — check Settings > AI Review, or click 'Quit Anyway?' to stop without saving.",
            "err"
          );
          return;
        }
      }
    }

    state.shuttingDown = true;
    try {
      await apiCall("/api/shutdown", "POST", {});
      state.stoppedByUser = true;
      enterOfflineState();
    } catch (e) {
      if ((e && e.isOffline) || (e && e.status === 200 && !e.data)) {
        // Server went offline / closed socket after accepting shutdown
        state.stoppedByUser = true;
        enterOfflineState();
      } else {
        state.shuttingDown = false;
        state.quitBusy = false;
        disarmQuitServerBtn();
        showStatus(
          (e && e.message) || "Cannot shut down the server right now.",
          e && e.status === 409 ? "warn" : "err"
        );
      }
    }
  });

  document.addEventListener("click", function(ev) {
    if (!state.quitArmMode || state.quitBusy || state.shuttingDown) return;
    const btn = document.getElementById("quitServerBtn");
    if (btn && !btn.contains(ev.target)) {
      disarmQuitServerBtn();
    }
  });

  /* ---------------- OFFLINE RECONNECT & MODAL ESCAPE WIRING ---------------- */
  document.getElementById("openMismatchedDbBtn").addEventListener("click", function() {
    try { window.sessionStorage.removeItem(CSRF_RELOAD_TS_KEY); } catch (_) {}
    window.location.reload();
  });

  document.addEventListener("visibilitychange", function() {
    if (!state.serverStopped) return;
    if (document.hidden) {
      if (state.offlinePollTimer) {
        clearTimeout(state.offlinePollTimer);
        state.offlinePollTimer = null;
      }
    } else {
      checkOfflineReconnect();
    }
  });

  document.addEventListener("keydown", function(ev) {
    if (ev.key !== "Escape" || state.serverStopped) return;
    if (dismissTopLayer(true)) {
      ev.preventDefault();
    }
  });

  async function restoreStashedDayNoteDraftIfAny() {
    let parsed = null;
    try {
      const raw = window.sessionStorage.getItem(DRAFT_STORAGE_KEY);
      if (!raw) return false;
      parsed = JSON.parse(raw);
    } catch (_) {
      return false;
    }
    if (!parsed || !parsed.date) return false;
    if (parsed.db_id && SERVER_DB_ID && parsed.db_id !== SERVER_DB_ID) return false;
    if (parsed.ts && (Date.now() - Number(parsed.ts)) > 43200000) {
      clearStashedDayNoteDraft(null);
      return false;
    }
    try {
      const opened = await openDayView(parsed.date);
      if (!opened) return false;
      document.getElementById("dayNotesInput").value = parsed.notes || "";
      document.getElementById("dayTagsInput").value = parsed.tags || "";
      document.getElementById("dayMoodInput").value = parsed.mood_discipline || "";
      state.noteEditSeq += 1;
      state.dayNoteDirty = true;
      const statusEl = document.getElementById("dayNoteSaveStatus");
      if (statusEl) statusEl.textContent = "Restored draft — saving...";
      const saved = await persistDayNote();
      if (saved) {
        showStatus("Reconnected and saved your restored session note for " + parsed.date + ".", "ok");
      }
      return true;
    } catch (_) {
      return false;
    }
  }

  async function restoreStashedAiPasteDraftsIfAny() {
    let parsed = null;
    try {
      const raw = window.sessionStorage.getItem(AI_PASTE_DRAFT_STORAGE_KEY);
      if (!raw) return false;
      parsed = JSON.parse(raw);
    } catch (_) {
      return false;
    }
    if (!parsed || !parsed.drafts || typeof parsed.drafts !== "object") return false;
    if (parsed.db_id && SERVER_DB_ID && parsed.db_id !== SERVER_DB_ID) return false;
    if (parsed.ts && (Date.now() - Number(parsed.ts)) > 43200000) {
      clearStashedAiPasteDraft(null);
      return false;
    }
    let restoredAny = false;
    try {
      for (const sc of ["range", "session"]) {
        const d = parsed.drafts[sc];
        if (!d || !d.text || !String(d.text).trim()) continue;
        const pfx = sc === "session" ? "day" : "stats";
        const slot = sc === "session" ? state.aiDay : state.aiStats;
        if (sc === "session" && d.selectedDate) {
          await openDayView(d.selectedDate);
        } else if (sc === "range" && d.activeView === "stats") {
          const ok = await loadDetailedStats();
          if (ok) switchView("stats");
        }
        const ta = document.getElementById(pfx + "AiPasteInput");
        const provSel = document.getElementById(pfx + "AiProviderSel");
        if (ta) ta.value = d.text;
        if (provSel && d.provider) provSel.value = d.provider;
        slot.latchedSaveScope = d.latchedSaveScope || buildFallbackAiScope(sc);
        slot.pendingDraftMeta = d.pendingDraftMeta || null;
        syncAiPasteDraftBadge(sc);
        updateAiTargetScopeCaption(sc);
        if (state.aiReview.enabled) {
          setAiDrawerOpen(sc, true, true);
          const trimmedDraft = String(d.text || "").trim();
          const isPromptEcho = Boolean(slot.promptText && trimmedDraft === slot.promptText.trim());
          if (trimmedDraft.length >= 40 && trimmedDraft.length <= 100000 && !isPromptEcho) {
            await savePastedAiReview(sc, { isAutoPaste: true });
          }
        }
        restoredAny = true;
      }
    } catch (_) {}
    return restoredAny;
  }

  // Initial load
  (async function init() {
    const initSeq = state.navActionSeq;
    const initialHist = getLiveHistoryEntry();
    const initialHash = parseNavHash(window.location.hash);
    state.navSid = initialHist ? initialHist.sid : mintNavSessionId();
    try {
      applyWeekModeButtons();
      initAiCloudStaticDatalists();
      const boot = await reloadBootstrapMeta(true);
      syncFilterBarHighlights();

      const restoredNote = await restoreStashedDayNoteDraftIfAny();
      const restoredAi = await restoreStashedAiPasteDraftsIfAny();
      const restoredDraft = Boolean(restoredNote || restoredAi);

      let restoreInitialScroll = false;
      if (state.navActionSeq === initSeq) {
        if (restoredDraft) {
          if (state.activeView === "day" && isValidIsoDate(state.selectedDate)) {
            state.calYear = Number(state.selectedDate.slice(0, 4));
            state.calMonth = Number(state.selectedDate.slice(5, 7));
          } else if (state.activeView === "calendar") {
            await loadCalendar(initSeq);
          }
          if (state.navActionSeq === initSeq) {
            const keepFromCal = Boolean(
              initialHist &&
              initialHist.view === "day" &&
              state.activeView === "day" &&
              initialHist.date === state.selectedDate &&
              initialHist.fromCal
            );
            commitNavHistory("replace", {
              view: state.activeView,
              date: state.selectedDate,
              calYear: state.calYear,
              calMonth: state.calMonth,
              fromCal: keepFromCal,
              scrollY: 0
            });
          }
        } else {
          const initTarget = initialHist || initialHash;
          let loadedInitial = false;
          if (initTarget && initTarget.view === "day" && isValidIsoDate(initTarget.date)) {
            if (isValidYearMonth(initTarget.calYear, initTarget.calMonth)) {
              state.calYear = Number(initTarget.calYear);
              state.calMonth = Number(initTarget.calMonth);
            } else {
              state.calYear = Number(initTarget.date.slice(0, 4));
              state.calMonth = Number(initTarget.date.slice(5, 7));
            }
            try {
              loadedInitial = await openDayView(initTarget.date, initSeq);
            } catch (_) {
              loadedInitial = false;
            }
            if (loadedInitial && state.navActionSeq === initSeq) {
              const initScroll = initialHist ? initialHist.scrollY : 0;
              commitNavHistory("replace", {
                view: "day",
                date: state.selectedDate,
                calYear: state.calYear,
                calMonth: state.calMonth,
                fromCal: Boolean(initialHist && initialHist.fromCal),
                scrollY: initScroll
              });
              restoreInitialScroll = Boolean(initialHist && initScroll > 0);
            }
          } else if (initTarget && initTarget.view === "stats") {
            try {
              const ok = await loadDetailedStats(initSeq);
              if (ok && state.navActionSeq === initSeq) {
                switchView("stats");
                loadedInitial = true;
              }
            } catch (_) {
              loadedInitial = false;
            }
            if (loadedInitial && state.navActionSeq === initSeq) {
              const initScroll = initialHist ? initialHist.scrollY : 0;
              commitNavHistory("replace", {
                view: "stats",
                calYear: state.calYear,
                calMonth: state.calMonth,
                scrollY: initScroll
              });
              restoreInitialScroll = Boolean(initialHist && initScroll > 0);
            }
          } else if (initTarget && initTarget.view === "calendar" && isValidYearMonth(initTarget.calYear, initTarget.calMonth)) {
            state.calYear = Number(initTarget.calYear);
            state.calMonth = Number(initTarget.calMonth);
          }

          if (!loadedInitial && state.navActionSeq === initSeq) {
            if (!isValidYearMonth(state.calYear, state.calMonth)) {
              const anchor = state.latestTradeDate || state.todayEt;
              if (anchor && isValidIsoDate(anchor)) {
                state.calYear = Number(anchor.slice(0, 4));
                state.calMonth = Number(anchor.slice(5, 7));
              } else {
                const nowDt = new Date();
                state.calYear = Math.max(2000, Math.min(2100, nowDt.getFullYear()));
                state.calMonth = nowDt.getMonth() + 1;
              }
            }
            const calOk = await loadCalendar(initSeq);
            if (calOk && state.navActionSeq === initSeq) {
              switchView("calendar");
              const initScroll = (initialHist && initialHist.view === "calendar") ? initialHist.scrollY : 0;
              commitNavHistory("replace", {
                view: "calendar",
                calYear: state.calYear,
                calMonth: state.calMonth,
                scrollY: initScroll
              });
              restoreInitialScroll = Boolean(initialHist && initialHist.view === "calendar" && initScroll > 0);
            }
          }
        }
      }

      if (restoreInitialScroll && initialHist && state.navActionSeq === initSeq) {
        applyPostNavScroll(initialHist.scrollY);
      }

      if (!boot.has_trades && !restoredDraft) {
        const welcomeMsg = boot.broker_sync_configured
          ? "Welcome to PnL Journal! Click 'Import CSV / Folder' to upload Thinkorswim or Webull CSVs, or click 'Sync Now' to pull recent trades."
          : "Welcome to PnL Journal! Click 'Import CSV / Folder' to drop Thinkorswim or Webull CSVs (or try sample_trades.csv), or open 'Settings' for optional broker sync.";
        showStatus(welcomeMsg, "");
      } else if (boot.has_trades && boot.broker_sync_configured && autoSyncChk.checked) {
        triggerBrokerSync(true);
      }
      if (typeof boot.hide_support_prompt === "boolean") {
        applySupportVisibility(boot.hide_support_prompt);
      }
      if (boot.auto_check_updates === true) {
        runPassiveStartupUpdateCheck();
      }
    } catch (e) {
      if (!e || !e.isOffline) {
        showStatus("Startup error: " + e.message, "err");
      }
    } finally {
      if (!state.renderedNav) {
        const fbHist = getLiveHistoryEntry();
        if (!state.navSid) state.navSid = fbHist ? fbHist.sid : mintNavSessionId();
        state.renderedNav = makeNavEntry(
          state.activeView,
          state.navSid,
          fbHist ? fbHist.idx : 0,
          {
            date: state.selectedDate,
            calYear: state.calYear,
            calMonth: state.calMonth,
            fromCal: Boolean(fbHist && fbHist.fromCal),
            scrollY: 0
          }
        );
      }
      if (!state.popstateListenerBound) {
        state.popstateListenerBound = true;
        window.addEventListener("popstate", handlePopstate);
      }
    }
  })();
})();
</script>
</body>
</html>
"""


# ==============================================================================
# Server Boot, Port Discovery, Single-Instance Handoff & Background Detach
# ==============================================================================

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)


def _build_loopback_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())


def _can_exclusively_bind_loopback(port: int) -> bool:
    """Fast `<0.1ms` kernel check whether `127.0.0.1:port` has no active listener
    (`SO_EXCLUSIVEADDRUSE` on Windows; `SO_REUSEADDR` without `SO_REUSEPORT` on POSIX so
    `TCP_TIME_WAIT` from a just-stopped server does not falsely report the port busy)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if os.name == "nt":
            excl_opt = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
            if excl_opt is not None:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, excl_opt, 1)
                except OSError:
                    pass
        else:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            except OSError:
                pass
        try:
            sock.bind((DEFAULT_HOST, port))
            return True
        except OSError:
            return False


def _probe_journal_ping(port: int, timeout: float = 0.6) -> Optional[Dict[str, Any]]:
    url = f"http://127.0.0.1:{port}/api/ping"
    opener = _build_loopback_opener()
    req = urllib.request.Request(url, method="GET", headers={"Host": f"127.0.0.1:{port}"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            if getattr(resp, "status", 0) != 200:
                return None
            data = json.loads(resp.read(16384).decode("utf-8", errors="replace"))
            if isinstance(data, dict) and data.get("app") in ACCEPTED_APP_SIGNATURES:
                return {
                    "port": port,
                    "app": str(data.get("app")),
                    "version": str(data.get("version") or "0.0.0"),
                    "db_id": data.get("db_id") if isinstance(data.get("db_id"), str) else None,
                    "build_id": data.get("build_id") if isinstance(data.get("build_id"), str) and data.get("build_id") else None,
                    "closing": bool(data.get("closing") is True),
                }
    except Exception:
        return None
    return None


def _probe_existing_journal_instance(port: int, db_path: Optional[str] = None) -> bool:
    ping = _probe_journal_ping(port)
    if ping is None or ping.get("closing"):
        return False
    if db_path is not None and ping.get("db_id") is not None:
        if ping["db_id"] != _compute_db_id(db_path):
            return False
    return _semver_sort_key(ping.get("version")) >= _semver_sort_key(APP_VERSION)


_META_CSRF_RE = re.compile(
    r'<meta\s+name=["\']journal-csrf["\']\s+content=["\']([^"\']+)["\']',
    re.IGNORECASE,
)
_INLINE_CSRF_RE = re.compile(r'const\s+CSRF_TOKEN\s*=\s*("[^"]+")\s*;')


def _fetch_local_csrf_token(port: int, timeout: float = 1.0) -> Optional[str]:
    """Fetches `GET http://127.0.0.1:{port}/` locally over loopback (with redirects disabled
    and no `Origin` header) and extracts the `<meta name="journal-csrf">` shutdown token."""
    url = f"http://127.0.0.1:{port}/"
    opener = _build_loopback_opener()
    req = urllib.request.Request(url, method="GET", headers={"Host": f"127.0.0.1:{port}"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            if getattr(resp, "status", 0) != 200:
                return None
            body_txt = resp.read(262_144).decode("utf-8", errors="replace")
    except Exception:
        return None
    m_meta = _META_CSRF_RE.search(body_txt)
    if m_meta:
        return html.unescape(m_meta.group(1)).strip() or None
    m_js = _INLINE_CSRF_RE.search(body_txt)
    if m_js:
        try:
            tok = json.loads(m_js.group(1))
            return str(tok).strip() if isinstance(tok, str) and tok.strip() else None
        except Exception:
            return None
    return None


def _request_local_shutdown(port: int, csrf_token: str, timeout: float = 1.5) -> Tuple[int, Dict[str, Any]]:
    url = f"http://127.0.0.1:{port}/api/shutdown"
    opener = _build_loopback_opener()
    # Send empty 0-byte body (`Content-Length: 0`, which `_read_json_body` parses as `{}`)
    # so even legacy servers that reject without reading `rfile` never trigger Winsock TCP RST!
    req = urllib.request.Request(
        url,
        data=b"",
        method="POST",
        headers={
            "Host": f"127.0.0.1:{port}",
            "Content-Type": "application/json",
            "X-Journal-Token": csrf_token,
        },
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            raw = resp.read(32768).decode("utf-8", errors="replace")
            doc = json.loads(raw) if raw else {}
            return status, (doc if isinstance(doc, dict) else {})
    except urllib.error.HTTPError as he:
        try:
            raw = he.read(32768).decode("utf-8", errors="replace")
            doc = json.loads(raw) if raw else {}
        except Exception:
            doc = {}
        finally:
            try:
                he.close()
            except Exception:
                pass
        return int(he.code), (doc if isinstance(doc, dict) else {})
    except Exception as exc:
        return 0, {"ok": False, "error": str(exc)}


def _wait_for_port_release(port: int, wait_sec: float) -> bool:
    deadline = time.monotonic() + max(0.2, float(wait_sec))
    while time.monotonic() < deadline:
        if _can_exclusively_bind_loopback(port):
            return True
        time.sleep(0.05)
    return _can_exclusively_bind_loopback(port)


def _resolve_startup_port_and_handoff(
    db_path: Optional[str],
    preferred_port: int = DEFAULT_PORT,
    max_port_tries: int = 11,
    app_version: str = APP_VERSION,
    default_db_path: Optional[str] = None,
    shutdown_wait_sec: float = 4.0,
    build_id: Optional[str] = None,
    legacy_db_ids: Iterable[str] = (),
) -> Dict[str, Any]:
    """Resolves canonical port `8765` single-instance behavior BEFORE opening `JournalDB`:
    - Reuses an existing server when `db_id` matches and either `running_version > app_version`
      (never downgrade) or `running_version == app_version` with matching `build_id`.
    - Cleanly shuts down an older same-`db_id` server (`running_version < app_version`) via
      `POST /api/shutdown` and reclaims `8765`.
    - Smart-reloads a same-version same-`db_id` server when local code changed on disk
      (`build_id` differs or running server predates `build_id`), failing open to `reuse` on
      unexpected non-200/409 reload errors so existing sessions are never disrupted.
    - Waits for port release when an existing matching server reports `closing: true`.
    - Prompts once (without stacking onto `8766`) if legacy `<= 2.0.1` console windows lack `/api/shutdown`.
    - Leaves any different-`db_id` or non-Journal service untouched and picks the next free port."""
    if preferred_port == 0:
        return {"action": "bind", "port": 0}
    if preferred_port < 0 or preferred_port > 65535:
        return {
            "action": "error",
            "message": f"Invalid --port {preferred_port} (expected 0 or 1..65535).",
        }

    eff_default_db = default_db_path or resolve_default_db_path()
    abs_target_db = os.path.normcase(os.path.abspath(db_path or eff_default_db))
    abs_default_db = os.path.normcase(os.path.abspath(eff_default_db))
    is_default_db = abs_target_db == abs_default_db
    target_db_id = _compute_db_id(db_path or eff_default_db)
    accepted_db_ids = {target_db_id}
    for l_id in (legacy_db_ids or ()):
        if l_id:
            accepted_db_ids.add(str(l_id))
    target_ver = _semver_sort_key(app_version)
    target_build_id = _BOOT_BUILD_ID if build_id is None else str(build_id or "").strip()
    candidate_ports = [
        p for p in range(preferred_port, preferred_port + max(1, max_port_tries)) if 1 <= p <= 65535
    ]

    same_db_older: List[Dict[str, Any]] = []
    same_db_stale: List[Dict[str, Any]] = []
    legacy_unknown_db: List[Dict[str, Any]] = []
    reloaded_same_ver = False

    for p in candidate_ports:
        if _can_exclusively_bind_loopback(p):
            continue
        ping = _probe_journal_ping(p)
        if ping is None and not _can_exclusively_bind_loopback(p):
            # Brief retry in case a sibling worker just bound the socket and is finishing DB init before listen()
            time.sleep(0.18)
            ping = _probe_journal_ping(p, timeout=0.8)
            # High #1: If a sibling worker is actively running legacy migration under `.migrate.lock`,
            # wait for the lock to clear and re-probe port `p` before hopping to `p + 1`!
            if ping is None and is_default_db and is_migration_lock_held():
                mig_wait_deadline = time.monotonic() + 45.0
                while ping is None and time.monotonic() < mig_wait_deadline:
                    if _can_exclusively_bind_loopback(p):
                        break
                    ping = _probe_journal_ping(p, timeout=0.6)
                    if ping is not None:
                        break
                    if not is_migration_lock_held():
                        # Brief post-lock grace so sibling enters serve_forever()
                        for _ in range(12):
                            if _can_exclusively_bind_loopback(p):
                                break
                            ping = _probe_journal_ping(p, timeout=0.5)
                            if ping is not None:
                                break
                            time.sleep(0.15)
                        break
                    time.sleep(0.15)
        if ping is None:
            continue
        p_db_id = ping.get("db_id")
        p_ver = _semver_sort_key(ping.get("version"))
        is_matching_db = (p_db_id in accepted_db_ids) or (p_db_id is None and is_default_db)
        if is_matching_db and ping.get("closing"):
            if _wait_for_port_release(p, shutdown_wait_sec):
                continue
            return {
                "action": "error",
                "message": (
                    f"PnL Journal server on port {p} is still shutting down "
                    f"and did not release the port within {shutdown_wait_sec:.1f}s."
                ),
            }
        if p_db_id in accepted_db_ids:
            if p_ver > target_ver:
                return {
                    "action": "reuse",
                    "port": p,
                    "version": ping["version"],
                    "message": (
                        f"Newer server detected at http://127.0.0.1:{p}/ "
                        f"(v{ping['version']} > v{app_version}) — opening active dashboard "
                        f"(use Quit Server or --stop to switch versions)."
                    ),
                }
            if p_ver == target_ver:
                if (p_db_id != target_db_id) or (target_build_id and ping.get("build_id") != target_build_id):
                    same_db_stale.append(ping)
                else:
                    return {"action": "reuse", "port": p, "version": ping["version"]}
            else:
                same_db_older.append(ping)
        elif p_db_id is None and is_default_db:
            if p_ver >= target_ver:
                return {"action": "reuse", "port": p, "version": ping["version"]}
            legacy_unknown_db.append(ping)

    legacy_ports: List[int] = [int(x["port"]) for x in legacy_unknown_db]
    for old_inst in same_db_older:
        old_p = int(old_inst["port"])
        tok = _fetch_local_csrf_token(old_p)
        if not tok:
            if _can_exclusively_bind_loopback(old_p):
                continue
            legacy_ports.append(old_p)
            continue
        st_code, st_doc = _request_local_shutdown(old_p, tok)
        if st_code == 200 or (st_code == 0 and _can_exclusively_bind_loopback(old_p)):
            if not _wait_for_port_release(old_p, shutdown_wait_sec):
                return {
                    "action": "error",
                    "message": (
                        f"Older PnL Journal server on port {old_p} accepted shutdown "
                        f"but did not release the port within {shutdown_wait_sec:.1f}s."
                    ),
                }
        elif st_code == 409:
            return {
                "action": "reuse_busy",
                "port": old_p,
                "version": old_inst["version"],
                "message": str(
                    st_doc.get("error")
                    or "An import or broker sync job is running — opening active PnL Journal session."
                ),
            }
        elif st_code in (404, 405):
            legacy_ports.append(old_p)
        else:
            return {
                "action": "error",
                "message": f"Could not shut down older PnL Journal on port {old_p} (HTTP {st_code}).",
            }

    for stale_inst in same_db_stale:
        sp = int(stale_inst["port"])
        # Re-probe before requesting shutdown: avoids killing a sibling launcher's fresh worker
        # on rapid double-click and avoids reusing a port that already began shutting down.
        re_ping = _probe_journal_ping(sp)
        if re_ping is None or re_ping.get("closing"):
            if _wait_for_port_release(sp, shutdown_wait_sec):
                reloaded_same_ver = True
                continue
            if re_ping is not None and re_ping.get("closing"):
                return {
                    "action": "error",
                    "message": (
                        f"PnL Journal server on port {sp} is still shutting down "
                        f"and did not release the port within {shutdown_wait_sec:.1f}s."
                    ),
                }
            return {
                "action": "reuse",
                "port": sp,
                "version": stale_inst["version"],
                "message": (
                    f"Existing server detected at http://127.0.0.1:{sp}/ (v{stale_inst['version']}) — "
                    f"smart reload skipped; opening active dashboard."
                ),
            }
        if re_ping.get("db_id") not in accepted_db_ids:
            continue
        re_ver = _semver_sort_key(re_ping.get("version"))
        if re_ver > target_ver or (
            re_ver == target_ver
            and re_ping.get("db_id") == target_db_id
            and re_ping.get("build_id") == target_build_id
        ):
            return {"action": "reuse", "port": sp, "version": re_ping["version"]}

        tok = _fetch_local_csrf_token(sp)
        if not tok:
            post_ping = _probe_journal_ping(sp)
            if post_ping is None or post_ping.get("closing"):
                if _wait_for_port_release(sp, shutdown_wait_sec):
                    reloaded_same_ver = True
                    continue
                if post_ping is not None and post_ping.get("closing"):
                    return {
                        "action": "error",
                        "message": (
                            f"PnL Journal server on port {sp} is still shutting down "
                            f"and did not release the port within {shutdown_wait_sec:.1f}s."
                        ),
                    }
            return {
                "action": "reuse",
                "port": sp,
                "version": stale_inst["version"],
                "message": (
                    f"Existing server detected at http://127.0.0.1:{sp}/ (v{stale_inst['version']}) — "
                    f"could not verify reload token; opening active dashboard."
                ),
            }
        st_code, st_doc = _request_local_shutdown(sp, tok)
        if st_code == 200:
            if not _wait_for_port_release(sp, shutdown_wait_sec):
                return {
                    "action": "error",
                    "message": (
                        f"Running PnL Journal server on port {sp} accepted reload shutdown "
                        f"but did not release the port within {shutdown_wait_sec:.1f}s."
                    ),
                }
            reloaded_same_ver = True
        elif st_code == 0:
            post_ping = _probe_journal_ping(sp)
            if post_ping is None or post_ping.get("closing"):
                if _wait_for_port_release(sp, shutdown_wait_sec):
                    reloaded_same_ver = True
                    continue
                if post_ping is not None and post_ping.get("closing"):
                    return {
                        "action": "error",
                        "message": (
                            f"Running PnL Journal server on port {sp} accepted reload shutdown "
                            f"but did not release the port within {shutdown_wait_sec:.1f}s."
                        ),
                    }
            return {
                "action": "reuse",
                "port": sp,
                "version": stale_inst["version"],
                "message": (
                    f"Existing server detected at http://127.0.0.1:{sp}/ (v{stale_inst['version']}) — "
                    f"smart reload skipped (HTTP 0); opening active dashboard."
                ),
            }
        elif st_code == 409:
            return {
                "action": "reuse_busy",
                "port": sp,
                "version": stale_inst["version"],
                "message": str(
                    st_doc.get("error")
                    or "A background task is running — opening active PnL Journal session."
                ),
            }
        else:
            return {
                "action": "reuse",
                "port": sp,
                "version": stale_inst["version"],
                "message": (
                    f"Existing server detected at http://127.0.0.1:{sp}/ (v{stale_inst['version']}) — "
                    f"smart reload skipped (HTTP {st_code}); opening active dashboard."
                ),
            }

    if legacy_ports:
        ports_csv = ", ".join(str(x) for x in sorted(set(legacy_ports)))
        return {
            "action": "legacy_manual_close",
            "ports": sorted(set(legacy_ports)),
            "message": (
                f"Detected open Journal terminal window(s) on port(s) {ports_csv} "
                f"from an older version that predates automatic background handoff.\n\n"
                f"Please close those existing Journal terminal window(s) one last time, "
                f"then run Launch_Journal.bat again to switch permanently to silent background mode on port {preferred_port}."
            ),
        }

    for p in candidate_ports:
        if _can_exclusively_bind_loopback(p):
            res: Dict[str, Any] = {"action": "bind", "port": p}
            if reloaded_same_ver:
                res["reloaded"] = True
            return res

    return {
        "action": "error",
        "message": f"All localhost ports {candidate_ports[0]}..{candidate_ports[-1]} are currently occupied.",
    }


def _stop_running_journal_instances(
    db_path: Optional[str],
    preferred_port: int = DEFAULT_PORT,
    max_port_tries: int = 11,
    default_db_path: Optional[str] = None,
    shutdown_wait_sec: float = 4.0,
    legacy_db_ids: Iterable[str] = (),
) -> Dict[str, Any]:
    """Gracefully stops any running PnL Journal server matching `db_path` over loopback."""
    if preferred_port <= 0 or preferred_port > 65535:
        return {
            "ok": False,
            "exit_code": 1,
            "stopped_ports": [],
            "message": "--stop requires a valid --port between 1 and 65535 (default: 8765).",
        }

    eff_default_db = default_db_path or resolve_default_db_path()
    abs_target_db = os.path.normcase(os.path.abspath(db_path or eff_default_db))
    abs_default_db = os.path.normcase(os.path.abspath(eff_default_db))
    is_default_db = abs_target_db == abs_default_db
    target_db_id = _compute_db_id(db_path or eff_default_db)
    accepted_db_ids = {target_db_id}
    for l_id in (legacy_db_ids or ()):
        if l_id:
            accepted_db_ids.add(str(l_id))
    candidate_ports = [
        p for p in range(preferred_port, preferred_port + max(1, max_port_tries)) if 1 <= p <= 65535
    ]

    matches: List[Dict[str, Any]] = []
    other_db_ports: List[int] = []
    for p in candidate_ports:
        if _can_exclusively_bind_loopback(p):
            continue
        ping = _probe_journal_ping(p)
        if ping is None and not _can_exclusively_bind_loopback(p):
            # Brief retry in case a worker just bound the socket and is finishing DB init before listen()
            time.sleep(0.18)
            ping = _probe_journal_ping(p, timeout=0.8)
        if ping is None:
            continue
        p_db_id = ping.get("db_id")
        if p_db_id in accepted_db_ids or (p_db_id is None and is_default_db):
            matches.append(ping)
        else:
            other_db_ports.append(int(p))

    if not matches:
        if other_db_ports:
            ports_csv = ", ".join(str(x) for x in other_db_ports)
            return {
                "ok": True,
                "exit_code": 0,
                "stopped_ports": [],
                "message": (
                    f"No running server found for this database "
                    f"(Journal server for a different database on port(s) {ports_csv} left untouched)."
                ),
            }
        return {
            "ok": True,
            "exit_code": 0,
            "stopped_ports": [],
            "message": "No running PnL Journal server found (already stopped).",
        }

    stopped_ports: List[int] = []
    for inst in matches:
        p = int(inst["port"])
        tok = _fetch_local_csrf_token(p)
        if not tok:
            if _can_exclusively_bind_loopback(p):
                stopped_ports.append(p)
                continue
            return {
                "ok": False,
                "exit_code": 1,
                "stopped_ports": stopped_ports,
                "message": f"Running server on port {p} predates automatic shutdown — please close its terminal window.",
            }
        st_code, st_doc = _request_local_shutdown(p, tok)
        if st_code == 200 or (st_code == 0 and _can_exclusively_bind_loopback(p)):
            deadline = time.monotonic() + max(0.2, shutdown_wait_sec)
            released = False
            while time.monotonic() < deadline:
                if _can_exclusively_bind_loopback(p):
                    released = True
                    break
                time.sleep(0.05)
            if not released and not _can_exclusively_bind_loopback(p):
                return {
                    "ok": False,
                    "exit_code": 1,
                    "stopped_ports": stopped_ports,
                    "message": (
                        f"Server on port {p} accepted shutdown but did not release the port "
                        f"within {shutdown_wait_sec:.1f}s."
                    ),
                }
            stopped_ports.append(p)
        elif st_code == 409:
            err_s = str(st_doc.get("error") or "An import or broker sync job is currently running.")
            return {
                "ok": False,
                "exit_code": 2,
                "stopped_ports": stopped_ports,
                "message": f"Cannot stop server on port {p}: {err_s}",
            }
        elif st_code in (404, 405):
            return {
                "ok": False,
                "exit_code": 1,
                "stopped_ports": stopped_ports,
                "message": f"Running server on port {p} predates automatic shutdown — please close its terminal window.",
            }
        else:
            return {
                "ok": False,
                "exit_code": 1,
                "stopped_ports": stopped_ports,
                "message": f"Could not stop server on port {p} (HTTP {st_code}).",
            }

    ports_s = ", ".join(f"http://127.0.0.1:{p}/" for p in stopped_ports)
    return {
        "ok": True,
        "exit_code": 0,
        "stopped_ports": stopped_ports,
        "message": f"Stopped PnL Journal background server on {ports_s}.",
    }


def _wait_for_matching_journal_ping(
    port: int,
    expected_db_id: str,
    min_version: str = APP_VERSION,
    timeout_sec: float = 10.0,
    proc: Optional[Any] = None,
    *,
    lock_home_dir: Optional[str] = None,
    max_migration_timeout_sec: float = 45.0,
) -> Tuple[bool, Optional[int]]:
    """Polls `GET /api/ping` until the background worker (or a double-click race winner) answers.
    Dynamically extends the deadline while `~/.pnl_journal/.migrate.lock` is actively held and
    the worker is alive (capped strictly below the 60s `.update_state.json` stale rollback ceiling)."""
    min_ver_t = _semver_sort_key(min_version)
    start_m = time.monotonic()
    deadline = start_m + max(0.2, timeout_sec)
    hard_cap = start_m + max(timeout_sec, min(55.0, float(max_migration_timeout_sec)))
    while True:
        ping = _probe_journal_ping(port, timeout=0.45)
        if (
            ping is not None
            and not ping.get("closing")
            and ping.get("db_id") == expected_db_id
            and _semver_sort_key(ping.get("version")) >= min_ver_t
        ):
            return True, None
        if proc is not None:
            rc = proc.poll()
            if rc is not None:
                # Re-check ping once more in case a sibling double-click worker won the bind race and our duplicate exited 0
                ping_after = _probe_journal_ping(port, timeout=0.45)
                if (
                    ping_after is not None
                    and not ping_after.get("closing")
                    and ping_after.get("db_id") == expected_db_id
                    and _semver_sort_key(ping_after.get("version")) >= min_ver_t
                ):
                    return True, 0
                return False, int(rc)
        now_m = time.monotonic()
        # High #2: Proactively extend deadline by +5.0s while `.migrate.lock` is held so the worker
        # always gets a full post-lock window to enter `serve_forever()` and answer `/api/ping`.
        if (
            lock_home_dir is not None
            and (proc is None or proc.poll() is None)
            and now_m >= (deadline - 2.0)
            and now_m < hard_cap
            and is_migration_lock_held(lock_home_dir)
        ):
            deadline = min(hard_cap, now_m + 5.0)
        if now_m >= deadline:
            break
        time.sleep(0.06)
    return False, (proc.poll() if proc is not None else None)


def _show_windows_notice(title: str, message: str) -> None:
    if os.name != "nt":
        return
    try:
        # MB_OK (0x0) | MB_ICONINFORMATION (0x40) | MB_SETFOREGROUND (0x10000)
        ctypes.windll.user32.MessageBoxW(0, str(message), str(title), 0x00010040)
    except Exception:
        pass


def _spawn_detached_background_worker(
    port: int,
    db_path: str,
    log_path: str,
    popen_fn: Callable[..., Any] = subprocess.Popen,
    *,
    migrate_legacy_db: bool = False,
    migrate_legacy_aux: bool = False,
) -> Any:
    worker_exe = _resolve_windowless_python_executable(sys.executable)
    cmd = [
        worker_exe,
        os.path.abspath(__file__),
        "--background-worker",
        "--no-browser",
        "--port",
        str(port),
        "--db",
        os.path.abspath(db_path),
        "--log-file",
        os.path.abspath(log_path) if log_path else "",
    ]
    if migrate_legacy_db:
        cmd.append("--migrate-legacy-db")
    if migrate_legacy_aux:
        cmd.append("--migrate-legacy-aux")
    popen_kwargs: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
        "cwd": os.path.dirname(os.path.abspath(__file__)),
    }
    if os.name == "nt":
        # CRITICAL Windows CreateProcessW rule: combine CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        # (NEVER combine DETACHED_PROCESS with CREATE_NO_WINDOW, which causes Windows to ignore CREATE_NO_WINDOW).
        popen_kwargs["creationflags"] = (
            getattr(subprocess, "CREATE_NO_WINDOW", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        )
    else:
        popen_kwargs["start_new_session"] = True
    return popen_fn(cmd, **popen_kwargs)


def _spawn_update_takeover_process(
    port: int,
    db_path: str,
    log_path: str,
    app_dir: Optional[str] = None,
    popen_fn: Callable[..., Any] = subprocess.Popen,
) -> Any:
    """Spawns the freshly installed `journal_server.py` in `--detach --complete-update-takeover`
    mode so `_resolve_startup_port_and_handoff` gracefully shuts down the older running instance,
    reclaims `127.0.0.1:<port>`, boots the new background worker, and rolls back `.prev` if unhealthy."""
    target_dir = os.path.abspath(app_dir or _MODULE_DIR)
    worker_exe = _resolve_windowless_python_executable(sys.executable)
    cmd = [
        worker_exe,
        os.path.join(target_dir, "journal_server.py"),
        "--detach",
        "--no-browser",
        "--complete-update-takeover",
        "--port",
        str(port),
        "--db",
        os.path.abspath(db_path),
        "--log-file",
        os.path.abspath(log_path) if log_path else "",
    ]
    popen_kwargs: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
        "cwd": target_dir,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = (
            getattr(subprocess, "CREATE_NO_WINDOW", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        )
    else:
        popen_kwargs["start_new_session"] = True
    return popen_fn(cmd, **popen_kwargs)


def create_journal_server(
    db_path: Optional[str] = None,
    port: int = DEFAULT_PORT,
    max_port_tries: int = 11,
    schwab_adapter: Optional[BrokerSyncAdapter] = None,
    webull_adapter: Optional[BrokerSyncAdapter] = None,
    config_path: Optional[str] = None,
    token_path: Optional[str] = None,
    sync_cooldown_sec: float = 12.0,
    log_path: str = "",
    *,
    journal_config_path: Optional[str] = None,
    journal_token_path: Optional[str] = None,
    schwab_http_get_fn: Optional[Callable[[str, str], Tuple[int, Any]]] = None,
    schwab_oauth_post_fn: Optional[Callable[[str, Dict[str, str], Dict[str, str]], Tuple[int, Any]]] = None,
    webull_http_get_fn: Optional[Callable[[str, Dict[str, Any], Dict[str, str]], Tuple[int, Any]]] = None,
    enforcer_running_fn: Optional[Callable[[], bool]] = None,
    browser_open_fn: Optional[Callable[[str], Any]] = None,
    app_dir: Optional[str] = None,
    diagnostics_path: str = "",
    bug_buffer_path: str = "",
    update_fetch_fn: Optional[Callable[[str, int, float], Tuple[int, bytes]]] = None,
    update_spawn_fn: Optional[Callable[[int, str, str, str], Any]] = None,
    bug_report_post_fn: Optional[Callable[[str, bytes], int]] = None,
    ai_cloud_post_fn: Optional[Callable[[str, str, Dict[str, str], bytes, float], Tuple[int, bytes]]] = None,
    ai_cloud_get_fn: Optional[Callable[[str, str, Dict[str, str], float, int], Tuple[int, bytes]]] = None,
    ai_local_request_fn: Optional[
        Callable[[str, int, str, str, Optional[bytes], float, int, int], Tuple[int, bytes]]
    ] = None,
    migrate_legacy_db: bool = False,
    migrate_legacy_aux: bool = False,
) -> Tuple[ExclusiveThreadingHTTPServer, JournalAppContext]:
    """Binds `127.0.0.1` under `SO_EXCLUSIVEADDRUSE` FIRST, runs optional Phase-1 copy-first
    legacy migration under `.migrate.lock`, initializes `JournalDB`, activates `listen()`,
    confirms pending update boot, verifies the build gate, and runs Phase-2 retirement/commit.
    Note: `diagnostics_path`, `bug_buffer_path`, and `migrate_legacy_*` default to disabled
    so programmatic/test servers never touch `~/` unless explicitly supplied (such as by `main()`)."""
    eff_db_path = db_path if db_path == ":memory:" else os.path.abspath(db_path or resolve_default_db_path())
    if eff_db_path != ":memory:":
        _assert_never_enforcer_path(eff_db_path)
    if log_path:
        _assert_never_enforcer_path(log_path)

    last_err: Optional[Exception] = None
    bound_srv: Optional[ExclusiveThreadingHTTPServer] = None
    if port < 0 or port > 65535:
        raise ValueError(f"Invalid port {port} (expected 0 or 1..65535)")
    cand_range = [0] if port == 0 else [
        p for p in range(port, port + max(1, max_port_tries)) if 1 <= p <= 65535
    ]
    for candidate_port in cand_range:
        srv = ExclusiveThreadingHTTPServer(
            (DEFAULT_HOST, candidate_port),
            http.server.BaseHTTPRequestHandler,
            bind_and_activate=False,
        )
        srv.log_path = log_path
        try:
            srv.server_bind()
            bound_srv = srv
            break
        except OSError as exc:
            last_err = exc
            try:
                srv.server_close()
            except Exception:
                pass
            if port == 0:
                break
            continue

    if bound_srv is None:
        raise RuntimeError(
            f"Could not bind PnL Journal server on 127.0.0.1:{port}: {last_err}"
        ) from last_err

    try:
        actual_port = int(bound_srv.server_address[1])
        eff_app_dir = os.path.abspath(app_dir or _MODULE_DIR)
        expected_build_id = (
            _BOOT_BUILD_ID
            if _paths_point_to_same_target_hardened(eff_app_dir, _MODULE_DIR)
            else _compute_build_id(eff_app_dir)
        )
        eff_mig_aux = bool(migrate_legacy_aux and journal_config_path is None and journal_token_path is None)
        eff_mig_db = bool(migrate_legacy_db)

        # High #1: Hold `.migrate.lock` CONTINUOUSLY across Phase 1 -> JournalDB -> AppContext ->
        # server_activate() -> _confirm_pending_update_boot() -> Phase 2 commit whenever legacy files
        # or a migration marker exist so no sibling worker can quarantine our live open DB mid-boot!
        hold_mig_lock = bool(
            (eff_mig_db or eff_mig_aux)
            and has_pending_legacy_migration(migrate_db=eff_mig_db, migrate_aux=eff_mig_aux)
        )
        lock_cm = migration_lock_scope() if hold_mig_lock else contextlib.nullcontext()

        with lock_cm:
            mig_plan: Optional[Dict[str, Any]] = None
            if eff_mig_db or eff_mig_aux:
                mig_plan = prepare_legacy_migration(
                    migrate_db=eff_mig_db,
                    migrate_aux=eff_mig_aux,
                )

            db = JournalDB(db_path=eff_db_path)
            ctx = JournalAppContext(
                db=db,
                schwab_adapter=schwab_adapter,
                webull_adapter=webull_adapter,
                config_path=config_path,
                token_path=token_path,
                sync_cooldown_sec=sync_cooldown_sec,
                log_path=log_path,
                journal_config_path=journal_config_path,
                journal_token_path=journal_token_path,
                schwab_http_get_fn=schwab_http_get_fn,
                schwab_oauth_post_fn=schwab_oauth_post_fn,
                webull_http_get_fn=webull_http_get_fn,
                enforcer_running_fn=enforcer_running_fn,
                browser_open_fn=browser_open_fn,
                app_dir=eff_app_dir,
                diagnostics_path=diagnostics_path,
                bug_buffer_path=bug_buffer_path,
                update_fetch_fn=update_fetch_fn,
                update_spawn_fn=update_spawn_fn,
                bug_report_post_fn=bug_report_post_fn,
                ai_cloud_post_fn=ai_cloud_post_fn,
                ai_cloud_get_fn=ai_cloud_get_fn,
                ai_local_request_fn=ai_local_request_fn,
            )
            ctx.bound_port = actual_port
            bound_srv.RequestHandlerClass = make_request_handler(ctx)
            bound_srv.server_activate()
            _confirm_pending_update_boot(ctx.app_dir, APP_VERSION)

            # Phase 2 Commit & Legacy Retirement Gate (B1):
            # Proceed ONLY if `.update_state.json` is gone and on-disk build still matches boot build.
            if mig_plan is not None:
                notices: List[str] = list(mig_plan.get("notices") or [])
                warnings_log: List[str] = list(mig_plan.get("warnings") or [])
                if mig_plan.get("needs_commit"):
                    pending_state_p = os.path.join(ctx.app_dir, _UPDATE_STATE_FILENAME)
                    if os.path.exists(pending_state_p):
                        raise RuntimeError(
                            "Update state file still present after boot confirmation; aborting legacy retirement."
                        )
                    if _compute_build_id(ctx.app_dir) != expected_build_id:
                        raise RuntimeError(
                            "Application files changed on disk during boot (rollback detected); aborting legacy retirement."
                        )
                    commit_res = commit_legacy_migration(
                        plan=mig_plan,
                        migrate_db=eff_mig_db,
                        migrate_aux=eff_mig_aux,
                    )
                    ctx.reload_adapters()
                    notices.extend(commit_res.get("notices") or [])
                    warnings_log.extend(commit_res.get("warnings") or [])
                    if log_path:
                        moved_bits = []
                        if commit_res.get("retired_db"):
                            moved_bits.append(f"db_retired={commit_res['retired_db']}")
                        if commit_res.get("retired_aux"):
                            moved_bits.append(f"aux={','.join(commit_res['retired_aux'])}")
                        if commit_res.get("moved_logs"):
                            moved_bits.append(f"logs={','.join(commit_res['moved_logs'])}")
                        if commit_res.get("swept_backups"):
                            moved_bits.append(f"backups={len(commit_res['swept_backups'])}")
                        if moved_bits:
                            _append_journal_log(
                                "Completed ~/.pnl_journal/ migration (" + "; ".join(moved_bits) + ").",
                                log_path=log_path,
                            )
                dedup_notices: List[str] = []
                for n in notices:
                    ns = str(n or "").strip()
                    if ns and ns not in dedup_notices:
                        dedup_notices.append(ns)
                ctx.migration_notices = dedup_notices
                if log_path:
                    for w in warnings_log:
                        _append_journal_log(f"Migration notice: {w}", log_path=log_path)

        return bound_srv, ctx
    except Exception:
        try:
            bound_srv.server_close()
        except Exception:
            pass
        raise


def _execute_isolated_self_check() -> int:
    """FROZEN `--self-check` CLI entrypoint: verifies module imports, SQLite WAL init,
    ephemeral `127.0.0.1:0` server bind, and loopback `GET /api/ping` inside a disposable tempdir."""
    tmp_dir = tempfile.mkdtemp(prefix="pnl_journal_selfcheck_")
    try:
        srv, ctx = create_journal_server(
            db_path=os.path.join(tmp_dir, "selfcheck.db"),
            port=0,
            max_port_tries=1,
            log_path="",
            diagnostics_path="",
            bug_buffer_path="",
            config_path=os.path.join(tmp_dir, "enf_cfg.json"),
            token_path=os.path.join(tmp_dir, "enf_tok.json"),
            journal_config_path=os.path.join(tmp_dir, "j_cfg.json"),
            journal_token_path=os.path.join(tmp_dir, "j_tok.json"),
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            ping = _probe_journal_ping(ctx.bound_port, timeout=2.0)
            if ping is None or str(ping.get("version") or "") != APP_VERSION:
                print(json.dumps({"ok": False, "error": "Self-check loopback ping mismatch"}), file=sys.stderr)
                return 1
        finally:
            srv.shutdown()
            srv.server_close()
        print(json.dumps({"ok": True, "version": APP_VERSION}))
        return 0
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main(
    argv: Optional[Sequence[str]] = None,
    browser_open_fn: Callable[[str], Any] = webbrowser.open,
    notify_user_fn: Callable[[str, str], None] = _show_windows_notice,
    popen_fn: Callable[..., Any] = subprocess.Popen,
) -> int:
    _ensure_safe_stdio()

    dyn_home = os.path.expanduser("~")
    dyn_data_dir = resolve_journal_data_dir(dyn_home)
    dyn_default_db = resolve_default_db_path(dyn_home)
    dyn_default_log = os.path.join(dyn_data_dir, "pnl_journal.log")

    parser = argparse.ArgumentParser(description="PnL Journal local 127.0.0.1 web server")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Localhost port (default: 8765)")
    parser.add_argument(
        "--db",
        default=None,
        help="SQLite database path (default: ~/.pnl_journal/pnl_journal.db)",
    )
    parser.add_argument("--no-browser", action="store_true", help="Do not open browser automatically on launch")
    parser.add_argument(
        "--detach",
        action="store_true",
        help="Launch server in a silent windowless background process and exit once ready",
    )
    parser.add_argument(
        "--foreground",
        action="store_true",
        help="Keep server attached to current terminal (overrides --detach)",
    )
    parser.add_argument(
        "--stop",
        action="store_true",
        help="Gracefully stop a running PnL Journal server for --db and exit",
    )
    parser.add_argument("--background-worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--migrate-legacy-db", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--migrate-legacy-aux", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--self-check", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--complete-update-takeover", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--build-release-bundle",
        metavar="OUT_DIR",
        default="",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--release-tag",
        default="",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--log-file",
        default=None,
        help="Redacted size-capped background log path (default: ~/.pnl_journal/pnl_journal.log)",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.self_check:
        return _execute_isolated_self_check()

    if args.build_release_bundle:
        bundle_info = build_verified_release_bundle(
            app_dir=_MODULE_DIR,
            out_dir=os.path.abspath(args.build_release_bundle),
            release_tag=args.release_tag or None,
        )
        print(json.dumps(bundle_info, indent=2))
        return 0

    if args.foreground:
        args.detach = False
    if args.port < 0 or args.port > 65535:
        print(f"[ERROR] Invalid --port {args.port} (expected 1..65535, or 0 for ephemeral).", file=sys.stderr)
        return 1

    # Preserve verbatim CLI args for .prev rollback respawn (B3)
    orig_db_arg = args.db
    orig_log_arg = args.log_file

    v22_leg_db = resolve_v22_legacy_db_path(dyn_home)
    if args.db is None:
        is_default_db_mode = True
    elif (
        args.complete_update_takeover
        and v22_leg_db is not None
        and _paths_point_to_same_target_hardened(args.db, v22_leg_db)
    ):
        # Takeover from v2.2.0 default DB -> seamlessly remap into ~/.pnl_journal/ (B3)
        is_default_db_mode = True
    else:
        is_default_db_mode = False

    eff_db_path = dyn_default_db if is_default_db_mode else (
        ":memory:" if args.db == ":memory:" else os.path.abspath(str(args.db))
    )

    legacy_log_path = os.path.join(dyn_home, "pnl_journal.log")
    if args.log_file is None:
        log_path = dyn_default_log
    elif str(args.log_file) == "":
        log_path = ""
    elif args.complete_update_takeover and _paths_point_to_same_target_hardened(args.log_file, legacy_log_path):
        log_path = dyn_default_log
    else:
        log_path = os.path.abspath(str(args.log_file))

    # Guard --db and --log-file against protected Enforcer paths (H4)
    try:
        if eff_db_path != ":memory:":
            _assert_never_enforcer_path(eff_db_path)
        if log_path:
            _assert_never_enforcer_path(log_path)
    except PermissionError as perm_exc:
        print(f"[ERROR] {perm_exc}", file=sys.stderr)
        return 1

    # Compute effective target_db_id and single scoped legacy alias (B3)
    target_db_id = _compute_db_id(eff_db_path)
    legacy_db_ids: Tuple[str, ...] = (
        (_compute_db_id(v22_leg_db),) if (is_default_db_mode and v22_leg_db is not None) else ()
    )
    rollback_db_path = os.path.abspath(str(orig_db_arg)) if orig_db_arg else eff_db_path
    rollback_log_path = (
        (os.path.abspath(str(orig_log_arg)) if str(orig_log_arg) else "")
        if orig_log_arg is not None
        else log_path
    )

    # Enable Tier-1 confidential JSONL & Tier-2 bug buffer in `~/.pnl_journal/` ONLY when disk logging is enabled
    diag_path = os.path.join(dyn_data_dir, DEFAULT_DIAGNOSTICS_FILENAME) if log_path else ""
    bug_buf_path = os.path.join(dyn_data_dir, DEFAULT_BUG_BUFFER_FILENAME) if log_path else ""

    # ------------------------------------------------------------------
    # CLI Stop Mode (`python journal_server.py --stop` or `Launch_Journal.bat --stop`)
    # Must execute FIRST before `--background-worker` or `--detach` startup!
    # NEVER creates `~/.pnl_journal/` or writes logs when `~/.pnl_journal/` does not yet exist (H6).
    # ------------------------------------------------------------------
    if args.stop:
        stop_res = _stop_running_journal_instances(
            db_path=eff_db_path,
            preferred_port=args.port,
            max_port_tries=11,
            default_db_path=dyn_default_db,
            legacy_db_ids=legacy_db_ids,
        )
        out_stream = sys.stdout if stop_res["ok"] else sys.stderr
        print(f"[PnL Journal] {stop_res['message']}", file=out_stream)
        if not stop_res["ok"] and log_path and os.path.isdir(os.path.dirname(os.path.abspath(log_path))):
            _append_journal_log(f"CLI --stop error: {stop_res['message']}", log_path=log_path)
        return int(stop_res["exit_code"])

    # ------------------------------------------------------------------
    # Child Mode: Silent Windowless Background Worker (`--background-worker`)
    # ------------------------------------------------------------------
    if args.background_worker:
        sys.stdout = _NullTextIO()  # type: ignore[assignment]
        sys.stderr = _NullTextIO()  # type: ignore[assignment]
        try:
            server, ctx = create_journal_server(
                db_path=eff_db_path,
                port=args.port,
                max_port_tries=1,
                log_path=log_path,
                diagnostics_path=diag_path,
                bug_buffer_path=bug_buf_path,
                migrate_legacy_db=bool(args.migrate_legacy_db),
                migrate_legacy_aux=bool(args.migrate_legacy_aux),
            )
        except RuntimeError as bind_exc:
            if isinstance(bind_exc.__cause__, OSError) and args.port > 0:
                ok_race, _ = _wait_for_matching_journal_ping(
                    port=args.port,
                    expected_db_id=target_db_id,
                    min_version=APP_VERSION,
                    timeout_sec=1.5,
                )
                if ok_race:
                    return 0
            _append_journal_log(
                f"Background worker failed to bind 127.0.0.1:{args.port}:\n{traceback.format_exc()}",
                log_path=log_path,
            )
            return 1
        except Exception:
            _append_journal_log(
                f"Background worker startup crash:\n{traceback.format_exc()}",
                log_path=log_path,
            )
            return 1

        _append_journal_log(
            f"Background worker started on http://127.0.0.1:{ctx.bound_port}/ (v{APP_VERSION}, db_id={ctx.db_id}).",
            log_path=log_path,
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        except Exception:
            _append_journal_log(
                f"Background worker serve_forever crash:\n{traceback.format_exc()}",
                log_path=log_path,
            )
            return 1
        finally:
            server.server_close()
        return 0

    # ------------------------------------------------------------------
    # Parent / Foreground Mode: Pre-DB Port Discovery & Single-Instance Takeover
    # ------------------------------------------------------------------
    chosen_port = args.port
    if args.port > 0:
        plan = _resolve_startup_port_and_handoff(
            db_path=eff_db_path,
            preferred_port=args.port,
            max_port_tries=1 if args.complete_update_takeover else 11,
            app_version=APP_VERSION,
            default_db_path=dyn_default_db,
            legacy_db_ids=legacy_db_ids,
        )
        action = plan["action"]
        if action in ("reuse", "reuse_busy"):
            url = f"http://127.0.0.1:{plan['port']}/"
            msg = plan.get("message") or f"Existing server detected at {url} (v{plan.get('version')}) — opening dashboard."
            print(f"[PnL Journal] {msg}")
            if not args.no_browser:
                browser_open_fn(url)
            return 0
        if action == "legacy_manual_close":
            print(f"\n[PnL Journal] {plan['message']}\n")
            if args.detach:
                notify_user_fn("PnL Journal — One-Time Terminal Cleanup", plan["message"])
            return 0
        if action == "error":
            if args.complete_update_takeover:
                _rollback_pending_update_state(_MODULE_DIR, f"Port takeover handoff failed: {plan['message']}")
            if log_path and os.path.isdir(os.path.dirname(os.path.abspath(log_path))):
                _append_journal_log(f"Startup port resolution error: {plan['message']}", log_path=log_path)
            print(f"[ERROR] {plan['message']}", file=sys.stderr)
            return 1
        chosen_port = int(plan["port"])
        if plan.get("reloaded"):
            print(f"[PnL Journal] Detected updated local code — reloading server on http://127.0.0.1:{chosen_port}/ (v{APP_VERSION}).")

    # ------------------------------------------------------------------
    # Detached Parent Handoff (`Launch_Journal.bat --detach`)
    # ------------------------------------------------------------------
    if args.detach:
        try:
            proc = _spawn_detached_background_worker(
                port=chosen_port,
                db_path=eff_db_path,
                log_path=log_path,
                popen_fn=popen_fn,
                migrate_legacy_db=is_default_db_mode,
                migrate_legacy_aux=True,
            )
        except Exception as exc:
            if args.complete_update_takeover:
                if _rollback_pending_update_state(_MODULE_DIR, f"Failed spawning updated worker: {type(exc).__name__}"):
                    try:
                        _spawn_detached_background_worker(
                            port=chosen_port,
                            db_path=rollback_db_path,
                            log_path=rollback_log_path,
                            popen_fn=popen_fn,
                        )
                    except Exception:
                        pass
            if log_path and os.path.isdir(os.path.dirname(os.path.abspath(log_path))):
                _append_journal_log(f"Failed to spawn detached background worker: {exc}", log_path=log_path)
            print(f"[ERROR] Failed to launch background worker: {exc}", file=sys.stderr)
            return 1

        healthy, exit_rc = _wait_for_matching_journal_ping(
            port=chosen_port,
            expected_db_id=target_db_id,
            min_version=APP_VERSION,
            timeout_sec=10.0,
            proc=proc,
            lock_home_dir=dyn_home if is_default_db_mode else None,
            max_migration_timeout_sec=45.0,
        )
        if not healthy:
            if proc.poll() is None:
                try:
                    proc.terminate()
                except Exception:
                    pass
            if args.complete_update_takeover:
                if _rollback_pending_update_state(
                    _MODULE_DIR,
                    f"Updated background worker v{APP_VERSION} failed health ping (exit_code={exit_rc})",
                ):
                    if rollback_log_path and os.path.isdir(os.path.dirname(os.path.abspath(rollback_log_path))):
                        _append_journal_log(
                            f"Rolled back failed v{APP_VERSION} update to .prev backups and respawning previous server.",
                            log_path=rollback_log_path,
                        )
                    try:
                        _spawn_detached_background_worker(
                            port=chosen_port,
                            db_path=rollback_db_path,
                            log_path=rollback_log_path,
                            popen_fn=popen_fn,
                        )
                    except Exception:
                        pass
            err_msg = (
                f"Background server failed to start on http://127.0.0.1:{chosen_port}/ "
                f"(exit_code={exit_rc}). Check {log_path} for details."
            )
            if log_path and os.path.isdir(os.path.dirname(os.path.abspath(log_path))):
                _append_journal_log(err_msg, log_path=log_path)
            print(f"[ERROR] {err_msg}", file=sys.stderr)
            return int(exit_rc) if exit_rc else 1

        url = f"http://127.0.0.1:{chosen_port}/"
        if not args.no_browser:
            browser_open_fn(url)
        return 0

    # ------------------------------------------------------------------
    # Direct Foreground Mode (`python journal_server.py`)
    # ------------------------------------------------------------------
    try:
        server, ctx = create_journal_server(
            db_path=eff_db_path,
            port=chosen_port,
            max_port_tries=1 if chosen_port > 0 else 11,
            log_path=log_path,
            diagnostics_path=diag_path,
            bug_buffer_path=bug_buf_path,
            migrate_legacy_db=is_default_db_mode,
            migrate_legacy_aux=True,
        )
    except RuntimeError as bind_exc:
        if isinstance(bind_exc.__cause__, OSError) and chosen_port > 0:
            ok_race, _ = _wait_for_matching_journal_ping(
                port=chosen_port,
                expected_db_id=target_db_id,
                min_version=APP_VERSION,
                timeout_sec=1.5,
            )
            if ok_race:
                url = f"http://127.0.0.1:{chosen_port}/"
                print(f"[PnL Journal] Concurrent server startup won {url} — opening dashboard.")
                if not args.no_browser:
                    browser_open_fn(url)
                return 0
        raise

    url = f"http://127.0.0.1:{ctx.bound_port}/"
    print(f"[PnL Journal] Database : {ctx.db.db_path}")
    print(f"[PnL Journal] Listening: {url} (strictly 127.0.0.1 loopback)")
    print("[PnL Journal] Press Ctrl+C in this window (or run 'python journal_server.py --stop') to stop the server.")

    if not args.no_browser:
        threading.Timer(0.25, lambda: browser_open_fn(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[PnL Journal] Shutting down cleanly...")
    finally:
        server.server_close()
    if ctx._upgraded_to_version:
        print(
            f"\n[PnL Journal] Upgraded to v{ctx._upgraded_to_version} — new background server is active on {url}\n"
            f"              (Use 'python journal_server.py --stop' or 'Launch_Journal.bat --stop' to stop it.)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
