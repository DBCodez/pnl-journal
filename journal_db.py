#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""
PnL Journal — SQLite WAL Storage, Bulk TOS & Webull CSV Importer,
Deterministic Decimal FIFO Round-Trip Engine, and Tradervue-Grade Analytics.

Python 3 Standard Library ONLY.
"""

from __future__ import annotations

import collections
import copy
import csv
import datetime as dt
import decimal
from decimal import Decimal, ROUND_HALF_UP
import errno
import functools
import hashlib
import hmac
import json
import math
import os
import pathlib
import re
import secrets
import shutil
import sqlite3
import statistics
import struct
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple
import unicodedata
import zlib

try:
    import msvcrt as _msvcrt  # type: ignore[import-not-found]
except ImportError:
    _msvcrt = None  # type: ignore[assignment]

try:
    import fcntl as _fcntl  # type: ignore[import-not-found]
except ImportError:
    _fcntl = None  # type: ignore[assignment]

JOURNAL_DATA_DIR_NAME = ".pnl_journal"
JOURNAL_BACKUPS_DIR_NAME = "backups"
JOURNAL_DB_FILENAME = "pnl_journal.db"
LEGACY_DB_FILENAME = "enforcer_journal.db"
MIGRATION_MARKER_FILENAME = ".legacy_migration.json"
MIGRATION_LOCK_FILENAME = ".migrate.lock"
ENFORCER_DATA_DIR_NAME = ".pnl_enforcer"

LEGACY_CONFIG_TOKEN_FILES: Tuple[Tuple[str, bool], ...] = (
    ("pnl_journal_config.json", True),
    ("pnl_journal_schwab_token.json", True),
)
LEGACY_LOG_BUFFER_FILES: Tuple[Tuple[str, bool], ...] = (
    ("pnl_journal.log", False),
    ("enforcer_journal.log", False),
    ("pnl_journal_diagnostics.jsonl", True),
    ("pnl_journal_bug_buffer.json", True),
)
_SQLITE_SIDECAR_SUFFIXES: Tuple[str, ...] = ("-wal", "-shm", "-journal")
_LEGACY_BAK_GROUP_RE = re.compile(
    r"^((?:enforcer_journal|pnl_journal)\.db\.[A-Za-z0-9._-]+\.bak)"
    r"(?:-(wal|shm|journal)|(\.corrupt\.[0-9]+\.[0-9a-f]+))?$",
    re.IGNORECASE,
)
_LEGACY_BAK_TMP_RE = re.compile(
    r"^(?:enforcer_journal|pnl_journal)\.db\.[A-Za-z0-9._-]+\.bak\.tmp\.[0-9]+\.[0-9]+\.[0-9a-f]+"
    r"(?:-(?:wal|shm|journal))?$",
    re.IGNORECASE,
)
_USER_DATA_TABLES: Tuple[str, ...] = (
    "executions",
    "trades",
    "daily_notes",
    "trade_annotations",
    "trade_overrides",
    "ignored_tickers",
    "journal_meta",
    "ai_reviews",
    "import_log",
    "import_files",
    "quarantined_fills",
)


def resolve_journal_data_dir(home_dir: Optional[str] = None) -> str:
    """Returns the dedicated PnL Journal data directory (`~/.pnl_journal`). Pure path helper (no I/O)."""
    base = os.path.abspath(home_dir if home_dir is not None else os.path.expanduser("~"))
    return os.path.join(base, JOURNAL_DATA_DIR_NAME)


def resolve_journal_backups_dir(home_dir: Optional[str] = None) -> str:
    """Returns the dedicated PnL Journal backups directory (`~/.pnl_journal/backups`). Pure path helper."""
    return os.path.join(resolve_journal_data_dir(home_dir), JOURNAL_BACKUPS_DIR_NAME)


def resolve_default_db_path(home_dir: Optional[str] = None) -> str:
    """Returns the canonical default SQLite database path (`~/.pnl_journal/pnl_journal.db`).
    Pure read-only path resolver — never mutates disk."""
    return os.path.join(resolve_journal_data_dir(home_dir), JOURNAL_DB_FILENAME)


def resolve_legacy_db_candidates(home_dir: Optional[str] = None) -> Tuple[str, str]:
    """Returns `(~/pnl_journal.db, ~/enforcer_journal.db)` in v2.1/v2.2 precedence order."""
    base = os.path.abspath(home_dir if home_dir is not None else os.path.expanduser("~"))
    return (
        os.path.join(base, JOURNAL_DB_FILENAME),
        os.path.join(base, LEGACY_DB_FILENAME),
    )


def resolve_v22_legacy_db_path(home_dir: Optional[str] = None) -> Optional[str]:
    """Returns the exact legacy `~/` DB path that v2.1/v2.2's resolver would have picked,
    or `None` if neither legacy DB exists in `~/`."""
    leg_pnl, leg_enf = resolve_legacy_db_candidates(home_dir)
    if os.path.isfile(leg_pnl):
        return leg_pnl
    if os.path.isfile(leg_enf):
        return leg_enf
    return None


def format_home_relative_display_path(target_path: str, home_dir: Optional[str] = None) -> str:
    """Separator-safe, privacy-preserving display path formatter using `~/` or `./`
    so screenshots, logs, and UI status messages never leak the host OS username."""
    raw = str(target_path or "").strip()
    if not raw:
        return ""
    abs_p = os.path.abspath(raw)
    home_p = os.path.abspath(home_dir if home_dir is not None else os.path.expanduser("~"))
    try:
        rel_home = os.path.relpath(abs_p, home_p)
        if rel_home == ".":
            return "~"
        if rel_home != ".." and not rel_home.startswith(".." + os.sep) and not os.path.isabs(rel_home):
            return "~/" + rel_home.replace("\\", "/")
    except ValueError:
        pass
    try:
        cwd_p = os.path.abspath(os.getcwd())
        rel_cwd = os.path.relpath(abs_p, cwd_p)
        if rel_cwd == ".":
            return "."
        if rel_cwd != ".." and not rel_cwd.startswith(".." + os.sep) and not os.path.isabs(rel_cwd):
            return "./" + rel_cwd.replace("\\", "/")
    except (ValueError, OSError):
        pass
    return f".../{os.path.basename(abs_p)}"


def ensure_private_dir(dir_path: str) -> str:
    """Ensures `dir_path` exists and applies POSIX `0o700` permissions ONLY to newly created
    non-symlink directories (never chmodding pre-existing directories or symlinks)."""
    abs_dir = os.path.abspath(dir_path)
    missing: List[str] = []
    cur = abs_dir
    while cur and not os.path.lexists(cur):
        missing.append(cur)
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            break
        cur = parent
    for d in reversed(missing):
        created = False
        try:
            os.mkdir(d, 0o700)
            created = True
        except FileExistsError:
            created = False
        if created and os.name != "nt":
            try:
                if not os.path.islink(d):
                    os.chmod(d, 0o700)
            except OSError:
                pass
    if not os.path.isdir(abs_dir):
        os.makedirs(abs_dir, mode=0o700, exist_ok=True)
    return abs_dir


# ------------------------------------------------------------------------------
# Hardened Shared Enforcer Path Isolation Primitives (Casefold / Realpath / ADS / Samefile)
# ------------------------------------------------------------------------------

def _has_windows_ads(path_str: str) -> bool:
    """Returns True on Windows when `path_str` contains an NTFS Alternate Data Stream (`:`
    after the optional drive-letter prefix, e.g. `enforcer_config.json::$DATA`)."""
    if os.name != "nt":
        return False
    p = str(path_str or "").strip()
    if not p:
        return False
    if p.startswith("\\\\?\\UNC\\") or p.startswith("//?/UNC/"):
        rest = p[8:]
    elif p.startswith("\\\\?\\") or p.startswith("//?/"):
        rest = p[4:]
        if len(rest) >= 2 and rest[0].isalpha() and rest[1] == ":":
            rest = rest[2:]
    elif len(p) >= 2 and p[0].isalpha() and p[1] == ":":
        rest = p[2:]
    else:
        rest = p
    return ":" in rest


def _strip_win_extended_prefix(path_str: str) -> str:
    p = str(path_str or "")
    if os.name == "nt":
        if p.startswith("\\\\?\\UNC\\"):
            return "\\\\" + p[8:]
        if p.startswith("\\\\?\\") and len(p) >= 6 and p[4].isalpha() and p[5] == ":":
            return p[4:]
    return p


def _norm_casefold(path_str: str) -> str:
    return os.path.normpath(_strip_win_extended_prefix(os.path.abspath(path_str))).casefold()


def _paths_point_to_same_target_hardened(path_a: str, path_b: str) -> bool:
    """Cross-platform hardened path equivalence check: casefolded `abspath`, casefolded
    `realpath`, `os.path.samefile`, and parent-dir `samefile` + casefolded basename
    (catches non-existent files reached via Windows 8.3 short names, `\\?\\`, or `subst`)."""
    if not path_a or not path_b:
        return False
    abs_a = os.path.abspath(path_a)
    abs_b = os.path.abspath(path_b)
    if _norm_casefold(abs_a) == _norm_casefold(abs_b):
        return True
    real_a = os.path.realpath(abs_a)
    real_b = os.path.realpath(abs_b)
    if _norm_casefold(real_a) == _norm_casefold(real_b):
        return True
    if os.path.exists(abs_a) and os.path.exists(abs_b):
        try:
            if os.path.samefile(abs_a, abs_b):
                return True
        except OSError:
            pass
    # Parent-dir samefile + casefolded basename (handles non-existent targets via 8.3 / subst / junctions)
    base_a = os.path.basename(_strip_win_extended_prefix(abs_a)).casefold()
    base_b = os.path.basename(_strip_win_extended_prefix(abs_b)).casefold()
    if base_a and base_a == base_b:
        par_a = os.path.dirname(abs_a)
        par_b = os.path.dirname(abs_b)
        if par_a and par_b and os.path.exists(par_a) and os.path.exists(par_b):
            try:
                if os.path.samefile(par_a, par_b):
                    return True
            except OSError:
                pass
    return False


def _is_path_same_or_under_dir(target_path: str, protected_dir: str) -> bool:
    """Returns True if `target_path` equals `protected_dir` or resolves inside it, checking:
      - casefolded `abspath` and `realpath` of BOTH target and protected directory, AND
      - walking existing ancestors of `target_path` with `os.path.samefile` (covers 8.3 names,
        `\\?\\` extended paths, `subst` virtual drives, and symlinks/junctions)."""
    if not target_path or not protected_dir:
        return False
    t_abs = os.path.abspath(target_path)
    t_real = os.path.realpath(t_abs)
    d_abs = os.path.abspath(protected_dir)
    d_real = os.path.realpath(d_abs)

    t_cands = (_norm_casefold(t_abs), _norm_casefold(t_real))
    d_cands = (_norm_casefold(d_abs), _norm_casefold(d_real))
    for tc in t_cands:
        for dc in d_cands:
            if tc == dc:
                return True
            try:
                if os.path.commonpath([tc, dc]) == dc:
                    return True
            except ValueError:
                pass

    existing_dirs = [d for d in (d_abs, d_real) if d and os.path.exists(d)]
    if existing_dirs:
        for start in (t_abs, t_real):
            cur = start
            seen: set[str] = set()
            while cur and cur not in seen:
                seen.add(cur)
                if os.path.exists(cur):
                    for ed in existing_dirs:
                        try:
                            if os.path.samefile(cur, ed):
                                return True
                        except OSError:
                            pass
                parent = os.path.dirname(cur)
                if not parent or parent == cur:
                    break
                cur = parent
    return False


def is_enforcer_protected_path(
    target_path: str,
    *,
    home_dir: Optional[str] = None,
    extra_forbidden: Iterable[str] = (),
) -> bool:
    """Returns True if `target_path` touches any protected PnL Enforcer directory/file,
    Webull SDK `token.txt`, Windows NTFS ADS stream, or `extra_forbidden` path."""
    if not target_path or not str(target_path).strip():
        return True
    if _has_windows_ads(target_path):
        return True

    homes: List[str] = []
    for h in (USER_HOME, os.path.expanduser("~"), home_dir):
        if h:
            ah = os.path.abspath(h)
            if ah not in homes:
                homes.append(ah)

    for h in homes:
        if _is_path_same_or_under_dir(target_path, os.path.join(h, ENFORCER_DATA_DIR_NAME)):
            return True
        for legacy_rel in (
            ("enforcer_config.json",),
            ("schwab_token.json",),
            ("conf", "token.txt"),
        ):
            if _paths_point_to_same_target_hardened(target_path, os.path.join(h, *legacy_rel)):
                return True

    env_wb_dir = str(os.environ.get("WEBULL_OPENAPI_TOKEN_DIR") or "").strip()
    if env_wb_dir and not env_wb_dir.startswith(("\\\\", "//")) and os.path.isabs(env_wb_dir):
        if _paths_point_to_same_target_hardened(
            target_path, os.path.join(os.path.normpath(env_wb_dir), "token.txt")
        ):
            return True

    for fb in (extra_forbidden or ()):
        if fb and _paths_point_to_same_target_hardened(target_path, fb):
            return True
    return False


def assert_never_enforcer_path_base(
    target_path: str,
    *,
    home_dir: Optional[str] = None,
    extra_forbidden: Iterable[str] = (),
) -> None:
    """Raises `PermissionError` if `target_path` resolves to any protected Enforcer/SDK path or ADS."""
    if not target_path or not str(target_path).strip():
        raise ValueError("Target path cannot be empty")
    if _has_windows_ads(target_path):
        raise PermissionError(
            "SAFETY VIOLATION: Refusing to write or delete Windows alternate data stream path."
        )
    if is_enforcer_protected_path(target_path, home_dir=home_dir, extra_forbidden=extra_forbidden):
        raise PermissionError(
            f"SAFETY VIOLATION: Refusing to write or delete protected PnL Enforcer path ({os.path.basename(target_path) or target_path})."
        )


# ------------------------------------------------------------------------------
# Two-Phase, File-Locked Legacy Data Directory Migration (`~/` -> `~/.pnl_journal/`)
# ------------------------------------------------------------------------------

_MIGRATION_LOCK_LOCAL = threading.local()
_MIGRATION_INPROC_GUARD = threading.Lock()
_MIGRATION_INPROC_COUNTS: Dict[str, int] = {}
_VALID_LEGACY_DB_NAMES = frozenset({JOURNAL_DB_FILENAME, LEGACY_DB_FILENAME})


class _MigrationFileLock:
    """Cross-platform reentrant-per-thread OS file lock on `~/.pnl_journal/.migrate.lock`
    (`msvcrt.locking` on Windows, `fcntl.flock` on POSIX). Automatically released by the OS on crash."""

    def __init__(self, data_dir: str, timeout_sec: float = 35.0) -> None:
        self.data_dir = os.path.abspath(data_dir)
        self.lock_path = os.path.join(self.data_dir, MIGRATION_LOCK_FILENAME)
        self._lock_key = _norm_casefold(self.lock_path)
        self.timeout_sec = max(0.5, float(timeout_sec))
        self._fd: Optional[int] = None
        self._is_reentrant = False

    def __enter__(self) -> "_MigrationFileLock":
        held: Dict[str, int] = getattr(_MIGRATION_LOCK_LOCAL, "held", None)  # type: ignore[assignment]
        if held is None:
            held = {}
            _MIGRATION_LOCK_LOCAL.held = held
        if held.get(self._lock_key, 0) > 0:
            held[self._lock_key] += 1
            self._is_reentrant = True
            return self

        assert_never_enforcer_path_base(self.data_dir)
        assert_never_enforcer_path_base(self.lock_path)
        ensure_private_dir(self.data_dir)
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        deadline = time.monotonic() + self.timeout_sec
        acquired = False
        try:
            while True:
                try:
                    if os.name == "nt" and _msvcrt is not None:
                        os.lseek(fd, 0, os.SEEK_SET)
                        _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)
                        acquired = True
                        break
                    if _fcntl is not None:
                        _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
                        acquired = True
                        break
                    acquired = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(
                            f"Timed out waiting for migration lock ({format_home_relative_display_path(self.lock_path)})."
                        )
                    time.sleep(0.05)
        finally:
            if not acquired:
                try:
                    os.close(fd)
                except OSError:
                    pass
        self._fd = fd
        self._is_reentrant = False
        held[self._lock_key] = 1
        with _MIGRATION_INPROC_GUARD:
            _MIGRATION_INPROC_COUNTS[self._lock_key] = _MIGRATION_INPROC_COUNTS.get(self._lock_key, 0) + 1
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        held: Dict[str, int] = getattr(_MIGRATION_LOCK_LOCAL, "held", None) or {}
        if self._is_reentrant:
            self._is_reentrant = False
            cur = held.get(self._lock_key, 0)
            if cur > 1:
                held[self._lock_key] = cur - 1
            else:
                held.pop(self._lock_key, None)
            return

        held.pop(self._lock_key, None)
        with _MIGRATION_INPROC_GUARD:
            rem = _MIGRATION_INPROC_COUNTS.get(self._lock_key, 0) - 1
            if rem > 0:
                _MIGRATION_INPROC_COUNTS[self._lock_key] = rem
            else:
                _MIGRATION_INPROC_COUNTS.pop(self._lock_key, None)

        fd = self._fd
        self._fd = None
        if fd is None:
            return
        try:
            if os.name == "nt" and _msvcrt is not None:
                os.lseek(fd, 0, os.SEEK_SET)
                _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
            elif _fcntl is not None:
                _fcntl.flock(fd, _fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass


def migration_lock_scope(home_dir: Optional[str] = None, timeout_sec: float = 35.0) -> _MigrationFileLock:
    """Public reentrant context manager holding `~/.pnl_journal/.migrate.lock` continuously across
    Phase 1 -> `JournalDB` -> `server_activate()` -> `_confirm_pending_update_boot()` -> Phase 2."""
    return _MigrationFileLock(resolve_journal_data_dir(home_dir), timeout_sec=timeout_sec)


def has_pending_legacy_migration(
    home_dir: Optional[str] = None,
    *,
    migrate_db: bool = True,
    migrate_aux: bool = True,
) -> bool:
    """Read-only check: returns True if any legacy `~/` file or `.legacy_migration.json` marker
    warrants acquiring `.migrate.lock` during startup. Never creates `~/.pnl_journal/`."""
    base = os.path.abspath(home_dir if home_dir is not None else os.path.expanduser("~"))
    data_dir = resolve_journal_data_dir(base)
    if os.path.isfile(os.path.join(data_dir, MIGRATION_MARKER_FILENAME)):
        return True
    return _has_any_legacy_files_in_home(base, check_db=migrate_db, check_aux=migrate_aux)


def is_migration_lock_held(home_dir: Optional[str] = None) -> bool:
    """Non-blocking read-only probe: returns True if another process or thread currently holds
    `~/.pnl_journal/.migrate.lock`. Never creates `~/.pnl_journal` or `.migrate.lock`."""
    lock_path = os.path.join(resolve_journal_data_dir(home_dir), MIGRATION_LOCK_FILENAME)
    lock_key = _norm_casefold(lock_path)
    with _MIGRATION_INPROC_GUARD:
        if _MIGRATION_INPROC_COUNTS.get(lock_key, 0) > 0:
            return True
    if not os.path.isfile(lock_path):
        return False
    fd: Optional[int] = None
    try:
        fd = os.open(lock_path, os.O_RDWR)
        if os.name == "nt" and _msvcrt is not None:
            os.lseek(fd, 0, os.SEEK_SET)
            _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)
            os.lseek(fd, 0, os.SEEK_SET)
            _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
            return False
        if _fcntl is not None:
            _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
            _fcntl.flock(fd, _fcntl.LOCK_UN)
            return False
        return False
    except OSError:
        return True
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _fsync_file(file_path: str) -> None:
    """Durable file fsync across platforms (Windows requires `O_RDWR`, POSIX accepts `O_RDONLY`)."""
    flags = (os.O_RDWR | getattr(os, "O_BINARY", 0)) if os.name == "nt" else os.O_RDONLY
    fd = os.open(file_path, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_dir_posix(dir_path: str) -> None:
    if os.name == "nt" or not dir_path:
        return
    fd: Optional[int] = None
    try:
        fd = os.open(dir_path, os.O_RDONLY)
        os.fsync(fd)
    except OSError:
        pass
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _unlink_with_retry(file_path: str, retries: int = 8, delay_sec: float = 0.05) -> bool:
    if not os.path.lexists(file_path):
        return False
    last_err: Optional[Exception] = None
    for attempt in range(max(1, retries)):
        try:
            os.unlink(file_path)
            return True
        except FileNotFoundError:
            return False
        except (PermissionError, OSError) as exc:
            last_err = exc
            if attempt + 1 < retries:
                time.sleep(delay_sec)
    raise OSError(f"Could not unlink {os.path.basename(file_path)}: {last_err}") from last_err


def _publish_file_no_clobber(src_tmp: str, dst: str, retries: int = 8, delay_sec: float = 0.05) -> None:
    """Atomically publishes `src_tmp` -> `dst` WITHOUT ever overwriting an existing `dst`.
    Uses `os.rename` on Windows (atomic no-clobber) and `os.link` + `os.unlink` on POSIX.
    Never falls back to `os.replace`."""
    if os.path.lexists(dst):
        raise FileExistsError(f"Refusing to overwrite existing destination {os.path.basename(dst)}")
    last_err: Optional[Exception] = None
    for attempt in range(max(1, retries)):
        if os.path.lexists(dst):
            raise FileExistsError(f"Refusing to overwrite existing destination {os.path.basename(dst)}")
        try:
            if os.name == "nt":
                os.rename(src_tmp, dst)
            else:
                os.link(src_tmp, dst)
                _fsync_dir_posix(os.path.dirname(dst))
                try:
                    os.unlink(src_tmp)
                except FileNotFoundError:
                    pass
                _fsync_dir_posix(os.path.dirname(dst))
            return
        except FileExistsError:
            raise
        except PermissionError as exc:
            last_err = exc
            if attempt + 1 < retries:
                time.sleep(delay_sec)
        except OSError as exc:
            if getattr(exc, "errno", None) == errno.EEXIST:
                raise FileExistsError(f"Destination exists: {os.path.basename(dst)}") from exc
            last_err = exc
            if attempt + 1 < retries:
                time.sleep(delay_sec)
    raise OSError(f"Could not publish {os.path.basename(dst)}: {last_err}") from last_err


def _sha256_file(file_path: str) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as rf:
        while True:
            chunk = rf.read(65_536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _copy_file_no_overwrite(
    src: str,
    dst: str,
    *,
    restrictive: bool = True,
    home_dir: Optional[str] = None,
    retries: int = 8,
) -> str:
    """Copies `src` -> `dst` without ever overwriting an existing `dst`.
    Returns `'copied'`, `'already_identical'`, or `'skipped_existing'`."""
    assert_never_enforcer_path_base(dst, home_dir=home_dir)
    if is_enforcer_protected_path(src, home_dir=home_dir):
        raise PermissionError("Refusing to copy protected PnL Enforcer file.")
    if os.path.lexists(dst):
        if os.path.isfile(dst) and os.path.isfile(src):
            try:
                if _sha256_file(src) == _sha256_file(dst):
                    return "already_identical"
            except OSError:
                pass
        return "skipped_existing"

    dst_dir = os.path.dirname(os.path.abspath(dst))
    ensure_private_dir(dst_dir)
    tmp_path = os.path.join(
        dst_dir,
        f".{os.path.basename(dst)}.mig.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}.tmp",
    )
    mode = 0o600 if restrictive else 0o644
    try:
        src_size = os.path.getsize(src)
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), mode)
        try:
            with open(src, "rb") as rf:
                while True:
                    chunk = rf.read(65_536)
                    if not chunk:
                        break
                    view = memoryview(chunk)
                    written = 0
                    while written < len(view):
                        written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        if os.path.getsize(tmp_path) != src_size:
            raise OSError(f"Copied size mismatch for {os.path.basename(dst)}")
        try:
            _publish_file_no_clobber(tmp_path, dst, retries=retries)
        except FileExistsError:
            return "skipped_existing"
        return "copied"
    finally:
        if os.path.lexists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _move_file_no_overwrite(
    src: str,
    dst: str,
    *,
    restrictive: bool = False,
    home_dir: Optional[str] = None,
    retries: int = 8,
    delay_sec: float = 0.05,
) -> str:
    """Moves `src` -> `dst` without ever overwriting an existing `dst` (same-volume atomic
    no-clobber with EXDEV copy-fsync-publish-unlink fallback). Returns `'moved'` or `'skipped_existing'`."""
    assert_never_enforcer_path_base(dst, home_dir=home_dir)
    if is_enforcer_protected_path(src, home_dir=home_dir):
        raise PermissionError("Refusing to move protected PnL Enforcer file.")
    if os.path.lexists(dst):
        return "skipped_existing"
    dst_dir = os.path.dirname(os.path.abspath(dst))
    ensure_private_dir(dst_dir)

    last_err: Optional[Exception] = None
    for attempt in range(max(1, retries)):
        if os.path.lexists(dst):
            return "skipped_existing"
        try:
            if os.name == "nt":
                os.rename(src, dst)
            else:
                os.link(src, dst)
                _fsync_dir_posix(dst_dir)
                _unlink_with_retry(src, retries=retries, delay_sec=delay_sec)
                _fsync_dir_posix(os.path.dirname(os.path.abspath(src)))
            return "moved"
        except FileExistsError:
            return "skipped_existing"
        except OSError as exc:
            err_no = getattr(exc, "errno", None)
            if err_no == errno.EEXIST:
                return "skipped_existing"
            if err_no in (
                errno.EXDEV,
                getattr(errno, "EOPNOTSUPP", errno.EXDEV),
                getattr(errno, "ENOTSUP", errno.EXDEV),
            ) or (os.name != "nt" and err_no == errno.EPERM):
                res = _copy_file_no_overwrite(src, dst, restrictive=restrictive, home_dir=home_dir, retries=retries)
                if res == "skipped_existing":
                    return "skipped_existing"
                _unlink_with_retry(src, retries=retries, delay_sec=delay_sec)
                return "moved"
            last_err = exc
            if attempt + 1 < retries:
                time.sleep(delay_sec)
    raise OSError(f"Could not move {os.path.basename(src)}: {last_err}") from last_err


def _db_file_signature(db_path: str) -> Dict[str, int]:
    st = os.stat(db_path)
    wal_p = f"{db_path}-wal"
    wal_size = 0
    wal_mtime = 0
    if os.path.isfile(wal_p):
        try:
            wst = os.stat(wal_p)
            wal_size = int(wst.st_size)
            wal_mtime = int(wst.st_mtime_ns)
        except OSError:
            pass
    return {
        "size": int(st.st_size),
        "mtime_ns": int(st.st_mtime_ns),
        "wal_size": wal_size,
        "wal_mtime_ns": wal_mtime,
    }


def _has_non_empty_sqlite_sidecar(db_path: str) -> bool:
    for suf in ("-wal", "-journal"):
        p = f"{db_path}{suf}"
        if os.path.isfile(p):
            try:
                if os.path.getsize(p) > 0:
                    return True
            except OSError:
                return True
    return False


def _is_true_zero_byte_placeholder_db(db_path: str) -> bool:
    """Sign-Off #1 (Option A): Only a true 0-byte regular file with zero non-empty SQLite
    sidecars is treated as an absent placeholder. Any valid SQLite schema DB (even 0-row) is NOT."""
    if not os.path.isfile(db_path) or os.path.islink(db_path):
        return False
    try:
        if os.path.getsize(db_path) != 0:
            return False
    except OSError:
        return False
    return not _has_non_empty_sqlite_sidecar(db_path)


def _is_empty_or_zero_user_row_legacy_db(db_path: str) -> bool:
    """Used strictly to avoid picking a 0-byte / 0-user-row `~/pnl_journal.db` ahead of a
    populated `~/enforcer_journal.db`. Corrupt/unreadable DBs return False (never skipped)."""
    if not os.path.isfile(db_path):
        return True
    if _is_true_zero_byte_placeholder_db(db_path):
        return True
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = _open_sqlite_readonly(db_path)
        qc = conn.execute("PRAGMA quick_check;").fetchone()
        if not qc or str(qc[0]).strip().lower() != "ok":
            return False
        existing_tables = {
            str(r[0]).lower()
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table';").fetchall()
        }
        for tbl in _USER_DATA_TABLES:
            if tbl in existing_tables:
                if conn.execute(f"SELECT 1 FROM {tbl} LIMIT 1;").fetchone() is not None:
                    return False
        return True
    except Exception:
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _open_sqlite_readonly(file_path: str) -> sqlite3.Connection:
    abs_p = os.path.abspath(file_path)
    try:
        uri = pathlib.Path(abs_p).as_uri()
        if os.name == "nt" and abs_p.startswith("\\\\") and uri.startswith("file://") and not uri.startswith("file:////"):
            uri = "file:////" + uri[len("file://"):]
        return sqlite3.connect(uri + "?mode=ro", uri=True, timeout=10.0)
    except sqlite3.OperationalError:
        if os.name == "nt" and abs_p.startswith("\\\\"):
            conn = sqlite3.connect(abs_p, timeout=10.0)
            conn.execute("PRAGMA query_only = ON;")
            return conn
        raise


def _read_migration_marker(marker_path: str) -> Optional[Dict[str, Any]]:
    if not os.path.isfile(marker_path):
        return None
    try:
        with open(marker_path, "r", encoding="utf-8") as rf:
            doc = json.load(rf)
        return doc if isinstance(doc, dict) else None
    except Exception:
        return None


def _write_migration_marker(marker_path: str, doc: Dict[str, Any], home_dir: Optional[str] = None) -> None:
    assert_never_enforcer_path_base(marker_path, home_dir=home_dir)
    parent = os.path.dirname(os.path.abspath(marker_path))
    ensure_private_dir(parent)
    tmp_p = f"{marker_path}.tmp.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}"
    raw = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
    try:
        fd = os.open(tmp_p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        try:
            written = 0
            while written < len(raw):
                written += os.write(fd, raw[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        for attempt in range(8):
            try:
                os.replace(tmp_p, marker_path)
                _fsync_dir_posix(parent)
                return
            except PermissionError:
                if attempt + 1 >= 8:
                    raise
                time.sleep(0.05)
    finally:
        if os.path.lexists(tmp_p):
            try:
                os.unlink(tmp_p)
            except OSError:
                pass


def _sweep_migration_tmp_files_locked(data_dir: str) -> None:
    """Sweeps stale `.pnl_journal.db.migrate.*.tmp*` leftovers STRICTLY under `_MigrationFileLock`."""
    if not os.path.isdir(data_dir):
        return
    try:
        for name in os.listdir(data_dir):
            if name.startswith(".pnl_journal.db.migrate.") and ".tmp" in name:
                cand = os.path.join(data_dir, name)
                try:
                    if os.path.isfile(cand) or os.path.islink(cand):
                        os.unlink(cand)
                except OSError:
                    pass
    except OSError:
        pass


def _has_any_legacy_files_in_home(base: str, *, check_db: bool = True, check_aux: bool = True) -> bool:
    if check_db:
        leg_pnl, leg_enf = resolve_legacy_db_candidates(base)
        if os.path.lexists(leg_pnl) or os.path.lexists(leg_enf):
            return True
        try:
            for entry in os.listdir(base):
                if _LEGACY_BAK_GROUP_RE.match(entry) or _LEGACY_BAK_TMP_RE.match(entry):
                    return True
        except OSError:
            pass
    if check_aux:
        for fname, _ in (*LEGACY_CONFIG_TOKEN_FILES, *LEGACY_LOG_BUFFER_FILES):
            if os.path.isfile(os.path.join(base, fname)):
                return True
    return False


def _quarantine_unconfirmed_dst_db(dst_db: str, backups_dir: str, home_dir: str) -> None:
    """Quarantines an unserved Phase-1 `dst_db` copy (after a rolled-back upgrade) into
    `backups/` before re-copying from the newer legacy DB. Fails closed if any sidecar
    cannot be cleared from `data_dir` (prevents foreign-WAL reunion)."""
    if not os.path.lexists(dst_db):
        return
    ensure_private_dir(backups_dir)
    tag = f"{int(time.time())}.{secrets.token_hex(3)}"
    base_name = os.path.basename(dst_db)
    # Move sidecars first, main file last (NEVER swallow OSError on sidecars!)
    for suf in _SQLITE_SIDECAR_SUFFIXES:
        sp = f"{dst_db}{suf}"
        if os.path.lexists(sp):
            _move_file_no_overwrite(
                sp,
                os.path.join(backups_dir, f"{base_name}.unconfirmed.{tag}.bak{suf}"),
                home_dir=home_dir,
            )
            if os.path.lexists(sp):
                raise RuntimeError(f"Could not clear unconfirmed sidecar {os.path.basename(sp)} before re-copy.")
    _move_file_no_overwrite(
        dst_db,
        os.path.join(backups_dir, f"{base_name}.unconfirmed.{tag}.bak"),
        home_dir=home_dir,
    )


def _clear_orphan_dst_sidecars_fail_closed(dst_db: str, backups_dir: str, home_dir: str) -> None:
    """Ensures zero stray `pnl_journal.db-{wal,shm,journal}` sidecars exist in `data_dir`
    before publishing a newly migrated `dst_db` (unlinks 0-byte ones, quarantines non-empty
    ones as `.orphan` in `backups/`, and fails closed if any sidecar remains)."""
    tag = f"{int(time.time())}.{secrets.token_hex(3)}"
    for suf in _SQLITE_SIDECAR_SUFFIXES:
        sp = f"{dst_db}{suf}"
        if not os.path.lexists(sp):
            continue
        is_empty = False
        try:
            is_empty = os.path.isfile(sp) and not os.path.islink(sp) and os.path.getsize(sp) == 0
        except OSError:
            is_empty = False
        if is_empty:
            _unlink_with_retry(sp, retries=5)
        else:
            ensure_private_dir(backups_dir)
            orphan_dst = os.path.join(backups_dir, f"{os.path.basename(sp)}.{tag}.orphan")
            _move_file_no_overwrite(sp, orphan_dst, home_dir=home_dir)
        if os.path.lexists(sp):
            raise RuntimeError(
                f"Stray SQLite sidecar {os.path.basename(sp)} remains in ~/.pnl_journal/; refusing to publish DB."
            )


def _quarantine_unconfirmed_aux_file(dst_p: str, backups_dir: str, home_dir: str) -> None:
    if not os.path.lexists(dst_p):
        return
    ensure_private_dir(backups_dir)
    tag = f"{int(time.time())}.{secrets.token_hex(3)}"
    _move_file_no_overwrite(
        dst_p,
        os.path.join(backups_dir, f"{os.path.basename(dst_p)}.unconfirmed.{tag}"),
        restrictive=True,
        home_dir=home_dir,
    )


def _legacy_alt_name(fname: str) -> str:
    stem, ext = os.path.splitext(fname)
    return f"{stem}.legacy{ext}"


def prepare_legacy_migration(
    home_dir: Optional[str] = None,
    *,
    migrate_db: bool = True,
    migrate_aux: bool = True,
) -> Dict[str, Any]:
    """Phase 1 (Copy-First, OS-Locked, Fail-Closed on DB Error):
    Copies legacy `~/` DB and config/token files into `~/.pnl_journal/` BEFORE SQLite opens,
    while keeping legacy files intact in `~/` until Phase 2 confirms a healthy boot.
    Never overwrites any valid existing DB or divergent config/token in `~/.pnl_journal/`."""
    base = os.path.abspath(home_dir if home_dir is not None else os.path.expanduser("~"))
    data_dir = resolve_journal_data_dir(base)
    backups_dir = resolve_journal_backups_dir(base)
    marker_path = os.path.join(data_dir, MIGRATION_MARKER_FILENAME)
    dst_db = os.path.join(data_dir, JOURNAL_DB_FILENAME)

    report: Dict[str, Any] = {
        "home_dir": base,
        "data_dir": data_dir,
        "db_copied_from": None,
        "retire_db_src": None,
        "retire_db_sig": None,
        "aux_copied": [],
        "aux_retire_candidates": [],
        "skipped_existing": [],
        "warnings": [],
        "notices": [],
        "needs_commit": False,
    }

    if os.path.lexists(data_dir) and is_enforcer_protected_path(data_dir, home_dir=base):
        raise PermissionError(
            "SAFETY VIOLATION: ~/.pnl_journal resolves to a protected PnL Enforcer directory."
        )

    has_legacy = _has_any_legacy_files_in_home(base, check_db=migrate_db, check_aux=migrate_aux)
    has_marker = os.path.isfile(marker_path)
    if not has_legacy and not has_marker:
        if migrate_db:
            ensure_private_dir(data_dir)
        return report

    ensure_private_dir(data_dir)
    if is_enforcer_protected_path(data_dir, home_dir=base):
        raise PermissionError(
            "SAFETY VIOLATION: ~/.pnl_journal resolves to a protected PnL Enforcer directory."
        )

    with _MigrationFileLock(data_dir):
        _sweep_migration_tmp_files_locked(data_dir)
        marker = _read_migration_marker(marker_path)
        prev_unconfirmed_aux_hashes: Dict[str, str] = {}
        if marker is not None and str(marker.get("state") or "") in ("copying", "copied"):
            raw_ah = marker.get("aux_copied_hashes")
            if isinstance(raw_ah, dict):
                prev_unconfirmed_aux_hashes = {
                    str(k): str(v) for k, v in raw_ah.items() if isinstance(k, str) and isinstance(v, str)
                }

        if migrate_db:
            leg_pnl, leg_enf = resolve_legacy_db_candidates(base)
            pnl_exists = os.path.lexists(leg_pnl)
            enf_exists = os.path.lexists(leg_enf)

            # Determine active legacy source (preferring populated enforcer_journal.db over 0-row pnl_journal.db)
            src_db: Optional[str] = None
            secondary_legacy: Optional[str] = None
            secondary_warning: Optional[str] = None
            if pnl_exists and enf_exists:
                if _is_empty_or_zero_user_row_legacy_db(leg_pnl) and not _is_empty_or_zero_user_row_legacy_db(leg_enf):
                    src_db = leg_enf
                    secondary_legacy = leg_pnl
                    secondary_warning = (
                        "Legacy ~/pnl_journal.db had 0 user rows while ~/enforcer_journal.db had data; "
                        "migrating ~/enforcer_journal.db and leaving ~/pnl_journal.db untouched."
                    )
                else:
                    src_db = leg_pnl
                    secondary_legacy = leg_enf
                    secondary_warning = (
                        "Both ~/pnl_journal.db and ~/enforcer_journal.db exist; migrating active "
                        "~/pnl_journal.db and leaving ~/enforcer_journal.db untouched."
                    )
            elif pnl_exists:
                src_db = leg_pnl
            elif enf_exists:
                src_db = leg_enf

            skip_db_copy = False

            # Evaluate marker state machine (B2)
            if marker is not None:
                m_state = str(marker.get("state") or "")
                m_src_name = str(marker.get("source_name") or "")
                if m_src_name not in _VALID_LEGACY_DB_NAMES:
                    m_src_name = ""
                m_src_path = os.path.join(base, m_src_name) if m_src_name else ""
                m_src_present = bool(m_src_path and os.path.lexists(m_src_path))
                if m_state in ("copying", "copied") and m_src_present:
                    # Previous boot never reached confirmed commit (e.g. rollback or crash):
                    # dst_db was never served, so quarantine it and re-copy fresh from legacy!
                    if os.path.lexists(dst_db):
                        _quarantine_unconfirmed_dst_db(dst_db, backups_dir, base)
                    src_db = m_src_path
                elif m_state == "committed" and m_src_present and os.path.lexists(dst_db):
                    expected_sig = marker.get("source_signature")
                    try:
                        cur_sig = _db_file_signature(m_src_path)
                    except OSError:
                        cur_sig = None
                    if isinstance(expected_sig, dict) and cur_sig == expected_sig:
                        # Legacy DB unchanged since commit -> retry retirement in Phase 2
                        report["retire_db_src"] = m_src_path
                        report["retire_db_sig"] = cur_sig
                        report["needs_commit"] = True
                        skip_db_copy = True
                    else:
                        # True split-brain: legacy DB changed after commit!
                        msg = (
                            f"Split-brain detected: both ~/.pnl_journal/{JOURNAL_DB_FILENAME} and a modified "
                            f"~/{m_src_name} exist. Keeping ~/.pnl_journal/{JOURNAL_DB_FILENAME} and leaving "
                            f"~/{m_src_name} untouched."
                        )
                        report["warnings"].append(msg)
                        report["notices"].append(msg)
                        report["skipped_existing"].append(JOURNAL_DB_FILENAME)
                        skip_db_copy = True
                elif m_state in ("committed", "copied", "copying") and m_src_name and not m_src_present:
                    # Legacy DB already gone (whether dst_db exists or not); clean up stale marker
                    try:
                        os.unlink(marker_path)
                    except OSError:
                        pass
                    if os.path.lexists(dst_db):
                        skip_db_copy = True

            # Check pre-existing destination DB (Sign-Off #1 Option A: strict no-overwrite on any valid DB!)
            if not skip_db_copy and os.path.lexists(dst_db):
                if src_db and _is_true_zero_byte_placeholder_db(dst_db):
                    # True 0-byte placeholder with no non-empty sidecars -> safe to remove and migrate
                    _unlink_with_retry(dst_db)
                    _clear_orphan_dst_sidecars_fail_closed(dst_db, backups_dir, base)
                else:
                    if src_db:
                        msg = (
                            f"Both ~/.pnl_journal/{JOURNAL_DB_FILENAME} and legacy ~/{os.path.basename(src_db)} "
                            f"exist. Refusing to overwrite ~/.pnl_journal/{JOURNAL_DB_FILENAME}; legacy file left untouched."
                        )
                        report["warnings"].append(msg)
                        report["notices"].append(msg)
                        report["skipped_existing"].append(JOURNAL_DB_FILENAME)
                    skip_db_copy = True

            # Stage & verify SQLite backup copy (copy-first; legacy stays intact until Phase 2 commit!)
            if not skip_db_copy and src_db:
                if os.path.islink(src_db):
                    raise RuntimeError(
                        f"Refusing to auto-migrate symlinked legacy database ~/{os.path.basename(src_db)}. "
                        "Move it manually or pass an explicit --db path."
                    )
                if not os.path.isfile(src_db):
                    raise RuntimeError(f"Legacy database path ~/{os.path.basename(src_db)} is not a regular file.")
                assert_never_enforcer_path_base(src_db, home_dir=base)
                assert_never_enforcer_path_base(dst_db, home_dir=base)
                _clear_orphan_dst_sidecars_fail_closed(dst_db, backups_dir, base)

                pre_sig = _db_file_signature(src_db)
                _write_migration_marker(
                    marker_path,
                    {
                        "state": "copying",
                        "source_name": os.path.basename(src_db),
                        "source_signature": pre_sig,
                        "started_ts": time.time(),
                        "aux_copied_hashes": dict(prev_unconfirmed_aux_hashes),
                    },
                    home_dir=base,
                )

                tmp_db = os.path.join(
                    data_dir,
                    f".pnl_journal.db.migrate.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}.tmp",
                )
                src_conn: Optional[sqlite3.Connection] = None
                tmp_conn: Optional[sqlite3.Connection] = None
                published = False
                try:
                    src_conn = sqlite3.connect(src_db, timeout=3.0, isolation_level=None)
                    src_conn.execute("PRAGMA busy_timeout = 3000;")
                    src_conn.execute("PRAGMA locking_mode = EXCLUSIVE;")
                    src_conn.execute("BEGIN EXCLUSIVE;")
                    src_conn.execute("ROLLBACK;")  # retains exclusive lock without open txn!

                    tmp_conn = sqlite3.connect(tmp_db, timeout=10.0)
                    src_conn.backup(tmp_conn)
                    jm_row = tmp_conn.execute("PRAGMA journal_mode = DELETE;").fetchone()
                    if not jm_row or str(jm_row[0]).strip().lower() != "delete":
                        raise RuntimeError(
                            f"Migrated SQLite temp file did not switch to DELETE journal mode (got {jm_row!r})."
                        )
                    tmp_conn.commit()
                    tmp_conn.close()
                    tmp_conn = None

                    tmp_wal = f"{tmp_db}-wal"
                    if os.path.isfile(tmp_wal) and os.path.getsize(tmp_wal) > 0:
                        raise RuntimeError("Migrated SQLite temp file still has a non-empty -wal sidecar.")

                    if not JournalDB._verify_sqlite_file_quick_check(tmp_db):
                        raise RuntimeError(
                            f"Migrated database failed PRAGMA quick_check for ~/{os.path.basename(src_db)}."
                        )

                    _fsync_file(tmp_db)
                    src_conn.close()
                    src_conn = None

                    # Capture signature AFTER closing exclusive src_conn (WAL checkpoint updates mtime/size)
                    post_sig = _db_file_signature(src_db)

                    _publish_file_no_clobber(tmp_db, dst_db, retries=8)
                    published = True
                    _fsync_dir_posix(data_dir)

                    _write_migration_marker(
                        marker_path,
                        {
                            "state": "copied",
                            "source_name": os.path.basename(src_db),
                            "source_signature": post_sig,
                            "copied_ts": time.time(),
                            "aux_copied_hashes": dict(prev_unconfirmed_aux_hashes),
                        },
                        home_dir=base,
                    )
                    report["db_copied_from"] = src_db
                    report["retire_db_src"] = src_db
                    report["retire_db_sig"] = post_sig
                    report["needs_commit"] = True
                    # Emit secondary legacy notice ONLY after active DB was actually copied (Medium #7)
                    if secondary_legacy:
                        if secondary_warning:
                            report["warnings"].append(secondary_warning)
                        report["notices"].append(
                            f"Migrated active database to ~/.pnl_journal/{JOURNAL_DB_FILENAME}. "
                            f"Older legacy file ~/{os.path.basename(secondary_legacy)} was left untouched."
                        )
                except Exception as exc:
                    if not published:
                        try:
                            if os.path.isfile(marker_path):
                                os.unlink(marker_path)
                        except OSError:
                            pass
                    raise RuntimeError(
                        f"Failed to migrate legacy database ~/{os.path.basename(src_db)} to "
                        f"~/.pnl_journal/{JOURNAL_DB_FILENAME}: {exc}"
                    ) from exc
                finally:
                    if tmp_conn is not None:
                        try:
                            tmp_conn.close()
                        except Exception:
                            pass
                    if src_conn is not None:
                        try:
                            src_conn.close()
                        except Exception:
                            pass
                    for p_clean in (tmp_db, f"{tmp_db}-wal", f"{tmp_db}-shm", f"{tmp_db}-journal"):
                        if os.path.lexists(p_clean):
                            try:
                                os.unlink(p_clean)
                            except OSError:
                                pass

        if migrate_aux:
            # Phase 1 copies config/token (never fails closed; legacy stays intact until Phase 2 commit).
            # High #4: if a prior unconfirmed Phase-1 copy exists (rollback recovery) and legacy rotated,
            # quarantine the unconfirmed stale copy and re-copy fresh from legacy!
            new_aux_hashes: Dict[str, str] = dict(prev_unconfirmed_aux_hashes)
            for fname, restrictive in LEGACY_CONFIG_TOKEN_FILES:
                src_p = os.path.join(base, fname)
                dst_p = os.path.join(data_dir, fname)
                if not os.path.isfile(src_p):
                    continue
                if os.path.islink(src_p) and is_enforcer_protected_path(src_p, home_dir=base):
                    continue
                try:
                    if (
                        fname in prev_unconfirmed_aux_hashes
                        and os.path.isfile(dst_p)
                        and _sha256_file(dst_p) == prev_unconfirmed_aux_hashes[fname]
                        and _sha256_file(src_p) != prev_unconfirmed_aux_hashes[fname]
                    ):
                        _quarantine_unconfirmed_aux_file(dst_p, backups_dir, base)

                    res = _copy_file_no_overwrite(
                        src_p, dst_p, restrictive=restrictive, home_dir=base, retries=5
                    )
                    if res == "copied":
                        new_aux_hashes[fname] = _sha256_file(dst_p)
                        report["aux_copied"].append(fname)
                        report["aux_retire_candidates"].append(fname)
                        report["needs_commit"] = True
                    elif res == "already_identical":
                        report["aux_retire_candidates"].append(fname)
                        report["needs_commit"] = True
                    else:
                        report["skipped_existing"].append(fname)
                        msg = (
                            f"Both ~/.pnl_journal/{fname} and legacy ~/{fname} exist with different contents; "
                            f"keeping ~/.pnl_journal/{fname} and leaving legacy file untouched."
                        )
                        report["warnings"].append(msg)
                        report["notices"].append(msg)
                except OSError as exc:
                    msg = f"Could not copy legacy ~/{fname} into ~/.pnl_journal/ ({type(exc).__name__}); continuing."
                    report["warnings"].append(msg)
                    report["notices"].append(msg)

            # Persist `aux_copied_hashes` in `.legacy_migration.json` so rollback recovery knows
            # which ~/.pnl_journal/ config/token copies were unconfirmed Phase-1 snapshots (High #4)
            if report["aux_copied"]:
                cur_m = _read_migration_marker(marker_path)
                if cur_m is not None:
                    cur_m["aux_copied_hashes"] = new_aux_hashes
                    _write_migration_marker(marker_path, cur_m, home_dir=base)
                else:
                    _write_migration_marker(
                        marker_path,
                        {
                            "state": "copied",
                            "source_name": "",
                            "copied_ts": time.time(),
                            "aux_copied_hashes": new_aux_hashes,
                        },
                        home_dir=base,
                    )

        # Check if Phase 2 still has logs or legacy .bak files to sweep
        if not report["needs_commit"]:
            if migrate_db:
                try:
                    for entry in os.listdir(base):
                        if _LEGACY_BAK_GROUP_RE.match(entry) or _LEGACY_BAK_TMP_RE.match(entry):
                            report["needs_commit"] = True
                            break
                except OSError:
                    pass
            if migrate_aux and not report["needs_commit"]:
                for fname, _ in LEGACY_LOG_BUFFER_FILES:
                    if os.path.isfile(os.path.join(base, fname)):
                        report["needs_commit"] = True
                        break

    return report


def commit_legacy_migration(
    home_dir: Optional[str] = None,
    plan: Optional[Dict[str, Any]] = None,
    *,
    migrate_db: bool = True,
    migrate_aux: bool = True,
) -> Dict[str, Any]:
    """Phase 2 (Post-Confirmed-Boot Commit & Legacy Retirement):
    Called ONLY after SQLite opened cleanly, `server_activate()` succeeded, `_confirm_pending_update_boot()`
    completed, and the on-disk build matches `_BOOT_BUILD_ID`.
      - Marks migration committed and retires legacy DB into `~/.pnl_journal/backups/<name>.pre_datadir.bak`.
      - Sweeps legacy `*.bak`, sibling `-wal`/`-shm`/`-journal`, and `.bak.corrupt.*` into `backups/`
        (renaming true orphan sidecars with `.orphan` and deleting stale `.bak.tmp.*`).
      - Retires legacy config/token ONLY when SHA-256 matches destination in `~/.pnl_journal/`.
      - Moves legacy logs/diagnostics/bug-buffer (using `.legacy` suffix when destination already exists)."""
    base = os.path.abspath(home_dir if home_dir is not None else os.path.expanduser("~"))
    data_dir = resolve_journal_data_dir(base)
    backups_dir = resolve_journal_backups_dir(base)
    marker_path = os.path.join(data_dir, MIGRATION_MARKER_FILENAME)

    summary: Dict[str, Any] = {
        "retired_db": None,
        "retired_aux": [],
        "moved_logs": [],
        "swept_backups": [],
        "deleted_stale_bak_tmps": [],
        "skipped_existing": [],
        "warnings": [],
        "notices": [],
    }

    if not os.path.isdir(data_dir):
        return summary
    if is_enforcer_protected_path(data_dir, home_dir=base):
        raise PermissionError("SAFETY VIOLATION: ~/.pnl_journal resolves to a protected PnL Enforcer directory.")

    with _MigrationFileLock(data_dir):
        marker = _read_migration_marker(marker_path)

        # 1. Retire migrated legacy DB into backups/<name>.pre_datadir.bak
        if migrate_db:
            retire_src: Optional[str] = None
            expected_sig: Optional[Dict[str, Any]] = None
            if plan and plan.get("retire_db_src"):
                retire_src = str(plan["retire_db_src"])
                expected_sig = plan.get("retire_db_sig") if isinstance(plan.get("retire_db_sig"), dict) else None
            elif (
                marker
                and str(marker.get("state") or "") in ("copied", "committed")
                and str(marker.get("source_name") or "") in _VALID_LEGACY_DB_NAMES
            ):
                retire_src = os.path.join(base, str(marker["source_name"]))
                expected_sig = marker.get("source_signature") if isinstance(marker.get("source_signature"), dict) else None

            if retire_src and os.path.isfile(retire_src):
                src_name = os.path.basename(retire_src)
                # Mark committed BEFORE touching legacy file so crashes mid-retirement converge cleanly (B2)
                if marker is not None or (plan and plan.get("db_copied_from")):
                    _write_migration_marker(
                        marker_path,
                        {
                            "state": "committed",
                            "source_name": src_name,
                            "source_signature": expected_sig or _db_file_signature(retire_src),
                            "committed_ts": time.time(),
                        },
                        home_dir=base,
                    )
                cur_sig = _db_file_signature(retire_src)
                if expected_sig is not None and cur_sig != expected_sig:
                    msg = (
                        f"Legacy ~/{src_name} changed before retirement; leaving ~/{src_name} untouched "
                        f"and keeping ~/.pnl_journal/{JOURNAL_DB_FILENAME}."
                    )
                    summary["warnings"].append(msg)
                    summary["notices"].append(msg)
                else:
                    try:
                        ensure_private_dir(backups_dir)
                        retire_dst = os.path.join(backups_dir, f"{src_name}.pre_datadir.bak")
                        if os.path.lexists(retire_dst):
                            retire_dst = os.path.join(
                                backups_dir, f"{src_name}.pre_datadir.{int(time.time())}.{secrets.token_hex(3)}.bak"
                            )
                        mv_res = _move_file_no_overwrite(retire_src, retire_dst, home_dir=base, retries=8)
                        if mv_res == "moved":
                            summary["retired_db"] = os.path.basename(retire_dst)
                            # Remove any leftover checkpointed/empty sidecars of the retired legacy DB
                            for suf in _SQLITE_SIDECAR_SUFFIXES:
                                sp = f"{retire_src}{suf}"
                                if os.path.lexists(sp):
                                    try:
                                        _unlink_with_retry(sp, retries=5)
                                    except OSError:
                                        pass
                            try:
                                if os.path.isfile(marker_path):
                                    os.unlink(marker_path)
                            except OSError:
                                pass
                    except OSError as exc:
                        summary["warnings"].append(
                            f"Could not retire legacy ~/{src_name} to backups/ ({type(exc).__name__}); will retry on next launch."
                        )
            elif marker and str(marker.get("state") or "") in ("copied", "committed"):
                try:
                    os.unlink(marker_path)
                except OSError:
                    pass

            # 2. Sweep legacy *.bak, sibling -wal/-shm/-journal, .bak.corrupt.*, and delete stale *.bak.tmp.*
            try:
                home_entries = sorted(os.listdir(base))
            except OSError:
                home_entries = []

            bak_groups: Dict[str, Dict[str, Any]] = {}
            corrupt_baks: List[str] = []
            for entry in home_entries:
                full_p = os.path.join(base, entry)
                if not os.path.isfile(full_p) or os.path.islink(full_p):
                    continue
                if _LEGACY_BAK_TMP_RE.match(entry):
                    try:
                        _unlink_with_retry(full_p, retries=3)
                        summary["deleted_stale_bak_tmps"].append(entry)
                    except OSError:
                        pass
                    continue
                m = _LEGACY_BAK_GROUP_RE.match(entry)
                if not m:
                    continue
                base_bak, sidecar_kind, corrupt_suf = m.group(1), m.group(2), m.group(3)
                if corrupt_suf:
                    corrupt_baks.append(entry)
                    continue
                grp = bak_groups.setdefault(base_bak, {"main": None, "sidecars": []})
                if sidecar_kind:
                    grp["sidecars"].append(entry)
                else:
                    grp["main"] = entry

            if bak_groups or corrupt_baks:
                ensure_private_dir(backups_dir)

            for cb in corrupt_baks:
                src_cb = os.path.join(base, cb)
                dst_cb = os.path.join(backups_dir, cb)
                try:
                    if _move_file_no_overwrite(src_cb, dst_cb, home_dir=base) == "moved":
                        summary["swept_backups"].append(cb)
                    else:
                        summary["skipped_existing"].append(cb)
                except OSError as exc:
                    summary["warnings"].append(f"Could not move legacy backup ~/{cb} ({type(exc).__name__}).")

            for base_bak, grp in bak_groups.items():
                main_f = grp["main"]
                sidecars = sorted(grp["sidecars"])
                if main_f:
                    # Check BOTH main + all possible SQLite sidecars in backups_dir BEFORE moving
                    # any group member so a moved .bak can NEVER land beside a foreign -wal/-shm/-journal (High #3)
                    members = [*sidecars, main_f]
                    collision_check = [main_f, *(f"{main_f}{s}" for s in _SQLITE_SIDECAR_SUFFIXES)]
                    if any(os.path.lexists(os.path.join(backups_dir, c_name)) for c_name in collision_check):
                        summary["skipped_existing"].append(main_f)
                        continue
                    group_ok = True
                    for m_name in members:
                        try:
                            res = _move_file_no_overwrite(
                                os.path.join(base, m_name),
                                os.path.join(backups_dir, m_name),
                                home_dir=base,
                            )
                            if res == "moved":
                                summary["swept_backups"].append(m_name)
                            else:
                                summary["skipped_existing"].append(m_name)
                                group_ok = False
                                break
                        except OSError as exc:
                            summary["warnings"].append(
                                f"Could not move legacy backup file ~/{m_name} ({type(exc).__name__})."
                            )
                            group_ok = False
                            break
                    if not group_ok:
                        continue
                else:
                    # True orphan sidecars without a sibling .bak in ~/: rename with .orphan so SQLite
                    # can NEVER reunite a foreign -wal with an unrelated same-named .bak in backups/!
                    for sc_name in sidecars:
                        dst_sc = os.path.join(backups_dir, f"{sc_name}.orphan")
                        if os.path.lexists(dst_sc):
                            dst_sc = os.path.join(
                                backups_dir, f"{sc_name}.{int(time.time())}.{secrets.token_hex(3)}.orphan"
                            )
                        try:
                            if _move_file_no_overwrite(os.path.join(base, sc_name), dst_sc, home_dir=base) == "moved":
                                summary["swept_backups"].append(os.path.basename(dst_sc))
                        except OSError as exc:
                            summary["warnings"].append(
                                f"Could not move orphan backup sidecar ~/{sc_name} ({type(exc).__name__})."
                            )

        # 3. Retire legacy config/token ONLY when SHA-256 matches destination in ~/.pnl_journal/.
        # Medium #6: When `migrate_db=False` (custom `--db` run) and an un-migrated legacy default DB
        # still lives in `~/` without `~/.pnl_journal/pnl_journal.db`, keep legacy aux files in `~/`
        # (copy-only!) so a live v2.2.0 default-DB server doesn't have its config/token/log yanked!
        defer_aux_retire = (
            not migrate_db
            and not os.path.lexists(os.path.join(data_dir, JOURNAL_DB_FILENAME))
            and resolve_v22_legacy_db_path(base) is not None
        )
        if migrate_aux and not defer_aux_retire:
            for fname, _ in LEGACY_CONFIG_TOKEN_FILES:
                src_p = os.path.join(base, fname)
                dst_p = os.path.join(data_dir, fname)
                if not os.path.isfile(src_p) or not os.path.isfile(dst_p):
                    continue
                if is_enforcer_protected_path(src_p, home_dir=base):
                    continue
                try:
                    if _sha256_file(src_p) == _sha256_file(dst_p):
                        _unlink_with_retry(src_p, retries=5)
                        summary["retired_aux"].append(fname)
                except OSError as exc:
                    summary["warnings"].append(
                        f"Could not unlink already-migrated ~/{fname} ({type(exc).__name__}); will retry later."
                    )

            # 4. Move legacy logs / diagnostics / bug buffer (preserving under .legacy.* if dst exists)
            for fname, restrictive in LEGACY_LOG_BUFFER_FILES:
                src_p = os.path.join(base, fname)
                if not os.path.isfile(src_p):
                    continue
                if is_enforcer_protected_path(src_p, home_dir=base):
                    continue
                dst_p = os.path.join(data_dir, fname)
                if os.path.lexists(dst_p):
                    dst_p = os.path.join(data_dir, _legacy_alt_name(fname))
                if os.path.lexists(dst_p):
                    summary["skipped_existing"].append(fname)
                    continue
                try:
                    res = _move_file_no_overwrite(src_p, dst_p, restrictive=restrictive, home_dir=base)
                    if res == "moved":
                        summary["moved_logs"].append(os.path.basename(dst_p))
                    else:
                        summary["skipped_existing"].append(fname)
                except OSError as exc:
                    summary["warnings"].append(
                        f"Could not move legacy ~/{fname} ({type(exc).__name__}); leaving in place."
                    )

            # Clean up aux-only marker if no DB retirement remains pending
            cur_m_end = _read_migration_marker(marker_path)
            if cur_m_end is not None and not str(cur_m_end.get("source_name") or ""):
                try:
                    os.unlink(marker_path)
                except OSError:
                    pass

    return summary


USER_HOME = os.path.expanduser("~")
LEGACY_DEFAULT_DB_PATH = os.path.join(USER_HOME, LEGACY_DB_FILENAME)
LEGACY_PNL_DB_PATH = os.path.join(USER_HOME, JOURNAL_DB_FILENAME)
NEW_DEFAULT_DB_PATH = resolve_default_db_path(USER_HOME)
DEFAULT_DB_PATH = NEW_DEFAULT_DB_PATH
SCHEMA_VERSION = 2

DEC_ZERO = Decimal("0")
DEC_ONE = Decimal("1")
DEC_HUNDRED = Decimal("100")
CENT_QUANT = Decimal("0.01")
FEE_QUANT = Decimal("0.0001")
AVG_PRICE_QUANT = Decimal("0.000001")
PRICE_QUANT = Decimal("0.0000000001")
QTY_QUANT = Decimal("0.000001")


# ==============================================================================
# Pure-Stdlib US Eastern Timezone Engine (2007..2099, Zero tzdata Dependency)
# ==============================================================================

def _nth_weekday_of_month(year: int, month: int, weekday: int, n: int) -> dt.date:
    """Returns date of the n-th weekday (0=Mon..6=Sun) in (year, month)."""
    first = dt.date(year, month, 1)
    offset = (weekday - first.weekday()) % 7
    day = 1 + offset + (n - 1) * 7
    return dt.date(year, month, day)


# ==============================================================================
# Daily Tile Label Normalization, Empty-Day Headlines & Offline NYSE Holidays
# ==============================================================================

MAX_DAILY_TILE_LABEL_LEN = 80
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_TILE_LABEL_WS_RE = re.compile(r"[\t\n\x0b\x0c\r \u00a0]+")
_TILE_LABEL_STRIP_CTRL_BIDI_RE = re.compile(
    r"[\x00-\x08\x0e-\x1f\x7f-\x9f\ufeff\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)
_TILE_LABEL_MULTI_SPACE_RE = re.compile(r" {2,}")

_MD_FENCE_RE = re.compile(r"^(?:`{3,}|~{3,})")
_MD_HR_RE = re.compile(r"^(?:[-*_]\s*){3,}$")
_MD_SETEXT_EQ_RE = re.compile(r"^={3,}\s*$")
_MD_BARE_ATX_RE = re.compile(r"^#{1,6}$")
_MD_BARE_LIST_RE = re.compile(r"^(?:[-*+]|\d{1,2}[.)])$")
_MD_BLOCKQUOTE_RE = re.compile(r"^(?:>\s*)+")
_MD_ATX_RE = re.compile(r"^#{1,6}\s+")
_MD_BULLET_RE = re.compile(r"^[-*+]\s+(?:\[[ xX]\](?:\s+|$))?")
_MD_ORDERED_RE = re.compile(r"^\d{1,2}[.)]\s+")


def normalize_daily_tile_label(raw: Any) -> str:
    """Authoritative normalizer for `daily_notes.tile_label` (mirrors JS `normalizeTileLabel`).
    Strips lone UTF-16 surrogates, C0/C1 controls, BOM, and BiDi overrides/isolates while
    preserving U+200D (ZWJ) and U+FE0F so compound emoji sequences stay intact."""
    if raw is None:
        return ""
    s = str(raw)
    s = _LONE_SURROGATE_RE.sub("", s)
    s = _TILE_LABEL_WS_RE.sub(" ", s)
    s = _TILE_LABEL_STRIP_CTRL_BIDI_RE.sub("", s)
    s = _TILE_LABEL_MULTI_SPACE_RE.sub(" ", s).strip(" ")
    if len(s) > MAX_DAILY_TILE_LABEL_LEN:
        s = s[:MAX_DAILY_TILE_LABEL_LEN].rstrip(" ")
    return s


def extract_empty_day_headline(tile_label: str, notes: str, max_chars: int = 240) -> str:
    """Returns the calendar banner headline for a 0-trade day:
    (a) explicit normalized `tile_label` if non-empty, else
    (b) first readable line of `notes` (bounded to 4096 chars / 25 lines) with
    common Markdown block/list prefixes stripped and non-greedy symmetric outer
    emphasis/inline-code wrappers unwrapped."""
    limit = max(1, int(max_chars))
    norm_lbl = normalize_daily_tile_label(tile_label)
    if norm_lbl:
        return norm_lbl[:limit].rstrip(" ")

    raw_notes = str(notes or "")[:4096]
    if not raw_notes:
        return ""

    for raw_line in raw_notes.splitlines()[:25]:
        line = _LONE_SURROGATE_RE.sub("", raw_line)
        line = _TILE_LABEL_WS_RE.sub(" ", line)
        line = _TILE_LABEL_STRIP_CTRL_BIDI_RE.sub("", line)
        line = _TILE_LABEL_MULTI_SPACE_RE.sub(" ", line).strip(" ")
        if not line:
            continue
        if (
            _MD_FENCE_RE.match(line)
            or _MD_HR_RE.match(line)
            or _MD_SETEXT_EQ_RE.match(line)
            or _MD_BARE_ATX_RE.match(line)
            or _MD_BARE_LIST_RE.match(line)
        ):
            continue

        # Strip up to 4 layers of nested Markdown block/list prefixes (e.g., `> ## - [x] Vacation`)
        for _ in range(4):
            prev = line
            line = _MD_BLOCKQUOTE_RE.sub("", line, count=1).strip(" ")
            line = _MD_ATX_RE.sub("", line, count=1).strip(" ")
            line = _MD_BULLET_RE.sub("", line, count=1).strip(" ")
            line = _MD_ORDERED_RE.sub("", line, count=1).strip(" ")
            if line == prev or not line:
                break

        if (
            not line
            or _MD_FENCE_RE.match(line)
            or _MD_HR_RE.match(line)
            or _MD_SETEXT_EQ_RE.match(line)
            or _MD_BARE_ATX_RE.match(line)
            or _MD_BARE_LIST_RE.match(line)
        ):
            continue

        # Non-greedy outer emphasis/inline-code unwrap: only unwrap when the closing
        # delimiter does NOT appear inside the inner slice (so `**A** until **B**` or
        # `` `A` and `B` `` never leave unmatched inner markers).
        for _ in range(3):
            unwrapped = False
            for delim in ("**", "__", "`"):
                dlen = len(delim)
                if len(line) > 2 * dlen and line.startswith(delim) and line.endswith(delim):
                    inner = line[dlen:-dlen]
                    if delim == "`" and (inner.startswith("`") or inner.endswith("`")):
                        continue
                    if delim not in inner and inner.strip(" "):
                        line = inner.strip(" ")
                        unwrapped = True
                        break
            if not unwrapped:
                break

        line = _TILE_LABEL_MULTI_SPACE_RE.sub(" ", line).strip(" ")
        if line:
            return line[:limit].rstrip(" ")

    return ""


def _easter_sunday_gregorian(year: int) -> dt.date:
    """Anonymous Gregorian Computus (Meeus/Jones/Butcher integer algorithm)."""
    a = year % 19
    b = year // 100
    c = year % 100
    d = b // 4
    e = b % 4
    f = (b + 8) // 25
    g = (b - f + 1) // 3
    h = (19 * a + b - d - g + 15) % 30
    i = c // 4
    k = c % 4
    l = (32 + 2 * e + 2 * i - h - k) % 7
    m = (a + 11 * h + 22 * l) // 451
    month = (h + l - 7 * m + 114) // 31
    day = ((h + l - 7 * m + 114) % 31) + 1
    return dt.date(year, month, day)


def _observe_nyse_fixed_holiday(d: dt.date) -> Tuple[dt.date, bool]:
    """NYSE fixed-date holiday observation rule: Sat -> preceding Fri, Sun -> following Mon."""
    wd = d.weekday()
    if wd == 5:
        return (d - dt.timedelta(days=1), True)
    if wd == 6:
        return (d + dt.timedelta(days=1), True)
    return (d, False)


_NYSE_SPECIAL_CLOSURES: Dict[dt.date, Tuple[str, str]] = {
    dt.date(2025, 1, 9): ("Day of Mourning", "National Day of Mourning (President Jimmy Carter)"),
    dt.date(2018, 12, 5): ("Day of Mourning", "National Day of Mourning (President George H.W. Bush)"),
    dt.date(2012, 10, 30): ("Hurricane Sandy", "NYSE Closed \u2014 Hurricane Sandy"),
    dt.date(2012, 10, 29): ("Hurricane Sandy", "NYSE Closed \u2014 Hurricane Sandy"),
    dt.date(2007, 1, 2): ("Day of Mourning", "National Day of Mourning (President Gerald R. Ford)"),
    dt.date(2004, 6, 11): ("Day of Mourning", "National Day of Mourning (President Ronald Reagan)"),
    dt.date(2001, 9, 14): ("Market Closed (9/11)", "NYSE Closed \u2014 September 11"),
    dt.date(2001, 9, 13): ("Market Closed (9/11)", "NYSE Closed \u2014 September 11"),
    dt.date(2001, 9, 12): ("Market Closed (9/11)", "NYSE Closed \u2014 September 11"),
    dt.date(2001, 9, 11): ("Market Closed (9/11)", "NYSE Closed \u2014 September 11"),
}


@functools.lru_cache(maxsize=256)
def _compute_nyse_holidays_for_year_cached(year: int) -> Dict[dt.date, Tuple[str, str, bool]]:
    """Pure-stdlib offline NYSE full-day closure map for `1990 <= year <= 2199`."""
    if year < 1990 or year > 2199:
        return {}
    out: Dict[dt.date, Tuple[str, str, bool]] = {}

    # 1. New Year's Day (NYSE Rule 7.2: if Jan 1 is Saturday, preceding Fri Dec 31 stays OPEN)
    jan1 = dt.date(year, 1, 1)
    if jan1.weekday() < 5:
        out[jan1] = ("New Year's Day", "New Year's Day", False)
    elif jan1.weekday() == 6:
        out[dt.date(year, 1, 2)] = ("New Year's Day", "New Year's Day (Observed)", True)

    # 2. MLK Jr. Day (NYSE first observed in 1998: 3rd Monday of Jan)
    if year >= 1998:
        out[_nth_weekday_of_month(year, 1, 0, 3)] = (
            "MLK Jr. Day",
            "Martin Luther King, Jr. Day",
            False,
        )

    # 3. Presidents' Day (3rd Monday of Feb)
    out[_nth_weekday_of_month(year, 2, 0, 3)] = (
        "Presidents' Day",
        "Presidents' Day (Washington's Birthday)",
        False,
    )

    # 4. Good Friday (Friday before Gregorian Easter Sunday)
    out[_easter_sunday_gregorian(year) - dt.timedelta(days=2)] = (
        "Good Friday",
        "Good Friday",
        False,
    )

    # 5. Memorial Day (Last Monday of May)
    may31 = dt.date(year, 5, 31)
    out[may31 - dt.timedelta(days=may31.weekday())] = (
        "Memorial Day",
        "Memorial Day",
        False,
    )

    # 6. Juneteenth (NYSE first observed in 2022)
    if year >= 2022:
        jun_d, jun_obs = _observe_nyse_fixed_holiday(dt.date(year, 6, 19))
        out[jun_d] = (
            "Juneteenth",
            "Juneteenth National Independence Day" + (" (Observed)" if jun_obs else ""),
            jun_obs,
        )

    # 7. Independence Day
    jul_d, jul_obs = _observe_nyse_fixed_holiday(dt.date(year, 7, 4))
    out[jul_d] = (
        "Independence Day",
        "Independence Day" + (" (Observed)" if jul_obs else ""),
        jul_obs,
    )

    # 8. Labor Day (1st Monday of Sep)
    out[_nth_weekday_of_month(year, 9, 0, 1)] = (
        "Labor Day",
        "Labor Day",
        False,
    )

    # 9. Thanksgiving Day (4th Thursday of Nov)
    out[_nth_weekday_of_month(year, 11, 3, 4)] = (
        "Thanksgiving Day",
        "Thanksgiving Day",
        False,
    )

    # 10. Christmas Day
    xmas_d, xmas_obs = _observe_nyse_fixed_holiday(dt.date(year, 12, 25))
    out[xmas_d] = (
        "Christmas Day",
        "Christmas Day" + (" (Observed)" if xmas_obs else ""),
        xmas_obs,
    )

    # 11. Historical unscheduled full-day NYSE closures
    for sp_d, (sp_short, sp_full) in _NYSE_SPECIAL_CLOSURES.items():
        if sp_d.year == year:
            out[sp_d] = (sp_short, sp_full, False)

    return out


def get_nyse_holiday(d: dt.date) -> Optional[Dict[str, Any]]:
    """Returns `{"name", "full_name", "observed"}` if `d` is a full-day weekday NYSE closure
    (1990..2199), else `None`. Weekend dates always return `None`."""
    if not isinstance(d, dt.date) or d.weekday() >= 5 or not (1990 <= d.year <= 2199):
        return None
    entry = _compute_nyse_holidays_for_year_cached(d.year).get(d)
    if entry is None:
        return None
    return {
        "name": entry[0],
        "full_name": entry[1],
        "observed": entry[2],
    }


def _us_eastern_dst_bounds_local(year: int) -> Tuple[dt.datetime, dt.datetime]:
    """Post-2007 US Energy Policy Act DST transitions (naive local wall time):
    Starts 2nd Sunday in March at 02:00 local; ends 1st Sunday in November at 02:00 local."""
    if year < 2007 or year > 2099:
        raise ValueError(f"US Eastern DST table only supports years 2007..2099, got {year}")
    dst_start_day = _nth_weekday_of_month(year, 3, 6, 2)
    dst_end_day = _nth_weekday_of_month(year, 11, 6, 1)
    return (
        dt.datetime.combine(dst_start_day, dt.time(2, 0, 0)),
        dt.datetime.combine(dst_end_day, dt.time(2, 0, 0)),
    )


def _us_eastern_dst_bounds_utc(year: int) -> Tuple[dt.datetime, dt.datetime]:
    """UTC transition instants for US Eastern DST:
    March 2nd Sunday 02:00 EST == 07:00 UTC.
    November 1st Sunday 02:00 EDT == 06:00 UTC."""
    if year < 2007 or year > 2099:
        raise ValueError(f"US Eastern DST table only supports years 2007..2099, got {year}")
    dst_start_day = _nth_weekday_of_month(year, 3, 6, 2)
    dst_end_day = _nth_weekday_of_month(year, 11, 6, 1)
    return (
        dt.datetime(dst_start_day.year, dst_start_day.month, dst_start_day.day, 7, 0, 0),
        dt.datetime(dst_end_day.year, dst_end_day.month, dst_end_day.day, 6, 0, 0),
    )


def et_naive_to_utc(naive_et: dt.datetime, fold: int = 0) -> dt.datetime:
    """Converts a naive US Eastern datetime to naive UTC datetime.
    Handles nonexistent spring-forward gap (02:00..02:59 -> clamps/raises cleanly)
    and fall-back ambiguous hour via `fold` (0=EDT -4h, 1=EST -5h)."""
    start_local, end_local = _us_eastern_dst_bounds_local(naive_et.year)
    gap_end = start_local + dt.timedelta(hours=1)
    ambig_start = end_local - dt.timedelta(hours=1)

    if start_local <= naive_et < gap_end:
        raise ValueError(f"Nonexistent US Eastern DST spring-forward local time: {naive_et}")

    if ambig_start <= naive_et < end_local:
        offset_hours = -5 if fold == 1 else -4
    elif gap_end <= naive_et < ambig_start:
        offset_hours = -4
    else:
        offset_hours = -5

    return naive_et - dt.timedelta(hours=offset_hours)


def utc_naive_to_et(naive_utc: dt.datetime) -> dt.datetime:
    """Converts a naive UTC datetime to naive US Eastern wall-clock datetime."""
    start_utc, end_utc = _us_eastern_dst_bounds_utc(naive_utc.year)
    offset_hours = -4 if (start_utc <= naive_utc < end_utc) else -5
    return naive_utc + dt.timedelta(hours=offset_hours)


def et_str_to_utc_iso(et_str: str) -> str:
    """'YYYY-MM-DD HH:MM:SS' (US Eastern) -> 'YYYY-MM-DDTHH:MM:SSZ' (UTC)."""
    naive_et = dt.datetime.strptime(et_str, "%Y-%m-%d %H:%M:%S")
    naive_utc = et_naive_to_utc(naive_et)
    return naive_utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_to_utc_et_and_us(iso_str: str) -> Tuple[str, str, str, int]:
    """Parses an ISO-8601 timestamp (e.g. '2026-11-20T15:33:14.250+0000' or '...Z')
    and returns (exec_time_utc_iso_sec, exec_time_et_str_sec, trade_date_et_str, epoch_microseconds)."""
    s = str(iso_str or "").strip()
    if not s:
        raise ValueError("Empty ISO timestamp")
    if s.endswith("Z"):
        s_norm = s[:-1] + "+00:00"
    elif re.search(r"[+-]\d{4}$", s):
        s_norm = s[:-5] + s[-5:-2] + ":" + s[-2:]
    else:
        s_norm = s
    parsed = dt.datetime.fromisoformat(s_norm)
    if parsed.tzinfo is None:
        aware_utc = parsed.replace(tzinfo=dt.timezone.utc)
    else:
        aware_utc = parsed.astimezone(dt.timezone.utc)
    epoch_us = int(round(aware_utc.timestamp() * 1_000_000))
    naive_utc_sec = aware_utc.replace(tzinfo=None, microsecond=0)
    naive_et_sec = utc_naive_to_et(naive_utc_sec)
    return (
        naive_utc_sec.strftime("%Y-%m-%dT%H:%M:%SZ"),
        naive_et_sec.strftime("%Y-%m-%d %H:%M:%S"),
        naive_et_sec.strftime("%Y-%m-%d"),
        epoch_us,
    )


def parse_iso_to_utc_and_et(iso_str: str) -> Tuple[str, str, str]:
    """Parses an ISO-8601 timestamp (e.g. '2026-11-20T15:33:14+0000' or '...Z')
    and returns (exec_time_utc_iso, exec_time_et_str, trade_date_et_str)."""
    utc_s, et_s, d_s, _ = parse_iso_to_utc_et_and_us(iso_str)
    return utc_s, et_s, d_s


def now_utc_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_et_date_str() -> str:
    naive_utc = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None, microsecond=0)
    return utc_naive_to_et(naive_utc).strftime("%Y-%m-%d")


def _subtract_weekdays(d: dt.date, n_weekdays: int = 2) -> dt.date:
    """Steps backward `n_weekdays` Mon–Fri business days (skipping Saturday/Sunday)."""
    cur = d
    rem = max(0, int(n_weekdays))
    while rem > 0:
        cur -= dt.timedelta(days=1)
        if cur.weekday() < 5:
            rem -= 1
    return cur


_ISO_DATE_STRICT_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")


def _parse_iso_date_safe(raw: Any) -> Optional[dt.date]:
    s = str(raw or "").strip()
    if len(s) != 10 or _ISO_DATE_STRICT_RE.fullmatch(s) is None:
        return None
    try:
        return dt.date.fromisoformat(s)
    except ValueError:
        return None


def et_date_utc_bounds(trade_date_et: str) -> Tuple[int, int, int]:
    """Returns DST-exact `(start_utc_sec, end_utc_excl_sec, et_20_05_utc_sec)` for `YYYY-MM-DD` (US Eastern).
    Uses half-open `[start_utc, next_et_midnight_utc)` rather than `start + 86400` so 23h/25h DST days are exact."""
    s = str(trade_date_et or "").strip()
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", s):
        raise ValueError(f"Invalid trade_date_et format (expected YYYY-MM-DD): {trade_date_et!r}")
    d = dt.date.fromisoformat(s)
    next_d = d + dt.timedelta(days=1)
    start_u = et_naive_to_utc(dt.datetime(d.year, d.month, d.day, 0, 0, 0))
    end_u = et_naive_to_utc(dt.datetime(next_d.year, next_d.month, next_d.day, 0, 0, 0))
    et_20_05_u = et_naive_to_utc(dt.datetime(d.year, d.month, d.day, 20, 5, 0))
    return (
        int(start_u.replace(tzinfo=dt.timezone.utc).timestamp()),
        int(end_u.replace(tzinfo=dt.timezone.utc).timestamp()),
        int(et_20_05_u.replace(tzinfo=dt.timezone.utc).timestamp()),
    )


def normalize_chart_symbol(raw_sym: Any) -> str:
    """Normalizes a chart symbol (equity/ETF or canonical option contract string)."""
    if not isinstance(raw_sym, str):
        raise ValueError("Symbol must be a string.")
    collapsed = " ".join(raw_sym.strip().upper().split())
    if not collapsed or len(collapsed) > 32:
        raise ValueError("Invalid symbol.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in collapsed):
        raise ValueError("Invalid symbol.")
    if not re.fullmatch(r"[A-Z0-9./_-]+(?: [A-Z0-9./_-]+)*", collapsed):
        raise ValueError("Invalid symbol characters.")
    return collapsed


def is_equity_chart_symbol(sym: str) -> bool:
    """Returns True for equity/ETF tickers (including share classes like `BRK.B` or `BRK/B`),
    and False for option contract symbols containing spaces or non-equity characters."""
    s = str(sym or "").strip().upper()
    return bool(re.fullmatch(r"[A-Z0-9./_-]{1,16}", s))


# ==============================================================================
# Decimal, Account, Symbol & Bucket Formatting Helpers
# ==============================================================================

def to_decimal(val: Any, default: Optional[Decimal] = None) -> Optional[Decimal]:
    if val is None or isinstance(val, (bool, dict, list, tuple, set)):
        return default
    if isinstance(val, Decimal):
        return val if val.is_finite() else default
    if isinstance(val, int):
        return Decimal(val)
    if isinstance(val, float):
        if not math.isfinite(val):
            return default
        return Decimal(str(val))
    s = str(val).strip()
    if not s or s.lower() in (
        "--",
        "n/a",
        "null",
        "none",
        "nan",
        "-nan",
        "+nan",
        "inf",
        "-inf",
        "+inf",
        "infinity",
        "-infinity",
        "+infinity",
    ):
        return default
    # Handle parentheses negative format e.g. ($1.23) and currency/comma symbols
    neg = False
    if s.startswith("(") and s.endswith(")"):
        neg = True
        s = s[1:-1].strip()
    s = s.replace("$", "").replace(",", "").strip()
    if s.startswith("+"):
        s = s[1:].strip()
    if not s or s.lower() in (
        "nan",
        "-nan",
        "+nan",
        "inf",
        "-inf",
        "+inf",
        "infinity",
        "-infinity",
        "+infinity",
    ):
        return default
    try:
        d = Decimal(s)
    except decimal.InvalidOperation as exc:
        raise ValueError(f"Unparseable decimal {val!r}") from exc
    if not d.is_finite():
        return default
    return -d if neg else d


def dec_str(d: Optional[Decimal], quant: Decimal = PRICE_QUANT) -> Optional[str]:
    if d is None:
        return None
    q = d.quantize(quant, rounding=ROUND_HALF_UP)
    # Canonical plain decimal string without scientific notation; strip noisy trailing zeros
    # while keeping at least 2 decimal places for money or integer string if exact integer qty
    s = format(q, "f")
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    return s or "0"


def dec_money_float(d: Decimal) -> float:
    return float(d.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP))


def allocate_pro_rata(total_amount: Decimal, weights: Sequence[Decimal], quant: Decimal = FEE_QUANT) -> List[Decimal]:
    """Allocates `total_amount` across `weights` using largest-remainder rounding
    at precision `quant` so `sum(allocations) == total_amount.quantize(quant)`."""
    if not weights:
        return []
    target = total_amount.quantize(quant, rounding=ROUND_HALF_UP)
    total_w = sum(weights, DEC_ZERO)
    if total_w <= DEC_ZERO or target == DEC_ZERO:
        return [DEC_ZERO for _ in weights]

    unit = quant
    total_units = int((target / unit).to_integral_value(rounding=ROUND_HALF_UP))
    sign = -1 if total_units < 0 else 1
    abs_units = abs(total_units)

    exact_shares = [(Decimal(abs_units) * w) / total_w for w in weights]
    floors = [int(x // 1) for x in exact_shares]
    remainders = [(exact_shares[i] - Decimal(floors[i]), i) for i in range(len(weights))]
    shortfall = abs_units - sum(floors)
    remainders.sort(key=lambda pair: (-pair[0], pair[1]))
    for k in range(max(0, shortfall)):
        floors[remainders[k][1]] += 1

    return [Decimal(sign * f) * unit for f in floors]


def _decimal_frac_scale(val_str: str) -> int:
    """Returns number of significant fractional digits in a decimal string."""
    d = Decimal(str(val_str)).normalize()
    exp = d.as_tuple().exponent
    return max(0, -int(exp)) if isinstance(exp, int) else 0


def _prices_match_ulp(p1_str: str, p2_str: str, min_scale: int = 4) -> bool:
    """Precision-aware sub-penny price matcher: returns True when `p1_str == p2_str`,
    or when the finer-precision price quantized to the coarser price's decimal scale
    (floored at `min_scale` decimal places) matches within ±1 ULP."""
    if p1_str == p2_str:
        return True
    try:
        d1 = Decimal(str(p1_str))
        d2 = Decimal(str(p2_str))
    except Exception:
        return False
    if d1 == d2:
        return True
    if (d1 <= DEC_ZERO) != (d2 <= DEC_ZERO):
        return False
    s1 = _decimal_frac_scale(p1_str)
    s2 = _decimal_frac_scale(p2_str)
    coarser_scale = max(min_scale, min(s1, s2))
    ulp = Decimal(10) ** (-coarser_scale)
    if s1 >= s2:
        finer, coarser = d1, d2
    else:
        finer, coarser = d2, d1
    finer_q = finer.quantize(ulp, rounding=ROUND_HALF_UP)
    coarser_q = coarser.quantize(ulp, rounding=ROUND_HALF_UP)
    return abs(finer_q - coarser_q) <= ulp


def _webull_prices_match_placed_tier(
    p1_str: str,
    p2_str: str,
    p1_is_csv_only: bool,
    p2_is_csv_only: bool,
) -> bool:
    """Directional Webull cross-source price matcher for `placed_utc ± 2s` anchored Tier-0 candidates.
    Accepts exact/4-dp ULP matches, plus finer sub-penny CSV `Avg Price` (`scale >= 3`) vs rounded/truncated
    coarser Webull API `filled_price` (`k = max(2, scale_api)`, `|d_csv - d_api| < 10^-k`), while never
    matching two whole-cent prices (`$5.01` vs `$5.02`) or relaxing without directional CSV-vs-API roles."""
    if p1_str == p2_str:
        return True
    try:
        d1 = Decimal(str(p1_str))
        d2 = Decimal(str(p2_str))
    except Exception:
        return False
    if d1 == d2:
        return True
    if (d1 <= DEC_ZERO) != (d2 <= DEC_ZERO):
        return False
    if _prices_match_ulp(p1_str, p2_str, min_scale=4):
        return True
    if p1_is_csv_only and not p2_is_csv_only:
        d_csv, s_csv = d1, _decimal_frac_scale(p1_str)
        d_api, s_api = d2, _decimal_frac_scale(p2_str)
    elif p2_is_csv_only and not p1_is_csv_only:
        d_csv, s_csv = d2, _decimal_frac_scale(p2_str)
        d_api, s_api = d1, _decimal_frac_scale(p1_str)
    else:
        return False
    if s_csv < 3 or s_csv <= s_api:
        return False
    k = max(2, s_api)
    tol = Decimal(10) ** (-k)
    return abs(d_csv - d_api) < tol


def _parse_utc_naive_dt_safe(ts_str: Any) -> Optional[dt.datetime]:
    """Parses a UTC timestamp string (`%Y-%m-%dT%H:%M:%SZ`, falling back to `parse_iso_to_utc_and_et`)
    into a naive UTC `datetime`, returning `None` if unparseable."""
    s = str(ts_str or "").strip()
    if not s:
        return None
    try:
        return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        try:
            norm_utc, _, _ = parse_iso_to_utc_and_et(s)
            return dt.datetime.strptime(norm_utc, "%Y-%m-%dT%H:%M:%SZ")
        except Exception:
            return None


def _canonical_wb_qty_str(val: Any) -> str:
    """Fixed-point canonical quantity string via `dec_str(to_decimal(val), QTY_QUANT)`
    (never scientific notation from `Decimal.normalize()`), falling back to stripped raw text."""
    try:
        qd = to_decimal(val)
        if qd is not None:
            ds = dec_str(qd, QTY_QUANT)
            if ds:
                return ds
    except Exception:
        pass
    return str(val or "").strip()


def _has_webull_placed_time_fallback(raw_ref: Optional[str]) -> bool:
    """Returns True when a Webull CSV row fell back to Placed Time due to blank Filled Time."""
    return bool(raw_ref and "|ft=placed" in str(raw_ref))


def _has_webull_update_time_fallback(raw_ref: Optional[str]) -> bool:
    """Returns True when a Webull API row fell back to terminal update_time due to missing filled_time."""
    return bool(raw_ref and "|ft=update" in str(raw_ref))


def _webull_tier1c_causality_ok(
    c_dt: dt.datetime,
    c_pdt: Optional[dt.datetime],
    c_td: str,
    c_ft_placed: bool,
    a_dt: dt.datetime,
    a_pdt: Optional[dt.datetime],
    a_td: str,
    a_ft_upd: bool,
) -> bool:
    """Shared flag-aware causality guard for Webull Tier 1C (`0s <= e_diff <= 60s`), used identically
    by offline Stage 2 (`_find_duplicate_webull_cross_source_plan`) and online `ingest_executions()` Pass 2A:
      - Case A (unflagged): cross-point causality (`c_dt >= a_pdt - 2s` and `a_dt >= c_pdt - 2s`).
      - Case B (CSV `|ft=placed` only): same ET day, `a_dt >= c_dt - 2s`, and if `a_pdt` is present,
        `a_pdt >= c_dt - 2s` (blocks earlier resting limit API orders) and `a_dt >= a_pdt - 2s`
        (rejects malformed inverted API timestamps).
      - Case C (API `|ft=update` only): same ET day, `c_dt <= a_dt + 5s` (`a_dt` update_time upper bound),
        plus `c_dt >= a_pdt - 2s` and `a_dt >= c_pdt - 2s`.
      - Case D (both `|ft=placed` and `|ft=update`): same ET day, `a_dt >= c_dt - 2s`, and if `a_pdt` is
        present, `a_pdt >= c_dt - 2s` and `a_dt >= a_pdt - 2s`."""
    if not c_ft_placed and not a_ft_upd:
        if a_pdt is not None and (c_dt - a_pdt).total_seconds() < -2.0:
            return False
        if c_pdt is not None and (a_dt - c_pdt).total_seconds() < -2.0:
            return False
        return True
    if c_td != a_td:
        return False
    if c_ft_placed and not a_ft_upd:
        if (a_dt - c_dt).total_seconds() < -2.0:
            return False
        if a_pdt is not None and (
            (a_pdt - c_dt).total_seconds() < -2.0
            or (a_dt - a_pdt).total_seconds() < -2.0
        ):
            return False
        return True
    if a_ft_upd and not c_ft_placed:
        if (c_dt - a_dt).total_seconds() > 5.0:
            return False
        if a_pdt is not None and (c_dt - a_pdt).total_seconds() < -2.0:
            return False
        if c_pdt is not None and (a_dt - c_pdt).total_seconds() < -2.0:
            return False
        return True
    # Case D: both flags (`c_ft_placed and a_ft_upd`)
    if (a_dt - c_dt).total_seconds() < -2.0:
        return False
    if a_pdt is not None and (
        (a_pdt - c_dt).total_seconds() < -2.0
        or (a_dt - a_pdt).total_seconds() < -2.0
    ):
        return False
    return True


def parse_active_webull_fee_attempted_dates(
    raw_val: Any,
    now_epoch: int,
    verified_api_accounts: Optional[Iterable[str]] = None,
    recent_ttl_sec: int = 86400,
    settled_ttl_sec: int = 60 * 86400,
) -> Dict[str, Dict[str, int]]:
    """Parses `webull_fee_attempted_dates_v1` JSON using attempt-time settled TTL semantics:
      - Computes `attempt_et_date` from each stored Unix epoch `ts_v` (`utc_naive_to_et`).
      - Uses `settled_ttl_sec` (`60d`) iff `d_k <= (attempt_et_date - 2d)` AND `acct_u` is verified
        (`verified_api_accounts is None or acct_u in verified_api_accounts`), else `recent_ttl_sec` (`24h`).
      - Rejects negative-age (future) timestamps, non-ISO dates, booleans, and malformed shapes."""
    parsed_att: Dict[str, Dict[str, int]] = {}
    if not raw_val:
        return parsed_att
    try:
        raw_obj = json.loads(str(raw_val))
    except Exception:
        return parsed_att
    if not isinstance(raw_obj, dict):
        return parsed_att
    ver_set: Optional[Set[str]] = None
    if verified_api_accounts is not None:
        ver_set = {str(a).strip().upper() for a in verified_api_accounts if str(a).strip()}
    r_ttl = max(1, int(recent_ttl_sec))
    s_ttl = max(r_ttl, int(settled_ttl_sec))
    now_ep = int(now_epoch)
    for a_k, d_map in raw_obj.items():
        if not isinstance(a_k, str) or not isinstance(d_map, dict):
            continue
        a_u = a_k.strip().upper()
        if not a_u:
            continue
        acct_verified = (ver_set is None) or (a_u in ver_set)
        kept_d: Dict[str, int] = dict(parsed_att.get(a_u) or {})
        for d_k, ts_v in d_map.items():
            if (
                not isinstance(d_k, str)
                or not isinstance(ts_v, (int, float))
                or isinstance(ts_v, bool)
            ):
                continue
            d_clean = d_k.strip()
            if len(d_clean) != 10:
                continue
            try:
                if dt.date.fromisoformat(d_clean).isoformat() != d_clean:
                    continue
            except ValueError:
                continue
            if isinstance(ts_v, float) and not math.isfinite(ts_v):
                continue
            try:
                ts_i = int(ts_v)
            except (OverflowError, ValueError):
                continue
            age_sec = now_ep - ts_i
            if age_sec < 0:
                continue
            try:
                attempt_utc_naive = dt.datetime.fromtimestamp(ts_i, tz=dt.timezone.utc).replace(tzinfo=None)
                attempt_et_date = utc_naive_to_et(attempt_utc_naive).date()
            except (OverflowError, OSError, ValueError):
                continue
            was_settled_at_attempt = d_clean <= (attempt_et_date - dt.timedelta(days=2)).isoformat()
            eff_ttl = s_ttl if (was_settled_at_attempt and acct_verified) else r_ttl
            if age_sec <= eff_ttl:
                prev_ts = kept_d.get(d_clean)
                if prev_ts is None or ts_i > prev_ts:
                    kept_d[d_clean] = ts_i
        if kept_d:
            parsed_att[a_u] = kept_d
    return parsed_att


def _match_webull_cross_source_tier(
    p1_str: str,
    p2_str: str,
    p1_is_csv_only: bool,
    p2_is_csv_only: bool,
    e_diff: float,
    p_diff: Optional[float],
    *,
    ft_is_placed_fallback: bool = False,
    ft_is_update_fallback: bool = False,
    allow_tier1c: bool = False,
) -> Optional[Tuple[int, float]]:
    """Single pure classifier shared by offline self-heal (`_find_duplicate_webull_cross_source_plan`),
    online `ingest_executions()` Pass 2, and `check_cross_account_webull_twins()`:
      - Tier 0 (`p_diff <= 2.0s`): `_webull_prices_match_placed_tier` -> `(0, p_diff)`
      - Tier 1A (`e_diff <= 5.0s`, excluding `|ft=placed` & `|ft=update`): `_webull_prices_match_placed_tier`
        -> `(1, e_diff)` (heals OTO/bracket child orders and modified orders with 2-dp API vs 3..10-dp CSV prices)
      - Tier 1B (`e_diff <= 60.0s`, excluding `|ft=update`): strict 4-dp `_prices_match_ulp` -> `(2, e_diff)`
      - Tier 1C (`e_diff <= 60.0s`, when `allow_tier1c=True`, permitting `|ft=placed` / `|ft=update` when
        guarded by `_webull_tier1c_causality_ok`): `_webull_prices_match_placed_tier` -> `(3, e_diff)`
        (callers MUST enforce 1-to-1 uniqueness among unclaimed rows in `(account, symbol, asset_type, side, qty)`
        AND `_webull_tier1c_causality_ok` before accepting Tier 1C; excluded from `check_cross_account_webull_twins()`).
    Returns `(tier_rank, time_diff_sec)` or `None` when not a cross-source match."""
    if p_diff is not None and p_diff <= 2.0 and _webull_prices_match_placed_tier(
        p1_str, p2_str, p1_is_csv_only, p2_is_csv_only
    ):
        return (0, p_diff)
    if (
        not ft_is_placed_fallback
        and not ft_is_update_fallback
        and e_diff <= 5.0
        and _webull_prices_match_placed_tier(p1_str, p2_str, p1_is_csv_only, p2_is_csv_only)
    ):
        return (1, e_diff)
    if not ft_is_update_fallback and e_diff <= 60.0 and _prices_match_ulp(p1_str, p2_str, min_scale=4):
        return (2, e_diff)
    if (
        allow_tier1c
        and e_diff <= 60.0
        and _webull_prices_match_placed_tier(p1_str, p2_str, p1_is_csv_only, p2_is_csv_only)
    ):
        return (3, e_diff)
    return None


def canonicalize_webull_account(raw_account_id: str) -> str:
    """Canonicalizes a Webull account identifier deterministically and idempotently
    to 'WEBULL_<8hex_sha256>' (or 'WEBULL_DEFAULT' when empty), avoiding 3-digit collisions
    on alphanumeric Webull OpenAPI account IDs and never storing raw account IDs."""
    s = str(raw_account_id or "").strip().upper()
    if not s or s in ("DEFAULT", "WEBULL_DEFAULT"):
        return "WEBULL_DEFAULT"
    if re.match(r"^WEBULL_(?:DEFAULT|[A-Z0-9]{3,8})$", s):
        return s
    digest = hashlib.sha256(s.encode("utf-8")).hexdigest()[:8].upper()
    return f"WEBULL_{digest}"


def canonicalize_account(raw_account: str, broker_hint: str = "SCHWAB") -> str:
    """Normalizes masked TOS banners ('*****123SCHW'), unmasked banners ('99999123SCHW'),
    full Schwab account numbers ending in '123' -> 'SCHWAB_123', and Webull account IDs
    -> 'WEBULL_<8hex>', never storing full unmasked brokerage account numbers."""
    hint = str(broker_hint or "SCHWAB").strip().upper()
    s = str(raw_account or "").strip().upper()
    if hint == "WEBULL" or s.startswith("WEBULL_"):
        return canonicalize_webull_account(s)
    if not s or s == "DEFAULT":
        return f"{hint}_DEFAULT"
    # Idempotent early return for already-canonical keys (3..8 chars or DEFAULT)
    if re.match(r"^[A-Z]+_(?:DEFAULT|[A-Z0-9]{3,8})$", s):
        return s
    # Match TOS banner suffix like *****123SCHW or 99999123SCHW
    m_tos = re.search(r"(\d{3})SCHW\b", s)
    if m_tos:
        return f"SCHWAB_{m_tos.group(1)}"
    # Extract trailing 3 digits if digits exist (aligns 8-digit Schwab accountNumber with *****123SCHW)
    digits = re.findall(r"\d+", s)
    if digits:
        joined = "".join(digits)
        if len(joined) >= 3:
            return f"{hint}_{joined[-3:]}"
    digest = hashlib.sha256(s.encode("utf-8")).hexdigest()[:8].upper()
    return f"{hint}_{digest}"


_MONTH_MAP = {
    "JAN": 1, "FEB": 2, "MAR": 3, "APR": 4, "MAY": 5, "JUN": 6,
    "JUL": 7, "AUG": 8, "SEP": 9, "OCT": 10, "NOV": 11, "DEC": 12,
}


def parse_option_exp_to_yymmdd(exp_raw: str) -> str:
    s = str(exp_raw or "").strip().upper()
    # Format 1: '20 NOV 26' or '6 DEC 26' (also handle weekly suffix like '20 NOV 26 (Weeklys)')
    s_clean = re.sub(r"\(.*?\)", "", s).strip()
    m1 = re.match(r"^(\d{1,2})\s+([A-Z]{3})\s+(\d{2,4})$", s_clean)
    if m1:
        day = int(m1.group(1))
        mon = _MONTH_MAP[m1.group(2)]
        yr = int(m1.group(3))
        if yr < 100:
            yr += 2000
        return f"{yr % 100:02d}{mon:02d}{day:02d}"
    # Format 2: 'YYYY-MM-DD'
    m2 = re.match(r"^(\d{4})-(\d{2})-(\d{2})", s_clean)
    if m2:
        return f"{int(m2.group(1)) % 100:02d}{int(m2.group(2)):02d}{int(m2.group(3)):02d}"
    # Format 3: 'MM/DD/YY' or 'MM/DD/YYYY'
    m3 = re.match(r"^(\d{1,2})/(\d{1,2})/(\d{2,4})$", s_clean)
    if m3:
        yr = int(m3.group(3))
        if yr < 100:
            yr += 2000
        return f"{yr % 100:02d}{int(m3.group(1)):02d}{int(m3.group(2)):02d}"
    raise ValueError(f"Unrecognized option expiration date: {exp_raw!r}")


def format_canonical_option_symbol(root_sym: str, exp_yymmdd: str, right: str, strike: Decimal) -> Tuple[str, str]:
    """Returns (canonical_symbol, underlying) e.g. ('SPY 261120C600', 'SPY').
    Preserves distinct root like SPXW vs SPX while normalizing underlying cleanly."""
    root = str(root_sym or "").strip().upper()
    r_char = "C" if str(right).strip().upper().startswith("C") else "P"
    strike_s = dec_str(strike, Decimal("0.0001")) or "0"
    underlying = re.sub(r"\d+$", "", root) or root
    return f"{root} {exp_yymmdd}{r_char}{strike_s}", underlying


def parse_schwab_occ_option_symbol(occ_sym: str) -> Tuple[str, str]:
    """Parses Schwab OCC 21-char option symbol like 'SPY   261120C00600000'
    or 'SPXW  261120P05950000' into canonical ('SPY 261120C600', 'SPY')."""
    s = str(occ_sym or "").strip().upper()
    m = re.match(r"^([A-Z0-9./]+?)\s*(\d{6})([CP])(\d{8})$", s)
    if m:
        root = m.group(1).strip()
        yymmdd = m.group(2)
        right = m.group(3)
        strike = Decimal(int(m.group(4))) / Decimal("1000")
        return format_canonical_option_symbol(root, yymmdd, right, strike)
    # Already formatted like 'SPY 261120C600'
    m2 = re.match(r"^([A-Z0-9./]+)\s+(\d{6})([CP])(\d+(?:\.\d+)?)$", s)
    if m2:
        return format_canonical_option_symbol(
            m2.group(1), m2.group(2), m2.group(3), Decimal(m2.group(4))
        )
    root = s.split()[0] if s else "UNKNOWN"
    return s, root


def extract_canonical_option_expiry_date(symbol: Any, asset_type: Any = "OPTION") -> Optional[str]:
    """Extracts canonical `'20YY-MM-DD'` expiration date from a normalized option symbol
    like `'SPY 261120C600'` or `'SPXW 261204P5950'`. Fail-closed: returns `None` for
    non-OPTION assets or unrecognized/invalid calendar dates."""
    if str(asset_type or "").strip().upper() != "OPTION":
        return None
    s = str(symbol or "").strip().upper()
    if not s:
        return None
    m = re.match(r"^[A-Z0-9./]+\s+(\d{6})[CP]\d+(?:\.\d+)?$", s)
    if not m:
        return None
    yymmdd = m.group(1)
    try:
        yy = int(yymmdd[0:2])
        mm = int(yymmdd[2:4])
        dd = int(yymmdd[4:6])
        return dt.date(2000 + yy, mm, dd).isoformat()
    except ValueError:
        return None


SESSION_BUCKETS_ORDERED = [
    "Premarket (< 09:30)",
    "09:30–10:00",
    "10:00–10:30",
    "10:30–11:30",
    "Midday (11:30–14:00)",
    "14:00–15:00",
    "Power Hour (15:00–16:00)",
    "After-Hours (>= 16:00)",
]

BEHAVIORAL_TOD_BUCKETS_ORDERED = [
    "Premarket (< 09:30 ET)",
    "Open Drive (09:30–10:00 ET)",
    "Mid-Morning (10:00–11:30 ET)",
    "Midday (11:30–14:00 ET)",
    "Afternoon & Power Hour (14:00–16:00 ET)",
    "After-Hours (>= 16:00 ET)",
]
BEHAVIORAL_CARRIED_IN_BUCKET = "Carried-In Overnight (Prior Session Entry)"

AI_PROMPT_SCHEMA_VERSION = 1
MAX_AI_REVIEW_CHARS = 100_000
ALLOWED_AI_SCOPE_TYPES = frozenset({"session", "range"})
ALLOWED_AI_SOURCES = frozenset({"handoff", "api", "local"})
ALLOWED_AI_PROVIDERS = frozenset({"manual", "gemini", "claude", "chatgpt", "local", "other", "anthropic", "openai", "ollama", "lmstudio"})

ALLOWED_TRACK_STATES = frozenset({"default", "track", "ignored", "deleted"})
MAX_MANUAL_FEE_AMOUNT = Decimal("1000000")
_UNSET: Any = object()


class JournalDBBusyError(RuntimeError):
    """Raised when an interactive write times out waiting for a long-running DB batch lock."""


class TradeOverrideOpenTradeError(ValueError):
    """Raised when attempting manual commission/fee edits on a still-OPEN position."""


def _validate_manual_fee_decimal(raw_val: Any, field_name: str) -> Optional[str]:
    """Validates an optional manual commission or fee override:
    `None` / `""` clears the override; otherwise requires a finite non-negative Decimal
    in `[0, 1_000_000]` without scientific notation and at most 4 fractional digits."""
    if raw_val is None or raw_val == "":
        return None
    if isinstance(raw_val, bool) or isinstance(raw_val, (list, dict, tuple, set)):
        raise ValueError(f"Invalid numeric value for '{field_name}'.")
    s = str(raw_val).strip()
    if not s:
        return None
    if "e" in s.lower():
        raise ValueError(f"Scientific notation is not allowed for '{field_name}'.")
    try:
        d = Decimal(s)
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"Invalid decimal amount for '{field_name}'.") from exc
    if not d.is_finite():
        raise ValueError(f"'{field_name}' must be a finite number.")
    if d < DEC_ZERO:
        raise ValueError(f"'{field_name}' cannot be negative.")
    if d > MAX_MANUAL_FEE_AMOUNT:
        raise ValueError(f"'{field_name}' exceeds maximum allowed ($1,000,000).")
    exp = d.as_tuple().exponent
    if isinstance(exp, int) and exp < -4:
        raise ValueError(f"'{field_name}' supports at most 4 decimal places.")
    return str(d.quantize(FEE_QUANT, rounding=ROUND_HALF_UP))


def _normalize_ignored_ticker_symbol(raw_sym: Any) -> str:
    if not isinstance(raw_sym, str):
        raise ValueError("Ticker symbol must be a string.")
    collapsed = " ".join(raw_sym.strip().upper().split())
    if not collapsed or len(collapsed) > 24 or not re.match(r"^[A-Z0-9./_-]+(?: [A-Z0-9./_-]+)*$", collapsed):
        raise ValueError("Invalid ticker symbol (use letters, digits, '.', '/', '_', or '-').")
    return collapsed


def _normalize_ignored_account_scope(raw_scope: Any) -> str:
    if raw_scope is None:
        return "ALL"
    if not isinstance(raw_scope, str):
        raise ValueError("Account scope must be a string.")
    s = raw_scope.strip().upper()
    if not s or s == "ALL":
        return "ALL"
    if not re.match(r"^(?:SCHWAB|WEBULL)_(?:DEFAULT|[A-Z0-9]{3,8})$", s) and not re.match(r"^[A-Z0-9_]{3,32}$", s):
        raise ValueError("Invalid account scope.")
    if s in ("SCHWAB", "WEBULL"):
        raise ValueError("Account scope must be 'ALL' or a specific canonical account key.")
    return s


def classify_behavioral_tod_bucket(et_datetime_str: str, carried_in: bool = False) -> str:
    """Classifies 'YYYY-MM-DD HH:MM:SS' into compact behavioral coaching windows."""
    if carried_in:
        return BEHAVIORAL_CARRIED_IN_BUCKET
    t_part = et_datetime_str.split(" ")[1] if " " in et_datetime_str else et_datetime_str
    parts = t_part.split(":")
    hh = int(parts[0]) if len(parts) >= 1 and parts[0].isdigit() else 9
    mm = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 30
    mins = hh * 60 + mm
    if mins < 9 * 60 + 30:
        return "Premarket (< 09:30 ET)"
    if mins < 10 * 60:
        return "Open Drive (09:30–10:00 ET)"
    if mins < 11 * 60 + 30:
        return "Mid-Morning (10:00–11:30 ET)"
    if mins < 14 * 60:
        return "Midday (11:30–14:00 ET)"
    if mins < 16 * 60:
        return "Afternoon & Power Hour (14:00–16:00 ET)"
    return "After-Hours (>= 16:00 ET)"


def _parse_et_hhmm(et_datetime_str: str) -> Tuple[int, int]:
    """Parses hour and minute from 'YYYY-MM-DD HH:MM:SS' or 'HH:MM:SS' (clamped 00:00..23:59)."""
    s = str(et_datetime_str or "").strip()
    t_part = s.split(" ")[1] if " " in s else s
    parts = t_part.split(":")
    hh = int(parts[0]) if len(parts) >= 1 and parts[0].isdigit() else 9
    mm = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 30
    return max(0, min(23, hh)), max(0, min(59, mm))


def classify_time_bucket_custom(et_datetime_str: str) -> str:
    """Classifies 'YYYY-MM-DD HH:MM:SS' into the 8 Tradervue session buckets."""
    hh, mm = _parse_et_hhmm(et_datetime_str)
    mins = hh * 60 + mm
    if mins < 9 * 60 + 30:
        return "Premarket (< 09:30)"
    if mins < 10 * 60:
        return "09:30–10:00"
    if mins < 10 * 60 + 30:
        return "10:00–10:30"
    if mins < 11 * 60 + 30:
        return "10:30–11:30"
    if mins < 14 * 60:
        return "Midday (11:30–14:00)"
    if mins < 15 * 60:
        return "14:00–15:00"
    if mins < 16 * 60:
        return "Power Hour (15:00–16:00)"
    return "After-Hours (>= 16:00)"


def classify_time_bucket_1h(et_datetime_str: str) -> str:
    """Classifies 'YYYY-MM-DD HH:MM:SS' into 1-hour entry buckets ('09:00', '10:00', ...)."""
    hh, _ = _parse_et_hhmm(et_datetime_str)
    return f"{hh:02d}:00"


def classify_time_bucket_30m(et_datetime_str: str) -> str:
    """Classifies 'YYYY-MM-DD HH:MM:SS' into 30-minute entry buckets ('09:30', '10:00', ...)."""
    hh, mm = _parse_et_hhmm(et_datetime_str)
    return f"{hh:02d}:{'30' if mm >= 30 else '00'}"


def classify_time_bucket_15m(et_datetime_str: str) -> str:
    hh, mm = _parse_et_hhmm(et_datetime_str)
    q_start = (mm // 15) * 15
    start_m = hh * 60 + q_start
    end_m = start_m + 15
    sh, sm = divmod(start_m, 60)
    eh, em = divmod(end_m, 60)
    return f"{sh:02d}:{sm:02d}–{eh:02d}:{em:02d}"


MONTH_NAMES_ORDERED = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
]

SIDE_BUCKETS_ORDERED = ["Long", "Short"]

ASSET_TYPE_BUCKETS_ORDERED = ["Equity", "Option"]


def _normalize_asset_type_label(raw_asset_type: Any) -> str:
    u = str(raw_asset_type or "").strip().upper()
    if u == "EQUITY":
        return "Equity"
    if u == "OPTION":
        return "Option"
    if u == "FUTURE":
        return "Future"
    return u.title() if u else "Other"


HOLD_BUCKETS_ORDERED = [
    "< 1:00",
    "1:00 - 1:59",
    "2:00 - 4:59",
    "5:00 - 9:59",
    "10:00 - 19:59",
    "20:00 - 39:59",
    "40:00 - 59:59",
    "1:00:00 - 1:59:59",
    "2:00:00 - 3:59:59",
    "4:00:00 >",
]
MULTIDAY_HOLD_BUCKET = "Multi-day"


def classify_hold_bucket(hold_seconds: Optional[int], is_multiday: bool = False) -> str:
    if is_multiday:
        return MULTIDAY_HOLD_BUCKET
    s = max(0, int(hold_seconds or 0))
    if s < 60:
        return "< 1:00"
    if s < 120:
        return "1:00 - 1:59"
    if s < 300:
        return "2:00 - 4:59"
    if s < 600:
        return "5:00 - 9:59"
    if s < 1200:
        return "10:00 - 19:59"
    if s < 2400:
        return "20:00 - 39:59"
    if s < 3600:
        return "40:00 - 59:59"
    if s < 7200:
        return "1:00:00 - 1:59:59"
    if s < 14400:
        return "2:00:00 - 3:59:59"
    return "4:00:00 >"


PRICE_TIER_SPECS: List[Tuple[str, float, Optional[float]]] = [
    ("< $0.50", 0.0, 0.50),
    ("$0.50 - $0.99", 0.50, 1.00),
    ("$1.00 - $1.49", 1.00, 1.50),
    ("$1.50 - $1.99", 1.50, 2.00),
    ("$2.00 - $2.99", 2.00, 3.00),
    ("$3.00 - $4.99", 3.00, 5.00),
    ("$5 - $9.99", 5.00, 10.00),
    ("$10 - $19.99", 10.00, 20.00),
    ("$20 - $49.99", 20.00, 50.00),
    ("$50 - $99.99", 50.00, 100.00),
    ("$100 - $199.99", 100.00, 200.00),
    ("$200 - $499.99", 200.00, 500.00),
    ("$500+", 500.00, None),
]

PRICE_TIERS_ORDERED: List[str] = [lbl for lbl, _, _ in PRICE_TIER_SPECS]
PRICE_TIER_BOUNDS_BY_LABEL: Dict[str, Tuple[float, Optional[float]]] = {
    lbl: (lo, hi) for lbl, lo, hi in PRICE_TIER_SPECS
}

_PRICE_BOUND_STR_RE = re.compile(r"[0-9]{1,7}(?:\.[0-9]{1,6})?")
_PRICE_BOUND_MAX_DEC = Decimal("10000000")

STATS_DRILLDOWN_SUBSETS = frozenset(
    {
        "tail_losses",
        "rapid_reentry",
        "tilt_streak",
        "ticker_churn",
        "best_worst_ticker",
    }
)


CHART_INDICATOR_SLOT_COUNT = 8
CHART_LOOKBACK_CAL_DAYS = 16
ALLOWED_CHART_TIMEFRAMES = frozenset({1, 5, 15})
ALLOWED_CHART_VWAP_MODES = frozenset({"ext", "rth", "off"})
ALLOWED_CHART_IND_TYPES = frozenset({"NONE", "EMA", "SMA", "WMA", "RMA", "BB"})
_CHART_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_CHART_PREFS_TOP_KEYS = frozenset({"timeframe", "height_px", "vwap_mode", "vwap_color", "slots"})
_CHART_PREFS_SLOT_KEYS = frozenset({"type", "period", "color", "enabled", "mult"})

DEFAULT_CHART_INDICATOR_SLOTS: Tuple[Dict[str, Any], ...] = (
    {"type": "EMA",  "period": 9,   "color": "#a78bfa", "enabled": False, "mult": 2.0},
    {"type": "EMA",  "period": 20,  "color": "#38bdf8", "enabled": True,  "mult": 2.0},
    {"type": "EMA",  "period": 50,  "color": "#fb923c", "enabled": False, "mult": 2.0},
    {"type": "EMA",  "period": 100, "color": "#f472b6", "enabled": False, "mult": 2.0},
    {"type": "EMA",  "period": 200, "color": "#e2e8f0", "enabled": False, "mult": 2.0},
    {"type": "NONE", "period": 200, "color": "#2dd4bf", "enabled": False, "mult": 2.0},
    {"type": "NONE", "period": 21,  "color": "#c084fc", "enabled": False, "mult": 2.0},
    {"type": "NONE", "period": 20,  "color": "#818cf8", "enabled": False, "mult": 2.0},
)

DEFAULT_CHART_PREFS: Dict[str, Any] = {
    "timeframe": 1,
    "height_px": 440,
    "vwap_mode": "ext",
    "vwap_color": "#fbbf24",
    "slots": [dict(s) for s in DEFAULT_CHART_INDICATOR_SLOTS],
}


def normalize_chart_prefs(raw: Any, *, strict: bool = False) -> Optional[Dict[str, Any]]:
    """Validates and normalizes `chart_prefs` (`timeframe`, `height_px`, `vwap_mode`,
    `vwap_color`, and 8 configurable indicator `slots`).
    - `strict=True`: rejects non-dicts, unknown top-level/slot keys, missing required fields,
      or out-of-range/wrong-type values with `ValueError` (used by `POST /api/settings/preferences`).
    - `strict=False`: returns `None` if `not isinstance(raw, dict)`; otherwise repairs invalid
      individual fields to defaults, lowercases hex colors, pads/truncates `slots` to 8,
      clamps `BB` `period < 2` to `2`, and forces `enabled = False` when `type == 'NONE'`."""
    if not isinstance(raw, dict):
        if strict:
            raise ValueError("Expected JSON object for 'chart_prefs'.")
        return None

    if strict:
        unknown_top = set(raw.keys()) - _CHART_PREFS_TOP_KEYS
        if unknown_top:
            raise ValueError(f"Unsupported chart_prefs key(s): {', '.join(sorted(unknown_top))}.")

        tf_v = raw.get("timeframe")
        if type(tf_v) is not int or tf_v not in ALLOWED_CHART_TIMEFRAMES:
            raise ValueError("Expected 'timeframe' in {1, 5, 15}.")

        hp_v = raw.get("height_px")
        if type(hp_v) is not int or not (320 <= hp_v <= 760):
            raise ValueError("Expected integer 'height_px' between 320 and 760.")

        vm_v = raw.get("vwap_mode")
        if not isinstance(vm_v, str) or vm_v not in ALLOWED_CHART_VWAP_MODES:
            raise ValueError("Expected 'vwap_mode' in {'ext', 'rth', 'off'}.")

        vc_v = raw.get("vwap_color")
        if not isinstance(vc_v, str) or not _CHART_HEX_COLOR_RE.fullmatch(vc_v):
            raise ValueError("Expected 6-digit hex color for 'vwap_color'.")
        vc_norm = vc_v.lower()

        raw_slots = raw.get("slots")
        if not isinstance(raw_slots, list) or len(raw_slots) != CHART_INDICATOR_SLOT_COUNT:
            raise ValueError(f"Expected 'slots' list of exactly {CHART_INDICATOR_SLOT_COUNT} items.")

        norm_slots: List[Dict[str, Any]] = []
        for idx, sl in enumerate(raw_slots):
            if not isinstance(sl, dict):
                raise ValueError(f"Expected JSON object for chart_prefs.slots[{idx}].")
            unknown_sl = set(sl.keys()) - _CHART_PREFS_SLOT_KEYS
            if unknown_sl:
                raise ValueError(
                    f"Unsupported key(s) in chart_prefs.slots[{idx}]: {', '.join(sorted(unknown_sl))}."
                )
            t_v = sl.get("type")
            if not isinstance(t_v, str) or t_v not in ALLOWED_CHART_IND_TYPES:
                raise ValueError(f"Invalid indicator type in chart_prefs.slots[{idx}].")
            p_v = sl.get("period")
            min_p = 2 if t_v == "BB" else 1
            if type(p_v) is not int or not (min_p <= p_v <= 500):
                raise ValueError(
                    f"Expected integer 'period' in [{min_p}, 500] for chart_prefs.slots[{idx}]."
                )
            c_v = sl.get("color")
            if not isinstance(c_v, str) or not _CHART_HEX_COLOR_RE.fullmatch(c_v):
                raise ValueError(f"Expected 6-digit hex color for chart_prefs.slots[{idx}].color.")
            en_v = sl.get("enabled")
            if type(en_v) is not bool:
                raise ValueError(f"Expected strict boolean for chart_prefs.slots[{idx}].enabled.")
            eff_en = False if t_v == "NONE" else en_v
            if "mult" in sl:
                m_v = sl["mult"]
                if type(m_v) not in (int, float) or not math.isfinite(float(m_v)):
                    raise ValueError(f"Expected finite numeric 'mult' for chart_prefs.slots[{idx}].")
                m_f = float(m_v)
                if not (0.5 <= m_f <= 5.0):
                    raise ValueError(f"Expected 'mult' in [0.5, 5.0] for chart_prefs.slots[{idx}].")
                eff_mult = round(m_f, 1)
            else:
                eff_mult = 2.0
            norm_slots.append(
                {
                    "type": t_v,
                    "period": p_v,
                    "color": c_v.lower(),
                    "enabled": eff_en,
                    "mult": eff_mult,
                }
            )

        return {
            "timeframe": tf_v,
            "height_px": hp_v,
            "vwap_mode": vm_v,
            "vwap_color": vc_norm,
            "slots": norm_slots,
        }

    # Lenient normalization (config reads & `.pnlbak` restore)
    tf_raw = raw.get("timeframe")
    tf_out = tf_raw if (type(tf_raw) is int and tf_raw in ALLOWED_CHART_TIMEFRAMES) else DEFAULT_CHART_PREFS["timeframe"]

    hp_raw = raw.get("height_px")
    hp_out = hp_raw if (type(hp_raw) is int and 320 <= hp_raw <= 760) else DEFAULT_CHART_PREFS["height_px"]

    vm_raw = raw.get("vwap_mode")
    vm_out = vm_raw if (isinstance(vm_raw, str) and vm_raw in ALLOWED_CHART_VWAP_MODES) else DEFAULT_CHART_PREFS["vwap_mode"]

    vc_raw = raw.get("vwap_color")
    vc_out = (
        vc_raw.lower()
        if (isinstance(vc_raw, str) and _CHART_HEX_COLOR_RE.fullmatch(vc_raw))
        else DEFAULT_CHART_PREFS["vwap_color"]
    )

    raw_slots_l = raw.get("slots") if isinstance(raw.get("slots"), list) else []
    slots_out: List[Dict[str, Any]] = []
    for idx in range(CHART_INDICATOR_SLOT_COUNT):
        def_sl = DEFAULT_CHART_INDICATOR_SLOTS[idx]
        sl_in = raw_slots_l[idx] if (idx < len(raw_slots_l) and isinstance(raw_slots_l[idx], dict)) else None
        if sl_in is None:
            slots_out.append(dict(def_sl))
            continue
        t_raw = sl_in.get("type")
        t_cand = t_raw.strip().upper() if isinstance(t_raw, str) else ""
        t_out = t_cand if t_cand in ALLOWED_CHART_IND_TYPES else def_sl["type"]

        p_raw = sl_in.get("period")
        p_out = p_raw if (type(p_raw) is int and 1 <= p_raw <= 500) else def_sl["period"]
        if t_out == "BB" and p_out < 2:
            p_out = 2

        c_raw = sl_in.get("color")
        c_out = c_raw.lower() if (isinstance(c_raw, str) and _CHART_HEX_COLOR_RE.fullmatch(c_raw)) else def_sl["color"]

        en_raw = sl_in.get("enabled")
        en_out = en_raw if type(en_raw) is bool else def_sl["enabled"]
        if t_out == "NONE":
            en_out = False

        m_raw = sl_in.get("mult")
        if type(m_raw) in (int, float) and math.isfinite(float(m_raw)) and 0.5 <= float(m_raw) <= 5.0:
            m_out = round(float(m_raw), 1)
        else:
            m_out = def_sl["mult"]

        slots_out.append(
            {
                "type": t_out,
                "period": p_out,
                "color": c_out,
                "enabled": en_out,
                "mult": m_out,
            }
        )

    return {
        "timeframe": tf_out,
        "height_px": hp_out,
        "vwap_mode": vm_out,
        "vwap_color": vc_out,
        "slots": slots_out,
    }


def normalize_price_filter_bounds(
    min_price: Any = None,
    max_price: Any = None,
    max_price_lt: Any = None,
) -> Tuple[Optional[float], Optional[float], Optional[float]]:
    """Strictly validates and normalizes optional `min_price` (>=), `max_price` (<=),
    and `max_price_lt` (<) filter bounds to SQLite REAL floats (`AVG_PRICE_QUANT`)."""

    def _parse_one(val: Any) -> Optional[Decimal]:
        if val is None:
            return None
        if isinstance(val, (bool, list, dict, tuple, set)):
            raise ValueError("Invalid price filter bound")
        if isinstance(val, str):
            s = val.strip()
            if not s:
                return None
            if not _PRICE_BOUND_STR_RE.fullmatch(s):
                raise ValueError("Invalid price filter bound")
            d = Decimal(s)
        elif isinstance(val, int):
            if val < 0:
                raise ValueError("Invalid price filter bound")
            d = Decimal(val)
        elif isinstance(val, float):
            if not math.isfinite(val) or val < 0.0:
                raise ValueError("Invalid price filter bound")
            d = Decimal(str(val))
        elif isinstance(val, Decimal):
            if not val.is_finite() or val < DEC_ZERO:
                raise ValueError("Invalid price filter bound")
            d = val
        else:
            raise ValueError("Invalid price filter bound")
        if not d.is_finite() or d < DEC_ZERO or d >= _PRICE_BOUND_MAX_DEC:
            raise ValueError("Invalid price filter bound")
        q = d.quantize(AVG_PRICE_QUANT, rounding=ROUND_HALF_UP)
        if q >= _PRICE_BOUND_MAX_DEC:
            raise ValueError("Invalid price filter bound")
        return DEC_ZERO if q == DEC_ZERO else q

    min_d = _parse_one(min_price)
    max_d = _parse_one(max_price)
    max_lt_d = _parse_one(max_price_lt)

    if max_d is not None and max_lt_d is not None:
        raise ValueError("Cannot specify both max_price and max_price_lt")
    if min_d is not None and min_d == DEC_ZERO:
        min_d = None
    if max_d is not None and min_d is not None and min_d > max_d:
        raise ValueError("Invalid price filter bound: min_price cannot exceed max_price")
    if max_lt_d is not None and (max_lt_d <= DEC_ZERO or (min_d is not None and min_d >= max_lt_d)):
        raise ValueError("Invalid price filter bound: invalid max_price_lt bound")

    return (
        float(min_d) if min_d is not None else None,
        float(max_d) if max_d is not None else None,
        float(max_lt_d) if max_lt_d is not None else None,
    )


def _format_price_bound_display(val: float) -> str:
    d = Decimal(str(val)).quantize(AVG_PRICE_QUANT, rounding=ROUND_HALF_UP)
    s = format(d, "f")
    if "." in s:
        whole, frac = s.split(".", 1)
        frac = frac.rstrip("0")
        if len(frac) < 2:
            frac = frac.ljust(2, "0")
        return f"${whole}.{frac}"
    return f"${s}.00"


def _format_price_filter_canon_and_label(
    min_f: Optional[float],
    max_f: Optional[float],
    max_lt_f: Optional[float],
) -> Tuple[str, str]:
    if min_f is None and max_f is None and max_lt_f is None:
        return "", ""
    parts: List[str] = []
    if min_f is not None:
        parts.append(f"GE{dec_str(Decimal(str(min_f)), AVG_PRICE_QUANT)}")
    if max_f is not None:
        parts.append(f"LE{dec_str(Decimal(str(max_f)), AVG_PRICE_QUANT)}")
    if max_lt_f is not None:
        parts.append(f"LT{dec_str(Decimal(str(max_lt_f)), AVG_PRICE_QUANT)}")
    canon = "_".join(parts)

    # Display label: check exact tier/preset matches for half-open bounds first
    if max_f is None:
        lo_cmp = 0.0 if min_f is None else float(min_f)
        for lbl, t_lo, t_hi in PRICE_TIER_SPECS:
            if abs(lo_cmp - t_lo) < 1e-9 and (
                (t_hi is None and max_lt_f is None)
                or (t_hi is not None and max_lt_f is not None and abs(float(max_lt_f) - t_hi) < 1e-9)
            ):
                return canon, lbl
        if min_f is None and max_lt_f is not None and abs(max_lt_f - 1.0) < 1e-9:
            return canon, "< $1.00"
        if min_f is not None and max_lt_f is not None:
            if abs(min_f - 1.0) < 1e-9 and abs(max_lt_f - 2.0) < 1e-9:
                return canon, "$1.00 - $1.99"
            if abs(min_f - 2.0) < 1e-9 and abs(max_lt_f - 5.0) < 1e-9:
                return canon, "$2.00 - $4.99"
            return canon, f"{_format_price_bound_display(min_f)} ≤ px < {_format_price_bound_display(max_lt_f)}"
        if min_f is not None:
            if abs(min_f - 10.0) < 1e-9:
                return canon, "$10+"
            return canon, f"px ≥ {_format_price_bound_display(min_f)}"
        if max_lt_f is not None:
            return canon, f"px < {_format_price_bound_display(max_lt_f)}"
    else:
        if min_f is not None:
            return canon, f"{_format_price_bound_display(min_f)} ≤ px ≤ {_format_price_bound_display(max_f)}"
        return canon, f"px ≤ {_format_price_bound_display(max_f)}"
    return canon, ""


def classify_price_tier(avg_entry: Any) -> str:
    p = to_decimal(avg_entry, DEC_ZERO)
    if p is None:
        p = DEC_ZERO
    if p < Decimal("0.50"):
        return "< $0.50"
    if p < Decimal("1"):
        return "$0.50 - $0.99"
    if p < Decimal("1.50"):
        return "$1.00 - $1.49"
    if p < Decimal("2"):
        return "$1.50 - $1.99"
    if p < Decimal("3"):
        return "$2.00 - $2.99"
    if p < Decimal("5"):
        return "$3.00 - $4.99"
    if p < Decimal("10"):
        return "$5 - $9.99"
    if p < Decimal("20"):
        return "$10 - $19.99"
    if p < Decimal("50"):
        return "$20 - $49.99"
    if p < Decimal("100"):
        return "$50 - $99.99"
    if p < Decimal("200"):
        return "$100 - $199.99"
    if p < Decimal("500"):
        return "$200 - $499.99"
    return "$500+"


VOLUME_TIERS_ORDERED = [
    "< 20",
    "20 - 49",
    "50 - 99",
    "100 - 499",
    "500 - 999",
    "1,000 - 1,999",
    "2,000 - 2,999",
    "3,000 - 4,999",
    "5,000 - 9,999",
    "10,000 - 19,999",
    "20,000 >",
]


def classify_volume_tier(round_trip_volume: Any) -> str:
    """Classifies round-trip traded volume (buy + sell shares/contracts, i.e. 2x entry qty)."""
    q = to_decimal(round_trip_volume, DEC_ZERO)
    if q is None:
        q = DEC_ZERO
    if q < Decimal("20"):
        return "< 20"
    if q < Decimal("50"):
        return "20 - 49"
    if q < Decimal("100"):
        return "50 - 99"
    if q < Decimal("500"):
        return "100 - 499"
    if q < Decimal("1000"):
        return "500 - 999"
    if q < Decimal("2000"):
        return "1,000 - 1,999"
    if q < Decimal("3000"):
        return "2,000 - 2,999"
    if q < Decimal("5000"):
        return "3,000 - 4,999"
    if q < Decimal("10000"):
        return "5,000 - 9,999"
    if q < Decimal("20000"):
        return "10,000 - 19,999"
    return "20,000 >"


FILL_SPAN_BUCKETS_ORDERED = [
    "$0.00 - $0.09",
    "$0.10 - $0.24",
    "$0.25 - $0.49",
    "$0.50 - $0.99",
    "$1 - $4.99",
    "$5 - $9.99",
    "$10+",
]


def classify_fill_price_span(price_span: Any) -> str:
    """Classifies execution fill-to-fill price span (max fill price - min fill price) in Decimal."""
    r = to_decimal(price_span, DEC_ZERO)
    if r is None or r < DEC_ZERO:
        r = DEC_ZERO
    if r < Decimal("0.10"):
        return "$0.00 - $0.09"
    if r < Decimal("0.25"):
        return "$0.10 - $0.24"
    if r < Decimal("0.50"):
        return "$0.25 - $0.49"
    if r < Decimal("1"):
        return "$0.50 - $0.99"
    if r < Decimal("5"):
        return "$1 - $4.99"
    if r < Decimal("10"):
        return "$5 - $9.99"
    return "$10+"


def _decimate_trade_curve(pts: List[Dict[str, Any]], max_points: int = 800) -> List[Dict[str, Any]]:
    """Deterministic peak-, trough-, and drawdown-preserving decimation for very large
    by-trade curves (> 2,000 trades). Always preserves exact start (index 0), exact end
    (index N-1), and per-bucket cum_pnl min/max + drawdown min in strictly ascending index order."""
    n = len(pts)
    if n <= max_points or max_points < 5:
        return pts
    inner_count = n - 2
    n_buckets = max(1, (max_points - 2) // 3)
    keep_indices = {0, n - 1}
    for b in range(n_buckets):
        start_i = 1 + (b * inner_count) // n_buckets
        end_i = 1 + ((b + 1) * inner_count) // n_buckets
        if start_i >= end_i:
            continue
        min_cum_i = start_i
        max_cum_i = start_i
        min_dd_i = start_i
        min_cum_v = pts[start_i]["cum_pnl"]
        max_cum_v = pts[start_i]["cum_pnl"]
        min_dd_v = pts[start_i]["drawdown"]
        for i in range(start_i + 1, end_i):
            c_v = pts[i]["cum_pnl"]
            d_v = pts[i]["drawdown"]
            if c_v < min_cum_v:
                min_cum_v = c_v
                min_cum_i = i
            if c_v > max_cum_v:
                max_cum_v = c_v
                max_cum_i = i
            if d_v < min_dd_v:
                min_dd_v = d_v
                min_dd_i = i
        keep_indices.add(min_cum_i)
        keep_indices.add(max_cum_i)
        keep_indices.add(min_dd_i)
    return [pts[i] for i in sorted(keep_indices)]


# ==============================================================================
# Pure-Stdlib Student's t Survival Probability (Probability of Random Chance)
# ==============================================================================

def _betacf(a: float, b: float, x: float) -> float:
    """Continued fraction evaluation for regularized incomplete beta I_x(a, b) (Lentz's method)."""
    max_iter = 200
    eps = 3.0e-12
    fpmin = 1.0e-30
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def regularized_incomplete_beta(a: float, b: float, x: float) -> float:
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    lbeta = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
    bt = math.exp(a * math.log(x) + b * math.log(1.0 - x) + lbeta)
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def student_t_one_tailed_pvalue(t_stat: float, df: int) -> float:
    """Returns P(T_df >= t_stat), the exact one-sided probability that random chance
    (mean <= 0) produces a t-statistic at least as large as `t_stat`."""
    if df <= 0:
        return 1.0
    if t_stat == 0.0:
        return 0.5
    x = float(df) / (float(df) + t_stat * t_stat)
    ib = 0.5 * regularized_incomplete_beta(0.5 * float(df), 0.5, x)
    return ib if t_stat > 0.0 else (1.0 - ib)


# ==============================================================================
# Thinkorswim (TOS) Account Statement Single-File Parser
# ==============================================================================

def _parse_tos_date_str(mdy_str: str) -> str:
    """Converts TOS '11/20/26' or '12/4/26' or '2026-11-20' -> 'YYYY-MM-DD'."""
    s = mdy_str.strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}$", s):
        return s
    parts = s.split("/")
    if len(parts) != 3:
        raise ValueError(f"Invalid TOS date: {mdy_str!r}")
    m, d, y = int(parts[0]), int(parts[1]), int(parts[2])
    if y < 100:
        y += 2000
    return f"{y:04d}-{m:02d}-{d:02d}"


def _parse_tos_time_str(hms_str: str) -> str:
    parts = hms_str.strip().split(":")
    if len(parts) != 3:
        raise ValueError(f"Invalid TOS time: {hms_str!r}")
    return f"{int(parts[0]):02d}:{int(parts[1]):02d}:{int(parts[2]):02d}"


_TOS_SPREAD_STRATEGY_PREFIX_RE = re.compile(
    r"^(?:IRON\s+CONDOR|DBL\s+DIAG|DOUBLE\s+DIAGONAL|BACK\s+RATIO|"
    r"VERTICAL|CONDOR|BUTTERFLY|STRADDLE|STRANGLE|CALENDAR|DIAGONAL|"
    r"BACKRATIO|COVERED|CUSTOM|COMBO|COLLAR|ROLL)\s+",
    re.IGNORECASE,
)


def _parse_cb_trd_description(desc: str) -> Optional[Tuple[str, str, str, str]]:
    """Parses Cash Balance TRD DESCRIPTION like:
      'BOT +5,000 AAPL @220.4299'
      'SOLD -100 INTC @.5514'
      'BOT +10 NFLX @1,050.25'
      'BOT +2 SPY 100 20 NOV 26 600 CALL @1.25 CBOE'
      'BOT +1 VERTICAL SPY 100 20 NOV 26 600/605 CALL @1.40 CBOE'
    Returns (side_or_SPREAD, qty_norm_str, root_symbol, price_norm_str) or None."""
    s = str(desc or "").strip()
    m_head = re.match(
        r"^(BOT|BUY|SOLD|SELL)\s+([+-]?[\d,]+(?:\.\d+)?)\s+(.+?)@([+-]?[\d,]*\.?\d+)(?=\s|$)",
        s,
        re.IGNORECASE,
    )
    if not m_head:
        return None
    verb = m_head.group(1).upper()
    raw_mid = m_head.group(3).strip()
    is_spread = bool(_TOS_SPREAD_STRATEGY_PREFIX_RE.match(raw_mid))
    side = "SPREAD" if is_spread else ("BUY" if verb in ("BOT", "BUY") else "SELL")
    qty_d = abs(to_decimal(m_head.group(2)) or DEC_ZERO)
    mid_rest = _TOS_SPREAD_STRATEGY_PREFIX_RE.sub("", raw_mid)
    m_sym = re.match(r"^([A-Z0-9./]+)\b", mid_rest, re.IGNORECASE)
    if not m_sym:
        return None
    root_sym = m_sym.group(1).upper()
    price_d = to_decimal(m_head.group(4))
    if qty_d <= DEC_ZERO or price_d is None:
        return None
    if side != "SPREAD":
        price_d = abs(price_d)
    return (
        side,
        dec_str(qty_d, QTY_QUANT) or "0",
        root_sym,
        dec_str(price_d, PRICE_QUANT) or "0",
    )


def _parse_cb_rad_expiration(date_et: str, time_et: str, desc: str) -> Optional[Dict[str, Any]]:
    """Parses TOS Cash Balance RAD option expiration row such as:
    'REMOVAL OF OPTION DUE TO EXPIRATION -1.0 SPY 100 20 NOV 26 600 CALL'
    or 'REMOVAL OF 2 SPX 100 20 NOV 26 6,000 PUT DUE TO EXPIRATION'.
    Returns synthetic $0.00 closing execution dict if matched."""
    u = str(desc or "").strip().upper()
    if "EXPIRATION" not in u:
        return None
    m = re.search(
        r"([+-]?[\d,]+(?:\.\d+)?)\s+([A-Z0-9./]+)\s+100(?:\s+\([^)]*\))?\s+(\d{1,2}\s+[A-Z]{3}\s+\d{2,4})\s+([\d,]+(?:\.\d+)?)\s+(CALL|PUT)\b",
        u,
    )
    if not m:
        return None
    raw_qty = to_decimal(m.group(1))
    strike = to_decimal(m.group(4))
    if raw_qty is None or raw_qty == DEC_ZERO or strike is None:
        return None
    root = m.group(2)
    exp_yymmdd = parse_option_exp_to_yymmdd(m.group(3))
    right = m.group(5)
    canon_sym, underlying = format_canonical_option_symbol(root, exp_yymmdd, right, strike)
    side = "SELL" if raw_qty < DEC_ZERO else "BUY"
    qty_abs = abs(raw_qty)
    et_full = f"{date_et} {time_et}"
    try:
        utc_full = et_str_to_utc_iso(et_full)
    except ValueError:
        # Spring-forward Sunday 02:xx batch settlement fallback -> shift to 03:xx EDT
        naive_et = dt.datetime.strptime(et_full, "%Y-%m-%d %H:%M:%S") + dt.timedelta(hours=1)
        et_full = naive_et.strftime("%Y-%m-%d %H:%M:%S")
        utc_full = et_str_to_utc_iso(et_full)
    return {
        "exec_time_et": et_full,
        "exec_time_utc": utc_full,
        "trade_date_et": date_et,
        "symbol": canon_sym,
        "underlying": underlying,
        "asset_type": "OPTION",
        "multiplier": DEC_HUNDRED,
        "side": side,
        "pos_effect": "TO CLOSE",
        "qty": qty_abs,
        "price": DEC_ZERO,
        "commission": DEC_ZERO,
        "fees": DEC_ZERO,
        "fees_status": "final",
        "is_rad_expiration": True,
    }


def _decode_csv_bytes_strict(raw_bytes: bytes, file_name: str) -> str:
    """Decodes CSV bytes as UTF-8 (with optional UTF-8 BOM) or Latin-1 fallback,
    explicitly rejecting UTF-16 BOM Excel re-saves."""
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise ValueError(
            f"{file_name}: UTF-16 BOM detected (likely an Excel re-save that strips seconds/timezones). "
            "Please upload the original UTF-8 broker CSV export."
        )
    try:
        return raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw_bytes.decode("latin-1")


def _safe_csv_basename(raw_name: Any, default: str) -> str:
    """Extracts a cross-platform basename from Windows or POSIX CSV paths (preventing
    `C:\\Users\\...\\file.csv` from surviving verbatim on POSIX hosts)."""
    raw = str(raw_name or "").strip().replace("\\", "/")
    base = os.path.basename(raw).strip()
    return base or default


def parse_tos_statement_bytes(raw_bytes: bytes, file_name: str = "tos_statement.csv") -> Dict[str, Any]:
    """Parses a single TOS Account Statement .csv byte buffer.
    Returns dict with:
      is_tos_statement (bool), account (str), executions (list), quarantined (list), warnings (list)."""
    safe_name = _safe_csv_basename(file_name, "tos_statement.csv")
    text = _decode_csv_bytes_strict(raw_bytes, safe_name)
    lines = text.splitlines()
    if not lines:
        return {"is_tos_statement": False, "account": "", "executions": [], "quarantined": [], "warnings": []}

    first_row = next(csv.reader([lines[0]]), [])
    banner = first_row[0].strip() if first_row else ""
    if "Account Statement for" not in banner:
        return {"is_tos_statement": False, "account": "", "executions": [], "quarantined": [], "warnings": []}

    m_acct = re.search(r"Account Statement for\s+([^\s(]+)", banner)
    account = canonicalize_account(m_acct.group(1) if m_acct else "DEFAULT", "SCHWAB")

    rows = list(csv.reader(lines))
    section: Optional[str] = None
    header: Optional[List[str]] = None

    KNOWN_SECTIONS = {
        "Cash Balance",
        "Futures Statements",
        "Forex Statements",
        "Account Order History",
        "Account Trade History",
        "Equities",
        "Options",
        "Profits and Losses",
        "Forex Account Summary",
        "Account Summary",
    }

    # Keyed by (exec_time_et, side, qty_str, root_symbol, price_str) -> deque of (comm_dec, misc_fee_dec)
    cb_fee_queues: Dict[Tuple[str, str, str, str, str], collections.deque] = collections.defaultdict(collections.deque)
    cb_raw_entries: List[Tuple[str, str, str, str, str, Decimal, Decimal]] = []
    cb_settled_dates: set[str] = set()
    rad_expirations: List[Dict[str, Any]] = []
    raw_ath_items: List[Tuple[int, Dict[str, str]]] = []
    warnings: List[str] = []

    for line_no, r in enumerate(rows, start=1):
        non_empty = [c.strip() for c in r if c.strip()]
        if not non_empty:
            continue
        if len(non_empty) == 1 and non_empty[0] in KNOWN_SECTIONS:
            section = non_empty[0]
            header = None
            continue

        if section == "Cash Balance":
            if header is None:
                if "DATE" in r and "TYPE" in r:
                    header = [c.strip() for c in r]
                continue
            if non_empty[0].upper().startswith("TOTAL"):
                continue
            col = {name: i for i, name in enumerate(header) if name}
            t_idx = col.get("TYPE")
            if t_idx is None or t_idx >= len(r):
                continue
            row_type = r[t_idx].strip().upper()
            if row_type not in ("TRD", "RAD"):
                continue
            try:
                d_str = _parse_tos_date_str(r[col["DATE"]])
                tm_raw = r[col["TIME"]].strip() if col.get("TIME") is not None and col["TIME"] < len(r) else "16:00:00"
                tm_str = _parse_tos_time_str(tm_raw) if tm_raw else "16:00:00"
            except Exception as exc:
                warnings.append(f"{safe_name}:{line_no}: skipped Cash Balance row ({exc})")
                continue

            desc_s = r[col["DESCRIPTION"]].strip() if col.get("DESCRIPTION") is not None and col["DESCRIPTION"] < len(r) else ""
            if row_type == "TRD":
                cb_settled_dates.add(d_str)
                parsed_desc = _parse_cb_trd_description(desc_s)
                if parsed_desc:
                    misc_raw = r[col["Misc Fees"]] if col.get("Misc Fees") is not None and col["Misc Fees"] < len(r) else ""
                    comm_raw = r[col["Commissions & Fees"]] if col.get("Commissions & Fees") is not None and col["Commissions & Fees"] < len(r) else ""
                    misc_d = abs(to_decimal(misc_raw, DEC_ZERO) or DEC_ZERO)
                    comm_d = abs(to_decimal(comm_raw, DEC_ZERO) or DEC_ZERO)
                    key = (f"{d_str} {tm_str}", parsed_desc[0], parsed_desc[1], parsed_desc[2], parsed_desc[3])
                    cb_fee_queues[key].append((comm_d, misc_d))
                    cb_raw_entries.append(
                        (d_str, f"{d_str} {tm_str}", parsed_desc[0], parsed_desc[1], parsed_desc[2], parsed_desc[3], comm_d, misc_d)
                    )
            elif row_type == "RAD":
                try:
                    rad_ev = _parse_cb_rad_expiration(d_str, tm_str, desc_s)
                    if rad_ev:
                        rad_ev["raw_ref"] = f"{safe_name}:L{line_no}"
                        rad_expirations.append(rad_ev)
                except Exception as exc:
                    warnings.append(f"{safe_name}:{line_no}: skipped RAD row ({exc})")

        elif section == "Account Trade History":
            if header is None:
                if "Exec Time" in r and "Symbol" in r:
                    header = [c.strip() for c in r]
                continue
            col = {name: i for i, name in enumerate(header) if name}
            def _cell(k: str) -> str:
                idx = col.get(k)
                return r[idx].strip() if (idx is not None and idx < len(r)) else ""

            sym_raw = _cell("Symbol")
            qty_raw = _cell("Qty")
            price_raw = _cell("Price")
            if not sym_raw and not qty_raw and not price_raw:
                continue
            raw_ath_items.append(
                (
                    line_no,
                    {
                        "exec_time": _cell("Exec Time"),
                        "spread": _cell("Spread"),
                        "side": _cell("Side"),
                        "qty": qty_raw,
                        "pos_effect": _cell("Pos Effect"),
                        "symbol": sym_raw,
                        "price": price_raw,
                        "exp": _cell("Exp"),
                        "strike": _cell("Strike"),
                        "type": _cell("Type"),
                        "order_type": _cell("Order Type"),
                    },
                )
            )

    # Handle blank continuation Exec Time on multi-leg spreads (inheriting from parent row in file order)
    last_seen_exec_time = ""
    filled_ath_items: List[Tuple[int, Dict[str, str]]] = []
    for line_no, item in raw_ath_items:
        if item["exec_time"]:
            last_seen_exec_time = item["exec_time"]
        elif last_seen_exec_time:
            item = dict(item)
            item["exec_time"] = last_seen_exec_time
        filled_ath_items.append((line_no, item))

    # TOS Account Trade History is listed NEWEST-FIRST; reverse to chronological OLDEST-FIRST!
    filled_ath_items.reverse()

    executions: List[Dict[str, Any]] = []
    quarantined: List[Dict[str, Any]] = []

    for seq_idx, (line_no, item) in enumerate(filled_ath_items):
        et_raw = item["exec_time"]
        if not et_raw or " " not in et_raw:
            warnings.append(f"{safe_name}:{line_no}: missing/invalid Exec Time {et_raw!r}")
            continue
        try:
            d_part, t_part = et_raw.split(None, 1)
            date_et = _parse_tos_date_str(d_part)
            time_et = _parse_tos_time_str(t_part)
            exec_time_et = f"{date_et} {time_et}"
            exec_time_utc = et_str_to_utc_iso(exec_time_et)
        except Exception as exc:
            warnings.append(f"{safe_name}:{line_no}: failed parsing Exec Time {et_raw!r} ({exc})")
            continue

        side_u = item["side"].upper()
        if side_u in ("BUY", "BOT"):
            side = "BUY"
        elif side_u in ("SELL", "SLD", "SOLD"):
            side = "SELL"
        else:
            warnings.append(f"{safe_name}:{line_no}: unrecognized Side {item['side']!r}")
            continue

        qty_d = to_decimal(item["qty"])
        price_d = to_decimal(item["price"])
        if qty_d is None or abs(qty_d) <= DEC_ZERO or price_d is None:
            warnings.append(f"{safe_name}:{line_no}: invalid Qty/Price ({item['qty']!r} / {item['price']!r})")
            continue
        qty_abs = abs(qty_d)

        type_u = item["type"].upper()
        spread_u = item["spread"].upper()
        sym_u = item["symbol"].upper()
        pos_effect_u = item["pos_effect"].upper() or "AUTO"

        # Single-leg TOS "By Order" exports print negative credit signs on multi-fill SELL rows
        # (e.g. '-7.87171'); normalize strictly on single-leg rows while leaving multi-leg spreads intact.
        is_single_leg_ath = spread_u in ("", "STOCK", "SINGLE")
        if is_single_leg_ath:
            price_d = abs(price_d)
            if price_d <= DEC_ZERO:
                warnings.append(f"{safe_name}:{line_no}: skipped zero-price single-leg Trade History row")
                continue

        # Quarantine futures (/MES, FUTURE) cleanly rather than polluting equity P&L with multiplier=1
        if type_u == "FUTURE" or spread_u == "FUTURE" or sym_u.startswith("/"):
            quarantined.append(
                {
                    "account": account,
                    "exec_time_et": exec_time_et,
                    "trade_date_et": date_et,
                    "symbol": sym_u,
                    "asset_type": "FUTURE",
                    "side": side,
                    "pos_effect": pos_effect_u,
                    "qty": qty_abs,
                    "price": price_d,
                    "reason": "unsupported_asset_type:FUTURE",
                    "source": "tos_csv",
                    "raw_ref": f"{safe_name}:L{line_no}",
                }
            )
            continue

        if type_u in ("CALL", "PUT", "C", "P") or (item["exp"] and item["strike"]):
            try:
                exp_yymmdd = parse_option_exp_to_yymmdd(item["exp"])
                strike_d = to_decimal(item["strike"])
                if strike_d is None:
                    raise ValueError(f"Invalid option strike {item['strike']!r}")
                canon_sym, underlying = format_canonical_option_symbol(sym_u, exp_yymmdd, type_u, strike_d)
                asset_type = "OPTION"
                multiplier = DEC_HUNDRED
            except Exception as exc:
                warnings.append(f"{safe_name}:{line_no}: skipped malformed option row ({exc})")
                continue
        elif type_u in ("STOCK", "ETF", "EQUITY", ""):
            if price_d <= DEC_ZERO:
                price_d = abs(price_d)
                if price_d <= DEC_ZERO:
                    warnings.append(f"{safe_name}:{line_no}: skipped zero-price equity row")
                    continue
            canon_sym = sym_u
            underlying = sym_u
            asset_type = "EQUITY"
            multiplier = DEC_ONE
        else:
            quarantined.append(
                {
                    "account": account,
                    "exec_time_et": exec_time_et,
                    "trade_date_et": date_et,
                    "symbol": sym_u,
                    "asset_type": type_u or "UNKNOWN",
                    "side": side,
                    "pos_effect": pos_effect_u,
                    "qty": qty_abs,
                    "price": price_d,
                    "reason": f"unsupported_asset_type:{type_u}",
                    "source": "tos_csv",
                    "raw_ref": f"{safe_name}:L{line_no}",
                }
            )
            continue

        # Match Cash Balance TRD fee record (exact price first, ULP sub-penny fallback)
        qty_norm_s = dec_str(qty_abs, QTY_QUANT) or "0"
        prc_norm_s = dec_str(price_d, PRICE_QUANT) or "0"
        cb_key = (
            exec_time_et,
            side,
            qty_norm_s,
            sym_u,
            prc_norm_s,
        )
        comm_d: Optional[Decimal]
        fees_d: Optional[Decimal]
        fees_status: str
        matched_exact_cb = False
        if cb_fee_queues.get(cb_key):
            comm_d, fees_d = cb_fee_queues[cb_key].popleft()
            fees_status = "final"
            matched_exact_cb = True
        else:
            ulp_matched_k = None
            for cand_cb_k, dq_cand in cb_fee_queues.items():
                if (
                    dq_cand
                    and cand_cb_k[0] == exec_time_et
                    and cand_cb_k[1] == side
                    and cand_cb_k[2] == qty_norm_s
                    and cand_cb_k[3] == sym_u
                    and _prices_match_ulp(cand_cb_k[4], prc_norm_s, min_scale=4)
                ):
                    ulp_matched_k = cand_cb_k
                    break
            if ulp_matched_k is not None:
                comm_d, fees_d = cb_fee_queues[ulp_matched_k].popleft()
                fees_status = "final"
                matched_exact_cb = True
            elif date_et in cb_settled_dates:
                # Settled date present in Cash Balance (may receive leftover pro-rata fees below if exported By-Order)
                comm_d = DEC_ZERO
                fees_d = DEC_ZERO
                fees_status = "final"
            else:
                # Same-day unsettled export before overnight Cash Balance TRD ledger posting
                comm_d = None
                fees_d = None
                fees_status = "provisional"

        executions.append(
            {
                "account": account,
                "exec_time_utc": exec_time_utc,
                "exec_time_et": exec_time_et,
                "trade_date_et": date_et,
                "file_seq": seq_idx,
                "symbol": canon_sym,
                "raw_symbol": sym_u,
                "underlying": underlying,
                "asset_type": asset_type,
                "multiplier": multiplier,
                "side": side,
                "pos_effect": pos_effect_u,
                "qty": qty_abs,
                "price": price_d,
                "commission": comm_d,
                "fees": fees_d,
                "fees_status": fees_status,
                "matched_exact_cb": matched_exact_cb,
                "source": "tos_csv",
                "raw_ref": f"{safe_name}:L{line_no}",
            }
        )

    # Distribute any leftover unmatched Cash Balance TRD commissions/fees (multi-leg spreads
    # across both BUY and SELL legs at the same timestamp, or By-Order collapsed rows by side)
    leftover_spreads: Dict[Tuple[str, str], List[Decimal]] = collections.defaultdict(
        lambda: [DEC_ZERO, DEC_ZERO]
    )
    leftover_by_ds: Dict[Tuple[str, str, str], List[Decimal]] = collections.defaultdict(
        lambda: [DEC_ZERO, DEC_ZERO]
    )
    for (et_k, side_k, _q_k, root_k, _p_k), dq in cb_fee_queues.items():
        while dq:
            c_rem, f_rem = dq.popleft()
            if c_rem > DEC_ZERO or f_rem > DEC_ZERO:
                if side_k == "SPREAD":
                    sp_pair = leftover_spreads[(et_k, root_k)]
                    sp_pair[0] += c_rem
                    sp_pair[1] += f_rem
                else:
                    pair = leftover_by_ds[(et_k[:10], root_k, side_k)]
                    pair[0] += c_rem
                    pair[1] += f_rem

    if leftover_spreads or leftover_by_ds:
        unmatched_by_et_raw: Dict[Tuple[str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
        unmatched_by_et_und: Dict[Tuple[str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
        unmatched_by_raw_side: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
        unmatched_by_raw_any: Dict[Tuple[str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
        unmatched_by_und_any: Dict[Tuple[str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
        for ex in executions:
            if ex["fees_status"] == "final" and not ex.get("matched_exact_cb"):
                r_sym = ex.get("raw_symbol") or ex["underlying"]
                unmatched_by_et_raw[(ex["exec_time_et"], r_sym)].append(ex)
                unmatched_by_et_und[(ex["exec_time_et"], ex["underlying"])].append(ex)
                unmatched_by_raw_side[(ex["trade_date_et"], r_sym, ex["side"])].append(ex)
                unmatched_by_raw_any[(ex["trade_date_et"], r_sym)].append(ex)
                unmatched_by_und_any[(ex["trade_date_et"], ex["underlying"])].append(ex)

        for (et_k, root_k), (rem_c, rem_f) in leftover_spreads.items():
            d_k = et_k[:10]
            targets = (
                unmatched_by_et_raw.get((et_k, root_k))
                or unmatched_by_et_und.get((et_k, root_k))
                or unmatched_by_raw_any.get((d_k, root_k))
                or unmatched_by_und_any.get((d_k, root_k))
            )
            if targets:
                weights = [t["qty"] for t in targets]
                c_alloc = allocate_pro_rata(rem_c, weights, FEE_QUANT)
                f_alloc = allocate_pro_rata(rem_f, weights, FEE_QUANT)
                for t_ex, ca, fa in zip(targets, c_alloc, f_alloc):
                    t_ex["commission"] = (t_ex["commission"] or DEC_ZERO) + ca
                    t_ex["fees"] = (t_ex["fees"] or DEC_ZERO) + fa

        for (d_k, root_k, side_k), (rem_c, rem_f) in leftover_by_ds.items():
            targets = (
                unmatched_by_raw_side.get((d_k, root_k, side_k))
                or unmatched_by_raw_any.get((d_k, root_k))
                or unmatched_by_und_any.get((d_k, root_k))
            )
            if targets:
                weights = [t["qty"] for t in targets]
                c_alloc = allocate_pro_rata(rem_c, weights, FEE_QUANT)
                f_alloc = allocate_pro_rata(rem_f, weights, FEE_QUANT)
                for t_ex, ca, fa in zip(targets, c_alloc, f_alloc):
                    t_ex["commission"] = (t_ex["commission"] or DEC_ZERO) + ca
                    t_ex["fees"] = (t_ex["fees"] or DEC_ZERO) + fa

    # Append any RAD option expirations at end of their respective date chronology
    base_seq = len(executions)
    for r_i, rad_ev in enumerate(rad_expirations):
        executions.append(
            {
                "account": account,
                "exec_time_utc": rad_ev["exec_time_utc"],
                "exec_time_et": rad_ev["exec_time_et"],
                "trade_date_et": rad_ev["trade_date_et"],
                "file_seq": base_seq + r_i,
                "symbol": rad_ev["symbol"],
                "underlying": rad_ev["underlying"],
                "asset_type": "OPTION",
                "multiplier": DEC_HUNDRED,
                "side": rad_ev["side"],
                "pos_effect": "TO CLOSE",
                "qty": rad_ev["qty"],
                "price": DEC_ZERO,
                "commission": DEC_ZERO,
                "fees": DEC_ZERO,
                "fees_status": "final",
                "source": "tos_csv",
                "raw_ref": rad_ev["raw_ref"],
            }
        )

    # Assign deterministic 0-based `occurrence_idx` within identical 1-second tuples
    occ_counters: Dict[Tuple[str, str, str, str, str, str, str], int] = collections.Counter()
    for ex in executions:
        tup = (
            ex["account"],
            ex["exec_time_et"],
            ex["symbol"],
            ex["asset_type"],
            ex["side"],
            dec_str(ex["qty"], QTY_QUANT) or "0",
            dec_str(ex["price"], PRICE_QUANT) or "0",
        )
        occ_idx = occ_counters[tup]
        occ_counters[tup] += 1
        source_key = (
            f"tos1|{tup[0]}|{tup[1]}|{tup[2]}|{tup[3]}|{tup[4]}|{tup[5]}|{tup[6]}|{occ_idx}"
        )
        ex["source_key"] = source_key

    return {
        "is_tos_statement": True,
        "format": "tos_csv",
        "account": account,
        "executions": executions,
        "cb_raw_entries": cb_raw_entries,
        "cb_settled_dates": cb_settled_dates,
        "quarantined": quarantined,
        "warnings": warnings,
        "pending_partials": [],
    }


def parse_tos_statement_file(file_path: pathlib.Path) -> Dict[str, Any]:
    """Parses a single TOS Account Statement .csv file path."""
    return parse_tos_statement_bytes(file_path.read_bytes(), file_path.name)


# ==============================================================================
# Webull Order Records CSV Parser & Unified CSV Sniffer (Equities + Options)
# ==============================================================================

_WEBULL_TZ_OFFSETS_HOURS: Dict[str, int] = {
    "EST": -5,
    "EDT": -4,
    "CST": -6,
    "CDT": -5,
    "MST": -7,
    "MDT": -6,
    "PST": -8,
    "PDT": -7,
    "UTC": 0,
    "GMT": 0,
}

_WEBULL_STRICT_TS_RE = re.compile(
    r"^(\d{2})/(\d{2})/(\d{4})\s+(\d{2}):(\d{2}):(\d{2})\s+([A-Z]{2,4})$"
)

_WEBULL_TERMINAL_STATUSES = {
    "FILLED",
    "CANCELLED",
    "CANCELED",
    "EXPIRED",
    "FAILED",
    "REJECTED",
}

_WEBULL_ACTIVE_PARTIAL_STATUSES = {
    "PARTIAL FILLED",
    "PARTIALLY FILLED",
    "PARTIAL_FILLED",
    "PARTIALLY_FILLED",
    "WORKING",
    "OPEN",
    "NEW",
    "SUBMITTED",
    "PENDING",
    "PENDING CANCEL",
    "PENDING_CANCEL",
}

_WEBULL_STRICT_OCC_RE = re.compile(r"^([A-Z]{1,6})\s*(\d{2})(\d{2})(\d{2})([CP])(\d{8})$")
_WEBULL_STRICT_EQUITY_RE = re.compile(r"^[A-Z]{1,6}(?:[./][A-Z]{1,2})?$")
_WEBULL_COMBO_HINT_RE = re.compile(
    r"\b(?:VERTICAL|IRON\s+CONDOR|CONDOR|BUTTERFLY|STRADDLE|STRANGLE|CALENDAR|DIAGONAL|COMBO|COVERED|COLLAR)\b",
    re.IGNORECASE,
)


def parse_webull_csv_timestamp(ts_raw: str) -> Tuple[str, str, str]:
    """Strictly parses Webull CSV timestamp 'MM/DD/YYYY HH:MM:SS <TZ>' into
    (utc_iso, et_str, trade_date_et). Rejects Excel-corrupted timestamps lacking
    seconds or explicit timezone abbreviations."""
    s = str(ts_raw or "").strip()
    m = _WEBULL_STRICT_TS_RE.match(s)
    if not m:
        raise ValueError(
            f"Non-canonical Webull timestamp {ts_raw!r} (expected 'MM/DD/YYYY HH:MM:SS TZ'). "
            "Excel re-saves strip seconds/timezones and round 10-dp prices; please use the original Webull CSV."
        )
    mon, day, yr, hh, mm, ss, tz_abbr = (
        int(m.group(1)),
        int(m.group(2)),
        int(m.group(3)),
        int(m.group(4)),
        int(m.group(5)),
        int(m.group(6)),
        m.group(7).upper(),
    )
    if tz_abbr not in _WEBULL_TZ_OFFSETS_HOURS:
        raise ValueError(f"Unsupported timezone abbreviation {tz_abbr!r} in Webull timestamp {ts_raw!r}")
    local_naive = dt.datetime(yr, mon, day, hh, mm, ss)
    offset_h = _WEBULL_TZ_OFFSETS_HOURS[tz_abbr]
    naive_utc = local_naive - dt.timedelta(hours=offset_h)
    naive_et = utc_naive_to_et(naive_utc)
    return (
        naive_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        naive_et.strftime("%Y-%m-%d %H:%M:%S"),
        naive_et.strftime("%Y-%m-%d"),
    )


def classify_webull_symbol_fail_closed(
    symbol_raw: str, name_raw: str = ""
) -> Tuple[Optional[str], str, str, Decimal, Optional[str]]:
    """Fail-closed symbol classifier for Webull CSV rows.
    Returns (asset_type_or_None, canonical_symbol, underlying, multiplier, quarantine_reason_or_None).
    Never falls through to EQUITY on unknown or multi-leg strings."""
    sym_u = str(symbol_raw or "").strip().upper()
    name_s = str(name_raw or "").strip()
    if not sym_u:
        if _WEBULL_COMBO_HINT_RE.search(name_s):
            return None, "COMBO", "COMBO", DEC_HUNDRED, "webull_combo_missing_leg_prices"
        return None, "UNKNOWN", "UNKNOWN", DEC_ONE, "webull_unrecognized_symbol"

    m_occ = _WEBULL_STRICT_OCC_RE.match(sym_u)
    if m_occ:
        root, yy, mm, dd, right, strike8 = (
            m_occ.group(1),
            m_occ.group(2),
            m_occ.group(3),
            m_occ.group(4),
            m_occ.group(5),
            m_occ.group(6),
        )
        mm_i, dd_i, strike_i = int(mm), int(dd), int(strike8)
        if 1 <= mm_i <= 12 and 1 <= dd_i <= 31 and strike_i > 0:
            strike_d = Decimal(strike_i) / Decimal("1000")
            canon_sym, underlying = format_canonical_option_symbol(root, f"{yy}{mm}{dd}", right, strike_d)
            return "OPTION", canon_sym, underlying, DEC_HUNDRED, None
        return None, sym_u, root, DEC_HUNDRED, "webull_unrecognized_symbol"

    if "/" in sym_u and len(sym_u.split("/", 1)[1]) > 2:
        return None, sym_u, sym_u.split("/", 1)[0], DEC_HUNDRED, "webull_combo_missing_leg_prices"

    if _WEBULL_STRICT_EQUITY_RE.match(sym_u):
        return "EQUITY", sym_u, sym_u, DEC_ONE, None

    if _WEBULL_COMBO_HINT_RE.search(name_s) or _WEBULL_COMBO_HINT_RE.search(sym_u):
        return None, sym_u, sym_u, DEC_HUNDRED, "webull_combo_missing_leg_prices"
    return None, sym_u, sym_u, DEC_ONE, "webull_unrecognized_symbol"


def normalize_webull_side_fail_closed(side_raw: str) -> Optional[str]:
    u = re.sub(r"\s+", " ", str(side_raw or "").strip().upper())
    if u in ("BUY", "BUY TO OPEN", "BUY TO CLOSE", "BUY TO COVER", "BUY_TO_OPEN", "BUY_TO_CLOSE", "BUY_TO_COVER"):
        return "BUY"
    if u in ("SELL", "SELL SHORT", "SHORT", "SELL TO OPEN", "SELL TO CLOSE", "SELL_SHORT", "SELL_TO_OPEN", "SELL_TO_CLOSE"):
        return "SELL"
    return None


def _extract_placed_utc_from_raw_ref(raw_ref: Optional[str]) -> Optional[str]:
    if not raw_ref:
        return None
    m = re.search(r"\|placed=(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)", str(raw_ref))
    return m.group(1) if m else None


def _extract_placed_utc_from_wb_csv_key(source_key: Optional[str]) -> Optional[str]:
    """Extracts validated `placed_utc` from field 3 of `wb_csv1|<acct>|<exec_utc>|<placed_utc>|...`."""
    if not source_key:
        return None
    s = str(source_key).strip()
    if not s.startswith("wb_csv1|"):
        return None
    parts = s.split("|")
    if len(parts) < 5:
        return None
    cand = parts[3].strip()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", cand):
        return None
    try:
        dt.datetime.strptime(cand, "%Y-%m-%dT%H:%M:%SZ")
        return cand
    except ValueError:
        return None


def _resolve_webull_placed_utc(
    raw_ref: Optional[str],
    csv_source_key: Optional[str] = None,
) -> Optional[str]:
    p = _extract_placed_utc_from_raw_ref(raw_ref)
    if p:
        return p
    return _extract_placed_utc_from_wb_csv_key(csv_source_key)


def parse_webull_orders_csv_bytes(
    raw_bytes: bytes,
    file_name: str = "Webull_Orders_Records.csv",
    account: str = "WEBULL_DEFAULT",
) -> Dict[str, Any]:
    """Parses a Webull Order Records CSV byte buffer (equities + OCC options),
    handling terminal partial-fill-then-cancel rows (`Status=Cancelled` with `Filled > 0`),
    10-decimal `Avg Price`, mutable `Name` exclusion, and fail-closed quarantine."""
    safe_name = _safe_csv_basename(file_name, "Webull_Orders_Records.csv")
    canon_acct = canonicalize_webull_account(account)
    text = _decode_csv_bytes_strict(raw_bytes, safe_name)
    lines = text.splitlines()
    if not lines:
        return {
            "is_webull_csv": False,
            "format": "unknown",
            "account": canon_acct,
            "executions": [],
            "quarantined": [],
            "warnings": [],
            "pending_partials": [],
        }

    all_rows = list(csv.reader(lines))
    header_idx: Optional[int] = None
    col_map: Dict[str, int] = {}
    required_cols = {"symbol", "side", "status", "filled", "avg price", "filled time"}

    for idx, r in enumerate(all_rows[:15]):
        norm_cols = {c.strip().lower(): i for i, c in enumerate(r) if c and c.strip()}
        if required_cols.issubset(set(norm_cols.keys())):
            header_idx = idx
            col_map = norm_cols
            break

    if header_idx is None:
        return {
            "is_webull_csv": False,
            "format": "unknown",
            "account": canon_acct,
            "executions": [],
            "quarantined": [],
            "warnings": [],
            "pending_partials": [],
        }

    def _get_cell(row_vals: List[str], key_low: str) -> str:
        c_i = col_map.get(key_low)
        return row_vals[c_i].strip() if (c_i is not None and c_i < len(row_vals)) else ""

    staged_rows: List[Dict[str, Any]] = []
    quarantined: List[Dict[str, Any]] = []
    warnings: List[str] = []
    pending_partials: List[Dict[str, Any]] = []

    data_rows = all_rows[header_idx + 1 :]
    total_data = len(data_rows)

    for rel_idx, r in enumerate(data_rows):
        line_no = header_idx + 2 + rel_idx
        if not any(c.strip() for c in r):
            continue
        sym_raw = _get_cell(r, "symbol")
        side_raw = _get_cell(r, "side")
        status_raw = _get_cell(r, "status")
        filled_raw = _get_cell(r, "filled")
        # Skip repeated header rows inside concatenated Webull exports
        if sym_raw.lower() == "symbol" and side_raw.lower() == "side" and status_raw.lower() == "status":
            continue

        filled_d = to_decimal(filled_raw)
        status_u = re.sub(r"\s+", " ", status_raw.strip().upper())

        if filled_d is None or filled_d <= DEC_ZERO:
            if status_u == "FILLED":
                warnings.append(f"{safe_name}:{line_no}: Status=Filled row had Filled={filled_raw!r}")
            continue

        # Filled > 0: check terminal vs active working status (Council B2/B3)
        if status_u not in _WEBULL_TERMINAL_STATUSES:
            if status_u in _WEBULL_ACTIVE_PARTIAL_STATUSES:
                pending_partials.append(
                    {
                        "symbol": sym_raw.upper() or "UNKNOWN",
                        "side": side_raw.upper(),
                        "filled_qty": float(filled_d),
                        "status": status_raw,
                        "source_ref": f"{safe_name}:L{line_no}",
                    }
                )
                warnings.append(
                    f"{safe_name}:{line_no}: skipped active non-terminal order ({sym_raw} {status_raw}, Filled={filled_d}) until order completes or cancels."
                )
            else:
                warnings.append(
                    f"{safe_name}:{line_no}: skipped unrecognized Webull Status {status_raw!r} with Filled={filled_d}."
                )
            continue

        filled_ts_raw = _get_cell(r, "filled time")
        placed_ts_raw = _get_cell(r, "placed time")
        used_placed_fallback = False
        if filled_ts_raw in ("", "--", "N/A", "n/a") and status_u != "FILLED" and placed_ts_raw:
            filled_ts_raw = placed_ts_raw
            used_placed_fallback = True
            warnings.append(
                f"{safe_name}:{line_no}: missing Filled Time on {status_raw} partial fill ({sym_raw}); fell back to Placed Time."
            )
        placed_ts_raw = placed_ts_raw or filled_ts_raw
        ft_sfx = "|ft=placed" if used_placed_fallback else ""
        # Reject entire file on Excel-corrupted Filled/Placed Time so rounded prices/dropped seconds never duplicate DB
        exec_time_utc, exec_time_et, date_et = parse_webull_csv_timestamp(filled_ts_raw)
        placed_time_utc, _, _ = parse_webull_csv_timestamp(placed_ts_raw)

        avg_px_raw = _get_cell(r, "avg price")
        price_col_raw = _get_cell(r, "price").lstrip("@").strip()
        price_d = to_decimal(avg_px_raw)
        if price_d is None and price_col_raw and not price_col_raw.upper().startswith("MARKET"):
            price_d = to_decimal(price_col_raw)
        if price_d is None or price_d <= DEC_ZERO:
            warnings.append(f"{safe_name}:{line_no}: skipped filled row with missing/non-positive Avg Price {avg_px_raw!r}")
            continue

        name_raw = _get_cell(r, "name")
        side_norm = normalize_webull_side_fail_closed(side_raw)
        if side_norm is None:
            quarantined.append(
                {
                    "account": canon_acct,
                    "exec_time_et": exec_time_et,
                    "trade_date_et": date_et,
                    "symbol": sym_raw.upper() or "UNKNOWN",
                    "asset_type": "UNKNOWN",
                    "side": side_raw.upper() or "UNKNOWN",
                    "pos_effect": None,
                    "qty": abs(filled_d),
                    "price": price_d,
                    "reason": f"webull_unrecognized_side:{side_raw}",
                    "source": "webull_csv",
                    "raw_ref": f"{safe_name}:L{line_no}|placed={placed_time_utc}{ft_sfx}",
                }
            )
            warnings.append(f"{safe_name}:{line_no}: quarantined unrecognized Side {side_raw!r}")
            continue

        asset_type, canon_sym, underlying, mult, q_reason = classify_webull_symbol_fail_closed(sym_raw, name_raw)
        if asset_type is None:
            quarantined.append(
                {
                    "account": canon_acct,
                    "exec_time_et": exec_time_et,
                    "trade_date_et": date_et,
                    "symbol": canon_sym,
                    "asset_type": "UNKNOWN",
                    "side": side_norm,
                    "pos_effect": None,
                    "qty": abs(filled_d),
                    "price": price_d,
                    "reason": q_reason or "webull_unrecognized_symbol",
                    "source": "webull_csv",
                    "raw_ref": f"{safe_name}:L{line_no}|placed={placed_time_utc}{ft_sfx}",
                }
            )
            warnings.append(f"{safe_name}:{line_no}: quarantined {sym_raw!r} ({q_reason})")
            continue

        # Webull CSVs are ordered newest-first; reverse_order_idx preserves oldest-first tie-break
        reverse_order_idx = total_data - rel_idx
        staged_rows.append(
            {
                "account": canon_acct,
                "exec_time_utc": exec_time_utc,
                "exec_time_et": exec_time_et,
                "trade_date_et": date_et,
                "placed_time_utc": placed_time_utc,
                "_chrono_sort": (exec_time_utc, placed_time_utc, reverse_order_idx),
                "symbol": canon_sym,
                "underlying": underlying,
                "asset_type": asset_type,
                "multiplier": mult,
                "side": side_norm,
                "pos_effect": None,
                "qty": abs(filled_d),
                "price": price_d,
                "commission": None,
                "fees": None,
                "fees_status": "provisional",
                "source": "webull_csv",
                "raw_ref": f"{safe_name}:L{line_no}|placed={placed_time_utc}{ft_sfx}",
            }
        )

    staged_rows.sort(key=lambda x: x["_chrono_sort"])

    occ_counters: Dict[Tuple[str, str, str, str, str, str, str, str], int] = collections.Counter()
    executions: List[Dict[str, Any]] = []
    for seq_i, ex in enumerate(staged_rows):
        ex.pop("_chrono_sort", None)
        placed_utc = ex.pop("placed_time_utc")
        qty_s = dec_str(ex["qty"], QTY_QUANT) or "0"
        prc_s = dec_str(ex["price"], PRICE_QUANT) or "0"
        tup = (
            ex["account"],
            ex["exec_time_utc"],
            placed_utc,
            ex["symbol"],
            ex["asset_type"],
            ex["side"],
            qty_s,
            prc_s,
        )
        occ_idx = occ_counters[tup]
        occ_counters[tup] += 1
        ex["file_seq"] = seq_i
        ex["source_key"] = (
            f"wb_csv1|{tup[0]}|{tup[1]}|{tup[2]}|{tup[3]}|{tup[4]}|{tup[5]}|{tup[6]}|{tup[7]}|{occ_idx}"
        )
        executions.append(ex)

    return {
        "is_webull_csv": True,
        "format": "webull_csv",
        "account": canon_acct,
        "executions": executions,
        "quarantined": quarantined,
        "warnings": warnings,
        "pending_partials": pending_partials,
    }


def sniff_csv_format(raw_head: bytes) -> str:
    """Fast, side-effect-free header sniffer matching `parse_tos_statement_bytes` and
    `parse_webull_orders_csv_bytes` from a file prefix (e.g. first 4 KB - 16 KB).
    Returns `'tos_csv'`, `'webull_csv'`, `'excel_utf16'`, or `'unknown'`."""
    if not raw_head:
        return "unknown"
    if raw_head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "excel_utf16"
    chunk = raw_head[:16384]
    if chunk.startswith(b"\xef\xbb\xbf"):
        text = chunk[3:].decode("utf-8", errors="ignore")
    else:
        try:
            text = chunk.decode("utf-8")
        except UnicodeDecodeError:
            # Slice boundary may split a multi-byte UTF-8 char or file may be CP1252
            text = chunk.decode("cp1252", errors="ignore")

    lines = text.splitlines()[:18]
    if not lines:
        return "unknown"

    try:
        first_row = next(csv.reader([lines[0]]), [])
    except csv.Error:
        first_row = [lines[0]]
    banner = first_row[0].strip() if first_row else ""
    if "Account Statement for" in banner:
        return "tos_csv"

    required_wb_cols = {"symbol", "side", "status", "filled", "avg price", "filled time"}
    for line_s in lines[:15]:
        try:
            row_cells = next(csv.reader([line_s]), [])
        except csv.Error:
            continue
        norm_cols = {c.strip().lower() for c in row_cells if c and c.strip()}
        if required_wb_cols.issubset(norm_cols):
            return "webull_csv"

    return "unknown"


def parse_trade_csv_bytes(
    raw_bytes: bytes,
    file_name: str,
    webull_account: str = "WEBULL_DEFAULT",
) -> Dict[str, Any]:
    """Auto-detects and parses either a Thinkorswim Account Statement CSV or
    a Webull Order Records CSV from raw bytes."""
    tos_res = parse_tos_statement_bytes(raw_bytes, file_name=file_name)
    if tos_res.get("is_tos_statement"):
        return tos_res
    wb_res = parse_webull_orders_csv_bytes(raw_bytes, file_name=file_name, account=webull_account)
    if wb_res.get("is_webull_csv"):
        return wb_res
    return {
        "format": "unknown",
        "account": "",
        "executions": [],
        "quarantined": [],
        "warnings": [],
        "pending_partials": [],
    }


def _parse_ohlcv_csv_timestamp(raw_ts: str, raw_time_part: str = "") -> Tuple[int, bool]:
    """Parses a 1m OHLCV CSV timestamp into `(epoch_sec, is_naive_et)`.
    Supports Unix s/ms/us (including decimal strings), ISO-8601 with `Z`/`±HH:MM`/`±HHMM`,
    and naive US Eastern date/time strings (`YYYY-MM-DD HH:MM[:SS]`, `MM/DD/YYYY HH:MM[:SS] [AM/PM]`)."""
    s1 = str(raw_ts or "").strip().strip('"').strip("'")
    s2 = str(raw_time_part or "").strip().strip('"').strip("'")
    combined = f"{s1} {s2}".strip() if (s1 and s2) else (s1 or s2)
    if not combined:
        raise ValueError("Empty timestamp")

    # 1. Numeric Unix epoch (magnitude-based: >=1e14 us, >=1e11 ms, >=1e8 s)
    if not s2 and re.fullmatch(r"\d{9,16}(?:\.\d+)?", s1):
        val_f = float(s1)
        if not math.isfinite(val_f):
            raise ValueError("Non-finite epoch timestamp")
        if val_f >= 1e14:
            sec_i = int(val_f // 1_000_000)
        elif val_f >= 1e11:
            sec_i = int(val_f // 1_000)
        elif val_f >= 1e8:
            sec_i = int(val_f)
        else:
            raise ValueError("Out-of-range epoch timestamp")
        return sec_i, False

    # 2. ISO-8601 with explicit timezone (`Z` or `±HH:MM` or `±HHMM`)
    iso_s = combined
    if re.search(r"(?:Z|[+-]\d{2}:?\d{2})$", iso_s, re.IGNORECASE):
        if iso_s[-1] in ("Z", "z"):
            iso_norm = iso_s[:-1] + "+00:00"
        elif re.search(r"[+-]\d{4}$", iso_s):
            iso_norm = iso_s[:-5] + iso_s[-5:-2] + ":" + iso_s[-2:]
        else:
            iso_norm = iso_s
        parsed_dt = dt.datetime.fromisoformat(iso_norm.replace(" ", "T", 1))
        aware_utc = parsed_dt.astimezone(dt.timezone.utc)
        return int(aware_utc.timestamp()), False

    # 3. Strip trailing US Eastern label if present (e.g. '2026-12-09 09:30:00 EST/EDT/ET')
    tz_clean = re.sub(r"\s+(?:EST|EDT|ET)$", "", combined, flags=re.IGNORECASE).strip()

    # 4. Naive US Eastern formats
    naive_formats = (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M",
        "%Y/%m/%d %H:%M:%S",
        "%Y/%m/%d %H:%M",
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M",
        "%m/%d/%y %H:%M:%S",
        "%m/%d/%y %H:%M",
        "%m/%d/%Y %I:%M:%S %p",
        "%m/%d/%Y %I:%M %p",
        "%m/%d/%y %I:%M:%S %p",
        "%m/%d/%y %I:%M %p",
        "%Y-%m-%d %I:%M:%S %p",
        "%Y-%m-%d %I:%M %p",
    )
    for fmt in naive_formats:
        try:
            naive_et = dt.datetime.strptime(tz_clean, fmt)
            naive_utc = et_naive_to_utc(naive_et)
            return int(naive_utc.replace(tzinfo=dt.timezone.utc).timestamp()), True
        except ValueError:
            continue

    raise ValueError(f"Unrecognized timestamp format: {combined!r}")


def _parse_ohlcv_num(raw_val: Any) -> Optional[float]:
    s = str(raw_val if raw_val is not None else "").strip().strip('"').strip("'")
    if not s or s.lower() in ("nan", "null", "none", "n/a", "--", "inf", "-inf", "+inf"):
        return None
    s = s.replace("$", "").replace(",", "").strip()
    if not s:
        return None
    try:
        v = float(s)
    except ValueError:
        return None
    return v if math.isfinite(v) else None


class SplitAdjustedCSVConfirmationRequired(ValueError):
    """Raised when an imported 1m OHLCV CSV fails raw fill alignment but matches session fills
    under a post-trade corporate split factor, requiring explicit user confirmation before storing."""

    def __init__(self, message: str, split_info: Dict[str, Any]):
        super().__init__(message)
        self.split_info = dict(split_info)


def _parse_sc_tx_source_key(source_key: str) -> Optional[Tuple[str, str, str, str]]:
    """Parses canonical Schwab transaction alias keys `sc_tx1|<acct>|<act_id>|<idx>` or
    `sc_tx2|<acct>|<act_id>|<idx>`. Returns `(prefix, acct, act_id, idx)` or `None` on
    malformed or synthetic test keys (such as `'sc_tx1|dup'`)."""
    parts = str(source_key or "").split("|")
    if len(parts) != 4 or parts[0] not in ("sc_tx1", "sc_tx2"):
        return None
    if not parts[1] or not parts[2] or parts[3] == "":
        return None
    return parts[0], parts[1], parts[2], parts[3]


VALID_OHLCV_INTERVALS: Tuple[int, ...] = (1, 5, 15)


def is_csv_ohlcv_source(source: Any) -> bool:
    """Returns True when an `ohlcv_days`/`ohlcv_bars` source tag represents a user-imported CSV."""
    return str(source or "").strip().lower().startswith("csv_")


def infer_ohlcv_interval_min(
    source: Any = "",
    bars: Optional[Sequence[Dict[str, Any]]] = None,
) -> int:
    """Infers canonical OHLCV base bar interval in minutes (`1`, `5`, or `15`) from the
    `source` tag first, falling back to strict grid-aligned spacing inspection across `bars`
    (never treating sparse/off-grid 1-minute bars as 5m/15m)."""
    src = str(source or "").strip().lower()
    if src.endswith("_15m"):
        return 15
    if src.endswith("_5m"):
        return 5
    if src.endswith("_1m") or src in ("schwab_api", "webull_api", "csv_1m"):
        return 1

    if bars:
        ts_set: set[int] = set()
        for b in bars:
            if not isinstance(b, dict):
                continue
            raw_t = b.get("bar_ts_utc") if b.get("bar_ts_utc") is not None else b.get("ts")
            if raw_t is None:
                continue
            try:
                ts_set.add((int(raw_t) // 60) * 60)
            except (TypeError, ValueError):
                continue
        if len(ts_set) >= 2:
            ts_list = sorted(ts_set)
            deltas = [
                ts_list[i] - ts_list[i - 1]
                for i in range(1, len(ts_list))
                if 0 < (ts_list[i] - ts_list[i - 1]) <= 3600
            ]
            if deltas:
                med_d = int(round(statistics.median(deltas)))
                if med_d == 900 and all((t % 900) == 0 for t in ts_list):
                    return 15
                if med_d == 300 and all((t % 300) == 0 for t in ts_list):
                    return 5
    return 1


def _count_covered_fill_buckets(
    bar_ts_iter: Iterable[int],
    fills: Optional[Sequence[Dict[str, Any]]],
    interval_min: int,
) -> Tuple[int, int]:
    """Counts `(covered_1m_fill_minutes, total_1m_fill_minutes)` using a common, interval-invariant
    1-minute fill denominator so coverage of `1m`, `5m`, and `15m` bar sets can be compared directly."""
    step_sec = max(1, int(interval_min)) * 60
    bar_buckets = {(int(t) // step_sec) * step_sec for t in bar_ts_iter}
    fill_1m_buckets: set[int] = set()
    for f in (fills or ()):
        if not isinstance(f, dict) or f.get("exec_ts_utc") is None:
            continue
        try:
            fill_1m_buckets.add((int(f["exec_ts_utc"]) // 60) * 60)
        except (TypeError, ValueError):
            continue
    covered = sum(1 for m_ts in fill_1m_buckets if ((m_ts // step_sec) * step_sec) in bar_buckets)
    return covered, len(fill_1m_buckets)


def _scale_ohlcv_bars_for_split(bars: Sequence[Any], factor: float) -> List[Any]:
    """Scales `O/H/L/C` prices by `1 / factor` while leaving `volume` untouched.
    Accepts either OHLCV dicts (`o/h/l/c` or `open/high/low/close`) or 6-tuples
    `(ts, o, h, l, c, v)`, returning matching element types."""
    if not isinstance(factor, (int, float)) or isinstance(factor, bool) or not math.isfinite(float(factor)) or float(factor) <= 0.0:
        raise ValueError("Invalid split scaling factor")
    f_val = float(factor)
    raw_list = list(bars or ())
    if not raw_list:
        return []
    first = raw_list[0]
    if isinstance(first, dict):
        short_keys = ("o" in first) and ("h" in first) and ("l" in first) and ("c" in first)
        k_o = "o" if short_keys else "open"
        k_h = "h" if short_keys else "high"
        k_l = "l" if short_keys else "low"
        k_c = "c" if short_keys else "close"
        scaled_dicts: List[Dict[str, Any]] = []
        for b in raw_list:
            nb = dict(b)
            try:
                o_s = round(float(b[k_o]) / f_val, 6)
                h_s = round(float(b[k_h]) / f_val, 6)
                l_s = round(float(b[k_l]) / f_val, 6)
                c_s = round(float(b[k_c]) / f_val, 6)
                h_s = max(h_s, o_s, c_s, l_s)
                l_s = min(l_s, o_s, c_s, h_s)
                nb[k_o] = o_s
                nb[k_h] = h_s
                nb[k_l] = l_s
                nb[k_c] = c_s
            except (KeyError, TypeError, ValueError):
                pass
            scaled_dicts.append(nb)
        return scaled_dicts

    scaled_tuples: List[Tuple[int, float, float, float, float, float]] = []
    for item in raw_list:
        ts_i, o_v, h_v, l_v, c_v, vol_v = item
        o_s = round(float(o_v) / f_val, 6)
        h_s = round(float(h_v) / f_val, 6)
        l_s = round(float(l_v) / f_val, 6)
        c_s = round(float(c_v) / f_val, 6)
        h_s = max(h_s, o_s, c_s, l_s)
        l_s = min(l_s, o_s, c_s, h_s)
        scaled_tuples.append((int(ts_i), o_s, h_s, l_s, c_s, float(vol_v)))
    return scaled_tuples


def normalize_bars_for_post_trade_split(
    bars: Sequence[Dict[str, Any]],
    fills: Sequence[Dict[str, Any]],
    bar_interval_min: Optional[int] = None,
) -> Dict[str, Any]:
    """Read-time post-trade corporate split normalizer (reverse & forward splits).
    Compares intraday OHLCV bars (`1m`, `5m`, or `15m`) against unadjusted trade-day execution
    prices strictly on matching interval buckets, scores rational `N / D` split factors by exact
    zero-tolerance containment first, scales only `O/H/L/C` by `1 / factor`, and keeps `volume`
    unadjusted (VWAP is scale-invariant and Schwab leaves historical intraday volume in trade-day
    shares). Flags `ambiguous=True` when wide `5m`/`15m` bars admit multiple distinct tied ratios."""
    raw_bars = list(bars or ())
    eff_iv = (
        int(bar_interval_min)
        if bar_interval_min in VALID_OHLCV_INTERVALS
        else infer_ohlcv_interval_min("", raw_bars)
    )
    step_sec = eff_iv * 60
    no_op = {
        "applied": False,
        "bars": raw_bars,
        "factor": 1.0,
        "num": 1,
        "den": 1,
        "direction": "",
        "ratio_label": "",
        "label": "",
        "ambiguous": False,
        "bar_interval_min": eff_iv,
    }
    if not raw_bars or not fills:
        return no_op

    short_keys = ("o" in raw_bars[0]) and ("h" in raw_bars[0]) and ("l" in raw_bars[0]) and ("c" in raw_bars[0])
    k_o = "o" if short_keys else "open"
    k_h = "h" if short_keys else "high"
    k_l = "l" if short_keys else "low"
    k_c = "c" if short_keys else "close"

    bar_by_ts: Dict[int, Tuple[float, float]] = {}
    for b in raw_bars:
        if not isinstance(b, dict):
            continue
        raw_t = b.get("bar_ts_utc") if b.get("bar_ts_utc") is not None else b.get("ts")
        if raw_t is None:
            continue
        try:
            ts_b = (int(raw_t) // step_sec) * step_sec
            b_lo = float(b[k_l])
            b_hi = float(b[k_h])
        except (KeyError, TypeError, ValueError):
            continue
        if math.isfinite(b_lo) and math.isfinite(b_hi) and b_lo > 0.0 and b_hi >= b_lo:
            prev_b = bar_by_ts.get(ts_b)
            if prev_b is None:
                bar_by_ts[ts_b] = (b_lo, b_hi)
            else:
                bar_by_ts[ts_b] = (min(prev_b[0], b_lo), max(prev_b[1], b_hi))

    if not bar_by_ts:
        return no_op

    pairs: List[Tuple[float, float, float]] = []
    for f in fills:
        if not isinstance(f, dict):
            continue
        raw_ft = f.get("exec_ts_utc")
        raw_fp = f.get("price")
        if raw_ft is None or raw_fp is None:
            continue
        try:
            f_bucket = (int(raw_ft) // step_sec) * step_sec
            f_p = float(raw_fp)
        except (TypeError, ValueError):
            continue
        if not math.isfinite(f_p) or f_p <= 0.0:
            continue
        b_hit = bar_by_ts.get(f_bucket)
        if b_hit is not None:
            pairs.append((f_p, b_hit[0], b_hit[1]))

    if not pairs:
        return no_op

    n_pairs = len(pairs)
    raw_hits = 0
    ratios: List[float] = []
    for fp, bl, bh in pairs:
        tol_raw = max(0.05, 0.03 * fp)
        if (bl - tol_raw) <= fp <= (bh + tol_raw):
            raw_hits += 1
        ratios.append(((bh + bl) * 0.5) / fp)

    r_med = float(statistics.median(ratios))
    if (raw_hits / n_pairs) >= 0.50 or (0.68 < r_med < 1.45):
        return no_op

    # Cross-fill dispersion guard: require consistent scale ratio across fills
    tight_cnt = sum(1 for r in ratios if (0.75 * r_med) <= r <= (1.33 * r_med))
    if (tight_cnt / n_pairs) < 0.75:
        return no_op

    is_reverse = r_med >= 1.45
    denoms = (1, 2, 3, 4, 5, 8, 10)
    cand_fracs: set[Tuple[int, int]] = set()

    def _add_frac(num_v: int, den_v: int) -> None:
        if num_v <= 0 or den_v <= 0:
            return
        g = math.gcd(num_v, den_v)
        cand_fracs.add((num_v // g, den_v // g))

    if is_reverse:
        for d in denoms:
            scaled = r_med * d
            for n_c in (
                max(1, int(math.floor(scaled))),
                max(1, int(math.ceil(scaled))),
                max(1, int(round(scaled))),
            ):
                _add_frac(n_c, d)
    else:
        inv_med = 1.0 / r_med
        for d in denoms:
            scaled = inv_med * d
            for n_inv in (
                max(2, int(math.floor(scaled))),
                max(2, int(math.ceil(scaled))),
                max(2, int(round(scaled))),
            ):
                _add_frac(d, n_inv)

    # Also probe exact & 10%-trimmed feasible-interval intersections `[max(l/p), min(h/p)]`
    lo_vals = sorted(bl / fp for fp, bl, bh in pairs)
    hi_vals = sorted(bh / fp for fp, bl, bh in pairs)
    iv_bounds: List[Tuple[float, float]] = [(lo_vals[-1], hi_vals[0])]
    if n_pairs >= 10:
        trim_k = max(1, n_pairs // 20)
        iv_bounds.append((lo_vals[-1 - trim_k], hi_vals[trim_k]))

    for iv_lo, iv_hi in iv_bounds:
        if iv_lo <= 0.0 or iv_hi < iv_lo - 1e-9:
            continue
        if is_reverse:
            for d in denoms:
                n_lo = max(1, int(math.ceil(iv_lo * d - 1e-9)))
                n_hi = int(math.floor(iv_hi * d + 1e-9))
                if 0 <= (n_hi - n_lo) <= 50:
                    for n_c in range(n_lo, n_hi + 1):
                        _add_frac(n_c, d)
        else:
            inv_lo = 1.0 / max(1e-9, iv_hi)
            inv_hi = 1.0 / max(1e-9, iv_lo)
            for d in denoms:
                n_lo = max(2, int(math.ceil(inv_lo * d - 1e-9)))
                n_hi = int(math.floor(inv_hi * d + 1e-9))
                if 0 <= (n_hi - n_lo) <= 50:
                    for n_inv in range(n_lo, n_hi + 1):
                        _add_frac(d, n_inv)

    min_loose_rate = 1.0 if n_pairs <= 2 else 0.75
    min_exact_rate = 1.0 if n_pairs == 1 else 0.50
    med_half_spread = float(statistics.median(((bh - bl) / (bh + bl)) for _, bl, bh in pairs))
    max_mid_dev = max(0.045, med_half_spread + 0.025)

    best_rank: Optional[Tuple[int, float, int, float]] = None
    best_frac: Optional[Tuple[int, int]] = None
    best_hits: Tuple[int, int] = (0, 0)
    passing_cands: List[Tuple[Tuple[int, int], int, int]] = []

    for num_c, den_c in cand_fracs:
        cand = num_c / den_c
        if is_reverse and cand < 1.45:
            continue
        if not is_reverse and cand > 0.68:
            continue
        in_iv = any(
            (iv_lo > 0.0 and iv_hi >= iv_lo - 1e-9 and (iv_lo - 1e-6) <= cand <= (iv_hi + 1e-6))
            for iv_lo, iv_hi in iv_bounds
        )
        if not in_iv and (abs(cand - r_med) / r_med > max_mid_dev):
            continue

        exact_hits = 0
        loose_hits = 0
        rel_res_sum = 0.0
        for fp, bl, bh in pairs:
            s_lo = bl / cand
            s_hi = bh / cand
            if (s_lo - 1e-6) <= fp <= (s_hi + 1e-6):
                exact_hits += 1
                loose_hits += 1
            else:
                dev = min(abs(fp - s_lo), abs(fp - s_hi))
                rel_res_sum += dev / fp
                tol_post = max(0.01, 0.02 * fp)
                if dev <= tol_post:
                    loose_hits += 1

        if (loose_hits / n_pairs) < min_loose_rate or (exact_hits / n_pairs) < min_exact_rate:
            continue

        passing_cands.append(((num_c, den_c), exact_hits, loose_hits))
        rel_res = rel_res_sum / n_pairs
        simplicity = den_c if is_reverse else num_c
        rk = (-exact_hits, round(rel_res, 5), simplicity, abs(cand - r_med))
        if best_rank is None or rk < best_rank:
            best_rank = rk
            best_frac = (num_c, den_c)
            best_hits = (exact_hits, loose_hits)

    if best_frac is None:
        return no_op

    b_num, b_den = best_frac
    factor = b_num / b_den
    ambiguous = False
    if eff_iv > 1:
        for (o_num, o_den), o_ex, o_lo in passing_cands:
            if o_ex == best_hits[0] and o_lo == best_hits[1]:
                o_factor = o_num / o_den
                if abs(o_factor - factor) / max(1e-9, factor) > 0.03:
                    ambiguous = True
                    break

    scaled_bars = _scale_ohlcv_bars_for_split(raw_bars, factor)

    if is_reverse:
        if b_den == 1:
            ratio_s = f"1-for-{b_num}"
        else:
            f_txt = f"{factor:.4f}".rstrip("0").rstrip(".")
            ratio_s = f"1-for-{f_txt} ({b_den}-for-{b_num})"
        direction = "reverse"
        label = f"Normalized to trade-day prices (later {ratio_s} reverse split)"
    else:
        inv_f = b_den / b_num
        if b_num == 1:
            ratio_s = f"{b_den}-for-1"
        else:
            f_txt = f"{inv_f:.4f}".rstrip("0").rstrip(".")
            ratio_s = f"{f_txt}-for-1 ({b_den}-for-{b_num})"
        direction = "forward"
        label = f"Normalized to trade-day prices (later {ratio_s} forward split)"

    if ambiguous:
        label += f" (estimated on {eff_iv}m bars — verify ratio)"

    return {
        "applied": True,
        "bars": scaled_bars,
        "factor": factor,
        "num": b_num,
        "den": b_den,
        "direction": direction,
        "ratio_label": ratio_s,
        "label": label,
        "ambiguous": ambiguous,
        "bar_interval_min": eff_iv,
    }


def parse_ohlcv_1m_csv_bytes(
    raw_bytes: bytes,
    target_symbol: str,
    target_date_et: str,
    session_fills: Sequence[Dict[str, Any]] = (),
    file_name: str = "bars.csv",
    allow_split_adjusted: bool = False,
) -> Dict[str, Any]:
    """Parses a standard 1-minute OHLCV CSV (TradingView export with arbitrary extra indicator
    columns, thinkorswim `Date,Time,Open,High,Low,Close,Volume`, or generic OHLCV CSV) for
    `(target_symbol, target_date_et)`. Enforces 60-second median intra-session spacing and an
    odd-lot-safe fill-alignment sanity gate (`max($0.05, 3% * price)`)."""
    sym_target = normalize_chart_symbol(target_symbol)
    start_utc, end_utc_excl, _ = et_date_utc_bounds(target_date_et)
    safe_name = _safe_csv_basename(file_name, "bars.csv")
    text = _decode_csv_bytes_strict(raw_bytes, safe_name)
    lines = text.splitlines()
    if not lines:
        raise ValueError(f"{safe_name}: CSV file is empty.")

    # Locate header line within first 15 non-empty lines containing open/high/low/close
    header_line_idx: Optional[int] = None
    chosen_delim = ","
    header_cols_norm: List[str] = []
    scanned_nonempty = 0
    for idx, ln in enumerate(lines):
        if not ln.strip():
            continue
        scanned_nonempty += 1
        if scanned_nonempty > 15:
            break
        for delim in (",", "\t", ";"):
            row = next(csv.reader([ln], delimiter=delim))
            norm = [re.sub(r"[^a-z0-9]+", "", c.strip().lower()) for c in row]
            has_o = any(c in ("open", "o") for c in norm)
            has_h = any(c in ("high", "h") for c in norm)
            has_l = any(c in ("low", "l") for c in norm)
            has_c = any(c in ("close", "c", "last") for c in norm)
            has_t = any(c in ("time", "datetime", "timestamp", "date", "bartime", "epoch", "unixtime") for c in norm)
            if has_o and has_h and has_l and has_c and has_t:
                header_line_idx = idx
                chosen_delim = delim
                header_cols_norm = norm
                break
        if header_line_idx is not None:
            break

    if header_line_idx is None:
        raise ValueError(
            f"{safe_name}: Could not find OHLC header row (expected columns like time/date, open, high, low, close)."
        )

    def _find_col(candidates: Tuple[str, ...]) -> Optional[int]:
        for cand in candidates:
            for ci, cn in enumerate(header_cols_norm):
                if cn == cand:
                    return ci
        return None

    date_idx = _find_col(("date", "tradedate", "day"))
    time_idx = _find_col(("time", "datetime", "timestamp", "bartime", "epoch", "unixtime", "date"))
    if date_idx is not None and time_idx is not None and date_idx == time_idx:
        date_idx = None
    open_idx = _find_col(("open", "o"))
    high_idx = _find_col(("high", "h"))
    low_idx = _find_col(("low", "l"))
    close_idx = _find_col(("close", "c", "last"))
    vol_idx = _find_col(("volume", "vol", "v"))
    sym_idx = _find_col(("symbol", "ticker"))

    if time_idx is None or open_idx is None or high_idx is None or low_idx is None or close_idx is None:
        raise ValueError(f"{safe_name}: Missing required timestamp or OHLC columns.")

    all_parsed: List[Dict[str, Any]] = []
    observed_dates: set[str] = set()
    observed_symbols: set[str] = set()
    used_naive_ts = False
    skipped_bad_rows = 0

    reader = csv.reader(lines[header_line_idx + 1 :], delimiter=chosen_delim)
    for row in reader:
        if not row or not any(cell.strip() for cell in row):
            continue
        max_req = max(
            idx for idx in (time_idx, date_idx, open_idx, high_idx, low_idx, close_idx) if idx is not None
        )
        if len(row) <= max_req:
            skipped_bad_rows += 1
            continue

        if sym_idx is not None and len(row) > sym_idx:
            row_sym_raw = row[sym_idx].strip().upper()
            if row_sym_raw:
                observed_symbols.add(row_sym_raw)
                if row_sym_raw != sym_target:
                    continue

        try:
            if date_idx is not None:
                try:
                    ts_sec, is_naive = _parse_ohlcv_csv_timestamp(row[date_idx], row[time_idx])
                except ValueError:
                    ts_sec, is_naive = _parse_ohlcv_csv_timestamp(row[time_idx])
            else:
                ts_sec, is_naive = _parse_ohlcv_csv_timestamp(row[time_idx])
        except ValueError:
            skipped_bad_rows += 1
            continue

        if is_naive:
            used_naive_ts = True

        o_v = _parse_ohlcv_num(row[open_idx])
        h_v = _parse_ohlcv_num(row[high_idx])
        l_v = _parse_ohlcv_num(row[low_idx])
        c_v = _parse_ohlcv_num(row[close_idx])
        if o_v is None or h_v is None or l_v is None or c_v is None:
            skipped_bad_rows += 1
            continue
        if o_v <= 0.0 or h_v <= 0.0 or l_v <= 0.0 or c_v <= 0.0:
            skipped_bad_rows += 1
            continue
        h_v = max(h_v, o_v, c_v, l_v)
        l_v = min(l_v, o_v, c_v, h_v)

        v_v = 0.0
        if vol_idx is not None and len(row) > vol_idx:
            parsed_vol = _parse_ohlcv_num(row[vol_idx])
            if parsed_vol is not None and parsed_vol >= 0.0:
                v_v = parsed_vol

        bar_ts = (ts_sec // 60) * 60
        try:
            et_dt = utc_naive_to_et(dt.datetime.fromtimestamp(bar_ts, tz=dt.timezone.utc).replace(tzinfo=None))
        except (OSError, OverflowError, ValueError):
            skipped_bad_rows += 1
            continue
        observed_dates.add(et_dt.strftime("%Y-%m-%d"))
        all_parsed.append(
            {
                "bar_ts_utc": bar_ts,
                "open": o_v,
                "high": h_v,
                "low": l_v,
                "close": c_v,
                "volume": v_v,
                "min_et": et_dt.hour * 60 + et_dt.minute,
            }
        )

    if sym_idx is not None and observed_symbols and sym_target not in observed_symbols:
        found_syms = ", ".join(sorted(observed_symbols)[:4])
        raise ValueError(
            f"{safe_name}: CSV contains symbol(s) {found_syms}, not {sym_target}."
        )

    day_map: Dict[int, Dict[str, Any]] = {}
    for b in all_parsed:
        ts_b = b["bar_ts_utc"]
        if start_utc <= ts_b < end_utc_excl:
            day_map[ts_b] = b

    if not day_map:
        if observed_dates:
            d_sorted = sorted(observed_dates)
            span_s = d_sorted[0] if len(d_sorted) == 1 else f"{d_sorted[0]}..{d_sorted[-1]}"
            raise ValueError(
                f"{safe_name}: No 1-minute bars found for {target_date_et} (CSV covers {span_s})."
            )
        raise ValueError(f"{safe_name}: No valid OHLCV rows could be parsed for {target_date_et}.")

    day_bars = [day_map[k] for k in sorted(day_map.keys())]

    # Classify validated 1m (including sparse 1m), 5m, or 15m spacing — NEVER floor-snap sparse 1m!
    deltas = [
        day_bars[i]["bar_ts_utc"] - day_bars[i - 1]["bar_ts_utc"]
        for i in range(1, len(day_bars))
        if 0 < (day_bars[i]["bar_ts_utc"] - day_bars[i - 1]["bar_ts_utc"]) <= 3600
    ]
    bar_interval_min = 1
    if len(day_bars) >= 2 and not deltas:
        raise ValueError(
            f"{safe_name}: Expected 1m, 5m, or 15m bars, but detected >1-hour bar spacing — export 1m/5m/15m candles and re-import."
        )
    if len(deltas) >= 2:
        med_delta = int(round(statistics.median(deltas)))
        gcd_delta = functools.reduce(math.gcd, deltas)
        if med_delta in (60, 300, 900) and all((b["bar_ts_utc"] % med_delta) == 0 for b in day_bars):
            bar_interval_min = med_delta // 60
        elif gcd_delta == 60 or (
            med_delta in (300, 900) and not all((b["bar_ts_utc"] % med_delta) == 0 for b in day_bars)
        ):
            # Sparse / illiquid 1m data with off-grid minutes — keep intact as 1m (zero collapsing)
            bar_interval_min = 1
        elif (
            gcd_delta in (300, 900)
            and min(deltas) == gcd_delta
            and all((b["bar_ts_utc"] % gcd_delta) == 0 for b in day_bars)
        ):
            # Sparse grid-aligned 5m or 15m CSV with missing quiet intervals
            bar_interval_min = gcd_delta // 60
        else:
            if med_delta % 60 == 0:
                lbl = f"{med_delta // 60}-minute"
            else:
                lbl = f"{med_delta}-second"
            raise ValueError(
                f"{safe_name}: Expected 1m, 5m, or 15m bars, but detected {lbl} bar spacing — export 1m/5m/15m candles and re-import."
            )

    step_sec = bar_interval_min * 60

    # Odd-lot-safe fill-alignment sanity gate (max($0.05, 3% of fill price))
    alignment_note = ""
    valid_fills = [
        f
        for f in (session_fills or ())
        if isinstance(f, dict) and f.get("exec_ts_utc") is not None and f.get("price") is not None
    ]
    if valid_fills:
        matched_excesses: List[float] = []
        fill_prices: List[float] = []
        for f in valid_fills:
            f_bucket_ts = (int(f["exec_ts_utc"]) // step_sec) * step_sec
            f_price = float(f["price"])
            if f_price <= 0.0:
                continue
            fill_prices.append(f_price)
            bar_hit = day_map.get(f_bucket_ts)
            if bar_hit is None:
                continue
            if bar_hit["low"] <= f_price <= bar_hit["high"]:
                dev = 0.0
            else:
                dev = min(abs(f_price - bar_hit["low"]), abs(f_price - bar_hit["high"]))
            tol = max(0.05, 0.03 * f_price)
            matched_excesses.append(max(0.0, dev - tol))

        if not matched_excesses:
            alignment_note = "Imported bars do not overlap execution intervals (e.g., RTH-only CSV vs extended-hours fills)."
        elif statistics.median(matched_excesses) > 0.0:
            bar_lo = min(b["low"] for b in day_bars)
            bar_hi = max(b["high"] for b in day_bars)
            f_lo = min(fill_prices) if fill_prices else 0.0
            f_hi = max(fill_prices) if fill_prices else 0.0

            split_chk = normalize_bars_for_post_trade_split(
                day_bars, valid_fills, bar_interval_min=bar_interval_min
            )
            if split_chk["applied"]:
                if not allow_split_adjusted:
                    split_msg = (
                        f"{safe_name}: Imported bars (${bar_lo:.2f}–${bar_hi:.2f}) appear post-split adjusted "
                        f"({split_chk['ratio_label']} vs your {sym_target} fills at ${f_lo:.2f}–${f_hi:.2f})."
                    )
                    raise SplitAdjustedCSVConfirmationRequired(
                        split_msg,
                        {
                            "factor": split_chk["factor"],
                            "ratio_label": split_chk["ratio_label"],
                            "direction": split_chk["direction"],
                            "label": split_chk["label"],
                            "ambiguous": bool(split_chk.get("ambiguous")),
                            "bar_interval_min": bar_interval_min,
                            "bar_range": f"${bar_lo:.2f}–${bar_hi:.2f}",
                            "fill_range": f"${f_lo:.2f}–${f_hi:.2f}",
                        },
                    )
            else:
                tz_hint = ""
                if used_naive_ts and all_parsed:
                    all_by_ts = {b["bar_ts_utc"]: b for b in all_parsed}
                    for shift_h in (-5, -4, -3, -2, -1, 1, 2, 3, 4, 5):
                        shift_sec = shift_h * 3600
                        sh_ex: List[float] = []
                        for f in valid_fills:
                            f_bucket_ts = (int(f["exec_ts_utc"]) // step_sec) * step_sec
                            f_price = float(f["price"])
                            b_sh = all_by_ts.get(f_bucket_ts - shift_sec)
                            if b_sh is None:
                                continue
                            dev_s = 0.0 if (b_sh["low"] <= f_price <= b_sh["high"]) else min(
                                abs(f_price - b_sh["low"]), abs(f_price - b_sh["high"])
                            )
                            sh_ex.append(max(0.0, dev_s - max(0.05, 0.03 * f_price)))
                        if sh_ex and statistics.median(sh_ex) <= 0.0:
                            disp_h = -shift_h
                            sign_s = "+" if disp_h > 0 else ""
                            tz_hint = f" Timestamps appear shifted by {sign_s}{disp_h}h (check CSV export timezone vs US Eastern)."
                            break

                raise ValueError(
                    f"{safe_name}: Imported bars (${bar_lo:.2f}–${bar_hi:.2f}) do not align with your {sym_target} fills "
                    f"(${f_lo:.2f}–${f_hi:.2f}) — verify ticker symbol, unadjusted prices, or CSV timezone.{tz_hint}"
                )

    has_volume = bool(vol_idx is not None and any(b["volume"] > 0.0 for b in day_bars))
    max_min_et = max(b["min_et"] for b in day_bars)
    is_complete = bool((max_min_et + bar_interval_min) >= (16 * 60) or target_date_et < now_et_date_str())

    return {
        "symbol": sym_target,
        "trade_date_et": target_date_et,
        "bars": day_bars,
        "bar_interval_min": bar_interval_min,
        "has_volume": has_volume,
        "is_complete": is_complete,
        "skipped_rows": skipped_bad_rows,
        "alignment_note": alignment_note,
    }


PNLBAR_MAGIC = b"PNLBAR01"
PNLBAR_MAX_BARS = 2000
PNLBAR_MAX_COMPRESSED_BYTES = 128 * 1024
PNLBAR_MAX_RAW_BYTES = 256 * 1024


def _sanitize_ohlcv_day_bars(
    bars: Sequence[Any],
    start_utc: int,
    end_utc_excl: int,
    bar_interval_min: int,
) -> Tuple[Dict[int, Tuple[float, float, float, float, float]], bool]:
    """Sanitizes raw OHLCV bar dicts/tuples for a single ET session `[start_utc, end_utc_excl)`.
    Enforces strict minute/interval grid alignment on `5m`/`15m` without floor-snapping.
    Returns `(valid_by_ts, misaligned)`."""
    step_sec = int(bar_interval_min) * 60
    valid_by_ts: Dict[int, Tuple[float, float, float, float, float]] = {}
    for raw_b in (bars or ()):
        if isinstance(raw_b, dict):
            raw_ts = raw_b.get("bar_ts_utc")
            if raw_ts is None:
                raw_ts = raw_b.get("ts")
            if raw_ts is None:
                continue
            try:
                raw_ts_i = int(raw_ts)
                o_f = float(raw_b.get("open") if "open" in raw_b else raw_b.get("o"))
                h_f = float(raw_b.get("high") if "high" in raw_b else raw_b.get("h"))
                l_f = float(raw_b.get("low") if "low" in raw_b else raw_b.get("l"))
                c_f = float(raw_b.get("close") if "close" in raw_b else raw_b.get("c"))
                v_raw = raw_b.get("volume") if "volume" in raw_b else raw_b.get("v", 0.0)
                v_f = float(v_raw if v_raw is not None else 0.0)
            except (TypeError, ValueError):
                continue
        elif isinstance(raw_b, (tuple, list)) and len(raw_b) >= 6:
            try:
                raw_ts_i = int(raw_b[0])
                o_f = float(raw_b[1])
                h_f = float(raw_b[2])
                l_f = float(raw_b[3])
                c_f = float(raw_b[4])
                v_f = float(raw_b[5] if raw_b[5] is not None else 0.0)
            except (TypeError, ValueError):
                continue
        else:
            continue
        ts_m = (raw_ts_i // 60) * 60
        if ts_m < start_utc or ts_m >= end_utc_excl:
            continue
        if bar_interval_min > 1:
            if (raw_ts_i % 60) != 0 or (ts_m % step_sec) != 0:
                return {}, True
        if not (math.isfinite(o_f) and math.isfinite(h_f) and math.isfinite(l_f) and math.isfinite(c_f)):
            continue
        if o_f <= 0.0 or h_f <= 0.0 or l_f <= 0.0 or c_f <= 0.0:
            continue
        if not math.isfinite(v_f) or v_f < 0.0:
            v_f = 0.0
        h_f = max(h_f, o_f, c_f, l_f)
        l_f = min(l_f, o_f, c_f, h_f)
        valid_by_ts[ts_m] = (o_f, h_f, l_f, c_f, v_f)
    return valid_by_ts, False


def encode_ohlcv_day_zblob(sorted_bars: Sequence[Any]) -> bytes:
    """Losslessly encodes a sorted single-session sequence of OHLCV bars into a zlib-compressed
    `PNLBAR01` binary blob (~8 B/bar). Uses exact 1e-4 signed int32 delta streams (`flags & 0x01`)
    when all OHLC values satisfy `0.0 < x <= 200_000.0` and `int(round(x * 10_000)) / 10_000.0 == x`,
    otherwise falls back to IEEE-754 float64 streams. Uses uint32 volume (`flags & 0x02`) when all
    volumes are exact integers in `[0, 2^32 - 1]`, else float64."""
    n = len(sorted_bars)
    if n < 1 or n > PNLBAR_MAX_BARS:
        raise ValueError(f"PNLBAR01 bar count out of range: {n} (expected 1..{PNLBAR_MAX_BARS}).")

    ts_list: List[int] = []
    o_list: List[float] = []
    h_list: List[float] = []
    l_list: List[float] = []
    c_list: List[float] = []
    v_list: List[float] = []

    use_int_prices = True
    use_uint_vol = True

    for item in sorted_bars:
        if isinstance(item, dict):
            raw_t = item.get("bar_ts_utc")
            if raw_t is None:
                raw_t = item.get("ts")
            ts_i = int(raw_t)
            o_f = float(item.get("open") if "open" in item else item.get("o"))
            h_f = float(item.get("high") if "high" in item else item.get("h"))
            l_f = float(item.get("low") if "low" in item else item.get("l"))
            c_f = float(item.get("close") if "close" in item else item.get("c"))
            v_raw = item.get("volume") if "volume" in item else item.get("v", 0.0)
            v_f = float(v_raw if v_raw is not None else 0.0)
        else:
            ts_i = int(item[0])
            o_f = float(item[1])
            h_f = float(item[2])
            l_f = float(item[3])
            c_f = float(item[4])
            v_f = float(item[5])

        if (ts_i % 60) != 0:
            raise ValueError("PNLBAR01 requires minute-aligned UTC timestamps.")
        if not (math.isfinite(o_f) and math.isfinite(h_f) and math.isfinite(l_f) and math.isfinite(c_f)):
            raise ValueError("PNLBAR01 requires finite OHLC values.")
        if o_f <= 0.0 or h_f <= 0.0 or l_f <= 0.0 or c_f <= 0.0:
            raise ValueError("PNLBAR01 requires strictly positive OHLC values.")
        if not (h_f >= o_f and h_f >= c_f and h_f >= l_f and l_f <= o_f and l_f <= c_f):
            raise ValueError("PNLBAR01 requires consistent high/low OHLC bounds.")
        if not math.isfinite(v_f) or v_f < 0.0:
            raise ValueError("PNLBAR01 requires finite non-negative volumes.")

        if use_int_prices:
            for x in (o_f, h_f, l_f, c_f):
                if not (0.0 < x <= 200_000.0) or (int(round(x * 10_000)) / 10_000.0) != x:
                    use_int_prices = False
                    break
        if use_uint_vol:
            if not (0.0 <= v_f <= 4_294_967_295.0) or float(int(v_f)) != v_f:
                use_uint_vol = False

        ts_list.append(ts_i)
        o_list.append(o_f)
        h_list.append(h_f)
        l_list.append(l_f)
        c_list.append(c_f)
        v_list.append(v_f)

    deltas: List[int] = []
    for i in range(1, n):
        diff_s = ts_list[i] - ts_list[i - 1]
        if diff_s <= 0 or (diff_s % 60) != 0:
            raise ValueError("PNLBAR01 requires strictly increasing minute-aligned timestamps.")
        d_min = diff_s // 60
        if d_min > 65535:
            raise ValueError("PNLBAR01 timestamp minute delta exceeds uint16 range.")
        deltas.append(d_min)

    flags = (0x01 if use_int_prices else 0) | (0x02 if use_uint_vol else 0)
    parts: List[bytes] = [
        PNLBAR_MAGIC,
        struct.pack("<HB", n, flags),
        struct.pack("<q", ts_list[0]),
    ]
    if deltas:
        parts.append(struct.pack(f"<{len(deltas)}H", *deltas))

    if use_int_prices:
        for stream in (o_list, h_list, l_list, c_list):
            iv_deltas: List[int] = []
            prev_iv = 0
            for idx_s, x in enumerate(stream):
                cur_iv = int(round(x * 10_000))
                if idx_s == 0:
                    iv_deltas.append(cur_iv)
                else:
                    iv_deltas.append(cur_iv - prev_iv)
                prev_iv = cur_iv
            parts.append(struct.pack(f"<{n}i", *iv_deltas))
    else:
        for stream in (o_list, h_list, l_list, c_list):
            parts.append(struct.pack(f"<{n}d", *stream))

    if use_uint_vol:
        parts.append(struct.pack(f"<{n}I", *(int(v) for v in v_list)))
    else:
        parts.append(struct.pack(f"<{n}d", *v_list))

    zblob = zlib.compress(b"".join(parts), level=6)
    if len(zblob) > PNLBAR_MAX_COMPRESSED_BYTES:
        raise ValueError("Encoded PNLBAR01 blob exceeds maximum compressed size limit.")
    return zblob


def decode_ohlcv_day_zblob(
    blob: Any,
    *,
    start_utc: int,
    end_utc_excl: int,
    expected_count: int,
) -> Optional[List[Tuple[int, float, float, float, float, float]]]:
    """Safely inflates and validates a `PNLBAR01` blob. Returns a list of `(ts, o, h, l, c, v)`
    tuples on exact validation, or `None` on any corruption, truncation, trailing bytes, zip-bomb,
    count mismatch, or out-of-session timestamp (graceful cache-miss fallback)."""
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        return None
    raw_b = bytes(blob)
    if not raw_b or len(raw_b) > PNLBAR_MAX_COMPRESSED_BYTES:
        return None
    if type(expected_count) is not int or expected_count < 1 or expected_count > PNLBAR_MAX_BARS:
        return None

    try:
        decomp = zlib.decompressobj()
        plain = decomp.decompress(raw_b, PNLBAR_MAX_RAW_BYTES)
        if not decomp.eof or decomp.unused_data or decomp.unconsumed_tail:
            return None
        tail = decomp.flush()
    except zlib.error:
        return None
    if tail or decomp.unused_data or decomp.unconsumed_tail:
        return None

    if len(plain) < 19 or plain[:8] != PNLBAR_MAGIC:
        return None
    n, flags = struct.unpack_from("<HB", plain, 8)
    if n != expected_count or n < 1 or n > PNLBAR_MAX_BARS or (flags & ~0x03) != 0:
        return None

    use_int_prices = bool(flags & 0x01)
    use_uint_vol = bool(flags & 0x02)
    ts_len = 8 + 2 * (n - 1)
    price_len = (16 * n) if use_int_prices else (32 * n)
    vol_len = (4 * n) if use_uint_vol else (8 * n)
    if len(plain) != 11 + ts_len + price_len + vol_len:
        return None

    offset = 11
    ts0 = struct.unpack_from("<q", plain, offset)[0]
    offset += 8
    if (ts0 % 60) != 0 or ts0 < start_utc or ts0 >= end_utc_excl:
        return None

    ts_list: List[int] = [ts0]
    if n > 1:
        deltas = struct.unpack_from(f"<{n - 1}H", plain, offset)
        offset += 2 * (n - 1)
        cur_ts = ts0
        for d_min in deltas:
            if d_min < 1:
                return None
            cur_ts += d_min * 60
            if cur_ts >= end_utc_excl:
                return None
            ts_list.append(cur_ts)

    price_streams: List[List[float]] = []
    if use_int_prices:
        step_bytes = 4 * n
        for _ in range(4):
            raw_ivs = struct.unpack_from(f"<{n}i", plain, offset)
            offset += step_bytes
            acc = 0
            vals: List[float] = []
            for d_iv in raw_ivs:
                acc += d_iv
                if acc <= 0:
                    return None
                vals.append(acc / 10_000.0)
            price_streams.append(vals)
    else:
        step_bytes = 8 * n
        for _ in range(4):
            raw_fs = struct.unpack_from(f"<{n}d", plain, offset)
            offset += step_bytes
            vals = []
            for fv in raw_fs:
                if not math.isfinite(fv) or fv <= 0.0:
                    return None
                vals.append(fv)
            price_streams.append(vals)

    o_list, h_list, l_list, c_list = price_streams
    if use_uint_vol:
        v_raw = struct.unpack_from(f"<{n}I", plain, offset)
        v_list = [float(x) for x in v_raw]
    else:
        v_raw_f = struct.unpack_from(f"<{n}d", plain, offset)
        v_list = []
        for vf in v_raw_f:
            if not math.isfinite(vf) or vf < 0.0:
                return None
            v_list.append(vf)

    out: List[Tuple[int, float, float, float, float, float]] = []
    for i in range(n):
        o_v = o_list[i]
        h_v = h_list[i]
        l_v = l_list[i]
        c_v = c_list[i]
        if not (h_v >= o_v and h_v >= c_v and h_v >= l_v and l_v <= o_v and l_v <= c_v):
            return None
        out.append((ts_list[i], o_v, h_v, l_v, c_v, v_list[i]))
    return out


# ==============================================================================
# JournalDB — SQLite WAL Store, Cross-Source Dedup, FIFO Engine & Analytics
# ==============================================================================

class JournalDB:
    def __init__(self, db_path: Optional[str] = None):
        if db_path == ":memory:":
            self.db_path = ":memory:"
        else:
            target = os.path.abspath(db_path or resolve_default_db_path())
            assert_never_enforcer_path_base(target)
            # Fail-closed backstop (B5): never auto-migrate inside constructor, and never silently
            # create an empty ~/.pnl_journal/pnl_journal.db beside an un-migrated legacy ~/ DB.
            dyn_default = resolve_default_db_path()
            if (
                _paths_point_to_same_target_hardened(target, dyn_default)
                and (not os.path.lexists(target) or _is_true_zero_byte_placeholder_db(target))
            ):
                leg_db = resolve_v22_legacy_db_path()
                if leg_db and os.path.isfile(leg_db):
                    raise RuntimeError(
                        f"Un-migrated legacy database (~/{os.path.basename(leg_db)}) detected while "
                        f"{format_home_relative_display_path(target)} does not exist. "
                        "Launch via journal_server.py (or run prepare_legacy_migration()) before opening JournalDB."
                    )
            self.db_path = target
        self._write_lock = threading.RLock()
        self._wb_dedup_backup_taken_in_session: bool = False
        self.last_webull_dedup_heal: Dict[str, Any] = {
            "healed_duplicates": 0,
            "tier0_placed_matches": 0,
            "tier0b_placed_fallback_matches": 0,
            "tier1_exec_time_matches": 0,
            "tier1a_exec_time_matches": 0,
            "tier1b_exec_time_matches": 0,
            "tier1c_subpenny_60s_matches": 0,
            "tier1d_amended_60s_matches": 0,
            "tier2_same_day_matches": 0,
            "subpenny_price_matches": 0,
            "rebuilt": False,
            "backup_path": None,
        }
        self.init_schema()

    def _connect(self) -> sqlite3.Connection:
        if self.db_path != ":memory:":
            assert_never_enforcer_path_base(self.db_path)
            parent = os.path.dirname(self.db_path)
            if parent and not os.path.isdir(parent):
                ensure_private_dir(parent)
        conn = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        return conn

    @staticmethod
    def _verify_sqlite_file_quick_check(file_path: str) -> bool:
        if not os.path.isfile(file_path):
            return False
        verify_conn: Optional[sqlite3.Connection] = None
        try:
            verify_conn = _open_sqlite_readonly(file_path)
            qc = verify_conn.execute("PRAGMA quick_check;").fetchone()
            if not qc or str(qc[0]).strip().lower() != "ok":
                return False
            verify_conn.execute("SELECT COUNT(*) FROM sqlite_master;").fetchone()
            return True
        except Exception:
            return False
        finally:
            if verify_conn is not None:
                try:
                    verify_conn.close()
                except Exception:
                    pass

    def _sweep_backup_tmp_files(self, bak_path: str) -> None:
        parent = os.path.dirname(os.path.abspath(bak_path))
        prefix = os.path.basename(bak_path) + ".tmp."
        if not parent or not os.path.isdir(parent):
            return
        try:
            for entry in os.listdir(parent):
                if entry.startswith(prefix):
                    try:
                        os.remove(os.path.join(parent, entry))
                    except OSError:
                        pass
        except OSError:
            pass

    def _create_verified_backup(self, conn: Optional[sqlite3.Connection], suffix: str) -> Optional[str]:
        """Creates a crash-atomic, single-file (`journal_mode = DELETE`) SQLite backup at
        `<db_parent>/backups/<db_basename>.<suffix>` (`~/.pnl_journal/backups/` for default DB),
        never overwriting a healthy existing backup and verifying read-only `PRAGMA quick_check`
        before atomic publish. Safe to call while `conn` holds an uncommitted `BEGIN IMMEDIATE`
        write lock (uses a second WAL reader connection)."""
        if not self.db_path or self.db_path == ":memory:" or not os.path.isfile(self.db_path):
            return None
        db_abs = os.path.abspath(self.db_path)
        bak_dir = os.path.join(os.path.dirname(db_abs), JOURNAL_BACKUPS_DIR_NAME)
        assert_never_enforcer_path_base(bak_dir)
        ensure_private_dir(bak_dir)
        bak_path = os.path.join(bak_dir, f"{os.path.basename(db_abs)}.{suffix}")
        assert_never_enforcer_path_base(bak_path)
        self._sweep_backup_tmp_files(bak_path)

        if os.path.exists(bak_path):
            if self._verify_sqlite_file_quick_check(bak_path):
                return bak_path
            corrupt_path = f"{bak_path}.corrupt.{int(time.time())}.{secrets.token_hex(3)}"
            try:
                os.replace(bak_path, corrupt_path)
            except OSError:
                try:
                    os.remove(bak_path)
                except OSError as rm_exc:
                    raise RuntimeError(
                        f"Existing backup {os.path.basename(bak_path)} failed quick_check and could not be quarantined: {rm_exc}"
                    ) from rm_exc
            if os.path.exists(bak_path):
                raise RuntimeError(
                    f"Existing backup {os.path.basename(bak_path)} failed quick_check and remains locked on disk."
                )

        tmp_bak = f"{bak_path}.tmp.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}"
        src_conn: Optional[sqlite3.Connection] = None
        own_src = False
        try:
            if conn is None or conn.in_transaction:
                src_conn = sqlite3.connect(self.db_path, timeout=10.0)
                src_conn.execute("PRAGMA busy_timeout = 5000;")
                own_src = True
            else:
                src_conn = conn

            bak_conn = sqlite3.connect(tmp_bak, timeout=10.0)
            try:
                src_conn.backup(bak_conn)
                bak_conn.execute("PRAGMA journal_mode = DELETE;")
            finally:
                bak_conn.close()

            if own_src and src_conn is not None:
                src_conn.close()
                src_conn = None

            if not self._verify_sqlite_file_quick_check(tmp_bak):
                raise RuntimeError(f"Backup quick_check failed on {tmp_bak}")

            if not os.path.exists(bak_path):
                os.replace(tmp_bak, bak_path)
            return bak_path
        finally:
            if own_src and src_conn is not None:
                try:
                    src_conn.close()
                except Exception:
                    pass
            for p_clean in (tmp_bak, f"{tmp_bak}-wal", f"{tmp_bak}-shm", f"{tmp_bak}-journal"):
                if os.path.exists(p_clean):
                    try:
                        os.remove(p_clean)
                    except OSError:
                        pass

    _CORE_SCHEMA_DDL: Tuple[str, ...] = (
        """
        CREATE TABLE IF NOT EXISTS executions (
            exec_id TEXT PRIMARY KEY,
            account TEXT NOT NULL,
            exec_time_utc TEXT NOT NULL,
            exec_time_et TEXT NOT NULL,
            trade_date_et TEXT NOT NULL,
            source_seq INTEGER NOT NULL DEFAULT 0,
            symbol TEXT NOT NULL,
            underlying TEXT NOT NULL,
            asset_type TEXT NOT NULL CHECK(asset_type IN ('EQUITY', 'OPTION')),
            multiplier TEXT NOT NULL CHECK(multiplier IN ('1', '100')),
            side TEXT NOT NULL CHECK(side IN ('BUY', 'SELL')),
            pos_effect TEXT,
            qty TEXT NOT NULL,
            price TEXT NOT NULL,
            commission TEXT,
            fees TEXT,
            fees_status TEXT NOT NULL DEFAULT 'final' CHECK(fees_status IN ('final', 'provisional')),
            source TEXT NOT NULL,
            raw_ref TEXT
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_exec_fifo ON executions(account, symbol, asset_type, exec_time_utc, source_seq, exec_id)",
        "CREATE INDEX IF NOT EXISTS idx_exec_date ON executions(trade_date_et)",
        "CREATE INDEX IF NOT EXISTS idx_exec_acct_date ON executions(account, trade_date_et)",
        "CREATE INDEX IF NOT EXISTS idx_exec_acct_time ON executions(account, exec_time_utc)",
        """
        CREATE TABLE IF NOT EXISTS exec_aliases (
            source TEXT NOT NULL,
            source_key TEXT NOT NULL,
            exec_id TEXT NOT NULL REFERENCES executions(exec_id) ON DELETE CASCADE,
            created_at_utc TEXT NOT NULL,
            PRIMARY KEY (source, source_key)
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_exec_aliases_exec_id ON exec_aliases(exec_id)",
        """
        CREATE TABLE IF NOT EXISTS quarantined_fills (
            quarantine_id TEXT PRIMARY KEY,
            account TEXT NOT NULL,
            exec_time_et TEXT NOT NULL,
            trade_date_et TEXT NOT NULL,
            symbol TEXT NOT NULL,
            asset_type TEXT NOT NULL,
            side TEXT NOT NULL,
            pos_effect TEXT,
            qty TEXT NOT NULL,
            price TEXT NOT NULL,
            reason TEXT NOT NULL,
            source TEXT NOT NULL,
            raw_ref TEXT
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS trades (
            trade_id TEXT PRIMARY KEY,
            account TEXT NOT NULL,
            symbol TEXT NOT NULL,
            underlying TEXT NOT NULL,
            asset_type TEXT NOT NULL,
            multiplier REAL NOT NULL DEFAULT 1.0,
            status TEXT NOT NULL DEFAULT 'CLOSED' CHECK(status IN ('CLOSED', 'OPEN')),
            side TEXT NOT NULL CHECK(side IN ('Long', 'Short')),
            entry_time_utc TEXT NOT NULL,
            exit_time_utc TEXT,
            entry_time_et TEXT NOT NULL,
            exit_time_et TEXT,
            entry_date_et TEXT NOT NULL,
            trade_date_et TEXT,
            hold_seconds INTEGER,
            total_shares REAL NOT NULL,
            open_shares REAL NOT NULL DEFAULT 0.0,
            avg_entry REAL NOT NULL,
            avg_exit REAL,
            gross_pnl REAL NOT NULL,
            commissions REAL NOT NULL,
            fees REAL NOT NULL,
            net_pnl REAL NOT NULL,
            fees_status TEXT NOT NULL DEFAULT 'final',
            is_scratch INTEGER NOT NULL DEFAULT 0,
            mae REAL,
            mfe REAL,
            entry_bucket_et TEXT NOT NULL,
            tags_json TEXT NOT NULL DEFAULT '[]',
            notes TEXT NOT NULL DEFAULT ''
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_trades_date ON trades(trade_date_et, status)",
        "CREATE INDEX IF NOT EXISTS idx_trades_symbol ON trades(symbol, underlying)",
        """
        CREATE TABLE IF NOT EXISTS trade_annotations (
            trade_id TEXT PRIMARY KEY,
            account TEXT,
            symbol TEXT,
            side TEXT,
            entry_time_et TEXT,
            mae REAL,
            mfe REAL,
            tags_json TEXT NOT NULL DEFAULT '[]',
            notes TEXT NOT NULL DEFAULT '',
            updated_at_utc TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS tos_day_snapshots (
            account TEXT NOT NULL,
            trade_date_et TEXT NOT NULL,
            total_qty TEXT NOT NULL,
            fill_count INTEGER NOT NULL,
            final_count INTEGER NOT NULL,
            PRIMARY KEY (account, trade_date_et)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS trade_executions (
            trade_id TEXT NOT NULL,
            exec_id TEXT NOT NULL,
            leg_role TEXT NOT NULL CHECK(leg_role IN ('ENTRY', 'EXIT')),
            matched_qty REAL NOT NULL,
            price REAL NOT NULL,
            exec_time_et TEXT NOT NULL,
            side TEXT NOT NULL,
            pos_effect TEXT,
            allocated_commission REAL NOT NULL,
            allocated_fees REAL NOT NULL,
            fees_status TEXT NOT NULL,
            PRIMARY KEY (trade_id, exec_id, leg_role)
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_trade_exec_tid ON trade_executions(trade_id)",
        """
        CREATE TABLE IF NOT EXISTS lot_matches (
            match_id INTEGER PRIMARY KEY AUTOINCREMENT,
            trade_id TEXT NOT NULL,
            account TEXT NOT NULL,
            symbol TEXT NOT NULL,
            underlying TEXT NOT NULL,
            asset_type TEXT NOT NULL,
            side TEXT NOT NULL,
            open_exec_id TEXT NOT NULL,
            close_exec_id TEXT NOT NULL,
            matched_qty REAL NOT NULL,
            entry_price REAL NOT NULL,
            exit_price REAL NOT NULL,
            entry_time_et TEXT NOT NULL,
            close_time_et TEXT NOT NULL,
            entry_date_et TEXT NOT NULL,
            close_date_et TEXT NOT NULL,
            gross_pnl REAL NOT NULL,
            commissions REAL NOT NULL,
            fees REAL NOT NULL,
            net_pnl REAL NOT NULL,
            fees_status TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_lot_matches_close_date ON lot_matches(close_date_et, close_time_et)",
        "CREATE INDEX IF NOT EXISTS idx_lot_matches_trade_id ON lot_matches(trade_id)",
        """
        CREATE TABLE IF NOT EXISTS daily_notes (
            trade_date_et TEXT PRIMARY KEY,
            notes TEXT NOT NULL DEFAULT '',
            tags_json TEXT NOT NULL DEFAULT '[]',
            mood_discipline TEXT NOT NULL DEFAULT '',
            updated_at_utc TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS import_files (
            file_sha256 TEXT PRIMARY KEY,
            file_name TEXT NOT NULL,
            imported_at_utc TEXT NOT NULL,
            fills_count INTEGER NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS import_log (
            import_id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp_utc TEXT NOT NULL,
            source TEXT NOT NULL,
            target_ref TEXT NOT NULL,
            files_scanned INTEGER NOT NULL DEFAULT 0,
            new_fills INTEGER NOT NULL DEFAULT 0,
            skipped_fills INTEGER NOT NULL DEFAULT 0,
            upgraded_fills INTEGER NOT NULL DEFAULT 0,
            warnings_count INTEGER NOT NULL DEFAULT 0,
            trades_built INTEGER NOT NULL DEFAULT 0,
            summary_json TEXT NOT NULL DEFAULT '{}'
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS ai_reviews (
            review_id INTEGER PRIMARY KEY AUTOINCREMENT,
            scope_type TEXT NOT NULL,
            scope_key TEXT NOT NULL,
            scope_label TEXT NOT NULL DEFAULT '',
            date_from TEXT NOT NULL DEFAULT '',
            date_to TEXT NOT NULL DEFAULT '',
            account_filter TEXT NOT NULL DEFAULT 'ALL',
            symbol_filter TEXT NOT NULL DEFAULT '',
            pnl_mode TEXT NOT NULL DEFAULT 'net',
            scratch_threshold REAL NOT NULL DEFAULT 0.0,
            source TEXT NOT NULL DEFAULT 'handoff',
            provider TEXT NOT NULL DEFAULT 'manual',
            model TEXT NOT NULL DEFAULT '',
            mask_dollars INTEGER NOT NULL DEFAULT 0,
            prompt_version INTEGER NOT NULL DEFAULT 1,
            prompt_hash TEXT NOT NULL DEFAULT '',
            review_md TEXT NOT NULL,
            meta_json TEXT NOT NULL DEFAULT '{}',
            created_at_utc TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_ai_reviews_scope ON ai_reviews(scope_type, scope_key, created_at_utc DESC, review_id DESC)",
        "CREATE INDEX IF NOT EXISTS idx_ai_reviews_recent ON ai_reviews(scope_type, created_at_utc DESC, review_id DESC)",
        """
        CREATE TABLE IF NOT EXISTS trade_overrides (
            trade_id TEXT PRIMARY KEY,
            account TEXT NOT NULL,
            symbol TEXT NOT NULL,
            underlying TEXT NOT NULL DEFAULT '',
            side TEXT NOT NULL,
            entry_time_et TEXT NOT NULL,
            entry_qty TEXT NOT NULL DEFAULT '',
            track_state TEXT NOT NULL DEFAULT 'default',
            custom_commissions TEXT,
            custom_fees TEXT,
            updated_at_utc TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_trade_overrides_acct_sym ON trade_overrides(account, symbol, side)",
        """
        CREATE TABLE IF NOT EXISTS ignored_tickers (
            account_scope TEXT NOT NULL DEFAULT 'ALL',
            symbol TEXT NOT NULL,
            created_at_utc TEXT NOT NULL,
            PRIMARY KEY (account_scope, symbol)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS journal_meta (
            meta_key TEXT PRIMARY KEY,
            meta_value TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS ohlcv_bars (
            symbol TEXT NOT NULL,
            bar_ts_utc INTEGER NOT NULL,
            open REAL NOT NULL,
            high REAL NOT NULL,
            low REAL NOT NULL,
            close REAL NOT NULL,
            volume REAL NOT NULL DEFAULT 0.0,
            source TEXT NOT NULL,
            PRIMARY KEY (symbol, bar_ts_utc)
        ) WITHOUT ROWID
        """,
        """
        CREATE TABLE IF NOT EXISTS ohlcv_days (
            symbol TEXT NOT NULL,
            trade_date_et TEXT NOT NULL,
            source TEXT NOT NULL,
            bar_count INTEGER NOT NULL,
            has_volume INTEGER NOT NULL DEFAULT 1,
            fetched_at_utc TEXT NOT NULL,
            is_complete INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (symbol, trade_date_et)
        ) WITHOUT ROWID
        """,
    )

    def init_schema(self) -> None:
        """Initializes SQLite tables/indexes under a continuous `BEGIN IMMEDIATE` write lock
        (no `executescript` implicit commit) and automatically takes a verified one-time
        pre-migration backup (`<db>.pre-v<N>.bak` for any `SCHEMA_VERSION >= 3` bump,
        `<db>.pre_v2.bak` for legacy v1->v2 self-heal, `<db>.pre-v2_4.bak` before adding
        additive v2.4 exclusion columns, or `<db>.pre-v2_7.bak` before adding additive
        `daily_notes.tile_label`) BEFORE executing any migration DDL."""
        needs_v2_heal = False
        target_version = int(SCHEMA_VERSION)
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                ver_row = conn.execute("PRAGMA user_version;").fetchone()
                cur_version = int(ver_row[0] if ver_row else 0)
                if cur_version > target_version:
                    conn.execute("ROLLBACK;")
                    raise RuntimeError(
                        f"Database schema version ({cur_version}) is newer than supported SCHEMA_VERSION ({target_version})."
                    )
                has_exec_table = (
                    conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'executions'"
                    ).fetchone()
                    is not None
                )
                has_trades_table = (
                    conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'trades'"
                    ).fetchone()
                    is not None
                )
                existing_trade_cols = (
                    {str(r["name"]) for r in conn.execute("PRAGMA table_info(trades)").fetchall()}
                    if has_trades_table
                    else set()
                )
                has_daily_notes_table = (
                    conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'daily_notes'"
                    ).fetchone()
                    is not None
                )
                existing_daily_note_cols = (
                    {str(r["name"]) for r in conn.execute("PRAGMA table_info(daily_notes)").fetchall()}
                    if has_daily_notes_table
                    else set()
                )
                has_ohlcv_days_table = (
                    conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ohlcv_days'"
                    ).fetchone()
                    is not None
                )
                existing_ohlcv_days_cols = (
                    {str(r["name"]) for r in conn.execute("PRAGMA table_info(ohlcv_days)").fetchall()}
                    if has_ohlcv_days_table
                    else set()
                )

                # Universal pre-migration SQLite backup gate (runs inside BEGIN IMMEDIATE BEFORE any DDL)
                if has_exec_table and cur_version < target_version:
                    if cur_version < 2 and target_version == 2:
                        self._create_verified_backup(conn, "pre_v2.bak")
                    else:
                        self._create_verified_backup(conn, f"pre-v{target_version}.bak")
                elif has_exec_table and has_trades_table and "is_excluded" not in existing_trade_cols:
                    # One-time verified backup before adding additive v2-compatible exclusion columns
                    self._create_verified_backup(conn, "pre-v2_4.bak")
                elif has_exec_table and "tile_label" not in existing_daily_note_cols:
                    # One-time verified backup before adding additive v2-compatible daily_notes.tile_label
                    self._create_verified_backup(conn, "pre-v2_7.bak")
                elif has_exec_table and has_ohlcv_days_table and "bars_zblob" not in existing_ohlcv_days_cols:
                    # One-time verified backup before adding additive v2-compatible ohlcv_days lookback/zblob columns
                    self._create_verified_backup(conn, "pre-v2_9.bak")

                for ddl_stmt in self._CORE_SCHEMA_DDL:
                    conn.execute(ddl_stmt)

                # Add `is_excluded` / `exclude_reason` strictly via ALTER TABLE so fresh and upgraded DBs
                # share identical trailing column order (preserving v2.3.0 `.prev` explicit 30-col INSERT compatibility)
                trade_cols_now = {str(r["name"]) for r in conn.execute("PRAGMA table_info(trades)").fetchall()}
                if "is_excluded" not in trade_cols_now:
                    conn.execute("ALTER TABLE trades ADD COLUMN is_excluded INTEGER NOT NULL DEFAULT 0")
                if "exclude_reason" not in trade_cols_now:
                    conn.execute("ALTER TABLE trades ADD COLUMN exclude_reason TEXT NOT NULL DEFAULT ''")
                if "is_flip_origin" not in trade_cols_now:
                    conn.execute("ALTER TABLE trades ADD COLUMN is_flip_origin INTEGER NOT NULL DEFAULT 0")

                lot_cols_now = {str(r["name"]) for r in conn.execute("PRAGMA table_info(lot_matches)").fetchall()}
                if "is_excluded" not in lot_cols_now:
                    conn.execute("ALTER TABLE lot_matches ADD COLUMN is_excluded INTEGER NOT NULL DEFAULT 0")

                # Add `daily_notes.tile_label` strictly via ALTER TABLE so fresh and upgraded DBs share
                # identical trailing column order (preserving v2.6.8 `.prev` explicit 5-col INSERT compatibility)
                daily_note_cols_now = {
                    str(r["name"]) for r in conn.execute("PRAGMA table_info(daily_notes)").fetchall()
                }
                if "tile_label" not in daily_note_cols_now:
                    conn.execute("ALTER TABLE daily_notes ADD COLUMN tile_label TEXT NOT NULL DEFAULT ''")

                # Add `lookback_attempted` before `bars_zblob` strictly via ALTER TABLE in WITHOUT ROWID
                # overflow-safe trailing order (preserving v2.8.0 `.prev` 7-column INSERT compatibility)
                ohlcv_days_cols_now = {
                    str(r["name"]) for r in conn.execute("PRAGMA table_info(ohlcv_days)").fetchall()
                }
                if "lookback_attempted" not in ohlcv_days_cols_now:
                    conn.execute("ALTER TABLE ohlcv_days ADD COLUMN lookback_attempted INTEGER NOT NULL DEFAULT 0")
                if "bars_zblob" not in ohlcv_days_cols_now:
                    conn.execute("ALTER TABLE ohlcv_days ADD COLUMN bars_zblob BLOB DEFAULT NULL")

                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_trades_excl_date ON trades(is_excluded, trade_date_et, status)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_lot_matches_excl_close_date ON lot_matches(is_excluded, close_date_et, close_time_et)"
                )

                if not has_exec_table:
                    conn.execute(f"PRAGMA user_version = {target_version};")
                elif cur_version < 2:
                    needs_v2_heal = True
                elif cur_version < target_version:
                    conn.execute(f"PRAGMA user_version = {target_version};")

                conn.execute("COMMIT;")
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()

            if needs_v2_heal:
                self._migrate_v1_to_v2()

            self._heal_duplicate_schwab_tx_on_startup()
            self._heal_duplicate_webull_cross_source_on_startup()
            self._heal_overrides_on_startup()

    def _migrate_v1_to_v2(self) -> Dict[str, Any]:
        """Idempotent, self-verifying v1 -> v2 live DB heal:
          1. Creates & verifies `<db_path>.pre_v2.bak` (never overwriting an existing `.pre_v2.bak`).
          2. Purges `$0.00` `schwab_orders` canceled-order rows.
          3. Purges duplicate Schwab API rows on mixed `tos_csv` days where per-(symbol, side)
             `tos_csv` quantity already covers >= 100% of the API quantity.
          4. Flips negative single-leg `tos_csv` equity sell prices (and positional `tos1|...` aliases) to positive.
          5. Refreshes `tos_day_snapshots`, runs `rebuild_trades()`, and stamps `PRAGMA user_version = 2` last."""
        with self._write_lock:
            conn = self._connect()
            did_mutate = False
            deleted_zero_orders = 0
            deleted_dup_api = 0
            fixed_neg_tos = 0
            try:
                self._create_verified_backup(conn, "pre_v2.bak")

                conn.execute("BEGIN IMMEDIATE;")

                # 1. Remove bogus $0.00 canceled-order legs from `schwab_orders`
                cur_z = conn.execute(
                    "DELETE FROM executions WHERE source = 'schwab_orders' AND CAST(price AS REAL) <= 0.0"
                )
                deleted_zero_orders = int(cur_z.rowcount or 0)
                if deleted_zero_orders > 0:
                    did_mutate = True

                # 2. Self-verifying cleanup of mixed `tos_csv` + Schwab API days (O(N) set intersection)
                mixed_days = conn.execute(
                    """
                    SELECT account, trade_date_et
                      FROM executions
                     WHERE source IN ('schwab_tx', 'schwab_orders')
                     GROUP BY account, trade_date_et
                    INTERSECT
                    SELECT e2.account, e2.trade_date_et
                      FROM executions e2
                      JOIN exec_aliases a2 ON a2.exec_id = e2.exec_id AND a2.source = 'tos_csv'
                     GROUP BY e2.account, e2.trade_date_et
                    """
                ).fetchall()

                for md in mixed_days:
                    acct_m, d_m = md["account"], md["trade_date_et"]
                    day_execs = conn.execute(
                        """
                        SELECT e.exec_id, e.symbol, e.side, e.qty, e.source,
                               EXISTS(SELECT 1 FROM exec_aliases a WHERE a.exec_id = e.exec_id AND a.source = 'tos_csv') AS has_tos,
                               EXISTS(SELECT 1 FROM exec_aliases a WHERE a.exec_id = e.exec_id AND a.source IN ('schwab_tx', 'schwab_orders')) AS has_api
                          FROM executions e
                         WHERE e.account = ? AND e.trade_date_et = ?
                        """,
                        (acct_m, d_m),
                    ).fetchall()
                    tos_qty_by_ss: Dict[Tuple[str, str], Decimal] = collections.defaultdict( lambda: DEC_ZERO )
                    api_qty_by_ss: Dict[Tuple[str, str], Decimal] = collections.defaultdict( lambda: DEC_ZERO )
                    api_only_ids_by_ss: Dict[Tuple[str, str], List[str]] = collections.defaultdict(list)
                    for dr in day_execs:
                        ss = (dr["symbol"], dr["side"])
                        q_d = to_decimal(dr["qty"], DEC_ZERO) or DEC_ZERO
                        if dr["has_tos"]:
                            tos_qty_by_ss[ss] += q_d
                        if dr["has_api"]:
                            api_qty_by_ss[ss] += q_d
                        if dr["has_api"] and not dr["has_tos"]:
                            api_only_ids_by_ss[ss].append(dr["exec_id"])

                    for ss, api_only_ids in api_only_ids_by_ss.items():
                        t_q = tos_qty_by_ss.get(ss, DEC_ZERO)
                        a_q = api_qty_by_ss.get(ss, DEC_ZERO)
                        if t_q > DEC_ZERO and t_q >= a_q:
                            for eid_del in api_only_ids:
                                conn.execute("DELETE FROM executions WHERE exec_id = ?", (eid_del,))
                                deleted_dup_api += 1
                                did_mutate = True

                # 3. Normalize negative single-leg `tos_csv` equity sell prices and positional `tos1|...` aliases
                neg_rows = conn.execute(
                    """
                    SELECT exec_id, price
                      FROM executions
                     WHERE source = 'tos_csv' AND asset_type = 'EQUITY' AND CAST(price AS REAL) < 0.0
                    """
                ).fetchall()
                for nr in neg_rows:
                    eid_n = nr["exec_id"]
                    pos_p = dec_str(abs(to_decimal(nr["price"], DEC_ZERO) or DEC_ZERO), PRICE_QUANT) or "0"
                    if Decimal(pos_p) <= DEC_ZERO:
                        continue
                    conn.execute("UPDATE executions SET price = ? WHERE exec_id = ?", (pos_p, eid_n))
                    aliases_n = conn.execute(
                        "SELECT source_key FROM exec_aliases WHERE exec_id = ? AND source = 'tos_csv'",
                        (eid_n,),
                    ).fetchall()
                    for al in aliases_n:
                        old_sk = str(al["source_key"])
                        parts = old_sk.split("|")
                        # tos1|acct|exec_time_et|symbol|asset_type|side|qty|price|occ_idx
                        if len(parts) == 9 and parts[0] == "tos1":
                            parts[7] = pos_p
                            new_sk = "|".join(parts)
                            if new_sk != old_sk:
                                conn.execute(
                                    "UPDATE OR IGNORE exec_aliases SET source_key = ? WHERE source = 'tos_csv' AND source_key = ?",
                                    (new_sk, old_sk),
                                )
                    fixed_neg_tos += 1
                    did_mutate = True

                # 4. Sync `tos_day_snapshots` with live `tos_csv`-aliased rows if mutated
                if did_mutate:
                    conn.execute("DELETE FROM tos_day_snapshots;")
                    snap_rows = conn.execute(
                        """
                        SELECT e.account, e.trade_date_et, e.qty, e.fees_status
                          FROM executions e
                          JOIN exec_aliases a ON a.exec_id = e.exec_id AND a.source = 'tos_csv'
                        """
                    ).fetchall()
                    by_ad: Dict[Tuple[str, str], List[sqlite3.Row]] = collections.defaultdict(list)
                    for sr in snap_rows:
                        by_ad[(sr["account"], sr["trade_date_et"])].append(sr)
                    for (acct_s, d_s), s_list in by_ad.items():
                        tq_s = sum((Decimal(x["qty"]) for x in s_list), DEC_ZERO)
                        fc_s = len(s_list)
                        finc_s = sum(1 for x in s_list if x["fees_status"] == "final")
                        conn.execute(
                            """
                            INSERT INTO tos_day_snapshots (account, trade_date_et, total_qty, fill_count, final_count)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (acct_s, d_s, dec_str(tq_s, QTY_QUANT) or "0", fc_s, finc_s),
                        )

                conn.execute("COMMIT;")
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()

            if did_mutate:
                self.rebuild_trades()

            conn_stamp = self._connect()
            try:
                conn_stamp.execute(f"PRAGMA user_version = {SCHEMA_VERSION};")
            finally:
                conn_stamp.close()

            return {
                "deleted_zero_orders": deleted_zero_orders,
                "deleted_dup_api": deleted_dup_api,
                "fixed_neg_tos": fixed_neg_tos,
            }

    @staticmethod
    def _find_duplicate_schwab_tx_plan(conn: sqlite3.Connection) -> Dict[str, Any]:
        """Pure SQLite read scan detecting shifted-index `sc_tx1`/`sc_tx2` Schwab transaction
        duplicates across N-way chains (`idx 4 -> 2 -> 1`) plus any crash-interrupted rebuild
        marker (`pending_sc_tx_dedup_rebuild`)."""
        pend_row = conn.execute(
            "SELECT meta_value FROM journal_meta WHERE meta_key = 'pending_sc_tx_dedup_rebuild'"
        ).fetchone()
        pending_rebuild = bool(pend_row and str(pend_row["meta_value"]).strip() == "1")

        alias_rows = conn.execute(
            """
            SELECT a.source_key, a.exec_id, a.created_at_utc,
                   e.account, e.trade_date_et, e.exec_time_utc, e.source, e.source_seq,
                   e.symbol, e.asset_type, e.side, e.qty, e.price,
                   e.commission, e.fees, e.fees_status
              FROM exec_aliases a
              JOIN executions e ON e.exec_id = a.exec_id
             WHERE a.source = 'schwab_tx'
               AND ((a.source_key >= 'sc_tx1|' AND a.source_key < 'sc_tx1|\uffff')
                    OR (a.source_key >= 'sc_tx2|' AND a.source_key < 'sc_tx2|\uffff'))
            """
        ).fetchall()

        by_acct_act: Dict[Tuple[str, str], Dict[str, Dict[str, Any]]] = collections.defaultdict(dict)
        for r in alias_rows:
            parsed = _parse_sc_tx_source_key(str(r["source_key"]))
            if parsed is None:
                continue
            pfx, _acct_k, act_id, idx_s = parsed
            eid = str(r["exec_id"])
            grp_key = (str(r["account"]), act_id)
            grp = by_acct_act[grp_key]
            rec = grp.get(eid)
            if rec is None:
                rec = {
                    "exec_id": eid,
                    "account": str(r["account"]),
                    "act_id": act_id,
                    "trade_date_et": str(r["trade_date_et"]),
                    "exec_time_utc": str(r["exec_time_utc"]),
                    "source": str(r["source"]),
                    "source_seq": int(r["source_seq"] or 0),
                    "symbol": str(r["symbol"]),
                    "asset_type": str(r["asset_type"]),
                    "side": str(r["side"]),
                    "qty": str(r["qty"]),
                    "price": str(r["price"]),
                    "commission": r["commission"],
                    "fees": r["fees"],
                    "fees_status": str(r["fees_status"] or "final"),
                    "sc_tx_keys": set(),
                    "sc_tx_created": [],
                    "non_sc_tx_sources": set(),
                }
                grp[eid] = rec
            rec["sc_tx_keys"].add((pfx, idx_s))
            rec["sc_tx_created"].append(str(r["created_at_utc"] or ""))

        multi_groups = {gk: gmap for gk, gmap in by_acct_act.items() if len(gmap) >= 2}
        if not multi_groups:
            return {
                "pending_rebuild": pending_rebuild,
                "merges": [],
                "unresolved": [],
            }

        cand_eids = sorted({eid for gmap in multi_groups.values() for eid in gmap.keys()})
        non_sc_by_eid: Dict[str, set[str]] = collections.defaultdict(set)
        chunk_sz = 400
        for ci in range(0, len(cand_eids), chunk_sz):
            sub_ids = cand_eids[ci : ci + chunk_sz]
            ph = ",".join("?" for _ in sub_ids)
            for ar in conn.execute(
                f"SELECT exec_id, source FROM exec_aliases WHERE exec_id IN ({ph}) AND source != 'schwab_tx'",
                sub_ids,
            ).fetchall():
                non_sc_by_eid[str(ar["exec_id"])].add(str(ar["source"]))

        merges: List[Dict[str, Any]] = []
        unresolved: List[str] = []

        for (acct_g, act_id_g), gmap in sorted(multi_groups.items()):
            for eid, rec in gmap.items():
                rec["non_sc_tx_sources"] = non_sc_by_eid.get(eid, set())
                rec["min_created_at_utc"] = min(rec["sc_tx_created"]) if rec["sc_tx_created"] else ""

            # Cluster distinct exec_ids sharing identical (account, trade_date_et, symbol, asset_type, side, qty) + exact/ULP price
            clusters: List[List[Dict[str, Any]]] = []
            for rec in sorted(
                gmap.values(),
                key=lambda x: (0 if x["non_sc_tx_sources"] else 1, x["source_seq"], x["exec_id"]),
            ):
                placed = False
                for cl in clusters:
                    rep = cl[0]
                    if (
                        rep["trade_date_et"] == rec["trade_date_et"]
                        and rep["symbol"] == rec["symbol"]
                        and rep["asset_type"] == rec["asset_type"]
                        and rep["side"] == rec["side"]
                        and rep["qty"] == rec["qty"]
                        and (rep["price"] == rec["price"] or _prices_match_ulp(rep["price"], rec["price"], min_scale=4))
                    ):
                        cl.append(rec)
                        placed = True
                        break
                if not placed:
                    clusters.append([rec])

            single_leg_after_dedup = len(clusters) == 1
            for cl in clusters:
                if len(cl) < 2:
                    continue
                keep = cl[0]
                for cand in cl[1:]:
                    is_sc_only = cand["source"] == "schwab_tx" and len(cand["non_sc_tx_sources"]) == 0
                    diff_idx = cand["sc_tx_keys"] != keep["sc_tx_keys"]
                    diff_batch = bool(
                        cand["min_created_at_utc"]
                        and keep["min_created_at_utc"]
                        and cand["min_created_at_utc"] != keep["min_created_at_utc"]
                    )
                    if is_sc_only and diff_idx and diff_batch:
                        merges.append(
                            {
                                "keep": keep,
                                "dup": cand,
                                "account": acct_g,
                                "act_id": act_id_g,
                                "single_leg_after_dedup": single_leg_after_dedup,
                            }
                        )
                    else:
                        unresolved.append(
                            f"{acct_g}:{act_id_g}:{cand['symbol']}:{cand['trade_date_et']} "
                            f"(sc_only={is_sc_only}, diff_idx={diff_idx}, diff_batch={diff_batch})"
                        )

        return {
            "pending_rebuild": pending_rebuild,
            "merges": merges,
            "unresolved": unresolved,
        }

    def _heal_duplicate_schwab_tx_on_startup(self) -> Dict[str, Any]:
        """Idempotent, crash-safe startup self-heal for historical Schwab `/transactions`
        duplicates caused by pre-vs-post-settlement `transferItems` index shifts (`sc_tx1|...|4`
        -> `...|1/2/3`). Takes a verified timestamped backup inside `BEGIN IMMEDIATE`, merges
        aliases and final fees onto `E_keep`, updates `tos_day_snapshots` inline (zero self-lock),
        stamps a durable crash-recovery marker, and rebuilds FIFO trades."""
        conn_ro = self._connect()
        try:
            pre_plan = self._find_duplicate_schwab_tx_plan(conn_ro)
        finally:
            conn_ro.close()

        if not pre_plan["merges"] and not pre_plan["pending_rebuild"]:
            return {
                "healed_duplicates": 0,
                "rebuilt": False,
                "backup_path": None,
                "unresolved": pre_plan["unresolved"],
            }

        healed_count = 0
        backup_path: Optional[str] = None
        needs_rebuild = False
        unresolved_out: List[str] = list(pre_plan["unresolved"])

        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                plan = self._find_duplicate_schwab_tx_plan(conn)
                merges = plan["merges"]
                unresolved_out = list(plan["unresolved"])

                if merges:
                    bak_suffix = f"pre-sc_tx_dedup.{int(time.time())}.{secrets.token_hex(2)}.bak"
                    backup_path = self._create_verified_backup(conn, bak_suffix)
                    ts_now = now_utc_iso()
                    touched_acct_dates: set[Tuple[str, str]] = set()
                    keep_fee_state: Dict[str, str] = {}

                    for item in merges:
                        keep = item["keep"]
                        dup = item["dup"]
                        keep_eid = keep["exec_id"]
                        dup_eid = dup["exec_id"]
                        touched_acct_dates.add((keep["account"], keep["trade_date_et"]))

                        conn.execute(
                            "UPDATE OR IGNORE exec_aliases SET exec_id = ? WHERE exec_id = ? AND source = 'schwab_tx'",
                            (keep_eid, dup_eid),
                        )
                        if item["single_leg_after_dedup"]:
                            canon_sk = f"sc_tx2|{item['account']}|{item['act_id']}|0"
                            conn.execute(
                                "INSERT OR IGNORE INTO exec_aliases (source, source_key, exec_id, created_at_utc) VALUES ('schwab_tx', ?, ?, ?)",
                                (canon_sk, keep_eid, ts_now),
                            )

                        cur_keep_fs = keep_fee_state.get(keep_eid, keep["fees_status"])
                        keep_tot_fee = (to_decimal(keep["commission"], DEC_ZERO) or DEC_ZERO) + (
                            to_decimal(keep["fees"], DEC_ZERO) or DEC_ZERO
                        )
                        dup_tot_fee = (to_decimal(dup["commission"], DEC_ZERO) or DEC_ZERO) + (
                            to_decimal(dup["fees"], DEC_ZERO) or DEC_ZERO
                        )
                        should_upg_fee = (
                            (cur_keep_fs == "provisional" and dup["fees_status"] == "final")
                            or (
                                keep["source"] == "schwab_tx"
                                and len(keep["non_sc_tx_sources"]) == 0
                                and keep_tot_fee == DEC_ZERO
                                and dup_tot_fee > DEC_ZERO
                            )
                        )
                        if should_upg_fee:
                            conn.execute(
                                "UPDATE executions SET commission = ?, fees = ?, fees_status = 'final' WHERE exec_id = ?",
                                (dup["commission"] or "0", dup["fees"] or "0", keep_eid),
                            )
                            keep_fee_state[keep_eid] = "final"
                            keep["commission"] = dup["commission"] or "0"
                            keep["fees"] = dup["fees"] or "0"

                        cur_del = conn.execute("DELETE FROM executions WHERE exec_id = ?", (dup_eid,))
                        if int(cur_del.rowcount or 0) > 0:
                            healed_count += 1

                    # Inline `tos_day_snapshots` refresh on `conn` (NEVER open a second write connection here!)
                    for acct_t, date_t in sorted(touched_acct_dates):
                        s_rows = conn.execute(
                            """
                            SELECT e.qty, e.fees_status
                              FROM executions e
                              JOIN exec_aliases a ON a.exec_id = e.exec_id AND a.source = 'tos_csv'
                             WHERE e.account = ? AND e.trade_date_et = ?
                            """,
                            (acct_t, date_t),
                        ).fetchall()
                        if s_rows:
                            tq_s = sum((Decimal(x["qty"]) for x in s_rows), DEC_ZERO)
                            fc_s = len(s_rows)
                            finc_s = sum(1 for x in s_rows if x["fees_status"] == "final")
                            conn.execute(
                                """
                                INSERT INTO tos_day_snapshots (account, trade_date_et, total_qty, fill_count, final_count)
                                VALUES (?, ?, ?, ?, ?)
                                ON CONFLICT(account, trade_date_et) DO UPDATE SET
                                    total_qty = excluded.total_qty,
                                    fill_count = excluded.fill_count,
                                    final_count = excluded.final_count
                                """,
                                (acct_t, date_t, dec_str(tq_s, QTY_QUANT) or "0", fc_s, finc_s),
                            )
                        else:
                            conn.execute(
                                "DELETE FROM tos_day_snapshots WHERE account = ? AND trade_date_et = ?",
                                (acct_t, date_t),
                            )

                    conn.execute(
                        """
                        INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc)
                        VALUES ('pending_sc_tx_dedup_rebuild', '1', ?)
                        """,
                        (ts_now,),
                    )
                    conn.execute("COMMIT;")
                    needs_rebuild = True
                else:
                    conn.execute("ROLLBACK;")
                    needs_rebuild = bool(plan["pending_rebuild"])
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()

            if needs_rebuild:
                self.rebuild_trades()
                conn_clr = self._connect()
                try:
                    conn_clr.execute("BEGIN IMMEDIATE;")
                    conn_clr.execute(
                        "DELETE FROM journal_meta WHERE meta_key = 'pending_sc_tx_dedup_rebuild'"
                    )
                    conn_clr.execute("COMMIT;")
                except Exception:
                    try:
                        if conn_clr.in_transaction:
                            conn_clr.execute("ROLLBACK;")
                    except Exception:
                        pass
                    raise
                finally:
                    conn_clr.close()

        return {
            "healed_duplicates": healed_count,
            "rebuilt": needs_rebuild,
            "backup_path": backup_path,
            "unresolved": unresolved_out,
        }

    @staticmethod
    def _query_active_webull_api_accounts(conn: sqlite3.Connection) -> Set[str]:
        """Returns normalized `WEBULL_*` accounts that have >= 1 `webull_api` alias anywhere in SQLite."""
        rows = conn.execute(
            """
            SELECT DISTINCT TRIM(UPPER(e.account)) AS a
              FROM executions e
              JOIN exec_aliases a ON a.exec_id = e.exec_id
             WHERE a.source = 'webull_api'
               AND TRIM(UPPER(e.account)) LIKE 'WEBULL\\_%' ESCAPE '\\'
            """
        ).fetchall()
        return {str(r["a"] or "").strip().upper() for r in rows if r["a"]}

    @staticmethod
    def _prune_webull_fee_attempted_dates_in_tx(
        conn: sqlite3.Connection,
        acct_dates_to_prune: Iterable[Tuple[str, str]],
        ts_now_iso: str,
    ) -> bool:
        """Prunes ONLY the specified `(acct_u, trade_date_et)` pairs from `webull_fee_attempted_dates_v1`
        inside an active `BEGIN IMMEDIATE` transaction, preserving unrelated locked accounts/dates.
        Deletes the meta key cleanly when no entries remain."""
        prune_by_acct: Dict[str, Set[str]] = collections.defaultdict(set)
        for a_raw, d_raw in acct_dates_to_prune:
            a_u = str(a_raw or "").strip().upper()
            d_s = str(d_raw or "").strip()
            if a_u and d_s:
                prune_by_acct[a_u].add(d_s)
        if not prune_by_acct:
            return False
        att_row = conn.execute(
            "SELECT meta_value FROM journal_meta WHERE meta_key = 'webull_fee_attempted_dates_v1'"
        ).fetchone()
        if not att_row or not att_row["meta_value"]:
            return False
        try:
            att_doc = json.loads(str(att_row["meta_value"]))
        except Exception:
            return False
        if not isinstance(att_doc, dict):
            return False
        changed = False
        for k_raw in list(att_doc.keys()):
            k_u = str(k_raw).strip().upper()
            ds_prune = prune_by_acct.get(k_u)
            if not ds_prune:
                continue
            d_map = att_doc.get(k_raw)
            if not isinstance(d_map, dict):
                continue
            for d_k in list(d_map.keys()):
                if str(d_k).strip() in ds_prune:
                    d_map.pop(d_k, None)
                    changed = True
            if not d_map:
                att_doc.pop(k_raw, None)
                changed = True
        if not changed:
            return False
        if att_doc:
            conn.execute(
                """
                INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc)
                VALUES ('webull_fee_attempted_dates_v1', ?, ?)
                """,
                (json.dumps(att_doc, separators=(",", ":")), ts_now_iso),
            )
        else:
            conn.execute(
                "DELETE FROM journal_meta WHERE meta_key = 'webull_fee_attempted_dates_v1'"
            )
        return True

    @staticmethod
    def _prune_sync_watermark_tried_dates_in_tx(
        conn: sqlite3.Connection,
        acct_dates_to_prune: Iterable[Tuple[str, str]],
        ts_now_iso: str,
    ) -> bool:
        """Prunes ONLY the specified `(acct_u, trade_date_et)` pairs from `settled_tried_dates`
        inside `broker_sync_watermarks_v1` during an active `BEGIN IMMEDIATE` transaction."""
        prune_by_acct: Dict[str, Set[str]] = collections.defaultdict(set)
        for a_raw, d_raw in acct_dates_to_prune:
            a_u = str(a_raw or "").strip().upper()
            d_s = str(d_raw or "").strip()
            if a_u and d_s:
                prune_by_acct[a_u].add(d_s)
        if not prune_by_acct:
            return False
        wm_row = conn.execute(
            "SELECT meta_value FROM journal_meta WHERE meta_key = 'broker_sync_watermarks_v1'"
        ).fetchone()
        if not wm_row or not wm_row["meta_value"]:
            return False
        try:
            wm_doc = json.loads(str(wm_row["meta_value"]))
        except Exception:
            return False
        if not isinstance(wm_doc, dict):
            return False
        changed = False
        for k_raw in list(wm_doc.keys()):
            k_u = str(k_raw).strip().upper()
            ds_prune = prune_by_acct.get(k_u)
            if not ds_prune:
                continue
            entry = wm_doc.get(k_raw)
            if not isinstance(entry, dict):
                continue
            tried = entry.get("settled_tried_dates")
            if not isinstance(tried, list) or not tried:
                continue
            kept = [d_v for d_v in tried if str(d_v).strip() not in ds_prune]
            if len(kept) != len(tried):
                entry["settled_tried_dates"] = kept
                changed = True
        if not changed:
            return False
        conn.execute(
            """
            INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc)
            VALUES ('broker_sync_watermarks_v1', ?, ?)
            """,
            (json.dumps(wm_doc, separators=(",", ":")), ts_now_iso),
        )
        return True

    @staticmethod
    def _reanchor_annotations_and_overrides_on_time_repair(
        conn: sqlite3.Connection,
        repairs: Sequence[Tuple[str, str, str, str]],
    ) -> None:
        """Re-anchors `trade_annotations` and `trade_overrides` (`entry_time_et`: `old_et -> new_et`)
        inside the caller's active `BEGIN IMMEDIATE` transaction whenever an execution's `exec_time_et`
        was repaired in-place and zero other remaining executions on `(account, symbol)` share `old_et`."""
        seen: Set[Tuple[str, str, str, str]] = set()
        for acct, sym, old_et, new_et in repairs:
            if not acct or not sym or not old_et or not new_et or old_et == new_et:
                continue
            key = (acct, sym, old_et, new_et)
            if key in seen:
                continue
            seen.add(key)
            rem = conn.execute(
                """
                SELECT 1 FROM executions
                 WHERE account = ? AND symbol = ? AND exec_time_et = ?
                 LIMIT 1
                """,
                (acct, sym, old_et),
            ).fetchone()
            if rem is not None:
                continue
            conn.execute(
                """
                UPDATE trade_annotations
                   SET entry_time_et = ?
                 WHERE account = ? AND symbol = ? AND entry_time_et = ?
                   AND NOT EXISTS (
                       SELECT 1 FROM trade_annotations ta2
                        WHERE ta2.account = trade_annotations.account
                          AND ta2.symbol = trade_annotations.symbol
                          AND COALESCE(ta2.side, '') = COALESCE(trade_annotations.side, '')
                          AND ta2.entry_time_et = ?
                   )
                """,
                (new_et, acct, sym, old_et, new_et),
            )
            conn.execute(
                """
                UPDATE trade_overrides
                   SET entry_time_et = ?
                 WHERE account = ? AND symbol = ? AND entry_time_et = ?
                   AND NOT EXISTS (
                       SELECT 1 FROM trade_overrides to2
                        WHERE to2.account = trade_overrides.account
                          AND to2.symbol = trade_overrides.symbol
                          AND COALESCE(to2.side, '') = COALESCE(trade_overrides.side, '')
                          AND to2.entry_time_et = ?
                   )
                """,
                (new_et, acct, sym, old_et, new_et),
            )

    @staticmethod
    def _find_duplicate_webull_cross_source_plan(conn: sqlite3.Connection) -> Dict[str, Any]:
        """Pure SQLite read scan detecting unmerged cross-source `webull_csv`-only vs `webull_api`-only
        duplicate executions on the same `(account, symbol, asset_type, side, qty)` across shared tiers
        (Tier 0 / 1A / 1B / flag-aware 1-to-1 unique Tier 1C) plus offline-only residual tiers (Tier 0B
        one-sided causal placed fallback, Stage 2B Tier 1D settled amended-order sub-60s reconciler, and
        Stage 4 Tier 2 same-day settled wide-drift reconciler), plus any crash-interrupted rebuild marker."""
        pend_row = conn.execute(
            "SELECT meta_value FROM journal_meta WHERE meta_key = 'pending_wb_dedup_rebuild'"
        ).fetchone()
        pending_rebuild = bool(pend_row and str(pend_row["meta_value"]).strip() == "1")

        t1a_row = conn.execute(
            "SELECT meta_value FROM journal_meta WHERE meta_key = 'webull_tier1a_self_heal_v1'"
        ).fetchone()
        tier1a_marker_done = bool(t1a_row and str(t1a_row["meta_value"]).strip() == "1")
        has_any_execs = conn.execute("SELECT 1 FROM executions LIMIT 1").fetchone() is not None

        rows = conn.execute(
            """
            SELECT e.exec_id, e.account, e.exec_time_utc, e.exec_time_et, e.trade_date_et,
                   e.source, e.source_seq, e.symbol, e.asset_type, e.side, e.pos_effect,
                   e.qty, e.price, e.commission, e.fees, e.fees_status, e.raw_ref,
                   EXISTS (
                       SELECT 1 FROM exec_aliases ac
                        WHERE ac.exec_id = e.exec_id AND ac.source = 'webull_csv'
                   ) AS has_csv_alias,
                   EXISTS (
                       SELECT 1 FROM exec_aliases aa
                        WHERE aa.exec_id = e.exec_id AND aa.source = 'webull_api'
                   ) AS has_api_alias,
                   (
                       SELECT ac2.source_key FROM exec_aliases ac2
                        WHERE ac2.exec_id = e.exec_id AND ac2.source = 'webull_csv'
                        LIMIT 1
                   ) AS csv_source_key
              FROM executions e
             WHERE UPPER(e.account) LIKE 'WEBULL\\_%' ESCAPE '\\'
               AND e.source != 'manual_expiry'
            """
        ).fetchall()

        csv_groups: Dict[Tuple[str, str, str, str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
        api_groups: Dict[Tuple[str, str, str, str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
        max_csv_exec_dt_by_acct: Dict[str, dt.datetime] = {}
        max_csv_exec_dt_by_acct_asset: Dict[Tuple[str, str], dt.datetime] = {}
        opt_net_qty_by_contract: Dict[Tuple[str, str], Decimal] = collections.defaultdict(lambda: DEC_ZERO)
        inst_day_signed_qty: Dict[Tuple[str, str, str], Dict[str, Decimal]] = collections.defaultdict(
            lambda: collections.defaultdict(lambda: DEC_ZERO)
        )
        inst_day_side_counts: Dict[Tuple[str, str, str], Dict[str, Dict[str, int]]] = collections.defaultdict(
            lambda: collections.defaultdict(lambda: collections.Counter())
        )

        for r in rows:
            has_csv = bool(r["has_csv_alias"])
            has_api = bool(r["has_api_alias"])
            raw_acct = str(r["account"] or "")
            raw_sym = str(r["symbol"] or "")
            acct_s = raw_acct.strip().upper()
            sym_s = raw_sym.strip()
            at_s = str(r["asset_type"] or "").strip().upper()
            side_s = str(r["side"] or "").strip().upper()
            td_s = str(r["trade_date_et"] or "").strip()
            try:
                qd = to_decimal(r["qty"])
            except Exception:
                qd = None
            qty_s = _canonical_wb_qty_str(r["qty"])
            utc_s = str(r["exec_time_utc"] or "")
            exec_dt = _parse_utc_naive_dt_safe(utc_s)
            if has_csv and exec_dt is not None:
                prev_acct_dt = max_csv_exec_dt_by_acct.get(acct_s)
                if prev_acct_dt is None or exec_dt > prev_acct_dt:
                    max_csv_exec_dt_by_acct[acct_s] = exec_dt
                prev_aa_dt = max_csv_exec_dt_by_acct_asset.get((acct_s, at_s))
                if prev_aa_dt is None or exec_dt > prev_aa_dt:
                    max_csv_exec_dt_by_acct_asset[(acct_s, at_s)] = exec_dt
            if qd is not None and side_s in ("BUY", "SELL"):
                signed_q = qd if side_s == "BUY" else -qd
                inst_day_signed_qty[(acct_s, sym_s, at_s)][td_s] += signed_q
                inst_day_side_counts[(acct_s, sym_s, at_s)][td_s][side_s] += 1
                if at_s == "OPTION":
                    opt_net_qty_by_contract[(acct_s, sym_s)] += signed_q
            if has_csv == has_api:
                continue
            if exec_dt is None:
                continue
            placed_s = _resolve_webull_placed_utc(r["raw_ref"], r["csv_source_key"])
            placed_dt = _parse_utc_naive_dt_safe(placed_s) if placed_s else None
            rec = {
                "exec_id": str(r["exec_id"]),
                "account": acct_s,
                "raw_account": raw_acct,
                "exec_time_utc": utc_s,
                "exec_time_et": str(r["exec_time_et"]),
                "exec_dt": exec_dt,
                "placed_utc": placed_s,
                "placed_dt": placed_dt,
                "trade_date_et": td_s,
                "source": str(r["source"]),
                "source_seq": int(r["source_seq"] or 0),
                "symbol": sym_s,
                "raw_symbol": raw_sym,
                "asset_type": at_s,
                "side": side_s,
                "pos_effect": r["pos_effect"],
                "qty": qty_s,
                "price": str(r["price"]),
                "commission": r["commission"],
                "fees": r["fees"],
                "fees_status": str(r["fees_status"] or "provisional"),
                "raw_ref": r["raw_ref"],
            }
            gk = (acct_s, sym_s, at_s, side_s, qty_s)
            if has_csv:
                csv_groups[gk].append(rec)
            else:
                api_groups[gk].append(rec)

        if not csv_groups or not api_groups:
            return {
                "pending_rebuild": pending_rebuild,
                "tier1a_marker_done": tier1a_marker_done,
                "has_any_execs": has_any_execs,
                "merges": [],
            }

        def _build_merge_item(
            c_rec: Dict[str, Any],
            a_rec: Dict[str, Any],
            matched_tier: int,
            is_subpenny: bool,
            e_diff: float,
        ) -> Dict[str, Any]:
            keep = (
                c_rec
                if (c_rec["source_seq"], c_rec["exec_id"]) <= (a_rec["source_seq"], a_rec["exec_id"])
                else a_rec
            )
            dup = a_rec if keep is c_rec else c_rec

            merged_price = (
                c_rec["price"]
                if _decimal_frac_scale(c_rec["price"]) >= _decimal_frac_scale(a_rec["price"])
                else a_rec["price"]
            )
            if a_rec["fees_status"] == "final":
                m_comm = a_rec["commission"] if a_rec["commission"] is not None else "0"
                m_fees = a_rec["fees"] if a_rec["fees"] is not None else "0"
                m_fs = "final"
            elif a_rec["commission"] is not None or a_rec["fees"] is not None:
                m_comm = a_rec["commission"] if a_rec["commission"] is not None else "0"
                m_fees = a_rec["fees"] if a_rec["fees"] is not None else "0"
                m_fs = "provisional"
            else:
                m_comm = keep["commission"]
                m_fees = keep["fees"]
                m_fs = keep["fees_status"]

            c_has_ft_placed = _has_webull_placed_time_fallback(c_rec["raw_ref"])
            a_has_ft_update = _has_webull_update_time_fallback(a_rec["raw_ref"])
            merged_time: Optional[Tuple[str, str, str]] = None
            if a_has_ft_update and not c_has_ft_placed and e_diff > 0.0:
                merged_time = (c_rec["exec_time_utc"], c_rec["exec_time_et"], c_rec["trade_date_et"])
            elif c_has_ft_placed and not a_has_ft_update and e_diff > 0.0:
                merged_time = (a_rec["exec_time_utc"], a_rec["exec_time_et"], a_rec["trade_date_et"])
            elif (
                not c_has_ft_placed
                and not a_has_ft_update
                and e_diff > 60.0
                and (a_rec["exec_dt"] - c_rec["exec_dt"]).total_seconds() > 60.0
            ):
                merged_time = (c_rec["exec_time_utc"], c_rec["exec_time_et"], c_rec["trade_date_et"])

            merged_raw_ref = str(keep["raw_ref"] or "")
            if merged_time is not None:
                if merged_time[0] == c_rec["exec_time_utc"] and not c_has_ft_placed and "|ft=update" in merged_raw_ref:
                    merged_raw_ref = merged_raw_ref.replace("|ft=update", "")
                elif merged_time[0] == a_rec["exec_time_utc"] and not a_has_ft_update and "|ft=placed" in merged_raw_ref:
                    merged_raw_ref = merged_raw_ref.replace("|ft=placed", "")
            if _extract_placed_utc_from_raw_ref(merged_raw_ref) is None:
                best_placed = keep.get("placed_utc") or dup.get("placed_utc")
                if best_placed:
                    merged_raw_ref = f"{merged_raw_ref}|placed={best_placed}"

            return {
                "keep": keep,
                "dup": dup,
                "merged_price": merged_price,
                "merged_comm": m_comm,
                "merged_fees": m_fees,
                "merged_fees_status": m_fs,
                "merged_time": merged_time,
                "merged_raw_ref": merged_raw_ref,
                "tier": matched_tier,
                "is_subpenny": is_subpenny,
            }

        merges: List[Dict[str, Any]] = []
        max_span_sec = 14 * 86400.0
        global_claimed_csv: set[str] = set()
        global_claimed_api: set[str] = set()

        def _record_merge_ledger_removal(m_item: Dict[str, Any]) -> None:
            keep_r = m_item["keep"]
            dup_r = m_item["dup"]
            acct_m = keep_r["account"]
            sym_m = keep_r["symbol"]
            at_m = keep_r["asset_type"]
            side_m = keep_r["side"]
            try:
                qd_m = to_decimal(keep_r["qty"])
            except Exception:
                qd_m = None
            if qd_m is None or side_m not in ("BUY", "SELL"):
                return
            signed_q = qd_m if side_m == "BUY" else -qd_m
            inst_k = (acct_m, sym_m, at_m)
            dup_td = dup_r["trade_date_et"]
            keep_td = keep_r["trade_date_et"]
            m_time = m_item.get("merged_time")
            final_td = m_time[2] if m_time is not None else keep_td
            inst_day_signed_qty[inst_k][dup_td] -= signed_q
            inst_day_side_counts[inst_k][dup_td][side_m] -= 1
            if final_td != keep_td:
                inst_day_signed_qty[inst_k][keep_td] -= signed_q
                inst_day_side_counts[inst_k][keep_td][side_m] -= 1
                inst_day_signed_qty[inst_k][final_td] += signed_q
                inst_day_side_counts[inst_k][final_td][side_m] += 1
            if at_m == "OPTION":
                opt_net_qty_by_contract[(acct_m, sym_m)] -= signed_q

        for gk in sorted(set(csv_groups.keys()) & set(api_groups.keys())):
            c_list = csv_groups[gk]
            a_list = api_groups[gk]
            claimed_csv: set[str] = set()
            claimed_api: set[str] = set()

            # Stage 1: Shared Tiers 0 / 1A / 1B (greedy bipartite matching)
            edges_012: List[Tuple[Tuple[Any, ...], Dict[str, Any], Dict[str, Any], int, bool, float]] = []
            for c_rec in c_list:
                c_dt = c_rec["exec_dt"]
                c_pdt = c_rec["placed_dt"]
                c_seq = c_rec["source_seq"]
                c_prc = c_rec["price"]
                c_ft_placed = _has_webull_placed_time_fallback(c_rec["raw_ref"])
                try:
                    d_c = Decimal(c_prc)
                except Exception:
                    continue
                for a_rec in a_list:
                    a_dt = a_rec["exec_dt"]
                    e_diff = abs((c_dt - a_dt).total_seconds())
                    if e_diff > max_span_sec:
                        continue
                    a_pdt = a_rec["placed_dt"]
                    a_seq = a_rec["source_seq"]
                    a_prc = a_rec["price"]
                    try:
                        d_a = Decimal(a_prc)
                    except Exception:
                        continue
                    price_diff_f = float(abs(d_c - d_a))
                    is_subpenny = bool(c_prc != a_prc and d_c != d_a)
                    p_diff = (
                        abs((c_pdt - a_pdt).total_seconds())
                        if (c_pdt is not None and a_pdt is not None)
                        else None
                    )
                    ft_placed = c_ft_placed or _has_webull_placed_time_fallback(a_rec["raw_ref"])
                    ft_upd = _has_webull_update_time_fallback(a_rec["raw_ref"]) or _has_webull_update_time_fallback(
                        c_rec["raw_ref"]
                    )
                    tier_hit = _match_webull_cross_source_tier(
                        c_prc,
                        a_prc,
                        True,
                        False,
                        e_diff,
                        p_diff,
                        ft_is_placed_fallback=ft_placed,
                        ft_is_update_fallback=ft_upd,
                        allow_tier1c=False,
                    )
                    if tier_hit is not None:
                        matched_tier, t_diff = tier_hit
                        rk = (
                            matched_tier,
                            t_diff,
                            price_diff_f,
                            min(c_seq, a_seq),
                            max(c_seq, a_seq),
                            c_rec["exec_id"],
                            a_rec["exec_id"],
                        )
                        edges_012.append((rk, c_rec, a_rec, matched_tier, is_subpenny, e_diff))

            if edges_012:
                edges_012.sort(key=lambda x: x[0])
                for _, c_rec, a_rec, matched_tier, is_subpenny, e_diff in edges_012:
                    c_eid = c_rec["exec_id"]
                    a_eid = a_rec["exec_id"]
                    if c_eid in claimed_csv or a_eid in claimed_api:
                        continue
                    claimed_csv.add(c_eid)
                    claimed_api.add(a_eid)
                    global_claimed_csv.add(c_eid)
                    global_claimed_api.add(a_eid)
                    m_item = _build_merge_item(c_rec, a_rec, matched_tier, is_subpenny, e_diff)
                    merges.append(m_item)
                    _record_merge_ledger_removal(m_item)

            # Stage 2: Flag-aware Tier 1C (rank 3, e_diff <= 60s sub-penny/ULP) — ONLY 1-to-1 unique residual edges
            rem_c = [r for r in c_list if r["exec_id"] not in claimed_csv]
            rem_a = [r for r in a_list if r["exec_id"] not in claimed_api]
            if rem_c and rem_a:
                t1c_cands: List[Tuple[Dict[str, Any], Dict[str, Any], bool, float]] = []
                t1c_c_deg: Dict[str, int] = collections.Counter()
                t1c_a_deg: Dict[str, int] = collections.Counter()
                for c_rec in rem_c:
                    c_dt = c_rec["exec_dt"]
                    c_pdt = c_rec["placed_dt"]
                    c_td = c_rec["trade_date_et"]
                    c_prc = c_rec["price"]
                    c_ft_placed = _has_webull_placed_time_fallback(c_rec["raw_ref"])
                    try:
                        d_c = Decimal(c_prc)
                    except Exception:
                        continue
                    for a_rec in rem_a:
                        a_dt = a_rec["exec_dt"]
                        e_diff = abs((c_dt - a_dt).total_seconds())
                        if e_diff > 60.0:
                            continue
                        a_pdt = a_rec["placed_dt"]
                        a_td = a_rec["trade_date_et"]
                        a_prc = a_rec["price"]
                        try:
                            d_a = Decimal(a_prc)
                        except Exception:
                            continue
                        a_ft_upd = _has_webull_update_time_fallback(a_rec["raw_ref"])
                        if not _webull_tier1c_causality_ok(
                            c_dt, c_pdt, c_td, c_ft_placed, a_dt, a_pdt, a_td, a_ft_upd
                        ):
                            continue
                        p_diff = (
                            abs((c_pdt - a_pdt).total_seconds())
                            if (c_pdt is not None and a_pdt is not None)
                            else None
                        )
                        ft_placed = c_ft_placed or _has_webull_placed_time_fallback(a_rec["raw_ref"])
                        ft_upd = a_ft_upd or _has_webull_update_time_fallback(c_rec["raw_ref"])
                        tier_hit = _match_webull_cross_source_tier(
                            c_prc,
                            a_prc,
                            True,
                            False,
                            e_diff,
                            p_diff,
                            ft_is_placed_fallback=ft_placed,
                            ft_is_update_fallback=ft_upd,
                            allow_tier1c=True,
                        )
                        if tier_hit is not None and tier_hit[0] == 3:
                            is_subpenny = bool(c_prc != a_prc and d_c != d_a)
                            t1c_cands.append((c_rec, a_rec, is_subpenny, e_diff))
                            t1c_c_deg[c_rec["exec_id"]] += 1
                            t1c_a_deg[a_rec["exec_id"]] += 1
                for c_rec, a_rec, is_subpenny, e_diff in t1c_cands:
                    c_eid = c_rec["exec_id"]
                    a_eid = a_rec["exec_id"]
                    if t1c_c_deg[c_eid] == 1 and t1c_a_deg[a_eid] == 1:
                        claimed_csv.add(c_eid)
                        claimed_api.add(a_eid)
                        global_claimed_csv.add(c_eid)
                        global_claimed_api.add(a_eid)
                        m_item = _build_merge_item(c_rec, a_rec, 3, is_subpenny, e_diff)
                        merges.append(m_item)
                        _record_merge_ledger_removal(m_item)

            # Stage 3 (Offline-Only): Tier 0B (rank 4, One-Sided Causal Placed Fallback when p_diff is None)
            rem_c = [r for r in c_list if r["exec_id"] not in claimed_csv]
            rem_a = [r for r in a_list if r["exec_id"] not in claimed_api]
            if rem_c and rem_a:
                t0b_cands: List[Tuple[Dict[str, Any], Dict[str, Any], bool, float]] = []
                t0b_c_deg: Dict[str, int] = collections.Counter()
                t0b_a_deg: Dict[str, int] = collections.Counter()
                for c_rec in rem_c:
                    c_dt = c_rec["exec_dt"]
                    c_pdt = c_rec["placed_dt"]
                    c_prc = c_rec["price"]
                    try:
                        d_c = Decimal(c_prc)
                    except Exception:
                        continue
                    for a_rec in rem_a:
                        if c_rec["trade_date_et"] != a_rec["trade_date_et"]:
                            continue
                        a_dt = a_rec["exec_dt"]
                        e_diff = abs((c_dt - a_dt).total_seconds())
                        if e_diff > 28800.0:
                            continue
                        a_pdt = a_rec["placed_dt"]
                        if (c_pdt is None) == (a_pdt is None):
                            continue
                        if c_pdt is None and a_pdt is not None:
                            causal_delta = (c_dt - a_pdt).total_seconds()
                            if not (-2.0 <= causal_delta <= 5.0):
                                continue
                            if (a_dt - c_dt).total_seconds() < -2.0:
                                continue
                        else:
                            assert c_pdt is not None
                            causal_delta = (a_dt - c_pdt).total_seconds()
                            if not (-2.0 <= causal_delta <= 5.0):
                                continue
                            if not _has_webull_placed_time_fallback(c_rec["raw_ref"]) and e_diff > 60.0:
                                continue
                        a_prc = a_rec["price"]
                        try:
                            d_a = Decimal(a_prc)
                        except Exception:
                            continue
                        if not _webull_prices_match_placed_tier(c_prc, a_prc, True, False):
                            continue
                        is_subpenny = bool(c_prc != a_prc and d_c != d_a)
                        t0b_cands.append((c_rec, a_rec, is_subpenny, e_diff))
                        t0b_c_deg[c_rec["exec_id"]] += 1
                        t0b_a_deg[a_rec["exec_id"]] += 1
                for c_rec, a_rec, is_subpenny, e_diff in t0b_cands:
                    c_eid = c_rec["exec_id"]
                    a_eid = a_rec["exec_id"]
                    if t0b_c_deg[c_eid] == 1 and t0b_a_deg[a_eid] == 1:
                        claimed_csv.add(c_eid)
                        claimed_api.add(a_eid)
                        global_claimed_csv.add(c_eid)
                        global_claimed_api.add(a_eid)
                        m_item = _build_merge_item(c_rec, a_rec, 4, is_subpenny, e_diff)
                        merges.append(m_item)
                        _record_merge_ledger_removal(m_item)

        today_et_s = now_et_date_str()
        settled_cutoff_et = (dt.date.fromisoformat(today_et_s) - dt.timedelta(days=2)).isoformat()

        # Stage 2B (Offline-Only): Tier 1D (matched_tier = 6) — Settled Disjoint Amended-Order Sub-60s Reconciler
        t1d_csv_by_day_cell: Dict[Tuple[str, str, str, str, str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
        t1d_api_by_day_cell: Dict[Tuple[str, str, str, str, str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
        for gk, c_list in csv_groups.items():
            for c_rec in c_list:
                if c_rec["exec_id"] not in global_claimed_csv:
                    t1d_csv_by_day_cell[(*gk, c_rec["trade_date_et"])].append(c_rec)
        for gk, a_list in api_groups.items():
            for a_rec in a_list:
                if a_rec["exec_id"] not in global_claimed_api:
                    t1d_api_by_day_cell[(*gk, a_rec["trade_date_et"])].append(a_rec)

        t1d_by_inst_day: Dict[Tuple[str, str, str], Dict[str, List[Dict[str, Any]]]] = collections.defaultdict(
            lambda: collections.defaultdict(list)
        )
        for dk in sorted(set(t1d_csv_by_day_cell.keys()) & set(t1d_api_by_day_cell.keys())):
            acct_k, sym_k, asset_k, side_k, qty_k, td_k = dk
            # Gate 1: Settled historical day (<= today_et - 2d)
            if td_k > settled_cutoff_et:
                continue
            # Gate 2: Whole-day-cell 1:1 uniqueness
            uc_day = t1d_csv_by_day_cell[dk]
            ua_day = t1d_api_by_day_cell[dk]
            if len(uc_day) != 1 or len(ua_day) != 1:
                continue
            c_rec = uc_day[0]
            a_rec = ua_day[0]
            if c_rec["trade_date_et"] != td_k or a_rec["trade_date_et"] != td_k:
                continue
            c_dt = c_rec["exec_dt"]
            a_dt = a_rec["exec_dt"]
            c_prc = c_rec["price"]
            a_prc = a_rec["price"]
            c_has_ft_placed = _has_webull_placed_time_fallback(c_rec["raw_ref"])
            a_has_ft_update = _has_webull_update_time_fallback(a_rec["raw_ref"])

            # Gate 3: Sub-60s & directional sub-penny/ULP price match + single-flag directional sanity
            e_diff = abs((c_dt - a_dt).total_seconds())
            if e_diff > 60.0:
                continue
            try:
                d_c = Decimal(c_prc)
                d_a = Decimal(a_prc)
            except Exception:
                continue
            if not (
                _prices_match_ulp(c_prc, a_prc, min_scale=4)
                or _webull_prices_match_placed_tier(c_prc, a_prc, True, False)
            ):
                continue
            if a_has_ft_update and not c_has_ft_placed and (c_dt - a_dt).total_seconds() > 5.0:
                continue
            if c_has_ft_placed and (a_dt - c_dt).total_seconds() < -2.0:
                continue

            # Gate 4: Per-(account, asset_type) CSV time-coverage proof
            aa_max_dt = max_csv_exec_dt_by_acct_asset.get((acct_k, asset_k))
            if aa_max_dt is None or aa_max_dt < max(c_dt, a_dt):
                continue

            try:
                qd_c = to_decimal(c_rec["qty"])
            except Exception:
                qd_c = None
            if qd_c is None or qd_c <= DEC_ZERO or side_k not in ("BUY", "SELL"):
                continue
            dup_signed = qd_c if side_k == "BUY" else -qd_c
            is_subpenny = bool(c_prc != a_prc and d_c != d_a)
            price_diff_f = float(abs(d_c - d_a))
            t1d_by_inst_day[(acct_k, sym_k, asset_k)][td_k].append(
                {
                    "c_rec": c_rec,
                    "a_rec": a_rec,
                    "is_subpenny": is_subpenny,
                    "e_diff": e_diff,
                    "price_diff_f": price_diff_f,
                    "dup_signed": dup_signed,
                }
            )

        # Gate 5 & Gate 6: Chronological end-of-day cumulative position-imbalance & round-trip proof + claim commit
        for inst_k in sorted(t1d_by_inst_day.keys()):
            acct_k, sym_k, asset_k = inst_k
            exp_date = (
                extract_canonical_option_expiry_date(sym_k, asset_k)
                if asset_k == "OPTION"
                else None
            )
            is_past_exp_opt = bool(asset_k == "OPTION" and exp_date is not None and exp_date < today_et_s)
            for td_k in sorted(t1d_by_inst_day[inst_k].keys()):
                cands = t1d_by_inst_day[inst_k][td_k]
                has_buy_le = any(
                    cnt_m.get("BUY", 0) > 0
                    for d_s, cnt_m in inst_day_side_counts[inst_k].items()
                    if d_s <= td_k
                )
                has_sell_le = any(
                    cnt_m.get("SELL", 0) > 0
                    for d_s, cnt_m in inst_day_side_counts[inst_k].items()
                    if d_s <= td_k
                )
                if not is_past_exp_opt and not (has_buy_le and has_sell_le):
                    continue
                pre_net_td = sum(
                    (v for d_s, v in inst_day_signed_qty[inst_k].items() if d_s <= td_k),
                    DEC_ZERO,
                )
                batch_dup_signed = sum((m["dup_signed"] for m in cands), DEC_ZERO)
                post_net_td = pre_net_td - batch_dup_signed
                if abs(post_net_td) < abs(pre_net_td) or (
                    pre_net_td == DEC_ZERO and post_net_td == DEC_ZERO and len(cands) >= 2
                ):
                    chosen_list = cands
                elif pre_net_td != DEC_ZERO:
                    opposing = [
                        m
                        for m in cands
                        if (pre_net_td > DEC_ZERO and m["dup_signed"] > DEC_ZERO)
                        or (pre_net_td < DEC_ZERO and m["dup_signed"] < DEC_ZERO)
                    ]
                    opposing.sort(
                        key=lambda m: (
                            m["e_diff"],
                            m["price_diff_f"],
                            m["c_rec"]["exec_id"],
                            m["a_rec"]["exec_id"],
                        )
                    )
                    chosen_list = []
                    cur_net_td = pre_net_td
                    for m in opposing:
                        if abs(cur_net_td - m["dup_signed"]) < abs(cur_net_td):
                            chosen_list.append(m)
                            cur_net_td -= m["dup_signed"]
                else:
                    chosen_list = []

                for m in chosen_list:
                    m_item = _build_merge_item(m["c_rec"], m["a_rec"], 6, m["is_subpenny"], m["e_diff"])
                    global_claimed_csv.add(m["c_rec"]["exec_id"])
                    global_claimed_api.add(m["a_rec"]["exec_id"])
                    merges.append(m_item)
                    _record_merge_ledger_removal(m_item)

        # Stage 4 (Offline-Only): Tier 2 (rank 5, Same-Day Wide-Drift Settled Reconciler, 6 safety gates)
        uncl_csv_by_day_cell: Dict[Tuple[str, str, str, str, str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
        uncl_api_by_day_cell: Dict[Tuple[str, str, str, str, str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
        for gk, c_list in csv_groups.items():
            for c_rec in c_list:
                if c_rec["exec_id"] not in global_claimed_csv:
                    uncl_csv_by_day_cell[(*gk, c_rec["trade_date_et"])].append(c_rec)
        for gk, a_list in api_groups.items():
            for a_rec in a_list:
                if a_rec["exec_id"] not in global_claimed_api:
                    uncl_api_by_day_cell[(*gk, a_rec["trade_date_et"])].append(a_rec)

        expired_opt_t2_by_contract: Dict[Tuple[str, str], List[Dict[str, Any]]] = collections.defaultdict(list)

        for dk in sorted(set(uncl_csv_by_day_cell.keys()) & set(uncl_api_by_day_cell.keys())):
            acct_k, sym_k, asset_k, side_k, qty_k, td_k = dk
            # Gate 1: Settled historical day (<= today_et - 2d)
            if td_k > settled_cutoff_et:
                continue
            # Gate 2: Equal residual cell counts == 1 (unique 1-to-1 residual twin in day-cell)
            uc_list = uncl_csv_by_day_cell[dk]
            ua_list = uncl_api_by_day_cell[dk]
            if len(uc_list) != 1 or len(ua_list) != 1:
                continue
            c_rec = uc_list[0]
            a_rec = ua_list[0]
            c_dt = c_rec["exec_dt"]
            a_dt = a_rec["exec_dt"]
            c_pdt = c_rec["placed_dt"]
            a_pdt = a_rec["placed_dt"]
            c_prc = c_rec["price"]
            a_prc = a_rec["price"]
            c_has_ft_placed = _has_webull_placed_time_fallback(c_rec["raw_ref"])
            a_has_ft_update = _has_webull_update_time_fallback(a_rec["raw_ref"])

            e_diff = abs((c_dt - a_dt).total_seconds())
            if e_diff > 28800.0:
                continue
            if e_diff <= 60.0 and not a_has_ft_update:
                continue

            try:
                d_c = Decimal(c_prc)
                d_a = Decimal(a_prc)
            except Exception:
                continue
            # Gate 3: Price match
            if not (
                _prices_match_ulp(c_prc, a_prc, min_scale=4)
                or _webull_prices_match_placed_tier(c_prc, a_prc, True, False)
            ):
                continue

            # Gate 4: Placed-time & causality check
            p_diff = (
                abs((c_pdt - a_pdt).total_seconds())
                if (c_pdt is not None and a_pdt is not None)
                else None
            )
            if p_diff is not None and p_diff > 5.0:
                continue
            if a_pdt is not None and (c_dt - a_pdt).total_seconds() < -2.0:
                continue
            if c_pdt is not None and (a_dt - c_pdt).total_seconds() < -2.0:
                continue
            if a_has_ft_update and (c_dt - a_dt).total_seconds() > 5.0:
                continue

            # Gate 5: CSV time-coverage proof (datetime comparison)
            acct_max_dt = max_csv_exec_dt_by_acct.get(acct_k)
            has_csv_cov = (
                (p_diff is not None and p_diff <= 5.0)
                or c_has_ft_placed
                or a_has_ft_update
                or (acct_max_dt is not None and acct_max_dt >= max(c_dt, a_dt))
            )
            if not has_csv_cov:
                continue

            is_subpenny = bool(c_prc != a_prc and d_c != d_a)
            price_diff_f = float(abs(d_c - d_a))
            cand_entry = {
                "c_rec": c_rec,
                "a_rec": a_rec,
                "is_subpenny": is_subpenny,
                "e_diff": e_diff,
                "price_diff_f": price_diff_f,
            }

            exp_date = (
                extract_canonical_option_expiry_date(sym_k, asset_k)
                if asset_k == "OPTION"
                else None
            )
            if asset_k == "OPTION" and exp_date is not None and exp_date < today_et_s:
                expired_opt_t2_by_contract[(acct_k, sym_k)].append(cand_entry)
            else:
                merges.append(_build_merge_item(c_rec, a_rec, 5, is_subpenny, e_diff))

        # Gate 6: Contract-Batch Expired-Option Imbalance Gate
        for (acct_k, sym_k), m_list in sorted(expired_opt_t2_by_contract.items()):
            pre_net = opt_net_qty_by_contract.get((acct_k, sym_k), DEC_ZERO)
            batch_delta = DEC_ZERO
            for m in m_list:
                q_m = Decimal(m["c_rec"]["qty"])
                batch_delta += -q_m if m["c_rec"]["side"] == "BUY" else q_m
            post_net = pre_net + batch_delta
            if abs(post_net) < abs(pre_net) or (
                pre_net == DEC_ZERO and post_net == DEC_ZERO and len(m_list) >= 2
            ):
                chosen_list = m_list
            elif pre_net != DEC_ZERO:
                # Fallback to deterministic strict imbalance-reducing subset
                opposing = [
                    m
                    for m in m_list
                    if (pre_net > DEC_ZERO and m["c_rec"]["side"] == "BUY")
                    or (pre_net < DEC_ZERO and m["c_rec"]["side"] == "SELL")
                ]
                opposing.sort(
                    key=lambda m: (
                        m["e_diff"],
                        m["price_diff_f"],
                        m["c_rec"]["exec_id"],
                        m["a_rec"]["exec_id"],
                    )
                )
                chosen_list = []
                cur_net = pre_net
                for m in opposing:
                    q_m = Decimal(m["c_rec"]["qty"])
                    d_m = -q_m if m["c_rec"]["side"] == "BUY" else q_m
                    if abs(cur_net + d_m) < abs(cur_net):
                        chosen_list.append(m)
                        cur_net += d_m
            else:
                chosen_list = []

            for m in chosen_list:
                merges.append(
                    _build_merge_item(m["c_rec"], m["a_rec"], 5, m["is_subpenny"], m["e_diff"])
                )

        return {
            "pending_rebuild": pending_rebuild,
            "tier1a_marker_done": tier1a_marker_done,
            "has_any_execs": has_any_execs,
            "merges": merges,
        }

    def heal_webull_cross_source_duplicates(
        self,
        *,
        defer_rebuild: bool = False,
        _startup_marker: bool = False,
    ) -> Dict[str, Any]:
        """Idempotent, crash-safe Webull cross-source self-healer merging unmerged `webull_csv`-only
        and `webull_api`-only duplicate execution twins across Tiers 0 / 1A / 1B / 1C / 0B / 1D / 2.
        Takes at most one verified `.pre-wb_cross_dedup.*.bak` backup per `JournalDB` session
        inside `BEGIN IMMEDIATE` when >= 1 merge is needed, prunes only healed `(account, date)` pairs
        from `webull_fee_attempted_dates_v1`, preserves finer CSV sub-penny prices, enforces flag-aware
        authentic timestamp repair + annotation/override re-anchoring, preserves `|placed=` onto
        `keep.raw_ref`, asserts strictly disjoint merge IDs, and re-points ALL aliases of `E_dup`
        with a zero-dangling-alias assertion."""
        conn_ro = self._connect()
        try:
            pre_plan = self._find_duplicate_webull_cross_source_plan(conn_ro)
        finally:
            conn_ro.close()

        needs_marker_stamp = bool(_startup_marker and not pre_plan.get("tier1a_marker_done"))

        if not pre_plan["merges"] and not pre_plan["pending_rebuild"] and not needs_marker_stamp:
            res_noop = {
                "healed_duplicates": 0,
                "tier0_placed_matches": 0,
                "tier0b_placed_fallback_matches": 0,
                "tier1_exec_time_matches": 0,
                "tier1a_exec_time_matches": 0,
                "tier1b_exec_time_matches": 0,
                "tier1c_subpenny_60s_matches": 0,
                "tier1d_amended_60s_matches": 0,
                "tier2_same_day_matches": 0,
                "subpenny_price_matches": 0,
                "rebuilt": False,
                "backup_path": None,
            }
            if _startup_marker:
                self.last_webull_dedup_heal = dict(res_noop)
            return res_noop

        healed_count = 0
        tier0_count = 0
        tier0b_count = 0
        tier1a_count = 0
        tier1b_count = 0
        tier1c_count = 0
        tier1d_count = 0
        tier2_count = 0
        subpenny_count = 0
        backup_path: Optional[str] = None
        needs_rebuild = False
        stamp_marker_after_rebuild = False

        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                plan = self._find_duplicate_webull_cross_source_plan(conn)
                merges = plan["merges"]
                marker_needed_now = bool(_startup_marker and not plan.get("tier1a_marker_done"))
                has_execs_now = bool(plan.get("has_any_execs"))

                if merges:
                    touched_eids = {
                        eid for m in merges for eid in (m["keep"]["exec_id"], m["dup"]["exec_id"])
                    }
                    if len(touched_eids) != 2 * len(merges):
                        raise RuntimeError(
                            f"Overlapping exec_ids detected in Webull cross-source dedup plan: "
                            f"{len(touched_eids)} unique vs {2 * len(merges)} expected"
                        )
                    if not self._wb_dedup_backup_taken_in_session:
                        bak_suffix = f"pre-wb_cross_dedup.{int(time.time())}.{secrets.token_hex(2)}.bak"
                        backup_path = self._create_verified_backup(conn, bak_suffix)
                        self._wb_dedup_backup_taken_in_session = True
                    ts_now = now_utc_iso()
                    time_reanchors: List[Tuple[str, str, str, str]] = []
                    touched_acct_dates: Set[Tuple[str, str]] = set()

                    for item in merges:
                        keep_eid = item["keep"]["exec_id"]
                        dup_eid = item["dup"]["exec_id"]
                        m_time = item.get("merged_time")
                        m_raw_ref = item.get("merged_raw_ref")

                        old_keep_et = str(item["keep"]["exec_time_et"] or "")
                        dup_et = str(item["dup"]["exec_time_et"] or "")
                        final_keep_et = str(m_time[1] or "") if m_time is not None else old_keep_et
                        if old_keep_et and final_keep_et and old_keep_et != final_keep_et:
                            time_reanchors.append(
                                (
                                    str(item["keep"].get("raw_account") or item["keep"]["account"]),
                                    str(item["keep"].get("raw_symbol") or item["keep"]["symbol"]),
                                    old_keep_et,
                                    final_keep_et,
                                )
                            )
                        if dup_et and final_keep_et and dup_et != final_keep_et:
                            time_reanchors.append(
                                (
                                    str(item["dup"].get("raw_account") or item["dup"]["account"]),
                                    str(item["dup"].get("raw_symbol") or item["dup"]["symbol"]),
                                    dup_et,
                                    final_keep_et,
                                )
                            )

                        if m_time is not None:
                            conn.execute(
                                """
                                UPDATE executions
                                   SET price = ?, commission = ?, fees = ?, fees_status = ?,
                                       exec_time_utc = ?, exec_time_et = ?, trade_date_et = ?,
                                       raw_ref = ?
                                 WHERE exec_id = ?
                                """,
                                (
                                    item["merged_price"],
                                    item["merged_comm"],
                                    item["merged_fees"],
                                    item["merged_fees_status"],
                                    m_time[0],
                                    m_time[1],
                                    m_time[2],
                                    m_raw_ref,
                                    keep_eid,
                                ),
                            )
                        else:
                            conn.execute(
                                """
                                UPDATE executions
                                   SET price = ?, commission = ?, fees = ?, fees_status = ?, raw_ref = ?
                                 WHERE exec_id = ?
                                """,
                                (
                                    item["merged_price"],
                                    item["merged_comm"],
                                    item["merged_fees"],
                                    item["merged_fees_status"],
                                    m_raw_ref,
                                    keep_eid,
                                ),
                            )
                        conn.execute(
                            "UPDATE OR IGNORE exec_aliases SET exec_id = ? WHERE exec_id = ?",
                            (keep_eid, dup_eid),
                        )
                        conn.execute(
                            "DELETE FROM exec_aliases WHERE exec_id = ?",
                            (dup_eid,),
                        )
                        cur_del = conn.execute("DELETE FROM executions WHERE exec_id = ?", (dup_eid,))
                        if int(cur_del.rowcount or 0) > 0:
                            healed_count += 1
                            touched_acct_dates.add((item["keep"]["account"], item["keep"]["trade_date_et"]))
                            touched_acct_dates.add((item["dup"]["account"], item["dup"]["trade_date_et"]))
                            if m_time is not None:
                                touched_acct_dates.add((item["keep"]["account"], m_time[2]))
                            t_id = item["tier"]
                            if t_id == 0:
                                tier0_count += 1
                            elif t_id == 1:
                                tier1a_count += 1
                            elif t_id == 2:
                                tier1b_count += 1
                            elif t_id == 3:
                                tier1c_count += 1
                            elif t_id == 4:
                                tier0b_count += 1
                            elif t_id == 6:
                                tier1d_count += 1
                            else:
                                tier2_count += 1
                            if item["is_subpenny"]:
                                subpenny_count += 1

                    if time_reanchors:
                        self._reanchor_annotations_and_overrides_on_time_repair(conn, time_reanchors)

                    dangling_row = conn.execute(
                        """
                        SELECT COUNT(*) AS c
                          FROM exec_aliases a
                          LEFT JOIN executions e ON e.exec_id = a.exec_id
                         WHERE e.exec_id IS NULL
                        """
                    ).fetchone()
                    dangling_cnt = int((dangling_row["c"] if dangling_row else 0) or 0)
                    if dangling_cnt != 0:
                        raise RuntimeError(
                            f"Dangling exec_aliases detected during Webull cross-source dedup heal: {dangling_cnt}"
                        )

                    prev_tot_row = conn.execute(
                        "SELECT meta_value FROM journal_meta WHERE meta_key = 'webull_dedup_healed_total'"
                    ).fetchone()
                    try:
                        prev_tot = int(prev_tot_row["meta_value"]) if prev_tot_row else 0
                    except (TypeError, ValueError):
                        prev_tot = 0
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc)
                        VALUES ('webull_dedup_healed_total', ?, ?)
                        """,
                        (str(prev_tot + healed_count), ts_now),
                    )
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc)
                        VALUES ('pending_wb_dedup_rebuild', '1', ?)
                        """,
                        (ts_now,),
                    )
                    if healed_count > 0 and touched_acct_dates:
                        self._prune_webull_fee_attempted_dates_in_tx(conn, touched_acct_dates, ts_now)
                    conn.execute("COMMIT;")
                    needs_rebuild = True
                    stamp_marker_after_rebuild = marker_needed_now
                elif marker_needed_now and not has_execs_now and not plan["pending_rebuild"]:
                    # Fresh empty DB: stamp one-time upgrade marker cleanly with zero rebuild and zero backup
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc)
                        VALUES ('webull_tier1a_self_heal_v1', '1', ?)
                        """,
                        (now_utc_iso(),),
                    )
                    conn.execute("COMMIT;")
                    needs_rebuild = False
                else:
                    conn.execute("ROLLBACK;")
                    needs_rebuild = bool(plan["pending_rebuild"]) or (marker_needed_now and has_execs_now)
                    stamp_marker_after_rebuild = marker_needed_now
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()

            did_rebuild = False
            if needs_rebuild and not defer_rebuild:
                self.rebuild_trades()
                did_rebuild = True
                if stamp_marker_after_rebuild:
                    conn_clr = self._connect()
                    try:
                        conn_clr.execute("BEGIN IMMEDIATE;")
                        conn_clr.execute(
                            """
                            INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc)
                            VALUES ('webull_tier1a_self_heal_v1', '1', ?)
                            """,
                            (now_utc_iso(),),
                        )
                        conn_clr.execute("COMMIT;")
                    except Exception:
                        try:
                            if conn_clr.in_transaction:
                                conn_clr.execute("ROLLBACK;")
                        except Exception:
                            pass
                        raise
                    finally:
                        conn_clr.close()

        tier1_total = tier1a_count + tier1b_count + tier1c_count + tier1d_count
        res_out = {
            "healed_duplicates": healed_count,
            "tier0_placed_matches": tier0_count,
            "tier0b_placed_fallback_matches": tier0b_count,
            "tier1_exec_time_matches": tier1_total,
            "tier1a_exec_time_matches": tier1a_count,
            "tier1b_exec_time_matches": tier1b_count,
            "tier1c_subpenny_60s_matches": tier1c_count,
            "tier1d_amended_60s_matches": tier1d_count,
            "tier2_same_day_matches": tier2_count,
            "subpenny_price_matches": subpenny_count,
            "rebuilt": did_rebuild,
            "backup_path": backup_path,
        }
        if _startup_marker or healed_count > 0:
            self.last_webull_dedup_heal = dict(res_out)
        return res_out

    def _heal_duplicate_webull_cross_source_on_startup(self) -> Dict[str, Any]:
        """Startup wrapper delegating to `heal_webull_cross_source_duplicates(defer_rebuild=False)`."""
        return self.heal_webull_cross_source_duplicates(defer_rebuild=False, _startup_marker=True)

    def rekey_account(self, old_account: str, new_account: str) -> Dict[str, Any]:
        """Atomically re-keys an existing account (e.g. 'WEBULL_DEFAULT' -> 'WEBULL_<8hex>'):
          1. Creates & verifies a backup snapshot first.
          2. Rewrites `executions.account`, `quarantined_fills.account`, `tos_day_snapshots.account`,
             `trade_annotations.account`, and `exec_aliases.source_key` account token.
          3. Rebuilds FIFO trades and relinks `trade_annotations.trade_id` cleanly so zero notes detach."""
        old_a = str(old_account or "").strip().upper()
        new_a = str(new_account or "").strip().upper()
        if not old_a or not new_a or old_a == new_a:
            return {"rekeyed": False, "moved_executions": 0}

        with self._write_lock:
            conn = self._connect()
            moved_execs = 0
            try:
                cnt_row = conn.execute(
                    "SELECT COUNT(*) AS c FROM executions WHERE account = ?", (old_a,)
                ).fetchone()
                cnt_old = int(cnt_row["c"] if cnt_row else 0)
                if cnt_old == 0:
                    return {"rekeyed": False, "moved_executions": 0}

                self._create_verified_backup(conn, f"pre_rekey_{old_a.lower()}.bak")

                conn.execute("BEGIN IMMEDIATE;")
                cur_e = conn.execute(
                    "UPDATE executions SET account = ? WHERE account = ?", (new_a, old_a)
                )
                moved_execs = int(cur_e.rowcount or 0)
                conn.execute(
                    "UPDATE quarantined_fills SET account = ? WHERE account = ?", (new_a, old_a)
                )
                conn.execute(
                    "UPDATE trade_annotations SET account = ? WHERE account = ?", (new_a, old_a)
                )
                conn.execute(
                    "UPDATE trade_overrides SET account = ? WHERE account = ?", (new_a, old_a)
                )
                conn.execute(
                    "UPDATE OR IGNORE ignored_tickers SET account_scope = ? WHERE UPPER(account_scope) = ?",
                    (new_a, old_a),
                )
                conn.execute(
                    "DELETE FROM ignored_tickers WHERE UPPER(account_scope) = ?",
                    (old_a,),
                )
                conn.execute(
                    "UPDATE ai_reviews SET account_filter = ? WHERE UPPER(account_filter) = ?",
                    (new_a, old_a),
                )
                conn.execute(
                    "DELETE FROM tos_day_snapshots WHERE account = ?", (old_a,)
                )

                # Rewrite account segment (index 1: `<prefix>|<account>|...`) in `exec_aliases.source_key`
                alias_rows = conn.execute(
                    """
                    SELECT a.source, a.source_key
                      FROM exec_aliases a
                      JOIN executions e ON e.exec_id = a.exec_id
                     WHERE e.account = ?
                    """,
                    (new_a,),
                ).fetchall()
                for ar in alias_rows:
                    src_a = ar["source"]
                    sk_old = str(ar["source_key"])
                    parts = sk_old.split("|")
                    if len(parts) >= 3 and parts[1] == old_a:
                        parts[1] = new_a
                        sk_new = "|".join(parts)
                        exists_new = conn.execute(
                            "SELECT 1 FROM exec_aliases WHERE source = ? AND source_key = ?",
                            (src_a, sk_new),
                        ).fetchone()
                        if exists_new:
                            conn.execute(
                                "DELETE FROM exec_aliases WHERE source = ? AND source_key = ?",
                                (src_a, sk_old),
                            )
                        else:
                            conn.execute(
                                "UPDATE exec_aliases SET source_key = ? WHERE source = ? AND source_key = ?",
                                (sk_new, src_a, sk_old),
                            )
                wm_row = conn.execute(
                    "SELECT meta_value FROM journal_meta WHERE meta_key = 'broker_sync_watermarks_v1'"
                ).fetchone()
                if wm_row and wm_row["meta_value"]:
                    try:
                        wm_doc = json.loads(str(wm_row["meta_value"]))
                    except Exception:
                        wm_doc = None
                    if isinstance(wm_doc, dict):
                        wm_changed = False
                        for wm_k in list(wm_doc.keys()):
                            if str(wm_k).strip().upper() in (old_a, new_a):
                                wm_doc.pop(wm_k, None)
                                wm_changed = True
                        if wm_changed:
                            if wm_doc:
                                conn.execute(
                                    """
                                    INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc)
                                    VALUES ('broker_sync_watermarks_v1', ?, ?)
                                    """,
                                    (json.dumps(wm_doc, separators=(",", ":")), now_utc_iso()),
                                )
                            else:
                                conn.execute(
                                    "DELETE FROM journal_meta WHERE meta_key = 'broker_sync_watermarks_v1'"
                                )
                conn.execute("COMMIT;")
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()

            self.rebuild_trades()

            # Relink `trade_annotations.trade_id` to new deterministic `trade_id`s by `(account, symbol, side, entry_time_et)`
            conn2 = self._connect()
            try:
                conn2.execute("BEGIN IMMEDIATE;")
                anns = conn2.execute(
                    "SELECT trade_id, account, symbol, side, entry_time_et, mae, mfe, tags_json, notes, updated_at_utc "
                    "FROM trade_annotations WHERE account = ?",
                    (new_a,),
                ).fetchall()
                for ann in anns:
                    hit_t = conn2.execute(
                        "SELECT trade_id FROM trades WHERE account = ? AND symbol = ? AND side = ? AND entry_time_et = ?",
                        (ann["account"], ann["symbol"], ann["side"], ann["entry_time_et"]),
                    ).fetchone()
                    if hit_t and hit_t["trade_id"] != ann["trade_id"]:
                        new_tid = hit_t["trade_id"]
                        conn2.execute("DELETE FROM trade_annotations WHERE trade_id = ?", (ann["trade_id"],))
                        conn2.execute(
                            """
                            INSERT OR REPLACE INTO trade_annotations (
                                trade_id, account, symbol, side, entry_time_et, mae, mfe, tags_json, notes, updated_at_utc
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                new_tid,
                                ann["account"],
                                ann["symbol"],
                                ann["side"],
                                ann["entry_time_et"],
                                ann["mae"],
                                ann["mfe"],
                                ann["tags_json"],
                                ann["notes"],
                                ann["updated_at_utc"],
                            ),
                        )
                conn2.execute("COMMIT;")
            except Exception:
                try:
                    conn2.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn2.close()

            return {"rekeyed": True, "moved_executions": moved_execs}

    # --------------------------------------------------------------------------
    # Execution Ingestion & Cross-Source In-Place Alias / Fee Upgrade
    # --------------------------------------------------------------------------

    def ingest_executions(
        self,
        executions: Sequence[Dict[str, Any]],
        quarantined: Sequence[Dict[str, Any]] = (),
        source_label: str = "tos_csv",
        target_ref: str = "",
        files_scanned: int = 0,
        warnings: Sequence[str] = (),
        file_hashes_to_record: Sequence[Tuple[str, str, int]] = (),
        cross_source_window_sec: int = 15,
        defer_rebuild: bool = False,
        skip_import_log: bool = False,
        pre_delete_exec_ids: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        """Ingests normalized execution dicts atomically using a two-pass batch matcher:
          Pass 1: Exact `(source, source_key)` deduplication + exact-price cross-source alias merge
                  across the entire batch first (so fuzzy matching never steals an exact candidate).
          Pass 2: Precision-aware ±1 ULP sub-penny matching (4-dp scale floor; `placed_utc ±2s` primary
                  / `±60s` fallback for Webull with strictly-finer price upgrade; `±15s` without price
                  mutation for Schwab/TOS) + ticker-rename collision detection + chronological inserts."""
        new_fills = 0
        skipped_fills = 0
        upgraded_fills = 0
        price_upgraded_fills = 0
        quarantined_added = 0
        local_warnings: List[str] = list(warnings)
        ts_now = now_utc_iso()

        def _is_webull_source(s_name: str) -> bool:
            return s_name.startswith("webull")

        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")

                if pre_delete_exec_ids:
                    for eid_del in pre_delete_exec_ids:
                        conn.execute("DELETE FROM executions WHERE exec_id = ?", (str(eid_del),))

                row_seq = conn.execute("SELECT COALESCE(MAX(source_seq), 0) AS m FROM executions").fetchone()
                next_seq = int(row_seq["m"] if row_seq else 0) + 1

                for q in quarantined:
                    q_qty_s = dec_str(to_decimal(q["qty"], DEC_ZERO), QTY_QUANT) or "0"
                    q_prc_s = dec_str(to_decimal(q["price"], DEC_ZERO), PRICE_QUANT) or "0"
                    q_raw = f"q1|{q['account']}|{q['exec_time_et']}|{q['symbol']}|{q['asset_type']}|{q['side']}|{q_qty_s}|{q_prc_s}|{q['reason']}"
                    qid = hashlib.sha256(q_raw.encode("utf-8")).hexdigest()
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO quarantined_fills (
                            quarantine_id, account, exec_time_et, trade_date_et, symbol,
                            asset_type, side, pos_effect, qty, price, reason, source, raw_ref
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            qid,
                            q["account"],
                            q["exec_time_et"],
                            q["trade_date_et"],
                            q["symbol"],
                            q["asset_type"],
                            q["side"],
                            q.get("pos_effect"),
                            q_qty_s,
                            q_prc_s,
                            q["reason"],
                            q.get("source", source_label),
                            q.get("raw_ref", ""),
                        ),
                    )
                    if cur.rowcount > 0:
                        quarantined_added += 1

                # Normalize batch fields once:
                # Pass 0: Exact `(source, source_key)` alias matches across the ENTIRE batch first so
                #         an un-aliased row can never steal an `exec_id` belonging to a later exact-aliased leg!
                # Pass 1: Cross-version `sc_tx1`/`sc_tx2` prefix fallback (1A-bis) + exact-price cross-source (1B)
                unmatched_pass1: List[Tuple[Dict[str, Any], str, str, str, str, str, Optional[str], Optional[str], str]] = []
                unmatched_pass2: List[Tuple[Dict[str, Any], str, str, str, str, str, Optional[str], Optional[str], str]] = []
                claimed_eids_by_src: Dict[str, set[str]] = collections.defaultdict(set)
                superseded_manual_expiry = 0
                time_repaired_fills = 0
                time_reanchors: List[Tuple[str, str, str, str]] = []
                wb_fee_attempt_prune_pairs: Set[Tuple[str, str]] = set()
                watermark_tried_prune_pairs: Set[Tuple[str, str]] = set()
                saw_any_webull = _is_webull_source(source_label)
                wb_csv_new_settled_dates_by_acct: Dict[str, set[str]] = collections.defaultdict(set)
                try:
                    settled_cutoff_2d_ing = (
                        dt.date.fromisoformat(now_et_date_str()) - dt.timedelta(days=2)
                    ).isoformat()
                except Exception:
                    settled_cutoff_2d_ing = ""

                for ex in executions:
                    src = str(ex.get("source") or source_label)
                    if _is_webull_source(src):
                        saw_any_webull = True
                    src_key = str(ex["source_key"])
                    qty_s = dec_str(to_decimal(ex["qty"]), QTY_QUANT) or "0"
                    price_s = dec_str(to_decimal(ex["price"]), PRICE_QUANT) or "0"
                    mult_s = dec_str(to_decimal(ex.get("multiplier", DEC_ONE)), QTY_QUANT) or "1"
                    comm_dec = to_decimal(ex.get("commission"))
                    fees_dec = to_decimal(ex.get("fees"))
                    comm_s = dec_str(comm_dec, FEE_QUANT) if comm_dec is not None else None
                    fees_s = dec_str(fees_dec, FEE_QUANT) if fees_dec is not None else None
                    f_status = str(ex.get("fees_status") or ("final" if comm_s is not None else "provisional"))

                    # Auto-supersede synthetic `manual_expiry` on (account, symbol) if a real broker $0 TO CLOSE option fill arrives
                    if (
                        src != "manual_expiry"
                        and str(ex.get("asset_type") or "").upper() == "OPTION"
                        and str(ex.get("pos_effect") or "").strip().upper() == "TO CLOSE"
                        and Decimal(price_s) == DEC_ZERO
                    ):
                        me_rows = conn.execute(
                            "SELECT exec_id FROM executions WHERE account = ? AND symbol = ? AND source = 'manual_expiry'",
                            (ex["account"], ex["symbol"]),
                        ).fetchall()
                        for mr in me_rows:
                            conn.execute("DELETE FROM exec_aliases WHERE exec_id = ?", (mr["exec_id"],))
                            conn.execute("DELETE FROM executions WHERE exec_id = ?", (mr["exec_id"],))
                            superseded_manual_expiry += 1

                    # 1A. Existing exact alias for (src, src_key)
                    existing_alias = conn.execute(
                        "SELECT exec_id FROM exec_aliases WHERE source = ? AND source_key = ?",
                        (src, src_key),
                    ).fetchone()
                    if existing_alias is not None:
                        eid = str(existing_alias["exec_id"])
                        claimed_eids_by_src[src].add(eid)
                        cur_ex = conn.execute(
                            """
                            SELECT account, symbol, source, fees_status, price, commission, fees,
                                   raw_ref, exec_time_utc, exec_time_et, trade_date_et
                              FROM executions
                             WHERE exec_id = ?
                            """,
                            (eid,),
                        ).fetchone()
                        did_upg = False
                        if cur_ex:
                            cur_tot_fee = (to_decimal(cur_ex["commission"], DEC_ZERO) or DEC_ZERO) + (
                                to_decimal(cur_ex["fees"], DEC_ZERO) or DEC_ZERO
                            )
                            inc_tot_fee = (comm_dec if comm_dec is not None else DEC_ZERO) + (
                                fees_dec if fees_dec is not None else DEC_ZERO
                            )
                            can_sc_settled_upg = (
                                src == "schwab_tx"
                                and cur_ex["source"] == "schwab_tx"
                                and cur_tot_fee == DEC_ZERO
                                and inc_tot_fee > DEC_ZERO
                                and conn.execute(
                                    "SELECT 1 FROM exec_aliases WHERE exec_id = ? AND source != 'schwab_tx' LIMIT 1",
                                    (eid,),
                                ).fetchone() is None
                            )
                            if (f_status == "final" and cur_ex["fees_status"] == "provisional") or can_sc_settled_upg:
                                conn.execute(
                                    "UPDATE executions SET commission = ?, fees = ?, fees_status = 'final' WHERE exec_id = ?",
                                    (
                                        comm_s if comm_s is not None else "0",
                                        fees_s if fees_s is not None else "0",
                                        eid,
                                    ),
                                )
                                upgraded_fills += 1
                                did_upg = True
                                if src == "webull_api":
                                    wb_fee_attempt_prune_pairs.add((str(cur_ex["account"]), str(cur_ex["trade_date_et"])))
                                    wb_fee_attempt_prune_pairs.add((str(ex["account"]), str(ex["trade_date_et"])))
                            elif (
                                src == "webull_api"
                                and f_status == "provisional"
                                and cur_ex["fees_status"] == "provisional"
                                and (comm_s is not None or fees_s is not None)
                                and cur_ex["commission"] is None
                                and cur_ex["fees"] is None
                            ):
                                conn.execute(
                                    "UPDATE executions SET commission = ?, fees = ? WHERE exec_id = ?",
                                    (
                                        comm_s if comm_s is not None else "0",
                                        fees_s if fees_s is not None else "0",
                                        eid,
                                    ),
                                )
                                upgraded_fills += 1
                                did_upg = True
                                wb_fee_attempt_prune_pairs.add((str(cur_ex["account"]), str(cur_ex["trade_date_et"])))
                                wb_fee_attempt_prune_pairs.add((str(ex["account"]), str(ex["trade_date_et"])))

                            # Refresh `raw_ref` on Webull API alias hit so pre-existing `E_api` rows
                            # pick up missing `|placed=` and updated `|ft=update` tags before post-ingest heal.
                            if src == "webull_api":
                                cur_rr = str(cur_ex["raw_ref"] or "")
                                new_rr = cur_rr
                                inc_placed = _extract_placed_utc_from_raw_ref(ex.get("raw_ref"))
                                if inc_placed and _extract_placed_utc_from_raw_ref(new_rr) is None:
                                    new_rr = f"{new_rr}|placed={inc_placed}"
                                has_csv_on_row = (
                                    conn.execute(
                                        "SELECT 1 FROM exec_aliases WHERE exec_id = ? AND source = 'webull_csv' LIMIT 1",
                                        (eid,),
                                    ).fetchone()
                                    is not None
                                )
                                if not has_csv_on_row:
                                    inc_ft_upd = _has_webull_update_time_fallback(ex.get("raw_ref"))
                                    cur_ft_upd = _has_webull_update_time_fallback(new_rr)
                                    cur_ts_utc = str(cur_ex["exec_time_utc"] or "")
                                    inc_ts_utc = str(ex.get("exec_time_utc") or "")
                                    if inc_ft_upd and not cur_ft_upd:
                                        if cur_ts_utc == inc_ts_utc:
                                            new_rr = f"{new_rr}|ft=update"
                                    elif not inc_ft_upd and cur_ft_upd:
                                        new_rr = new_rr.replace("|ft=update", "")
                                        if inc_ts_utc and cur_ts_utc != inc_ts_utc:
                                            old_et_1a = str(cur_ex["exec_time_et"] or "")
                                            new_et_1a = str(ex["exec_time_et"] or "")
                                            if old_et_1a and new_et_1a and old_et_1a != new_et_1a:
                                                time_reanchors.append(
                                                    (str(cur_ex["account"]), str(cur_ex["symbol"]), old_et_1a, new_et_1a)
                                                )
                                            conn.execute(
                                                """
                                                UPDATE executions
                                                   SET exec_time_utc = ?, exec_time_et = ?, trade_date_et = ?, raw_ref = ?
                                                 WHERE exec_id = ?
                                                """,
                                                (
                                                    inc_ts_utc,
                                                    ex["exec_time_et"],
                                                    ex["trade_date_et"],
                                                    new_rr,
                                                    eid,
                                                ),
                                            )
                                            time_repaired_fills += 1
                                            did_upg = True
                                            cur_rr = new_rr
                                if new_rr != cur_rr:
                                    conn.execute(
                                        "UPDATE executions SET raw_ref = ? WHERE exec_id = ?",
                                        (new_rr, eid),
                                    )
                        if (
                            cur_ex
                            and _is_webull_source(src)
                            and _decimal_frac_scale(price_s) > _decimal_frac_scale(cur_ex["price"])
                            and (
                                _prices_match_ulp(cur_ex["price"], price_s, min_scale=4)
                                or (
                                    (
                                        src == "webull_csv"
                                        or conn.execute(
                                            "SELECT 1 FROM exec_aliases WHERE exec_id = ? AND source = 'webull_csv' LIMIT 1",
                                            (eid,),
                                        ).fetchone()
                                        is None
                                    )
                                    and _webull_prices_match_placed_tier(price_s, cur_ex["price"], True, False)
                                )
                            )
                        ):
                            conn.execute("UPDATE executions SET price = ? WHERE exec_id = ?", (price_s, eid))
                            price_upgraded_fills += 1
                            did_upg = True
                        if not did_upg:
                            skipped_fills += 1
                        continue

                    unmatched_pass1.append((ex, src, src_key, qty_s, price_s, mult_s, comm_s, fees_s, f_status))

                for ex, src, src_key, qty_s, price_s, mult_s, comm_s, fees_s, f_status in unmatched_pass1:
                    # 1A-bis. Cross-version / shifted-index Schwab transaction prefix fallback (`sc_tx1` <-> `sc_tx2`)
                    if src == "schwab_tx":
                        parsed_sc = _parse_sc_tx_source_key(src_key)
                        if parsed_sc is not None:
                            _, sc_acct_k, sc_act_id, _ = parsed_sc
                            p1_lo = f"sc_tx1|{sc_acct_k}|{sc_act_id}|"
                            p1_hi = p1_lo + "\uffff"
                            p2_lo = f"sc_tx2|{sc_acct_k}|{sc_act_id}|"
                            p2_hi = p2_lo + "\uffff"
                            sc_cands = conn.execute(
                                """
                                SELECT DISTINCT e.exec_id, e.source, e.exec_time_utc, e.price,
                                       e.commission, e.fees, e.fees_status, e.source_seq
                                  FROM exec_aliases a
                                  JOIN executions e ON e.exec_id = a.exec_id
                                 WHERE a.source = 'schwab_tx'
                                   AND ((a.source_key >= ? AND a.source_key < ?)
                                        OR (a.source_key >= ? AND a.source_key < ?))
                                   AND e.account = ?
                                   AND e.symbol = ?
                                   AND e.asset_type = ?
                                   AND e.side = ?
                                   AND e.qty = ?
                                 ORDER BY ABS(julianday(e.exec_time_utc) - julianday(?)) ASC,
                                          e.source_seq ASC, e.exec_id ASC
                                """,
                                (
                                    p1_lo,
                                    p1_hi,
                                    p2_lo,
                                    p2_hi,
                                    ex["account"],
                                    ex["symbol"],
                                    ex["asset_type"],
                                    ex["side"],
                                    qty_s,
                                    ex["exec_time_utc"],
                                ),
                            ).fetchall()
                            sc_hit = None
                            for rc in sc_cands:
                                r_eid = str(rc["exec_id"])
                                if r_eid in claimed_eids_by_src[src]:
                                    continue
                                if rc["price"] == price_s or _prices_match_ulp(rc["price"], price_s, min_scale=4):
                                    sc_hit = rc
                                    break
                            if sc_hit is not None:
                                eid = str(sc_hit["exec_id"])
                                claimed_eids_by_src[src].add(eid)
                                conn.execute(
                                    "INSERT OR IGNORE INTO exec_aliases (source, source_key, exec_id, created_at_utc) VALUES (?, ?, ?, ?)",
                                    (src, src_key, eid, ts_now),
                                )
                                hit_tot_fee = (to_decimal(sc_hit["commission"], DEC_ZERO) or DEC_ZERO) + (
                                    to_decimal(sc_hit["fees"], DEC_ZERO) or DEC_ZERO
                                )
                                inc_tot_fee = (to_decimal(comm_s, DEC_ZERO) or DEC_ZERO) + (
                                    to_decimal(fees_s, DEC_ZERO) or DEC_ZERO
                                )
                                can_sc_settled_upg = (
                                    sc_hit["source"] == "schwab_tx"
                                    and hit_tot_fee == DEC_ZERO
                                    and inc_tot_fee > DEC_ZERO
                                    and conn.execute(
                                        "SELECT 1 FROM exec_aliases WHERE exec_id = ? AND source != 'schwab_tx' LIMIT 1",
                                        (eid,),
                                    ).fetchone() is None
                                )
                                if (f_status == "final" and sc_hit["fees_status"] == "provisional") or can_sc_settled_upg:
                                    conn.execute(
                                        "UPDATE executions SET commission = ?, fees = ?, fees_status = 'final' WHERE exec_id = ?",
                                        (comm_s or "0", fees_s or "0", eid),
                                    )
                                    upgraded_fills += 1
                                else:
                                    skipped_fills += 1
                                continue

                    # Webull cross-source matching always goes directly to Pass 2's Two-Tier matcher
                    # (Tier 0 placed_utc +-2s before Tier 1 exec_time +-60s) so an exact-price fill
                    # from an adjacent scale-in order 20s away can never steal a sub-penny CSV fill's partner.
                    if _is_webull_source(src):
                        unmatched_pass2.append((ex, src, src_key, qty_s, price_s, mult_s, comm_s, fees_s, f_status))
                        continue

                    # 1B. Exact-price cross-source match (non-Webull sources)
                    ex_utc_dt = dt.datetime.strptime(ex["exec_time_utc"], "%Y-%m-%dT%H:%M:%SZ")
                    low_utc = (ex_utc_dt - dt.timedelta(seconds=cross_source_window_sec)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    high_utc = (ex_utc_dt + dt.timedelta(seconds=cross_source_window_sec)).strftime("%Y-%m-%dT%H:%M:%SZ")

                    exact_cands = conn.execute(
                        """
                        SELECT e.exec_id, e.exec_time_utc, e.fees_status, e.commission, e.fees, e.raw_ref
                          FROM executions e
                         WHERE e.account = ?
                           AND e.symbol = ?
                           AND e.asset_type = ?
                           AND e.side = ?
                           AND e.qty = ?
                           AND e.price = ?
                           AND e.source != 'manual_expiry'
                           AND e.exec_time_utc BETWEEN ? AND ?
                           AND NOT EXISTS (
                               SELECT 1 FROM exec_aliases a
                                WHERE a.exec_id = e.exec_id AND a.source = ?
                           )
                         ORDER BY ABS(julianday(e.exec_time_utc) - julianday(?)) ASC,
                                  e.source_seq ASC, e.exec_id ASC
                         LIMIT 20
                        """,
                        (
                            ex["account"],
                            ex["symbol"],
                            ex["asset_type"],
                            ex["side"],
                            qty_s,
                            price_s,
                            low_utc,
                            high_utc,
                            src,
                            ex["exec_time_utc"],
                        ),
                    ).fetchall()
                    exact_cand = next(
                        (r for r in exact_cands if str(r["exec_id"]) not in claimed_eids_by_src[src]),
                        None,
                    )

                    if exact_cand is not None:
                        matched_eid = str(exact_cand["exec_id"])
                        claimed_eids_by_src[src].add(matched_eid)
                        conn.execute(
                            "INSERT INTO exec_aliases (source, source_key, exec_id, created_at_utc) VALUES (?, ?, ?, ?)",
                            (src, src_key, matched_eid, ts_now),
                        )
                        if f_status == "final" and exact_cand["fees_status"] == "provisional":
                            conn.execute(
                                "UPDATE executions SET commission = ?, fees = ?, fees_status = 'final' WHERE exec_id = ?",
                                (comm_s or "0", fees_s or "0", matched_eid),
                            )
                            upgraded_fills += 1
                        else:
                            skipped_fills += 1
                        continue

                    unmatched_pass2.append((ex, src, src_key, qty_s, price_s, mult_s, comm_s, fees_s, f_status))

                # Pass 2A (Webull global bipartite / Tier-0 lookahead reservation):
                # Evaluate all incoming Webull rows in `unmatched_pass2` against existing DB candidates using
                # the shared `_match_webull_cross_source_tier` classifier (Tier 0 -> Tier 1A -> Tier 1B ->
                # 1-to-1 unique Tier 1C) so online batch order matches offline bipartite ranking.
                prematched_wb: Dict[int, sqlite3.Row] = {}
                wb_distinct_srcs: set[str] = set()
                wb_groups: Dict[
                    Tuple[str, str, str, str, str, str],
                    List[Tuple[int, Dict[str, Any], str, dt.datetime, Optional[dt.datetime], Decimal, bool, bool]],
                ] = collections.defaultdict(list)
                for idx_p2, (ex, src, src_key, qty_s, price_s, mult_s, comm_s, fees_s, f_status) in enumerate(unmatched_pass2):
                    if not _is_webull_source(src):
                        continue
                    wb_distinct_srcs.add(src)
                    ex_utc_dt = dt.datetime.strptime(ex["exec_time_utc"], "%Y-%m-%dT%H:%M:%SZ")
                    placed_utc_s = _resolve_webull_placed_utc(
                        ex.get("raw_ref"), src_key if src == "webull_csv" else None
                    )
                    try:
                        placed_dt = (
                            dt.datetime.strptime(placed_utc_s, "%Y-%m-%dT%H:%M:%SZ")
                            if placed_utc_s
                            else None
                        )
                    except ValueError:
                        placed_dt = None
                    gk_wb = (src, ex["account"], ex["symbol"], ex["asset_type"], ex["side"], qty_s)
                    wb_groups[gk_wb].append(
                        (
                            idx_p2,
                            ex,
                            price_s,
                            ex_utc_dt,
                            placed_dt,
                            Decimal(str(price_s)),
                            _has_webull_placed_time_fallback(ex.get("raw_ref")),
                            _has_webull_update_time_fallback(ex.get("raw_ref")),
                        )
                    )

                max_wb_span_sec = 14 * 86400.0
                for (g_src, g_acct, g_sym, g_at, g_side, g_qty), g_entries in wb_groups.items():
                    min_dt = min(ent[3] for ent in g_entries)
                    max_dt = max(ent[3] for ent in g_entries)
                    wide_low = (min_dt - dt.timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    wide_high = (max_dt + dt.timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    grp_cands = conn.execute(
                        """
                        SELECT e.exec_id, e.exec_time_utc, e.exec_time_et, e.trade_date_et,
                               e.price, e.fees_status, e.commission, e.fees, e.raw_ref, e.source_seq,
                               EXISTS (
                                   SELECT 1 FROM exec_aliases aw
                                    WHERE aw.exec_id = e.exec_id AND aw.source = 'webull_api'
                               ) AS has_wb_api_alias,
                               (
                                   SELECT ac2.source_key FROM exec_aliases ac2
                                    WHERE ac2.exec_id = e.exec_id AND ac2.source = 'webull_csv'
                                    LIMIT 1
                               ) AS csv_source_key
                          FROM executions e
                         WHERE e.account = ?
                           AND e.symbol = ?
                           AND e.asset_type = ?
                           AND e.side = ?
                           AND e.qty = ?
                           AND e.source != 'manual_expiry'
                           AND e.exec_time_utc BETWEEN ? AND ?
                           AND NOT EXISTS (
                               SELECT 1 FROM exec_aliases a
                                WHERE a.exec_id = e.exec_id AND a.source = ?
                           )
                         ORDER BY e.source_seq ASC, e.exec_id ASC
                        """,
                        (g_acct, g_sym, g_at, g_side, g_qty, wide_low, wide_high, g_src),
                    ).fetchall()
                    if not grp_cands:
                        continue

                    inc_is_csv_only = g_src == "webull_csv"
                    parsed_cands: List[
                        Tuple[sqlite3.Row, str, dt.datetime, Optional[dt.datetime], Decimal, bool, bool, bool]
                    ] = []
                    for rc in grp_cands:
                        rc_eid = str(rc["exec_id"])
                        if rc_eid in claimed_eids_by_src[g_src]:
                            continue
                        rc_e_dt = _parse_utc_naive_dt_safe(rc["exec_time_utc"])
                        if rc_e_dt is None:
                            continue
                        try:
                            rc_prc_d = Decimal(str(rc["price"]))
                        except Exception:
                            continue
                        rc_placed_s = _resolve_webull_placed_utc(rc["raw_ref"], rc["csv_source_key"])
                        rc_p_dt = _parse_utc_naive_dt_safe(rc_placed_s) if rc_placed_s else None
                        parsed_cands.append(
                            (
                                rc,
                                rc_eid,
                                rc_e_dt,
                                rc_p_dt,
                                rc_prc_d,
                                not bool(rc["has_wb_api_alias"]),
                                _has_webull_placed_time_fallback(rc["raw_ref"]),
                                _has_webull_update_time_fallback(rc["raw_ref"]),
                            )
                        )
                    if not parsed_cands:
                        continue

                    # Tiers 0 / 1A / 1B greedy reservation first
                    wb_edges: List[Tuple[Tuple[int, float, float, int, int, str], int, sqlite3.Row, str]] = []
                    for batch_idx, _ex_g, price_s_g, ex_dt_g, p_dt_g, inc_prc_d, inc_ft_p, inc_ft_u in g_entries:
                        for rc, rc_eid, rc_e_dt, rc_p_dt, rc_prc_d, cand_is_csv_only, rc_ft_p, rc_ft_u in parsed_cands:
                            e_diff = abs((rc_e_dt - ex_dt_g).total_seconds())
                            if e_diff > max_wb_span_sec:
                                continue
                            p_diff = (
                                abs((rc_p_dt - p_dt_g).total_seconds())
                                if (p_dt_g is not None and rc_p_dt is not None)
                                else None
                            )
                            tier_hit = _match_webull_cross_source_tier(
                                rc["price"],
                                price_s_g,
                                cand_is_csv_only,
                                inc_is_csv_only,
                                e_diff,
                                p_diff,
                                ft_is_placed_fallback=(inc_ft_p or rc_ft_p),
                                ft_is_update_fallback=(inc_ft_u or rc_ft_u),
                                allow_tier1c=False,
                            )
                            if tier_hit is not None:
                                tier_rank, t_diff = tier_hit
                                price_diff_f = float(abs(rc_prc_d - inc_prc_d))
                                rk = (tier_rank, t_diff, price_diff_f, int(rc["source_seq"]), batch_idx, rc_eid)
                                wb_edges.append((rk, batch_idx, rc, rc_eid))

                    wb_edges.sort(key=lambda x: x[0])
                    for _, batch_idx, rc, rc_eid in wb_edges:
                        if batch_idx in prematched_wb or rc_eid in claimed_eids_by_src[g_src]:
                            continue
                        prematched_wb[batch_idx] = rc
                        claimed_eids_by_src[g_src].add(rc_eid)

                    # Flag-aware Tier 1C (rank 3, e_diff <= 60s): require 1-to-1 uniqueness across
                    # BOTH unclaimed SQLite candidates AND unreserved incoming batch items in this cell.
                    rem_entries = [ent for ent in g_entries if ent[0] not in prematched_wb]
                    rem_cands = [cand for cand in parsed_cands if cand[1] not in claimed_eids_by_src[g_src]]
                    if rem_entries and rem_cands:
                        t1c_edges: List[Tuple[int, sqlite3.Row, str]] = []
                        t1c_inc_deg: Dict[int, int] = collections.Counter()
                        t1c_cand_deg: Dict[str, int] = collections.Counter()
                        for batch_idx, _ex_g, price_s_g, ex_dt_g, p_dt_g, _inc_prc_d, inc_ft_p, inc_ft_u in rem_entries:
                            inc_td_g = str(_ex_g["trade_date_et"] or "").strip()
                            for rc, rc_eid, rc_e_dt, rc_p_dt, _rc_prc_d, cand_is_csv_only, rc_ft_p, rc_ft_u in rem_cands:
                                if inc_is_csv_only == cand_is_csv_only:
                                    continue
                                e_diff = abs((rc_e_dt - ex_dt_g).total_seconds())
                                if e_diff > 60.0:
                                    continue
                                rc_td = str(rc["trade_date_et"] or "").strip()
                                if inc_is_csv_only:
                                    c_dt_1c, c_pdt_1c, c_td_1c, c_ft_p_1c = ex_dt_g, p_dt_g, inc_td_g, inc_ft_p
                                    a_dt_1c, a_pdt_1c, a_td_1c, a_ft_u_1c = rc_e_dt, rc_p_dt, rc_td, rc_ft_u
                                else:
                                    c_dt_1c, c_pdt_1c, c_td_1c, c_ft_p_1c = rc_e_dt, rc_p_dt, rc_td, rc_ft_p
                                    a_dt_1c, a_pdt_1c, a_td_1c, a_ft_u_1c = ex_dt_g, p_dt_g, inc_td_g, inc_ft_u
                                if not _webull_tier1c_causality_ok(
                                    c_dt_1c,
                                    c_pdt_1c,
                                    c_td_1c,
                                    c_ft_p_1c,
                                    a_dt_1c,
                                    a_pdt_1c,
                                    a_td_1c,
                                    a_ft_u_1c,
                                ):
                                    continue
                                p_diff = (
                                    abs((rc_p_dt - p_dt_g).total_seconds())
                                    if (p_dt_g is not None and rc_p_dt is not None)
                                    else None
                                )
                                tier_hit = _match_webull_cross_source_tier(
                                    rc["price"],
                                    price_s_g,
                                    cand_is_csv_only,
                                    inc_is_csv_only,
                                    e_diff,
                                    p_diff,
                                    ft_is_placed_fallback=(inc_ft_p or rc_ft_p),
                                    ft_is_update_fallback=(inc_ft_u or rc_ft_u),
                                    allow_tier1c=True,
                                )
                                if tier_hit is not None and tier_hit[0] == 3:
                                    t1c_edges.append((batch_idx, rc, rc_eid))
                                    t1c_inc_deg[batch_idx] += 1
                                    t1c_cand_deg[rc_eid] += 1
                        for batch_idx, rc, rc_eid in t1c_edges:
                            if t1c_inc_deg[batch_idx] == 1 and t1c_cand_deg[rc_eid] == 1:
                                prematched_wb[batch_idx] = rc
                                claimed_eids_by_src[g_src].add(rc_eid)

                # Pass 2B: Apply Webull bipartite matches + Schwab/TOS ULP matching, then insert chronologically
                for idx_p2, (ex, src, src_key, qty_s, price_s, mult_s, comm_s, fees_s, f_status) in enumerate(unmatched_pass2):
                    is_wb = _is_webull_source(src)
                    ex_utc_dt = dt.datetime.strptime(ex["exec_time_utc"], "%Y-%m-%dT%H:%M:%SZ")
                    placed_utc_s = _resolve_webull_placed_utc(
                        ex.get("raw_ref"), src_key if src == "webull_csv" else None
                    )
                    try:
                        placed_dt = (
                            dt.datetime.strptime(placed_utc_s, "%Y-%m-%dT%H:%M:%SZ")
                            if placed_utc_s
                            else None
                        )
                    except ValueError:
                        placed_dt = None

                    if is_wb:
                        if idx_p2 in prematched_wb:
                            best_cand = prematched_wb[idx_p2]
                        elif len(wb_distinct_srcs) > 1:
                            # Mixed webull_csv + webull_api in one batch: check rows inserted earlier in this batch
                            # (defer any Tier 1C ties to post-ingest offline heal for full global uniqueness).
                            wide_low = (ex_utc_dt - dt.timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%SZ")
                            wide_high = (ex_utc_dt + dt.timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%SZ")
                            raw_cands = conn.execute(
                                """
                                SELECT e.exec_id, e.exec_time_utc, e.exec_time_et, e.trade_date_et,
                                       e.price, e.fees_status, e.commission, e.fees, e.raw_ref, e.source_seq,
                                       EXISTS (
                                           SELECT 1 FROM exec_aliases aw
                                            WHERE aw.exec_id = e.exec_id AND aw.source = 'webull_api'
                                       ) AS has_wb_api_alias,
                                       (
                                           SELECT ac2.source_key FROM exec_aliases ac2
                                            WHERE ac2.exec_id = e.exec_id AND ac2.source = 'webull_csv'
                                            LIMIT 1
                                       ) AS csv_source_key
                                  FROM executions e
                                 WHERE e.account = ?
                                   AND e.symbol = ?
                                   AND e.asset_type = ?
                                   AND e.side = ?
                                   AND e.qty = ?
                                   AND e.source != 'manual_expiry'
                                   AND e.exec_time_utc BETWEEN ? AND ?
                                   AND NOT EXISTS (
                                       SELECT 1 FROM exec_aliases a
                                        WHERE a.exec_id = e.exec_id AND a.source = ?
                                   )
                                 ORDER BY e.source_seq ASC, e.exec_id ASC
                                """,
                                (
                                    ex["account"],
                                    ex["symbol"],
                                    ex["asset_type"],
                                    ex["side"],
                                    qty_s,
                                    wide_low,
                                    wide_high,
                                    src,
                                ),
                            ).fetchall()
                            inc_is_csv_only = src == "webull_csv"
                            inc_price_d = Decimal(str(price_s))
                            inc_ft_p = _has_webull_placed_time_fallback(ex.get("raw_ref"))
                            inc_ft_u = _has_webull_update_time_fallback(ex.get("raw_ref"))
                            best_cand = None
                            best_rank: Optional[Tuple[int, float, float, int]] = None
                            for rc in raw_cands:
                                if str(rc["exec_id"]) in claimed_eids_by_src[src]:
                                    continue
                                cand_is_csv_only = not bool(rc["has_wb_api_alias"])
                                rc_e_dt = _parse_utc_naive_dt_safe(rc["exec_time_utc"])
                                if rc_e_dt is None:
                                    continue
                                try:
                                    price_diff_f = float(abs(Decimal(str(rc["price"])) - inc_price_d))
                                except Exception:
                                    continue
                                e_diff = abs((rc_e_dt - ex_utc_dt).total_seconds())
                                rc_placed_s = _resolve_webull_placed_utc(rc["raw_ref"], rc["csv_source_key"])
                                p_diff = None
                                if placed_dt is not None and rc_placed_s:
                                    rc_p_dt = _parse_utc_naive_dt_safe(rc_placed_s)
                                    if rc_p_dt is not None:
                                        p_diff = abs((rc_p_dt - placed_dt).total_seconds())
                                tier_hit = _match_webull_cross_source_tier(
                                    rc["price"],
                                    price_s,
                                    cand_is_csv_only,
                                    inc_is_csv_only,
                                    e_diff,
                                    p_diff,
                                    ft_is_placed_fallback=(inc_ft_p or _has_webull_placed_time_fallback(rc["raw_ref"])),
                                    ft_is_update_fallback=(inc_ft_u or _has_webull_update_time_fallback(rc["raw_ref"])),
                                    allow_tier1c=False,
                                )
                                if tier_hit is not None:
                                    tier_rank, t_diff = tier_hit
                                    rk = (tier_rank, t_diff, price_diff_f, int(rc["source_seq"]))
                                    if best_rank is None or rk < best_rank:
                                        best_rank = rk
                                        best_cand = rc
                        else:
                            best_cand = None
                    else:
                        low_utc = (ex_utc_dt - dt.timedelta(seconds=cross_source_window_sec)).strftime("%Y-%m-%dT%H:%M:%SZ")
                        high_utc = (ex_utc_dt + dt.timedelta(seconds=cross_source_window_sec)).strftime("%Y-%m-%dT%H:%M:%SZ")
                        raw_cands = conn.execute(
                            """
                            SELECT e.exec_id, e.exec_time_utc, e.price, e.fees_status, e.raw_ref, e.source_seq
                              FROM executions e
                             WHERE e.account = ?
                               AND e.symbol = ?
                               AND e.asset_type = ?
                               AND e.side = ?
                               AND e.qty = ?
                               AND e.source != 'manual_expiry'
                               AND e.exec_time_utc BETWEEN ? AND ?
                               AND NOT EXISTS (
                                   SELECT 1 FROM exec_aliases a
                                    WHERE a.exec_id = e.exec_id AND a.source = ?
                               )
                             ORDER BY ABS(julianday(e.exec_time_utc) - julianday(?)) ASC,
                                      e.source_seq ASC, e.exec_id ASC
                            """,
                            (
                                ex["account"],
                                ex["symbol"],
                                ex["asset_type"],
                                ex["side"],
                                qty_s,
                                low_utc,
                                high_utc,
                                src,
                                ex["exec_time_utc"],
                            ),
                        ).fetchall()
                        best_cand = None
                        for rc in raw_cands:
                            if str(rc["exec_id"]) in claimed_eids_by_src[src]:
                                continue
                            if _prices_match_ulp(rc["price"], price_s, min_scale=4):
                                best_cand = rc
                                break

                    if best_cand is not None:
                        matched_eid = str(best_cand["exec_id"])
                        claimed_eids_by_src[src].add(matched_eid)
                        conn.execute(
                            "INSERT INTO exec_aliases (source, source_key, exec_id, created_at_utc) VALUES (?, ?, ?, ?)",
                            (src, src_key, matched_eid, ts_now),
                        )
                        did_any_upg = False
                        if f_status == "final" and best_cand["fees_status"] == "provisional":
                            conn.execute(
                                "UPDATE executions SET commission = ?, fees = ?, fees_status = 'final' WHERE exec_id = ?",
                                (
                                    comm_s if comm_s is not None else "0",
                                    fees_s if fees_s is not None else "0",
                                    matched_eid,
                                ),
                            )
                            upgraded_fills += 1
                            did_any_upg = True
                            if src == "webull_api":
                                if "trade_date_et" in best_cand.keys() and best_cand["trade_date_et"]:
                                    wb_fee_attempt_prune_pairs.add((str(ex["account"]), str(best_cand["trade_date_et"])))
                                wb_fee_attempt_prune_pairs.add((str(ex["account"]), str(ex["trade_date_et"])))
                        elif (
                            src == "webull_api"
                            and f_status == "provisional"
                            and best_cand["fees_status"] == "provisional"
                            and (comm_s is not None or fees_s is not None)
                            and best_cand["commission"] is None
                            and best_cand["fees"] is None
                        ):
                            conn.execute(
                                "UPDATE executions SET commission = ?, fees = ? WHERE exec_id = ?",
                                (
                                    comm_s if comm_s is not None else "0",
                                    fees_s if fees_s is not None else "0",
                                    matched_eid,
                                ),
                            )
                            upgraded_fills += 1
                            did_any_upg = True
                            if "trade_date_et" in best_cand.keys() and best_cand["trade_date_et"]:
                                wb_fee_attempt_prune_pairs.add((str(ex["account"]), str(best_cand["trade_date_et"])))
                            wb_fee_attempt_prune_pairs.add((str(ex["account"]), str(ex["trade_date_et"])))
                        # Upgrade price ONLY for Webull family when incoming has strictly higher precision
                        if is_wb and _decimal_frac_scale(price_s) > _decimal_frac_scale(best_cand["price"]):
                            conn.execute(
                                "UPDATE executions SET price = ? WHERE exec_id = ?",
                                (price_s, matched_eid),
                            )
                            price_upgraded_fills += 1
                            did_any_upg = True
                        # Timestamp-trust rule & `|placed=` preservation for Webull online cross-source merges
                        if is_wb:
                            cand_e_dt = _parse_utc_naive_dt_safe(best_cand["exec_time_utc"])
                            online_e_diff = (
                                abs((cand_e_dt - ex_utc_dt).total_seconds())
                                if cand_e_dt is not None
                                else 0.0
                            )
                            cand_rr = str(best_cand["raw_ref"] or "")
                            new_cand_rr = cand_rr
                            cand_has_ft_upd = _has_webull_update_time_fallback(cand_rr)
                            cand_has_ft_pl = _has_webull_placed_time_fallback(cand_rr)
                            inc_has_ft_upd = _has_webull_update_time_fallback(ex.get("raw_ref"))
                            inc_has_ft_pl = _has_webull_placed_time_fallback(ex.get("raw_ref"))
                            should_repair_time = False
                            if cand_e_dt is not None:
                                if src == "webull_csv":
                                    if cand_has_ft_upd and not inc_has_ft_pl and online_e_diff > 0.0:
                                        should_repair_time = True
                                        new_cand_rr = new_cand_rr.replace("|ft=update", "")
                                    elif (
                                        not cand_has_ft_upd
                                        and not inc_has_ft_pl
                                        and online_e_diff > 60.0
                                        and (cand_e_dt - ex_utc_dt).total_seconds() > 60.0
                                    ):
                                        should_repair_time = True
                                elif src == "webull_api":
                                    if cand_has_ft_pl and not inc_has_ft_upd and online_e_diff > 0.0:
                                        should_repair_time = True
                                        new_cand_rr = new_cand_rr.replace("|ft=placed", "")
                            if _extract_placed_utc_from_raw_ref(new_cand_rr) is None:
                                cand_csv_sk = best_cand["csv_source_key"] if "csv_source_key" in best_cand.keys() else None
                                best_pl = _resolve_webull_placed_utc(cand_rr, cand_csv_sk) or placed_utc_s
                                if best_pl:
                                    new_cand_rr = f"{new_cand_rr}|placed={best_pl}"
                            if should_repair_time:
                                old_et_2b = str(best_cand["exec_time_et"] or "") if "exec_time_et" in best_cand.keys() else ""
                                new_et_2b = str(ex["exec_time_et"] or "")
                                if old_et_2b and new_et_2b and old_et_2b != new_et_2b:
                                    time_reanchors.append(
                                        (str(ex["account"]), str(ex["symbol"]), old_et_2b, new_et_2b)
                                    )
                                conn.execute(
                                    """
                                    UPDATE executions
                                       SET exec_time_utc = ?, exec_time_et = ?, trade_date_et = ?, raw_ref = ?
                                     WHERE exec_id = ?
                                    """,
                                    (
                                        ex["exec_time_utc"],
                                        ex["exec_time_et"],
                                        ex["trade_date_et"],
                                        new_cand_rr,
                                        matched_eid,
                                    ),
                                )
                                time_repaired_fills += 1
                                did_any_upg = True
                            elif new_cand_rr != cand_rr:
                                conn.execute(
                                    "UPDATE executions SET raw_ref = ? WHERE exec_id = ?",
                                    (new_cand_rr, matched_eid),
                                )
                        if not did_any_upg:
                            skipped_fills += 1
                        continue

                    # Detect potential corporate ticker rename across exports (same account, timestamp, asset, side, qty, price, different symbol)
                    rename_cand = conn.execute(
                        """
                        SELECT symbol, price
                          FROM executions
                         WHERE account = ?
                           AND exec_time_utc = ?
                           AND asset_type = ?
                           AND side = ?
                           AND qty = ?
                           AND symbol != ?
                           AND source != 'manual_expiry'
                         LIMIT 5
                        """,
                        (ex["account"], ex["exec_time_utc"], ex["asset_type"], ex["side"], qty_s, ex["symbol"]),
                    ).fetchall()
                    for rnc in rename_cand:
                        if _prices_match_ulp(rnc["price"], price_s, min_scale=4):
                            local_warnings.append(
                                f"Possible ticker rename detected at {ex['exec_time_et']}: {ex['symbol']} matches existing "
                                f"{rnc['symbol']} ({ex['side']} {qty_s} @ {price_s}); kept separate by symbol."
                            )
                            break

                    # Brand-new execution: assign immutable deterministic exec_id from first-seen source_key
                    exec_id = hashlib.sha256(f"{src}:{src_key}".encode("utf-8")).hexdigest()
                    conn.execute(
                        """
                        INSERT INTO executions (
                            exec_id, account, exec_time_utc, exec_time_et, trade_date_et,
                            source_seq, symbol, underlying, asset_type, multiplier,
                            side, pos_effect, qty, price, commission, fees, fees_status,
                            source, raw_ref
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            exec_id,
                            ex["account"],
                            ex["exec_time_utc"],
                            ex["exec_time_et"],
                            ex["trade_date_et"],
                            next_seq,
                            ex["symbol"],
                            ex["underlying"],
                            ex["asset_type"],
                            mult_s,
                            ex["side"],
                            ex.get("pos_effect"),
                            qty_s,
                            price_s,
                            comm_s,
                            fees_s,
                            f_status,
                            src,
                            ex.get("raw_ref", ""),
                        ),
                    )
                    conn.execute(
                        "INSERT INTO exec_aliases (source, source_key, exec_id, created_at_utc) VALUES (?, ?, ?, ?)",
                        (src, src_key, exec_id, ts_now),
                    )
                    claimed_eids_by_src[src].add(exec_id)
                    next_seq += 1
                    new_fills += 1
                    if src in ("webull_csv", "webull_api"):
                        wb_fee_attempt_prune_pairs.add((str(ex["account"]), str(ex["trade_date_et"])))
                    if (
                        src != "manual_expiry"
                        and src not in ("schwab_tx", "schwab_orders", "webull_api")
                        and (
                            f_status == "provisional"
                            or ((comm_s is None or fees_s is None) and f_status != "final")
                        )
                    ):
                        watermark_tried_prune_pairs.add(
                            (str(ex["account"]).strip().upper(), str(ex["trade_date_et"]).strip())
                        )
                    if (
                        src == "webull_csv"
                        and f_status != "final"
                        and settled_cutoff_2d_ing
                        and str(ex.get("trade_date_et") or "") <= settled_cutoff_2d_ing
                    ):
                        wb_csv_new_settled_dates_by_acct[str(ex["account"]).strip().upper()].add(
                            str(ex["trade_date_et"])
                        )

                if time_reanchors:
                    self._reanchor_annotations_and_overrides_on_time_repair(conn, time_reanchors)

                if wb_fee_attempt_prune_pairs:
                    self._prune_webull_fee_attempted_dates_in_tx(conn, wb_fee_attempt_prune_pairs, ts_now)

                if watermark_tried_prune_pairs:
                    self._prune_sync_watermark_tried_dates_in_tx(conn, watermark_tried_prune_pairs, ts_now)

                if wb_csv_new_settled_dates_by_acct:
                    win_row = conn.execute(
                        "SELECT meta_value FROM journal_meta WHERE meta_key = 'webull_synced_windows_v1'"
                    ).fetchone()
                    if win_row and win_row["meta_value"]:
                        try:
                            win_doc = json.loads(str(win_row["meta_value"]))
                        except Exception:
                            win_doc = None
                        if isinstance(win_doc, dict):
                            win_changed = False
                            for acct_u, new_ds in wb_csv_new_settled_dates_by_acct.items():
                                for w_k in list(win_doc.keys()):
                                    if str(w_k).strip().upper() != acct_u:
                                        continue
                                    entries = win_doc.get(w_k)
                                    if not isinstance(entries, list):
                                        continue
                                    kept_entries = []
                                    for ent in entries:
                                        if isinstance(ent, list) and len(ent) >= 2:
                                            ws_s, we_s = str(ent[0]), str(ent[1])
                                            if any(ws_s <= d_n <= we_s for d_n in new_ds):
                                                win_changed = True
                                                continue
                                        kept_entries.append(ent)
                                    if kept_entries:
                                        win_doc[w_k] = kept_entries
                                    else:
                                        win_doc.pop(w_k, None)
                                        win_changed = True
                            if win_changed:
                                conn.execute(
                                    """
                                    INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc)
                                    VALUES ('webull_synced_windows_v1', ?, ?)
                                    """,
                                    (json.dumps(win_doc, separators=(",", ":")), ts_now),
                                )

                for f_sha, f_name, f_cnt in file_hashes_to_record:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO import_files (file_sha256, file_name, imported_at_utc, fills_count)
                        VALUES (?, ?, ?, ?)
                        """,
                        (f_sha, f_name, ts_now, f_cnt),
                    )

                conn.execute("COMMIT;")
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()

            post_heal: Optional[Dict[str, Any]] = None
            if saw_any_webull:
                post_heal = self.heal_webull_cross_source_duplicates(defer_rebuild=True)
            healed_dups = int((post_heal or {}).get("healed_duplicates") or 0)

            any_mutation = (
                (new_fills > 0)
                or (upgraded_fills > 0)
                or (price_upgraded_fills > 0)
                or (time_repaired_fills > 0)
                or (superseded_manual_expiry > 0)
                or (healed_dups > 0)
            )
            if not defer_rebuild and any_mutation:
                rebuild_info = self.rebuild_trades()
                trades_built = rebuild_info["closed_trades"]
                open_trades = rebuild_info["open_trades"]
                orphan_closes = rebuild_info["orphan_closes"]
            else:
                conn2 = self._connect()
                try:
                    r_cnt = conn2.execute(
                        "SELECT COUNT(*) AS c FROM trades WHERE status = 'CLOSED' AND is_excluded = 0"
                    ).fetchone()
                    r_open = conn2.execute(
                        "SELECT COUNT(*) AS c FROM trades WHERE status = 'OPEN' AND is_excluded = 0"
                    ).fetchone()
                    trades_built = int(r_cnt["c"] if r_cnt else 0)
                    open_trades = int(r_open["c"] if r_open else 0)
                    orphan_closes = 0
                finally:
                    conn2.close()

            summary = {
                "source": source_label,
                "files_scanned": files_scanned,
                "new_fills": new_fills,
                "skipped_fills": skipped_fills,
                "upgraded_fills": upgraded_fills,
                "price_upgraded_fills": price_upgraded_fills,
                "time_repaired_fills": time_repaired_fills,
                "healed_duplicates": healed_dups,
                "quarantined_added": quarantined_added,
                "warnings_count": len(local_warnings),
                "warnings": list(local_warnings[:50]),
                "trades_built": trades_built,
                "open_trades": open_trades,
                "orphan_closes": orphan_closes,
            }
            if post_heal is not None and healed_dups > 0:
                summary["webull_post_heal"] = {
                    k: int(post_heal.get(k) or 0)
                    for k in (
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
                    )
                }

            if not skip_import_log:
                conn3 = self._connect()
                try:
                    conn3.execute("BEGIN IMMEDIATE;")
                    conn3.execute(
                        """
                        INSERT INTO import_log (
                            timestamp_utc, source, target_ref, files_scanned, new_fills,
                            skipped_fills, upgraded_fills, warnings_count, trades_built, summary_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ts_now,
                            source_label,
                            self._redact_path(target_ref),
                            files_scanned,
                            new_fills,
                            skipped_fills,
                            upgraded_fills,
                            len(local_warnings),
                            trades_built,
                            json.dumps(summary),
                        ),
                    )
                    conn3.execute("COMMIT;")
                finally:
                    conn3.close()

        return summary

    def record_import_log(self, summary: Dict[str, Any], target_ref: str) -> None:
        ts_now = now_utc_iso()
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    INSERT INTO import_log (
                        timestamp_utc, source, target_ref, files_scanned, new_fills,
                        skipped_fills, upgraded_fills, warnings_count, trades_built, summary_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ts_now,
                        str(summary.get("source") or "csv_import"),
                        self._redact_path(target_ref),
                        int(summary.get("files_scanned") or 0),
                        int(summary.get("new_fills") or 0),
                        int(summary.get("skipped_fills") or 0),
                        int(summary.get("upgraded_fills") or 0),
                        int(summary.get("warnings_count") or 0),
                        int(summary.get("trades_built") or 0),
                        json.dumps(summary),
                    ),
                )
                conn.execute("COMMIT;")
            finally:
                conn.close()

    @staticmethod
    def _redact_path(path_or_ref: str) -> str:
        s = str(path_or_ref or "")
        if not s:
            return s
        # Keep non-path symbolic refs (like "schwab_api") unchanged
        if not os.path.isabs(s) and "/" not in s and "\\" not in s:
            return s
        for home_cand in (os.path.expanduser("~"), USER_HOME):
            if not home_cand:
                continue
            disp = format_home_relative_display_path(s, home_dir=home_cand)
            if disp.startswith("~"):
                return disp
        return s

    # --------------------------------------------------------------------------
    # Bidirectional Schwab/TOS Day Reconciler & Unified CSV Importer (Files + Folder)
    # --------------------------------------------------------------------------

    def _apply_cb_entries_to_provisional_execs(
        self,
        execs: List[Dict[str, Any]],
        cb_entries: Sequence[Tuple[str, str, str, str, str, str, Decimal, Decimal]],
    ) -> None:
        """Enriches provisional `execs` on a single (account, trade_date_et) using settled
        Cash Balance TRD rows harvested from an overlapping TOS CSV file (exact + ULP fallback)."""
        if not cb_entries or not execs:
            return
        q_map: Dict[Tuple[str, str, str, str, str], collections.deque] = collections.defaultdict(collections.deque)
        for _d_s, et_s, side_s, qty_s, root_s, prc_s, comm_d, misc_d in cb_entries:
            q_map[(et_s, side_s, qty_s, root_s, prc_s)].append((comm_d, misc_d))

        for ex in execs:
            if ex.get("fees_status") == "final":
                continue
            q_s = dec_str(to_decimal(ex["qty"]), QTY_QUANT) or "0"
            p_s = dec_str(to_decimal(ex["price"]), PRICE_QUANT) or "0"
            k = (ex["exec_time_et"], ex["side"], q_s, ex["underlying"], p_s)
            if q_map.get(k):
                c_d, f_d = q_map[k].popleft()
                ex["commission"] = c_d
                ex["fees"] = f_d
                ex["fees_status"] = "final"
                continue
            for cand_k, dq in q_map.items():
                if (
                    dq
                    and cand_k[0] == ex["exec_time_et"]
                    and cand_k[1] == ex["side"]
                    and cand_k[2] == q_s
                    and cand_k[3] == ex["underlying"]
                    and _prices_match_ulp(cand_k[4], p_s, min_scale=4)
                ):
                    c_d, f_d = dq.popleft()
                    ex["commission"] = c_d
                    ex["fees"] = f_d
                    ex["fees_status"] = "final"
                    break

    def _harvest_cb_onto_db_provisional_day(
        self,
        acct: str,
        d_et: str,
        pooled_cb: Sequence[Tuple[str, str, str, str, str, str, Decimal, Decimal]],
    ) -> int:
        if not pooled_cb:
            return 0
        conn_u = self._connect()
        try:
            conn_u.execute("BEGIN IMMEDIATE;")
            prov_rows = conn_u.execute(
                """
                SELECT exec_id, exec_time_et, side, qty, underlying, price
                  FROM executions
                 WHERE account = ? AND trade_date_et = ? AND fees_status = 'provisional'
                 ORDER BY exec_time_utc ASC, source_seq ASC
                """,
                (acct, d_et),
            ).fetchall()
            if not prov_rows:
                conn_u.execute("COMMIT;")
                return 0
            q_map: Dict[Tuple[str, str, str, str, str], collections.deque] = collections.defaultdict(collections.deque)
            for _ds, ets, sds, qs, rs, ps, cd, md in pooled_cb:
                q_map[(ets, sds, qs, rs, ps)].append((cd, md))
            upgraded = 0
            for pr in prov_rows:
                k = (pr["exec_time_et"], pr["side"], pr["qty"], pr["underlying"], pr["price"])
                hit_k = k if q_map.get(k) else None
                if hit_k is None:
                    for ck, dq in q_map.items():
                        if (
                            dq
                            and ck[0] == pr["exec_time_et"]
                            and ck[1] == pr["side"]
                            and ck[2] == pr["qty"]
                            and ck[3] == pr["underlying"]
                            and _prices_match_ulp(ck[4], pr["price"], min_scale=4)
                        ):
                            hit_k = ck
                            break
                if hit_k is not None:
                    cd, md = q_map[hit_k].popleft()
                    conn_u.execute(
                        "UPDATE executions SET commission = ?, fees = ?, fees_status = 'final' WHERE exec_id = ?",
                        (dec_str(cd, FEE_QUANT) or "0", dec_str(md, FEE_QUANT) or "0", pr["exec_id"]),
                    )
                    upgraded += 1
            conn_u.execute("COMMIT;")
            return upgraded
        except Exception:
            try:
                conn_u.execute("ROLLBACK;")
            except Exception:
                pass
            raise
        finally:
            conn_u.close()

    def _harvest_schwab_tx_fees_onto_provisional_day(
        self,
        db_rows: Sequence[sqlite3.Row],
        inc_list: Sequence[Dict[str, Any]],
        paired_db: set[int],
        paired_inc: set[int],
    ) -> int:
        """Harvests settled `schwab_tx` commission/fees pro-rata onto unpaired provisional DB rows
        when DB already holds equal-or-finer granularity with identical per-`(symbol, asset_type, side)`
        volume and price-ULP notional agreement (`0.0001 * ss_qty`). Preserves existing finer fills,
        timestamps, Gross P&L parity, and `exec_id` bindings without deleting DB rows."""
        unp_db_by_key: Dict[Tuple[str, str, str], List[sqlite3.Row]] = collections.defaultdict(list)
        unp_inc_by_key: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = collections.defaultdict(list)

        for d_idx, r in enumerate(db_rows):
            if d_idx not in paired_db:
                unp_db_by_key[(str(r["symbol"]), str(r["asset_type"]), str(r["side"]))].append(r)
        for i_idx, e in enumerate(inc_list):
            if i_idx not in paired_inc:
                unp_inc_by_key[(str(e["symbol"]), str(e["asset_type"]), str(e["side"]))].append(e)

        updates: List[Tuple[str, str, str]] = []
        for ss_key, db_grp in unp_db_by_key.items():
            prov_rows = [r for r in db_grp if str(r["fees_status"] or "") != "final"]
            if not prov_rows:
                continue
            inc_grp = unp_inc_by_key.get(ss_key) or []
            if not inc_grp:
                continue

            db_qty = sum((Decimal(r["qty"]) for r in db_grp), DEC_ZERO)
            inc_qty = sum((to_decimal(e["qty"], DEC_ZERO) or DEC_ZERO for e in inc_grp), DEC_ZERO)
            if db_qty <= DEC_ZERO or db_qty != inc_qty:
                continue

            db_notional = sum((Decimal(r["qty"]) * Decimal(r["price"]) for r in db_grp), DEC_ZERO)
            inc_notional = sum(
                ((to_decimal(e["qty"], DEC_ZERO) or DEC_ZERO) * (to_decimal(e["price"], DEC_ZERO) or DEC_ZERO) for e in inc_grp),
                DEC_ZERO,
            )
            # Volume-scaled 1-ULP tolerance for 4-decimal rounded aggregated average prices
            notional_tol = Decimal("0.0001") * db_qty
            if abs(db_notional - inc_notional) > notional_tol:
                continue

            inc_comm = sum((abs(to_decimal(e.get("commission"), DEC_ZERO) or DEC_ZERO) for e in inc_grp), DEC_ZERO)
            inc_fees = sum((abs(to_decimal(e.get("fees"), DEC_ZERO) or DEC_ZERO) for e in inc_grp), DEC_ZERO)
            existing_final_comm = sum(
                (abs(to_decimal(r["commission"], DEC_ZERO) or DEC_ZERO) for r in db_grp if str(r["fees_status"] or "") == "final"),
                DEC_ZERO,
            )
            existing_final_fees = sum(
                (abs(to_decimal(r["fees"], DEC_ZERO) or DEC_ZERO) for r in db_grp if str(r["fees_status"] or "") == "final"),
                DEC_ZERO,
            )
            rem_comm = max(DEC_ZERO, inc_comm - existing_final_comm)
            rem_fees = max(DEC_ZERO, inc_fees - existing_final_fees)

            prov_qtys = [Decimal(r["qty"]) for r in prov_rows]
            comm_alloc = allocate_pro_rata(rem_comm, prov_qtys, FEE_QUANT)
            fees_alloc = allocate_pro_rata(rem_fees, prov_qtys, FEE_QUANT)
            for pr, c_val, f_val in zip(prov_rows, comm_alloc, fees_alloc):
                updates.append(
                    (
                        dec_str(c_val, FEE_QUANT) or "0",
                        dec_str(f_val, FEE_QUANT) or "0",
                        str(pr["exec_id"]),
                    )
                )

        if not updates:
            return 0

        conn_u = self._connect()
        try:
            conn_u.execute("BEGIN IMMEDIATE;")
            for comm_s, fees_s, eid_u in updates:
                conn_u.execute(
                    "UPDATE executions SET commission = ?, fees = ?, fees_status = 'final' WHERE exec_id = ?",
                    (comm_s, fees_s, eid_u),
                )
            conn_u.execute("COMMIT;")
            return len(updates)
        except Exception:
            try:
                conn_u.execute("ROLLBACK;")
            except Exception:
                pass
            raise
        finally:
            conn_u.close()

    def reconcile_schwab_days(
        self,
        day_candidates: Dict[Tuple[str, str], List[Dict[str, Any]]],
        batch_cb_entries: Optional[Dict[Tuple[str, str], List[Tuple[str, str, str, str, str, str, Decimal, Decimal]]]] = None,
        window_sec: int = 15,
        defer_deletes_out: Optional[List[str]] = None,
    ) -> Tuple[List[Dict[str, Any]], int, int, List[str], List[Tuple[Tuple[str, str], Dict[Tuple[str, str], Decimal]]], List[str]]:
        """Source-agnostic bidirectional Schwab/TOS day-granularity reconciler per `(account, trade_date_et)`:
          - Runs a two-pass 1:1 pairing dry-run (exact, then ±1 ULP sub-penny) against existing DB rows.
          - If every DB row pairs 1:1 (same granularity): passes all incoming rows for normal alias/insert.
          - Else if `cand_total_qty <= db_total_qty` (day already complete at equal-or-finer granularity, e.g.
            By-Order TOS vs Individual-Fills Schwab API in EITHER order): harvests Cash Balance or settled
            `schwab_tx` fees onto unpaired provisional DB rows when eligible, passes only 1:1 paired rows for
            fee upgrades, and skips unpaired rows so collapsed and individual fills NEVER stack!
          - Else (`cand_total_qty > db_total_qty`, e.g. incomplete mid-day By-Order CSV superseded by
            fuller afternoon sync/export): verifies per-(symbol, side) incoming >= DB, marks unpaired DB rows
            for deletion (atomic via `defer_deletes_out` when supplied), keeps 1:1 paired rows intact, and
            schedules post-ingest verification."""
        chosen_execs: List[Dict[str, Any]] = []
        pre_skipped = 0
        pre_upgraded = 0
        superseded_days: List[str] = []
        expected_after_supersede: List[Tuple[Tuple[str, str], Dict[Tuple[str, str], Decimal]]] = []
        rec_warnings: List[str] = []
        today_et = now_et_date_str()

        with self._write_lock:
            for day_key in sorted(day_candidates.keys()):
                acct, d_et = day_key
                inc_list = day_candidates[day_key]
                if not inc_list:
                    continue

                conn = self._connect()
                try:
                    db_rows = conn.execute(
                        """
                        SELECT exec_id, exec_time_utc, symbol, asset_type, side, qty, price,
                               commission, fees, fees_status
                          FROM executions
                         WHERE account = ? AND trade_date_et = ?
                         ORDER BY exec_time_utc ASC, source_seq ASC, exec_id ASC
                        """,
                        (acct, d_et),
                    ).fetchall()
                    alias_by_eid: Dict[str, set[Tuple[str, str]]] = collections.defaultdict(set)
                    if db_rows:
                        for ar in conn.execute(
                            """
                            SELECT a.exec_id, a.source, a.source_key
                              FROM exec_aliases a
                              JOIN executions e ON e.exec_id = a.exec_id
                             WHERE e.account = ? AND e.trade_date_et = ?
                            """,
                            (acct, d_et),
                        ).fetchall():
                            alias_by_eid[ar["exec_id"]].add((ar["source"], ar["source_key"]))
                finally:
                    conn.close()

                if not db_rows:
                    chosen_execs.extend(inc_list)
                    continue

                # Precompute normalized fields for dry-run 1:1 pairing
                db_meta = []
                for r in db_rows:
                    al_set = alias_by_eid.get(r["exec_id"], set())
                    sc_act_ids: set[Tuple[str, str]] = set()
                    for a_src, a_sk in al_set:
                        if a_src == "schwab_tx":
                            p_al = _parse_sc_tx_source_key(a_sk)
                            if p_al is not None:
                                sc_act_ids.add((p_al[1], p_al[2]))
                    db_meta.append(
                        {
                            "exec_id": r["exec_id"],
                            "dt": dt.datetime.strptime(r["exec_time_utc"], "%Y-%m-%dT%H:%M:%SZ"),
                            "symbol": r["symbol"],
                            "asset_type": r["asset_type"],
                            "side": r["side"],
                            "qty_s": r["qty"],
                            "price_s": r["price"],
                            "aliases": al_set,
                            "sc_tx_act_ids": sc_act_ids,
                        }
                    )
                inc_meta = []
                for e in inc_list:
                    i_src = str(e.get("source") or "")
                    i_sk = str(e["source_key"])
                    inc_meta.append(
                        {
                            "dt": dt.datetime.strptime(e["exec_time_utc"], "%Y-%m-%dT%H:%M:%SZ"),
                            "symbol": e["symbol"],
                            "asset_type": e["asset_type"],
                            "side": e["side"],
                            "qty_s": dec_str(to_decimal(e["qty"]), QTY_QUANT) or "0",
                            "price_s": dec_str(to_decimal(e["price"]), PRICE_QUANT) or "0",
                            "alias_pair": (i_src, i_sk),
                            "sc_tx_parsed": _parse_sc_tx_source_key(i_sk) if i_src == "schwab_tx" else None,
                        }
                    )

                paired_db: set[int] = set()
                paired_inc: set[int] = set()

                # Pass A1: exact (source, source_key) alias match
                for i_idx, im in enumerate(inc_meta):
                    for d_idx, dm in enumerate(db_meta):
                        if d_idx in paired_db:
                            continue
                        if im["alias_pair"] in dm["aliases"]:
                            paired_db.add(d_idx)
                            paired_inc.add(i_idx)
                            break

                # Pass A1b: cross-version / shifted-index Schwab `sc_tx1`/`sc_tx2` activityId match
                for i_idx, im in enumerate(inc_meta):
                    if i_idx in paired_inc or im["sc_tx_parsed"] is None:
                        continue
                    sc_key_pair = (im["sc_tx_parsed"][1], im["sc_tx_parsed"][2])
                    best_d = None
                    best_diff = None
                    for d_idx, dm in enumerate(db_meta):
                        if d_idx in paired_db:
                            continue
                        if (
                            sc_key_pair in dm["sc_tx_act_ids"]
                            and dm["symbol"] == im["symbol"]
                            and dm["asset_type"] == im["asset_type"]
                            and dm["side"] == im["side"]
                            and dm["qty_s"] == im["qty_s"]
                            and (dm["price_s"] == im["price_s"] or _prices_match_ulp(dm["price_s"], im["price_s"], min_scale=4))
                        ):
                            diff = abs((dm["dt"] - im["dt"]).total_seconds())
                            if best_diff is None or diff < best_diff:
                                best_diff = diff
                                best_d = d_idx
                    if best_d is not None:
                        paired_db.add(best_d)
                        paired_inc.add(i_idx)

                # Pass A2: exact price match within +-window_sec
                for i_idx, im in enumerate(inc_meta):
                    if i_idx in paired_inc:
                        continue
                    best_d = None
                    best_diff = None
                    for d_idx, dm in enumerate(db_meta):
                        if d_idx in paired_db:
                            continue
                        if (
                            dm["symbol"] == im["symbol"]
                            and dm["asset_type"] == im["asset_type"]
                            and dm["side"] == im["side"]
                            and dm["qty_s"] == im["qty_s"]
                            and dm["price_s"] == im["price_s"]
                        ):
                            diff = abs((dm["dt"] - im["dt"]).total_seconds())
                            if diff <= window_sec and (best_diff is None or diff < best_diff):
                                best_diff = diff
                                best_d = d_idx
                    if best_d is not None:
                        paired_db.add(best_d)
                        paired_inc.add(i_idx)

                # Pass B: ULP sub-penny match within +-window_sec on remaining unpaired
                for i_idx, im in enumerate(inc_meta):
                    if i_idx in paired_inc:
                        continue
                    best_d = None
                    best_diff = None
                    for d_idx, dm in enumerate(db_meta):
                        if d_idx in paired_db:
                            continue
                        if (
                            dm["symbol"] == im["symbol"]
                            and dm["asset_type"] == im["asset_type"]
                            and dm["side"] == im["side"]
                            and dm["qty_s"] == im["qty_s"]
                            and _prices_match_ulp(dm["price_s"], im["price_s"], min_scale=4)
                        ):
                            diff = abs((dm["dt"] - im["dt"]).total_seconds())
                            if diff <= window_sec and (best_diff is None or diff < best_diff):
                                best_diff = diff
                                best_d = d_idx
                    if best_d is not None:
                        paired_db.add(best_d)
                        paired_inc.add(i_idx)

                db_total_qty = sum((Decimal(r["qty"]) for r in db_rows), DEC_ZERO)
                cand_total_qty = sum((to_decimal(e["qty"], DEC_ZERO) or DEC_ZERO for e in inc_list), DEC_ZERO)
                pooled_cb = (batch_cb_entries or {}).get(day_key)

                # Branch 1: Every existing DB row paired 1:1 (same granularity)
                if len(paired_db) == len(db_rows):
                    chosen_execs.extend(inc_list)
                    continue

                db_has_final = any(r["fees_status"] == "final" for r in db_rows)
                inc_all_final = all(e.get("fees_status") == "final" for e in inc_list) or bool(pooled_cb)
                finer_equal_vol_upgrade = (
                    cand_total_qty == db_total_qty
                    and len(inc_list) > len(db_rows)
                    and (inc_all_final or not db_has_final)
                )

                # Branch 2: Day already complete in DB at equal-or-finer granularity
                if cand_total_qty < db_total_qty or (cand_total_qty == db_total_qty and not finer_equal_vol_upgrade):
                    if pooled_cb:
                        pre_upgraded += self._harvest_cb_onto_db_provisional_day(acct, d_et, pooled_cb)
                    elif (
                        cand_total_qty == db_total_qty
                        and d_et < today_et
                        and all(e.get("fees_status") == "final" and e.get("source") == "schwab_tx" for e in inc_list)
                        and any(
                            str(db_rows[i]["fees_status"] or "") != "final"
                            for i in range(len(db_rows))
                            if i not in paired_db
                        )
                    ):
                        pre_upgraded += self._harvest_schwab_tx_fees_onto_provisional_day(
                            db_rows, inc_list, paired_db, paired_inc
                        )
                    for i_idx in sorted(paired_inc):
                        chosen_execs.append(inc_list[i_idx])
                    pre_skipped += len(inc_list) - len(paired_inc)
                    continue

                # Branch 3: Incoming has strictly more volume OR strictly finer fill-count granularity at equal volume
                db_ss_qty: Dict[Tuple[str, str], Decimal] = collections.defaultdict(lambda: DEC_ZERO)
                cand_ss_qty: Dict[Tuple[str, str], Decimal] = collections.defaultdict(lambda: DEC_ZERO)
                for r in db_rows:
                    db_ss_qty[(r["symbol"], r["side"])] += Decimal(r["qty"])
                for e in inc_list:
                    cand_ss_qty[(e["symbol"], e["side"])] += to_decimal(e["qty"], DEC_ZERO) or DEC_ZERO

                shortfall_ss = [
                    ss for ss, dq_v in db_ss_qty.items() if cand_ss_qty.get(ss, DEC_ZERO) < dq_v
                ]
                if shortfall_ss:
                    rec_warnings.append(
                        f"{d_et}: preserved existing fills because incoming batch had partial volume on {shortfall_ss[0][0]} {shortfall_ss[0][1]}."
                    )
                    if pooled_cb:
                        pre_upgraded += self._harvest_cb_onto_db_provisional_day(acct, d_et, pooled_cb)
                    for i_idx in sorted(paired_inc):
                        chosen_execs.append(inc_list[i_idx])
                    pre_skipped += len(inc_list) - len(paired_inc)
                    continue

                unpaired_eids = [
                    str(db_rows[d_idx]["exec_id"]) for d_idx in range(len(db_rows)) if d_idx not in paired_db
                ]
                if defer_deletes_out is not None:
                    defer_deletes_out.extend(unpaired_eids)
                elif unpaired_eids:
                    conn_del = self._connect()
                    try:
                        conn_del.execute("BEGIN IMMEDIATE;")
                        for eid_u in unpaired_eids:
                            conn_del.execute("DELETE FROM executions WHERE exec_id = ?", (eid_u,))
                        conn_del.execute("COMMIT;")
                    except Exception:
                        try:
                            conn_del.execute("ROLLBACK;")
                        except Exception:
                            pass
                        raise
                    finally:
                        conn_del.close()

                superseded_days.append(d_et)
                expected_after_supersede.append((day_key, dict(cand_ss_qty)))
                chosen_execs.extend(inc_list)

        return chosen_execs, pre_skipped, pre_upgraded, superseded_days, expected_after_supersede, rec_warnings

    def _verify_superseded_day_totals(
        self,
        expected_list: Sequence[Tuple[Tuple[str, str], Dict[Tuple[str, str], Decimal]]],
        warnings_out: List[str],
    ) -> None:
        if not expected_list:
            return
        conn = self._connect()
        try:
            for (acct, d_et), exp_map in expected_list:
                live_map: Dict[Tuple[str, str], Decimal] = collections.defaultdict(lambda: DEC_ZERO)
                for r in conn.execute(
                    "SELECT symbol, side, qty FROM executions WHERE account = ? AND trade_date_et = ?",
                    (acct, d_et),
                ).fetchall():
                    live_map[(r["symbol"], r["side"])] += Decimal(r["qty"])
                for ss, exp_q in exp_map.items():
                    if live_map.get(ss, DEC_ZERO) != exp_q:
                        warnings_out.append(
                            f"{d_et}: post-supersede quantity mismatch on {ss[0]} {ss[1]} (DB={live_map.get(ss, DEC_ZERO)} vs expected={exp_q})."
                        )
        finally:
            conn.close()

    def _refresh_tos_day_snapshots(self, touched_days: Iterable[Tuple[str, str]]) -> None:
        days = sorted(set(touched_days))
        if not days:
            return
        conn_s = self._connect()
        try:
            conn_s.execute("BEGIN IMMEDIATE;")
            for acct_k, d_k in days:
                live_rows = conn_s.execute(
                    """
                    SELECT e.qty, e.fees_status
                      FROM executions e
                      JOIN exec_aliases a ON a.exec_id = e.exec_id AND a.source = 'tos_csv'
                     WHERE e.account = ? AND e.trade_date_et = ?
                    """,
                    (acct_k, d_k),
                ).fetchall()
                if not live_rows:
                    conn_s.execute(
                        "DELETE FROM tos_day_snapshots WHERE account = ? AND trade_date_et = ?",
                        (acct_k, d_k),
                    )
                else:
                    tq_live = sum((Decimal(r["qty"]) for r in live_rows), DEC_ZERO)
                    fc_live = len(live_rows)
                    finc_live = sum(1 for r in live_rows if r["fees_status"] == "final")
                    conn_s.execute(
                        """
                        INSERT INTO tos_day_snapshots (account, trade_date_et, total_qty, fill_count, final_count)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(account, trade_date_et) DO UPDATE SET
                            total_qty = excluded.total_qty,
                            fill_count = excluded.fill_count,
                            final_count = excluded.final_count
                        """,
                        (acct_k, d_k, dec_str(tq_live, QTY_QUANT) or "0", fc_live, finc_live),
                    )
            conn_s.execute("COMMIT;")
        except Exception:
            try:
                conn_s.execute("ROLLBACK;")
            except Exception:
                pass
            raise
        finally:
            conn_s.close()

    def import_csv_files(
        self,
        files: Sequence[Tuple[str, bytes]],
        force_rescan: bool = False,
        target_ref: str = "browser_upload",
        webull_account: str = "WEBULL_DEFAULT",
    ) -> Dict[str, Any]:
        """Unified importer for 1..N TOS Account Statement and/or Webull Order Records `.csv` byte payloads.
        Deduplicates unchanged files via SHA-256, reconciles TOS day snapshots + Webull terminal fills,
        and performs a single deferred FIFO rebuild at the end of the batch."""
        known_hashes: set[str] = set()
        if not force_rescan:
            conn = self._connect()
            try:
                known_hashes = {
                    row["file_sha256"]
                    for row in conn.execute("SELECT file_sha256 FROM import_files").fetchall()
                }
            finally:
                conn.close()

        files_scanned = 0
        files_unchanged_skipped = 0
        tos_files = 0
        webull_files = 0
        unrecognized_files = 0

        all_quarantined: List[Dict[str, Any]] = []
        all_warnings: List[str] = []
        pending_partials: List[Dict[str, Any]] = []
        hashes_to_record: List[Tuple[str, str, int]] = []

        tos_day_candidates: Dict[Tuple[str, str], List[List[Dict[str, Any]]]] = collections.defaultdict(list)
        tos_cb_entries: Dict[Tuple[str, str], List[Tuple[str, str, str, str, str, str, Decimal, Decimal]]] = {}
        webull_execs: List[Dict[str, Any]] = []

        canon_wb_acct = canonicalize_webull_account(webull_account)

        for raw_name, raw_bytes in files:
            safe_name = _safe_csv_basename(raw_name, "upload.csv")
            files_scanned += 1
            f_sha = hashlib.sha256(raw_bytes).hexdigest()
            if f_sha in known_hashes:
                files_unchanged_skipped += 1
                continue

            try:
                parsed = parse_trade_csv_bytes(
                    raw_bytes=raw_bytes,
                    file_name=safe_name,
                    webull_account=canon_wb_acct,
                )
            except Exception as exc:
                all_warnings.append(f"{safe_name}: rejected ({exc})")
                continue

            fmt = parsed.get("format")
            if fmt == "tos_csv":
                tos_files += 1
                acct = parsed["account"]
                by_day: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
                for ex in parsed["executions"]:
                    by_day[ex["trade_date_et"]].append(ex)
                for d_et, d_execs in by_day.items():
                    tos_day_candidates[(acct, d_et)].append(d_execs)

                cb_by_day: Dict[str, List[Tuple[str, str, str, str, str, str, Decimal, Decimal]]] = collections.defaultdict(list)
                for entry in parsed.get("cb_raw_entries") or []:
                    cb_by_day[entry[0]].append(entry)
                for d_et, entries in cb_by_day.items():
                    prev_cb = tos_cb_entries.get((acct, d_et))
                    if prev_cb is None or len(entries) >= len(prev_cb):
                        tos_cb_entries[(acct, d_et)] = entries

                all_quarantined.extend(parsed["quarantined"])
                all_warnings.extend(parsed["warnings"])
                hashes_to_record.append((f_sha, safe_name, len(parsed["executions"])))
                known_hashes.add(f_sha)

            elif fmt == "webull_csv":
                webull_files += 1
                webull_execs.extend(parsed["executions"])
                all_quarantined.extend(parsed["quarantined"])
                all_warnings.extend(parsed["warnings"])
                pending_partials.extend(parsed.get("pending_partials") or [])
                hashes_to_record.append((f_sha, safe_name, len(parsed["executions"])))
                known_hashes.add(f_sha)
            else:
                unrecognized_files += 1

        with self._write_lock:
            pre_skipped_fills = 0
            best_tos_by_day: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}

            def _snap_rank(ex_list: List[Dict[str, Any]]) -> Tuple[Decimal, int, int]:
                tq = sum((to_decimal(e["qty"], DEC_ZERO) or DEC_ZERO for e in ex_list), DEC_ZERO)
                fc = len(ex_list)
                finc = sum(1 for e in ex_list if e.get("fees_status") == "final")
                return (tq, fc, finc)

            for day_key in sorted(tos_day_candidates.keys()):
                cand_lists = tos_day_candidates[day_key]
                best_list = max(cand_lists, key=_snap_rank)
                for other_list in cand_lists:
                    if other_list is not best_list:
                        pre_skipped_fills += len(other_list)
                pooled_cb = tos_cb_entries.get(day_key)
                if pooled_cb:
                    self._apply_cb_entries_to_provisional_execs(best_list, pooled_cb)
                best_tos_by_day[day_key] = best_list

            deferred_delete_eids: List[str] = []
            (
                chosen_tos_execs,
                rec_skipped,
                pre_upgraded_fills,
                superseded_days,
                expected_supersede,
                rec_warnings,
            ) = self.reconcile_schwab_days(
                day_candidates=best_tos_by_day,
                batch_cb_entries=tos_cb_entries,
                window_sec=15,
                defer_deletes_out=deferred_delete_eids,
            )
            pre_skipped_fills += rec_skipped
            all_warnings.extend(rec_warnings)

            combined_execs: List[Dict[str, Any]] = []
            combined_execs.extend(chosen_tos_execs)
            combined_execs.extend(webull_execs)

            if tos_files > 0 and webull_files > 0:
                src_label = "mixed_csv"
            elif webull_files > 0 and tos_files == 0:
                src_label = "webull_csv"
            else:
                src_label = "tos_csv"

            result = self.ingest_executions(
                executions=combined_execs,
                quarantined=all_quarantined,
                source_label=src_label,
                target_ref=target_ref,
                files_scanned=files_scanned,
                warnings=all_warnings,
                file_hashes_to_record=hashes_to_record,
                defer_rebuild=True,
                skip_import_log=True,
                pre_delete_exec_ids=deferred_delete_eids,
            )

            if expected_supersede:
                post_warns: List[str] = []
                self._verify_superseded_day_totals(expected_supersede, post_warns)
                if post_warns:
                    result["warnings"].extend(post_warns)
                    result["warnings_count"] += len(post_warns)

            if best_tos_by_day:
                self._refresh_tos_day_snapshots(best_tos_by_day.keys())

            did_change = (
                result["new_fills"] > 0
                or result["upgraded_fills"] > 0
                or result.get("price_upgraded_fills", 0) > 0
                or result.get("time_repaired_fills", 0) > 0
                or result.get("healed_duplicates", 0) > 0
                or pre_upgraded_fills > 0
                or bool(superseded_days)
            )
            if did_change:
                rb = self.rebuild_trades()
                result["trades_built"] = rb["closed_trades"]
                result["open_trades"] = rb["open_trades"]
                result["orphan_closes"] = rb["orphan_closes"]

            result["skipped_fills"] += pre_skipped_fills
            result["upgraded_fills"] += pre_upgraded_fills
            result["files_unchanged_skipped"] = files_unchanged_skipped
            result["tos_files"] = tos_files
            result["webull_files"] = webull_files
            result["unrecognized_files"] = unrecognized_files
            result["non_tos_skipped"] = unrecognized_files
            result["superseded_days"] = superseded_days
            result["pending_partials"] = pending_partials[:25]
            result["pending_partials_count"] = len(pending_partials)
            result["warning_codes"] = [
                classify_import_warning_code(w) for w in (result.get("warnings") or [])
            ]

            self.record_import_log(result, target_ref=target_ref)
            return result

    def import_csv_folder(
        self,
        folder_path: str,
        force_rescan: bool = False,
        webull_account: str = "WEBULL_DEFAULT",
    ) -> Dict[str, Any]:
        root = pathlib.Path(folder_path)
        if not root.exists() or not root.is_dir():
            raise ValueError(f"Folder does not exist: {folder_path}")

        csv_paths = sorted(p for p in root.rglob("*.csv") if p.is_file())
        file_pairs: List[Tuple[str, bytes]] = []
        read_warnings: List[str] = []
        for p in csv_paths:
            try:
                file_pairs.append((p.name, p.read_bytes()))
            except Exception as exc:
                read_warnings.append(f"{p.name}: could not read file ({exc})")

        res = self.import_csv_files(
            files=file_pairs,
            force_rescan=force_rescan,
            target_ref=str(root),
            webull_account=webull_account,
        )
        if read_warnings:
            res["files_scanned"] += len(read_warnings)
            res["warnings"] = (read_warnings + res["warnings"])[:50]
            res["warnings_count"] += len(read_warnings)
            res["warning_codes"] = (
                (["file_read_error"] * len(read_warnings)) + list(res.get("warning_codes") or [])
            )[:50]
        return res

    def import_tos_folder(
        self,
        folder_path: str,
        force_rescan: bool = False,
        webull_account: str = "WEBULL_DEFAULT",
    ) -> Dict[str, Any]:
        """Backward-compatible folder import entry point (now handles both TOS & Webull CSVs)."""
        return self.import_csv_folder(
            folder_path=folder_path,
            force_rescan=force_rescan,
            webull_account=webull_account,
        )

    # --------------------------------------------------------------------------
    # Trade Exclusions, Swing Rules & Manual Fee Overrides Helpers
    # --------------------------------------------------------------------------

    @staticmethod
    def _parse_et_naive_safe(et_str: Any) -> Optional[dt.datetime]:
        s = str(et_str or "").strip()
        if not s:
            return None
        try:
            return dt.datetime.strptime(s, "%Y-%m-%d %H:%M:%S")
        except Exception:
            return None

    @staticmethod
    def _bind_records_3tier(
        finalized_rts: Sequence[Dict[str, Any]],
        records: Sequence[sqlite3.Row],
        *,
        use_entry_qty: bool,
    ) -> Tuple[Dict[int, sqlite3.Row], List[Tuple[str, Dict[str, Any], sqlite3.Row]]]:
        """Global 3-tier post-pass binder across ALL finalized round-trips (`CLOSED` + `OPEN`):
          - Tier 1: Exact `trade_id` match globally.
          - Tier 2: Exact `(account, symbol, side, entry_time_et)` globally (with `entry_qty` tie-break if needed).
          - Tier 3: Strict unique 1:1 `+-15s` on `(account, symbol, side)` requiring exact `entry_qty`
            match (`entry_qty` or `day1_entry_qty`) for `trade_overrides` (or unique isolated day match
            with no other same-symbol/side trade within `+-60s` for `trade_annotations`).
        Ambiguous candidates stay unbound so scalpers re-entering within seconds never cross-bind."""
        bound_by_rt: Dict[int, sqlite3.Row] = {}
        reanchors: List[Tuple[str, Dict[str, Any], sqlite3.Row]] = []
        if not finalized_rts or not records:
            return bound_by_rt, reanchors

        claimed_rts: set[int] = set()
        claimed_recs: set[int] = set()
        tid_to_rt: Dict[str, int] = {str(rt["trade_id"]): idx for idx, rt in enumerate(finalized_rts)}

        # Tier 1: Exact `trade_id`
        for r_idx, rec in enumerate(records):
            rec_tid = str(rec["trade_id"] or "")
            rt_i = tid_to_rt.get(rec_tid)
            if rt_i is not None and rt_i not in claimed_rts:
                claimed_rts.add(rt_i)
                claimed_recs.add(r_idx)
                bound_by_rt[rt_i] = rec

        # Tier 2: Exact `(account, symbol, side, entry_time_et)`
        rts_by_sig: Dict[Tuple[str, str, str, str], List[int]] = collections.defaultdict(list)
        for rt_i, rt in enumerate(finalized_rts):
            if rt_i not in claimed_rts:
                sig = (str(rt["account"]), str(rt["symbol"]), str(rt["side"]), str(rt["entry_time_et"]))
                rts_by_sig[sig].append(rt_i)

        recs_by_sig: Dict[Tuple[str, str, str, str], List[int]] = collections.defaultdict(list)
        for r_idx, rec in enumerate(records):
            if r_idx in claimed_recs:
                continue
            r_acct = str(rec["account"] or "")
            r_sym = str(rec["symbol"] or "")
            r_side = str(rec["side"] or "")
            r_et = str(rec["entry_time_et"] or "")
            if r_acct and r_sym and r_side and r_et:
                recs_by_sig[(r_acct, r_sym, r_side, r_et)].append(r_idx)

        for sig, rec_list in recs_by_sig.items():
            rt_list = rts_by_sig.get(sig) or []
            if not rt_list:
                continue
            if len(rec_list) == 1 and len(rt_list) == 1:
                rt_i = rt_list[0]
                r_idx = rec_list[0]
                rec = records[r_idx]
                claimed_rts.add(rt_i)
                claimed_recs.add(r_idx)
                bound_by_rt[rt_i] = rec
                if str(rec["trade_id"] or "") != str(finalized_rts[rt_i]["trade_id"]):
                    reanchors.append((str(rec["trade_id"]), finalized_rts[rt_i], rec))
            elif use_entry_qty:
                # Disambiguate rare same-second entries strictly when `entry_qty` yields a unique 1:1 pair
                for r_idx in rec_list:
                    rec = records[r_idx]
                    rq = to_decimal(rec["entry_qty"])
                    if rq is None or rq <= DEC_ZERO:
                        continue
                    cands = [
                        rt_i
                        for rt_i in rt_list
                        if rt_i not in claimed_rts
                        and rq in (finalized_rts[rt_i]["entry_qty"], finalized_rts[rt_i]["day1_entry_qty"])
                    ]
                    if len(cands) == 1:
                        other_same_q = [
                            ri2
                            for ri2 in rec_list
                            if ri2 != r_idx and ri2 not in claimed_recs and to_decimal(records[ri2]["entry_qty"]) == rq
                        ]
                        if not other_same_q:
                            rt_i = cands[0]
                            claimed_rts.add(rt_i)
                            claimed_recs.add(r_idx)
                            bound_by_rt[rt_i] = rec
                            if str(rec["trade_id"] or "") != str(finalized_rts[rt_i]["trade_id"]):
                                reanchors.append((str(rec["trade_id"]), finalized_rts[rt_i], rec))

        # Tier 3: Strict Unique 1:1 `+-15s` Supersede Fallback (By-Order CSV -> Individual-Fills API)
        unclaimed_rt_indices = [i for i in range(len(finalized_rts)) if i not in claimed_rts]
        unclaimed_rec_indices = [i for i in range(len(records)) if i not in claimed_recs]
        if not unclaimed_rt_indices or not unclaimed_rec_indices:
            return bound_by_rt, reanchors

        rt_dts: Dict[int, Optional[dt.datetime]] = {
            i: JournalDB._parse_et_naive_safe(finalized_rts[i]["entry_time_et"]) for i in range(len(finalized_rts))
        }
        rts_by_group: Dict[Tuple[str, str, str], List[int]] = collections.defaultdict(list)
        all_rts_by_group: Dict[Tuple[str, str, str], List[int]] = collections.defaultdict(list)
        for i, rt in enumerate(finalized_rts):
            grp = (str(rt["account"]), str(rt["symbol"]), str(rt["side"]))
            all_rts_by_group[grp].append(i)
            if i not in claimed_rts:
                rts_by_group[grp].append(i)

        edges_from_rec: Dict[int, List[int]] = collections.defaultdict(list)
        edges_to_rt: Dict[int, List[int]] = collections.defaultdict(list)

        for r_idx in unclaimed_rec_indices:
            rec = records[r_idx]
            r_acct = str(rec["account"] or "")
            r_sym = str(rec["symbol"] or "")
            r_side = str(rec["side"] or "")
            rec_dt = JournalDB._parse_et_naive_safe(rec["entry_time_et"])
            if not (r_acct and r_sym and r_side and rec_dt):
                continue
            grp = (r_acct, r_sym, r_side)
            cand_rts = rts_by_group.get(grp) or []
            if not cand_rts:
                continue

            if use_entry_qty:
                rq = to_decimal(rec["entry_qty"])
                if rq is None or rq <= DEC_ZERO:
                    continue
                for rt_i in cand_rts:
                    dt_rt = rt_dts.get(rt_i)
                    if dt_rt is None:
                        continue
                    if abs((dt_rt - rec_dt).total_seconds()) <= 15.0 and rq in (
                        finalized_rts[rt_i]["entry_qty"],
                        finalized_rts[rt_i]["day1_entry_qty"],
                    ):
                        edges_from_rec[r_idx].append(rt_i)
                        edges_to_rt[rt_i].append(r_idx)
            else:
                # `trade_annotations` lacks `entry_qty`: require 0 other trades on `(acct, sym, side)` within +-60s
                near_any = [
                    all_i
                    for all_i in (all_rts_by_group.get(grp) or [])
                    if rt_dts.get(all_i) is not None and abs((rt_dts[all_i] - rec_dt).total_seconds()) <= 60.0  # type: ignore[operator]
                ]
                if len(near_any) == 1 and near_any[0] not in claimed_rts:
                    rt_i = near_any[0]
                    if abs((rt_dts[rt_i] - rec_dt).total_seconds()) <= 15.0:  # type: ignore[operator]
                        edges_from_rec[r_idx].append(rt_i)
                        edges_to_rt[rt_i].append(r_idx)

        for r_idx, rt_matches in edges_from_rec.items():
            if len(rt_matches) == 1:
                rt_i = rt_matches[0]
                if len(edges_to_rt.get(rt_i) or ()) == 1 and rt_i not in claimed_rts and r_idx not in claimed_recs:
                    rec = records[r_idx]
                    claimed_rts.add(rt_i)
                    claimed_recs.add(r_idx)
                    bound_by_rt[rt_i] = rec
                    reanchors.append((str(rec["trade_id"]), finalized_rts[rt_i], rec))

        return bound_by_rt, reanchors

    @staticmethod
    def _load_exclusion_config_conn(conn: sqlite3.Connection) -> Tuple[Dict[str, set[str]], bool]:
        ignored_map: Dict[str, set[str]] = collections.defaultdict(set)
        for r in conn.execute("SELECT account_scope, symbol FROM ignored_tickers").fetchall():
            sc = str(r["account_scope"] or "ALL").strip().upper() or "ALL"
            sy = str(r["symbol"] or "").strip().upper()
            if sy:
                ignored_map[sc].add(sy)
        meta_row = conn.execute(
            "SELECT meta_value FROM journal_meta WHERE meta_key = 'ignore_swing_trades'"
        ).fetchone()
        ignore_swings = bool(meta_row and str(meta_row["meta_value"]).strip() == "1")
        return ignored_map, ignore_swings

    @staticmethod
    def _compute_trade_exclusion(
        *,
        account: str,
        symbol: str,
        underlying: str,
        has_multiday_lot: bool,
        track_state: str,
        ignored_symbol_map: Dict[str, set[str]],
        ignore_swing_trades: bool,
    ) -> Tuple[int, str]:
        st = (track_state or "default").strip().lower()
        if st == "deleted":
            return 1, "deleted"
        if st == "ignored":
            return 1, "manual_ignore"
        if st == "track":
            return 0, ""
        acct_u = (account or "").strip().upper()
        sym_u = (symbol or "").strip().upper()
        und_u = (underlying or "").strip().upper()
        global_syms = ignored_symbol_map.get("ALL", set())
        acct_syms = ignored_symbol_map.get(acct_u, set())
        if (
            (sym_u and (sym_u in global_syms or sym_u in acct_syms))
            or (und_u and (und_u in global_syms or und_u in acct_syms))
        ):
            return 1, "ticker_rule"
        if ignore_swing_trades and has_multiday_lot:
            return 1, "swing_rule"
        return 0, ""

    def _restamp_exclusions_in_tx(self, conn: sqlite3.Connection) -> Dict[str, int]:
        """Re-evaluates `(is_excluded, exclude_reason)` across `trades` and propagates `is_excluded`
        to `lot_matches` inside an active `BEGIN IMMEDIATE` transaction (shared fast-path)."""
        ignored_map, ignore_swings = self._load_exclusion_config_conn(conn)
        ov_state_by_tid: Dict[str, str] = {
            str(r["trade_id"]): str(r["track_state"] or "default")
            for r in conn.execute("SELECT trade_id, track_state FROM trade_overrides").fetchall()
        }
        multiday_tids: set[str] = {
            str(r["trade_id"])
            for r in conn.execute(
                "SELECT DISTINCT trade_id FROM lot_matches WHERE entry_date_et != close_date_et"
            ).fetchall()
        }
        trade_rows = conn.execute(
            "SELECT trade_id, account, symbol, underlying, status, is_excluded, exclude_reason FROM trades"
        ).fetchall()

        updates: List[Tuple[int, str, str]] = []
        tracked_closed = 0
        tracked_open = 0
        excluded_total = 0

        for tr in trade_rows:
            tid = str(tr["trade_id"])
            excl_int, excl_reason = self._compute_trade_exclusion(
                account=str(tr["account"] or ""),
                symbol=str(tr["symbol"] or ""),
                underlying=str(tr["underlying"] or ""),
                has_multiday_lot=(tid in multiday_tids),
                track_state=ov_state_by_tid.get(tid, "default"),
                ignored_symbol_map=ignored_map,
                ignore_swing_trades=ignore_swings,
            )
            if excl_int:
                excluded_total += 1
            elif tr["status"] == "CLOSED":
                tracked_closed += 1
            else:
                tracked_open += 1

            if int(tr["is_excluded"] or 0) != excl_int or str(tr["exclude_reason"] or "") != excl_reason:
                updates.append((excl_int, excl_reason, tid))

        if updates:
            conn.executemany(
                "UPDATE trades SET is_excluded = ?, exclude_reason = ? WHERE trade_id = ?",
                updates,
            )
        conn.execute(
            """
            UPDATE lot_matches
               SET is_excluded = COALESCE(
                   (SELECT t.is_excluded FROM trades t WHERE t.trade_id = lot_matches.trade_id),
                   0
               )
             WHERE is_excluded != COALESCE(
                   (SELECT t2.is_excluded FROM trades t2 WHERE t2.trade_id = lot_matches.trade_id),
                   0
               )
            """
        )
        return {
            "closed_trades": tracked_closed,
            "open_trades": tracked_open,
            "excluded_trades": excluded_total,
        }

    def reapply_exclusion_rules(self, lock_timeout_sec: float = 3.0) -> Dict[str, int]:
        acquired = self._write_lock.acquire(timeout=max(0.1, float(lock_timeout_sec)))
        if not acquired:
            raise JournalDBBusyError(
                "Database is busy importing or syncing trades — wait a moment and try again."
            )
        try:
            conn = self._connect()
            try:
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                except sqlite3.OperationalError as oe:
                    if "locked" in str(oe).lower() or "busy" in str(oe).lower():
                        raise JournalDBBusyError(
                            "Database is busy importing or syncing trades — wait a moment and try again."
                        ) from oe
                    raise
                counts = self._restamp_exclusions_in_tx(conn)
                conn.execute("COMMIT;")
                return counts
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()
        finally:
            self._write_lock.release()

    def _heal_overrides_on_startup(self) -> None:
        """Fast (<1ms when idle) startup integrity check: if a `.prev` rollback to v2.3.0 ran
        `rebuild_trades()`, manual fee overrides or `is_excluded` flags are automatically restored."""
        needs_full_rebuild = False
        needs_restamp = False
        conn = self._connect()
        try:
            has_any_ov = conn.execute("SELECT 1 FROM trade_overrides LIMIT 1").fetchone() is not None
            has_any_ig = conn.execute("SELECT 1 FROM ignored_tickers LIMIT 1").fetchone() is not None
            sw_row = conn.execute(
                "SELECT meta_value FROM journal_meta WHERE meta_key = 'ignore_swing_trades'"
            ).fetchone()
            sw_on = bool(sw_row and str(sw_row["meta_value"]).strip() == "1")
            if not (has_any_ov or has_any_ig or sw_on):
                return
            if has_any_ov:
                unstamped_fee = conn.execute(
                    """
                    SELECT 1
                      FROM trade_overrides o
                      JOIN trades t ON t.trade_id = o.trade_id
                     WHERE t.status = 'CLOSED'
                       AND (o.custom_commissions IS NOT NULL OR o.custom_fees IS NOT NULL)
                       AND t.fees_status != 'manual'
                     LIMIT 1
                    """
                ).fetchone()
                unbound_ov = conn.execute(
                    """
                    SELECT 1
                      FROM trade_overrides o
                     WHERE NOT EXISTS (SELECT 1 FROM trades t WHERE t.trade_id = o.trade_id)
                     LIMIT 1
                    """
                ).fetchone()
                if unstamped_fee is not None or unbound_ov is not None:
                    needs_full_rebuild = True
                else:
                    needs_restamp = True
            else:
                needs_restamp = True
        finally:
            conn.close()

        if needs_full_rebuild:
            self.rebuild_trades()
        elif needs_restamp:
            self.reapply_exclusion_rules()

    # --------------------------------------------------------------------------
    # Deterministic Decimal Flat-to-Flat FIFO Round-Trip Engine
    # --------------------------------------------------------------------------

    def rebuild_trades(self) -> Dict[str, int]:
        """Rebuilds `trades`, `trade_executions`, and `lot_matches` deterministically
        from `executions` using Decimal arithmetic and largest-remainder fee allocation,
        while preserving user-authored `trade_annotations`, `trade_overrides` (manual fee
        edits + ignored/deleted tombstones), `ignored_tickers`, and `ignore_swing_trades`."""
        with self._write_lock:
            conn = self._connect()
            try:
                raw_execs = conn.execute(
                    """
                    SELECT exec_id, account, exec_time_utc, exec_time_et, trade_date_et,
                           source, source_seq, symbol, underlying, asset_type, multiplier,
                           side, pos_effect, qty, price, commission, fees, fees_status
                      FROM executions
                     ORDER BY account ASC, symbol ASC, asset_type ASC,
                              exec_time_utc ASC, source_seq ASC, exec_id ASC
                    """
                ).fetchall()

                def _exec_fee_mode(ex_row: sqlite3.Row, acct_name: str) -> str:
                    if ex_row["fees_status"] == "final":
                        return "final"
                    src_l = str(ex_row["source"] or "").lower()
                    if (
                        (src_l.startswith("webull") or acct_name.upper().startswith("WEBULL_"))
                        and ex_row["commission"] is None
                        and ex_row["fees"] is None
                    ):
                        return "unavailable"
                    return "provisional"

                def _merge_fee_modes(*modes: str) -> str:
                    if "provisional" in modes:
                        return "provisional"
                    if "unavailable" in modes:
                        return "unavailable"
                    return "final"

                annotation_rows = conn.execute(
                    "SELECT trade_id, account, symbol, side, entry_time_et, mae, mfe, tags_json, notes, updated_at_utc FROM trade_annotations"
                ).fetchall()
                override_rows = conn.execute(
                    "SELECT trade_id, account, symbol, underlying, side, entry_time_et, entry_qty, track_state, custom_commissions, custom_fees, updated_at_utc FROM trade_overrides"
                ).fetchall()
                ignored_symbol_map, ignore_swing_trades_on = self._load_exclusion_config_conn(conn)

                finalized_rts: List[Dict[str, Any]] = []
                trade_execs_agg: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
                orphan_quarantines: List[Tuple[Any, ...]] = []

                orphan_closes = 0
                manual_expiry_clamped = 0

                # Group executions by (account, symbol, asset_type)
                grouped: Dict[Tuple[str, str, str], List[sqlite3.Row]] = collections.defaultdict(list)
                for row in raw_execs:
                    grouped[(row["account"], row["symbol"], row["asset_type"])].append(row)

                for (acct, sym, asset_t), sym_execs in grouped.items():
                    # Partition synthetic `manual_expiry` executions to the END of each stream so real broker
                    # fills (e.g., an earlier close arriving later via CSV) always match first cleanly.
                    real_execs = [r for r in sym_execs if str(r["source"] or "") != "manual_expiry"]
                    manual_exp_execs = [r for r in sym_execs if str(r["source"] or "") == "manual_expiry"]
                    ordered_execs = real_execs + manual_exp_execs

                    open_lots: collections.deque[Dict[str, Any]] = collections.deque()
                    active_rt: Optional[Dict[str, Any]] = None
                    pos_side: Optional[str] = None  # 'Long' or 'Short'

                    def _finalize_active_rt(rt: Dict[str, Any], is_closed: bool) -> None:
                        total_entry_qty: Decimal = rt["entry_qty"]
                        total_exit_qty: Decimal = rt["exit_qty"]
                        open_rem_qty = total_entry_qty - total_exit_qty
                        avg_entry_d = (rt["entry_notional"] / total_entry_qty) if total_entry_qty > DEC_ZERO else DEC_ZERO
                        avg_exit_d = (rt["exit_notional"] / total_exit_qty) if total_exit_qty > DEC_ZERO else None

                        if is_closed:
                            status_s = "CLOSED"
                            exit_utc = rt["last_exit_utc"]
                            exit_et = rt["last_exit_et"]
                            trade_date = exit_et[:10] if exit_et else rt["entry_time_et"][:10]
                            t0 = dt.datetime.strptime(rt["entry_time_utc"], "%Y-%m-%dT%H:%M:%SZ")
                            t1 = dt.datetime.strptime(exit_utc, "%Y-%m-%dT%H:%M:%SZ")
                            hold_sec = max(0, int((t1 - t0).total_seconds()))
                        else:
                            status_s = "OPEN"
                            exit_utc = None
                            exit_et = None
                            trade_date = None
                            hold_sec = None

                        lots_list: List[Dict[str, Any]] = list(rt["lots"])
                        has_multiday_lot = any(ld["entry_date_et"] != ld["close_date_et"] for ld in lots_list)

                        finalized_rts.append(
                            {
                                "trade_id": rt["trade_id"],
                                "account": acct,
                                "symbol": sym,
                                "underlying": rt["underlying"],
                                "asset_type": asset_t,
                                "multiplier": rt["multiplier"],
                                "status": status_s,
                                "side": rt["side"],
                                "entry_time_utc": rt["entry_time_utc"],
                                "exit_time_utc": exit_utc,
                                "entry_time_et": rt["entry_time_et"],
                                "exit_time_et": exit_et,
                                "entry_date_et": rt["entry_time_et"][:10],
                                "trade_date_et": trade_date,
                                "hold_seconds": hold_sec,
                                "entry_qty": total_entry_qty,
                                "day1_entry_qty": rt["day1_entry_qty"],
                                "open_rem_qty": max(DEC_ZERO, open_rem_qty),
                                "avg_entry_d": avg_entry_d,
                                "avg_exit_d": avg_exit_d,
                                "gross_d": rt["gross_pnl"],
                                "broker_comm_d": rt["commissions"],
                                "broker_fees_d": rt["fees"],
                                "broker_fee_mode": rt["fee_mode"],
                                "lots": lots_list,
                                "has_multiday_lot": has_multiday_lot,
                                "is_flip_origin": bool(rt.get("is_flip_origin", False)),
                            }
                        )

                    def _record_trade_exec(
                        tid: str,
                        ex_row: sqlite3.Row,
                        role: str,
                        m_qty: Decimal,
                        alloc_comm: Decimal,
                        alloc_fees: Decimal,
                        ex_fmode: str,
                    ) -> None:
                        key = (tid, ex_row["exec_id"], role)
                        if key not in trade_execs_agg:
                            trade_execs_agg[key] = {
                                "trade_id": tid,
                                "exec_id": ex_row["exec_id"],
                                "leg_role": role,
                                "matched_qty": DEC_ZERO,
                                "price": Decimal(ex_row["price"]),
                                "exec_time_et": ex_row["exec_time_et"],
                                "side": ex_row["side"],
                                "pos_effect": ex_row["pos_effect"],
                                "allocated_commission": DEC_ZERO,
                                "allocated_fees": DEC_ZERO,
                                "fees_status": ex_fmode,
                            }
                        rec = trade_execs_agg[key]
                        rec["matched_qty"] += m_qty
                        rec["allocated_commission"] += alloc_comm
                        rec["allocated_fees"] += alloc_fees
                        rec["fees_status"] = _merge_fee_modes(rec["fees_status"], ex_fmode)

                    for ex in ordered_execs:
                        ex_qty = Decimal(ex["qty"])
                        ex_price = Decimal(ex["price"])
                        ex_mult = Decimal(ex["multiplier"])
                        ex_comm = Decimal(ex["commission"]) if ex["commission"] is not None else DEC_ZERO
                        ex_fees = Decimal(ex["fees"]) if ex["fees"] is not None else DEC_ZERO
                        ex_fmode = _exec_fee_mode(ex, acct)
                        ex_side = ex["side"]  # 'BUY' or 'SELL'
                        pos_eff = (ex["pos_effect"] or "AUTO").upper()

                        fill_dir = "Long" if ex_side == "BUY" else "Short"

                        # Synthetic `manual_expiry` executions are strictly closing-only, clamped to
                        # opposite open qty; any unused/excess qty is dropped silently (zero orphans, zero flips).
                        if str(ex["source"] or "") == "manual_expiry":
                            if pos_side is None or pos_side == fill_dir or not open_lots:
                                manual_expiry_clamped += 1
                                continue
                            opp_open_qty = sum((lot["rem_qty"] for lot in open_lots), DEC_ZERO)
                            if opp_open_qty <= DEC_ZERO:
                                manual_expiry_clamped += 1
                                continue
                            if ex_qty > opp_open_qty:
                                ex_qty = opp_open_qty
                                manual_expiry_clamped += 1

                        # Case 1: Flat or adding to existing same-direction position
                        if pos_side is None or pos_side == fill_dir:
                            # Guard against orphan TO CLOSE fill when currently flat!
                            if pos_side is None and pos_eff == "TO CLOSE":
                                orphan_closes += 1
                                q_raw = f"orphan1|{ex['exec_id']}"
                                qid = hashlib.sha256(q_raw.encode("utf-8")).hexdigest()
                                orphan_quarantines.append(
                                    (
                                        qid,
                                        acct,
                                        ex["exec_time_et"],
                                        ex["trade_date_et"],
                                        sym,
                                        asset_t,
                                        ex_side,
                                        pos_eff,
                                        ex["qty"],
                                        ex["price"],
                                        "orphan_close_without_prior_open",
                                        "fifo_engine",
                                        ex["exec_id"],
                                    )
                                )
                                continue

                            if active_rt is None:
                                pos_side = fill_dir
                                tid_seed = f"rt1|{acct}|{sym}|{asset_t}|{pos_side}|{ex['exec_time_utc']}|{ex['exec_id']}|0"
                                tid = hashlib.sha256(tid_seed.encode("utf-8")).hexdigest()[:24]
                                active_rt = {
                                    "trade_id": tid,
                                    "underlying": ex["underlying"],
                                    "multiplier": ex_mult,
                                    "side": pos_side,
                                    "entry_time_utc": ex["exec_time_utc"],
                                    "entry_time_et": ex["exec_time_et"],
                                    "last_exit_utc": None,
                                    "last_exit_et": None,
                                    "entry_qty": DEC_ZERO,
                                    "day1_entry_qty": DEC_ZERO,
                                    "exit_qty": DEC_ZERO,
                                    "entry_notional": DEC_ZERO,
                                    "exit_notional": DEC_ZERO,
                                    "gross_pnl": DEC_ZERO,
                                    "commissions": DEC_ZERO,
                                    "fees": DEC_ZERO,
                                    "fee_mode": "final",
                                    "lots": [],
                                    "is_flip_origin": False,
                                }

                            open_lots.append(
                                {
                                    "exec_id": ex["exec_id"],
                                    "orig_qty": ex_qty,
                                    "rem_qty": ex_qty,
                                    "price": ex_price,
                                    "time_et": ex["exec_time_et"],
                                    "date_et": ex["trade_date_et"],
                                    "rem_comm": ex_comm,
                                    "rem_fees": ex_fees,
                                    "fee_mode": ex_fmode,
                                }
                            )
                            active_rt["entry_qty"] += ex_qty
                            if ex["trade_date_et"] == active_rt["entry_time_et"][:10]:
                                active_rt["day1_entry_qty"] += ex_qty
                            active_rt["entry_notional"] += ex_qty * ex_price
                            active_rt["fee_mode"] = _merge_fee_modes(active_rt["fee_mode"], ex_fmode)
                            _record_trade_exec(active_rt["trade_id"], ex, "ENTRY", ex_qty, ex_comm, ex_fees, ex_fmode)
                            continue

                        # Case 2: Opposite-direction fill reducing, closing, or flipping active position
                        total_open_qty = sum((lot["rem_qty"] for lot in open_lots), DEC_ZERO)
                        close_total = min(ex_qty, total_open_qty)
                        remainder_qty = ex_qty - close_total

                        # First compute exact slice weights across all matched FIFO entry lots + optional flip remainder
                        matched_slices: List[Tuple[Dict[str, Any], Decimal]] = []
                        still_to_close = close_total
                        while still_to_close > DEC_ZERO and open_lots:
                            head = open_lots[0]
                            take = min(still_to_close, head["rem_qty"])
                            matched_slices.append((head, take))
                            still_to_close -= take
                            if take == head["rem_qty"]:
                                open_lots.popleft()
                            else:
                                # Defer mutating head['rem_qty'] until entry fee split is calculated
                                break

                        slice_weights = [take for _, take in matched_slices]
                        if remainder_qty > DEC_ZERO:
                            slice_weights.append(remainder_qty)

                        exit_comm_splits = allocate_pro_rata(ex_comm, slice_weights, FEE_QUANT)
                        exit_fees_splits = allocate_pro_rata(ex_fees, slice_weights, FEE_QUANT)

                        assert active_rt is not None
                        cur_tid = active_rt["trade_id"]
                        exit_comm_for_rt = DEC_ZERO
                        exit_fees_for_rt = DEC_ZERO

                        for idx_s, (lot, take) in enumerate(matched_slices):
                            # Allocate entry lot's remaining commission/fees pro-rata with largest-remainder exactness
                            if take == lot["rem_qty"]:
                                entry_c = lot["rem_comm"]
                                entry_f = lot["rem_fees"]
                                lot["rem_qty"] = DEC_ZERO
                                lot["rem_comm"] = DEC_ZERO
                                lot["rem_fees"] = DEC_ZERO
                            else:
                                rem_after = lot["rem_qty"] - take
                                entry_c = allocate_pro_rata(lot["rem_comm"], [take, rem_after], FEE_QUANT)[0]
                                entry_f = allocate_pro_rata(lot["rem_fees"], [take, rem_after], FEE_QUANT)[0]
                                lot["rem_qty"] = rem_after
                                lot["rem_comm"] -= entry_c
                                lot["rem_fees"] -= entry_f

                            exit_c = exit_comm_splits[idx_s]
                            exit_f = exit_fees_splits[idx_s]
                            exit_comm_for_rt += exit_c
                            exit_fees_for_rt += exit_f

                            direction_sign = DEC_ONE if pos_side == "Long" else Decimal("-1")
                            lot_gross = take * ex_mult * (ex_price - lot["price"]) * direction_sign
                            lot_comm = entry_c + exit_c
                            lot_fees = entry_f + exit_f
                            lot_net = lot_gross - lot_comm - lot_fees
                            lot_fmode = _merge_fee_modes(lot["fee_mode"], ex_fmode)

                            active_rt["exit_qty"] += take
                            active_rt["exit_notional"] += take * ex_price
                            active_rt["gross_pnl"] += lot_gross
                            active_rt["commissions"] += lot_comm
                            active_rt["fees"] += lot_fees
                            active_rt["last_exit_utc"] = ex["exec_time_utc"]
                            active_rt["last_exit_et"] = ex["exec_time_et"]
                            active_rt["fee_mode"] = _merge_fee_modes(active_rt["fee_mode"], lot_fmode)

                            active_rt["lots"].append(
                                {
                                    "trade_id": cur_tid,
                                    "account": acct,
                                    "symbol": sym,
                                    "underlying": ex["underlying"],
                                    "asset_type": asset_t,
                                    "side": pos_side,
                                    "open_exec_id": lot["exec_id"],
                                    "close_exec_id": ex["exec_id"],
                                    "matched_qty": take,
                                    "entry_price": lot["price"],
                                    "exit_price": ex_price,
                                    "entry_time_et": lot["time_et"],
                                    "close_time_et": ex["exec_time_et"],
                                    "entry_date_et": lot["date_et"],
                                    "close_date_et": ex["trade_date_et"],
                                    "gross_d": lot_gross,
                                    "comm_d": lot_comm,
                                    "fees_d": lot_fees,
                                    "net_d": lot_net,
                                    "fee_mode": lot_fmode,
                                }
                            )

                        _record_trade_exec(
                            cur_tid,
                            ex,
                            "EXIT",
                            close_total,
                            exit_comm_for_rt,
                            exit_fees_for_rt,
                            ex_fmode,
                        )

                        # Did the active round-trip flatten completely?
                        if not open_lots:
                            _finalize_active_rt(active_rt, is_closed=True)
                            active_rt = None
                            pos_side = None

                        # Handle any leftover remainder on an across-zero flip vs. orphan excess TO CLOSE
                        if remainder_qty > DEC_ZERO:
                            flip_comm = exit_comm_splits[-1]
                            flip_fees = exit_fees_splits[-1]
                            if pos_eff == "TO CLOSE":
                                # Uncovered excess on an explicit TO CLOSE -> quarantine excess instead of phantom flip!
                                orphan_closes += 1
                                q_raw = f"orphan_excess1|{ex['exec_id']}"
                                qid = hashlib.sha256(q_raw.encode("utf-8")).hexdigest()
                                orphan_quarantines.append(
                                    (
                                        qid,
                                        acct,
                                        ex["exec_time_et"],
                                        ex["trade_date_et"],
                                        sym,
                                        asset_t,
                                        ex_side,
                                        pos_eff,
                                        dec_str(remainder_qty, QTY_QUANT) or "0",
                                        ex["price"],
                                        "orphan_excess_close_exceeded_open_qty",
                                        "fifo_engine",
                                        ex["exec_id"],
                                    )
                                )
                            else:
                                # Genuine position flip (e.g. +100 Long + SELL 250 AUTO/TO OPEN -> opens -150 Short!)
                                pos_side = fill_dir
                                tid_seed = f"rt1|{acct}|{sym}|{asset_t}|{pos_side}|{ex['exec_time_utc']}|{ex['exec_id']}|flip"
                                new_tid = hashlib.sha256(tid_seed.encode("utf-8")).hexdigest()[:24]
                                active_rt = {
                                    "trade_id": new_tid,
                                    "underlying": ex["underlying"],
                                    "multiplier": ex_mult,
                                    "side": pos_side,
                                    "entry_time_utc": ex["exec_time_utc"],
                                    "entry_time_et": ex["exec_time_et"],
                                    "last_exit_utc": None,
                                    "last_exit_et": None,
                                    "entry_qty": remainder_qty,
                                    "day1_entry_qty": remainder_qty,
                                    "exit_qty": DEC_ZERO,
                                    "entry_notional": remainder_qty * ex_price,
                                    "exit_notional": DEC_ZERO,
                                    "gross_pnl": DEC_ZERO,
                                    "commissions": DEC_ZERO,
                                    "fees": DEC_ZERO,
                                    "fee_mode": ex_fmode,
                                    "lots": [],
                                    "is_flip_origin": True,
                                }
                                open_lots.append(
                                    {
                                        "exec_id": ex["exec_id"],
                                        "orig_qty": remainder_qty,
                                        "rem_qty": remainder_qty,
                                        "price": ex_price,
                                        "time_et": ex["exec_time_et"],
                                        "date_et": ex["trade_date_et"],
                                        "rem_comm": flip_comm,
                                        "rem_fees": flip_fees,
                                        "fee_mode": ex_fmode,
                                    }
                                )
                                _record_trade_exec(new_tid, ex, "ENTRY", remainder_qty, flip_comm, flip_fees, ex_fmode)

                    # If position remains open at end of execution stream, record OPEN trade
                    if active_rt is not None and open_lots:
                        # Include open entry lots' commissions/fees on open snapshot
                        open_c = sum((lot["rem_comm"] for lot in open_lots), DEC_ZERO)
                        open_f = sum((lot["rem_fees"] for lot in open_lots), DEC_ZERO)
                        active_rt["commissions"] += open_c
                        active_rt["fees"] += open_f
                        _finalize_active_rt(active_rt, is_closed=False)

                # Global 3-tier post-pass across ALL finalized round-trips (`OPEN` + `CLOSED`)
                bound_anns, ann_reanchors = self._bind_records_3tier(
                    finalized_rts, annotation_rows, use_entry_qty=False
                )
                bound_ovs, ov_reanchors = self._bind_records_3tier(
                    finalized_rts, override_rows, use_entry_qty=True
                )

                trades_to_insert: List[Tuple[Any, ...]] = []
                lot_matches_to_insert: List[Tuple[Any, ...]] = []
                closed_count = 0
                open_count = 0
                excluded_count = 0

                for rt_i, rt in enumerate(finalized_rts):
                    ann = bound_anns.get(rt_i)
                    ov = bound_ovs.get(rt_i)

                    tags_json = ann["tags_json"] if ann else "[]"
                    notes = ann["notes"] if ann else ""
                    mae = ann["mae"] if ann else None
                    mfe = ann["mfe"] if ann else None

                    ov_state = str(ov["track_state"] or "default") if ov else "default"
                    ov_comm_s = ov["custom_commissions"] if ov else None
                    ov_fees_s = ov["custom_fees"] if ov else None

                    gross_d: Decimal = rt["gross_d"]
                    comm_d: Decimal = rt["broker_comm_d"]
                    fees_d: Decimal = rt["broker_fees_d"]
                    fee_mode: str = rt["broker_fee_mode"]

                    # Manual commission/fee overrides apply strictly to CLOSED trades (`B5`).
                    # Only re-allocate the explicitly overridden column (`custom_commissions` vs `custom_fees`)
                    # so partial overrides never smear an untouched broker regulatory fee column across multi-day lots.
                    if rt["status"] == "CLOSED" and (ov_comm_s is not None or ov_fees_s is not None):
                        if ov_comm_s is not None:
                            comm_d = Decimal(str(ov_comm_s))
                        if ov_fees_s is not None:
                            fees_d = Decimal(str(ov_fees_s))
                        fee_mode = "manual"
                        if rt["lots"]:
                            l_weights = [ld["matched_qty"] for ld in rt["lots"]]
                            c_allocs = allocate_pro_rata(comm_d, l_weights, FEE_QUANT) if ov_comm_s is not None else None
                            f_allocs = allocate_pro_rata(fees_d, l_weights, FEE_QUANT) if ov_fees_s is not None else None
                            for idx_l, ld in enumerate(rt["lots"]):
                                if c_allocs is not None:
                                    ld["comm_d"] = c_allocs[idx_l]
                                if f_allocs is not None:
                                    ld["fees_d"] = f_allocs[idx_l]
                                ld["net_d"] = ld["gross_d"] - ld["comm_d"] - ld["fees_d"]
                                ld["fee_mode"] = "manual"

                    net_d = gross_d - comm_d - fees_d
                    if rt["status"] == "CLOSED":
                        is_scratch_int = 1 if net_d.quantize(CENT_QUANT, rounding=ROUND_HALF_UP) == DEC_ZERO else 0
                    else:
                        is_scratch_int = 0

                    excl_int, excl_reason = self._compute_trade_exclusion(
                        account=rt["account"],
                        symbol=rt["symbol"],
                        underlying=rt["underlying"],
                        has_multiday_lot=rt["has_multiday_lot"],
                        track_state=ov_state,
                        ignored_symbol_map=ignored_symbol_map,
                        ignore_swing_trades=ignore_swing_trades_on,
                    )
                    if excl_int:
                        excluded_count += 1
                    elif rt["status"] == "CLOSED":
                        closed_count += 1
                    else:
                        open_count += 1

                    trades_to_insert.append(
                        (
                            rt["trade_id"],
                            rt["account"],
                            rt["symbol"],
                            rt["underlying"],
                            rt["asset_type"],
                            float(rt["multiplier"]),
                            rt["status"],
                            rt["side"],
                            rt["entry_time_utc"],
                            rt["exit_time_utc"],
                            rt["entry_time_et"],
                            rt["exit_time_et"],
                            rt["entry_date_et"],
                            rt["trade_date_et"],
                            rt["hold_seconds"],
                            float(rt["entry_qty"]),
                            float(rt["open_rem_qty"]),
                            float(rt["avg_entry_d"].quantize(AVG_PRICE_QUANT, rounding=ROUND_HALF_UP)),
                            float(rt["avg_exit_d"].quantize(AVG_PRICE_QUANT, rounding=ROUND_HALF_UP))
                            if rt["avg_exit_d"] is not None
                            else None,
                            dec_money_float(gross_d),
                            dec_money_float(comm_d),
                            dec_money_float(fees_d),
                            dec_money_float(net_d),
                            fee_mode,
                            is_scratch_int,
                            mae,
                            mfe,
                            classify_time_bucket_custom(rt["entry_time_et"]),
                            tags_json,
                            notes,
                            excl_int,
                            excl_reason,
                            1 if rt.get("is_flip_origin") else 0,
                        )
                    )

                    for ld in rt["lots"]:
                        lot_matches_to_insert.append(
                            (
                                ld["trade_id"],
                                ld["account"],
                                ld["symbol"],
                                ld["underlying"],
                                ld["asset_type"],
                                ld["side"],
                                ld["open_exec_id"],
                                ld["close_exec_id"],
                                float(ld["matched_qty"]),
                                float(ld["entry_price"]),
                                float(ld["exit_price"]),
                                ld["entry_time_et"],
                                ld["close_time_et"],
                                ld["entry_date_et"],
                                ld["close_date_et"],
                                dec_money_float(ld["gross_d"]),
                                dec_money_float(ld["comm_d"]),
                                dec_money_float(ld["fees_d"]),
                                dec_money_float(ld["net_d"]),
                                ld["fee_mode"],
                                excl_int,
                            )
                        )

                # Write derived tables + Tier-2/3 re-anchors atomically
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute("DELETE FROM lot_matches;")
                conn.execute("DELETE FROM trade_executions;")
                conn.execute("DELETE FROM trades;")
                conn.execute("DELETE FROM quarantined_fills WHERE source = 'fifo_engine';")

                if ann_reanchors:
                    for old_tid, _, _ in ann_reanchors:
                        conn.execute("DELETE FROM trade_annotations WHERE trade_id = ?", (old_tid,))
                    for _, rt_hit, ann_rec in ann_reanchors:
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO trade_annotations (
                                trade_id, account, symbol, side, entry_time_et, mae, mfe, tags_json, notes, updated_at_utc
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                rt_hit["trade_id"],
                                rt_hit["account"],
                                rt_hit["symbol"],
                                rt_hit["side"],
                                rt_hit["entry_time_et"],
                                ann_rec["mae"],
                                ann_rec["mfe"],
                                ann_rec["tags_json"],
                                ann_rec["notes"],
                                ann_rec["updated_at_utc"],
                            ),
                        )

                if ov_reanchors:
                    for old_tid, _, _ in ov_reanchors:
                        conn.execute("DELETE FROM trade_overrides WHERE trade_id = ?", (old_tid,))
                    for _, rt_hit, ov_rec in ov_reanchors:
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO trade_overrides (
                                trade_id, account, symbol, underlying, side, entry_time_et, entry_qty,
                                track_state, custom_commissions, custom_fees, updated_at_utc
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                rt_hit["trade_id"],
                                rt_hit["account"],
                                rt_hit["symbol"],
                                rt_hit["underlying"],
                                rt_hit["side"],
                                rt_hit["entry_time_et"],
                                dec_str(rt_hit["entry_qty"], QTY_QUANT) or "0",
                                ov_rec["track_state"],
                                ov_rec["custom_commissions"],
                                ov_rec["custom_fees"],
                                ov_rec["updated_at_utc"],
                            ),
                        )

                if trades_to_insert:
                    conn.executemany(
                        """
                        INSERT INTO trades (
                            trade_id, account, symbol, underlying, asset_type, multiplier,
                            status, side, entry_time_utc, exit_time_utc, entry_time_et, exit_time_et,
                            entry_date_et, trade_date_et, hold_seconds, total_shares, open_shares,
                            avg_entry, avg_exit, gross_pnl, commissions, fees, net_pnl, fees_status,
                            is_scratch, mae, mfe, entry_bucket_et, tags_json, notes, is_excluded, exclude_reason,
                            is_flip_origin
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        trades_to_insert,
                    )

                if trade_execs_agg:
                    conn.executemany(
                        """
                        INSERT INTO trade_executions (
                            trade_id, exec_id, leg_role, matched_qty, price, exec_time_et,
                            side, pos_effect, allocated_commission, allocated_fees, fees_status
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                v["trade_id"],
                                v["exec_id"],
                                v["leg_role"],
                                float(v["matched_qty"]),
                                float(v["price"]),
                                v["exec_time_et"],
                                v["side"],
                                v["pos_effect"],
                                dec_money_float(v["allocated_commission"]),
                                dec_money_float(v["allocated_fees"]),
                                v["fees_status"],
                            )
                            for v in trade_execs_agg.values()
                        ],
                    )

                if lot_matches_to_insert:
                    conn.executemany(
                        """
                        INSERT INTO lot_matches (
                            trade_id, account, symbol, underlying, asset_type, side,
                            open_exec_id, close_exec_id, matched_qty, entry_price, exit_price,
                            entry_time_et, close_time_et, entry_date_et, close_date_et,
                            gross_pnl, commissions, fees, net_pnl, fees_status, is_excluded
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        lot_matches_to_insert,
                    )

                if orphan_quarantines:
                    conn.executemany(
                        """
                        INSERT OR IGNORE INTO quarantined_fills (
                            quarantine_id, account, exec_time_et, trade_date_et, symbol,
                            asset_type, side, pos_effect, qty, price, reason, source, raw_ref
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        orphan_quarantines,
                    )

                conn.execute(
                    "DELETE FROM journal_meta WHERE meta_key = 'pending_wb_dedup_rebuild'"
                )
                conn.execute("COMMIT;")
                return {
                    "closed_trades": closed_count,
                    "open_trades": open_count,
                    "excluded_trades": excluded_count,
                    "orphan_closes": orphan_closes,
                    "manual_expiry_clamped": manual_expiry_clamped,
                }
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()

    # --------------------------------------------------------------------------
    # Trade Overrides (Ignore / Delete / Restore / Manual Fees) & Swing Rules
    # --------------------------------------------------------------------------

    def save_trade_override(
        self,
        trade_id: str,
        *,
        track_state: Optional[str] = None,
        custom_commissions: Any = _UNSET,
        custom_fees: Any = _UNSET,
        reset_fees: bool = False,
        lock_timeout_sec: float = 3.0,
    ) -> Dict[str, Any]:
        """Persists a sync-proof per-trade override (`track_state` in `default|track|ignored|deleted`
        and/or manual `custom_commissions` / `custom_fees` on `CLOSED` trades) and updates derived
        `trades` + `lot_matches` atomically."""
        tid = str(trade_id or "").strip().lower()
        if not re.match(r"^[0-9a-f]{24}$", tid):
            raise ValueError("Invalid 24-character hex 'trade_id'.")

        next_state_in: Optional[str] = None
        if track_state is not None:
            if not isinstance(track_state, str) or track_state.strip().lower() not in ALLOWED_TRACK_STATES:
                raise ValueError("Invalid 'track_state' (expected 'default', 'track', 'ignored', or 'deleted').")
            next_state_in = track_state.strip().lower()

        if type(reset_fees) is not bool:
            raise ValueError("Expected strict boolean for 'reset_fees'.")

        valid_comm_in: Any = _UNSET
        valid_fees_in: Any = _UNSET
        if not reset_fees:
            if custom_commissions is not _UNSET:
                valid_comm_in = _validate_manual_fee_decimal(custom_commissions, "custom_commissions")
            if custom_fees is not _UNSET:
                valid_fees_in = _validate_manual_fee_decimal(custom_fees, "custom_fees")

        ts = now_utc_iso()
        needs_full_rebuild = False

        acquired = self._write_lock.acquire(timeout=max(0.1, float(lock_timeout_sec)))
        if not acquired:
            raise JournalDBBusyError(
                "Database is busy importing or syncing trades — wait a moment and try again."
            )
        try:
            conn = self._connect()
            try:
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                except sqlite3.OperationalError as oe:
                    if "locked" in str(oe).lower() or "busy" in str(oe).lower():
                        raise JournalDBBusyError(
                            "Database is busy importing or syncing trades — wait a moment and try again."
                        ) from oe
                    raise

                tr_row = conn.execute(
                    """
                    SELECT trade_id, account, symbol, underlying, side, status, entry_time_et,
                           total_shares, gross_pnl, commissions, fees, fees_status
                      FROM trades
                     WHERE trade_id = ?
                    """,
                    (tid,),
                ).fetchone()
                cur_ov = conn.execute(
                    """
                    SELECT trade_id, account, symbol, underlying, side, entry_time_et, entry_qty,
                           track_state, custom_commissions, custom_fees
                      FROM trade_overrides
                     WHERE trade_id = ?
                    """,
                    (tid,),
                ).fetchone()

                if tr_row is None and cur_ov is None:
                    conn.execute("ROLLBACK;")
                    raise KeyError(f"Trade {tid} not found.")

                fee_mutation_requested = bool(
                    reset_fees or valid_comm_in is not _UNSET or valid_fees_in is not _UNSET
                )
                if fee_mutation_requested:
                    if tr_row is None:
                        conn.execute("ROLLBACK;")
                        raise KeyError(f"Trade {tid} not found.")
                    if str(tr_row["status"]) != "CLOSED":
                        conn.execute("ROLLBACK;")
                        raise TradeOverrideOpenTradeError(
                            "Manual commission and fee edits are only available once a trade is CLOSED."
                        )

                prev_state = str(cur_ov["track_state"] or "default") if cur_ov else "default"
                prev_comm = cur_ov["custom_commissions"] if cur_ov else None
                prev_fees = cur_ov["custom_fees"] if cur_ov else None

                eff_state = next_state_in if next_state_in is not None else prev_state
                if reset_fees:
                    eff_comm = None
                    eff_fees = None
                else:
                    eff_comm = prev_comm if valid_comm_in is _UNSET else valid_comm_in
                    eff_fees = prev_fees if valid_fees_in is _UNSET else valid_fees_in

                had_manual_fees = bool(
                    (prev_comm is not None or prev_fees is not None)
                    or (tr_row is not None and str(tr_row["fees_status"]) == "manual")
                )
                now_has_manual_fees = bool(eff_comm is not None or eff_fees is not None)
                if had_manual_fees and (
                    not now_has_manual_fees
                    or (prev_comm is not None and eff_comm is None)
                    or (prev_fees is not None and eff_fees is None)
                ):
                    # Clearing one or both custom fee fields requires restoring exact broker execution allocations
                    needs_full_rebuild = True

                if eff_state == "default" and eff_comm is None and eff_fees is None:
                    conn.execute("DELETE FROM trade_overrides WHERE trade_id = ?", (tid,))
                else:
                    acct_s = str(tr_row["account"]) if tr_row else str(cur_ov["account"])  # type: ignore[index]
                    sym_s = str(tr_row["symbol"]) if tr_row else str(cur_ov["symbol"])  # type: ignore[index]
                    und_s = str(tr_row["underlying"]) if tr_row else str(cur_ov["underlying"] or "")  # type: ignore[index]
                    side_s = str(tr_row["side"]) if tr_row else str(cur_ov["side"])  # type: ignore[index]
                    et_s = str(tr_row["entry_time_et"]) if tr_row else str(cur_ov["entry_time_et"])  # type: ignore[index]
                    eq_s = (
                        (dec_str(to_decimal(tr_row["total_shares"]), QTY_QUANT) or "0")
                        if tr_row is not None
                        else str(cur_ov["entry_qty"] or "0")  # type: ignore[index]
                    )
                    conn.execute(
                        """
                        INSERT INTO trade_overrides (
                            trade_id, account, symbol, underlying, side, entry_time_et, entry_qty,
                            track_state, custom_commissions, custom_fees, updated_at_utc
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(trade_id) DO UPDATE SET
                            account = excluded.account,
                            symbol = excluded.symbol,
                            underlying = excluded.underlying,
                            side = excluded.side,
                            entry_time_et = excluded.entry_time_et,
                            entry_qty = excluded.entry_qty,
                            track_state = excluded.track_state,
                            custom_commissions = excluded.custom_commissions,
                            custom_fees = excluded.custom_fees,
                            updated_at_utc = excluded.updated_at_utc
                        """,
                        (tid, acct_s, sym_s, und_s, side_s, et_s, eq_s, eff_state, eff_comm, eff_fees, ts),
                    )

                # Fast-path in-place pro-rata fee update when setting/updating custom fees on a CLOSED trade
                if not needs_full_rebuild and fee_mutation_requested and now_has_manual_fees and tr_row is not None:
                    lot_rows = conn.execute(
                        "SELECT match_id, matched_qty, gross_pnl, commissions, fees FROM lot_matches WHERE trade_id = ? ORDER BY match_id ASC",
                        (tid,),
                    ).fetchall()
                    gross_d = Decimal(str(tr_row["gross_pnl"]))
                    c_d = Decimal(str(eff_comm)) if eff_comm is not None else Decimal(str(tr_row["commissions"]))
                    f_d = Decimal(str(eff_fees)) if eff_fees is not None else Decimal(str(tr_row["fees"]))

                    if lot_rows:
                        weights = [Decimal(str(lr["matched_qty"])) for lr in lot_rows]
                        c_splits = allocate_pro_rata(c_d, weights, FEE_QUANT) if eff_comm is not None else None
                        f_splits = allocate_pro_rata(f_d, weights, FEE_QUANT) if eff_fees is not None else None
                        c_lot_sum = DEC_ZERO
                        f_lot_sum = DEC_ZERO
                        for idx_l, lr in enumerate(lot_rows):
                            lg_d = Decimal(str(lr["gross_pnl"]))
                            lc_d = c_splits[idx_l] if c_splits is not None else Decimal(str(lr["commissions"]))
                            lf_d = f_splits[idx_l] if f_splits is not None else Decimal(str(lr["fees"]))
                            c_lot_sum += lc_d
                            f_lot_sum += lf_d
                            ln_d = lg_d - lc_d - lf_d
                            conn.execute(
                                """
                                UPDATE lot_matches
                                   SET commissions = ?, fees = ?, net_pnl = ?, fees_status = 'manual'
                                 WHERE match_id = ?
                                """,
                                (dec_money_float(lc_d), dec_money_float(lf_d), dec_money_float(ln_d), int(lr["match_id"])),
                            )
                        if eff_comm is None:
                            c_d = c_lot_sum
                        if eff_fees is None:
                            f_d = f_lot_sum

                    net_d = gross_d - c_d - f_d
                    is_sc = 1 if net_d.quantize(CENT_QUANT, rounding=ROUND_HALF_UP) == DEC_ZERO else 0

                    conn.execute(
                        """
                        UPDATE trades
                           SET commissions = ?, fees = ?, net_pnl = ?, fees_status = 'manual', is_scratch = ?
                         WHERE trade_id = ?
                        """,
                        (dec_money_float(c_d), dec_money_float(f_d), dec_money_float(net_d), is_sc, tid),
                    )

                if not needs_full_rebuild:
                    self._restamp_exclusions_in_tx(conn)

                conn.execute("COMMIT;")
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()

            if needs_full_rebuild:
                self.rebuild_trades()

            conn_r = self._connect()
            try:
                tr_after = conn_r.execute(
                    """
                    SELECT trade_id, status, commissions, fees, net_pnl, fees_status, is_excluded, exclude_reason
                      FROM trades
                     WHERE trade_id = ?
                    """,
                    (tid,),
                ).fetchone()
            finally:
                conn_r.close()

            return {
                "trade_id": tid,
                "track_state": eff_state,
                "custom_commissions": float(Decimal(eff_comm)) if eff_comm is not None else None,
                "custom_fees": float(Decimal(eff_fees)) if eff_fees is not None else None,
                "commissions": round(float(tr_after["commissions"]), 4) if tr_after else None,
                "fees": round(float(tr_after["fees"]), 4) if tr_after else None,
                "net_pnl": round(float(tr_after["net_pnl"]), 2) if tr_after else None,
                "fees_status": str(tr_after["fees_status"]) if tr_after else None,
                "is_excluded": bool(int(tr_after["is_excluded"] or 0)) if tr_after else (eff_state in ("ignored", "deleted")),
                "exclude_reason": str(tr_after["exclude_reason"] or "") if tr_after else "",
                "updated_at_utc": ts,
            }
        finally:
            self._write_lock.release()

    def expire_open_option_trades(
        self,
        trade_ids: Sequence[str],
        *,
        today_et_str: Optional[str] = None,
        lock_timeout_sec: float = 3.0,
    ) -> Dict[str, Any]:
        """Manually expires one or more past-expiry OPEN Webull OPTION trades at `$0.00` by
        upserting a deterministic synthetic execution (`source='manual_expiry'`,
        `source_key='manual_expiry1|<account>|<symbol>'`) at `<exp_date_et> 16:15:00` ET with
        `price='0'`, `commission='0'`, `fees='0'`, `fees_status='final'`, `pos_effect='TO CLOSE'`,
        then rebuilding trades deterministically."""
        if not isinstance(trade_ids, (list, tuple)) or not trade_ids:
            raise ValueError("Expected a non-empty list of trade_ids.")
        if len(trade_ids) > 200:
            raise ValueError("Too many trade_ids in a single batch (max 200).")

        clean_tids: List[str] = []
        seen_tids: set[str] = set()
        for raw_tid in trade_ids:
            tid = str(raw_tid or "").strip().lower()
            if not re.match(r"^[0-9a-f]{24}$", tid):
                raise ValueError("Invalid 24-character hex 'trade_id'.")
            if tid not in seen_tids:
                seen_tids.add(tid)
                clean_tids.append(tid)

        eff_today_et = str(today_et_str or now_et_date_str()).strip()
        ts_now = now_utc_iso()

        acquired = self._write_lock.acquire(timeout=max(0.1, float(lock_timeout_sec)))
        if not acquired:
            raise JournalDBBusyError(
                "Database is busy importing or syncing trades — wait a moment and try again."
            )
        try:
            expired_items: List[Dict[str, Any]] = []
            conn = self._connect()
            try:
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                except sqlite3.OperationalError as oe:
                    if "locked" in str(oe).lower() or "busy" in str(oe).lower():
                        raise JournalDBBusyError(
                            "Database is busy importing or syncing trades — wait a moment and try again."
                        ) from oe
                    raise

                validated_targets: List[Tuple[sqlite3.Row, str, Decimal, str]] = []
                for tid in clean_tids:
                    tr_row = conn.execute(
                        """
                        SELECT trade_id, account, symbol, underlying, asset_type, multiplier,
                               status, side, open_shares, exclude_reason
                          FROM trades
                         WHERE trade_id = ?
                        """,
                        (tid,),
                    ).fetchone()
                    if tr_row is None:
                        raise KeyError(f"Trade {tid} not found.")
                    if str(tr_row["exclude_reason"] or "") == "deleted":
                        raise ValueError("Cannot expire a deleted trade.")
                    if str(tr_row["status"] or "") != "OPEN":
                        raise ValueError("Only OPEN positions can be expired at $0.00.")
                    acct_s = str(tr_row["account"] or "")
                    if not acct_s.upper().startswith("WEBULL_"):
                        raise ValueError("Manual $0.00 expiration is strictly limited to Webull accounts.")
                    asset_t = str(tr_row["asset_type"] or "").upper()
                    if asset_t != "OPTION":
                        raise ValueError("Manual $0.00 expiration is strictly limited to OPTION positions.")
                    exp_date_et = extract_canonical_option_expiry_date(tr_row["symbol"], asset_t)
                    if not exp_date_et or not (exp_date_et < eff_today_et):
                        raise ValueError(
                            "Option contract is not past expiration (expiration date must be before today ET)."
                        )
                    open_qty_d = to_decimal(tr_row["open_shares"], DEC_ZERO) or DEC_ZERO
                    if open_qty_d <= DEC_ZERO:
                        raise ValueError("Position has zero open contracts remaining.")
                    side_s = str(tr_row["side"] or "")
                    if side_s == "Long":
                        close_side = "SELL"
                    elif side_s == "Short":
                        close_side = "BUY"
                    else:
                        raise ValueError(f"Unsupported trade side: {side_s!r}")
                    validated_targets.append((tr_row, exp_date_et, open_qty_d, close_side))

                row_seq = conn.execute("SELECT COALESCE(MAX(source_seq), 0) AS m FROM executions").fetchone()
                next_seq = int(row_seq["m"] if row_seq else 0) + 1

                for tr_row, exp_date_et, open_qty_d, close_side in validated_targets:
                    acct_s = str(tr_row["account"])
                    sym_s = str(tr_row["symbol"])
                    und_s = str(tr_row["underlying"] or sym_s.split()[0])
                    mult_s = dec_str(to_decimal(tr_row["multiplier"], DEC_HUNDRED), QTY_QUANT) or "100"
                    exec_time_et = f"{exp_date_et} 16:15:00"
                    exec_time_utc = et_str_to_utc_iso(exec_time_et)
                    src = "manual_expiry"
                    src_key = f"manual_expiry1|{acct_s}|{sym_s}"
                    exec_id = hashlib.sha256(f"{src}:{src_key}".encode("utf-8")).hexdigest()
                    raw_ref = f"manual_expiry:{exp_date_et}"

                    existing = conn.execute(
                        """
                        SELECT exec_id, side, qty
                          FROM executions
                         WHERE account = ? AND symbol = ? AND source = 'manual_expiry'
                         LIMIT 1
                        """,
                        (acct_s, sym_s),
                    ).fetchone()
                    target_exec_id = str(existing["exec_id"]) if existing is not None else exec_id
                    if existing is not None:
                        if str(existing["side"]) == close_side:
                            prev_q = to_decimal(existing["qty"], DEC_ZERO) or DEC_ZERO
                            new_qty_s = dec_str(prev_q + open_qty_d, QTY_QUANT) or "0"
                        else:
                            new_qty_s = dec_str(open_qty_d, QTY_QUANT) or "0"
                        conn.execute(
                            """
                            UPDATE executions
                               SET exec_time_utc = ?, exec_time_et = ?, trade_date_et = ?,
                                   side = ?, pos_effect = 'TO CLOSE', qty = ?, price = '0',
                                   commission = '0', fees = '0', fees_status = 'final',
                                   source = 'manual_expiry', raw_ref = ?
                             WHERE exec_id = ?
                            """,
                            (exec_time_utc, exec_time_et, exp_date_et, close_side, new_qty_s, raw_ref, target_exec_id),
                        )
                    else:
                        qty_s = dec_str(open_qty_d, QTY_QUANT) or "0"
                        conn.execute(
                            """
                            INSERT INTO executions (
                                exec_id, account, exec_time_utc, exec_time_et, trade_date_et,
                                source_seq, symbol, underlying, asset_type, multiplier,
                                side, pos_effect, qty, price, commission, fees, fees_status,
                                source, raw_ref
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'OPTION', ?, ?, 'TO CLOSE', ?, '0', '0', '0', 'final', 'manual_expiry', ?)
                            """,
                            (
                                target_exec_id,
                                acct_s,
                                exec_time_utc,
                                exec_time_et,
                                exp_date_et,
                                next_seq,
                                sym_s,
                                und_s,
                                mult_s,
                                close_side,
                                qty_s,
                                raw_ref,
                            ),
                        )
                        next_seq += 1

                    conn.execute(
                        """
                        INSERT OR REPLACE INTO exec_aliases (source, source_key, exec_id, created_at_utc)
                        VALUES (?, ?, ?, ?)
                        """,
                        (src, src_key, target_exec_id, ts_now),
                    )
                    expired_items.append(
                        {
                            "trade_id": str(tr_row["trade_id"]),
                            "symbol": sym_s,
                            "expiry_date_et": exp_date_et,
                            "side": str(tr_row["side"]),
                            "qty": float(open_qty_d),
                        }
                    )

                conn.execute("COMMIT;")
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()

            rb = self.rebuild_trades()
            conn_log = self._connect()
            try:
                conn_log.execute("BEGIN IMMEDIATE;")
                conn_log.execute(
                    """
                    INSERT INTO import_log (
                        timestamp_utc, source, target_ref, files_scanned, new_fills,
                        skipped_fills, upgraded_fills, warnings_count, trades_built, summary_json
                    ) VALUES (?, 'manual_expiry', 'manual_expiry', 0, ?, 0, 0, 0, ?, ?)
                    """,
                    (
                        ts_now,
                        len(expired_items),
                        int(rb.get("closed_trades") or 0),
                        json.dumps({"expired_count": len(expired_items)}),
                    ),
                )
                conn_log.execute("COMMIT;")
            except Exception:
                try:
                    if conn_log.in_transaction:
                        conn_log.execute("ROLLBACK;")
                except Exception:
                    pass
            finally:
                conn_log.close()

            return {
                "expired_count": len(expired_items),
                "expired_trades": expired_items,
                "closed_trades": rb["closed_trades"],
                "open_trades": rb["open_trades"],
                "manual_expiry_clamped": rb.get("manual_expiry_clamped", 0),
            }
        finally:
            self._write_lock.release()

    def undo_manual_option_expiry(
        self,
        trade_id: str,
        *,
        lock_timeout_sec: float = 3.0,
    ) -> Dict[str, Any]:
        """Reverts a manual `$0.00` option expiration attached to `trade_id` by deleting its
        synthetic `source='manual_expiry'` execution + alias and rebuilding trades."""
        tid = str(trade_id or "").strip().lower()
        if not re.match(r"^[0-9a-f]{24}$", tid):
            raise ValueError("Invalid 24-character hex 'trade_id'.")

        acquired = self._write_lock.acquire(timeout=max(0.1, float(lock_timeout_sec)))
        if not acquired:
            raise JournalDBBusyError(
                "Database is busy importing or syncing trades — wait a moment and try again."
            )
        try:
            deleted_execs = 0
            conn = self._connect()
            try:
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                except sqlite3.OperationalError as oe:
                    if "locked" in str(oe).lower() or "busy" in str(oe).lower():
                        raise JournalDBBusyError(
                            "Database is busy importing or syncing trades — wait a moment and try again."
                        ) from oe
                    raise

                tr_row = conn.execute(
                    "SELECT trade_id FROM trades WHERE trade_id = ?",
                    (tid,),
                ).fetchone()
                if tr_row is None:
                    raise KeyError(f"Trade {tid} not found.")

                me_rows = conn.execute(
                    """
                    SELECT DISTINCT e.exec_id
                      FROM trade_executions te
                      JOIN executions e ON e.exec_id = te.exec_id
                     WHERE te.trade_id = ?
                       AND e.source = 'manual_expiry'
                    """,
                    (tid,),
                ).fetchall()
                if not me_rows:
                    raise ValueError("This trade does not have a manual $0.00 expiration to undo.")

                for mr in me_rows:
                    eid = str(mr["exec_id"])
                    conn.execute("DELETE FROM exec_aliases WHERE exec_id = ?", (eid,))
                    cur_d = conn.execute("DELETE FROM executions WHERE exec_id = ?", (eid,))
                    deleted_execs += int(cur_d.rowcount or 0)

                conn.execute("COMMIT;")
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()

            rb = self.rebuild_trades()
            return {
                "undone": True,
                "trade_id": tid,
                "deleted_execs": deleted_execs,
                "closed_trades": rb["closed_trades"],
                "open_trades": rb["open_trades"],
            }
        finally:
            self._write_lock.release()

    def get_ignore_swing_trades(self) -> bool:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT meta_value FROM journal_meta WHERE meta_key = 'ignore_swing_trades'"
            ).fetchone()
            return bool(row and str(row["meta_value"]).strip() == "1")
        finally:
            conn.close()

    def set_ignore_swing_trades(self, enabled: bool, lock_timeout_sec: float = 3.0) -> Dict[str, Any]:
        if type(enabled) is not bool:
            raise ValueError("Expected strict boolean for 'ignore_swing_trades'.")
        ts = now_utc_iso()
        acquired = self._write_lock.acquire(timeout=max(0.1, float(lock_timeout_sec)))
        if not acquired:
            raise JournalDBBusyError(
                "Database is busy importing or syncing trades — wait a moment and try again."
            )
        try:
            conn = self._connect()
            try:
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                except sqlite3.OperationalError as oe:
                    if "locked" in str(oe).lower() or "busy" in str(oe).lower():
                        raise JournalDBBusyError(
                            "Database is busy importing or syncing trades — wait a moment and try again."
                        ) from oe
                    raise
                conn.execute(
                    """
                    INSERT INTO journal_meta (meta_key, meta_value, updated_at_utc)
                    VALUES ('ignore_swing_trades', ?, ?)
                    ON CONFLICT(meta_key) DO UPDATE SET
                        meta_value = excluded.meta_value,
                        updated_at_utc = excluded.updated_at_utc
                    """,
                    ("1" if enabled else "0", ts),
                )
                counts = self._restamp_exclusions_in_tx(conn)
                conn.execute("COMMIT;")
                return {"ignore_swing_trades": enabled, **counts}
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()
        finally:
            self._write_lock.release()

    def list_ignored_tickers(self) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT account_scope, symbol, created_at_utc FROM ignored_tickers ORDER BY symbol ASC, account_scope ASC"
            ).fetchall()
            return [
                {
                    "account_scope": str(r["account_scope"]),
                    "symbol": str(r["symbol"]),
                    "created_at_utc": str(r["created_at_utc"]),
                }
                for r in rows
            ]
        finally:
            conn.close()

    def add_ignored_ticker(
        self,
        symbol: str,
        account_scope: str = "ALL",
        lock_timeout_sec: float = 3.0,
    ) -> Dict[str, Any]:
        sym_norm = _normalize_ignored_ticker_symbol(symbol)
        scope_norm = _normalize_ignored_account_scope(account_scope)
        ts = now_utc_iso()
        acquired = self._write_lock.acquire(timeout=max(0.1, float(lock_timeout_sec)))
        if not acquired:
            raise JournalDBBusyError(
                "Database is busy importing or syncing trades — wait a moment and try again."
            )
        try:
            conn = self._connect()
            try:
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                except sqlite3.OperationalError as oe:
                    if "locked" in str(oe).lower() or "busy" in str(oe).lower():
                        raise JournalDBBusyError(
                            "Database is busy importing or syncing trades — wait a moment and try again."
                        ) from oe
                    raise
                conn.execute(
                    """
                    INSERT OR IGNORE INTO ignored_tickers (account_scope, symbol, created_at_utc)
                    VALUES (?, ?, ?)
                    """,
                    (scope_norm, sym_norm, ts),
                )
                counts = self._restamp_exclusions_in_tx(conn)
                conn.execute("COMMIT;")
                return {"symbol": sym_norm, "account_scope": scope_norm, **counts}
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()
        finally:
            self._write_lock.release()

    def remove_ignored_ticker(
        self,
        symbol: str,
        account_scope: str = "ALL",
        lock_timeout_sec: float = 3.0,
    ) -> Dict[str, Any]:
        sym_norm = _normalize_ignored_ticker_symbol(symbol)
        scope_norm = _normalize_ignored_account_scope(account_scope)
        acquired = self._write_lock.acquire(timeout=max(0.1, float(lock_timeout_sec)))
        if not acquired:
            raise JournalDBBusyError(
                "Database is busy importing or syncing trades — wait a moment and try again."
            )
        try:
            conn = self._connect()
            try:
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                except sqlite3.OperationalError as oe:
                    if "locked" in str(oe).lower() or "busy" in str(oe).lower():
                        raise JournalDBBusyError(
                            "Database is busy importing or syncing trades — wait a moment and try again."
                        ) from oe
                    raise
                cur = conn.execute(
                    "DELETE FROM ignored_tickers WHERE account_scope = ? AND symbol = ?",
                    (scope_norm, sym_norm),
                )
                removed = int(cur.rowcount or 0) > 0
                counts = self._restamp_exclusions_in_tx(conn)
                conn.execute("COMMIT;")
                return {"removed": removed, "symbol": sym_norm, "account_scope": scope_norm, **counts}
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()
        finally:
            self._write_lock.release()

    def get_swing_rules_snapshot(self, limit: int = 80) -> Dict[str, Any]:
        """Returns active `ignore_swing_trades` flag, `ignored_tickers`, and recent excluded
        (`ignored` + `deleted`) trades + any unbound tombstones for Settings management."""
        cap = max(1, min(200, int(limit or 80)))
        conn = self._connect()
        try:
            _, ignore_swings = self._load_exclusion_config_conn(conn)
            tickers = [
                {
                    "account_scope": str(r["account_scope"]),
                    "symbol": str(r["symbol"]),
                    "created_at_utc": str(r["created_at_utc"]),
                }
                for r in conn.execute(
                    "SELECT account_scope, symbol, created_at_utc FROM ignored_tickers ORDER BY symbol ASC, account_scope ASC"
                ).fetchall()
            ]
            excl_rows = conn.execute(
                """
                SELECT t.trade_id, t.account, t.symbol, t.underlying, t.status, t.side,
                       t.entry_time_et, t.exit_time_et, t.entry_date_et, t.trade_date_et,
                       t.total_shares, t.net_pnl, t.exclude_reason,
                       COALESCE(o.track_state, 'default') AS track_state
                  FROM trades t
                  LEFT JOIN trade_overrides o ON o.trade_id = t.trade_id
                 WHERE t.is_excluded = 1
                 ORDER BY COALESCE(t.trade_date_et, t.entry_date_et) DESC, t.entry_time_et DESC
                 LIMIT ?
                """,
                (cap,),
            ).fetchall()
            excl_counts = conn.execute(
                """
                SELECT exclude_reason, COUNT(*) AS c
                  FROM trades
                 WHERE is_excluded = 1
                 GROUP BY exclude_reason
                """
            ).fetchall()
            orphan_ovs = conn.execute(
                """
                SELECT trade_id, account, symbol, side, entry_time_et, entry_qty, track_state, updated_at_utc
                  FROM trade_overrides o
                 WHERE track_state IN ('ignored', 'deleted')
                   AND NOT EXISTS (SELECT 1 FROM trades t WHERE t.trade_id = o.trade_id)
                 ORDER BY updated_at_utc DESC
                 LIMIT 30
                """
            ).fetchall()
        finally:
            conn.close()

        by_reason: Dict[str, int] = {str(r["exclude_reason"] or "other"): int(r["c"] or 0) for r in excl_counts}
        excluded_list = [
            {
                "trade_id": str(r["trade_id"]),
                "account": str(r["account"]),
                "symbol": str(r["symbol"]),
                "underlying": str(r["underlying"]),
                "status": str(r["status"]),
                "side": str(r["side"]),
                "entry_time_et": str(r["entry_time_et"]),
                "exit_time_et": str(r["exit_time_et"] or ""),
                "trade_date_et": str(r["trade_date_et"] or r["entry_date_et"]),
                "total_shares": round(float(r["total_shares"] or 0.0), 4),
                "net_pnl": round(float(r["net_pnl"] or 0.0), 2),
                "exclude_reason": str(r["exclude_reason"] or ""),
                "track_state": str(r["track_state"] or "default"),
            }
            for r in excl_rows
        ]
        orphan_list = [
            {
                "trade_id": str(r["trade_id"]),
                "account": str(r["account"]),
                "symbol": str(r["symbol"]),
                "side": str(r["side"]),
                "entry_time_et": str(r["entry_time_et"]),
                "entry_qty": str(r["entry_qty"] or ""),
                "track_state": str(r["track_state"]),
            }
            for r in orphan_ovs
        ]
        return {
            "ignore_swing_trades": ignore_swings,
            "ignored_tickers": tickers,
            "excluded_counts": {
                "total": sum(by_reason.values()),
                "deleted": by_reason.get("deleted", 0),
                "manual_ignore": by_reason.get("manual_ignore", 0),
                "ticker_rule": by_reason.get("ticker_rule", 0),
                "swing_rule": by_reason.get("swing_rule", 0),
            },
            "excluded_trades": excluded_list,
            "unbound_overrides": orphan_list,
        }

    # --------------------------------------------------------------------------
    # Notes & Annotations Persistence
    # --------------------------------------------------------------------------

    def save_daily_note(
        self,
        trade_date_et: str,
        notes: str,
        tags: Sequence[str] = (),
        mood_discipline: str = "",
        tile_label: Optional[str] = None,
    ) -> Dict[str, Any]:
        d_str = str(trade_date_et or "")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", d_str):
            raise ValueError(f"Invalid trade_date_et: {trade_date_et!r}")
        try:
            d_obj = dt.date.fromisoformat(d_str)
        except ValueError as exc:
            raise ValueError(f"Invalid trade_date_et: {trade_date_et!r}") from exc
        if tile_label is not None and not isinstance(tile_label, str):
            raise ValueError("tile_label must be a string")
        clean_notes = str(notes or "")
        clean_tags = [str(t).strip() for t in tags if str(t).strip()]
        tags_json = json.dumps(clean_tags)
        clean_mood = str(mood_discipline or "")
        ts = now_utc_iso()
        eff_tile_label = ""
        is_all_empty = False
        has_unfiltered_trades = False
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    if tile_label is None:
                        prev_row = conn.execute(
                            "SELECT tile_label FROM daily_notes WHERE trade_date_et = ?",
                            (d_str,),
                        ).fetchone()
                        eff_tile_label = normalize_daily_tile_label(prev_row["tile_label"]) if prev_row else ""
                    else:
                        eff_tile_label = normalize_daily_tile_label(tile_label)

                    is_all_empty = (
                        eff_tile_label == ""
                        and clean_notes.strip() == ""
                        and len(clean_tags) == 0
                        and clean_mood.strip() == ""
                    )
                    if is_all_empty:
                        conn.execute(
                            "DELETE FROM daily_notes WHERE trade_date_et = ?",
                            (d_str,),
                        )
                    else:
                        conn.execute(
                            """
                            INSERT INTO daily_notes (
                                trade_date_et, notes, tags_json, mood_discipline, updated_at_utc, tile_label
                            )
                            VALUES (?, ?, ?, ?, ?, ?)
                            ON CONFLICT(trade_date_et) DO UPDATE SET
                                notes = excluded.notes,
                                tags_json = excluded.tags_json,
                                mood_discipline = excluded.mood_discipline,
                                updated_at_utc = excluded.updated_at_utc,
                                tile_label = excluded.tile_label
                            """,
                            (d_str, clean_notes, tags_json, clean_mood, ts, eff_tile_label),
                        )
                    has_unfiltered_trades = (
                        conn.execute(
                            "SELECT 1 FROM lot_matches WHERE is_excluded = 0 AND close_date_et = ? LIMIT 1",
                            (d_str,),
                        ).fetchone()
                        is not None
                    )
                    conn.execute("COMMIT;")
                except Exception:
                    try:
                        conn.execute("ROLLBACK;")
                    except Exception:
                        pass
                    raise
            finally:
                conn.close()

        has_body_note = bool(clean_notes.strip() or clean_mood.strip() or clean_tags)
        hol = get_nyse_holiday(d_obj) if not has_unfiltered_trades else None
        tile_headline = (
            extract_empty_day_headline(eff_tile_label, clean_notes)
            if (not has_unfiltered_trades and not is_all_empty)
            else ""
        )
        return {
            "trade_date_et": d_str,
            "tile_label": eff_tile_label,
            "notes": "" if is_all_empty else clean_notes,
            "tags": [] if is_all_empty else clean_tags,
            "mood_discipline": "" if is_all_empty else clean_mood,
            "updated_at_utc": None if is_all_empty else ts,
            "has_note": not is_all_empty,
            "has_body_note": has_body_note,
            "tile_headline": tile_headline,
            "nyse_holiday": hol["name"] if hol else None,
            "nyse_holiday_full": hol["full_name"] if hol else None,
        }

    def save_trade_annotation(
        self,
        trade_id: str,
        notes: Optional[str] = None,
        tags: Optional[Sequence[str]] = None,
        mae: Optional[float] = None,
        mfe: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = now_utc_iso()
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                cur = conn.execute(
                    "SELECT mae, mfe, tags_json, notes FROM trade_annotations WHERE trade_id = ?",
                    (trade_id,),
                ).fetchone()
                tr_meta = conn.execute(
                    "SELECT account, symbol, side, entry_time_et, mae, mfe, tags_json, notes FROM trades WHERE trade_id = ?",
                    (trade_id,),
                ).fetchone()
                if cur is None:
                    prev_mae = tr_meta["mae"] if tr_meta else None
                    prev_mfe = tr_meta["mfe"] if tr_meta else None
                    prev_tags = tr_meta["tags_json"] if tr_meta else "[]"
                    prev_notes = tr_meta["notes"] if tr_meta else ""
                else:
                    prev_mae = cur["mae"]
                    prev_mfe = cur["mfe"]
                    prev_tags = cur["tags_json"]
                    prev_notes = cur["notes"]

                new_notes = str(notes) if notes is not None else prev_notes
                new_tags_list = (
                    [str(t).strip() for t in tags if str(t).strip()]
                    if tags is not None
                    else json.loads(prev_tags or "[]")
                )
                new_tags_json = json.dumps(new_tags_list)
                new_mae = float(mae) if mae is not None else prev_mae
                new_mfe = float(mfe) if mfe is not None else prev_mfe

                conn.execute(
                    """
                    INSERT INTO trade_annotations (
                        trade_id, account, symbol, side, entry_time_et, mae, mfe, tags_json, notes, updated_at_utc
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(trade_id) DO UPDATE SET
                        account = COALESCE(excluded.account, trade_annotations.account),
                        symbol = COALESCE(excluded.symbol, trade_annotations.symbol),
                        side = COALESCE(excluded.side, trade_annotations.side),
                        entry_time_et = COALESCE(excluded.entry_time_et, trade_annotations.entry_time_et),
                        mae = excluded.mae,
                        mfe = excluded.mfe,
                        tags_json = excluded.tags_json,
                        notes = excluded.notes,
                        updated_at_utc = excluded.updated_at_utc
                    """,
                    (
                        trade_id,
                        tr_meta["account"] if tr_meta else None,
                        tr_meta["symbol"] if tr_meta else None,
                        tr_meta["side"] if tr_meta else None,
                        tr_meta["entry_time_et"] if tr_meta else None,
                        new_mae,
                        new_mfe,
                        new_tags_json,
                        new_notes,
                        ts,
                    ),
                )
                conn.execute(
                    """
                    UPDATE trades
                       SET mae = ?, mfe = ?, tags_json = ?, notes = ?
                     WHERE trade_id = ?
                    """,
                    (new_mae, new_mfe, new_tags_json, new_notes, trade_id),
                )
                conn.execute("COMMIT;")
            finally:
                conn.close()
        return {
            "trade_id": trade_id,
            "notes": new_notes,
            "tags": new_tags_list,
            "mae": new_mae,
            "mfe": new_mfe,
            "updated_at_utc": ts,
        }

    def save_notes_batch(
        self,
        daily_note: Optional[Dict[str, Any]] = None,
        trade_notes: Sequence[Dict[str, Any]] = (),
    ) -> Dict[str, Any]:
        """Atomically persists an optional daily note and up to 50 trade notes in a single
        `BEGIN IMMEDIATE ... COMMIT` SQLite transaction. Skips any `trade_id` not present in
        `trades` instead of inserting NULL-metadata orphan rows into `trade_annotations`."""
        ts = now_utc_iso()

        norm_daily: Optional[Tuple[str, dt.date, str, List[str], str, str, bool, Optional[str]]] = None
        if daily_note is not None:
            if not isinstance(daily_note, dict):
                raise ValueError("daily_note must be an object")
            d_str = str(daily_note.get("trade_date_et") or daily_note.get("date") or "").strip()
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", d_str):
                raise ValueError(f"Invalid trade_date_et: {d_str!r}")
            try:
                d_obj = dt.date.fromisoformat(d_str)
            except ValueError as exc:
                raise ValueError(f"Invalid trade_date_et: {d_str!r}") from exc
            has_tile_label = "tile_label" in daily_note and daily_note.get("tile_label") is not None
            norm_lbl_opt: Optional[str] = None
            if has_tile_label:
                if not isinstance(daily_note["tile_label"], str):
                    raise ValueError("tile_label must be a string")
                norm_lbl_opt = normalize_daily_tile_label(daily_note["tile_label"])
            raw_d_tags = daily_note.get("tags")
            if isinstance(raw_d_tags, str):
                d_tags_list = [t.strip() for t in raw_d_tags.split(",") if t.strip()]
            elif isinstance(raw_d_tags, (list, tuple)):
                d_tags_list = [str(t).strip() for t in raw_d_tags if str(t).strip()]
            else:
                d_tags_list = []
            norm_daily = (
                d_str,
                d_obj,
                str(daily_note.get("notes") or ""),
                d_tags_list,
                json.dumps(d_tags_list),
                str(daily_note.get("mood_discipline") or ""),
                has_tile_label,
                norm_lbl_opt,
            )

        if trade_notes is None:
            raw_trade_items: List[Any] = []
        elif isinstance(trade_notes, (list, tuple)):
            raw_trade_items = list(trade_notes)
        else:
            raise ValueError("trade_notes must be a list")

        if len(raw_trade_items) > 50:
            raise ValueError("trade_notes exceeds maximum of 50 items")

        norm_trades: List[Tuple[str, Optional[str], Optional[List[str]]]] = []
        for item in raw_trade_items:
            if not isinstance(item, dict):
                raise ValueError("Each trade_notes entry must be an object")
            tid = str(item.get("trade_id") or "").strip()
            if not tid:
                raise ValueError("Missing trade_id in trade_notes entry")
            raw_notes = item.get("notes")
            t_notes = str(raw_notes) if raw_notes is not None else None
            raw_tags = item.get("tags")
            t_tags: Optional[List[str]] = None
            if isinstance(raw_tags, str):
                t_tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
            elif isinstance(raw_tags, (list, tuple)):
                t_tags = [str(t).strip() for t in raw_tags if str(t).strip()]
            norm_trades.append((tid, t_notes, t_tags))

        if norm_daily is None and not norm_trades:
            return {
                "daily_saved": False,
                "trades_saved": 0,
                "skipped_trade_ids": [],
                "updated_at_utc": ts,
            }

        daily_saved = False
        daily_meta_out: Dict[str, Any] = {}
        trades_saved = 0
        skipped_missing_trade_ids: List[str] = []

        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    if norm_daily is not None:
                        d_str, d_obj, d_notes, d_tags_list, d_tags_json, d_mood, has_lbl, norm_lbl_opt = norm_daily
                        if has_lbl:
                            eff_tile_label = norm_lbl_opt if norm_lbl_opt is not None else ""
                        else:
                            prev_row = conn.execute(
                                "SELECT tile_label FROM daily_notes WHERE trade_date_et = ?",
                                (d_str,),
                            ).fetchone()
                            eff_tile_label = normalize_daily_tile_label(prev_row["tile_label"]) if prev_row else ""
                        is_all_empty = (
                            eff_tile_label == ""
                            and d_notes.strip() == ""
                            and len(d_tags_list) == 0
                            and d_mood.strip() == ""
                        )
                        if is_all_empty:
                            conn.execute(
                                "DELETE FROM daily_notes WHERE trade_date_et = ?",
                                (d_str,),
                            )
                        else:
                            conn.execute(
                                """
                                INSERT INTO daily_notes (
                                    trade_date_et, notes, tags_json, mood_discipline, updated_at_utc, tile_label
                                )
                                VALUES (?, ?, ?, ?, ?, ?)
                                ON CONFLICT(trade_date_et) DO UPDATE SET
                                    notes = excluded.notes,
                                    tags_json = excluded.tags_json,
                                    mood_discipline = excluded.mood_discipline,
                                    updated_at_utc = excluded.updated_at_utc,
                                    tile_label = excluded.tile_label
                                """,
                                (d_str, d_notes, d_tags_json, d_mood, ts, eff_tile_label),
                            )
                        has_unfiltered_trades = (
                            conn.execute(
                                "SELECT 1 FROM lot_matches WHERE is_excluded = 0 AND close_date_et = ? LIMIT 1",
                                (d_str,),
                            ).fetchone()
                            is not None
                        )
                        has_body_note = bool(d_notes.strip() or d_mood.strip() or d_tags_list)
                        hol = get_nyse_holiday(d_obj) if not has_unfiltered_trades else None
                        tile_headline = (
                            extract_empty_day_headline(eff_tile_label, d_notes)
                            if (not has_unfiltered_trades and not is_all_empty)
                            else ""
                        )
                        daily_saved = True
                        daily_meta_out = {
                            "daily_tile_label": eff_tile_label,
                            "daily_tile_headline": tile_headline,
                            "daily_has_note": not is_all_empty,
                            "daily_has_body_note": has_body_note,
                            "daily_nyse_holiday": hol["name"] if hol else None,
                            "daily_nyse_holiday_full": hol["full_name"] if hol else None,
                        }

                    for tid, t_notes, t_tags in norm_trades:
                        tr_meta = conn.execute(
                            "SELECT account, symbol, side, entry_time_et, mae, mfe, tags_json, notes FROM trades WHERE trade_id = ?",
                            (tid,),
                        ).fetchone()
                        if tr_meta is None:
                            skipped_missing_trade_ids.append(tid)
                            continue
                        cur = conn.execute(
                            "SELECT mae, mfe, tags_json, notes FROM trade_annotations WHERE trade_id = ?",
                            (tid,),
                        ).fetchone()
                        if cur is None:
                            prev_mae = tr_meta["mae"]
                            prev_mfe = tr_meta["mfe"]
                            prev_tags = tr_meta["tags_json"]
                            prev_notes = tr_meta["notes"]
                        else:
                            prev_mae = cur["mae"]
                            prev_mfe = cur["mfe"]
                            prev_tags = cur["tags_json"]
                            prev_notes = cur["notes"]

                        new_notes = t_notes if t_notes is not None else prev_notes
                        new_tags_list = (
                            t_tags
                            if t_tags is not None
                            else json.loads(prev_tags or "[]")
                        )
                        new_tags_json = json.dumps(new_tags_list)
                        conn.execute(
                            """
                            INSERT INTO trade_annotations (
                                trade_id, account, symbol, side, entry_time_et, mae, mfe, tags_json, notes, updated_at_utc
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(trade_id) DO UPDATE SET
                                account = COALESCE(excluded.account, trade_annotations.account),
                                symbol = COALESCE(excluded.symbol, trade_annotations.symbol),
                                side = COALESCE(excluded.side, trade_annotations.side),
                                entry_time_et = COALESCE(excluded.entry_time_et, trade_annotations.entry_time_et),
                                mae = excluded.mae,
                                mfe = excluded.mfe,
                                tags_json = excluded.tags_json,
                                notes = excluded.notes,
                                updated_at_utc = excluded.updated_at_utc
                            """,
                            (
                                tid,
                                tr_meta["account"],
                                tr_meta["symbol"],
                                tr_meta["side"],
                                tr_meta["entry_time_et"],
                                prev_mae,
                                prev_mfe,
                                new_tags_json,
                                new_notes,
                                ts,
                            ),
                        )
                        conn.execute(
                            """
                            UPDATE trades
                               SET mae = ?, mfe = ?, tags_json = ?, notes = ?
                             WHERE trade_id = ?
                            """,
                            (prev_mae, prev_mfe, new_tags_json, new_notes, tid),
                        )
                        trades_saved += 1

                    conn.execute("COMMIT;")
                except Exception:
                    try:
                        conn.execute("ROLLBACK;")
                    except Exception:
                        pass
                    raise
            finally:
                conn.close()

        out_res: Dict[str, Any] = {
            "daily_saved": daily_saved,
            "trades_saved": trades_saved,
            "skipped_trade_ids": skipped_missing_trade_ids,
            "updated_at_utc": ts,
        }
        if daily_meta_out:
            out_res.update(daily_meta_out)
        return out_res

    def checkpoint_wal(self, busy_timeout_ms: int = 250) -> bool:
        """Best-effort bounded WAL TRUNCATE checkpoint for clean server shutdown.
        Returns `True` on `:memory:` or when `PRAGMA wal_checkpoint(TRUNCATE)` completes with
        `busy == 0`; catches `sqlite3.Error` and returns `False` so shutdown never stalls."""
        if self.db_path == ":memory:":
            return True
        ms = max(1, min(int(busy_timeout_ms), 5000))
        with self._write_lock:
            assert_never_enforcer_path_base(self.db_path)
            if not os.path.isfile(self.db_path):
                return True
            conn: Optional[sqlite3.Connection] = None
            try:
                conn = sqlite3.connect(
                    self.db_path,
                    timeout=max(0.05, float(ms) / 1000.0),
                    isolation_level=None,
                )
                conn.execute(f"PRAGMA busy_timeout = {ms};")
                row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
                return bool(row is not None and int(row[0]) == 0)
            except sqlite3.Error:
                return False
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

    # --------------------------------------------------------------------------
    # Filter Predicate Builders & Account Discovery
    # --------------------------------------------------------------------------

    def list_accounts(self) -> List[str]:
        """Returns sorted distinct canonical account keys present in `executions`."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT DISTINCT account FROM executions WHERE account IS NOT NULL AND account != '' ORDER BY account ASC"
            ).fetchall()
            return [str(r["account"]) for r in rows]
        finally:
            conn.close()

    def check_cross_account_webull_twins(self, executions: Sequence[Dict[str, Any]]) -> List[str]:
        """Checks whether incoming `webull_api` executions have exact/ULP twins within +-60s
        stored under a DIFFERENT `WEBULL_*` account (e.g. if a Webull CSV was imported under
        Margin instead of Cash or left under `WEBULL_DEFAULT` on a multi-account setup)."""
        if not executions:
            return []
        other_counts: Dict[Tuple[str, str], int] = collections.Counter()
        conn = self._connect()
        try:
            wb_accts = [
                str(r["account"])
                for r in conn.execute(
                    "SELECT DISTINCT account FROM executions WHERE UPPER(account) LIKE 'WEBULL\\_%' ESCAPE '\\'"
                ).fetchall()
            ]
            if len(wb_accts) <= 1 and all(ex.get("account") in wb_accts for ex in executions if wb_accts):
                return []

            for ex in executions:
                acct = str(ex.get("account") or "").strip().upper()
                if not acct.startswith("WEBULL_"):
                    continue
                qty_s = dec_str(to_decimal(ex.get("qty")), QTY_QUANT) or "0"
                prc_s = dec_str(to_decimal(ex.get("price")), PRICE_QUANT) or "0"
                try:
                    dt_u = dt.datetime.strptime(str(ex["exec_time_utc"]), "%Y-%m-%dT%H:%M:%SZ")
                except Exception:
                    continue
                placed_s = _resolve_webull_placed_utc(
                    ex.get("raw_ref"),
                    ex.get("source_key") if str(ex.get("source") or "") == "webull_csv" else None,
                )
                try:
                    placed_dt = dt.datetime.strptime(placed_s, "%Y-%m-%dT%H:%M:%SZ") if placed_s else None
                except Exception:
                    placed_dt = None
                low_u = (dt_u - dt.timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%SZ")
                high_u = (dt_u + dt.timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%SZ")
                cands = conn.execute(
                    """
                    SELECT e.account, e.price, e.exec_time_utc, e.raw_ref,
                           EXISTS (
                               SELECT 1 FROM exec_aliases a
                                WHERE a.exec_id = e.exec_id AND a.source = 'webull_api'
                           ) AS has_wb_api,
                           (
                               SELECT ac2.source_key FROM exec_aliases ac2
                                WHERE ac2.exec_id = e.exec_id AND ac2.source = 'webull_csv'
                                LIMIT 1
                           ) AS csv_source_key
                      FROM executions e
                     WHERE UPPER(e.account) LIKE 'WEBULL\\_%' ESCAPE '\\'
                       AND UPPER(e.account) != ?
                       AND e.symbol = ?
                       AND e.asset_type = ?
                       AND e.side = ?
                       AND e.qty = ?
                       AND e.source != 'manual_expiry'
                       AND e.exec_time_utc BETWEEN ? AND ?
                     ORDER BY ABS(julianday(e.exec_time_utc) - julianday(?)) ASC
                     LIMIT 50
                    """,
                    (acct, ex["symbol"], ex["asset_type"], ex["side"], qty_s, low_u, high_u, str(ex["exec_time_utc"])),
                ).fetchall()
                inc_is_csv_only = str(ex.get("source") or "") == "webull_csv"
                inc_ft_placed = _has_webull_placed_time_fallback(ex.get("raw_ref"))
                inc_ft_upd = _has_webull_update_time_fallback(ex.get("raw_ref"))
                for c in cands:
                    try:
                        c_edt = dt.datetime.strptime(str(c["exec_time_utc"]), "%Y-%m-%dT%H:%M:%SZ")
                    except Exception:
                        continue
                    e_diff = abs((c_edt - dt_u).total_seconds())
                    c_placed_s = _resolve_webull_placed_utc(c["raw_ref"], c["csv_source_key"])
                    p_diff = None
                    if placed_dt is not None and c_placed_s:
                        try:
                            c_pdt = dt.datetime.strptime(c_placed_s, "%Y-%m-%dT%H:%M:%SZ")
                            p_diff = abs((c_pdt - placed_dt).total_seconds())
                        except Exception:
                            p_diff = None
                    tier_hit = _match_webull_cross_source_tier(
                        c["price"],
                        prc_s,
                        not bool(c["has_wb_api"]),
                        inc_is_csv_only,
                        e_diff,
                        p_diff,
                        ft_is_placed_fallback=(inc_ft_placed or _has_webull_placed_time_fallback(c["raw_ref"])),
                        ft_is_update_fallback=(inc_ft_upd or _has_webull_update_time_fallback(c["raw_ref"])),
                        allow_tier1c=False,
                    )
                    if tier_hit is not None:
                        other_counts[(acct, str(c["account"]))] += 1
                        break
        finally:
            conn.close()

        out_warns: List[str] = []
        for (src_acct, dup_acct), cnt in sorted(other_counts.items()):
            out_warns.append(
                f"Cross-account duplicate warning: {cnt} Webull API fill(s) in {src_acct} also match existing fills in {dup_acct} "
                "(a Webull CSV may have been imported into the other Webull account)."
            )
        return out_warns

    def list_active_dates(self, account: Optional[str] = None) -> List[str]:
        """Returns sorted distinct `close_date_et` values from `lot_matches` (including weekend dates), optionally filtered by account."""
        extra_where, extra_params = self._build_date_and_symbol_where("close_date_et", account=account)
        conn = self._connect()
        try:
            rows = conn.execute(
                f"""
                SELECT DISTINCT close_date_et AS d
                  FROM lot_matches
                 WHERE is_excluded = 0
                   {extra_where}
                 ORDER BY d ASC
                """,
                extra_params,
            ).fetchall()
            return [str(r["d"]) for r in rows if r["d"]]
        finally:
            conn.close()

    @staticmethod
    def _build_price_where_clause(
        col_expr: str,
        min_price: Any = None,
        max_price: Any = None,
        max_price_lt: Any = None,
    ) -> Tuple[str, List[Any]]:
        min_f, max_f, max_lt_f = normalize_price_filter_bounds(
            min_price=min_price, max_price=max_price, max_price_lt=max_price_lt
        )
        parts: List[str] = []
        params: List[Any] = []
        if min_f is not None:
            parts.append(f"{col_expr} >= ?")
            params.append(min_f)
        if max_f is not None:
            parts.append(f"{col_expr} <= ?")
            params.append(max_f)
        if max_lt_f is not None:
            parts.append(f"{col_expr} < ?")
            params.append(max_lt_f)
        if not parts:
            return "", []
        return " AND " + " AND ".join(parts), params

    @staticmethod
    def _build_date_and_symbol_where(
        date_col: str,
        symbol: Optional[str] = None,
        year: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        account: Optional[str] = None,
        min_price: Any = None,
        max_price: Any = None,
        max_price_lt: Any = None,
        price_target: str = "trades",
    ) -> Tuple[str, List[Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        acct_s = str(account or "").strip().upper()
        if acct_s and acct_s != "ALL":
            if acct_s == "SCHWAB":
                clauses.append("UPPER(account) LIKE 'SCHWAB\\_%' ESCAPE '\\'")
            elif acct_s == "WEBULL":
                clauses.append("UPPER(account) LIKE 'WEBULL\\_%' ESCAPE '\\'")
            elif re.match(r"^[A-Z0-9_]{3,32}$", acct_s):
                clauses.append("UPPER(account) = ?")
                params.append(acct_s)
        sym = str(symbol or "").strip().upper()
        if sym:
            sym_esc = sym.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            clauses.append("(UPPER(symbol) = ? OR UPPER(underlying) = ? OR UPPER(symbol) LIKE ? ESCAPE '\\')")
            params.extend([sym, sym, f"{sym_esc} %"])
        yr = str(year or "").strip()
        if yr and yr.upper() != "ALL" and re.match(r"^\d{4}$", yr):
            clauses.append(f"{date_col} >= ? AND {date_col} <= ?")
            params.extend([f"{yr}-01-01", f"{yr}-12-31"])
        df = str(date_from or "").strip()
        if df and re.match(r"^\d{4}-\d{2}-\d{2}$", df):
            clauses.append(f"{date_col} >= ?")
            params.append(df)
        dt_s = str(date_to or "").strip()
        if dt_s and re.match(r"^\d{4}-\d{2}-\d{2}$", dt_s):
            clauses.append(f"{date_col} <= ?")
            params.append(dt_s)

        min_f, max_f, max_lt_f = normalize_price_filter_bounds(
            min_price=min_price, max_price=max_price, max_price_lt=max_price_lt
        )
        if min_f is not None or max_f is not None or max_lt_f is not None:
            if price_target == "trades":
                p_col = "avg_entry"
            elif price_target == "trades_alias:t":
                p_col = "t.avg_entry"
            elif price_target == "lot_matches":
                p_col = "_tp.avg_entry"
            else:
                raise ValueError(f"Unsupported price_target: {price_target!r}")
            p_preds: List[str] = []
            p_params: List[Any] = []
            if min_f is not None:
                p_preds.append(f"{p_col} >= ?")
                p_params.append(min_f)
            if max_f is not None:
                p_preds.append(f"{p_col} <= ?")
                p_params.append(max_f)
            if max_lt_f is not None:
                p_preds.append(f"{p_col} < ?")
                p_params.append(max_lt_f)
            if price_target == "lot_matches":
                clauses.append(
                    "EXISTS (SELECT 1 FROM trades _tp WHERE _tp.trade_id = lot_matches.trade_id AND "
                    + " AND ".join(p_preds)
                    + ")"
                )
            else:
                clauses.extend(p_preds)
            params.extend(p_params)

        where_sql = (" AND " + " AND ".join(clauses)) if clauses else ""
        return where_sql, params

    # --------------------------------------------------------------------------
    # Calendar View Query (Realized P&L from `lot_matches` by `close_date_et`)
    # --------------------------------------------------------------------------

    def get_missing_webull_fee_dates(
        self,
        start_date_et: str,
        end_date_et: str,
        *,
        include_placed_dates: bool = True,
    ) -> Dict[str, Set[str]]:
        """Returns `{canonical_account: set(YYYY-MM-DD)}` of ET dates in `[start_date_et .. end_date_et]`
        that have Webull executions missing final regulatory fees (`fees_status != 'final'`,
        `commission IS NULL`, `fees IS NULL`). When `include_placed_dates=True`, also includes the
        ET date of any `|placed=<UTC_ISO>` suffix in `raw_ref` (or `wb_csv1|` alias key) within
        `[start_date_et .. end_date_et]` so GTC CSV orders placed days before fill are covered."""
        s_lo = str(start_date_et or "").strip()
        s_hi = str(end_date_et or "").strip()
        if not s_lo or not s_hi or s_lo > s_hi:
            return {}
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT e.account, e.trade_date_et, e.raw_ref,
                       (
                           SELECT ac2.source_key FROM exec_aliases ac2
                            WHERE ac2.exec_id = e.exec_id AND ac2.source = 'webull_csv'
                            LIMIT 1
                       ) AS csv_source_key
                  FROM executions e
                 WHERE (
                           LOWER(SUBSTR(COALESCE(e.source, ''), 1, 6)) = 'webull'
                        OR UPPER(SUBSTR(COALESCE(e.account, ''), 1, 7)) = 'WEBULL_'
                       )
                   AND e.source != 'manual_expiry'
                   AND COALESCE(e.fees_status, '') != 'final'
                   AND e.commission IS NULL
                   AND e.fees IS NULL
                """
            ).fetchall()
        finally:
            conn.close()

        out: Dict[str, Set[str]] = collections.defaultdict(set)
        for row in rows:
            acct = str(row["account"] or "").strip().upper()
            if not acct:
                continue
            td = str(row["trade_date_et"] or "").strip()
            if td and s_lo <= td <= s_hi:
                out[acct].add(td)
                if include_placed_dates:
                    placed_utc = _resolve_webull_placed_utc(row["raw_ref"], row["csv_source_key"])
                    if placed_utc:
                        try:
                            _, _, placed_et_d = parse_iso_to_utc_and_et(placed_utc)
                            if placed_et_d and s_lo <= placed_et_d <= s_hi:
                                out[acct].add(placed_et_d)
                        except Exception:
                            pass
        return {k: set(v) for k, v in out.items() if v}

    def get_missing_webull_fee_fill_to_placed_dates(
        self,
        start_date_et: str,
        end_date_et: str,
    ) -> Dict[str, Dict[str, Set[str]]]:
        """Returns `{canonical_account: {fill_date_et: set_of_query_dates}}` for Webull executions
        missing final fees with `trade_date_et` in `[start_date_et .. end_date_et]`. For each
        execution, adds its `placed_et_d` (resolved from `raw_ref` or `wb_csv1|` alias key) strictly
        clamped/filtered to `[start_date_et .. end_date_et]`, or `max(start_date_et, td - 1d)` ONLY
        when the execution lacks any `placed_utc`."""
        s_lo = str(start_date_et or "").strip()
        s_hi = str(end_date_et or "").strip()
        if not s_lo or not s_hi or s_lo > s_hi:
            return {}
        try:
            s_lo_d = dt.date.fromisoformat(s_lo)
        except ValueError:
            return {}
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT e.account, e.trade_date_et, e.raw_ref,
                       (
                           SELECT ac2.source_key FROM exec_aliases ac2
                            WHERE ac2.exec_id = e.exec_id AND ac2.source = 'webull_csv'
                            LIMIT 1
                       ) AS csv_source_key
                  FROM executions e
                 WHERE (
                           LOWER(SUBSTR(COALESCE(e.source, ''), 1, 6)) = 'webull'
                        OR UPPER(SUBSTR(COALESCE(e.account, ''), 1, 7)) = 'WEBULL_'
                       )
                   AND e.source != 'manual_expiry'
                   AND COALESCE(e.fees_status, '') != 'final'
                   AND e.commission IS NULL
                   AND e.fees IS NULL
                """
            ).fetchall()
        finally:
            conn.close()

        out: Dict[str, Dict[str, Set[str]]] = collections.defaultdict(lambda: collections.defaultdict(set))
        for row in rows:
            acct = str(row["account"] or "").strip().upper()
            if not acct:
                continue
            td = str(row["trade_date_et"] or "").strip()
            if not td or not (s_lo <= td <= s_hi):
                continue
            out[acct][td].add(td)
            placed_utc = _resolve_webull_placed_utc(row["raw_ref"], row["csv_source_key"])
            if placed_utc:
                try:
                    _, _, placed_et_d = parse_iso_to_utc_and_et(placed_utc)
                    if placed_et_d and s_lo <= placed_et_d <= s_hi:
                        out[acct][td].add(placed_et_d)
                except Exception:
                    pass
            else:
                try:
                    td_d = dt.date.fromisoformat(td)
                    fb_d = max(s_lo_d, td_d - dt.timedelta(days=1)).isoformat()
                    if s_lo <= fb_d <= s_hi:
                        out[acct][td].add(fb_d)
                except Exception:
                    pass
        return {acct: {td: set(qds) for td, qds in tmap.items()} for acct, tmap in out.items() if tmap}

    def get_calendar_month(
        self,
        year: int,
        month: int,
        symbol: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        pnl_mode: str = "net",
        account: Optional[str] = None,
        disabled_sync_accounts: Optional[Iterable[str]] = None,
        webull_account_count: Optional[int] = None,
        known_sync_accounts: Optional[Iterable[str]] = None,
        scratch_threshold: float = 0.0,
        min_price: Any = None,
        max_price: Any = None,
        max_price_lt: Any = None,
    ) -> Dict[str, Any]:
        """Returns monthly calendar grid (Sun..Sat weeks + weekly totals) summing realized P&L
        from `lot_matches` by `close_date_et` so multi-day/overnight exits land on the exact day realized."""
        pnl_col = "gross_pnl" if str(pnl_mode).lower() == "gross" else "net_pnl"
        scratch_tol = abs(float(scratch_threshold or 0.0))
        first_day = dt.date(year, month, 1)
        if month == 12:
            next_month = dt.date(year + 1, 1, 1)
        else:
            next_month = dt.date(year, month + 1, 1)
        last_day = next_month - dt.timedelta(days=1)

        month_start_s = first_day.strftime("%Y-%m-%d")
        month_end_s = last_day.strftime("%Y-%m-%d")

        extra_where, extra_params = self._build_date_and_symbol_where(
            "close_date_et",
            symbol=symbol,
            year=None,
            date_from=date_from,
            date_to=date_to,
            account=account,
            min_price=min_price,
            max_price=max_price,
            max_price_lt=max_price_lt,
            price_target="lot_matches",
        )
        disabled_set: Set[str] = {
            str(a).strip().upper() for a in (disabled_sync_accounts or ()) if str(a).strip()
        }

        conn = self._connect()
        try:
            conn.execute("BEGIN DEFERRED;")
            day_rows = conn.execute(
                f"""
                SELECT close_date_et AS d,
                       ROUND(SUM({pnl_col}), 2) AS pnl,
                       COUNT(DISTINCT trade_id) AS trade_count,
                       ROUND(SUM(matched_qty * 2.0), 2) AS share_volume,
                       SUM(CASE WHEN fees_status = 'provisional' THEN 1 ELSE 0 END) AS prov_count,
                       SUM(CASE WHEN fees_status = 'unavailable' THEN 1 ELSE 0 END) AS unavail_count
                  FROM lot_matches
                 WHERE is_excluded = 0
                   AND close_date_et >= ? AND close_date_et <= ?
                   {extra_where}
                 GROUP BY close_date_et
                """,
                [month_start_s, month_end_s, *extra_params],
            ).fetchall()

            month_lot_rows = conn.execute(
                f"""
                SELECT lm.match_id, lm.trade_id, lm.account, lm.symbol, lm.underlying, lm.asset_type,
                       lm.close_date_et, lm.close_time_et, lm.gross_pnl, lm.net_pnl,
                       t.trade_id AS joined_trade_id, t.entry_date_et AS t_entry_date_et,
                       t.entry_time_utc AS t_entry_time_utc, t.underlying AS t_underlying,
                       t.asset_type AS t_asset_type,
                       ex_c.exec_time_utc AS close_exec_time_utc
                  FROM (
                        SELECT match_id, trade_id, account, symbol, underlying, asset_type,
                               close_date_et, close_time_et, close_exec_id, gross_pnl, net_pnl
                          FROM lot_matches
                         WHERE is_excluded = 0
                           AND close_date_et >= ? AND close_date_et <= ?
                           {extra_where}
                       ) AS lm
                  LEFT JOIN trades t ON t.trade_id = lm.trade_id
                  LEFT JOIN executions ex_c ON ex_c.exec_id = lm.close_exec_id
                 ORDER BY lm.close_date_et ASC, lm.close_time_et ASC, lm.match_id ASC
                """,
                [month_start_s, month_end_s, *extra_params],
            ).fetchall()

            unfiltered_day_rows = conn.execute(
                """
                SELECT DISTINCT close_date_et AS d
                  FROM lot_matches
                 WHERE is_excluded = 0
                   AND close_date_et >= ? AND close_date_et <= ?
                """,
                (month_start_s, month_end_s),
            ).fetchall()

            note_rows = conn.execute(
                """
                SELECT trade_date_et, tile_label, notes, tags_json, mood_discipline
                  FROM daily_notes
                 WHERE trade_date_et >= ? AND trade_date_et <= ?
                """,
                (month_start_s, month_end_s),
            ).fetchall()

            # Distinct available years across dataset (trades + daily notes) for Year selector
            yr_rows = conn.execute(
                """
                SELECT DISTINCT substr(close_date_et, 1, 4) AS y
                  FROM lot_matches
                 WHERE is_excluded = 0
                UNION
                SELECT DISTINCT substr(trade_date_et, 1, 4) AS y
                  FROM daily_notes
                 ORDER BY y ASC
                """
            ).fetchall()

            today_et_s = now_et_date_str()
            today_et_d = dt.date.fromisoformat(today_et_s)
            cutoff_58d_s = (today_et_d - dt.timedelta(days=57)).isoformat()
            yesterday_et_s = (today_et_d - dt.timedelta(days=1)).isoformat()
            missing_58d_rows = conn.execute(
                f"""
                SELECT DISTINCT lm.close_date_et AS close_d,
                                lm.account AS acct,
                                e.trade_date_et AS exec_d
                  FROM (
                        SELECT close_date_et, account, open_exec_id, close_exec_id
                          FROM lot_matches
                         WHERE is_excluded = 0
                           AND fees_status = 'unavailable'
                           AND close_date_et >= ? AND close_date_et <= ?
                           {extra_where}
                       ) AS lm
                  JOIN executions e
                    ON (e.exec_id = lm.open_exec_id OR e.exec_id = lm.close_exec_id)
                 WHERE (
                           LOWER(SUBSTR(COALESCE(e.source, ''), 1, 6)) = 'webull'
                        OR UPPER(SUBSTR(COALESCE(e.account, ''), 1, 7)) = 'WEBULL_'
                       )
                   AND COALESCE(e.fees_status, '') != 'final'
                   AND e.commission IS NULL
                   AND e.fees IS NULL
                   AND e.trade_date_et >= ? AND e.trade_date_et <= ?
                """,
                [cutoff_58d_s, today_et_s, *extra_params, cutoff_58d_s, yesterday_et_s],
            ).fetchall()

            wb_acct_rows = conn.execute(
                """
                SELECT DISTINCT UPPER(account) AS a
                  FROM executions
                 WHERE UPPER(SUBSTR(COALESCE(account, ''), 1, 7)) = 'WEBULL_'
                """
            ).fetchall()
            all_wb_accts = {str(r["a"] or "").strip().upper() for r in wb_acct_rows if r["a"]}
            active_api_wb_accts = self._query_active_webull_api_accounts(conn)

            att_row = conn.execute(
                "SELECT meta_value FROM journal_meta WHERE meta_key = 'webull_fee_attempted_dates_v1'"
            ).fetchone()
            att_raw = att_row["meta_value"] if att_row else ""
            conn.execute("COMMIT;")
        finally:
            try:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
            except Exception:
                pass
            conn.close()

        now_epoch = int(dt.datetime.now(dt.timezone.utc).timestamp())
        att_parsed = parse_active_webull_fee_attempted_dates(
            att_raw,
            now_epoch,
            verified_api_accounts=active_api_wb_accts,
        )
        attempted_active: Dict[str, Set[str]] = {
            a_u: set(d_map.keys()) for a_u, d_map in att_parsed.items()
        }

        known_wb_set: Set[str] = {
            str(a).strip().upper()
            for a in (known_sync_accounts or ())
            if str(a).strip().upper().startswith("WEBULL_")
        }
        unmappable_default = (
            "WEBULL_DEFAULT" in all_wb_accts
            and (
                len(all_wb_accts) > 1
                or (webull_account_count is not None and int(webull_account_count) > 1)
                or len(known_wb_set) > 1
            )
        )
        missing_close_dates: Set[str] = set()
        actionable_close_dates: Set[str] = set()
        blocked_by_attempted = False
        blocked_by_disabled = False
        for mr in missing_58d_rows:
            close_d = str(mr["close_d"] or "").strip()
            acct_u = str(mr["acct"] or "").strip().upper()
            exec_d = str(mr["exec_d"] or "").strip()
            if not close_d:
                continue
            missing_close_dates.add(close_d)
            is_disabled = acct_u in disabled_set
            is_unmappable = acct_u == "WEBULL_DEFAULT" and unmappable_default
            is_unknown_sync_acct = (
                bool(known_wb_set)
                and acct_u != "WEBULL_DEFAULT"
                and acct_u not in known_wb_set
            )
            is_attempted = exec_d in attempted_active.get(acct_u, set())
            if not is_disabled and not is_unmappable and not is_unknown_sync_acct and not is_attempted:
                actionable_close_dates.add(close_d)
            else:
                if is_disabled or is_unmappable or is_unknown_sync_acct:
                    blocked_by_disabled = True
                if is_attempted:
                    blocked_by_attempted = True

        missing_wb_fee_days_58d = len(missing_close_dates)
        actionable_wb_fee_days_58d = len(actionable_close_dates)
        if missing_wb_fee_days_58d > 0 and actionable_wb_fee_days_58d == 0:
            if blocked_by_attempted and not blocked_by_disabled:
                webull_fee_backfill_blocked_reason = "attempted_24h"
            elif blocked_by_disabled and not blocked_by_attempted:
                webull_fee_backfill_blocked_reason = "account_disabled"
            elif blocked_by_attempted:
                webull_fee_backfill_blocked_reason = "attempted_24h"
            else:
                webull_fee_backfill_blocked_reason = "account_disabled"
        else:
            webull_fee_backfill_blocked_reason = ""

        day_map: Dict[str, Dict[str, Any]] = {}
        for r in day_rows:
            day_map[r["d"]] = {
                "pnl": float(r["pnl"] or 0.0),
                "trade_count": int(r["trade_count"] or 0),
                "volume": float(r["share_volume"] or 0.0),
                "has_provisional_fees": int(r["prov_count"] or 0) > 0,
                "has_unavailable_fees": int(r["unavail_count"] or 0) > 0,
            }

        # Enrich traded days from single-snapshot `month_lot_rows` (100% reconciled with `get_day_detail`)
        curve_by_day: Dict[str, "collections.OrderedDict[str, Decimal]"] = collections.defaultdict(
            collections.OrderedDict
        )
        ticker_by_day: Dict[str, Dict[str, Dict[str, Any]]] = collections.defaultdict(dict)
        trade_day_rollup: Dict[Tuple[str, str], Dict[str, Any]] = {}

        for mlr in month_lot_rows:
            d_k = str(mlr["close_date_et"] or "")
            if not d_k:
                continue
            active_d = Decimal(str(mlr[pnl_col]))
            c_et = str(mlr["close_time_et"] or "")
            t_only = c_et.split(" ")[1] if " " in c_et else c_et
            curve_by_day[d_k][t_only] = curve_by_day[d_k].get(t_only, DEC_ZERO) + active_d

            sym_s = str(mlr["symbol"] or "")
            und_s = str(mlr["t_underlying"] or mlr["underlying"] or "").strip()
            atype_u = str(mlr["t_asset_type"] or mlr["asset_type"] or "").strip().upper()
            short_sym = (und_s or sym_s) if atype_u == "OPTION" else sym_s
            dtk = ticker_by_day[d_k]
            if sym_s not in dtk:
                dtk[sym_s] = {"symbol": sym_s, "short_symbol": short_sym, "pnl": DEC_ZERO}
            dtk[sym_s]["pnl"] += active_d

            # Skip orphan lots without a `trades` row for per-trade outcomes & behavioral alerts (matches `get_day_detail`)
            if mlr["joined_trade_id"] is None:
                continue
            tid_s = str(mlr["trade_id"])
            td_key = (d_k, tid_s)
            c_utc = str(mlr["close_exec_time_utc"] or "").strip()
            if td_key not in trade_day_rollup:
                trade_day_rollup[td_key] = {
                    "trade_id": tid_s,
                    "account": str(mlr["account"] or ""),
                    "symbol": sym_s,
                    "underlying": und_s or sym_s,
                    "entry_date_et": str(mlr["t_entry_date_et"] or d_k),
                    "close_date_et": d_k,
                    "entry_time_utc": str(mlr["t_entry_time_utc"] or "").strip() or None,
                    "max_close_exec_utc": c_utc,
                    "last_close_et": c_et,
                    "active_pnl_d": DEC_ZERO,
                }
            rec = trade_day_rollup[td_key]
            rec["active_pnl_d"] += active_d
            if c_utc and (not rec["max_close_exec_utc"] or c_utc > rec["max_close_exec_utc"]):
                rec["max_close_exec_utc"] = c_utc
            if c_et and (not rec["last_close_et"] or c_et > rec["last_close_et"]):
                rec["last_close_et"] = c_et

        day_outcomes: Dict[str, Dict[str, Any]] = {}
        cal_beh_records: List[Dict[str, Any]] = []
        for (d_k, _tid_s), rec in trade_day_rollup.items():
            close_utc = rec["max_close_exec_utc"]
            if not close_utc and rec["last_close_et"]:
                try:
                    close_utc = et_str_to_utc_iso(rec["last_close_et"])
                except Exception:
                    close_utc = None
            day_act_d: Decimal = rec["active_pnl_d"]
            day_act_f = round(float(day_act_d), 2)
            if d_k not in day_outcomes:
                day_outcomes[d_k] = {
                    "wins": 0,
                    "losses": 0,
                    "scratches": 0,
                    "win_sum": DEC_ZERO,
                    "loss_sum": DEC_ZERO,
                }
            oc = day_outcomes[d_k]
            if abs(day_act_f) <= scratch_tol:
                oc["scratches"] += 1
            elif day_act_f > 0:
                oc["wins"] += 1
                oc["win_sum"] += day_act_d
            else:
                oc["losses"] += 1
                oc["loss_sum"] += abs(day_act_d)
            cal_beh_records.append(
                {
                    "trade_id": rec["trade_id"],
                    "account": rec["account"],
                    "symbol": rec["symbol"],
                    "underlying": rec["underlying"],
                    "entry_date_et": rec["entry_date_et"],
                    "close_date_et": d_k,
                    "entry_time_utc": rec["entry_time_utc"],
                    "close_time_utc": close_utc,
                    "active_pnl_d": day_act_d,
                }
            )

        cal_beh = self._analyze_intraday_behavioral_leaks(cal_beh_records, scratch_tol)
        cal_beh_per_day = cal_beh["per_day"]

        day_enrich: Dict[str, Dict[str, Any]] = {}
        for d_k, d_info in day_map.items():
            oc = day_outcomes.get(
                d_k,
                {"wins": 0, "losses": 0, "scratches": 0, "win_sum": DEC_ZERO, "loss_sum": DEC_ZERO},
            )
            w_c = int(oc["wins"])
            l_c = int(oc["losses"])
            s_c = int(oc["scratches"])
            wl_d = w_c + l_c
            t_c_day = int(d_info.get("trade_count") or 0)
            if wl_d > 0:
                wr_v: Optional[float] = round(100.0 * w_c / wl_d, 1)
            elif t_c_day > 0:
                wr_v = 0.0
            else:
                wr_v = None
            pf_v: Optional[float] = None
            pf_inf_v = False
            if oc["loss_sum"] > DEC_ZERO:
                pf_v = round(float(oc["win_sum"] / oc["loss_sum"]), 2)
            elif oc["win_sum"] > DEC_ZERO:
                pf_inf_v = True

            # Intraday curve peak, trough & fade detection
            c_map = curve_by_day.get(d_k)
            run_c = DEC_ZERO
            max_c = DEC_ZERO
            min_c = DEC_ZERO
            if c_map:
                for dl_d in c_map.values():
                    run_c += dl_d
                    if run_c > max_c:
                        max_c = run_c
                    if run_c < min_c:
                        min_c = run_c
            is_fade_v = bool(max_c >= Decimal("250") and run_c <= max_c * Decimal("0.5"))

            # Dominant winner / loser ticker drivers
            dtk = ticker_by_day.get(d_k) or {}
            pos_tks = [v for v in dtk.values() if round(float(v["pnl"]), 2) > 0]
            driver_top: Optional[Dict[str, Any]] = None
            if pos_tks:
                best_tk = min(pos_tks, key=lambda v: (-v["pnl"], v["symbol"]))
                driver_top = {
                    "symbol": best_tk["symbol"],
                    "short_symbol": best_tk["short_symbol"],
                    "pnl": round(float(best_tk["pnl"]), 2),
                }
            neg_tks = [
                v
                for v in dtk.values()
                if round(float(v["pnl"]), 2) < 0
                and (driver_top is None or v["symbol"] != driver_top["symbol"])
            ]
            driver_worst: Optional[Dict[str, Any]] = None
            if neg_tks:
                worst_tk = min(neg_tks, key=lambda v: (v["pnl"], v["symbol"]))
                driver_worst = {
                    "symbol": worst_tk["symbol"],
                    "short_symbol": worst_tk["short_symbol"],
                    "pnl": round(float(worst_tk["pnl"]), 2),
                }

            b_day = cal_beh_per_day.get(d_k) or {}
            tilt_reasons: List[str] = []
            max_ls_day = int(b_day.get("max_day_loss_streak") or 0)
            rr_cnt_day = int(b_day.get("rapid_reentry_count") or 0)
            max_lt_day = int(b_day.get("max_losing_tries_one_ticker") or 0)
            max_lt_tk = str(b_day.get("max_losing_ticker") or "")
            if max_ls_day >= 5:
                tilt_reasons.append(f"{max_ls_day}-trade loss streak")
            if rr_cnt_day >= 3:
                tilt_reasons.append(f"{rr_cnt_day} rapid re-entries (<2m)")
            if max_lt_day >= 4:
                tk_sfx = f" on {max_lt_tk}" if max_lt_tk else " on one ticker"
                tilt_reasons.append(f"{max_lt_day} losing tries{tk_sfx}")

            day_enrich[d_k] = {
                "wins": w_c,
                "losses": l_c,
                "scratches": s_c,
                "win_rate": wr_v,
                "profit_factor": pf_v,
                "profit_factor_infinite": pf_inf_v,
                "driver_top": driver_top,
                "driver_worst": driver_worst,
                "intraday_peak": round(float(max_c), 2) or 0.0,
                "intraday_trough": round(float(min_c), 2) or 0.0,
                "is_fade": is_fade_v,
                "tilt_alert": bool(tilt_reasons),
                "tilt_reasons": tilt_reasons,
            }

        unfiltered_traded_dates: Set[str] = {
            str(r["d"]) for r in unfiltered_day_rows if r["d"]
        }

        note_map: Dict[str, Dict[str, Any]] = {}
        for nr in note_rows:
            norm_lbl = normalize_daily_tile_label(nr["tile_label"])
            raw_notes = str(nr["notes"] or "")
            raw_mood = str(nr["mood_discipline"] or "")
            try:
                parsed_tags = json.loads(nr["tags_json"] or "[]")
                if not isinstance(parsed_tags, list):
                    parsed_tags = []
            except Exception:
                parsed_tags = []
            has_body = bool(raw_notes.strip() or raw_mood.strip() or parsed_tags)
            if norm_lbl or has_body:
                note_map[nr["trade_date_et"]] = {
                    "has_note": True,
                    "has_body_note": has_body,
                    "tile_label": norm_lbl,
                    "raw_notes": raw_notes,
                    "tags": parsed_tags,
                }

        # Build Sun (weekday=6 -> col 0) through Sat (weekday=5 -> col 6) grid
        start_offset = (first_day.weekday() + 1) % 7
        grid_start = first_day - dt.timedelta(days=start_offset)
        end_offset = (5 - last_day.weekday()) % 7
        grid_end = last_day + dt.timedelta(days=end_offset)

        weeks: List[Dict[str, Any]] = []
        cur = grid_start
        week_idx = 1
        monthly_pnl = Decimal("0")
        monthly_trades = 0
        monthly_weekend_pnl = Decimal("0")
        monthly_weekend_trades = 0
        trading_days = 0
        winning_days = 0
        losing_days = 0

        while cur <= grid_end:
            week_days: List[Dict[str, Any]] = []
            wk_pnl = Decimal("0")
            wk_trades = 0
            wk_weekend_pnl = Decimal("0")
            wk_weekend_trades = 0
            wk_winning_days = 0
            wk_losing_days = 0
            wk_wins = 0
            wk_losses = 0
            has_in_month_weekdays = False
            for col_idx in range(7):
                d_str = cur.strftime("%Y-%m-%d")
                in_month = cur.month == month
                is_weekend = col_idx in (0, 6)
                if in_month and not is_weekend:
                    has_in_month_weekdays = True
                info = day_map.get(d_str)
                enr = day_enrich.get(d_str) if (in_month and info) else None
                n_info = note_map.get(d_str)
                pnl_val = info["pnl"] if (in_month and info) else None
                t_cnt = info["trade_count"] if (in_month and info) else 0
                if in_month and info and t_cnt > 0:
                    p_dec = Decimal(str(info["pnl"]))
                    wk_pnl += p_dec
                    wk_trades += t_cnt
                    monthly_pnl += p_dec
                    monthly_trades += t_cnt
                    if is_weekend:
                        wk_weekend_pnl += p_dec
                        wk_weekend_trades += t_cnt
                        monthly_weekend_pnl += p_dec
                        monthly_weekend_trades += t_cnt
                    trading_days += 1
                    if p_dec > DEC_ZERO:
                        winning_days += 1
                        wk_winning_days += 1
                    elif p_dec < DEC_ZERO:
                        losing_days += 1
                        wk_losing_days += 1
                    if enr:
                        wk_wins += int(enr["wins"])
                        wk_losses += int(enr["losses"])

                is_journal_empty_day = bool(
                    in_month and t_cnt == 0 and (d_str not in unfiltered_traded_dates)
                )
                hol = get_nyse_holiday(cur) if is_journal_empty_day else None
                tile_headline = (
                    extract_empty_day_headline(n_info["tile_label"], n_info["raw_notes"])
                    if (is_journal_empty_day and n_info)
                    else ""
                )

                week_days.append(
                    {
                        "date": d_str,
                        "day": cur.day,
                        "dow": col_idx,
                        "is_weekend": is_weekend,
                        "in_month": in_month,
                        "pnl": round(float(pnl_val), 2) if pnl_val is not None else None,
                        "trade_count": t_cnt,
                        "volume": info["volume"] if (in_month and info) else 0.0,
                        "wins": enr["wins"] if enr else 0,
                        "losses": enr["losses"] if enr else 0,
                        "scratches": enr["scratches"] if enr else 0,
                        "win_rate": enr["win_rate"] if enr else None,
                        "profit_factor": enr["profit_factor"] if enr else None,
                        "profit_factor_infinite": bool(enr["profit_factor_infinite"]) if enr else False,
                        "driver_top": enr["driver_top"] if enr else None,
                        "driver_worst": enr["driver_worst"] if enr else None,
                        "intraday_peak": enr["intraday_peak"] if enr else None,
                        "intraday_trough": enr["intraday_trough"] if enr else None,
                        "is_fade": bool(enr["is_fade"]) if enr else False,
                        "tilt_alert": bool(enr["tilt_alert"]) if enr else False,
                        "tilt_reasons": list(enr["tilt_reasons"]) if enr else [],
                        "has_provisional_fees": bool(info["has_provisional_fees"]) if (in_month and info) else False,
                        "has_unavailable_fees": bool(info["has_unavailable_fees"]) if (in_month and info) else False,
                        "has_note": bool(in_month and n_info),
                        "has_body_note": bool(in_month and n_info and n_info["has_body_note"]),
                        "tile_label": n_info["tile_label"] if (in_month and n_info) else "",
                        "tile_headline": tile_headline,
                        "nyse_holiday": hol["name"] if hol else None,
                        "nyse_holiday_full": hol["full_name"] if hol else None,
                        "note_tags": n_info["tags"] if (in_month and n_info) else [],
                    }
                )
                cur += dt.timedelta(days=1)

            wk_wl = wk_wins + wk_losses
            wk_wr = round(100.0 * wk_wins / wk_wl, 1) if wk_wl > 0 else (0.0 if wk_trades > 0 else None)
            weeks.append(
                {
                    "week_number": week_idx,
                    "label": f"Week {week_idx}",
                    "days": week_days,
                    "total_pnl": round(float(wk_pnl), 2),
                    "trade_count": wk_trades,
                    "weekend_pnl": round(float(wk_weekend_pnl), 2),
                    "weekend_trade_count": wk_weekend_trades,
                    "winning_days": wk_winning_days,
                    "losing_days": wk_losing_days,
                    "wins": wk_wins,
                    "losses": wk_losses,
                    "win_rate": wk_wr,
                    "has_in_month_weekdays": has_in_month_weekdays,
                }
            )
            week_idx += 1

        avail_years = sorted(
            set(
                [str(y) for y in range(2021, dt.date.today().year + 1)]
                + [
                    str(r["y"])
                    for r in yr_rows
                    if r["y"] and str(r["y"]).isdigit() and 2000 <= int(str(r["y"])) <= 2100
                ]
            )
        )

        provisional_fee_days = sum(1 for v in day_map.values() if v.get("has_provisional_fees"))
        missing_wb_fee_days_month = sum(1 for v in day_map.values() if v.get("has_unavailable_fees"))

        return {
            "year": year,
            "month": month,
            "month_name": first_day.strftime("%B %Y"),
            "pnl_mode": "gross" if pnl_col == "gross_pnl" else "net",
            "monthly_pnl": round(float(monthly_pnl), 2),
            "monthly_trades": monthly_trades,
            "weekend_pnl": round(float(monthly_weekend_pnl), 2),
            "weekend_trades": monthly_weekend_trades,
            "trading_days": trading_days,
            "winning_days": winning_days,
            "losing_days": losing_days,
            "provisional_fee_days": provisional_fee_days,
            "missing_webull_fee_days": missing_wb_fee_days_month,
            "missing_webull_fee_days_58d": missing_wb_fee_days_58d,
            "actionable_webull_fee_days_58d": actionable_wb_fee_days_58d,
            "webull_fee_backfill_blocked_reason": webull_fee_backfill_blocked_reason,
            "weeks": weeks,
            "available_years": avail_years,
        }

    # --------------------------------------------------------------------------
    # Day Drill-Down View Query
    # --------------------------------------------------------------------------

    def get_day_detail(
        self,
        trade_date_et: str,
        symbol: Optional[str] = None,
        pnl_mode: str = "net",
        scratch_threshold: float = 0.0,
        account: Optional[str] = None,
        min_price: Any = None,
        max_price: Any = None,
        max_price_lt: Any = None,
    ) -> Dict[str, Any]:
        """Returns complete Day Drill-Down payload for `trade_date_et`:
        session header stats (reconciling 100% with Calendar tile `lot_matches`),
        intraday cumulative realized P&L curve points, ticker summary table,
        round-trip trades with expandable underlying raw fills, and daily notes."""
        pnl_col = "gross_pnl" if str(pnl_mode).lower() == "gross" else "net_pnl"
        sym_where, sym_params = self._build_date_and_symbol_where(
            "close_date_et",
            symbol=symbol,
            account=account,
            min_price=min_price,
            max_price=max_price,
            max_price_lt=max_price_lt,
            price_target="lot_matches",
        )
        open_where, open_params = self._build_date_and_symbol_where(
            "entry_date_et",
            symbol=symbol,
            date_to=trade_date_et,
            account=account,
            min_price=min_price,
            max_price=max_price,
            max_price_lt=max_price_lt,
            price_target="trades",
        )
        today_et_now = now_et_date_str()
        scratch_tol = abs(float(scratch_threshold or 0.0))

        conn = self._connect()
        try:
            lot_rows = conn.execute(
                f"""
                SELECT match_id, trade_id, account, symbol, underlying, asset_type, side,
                       open_exec_id, close_exec_id, matched_qty, entry_price, exit_price,
                       entry_time_et, close_time_et, entry_date_et, close_date_et,
                       gross_pnl, commissions, fees, net_pnl, fees_status
                  FROM lot_matches
                 WHERE is_excluded = 0
                   AND close_date_et = ?
                   {sym_where}
                 ORDER BY close_time_et ASC, match_id ASC
                """,
                [trade_date_et, *sym_params],
            ).fetchall()

            excl_lot_rows = conn.execute(
                f"""
                SELECT match_id, trade_id, account, symbol, underlying, asset_type, side,
                       matched_qty, close_time_et, gross_pnl, commissions, fees, net_pnl
                  FROM lot_matches
                 WHERE is_excluded = 1
                   AND close_date_et = ?
                   {sym_where}
                 ORDER BY close_time_et ASC, match_id ASC
                """,
                [trade_date_et, *sym_params],
            ).fetchall()

            open_trade_rows = conn.execute(
                f"""
                SELECT *
                  FROM trades
                 WHERE status = 'OPEN'
                   AND exclude_reason != 'deleted'
                   {open_where}
                 ORDER BY entry_time_et DESC, trade_id ASC
                """,
                open_params,
            ).fetchall()

            tids = sorted({r["trade_id"] for r in lot_rows})
            excl_tids = sorted({r["trade_id"] for r in excl_lot_rows})
            open_tids = sorted({r["trade_id"] for r in open_trade_rows})
            all_lookup_tids = sorted(set(tids) | set(excl_tids) | set(open_tids))

            trades_map: Dict[str, sqlite3.Row] = {}
            overrides_map: Dict[str, sqlite3.Row] = {}
            execs_by_trade: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)

            if all_lookup_tids:
                all_ph = ",".join("?" for _ in all_lookup_tids)
                for tr in conn.execute(
                    f"SELECT * FROM trades WHERE trade_id IN ({all_ph})",
                    all_lookup_tids,
                ).fetchall():
                    trades_map[tr["trade_id"]] = tr
                for ov_r in conn.execute(
                    f"SELECT * FROM trade_overrides WHERE trade_id IN ({all_ph})",
                    all_lookup_tids,
                ).fetchall():
                    overrides_map[ov_r["trade_id"]] = ov_r

            has_webull_2dp_api_only_fills = False
            if tids:
                placeholders = ",".join("?" for _ in tids)
                for te in conn.execute(
                    f"""
                    SELECT te.trade_id, te.exec_id, te.leg_role, te.matched_qty, te.price, te.exec_time_et,
                           te.side, te.pos_effect, te.allocated_commission, te.allocated_fees, te.fees_status,
                           e.source AS exec_source, e.price AS raw_exec_price,
                           EXISTS (
                               SELECT 1 FROM exec_aliases aa
                                WHERE aa.exec_id = te.exec_id AND aa.source = 'webull_api'
                           ) AS has_wb_api,
                           EXISTS (
                               SELECT 1 FROM exec_aliases ac
                                WHERE ac.exec_id = te.exec_id AND ac.source = 'webull_csv'
                           ) AS has_wb_csv
                      FROM trade_executions te
                      LEFT JOIN executions e ON e.exec_id = te.exec_id
                     WHERE te.trade_id IN ({placeholders})
                     ORDER BY te.exec_time_et ASC, te.leg_role ASC, te.exec_id ASC
                    """,
                    tids,
                ).fetchall():
                    exec_src_s = str(te["exec_source"] or "")
                    if (
                        not has_webull_2dp_api_only_fills
                        and bool(te["has_wb_api"])
                        and not bool(te["has_wb_csv"])
                        and te["raw_exec_price"] is not None
                    ):
                        try:
                            if _decimal_frac_scale(str(te["raw_exec_price"])) <= 2:
                                has_webull_2dp_api_only_fills = True
                        except Exception:
                            pass
                    execs_by_trade[te["trade_id"]].append(
                        {
                            "exec_id": te["exec_id"],
                            "leg_role": te["leg_role"],
                            "matched_qty": round(float(te["matched_qty"]), 4),
                            "price": round(float(te["price"]), 10),
                            "exec_time_et": te["exec_time_et"],
                            "side": te["side"],
                            "pos_effect": te["pos_effect"] or "",
                            "commission": round(float(te["allocated_commission"]), 4),
                            "fees": round(float(te["allocated_fees"]), 4),
                            "fees_status": te["fees_status"],
                            "source": exec_src_s,
                        }
                    )

            excl_manual_exp_tids: set[str] = set()
            if excl_tids:
                ex_ph = ",".join("?" for _ in excl_tids)
                for mr in conn.execute(
                    f"""
                    SELECT DISTINCT te.trade_id
                      FROM trade_executions te
                      JOIN executions e ON e.exec_id = te.exec_id
                     WHERE te.trade_id IN ({ex_ph})
                       AND e.source = 'manual_expiry'
                    """,
                    excl_tids,
                ).fetchall():
                    excl_manual_exp_tids.add(str(mr["trade_id"]))

            # Exact FIFO remaining entry notional for any open past-expiry Webull option with partial exits
            open_rem_entry_notional_map: Dict[str, Decimal] = {}
            partial_exp_open_tids = [
                str(otr["trade_id"])
                for otr in open_trade_rows
                if str(otr["account"] or "").upper().startswith("WEBULL_")
                and str(otr["asset_type"] or "").upper() == "OPTION"
                and abs(float(otr["open_shares"] or 0.0) - float(otr["total_shares"] or 0.0)) > 1e-6
            ]
            if partial_exp_open_tids:
                op_ph = ",".join("?" for _ in partial_exp_open_tids)
                ent_notional: Dict[str, Decimal] = collections.defaultdict(lambda: DEC_ZERO)
                for er in conn.execute(
                    f"""
                    SELECT trade_id, matched_qty, price
                      FROM trade_executions
                     WHERE trade_id IN ({op_ph}) AND leg_role = 'ENTRY'
                    """,
                    partial_exp_open_tids,
                ).fetchall():
                    ent_notional[str(er["trade_id"])] += Decimal(str(er["matched_qty"])) * Decimal(str(er["price"]))
                closed_notional: Dict[str, Decimal] = collections.defaultdict(lambda: DEC_ZERO)
                for cr in conn.execute(
                    f"""
                    SELECT trade_id, matched_qty, entry_price
                      FROM lot_matches
                     WHERE trade_id IN ({op_ph})
                    """,
                    partial_exp_open_tids,
                ).fetchall():
                    closed_notional[str(cr["trade_id"])] += Decimal(str(cr["matched_qty"])) * Decimal(str(cr["entry_price"]))
                for otid_p in partial_exp_open_tids:
                    open_rem_entry_notional_map[otid_p] = max(DEC_ZERO, ent_notional[otid_p] - closed_notional[otid_p])

            ignore_swings_active = bool(
                (
                    conn.execute(
                        "SELECT meta_value FROM journal_meta WHERE meta_key = 'ignore_swing_trades'"
                    ).fetchone()
                    or {"meta_value": "0"}
                )["meta_value"]
                == "1"
            )
            note_row = conn.execute(
                "SELECT tile_label, notes, tags_json, mood_discipline, updated_at_utc FROM daily_notes WHERE trade_date_et = ?",
                (trade_date_et,),
            ).fetchone()
        finally:
            conn.close()

        # Build intraday cumulative realized P&L curve (grouped by close_time_et)
        curve_by_ts: "collections.OrderedDict[str, Decimal]" = collections.OrderedDict()
        per_trade_day_rollup: Dict[str, Dict[str, Any]] = {}
        ticker_rollup: Dict[str, Dict[str, Any]] = {}

        day_gross = DEC_ZERO
        day_comm = DEC_ZERO
        day_fees = DEC_ZERO
        day_net = DEC_ZERO
        day_volume = DEC_ZERO

        for lr in lot_rows:
            g_d = Decimal(str(lr["gross_pnl"]))
            c_d = Decimal(str(lr["commissions"]))
            f_d = Decimal(str(lr["fees"]))
            n_d = Decimal(str(lr["net_pnl"]))
            active_d = g_d if pnl_col == "gross_pnl" else n_d
            vol_d = Decimal(str(lr["matched_qty"])) * Decimal("2")

            day_gross += g_d
            day_comm += c_d
            day_fees += f_d
            day_net += n_d
            day_volume += vol_d

            t_only = lr["close_time_et"].split(" ")[1] if " " in lr["close_time_et"] else lr["close_time_et"]
            curve_by_ts[t_only] = curve_by_ts.get(t_only, DEC_ZERO) + active_d

            tid = lr["trade_id"]
            if tid not in per_trade_day_rollup:
                per_trade_day_rollup[tid] = {
                    "day_gross_pnl": DEC_ZERO,
                    "day_commissions": DEC_ZERO,
                    "day_fees": DEC_ZERO,
                    "day_net_pnl": DEC_ZERO,
                    "day_closed_shares": DEC_ZERO,
                    "first_close_et": lr["close_time_et"],
                    "last_close_et": lr["close_time_et"],
                }
            tr_r = per_trade_day_rollup[tid]
            tr_r["day_gross_pnl"] += g_d
            tr_r["day_commissions"] += c_d
            tr_r["day_fees"] += f_d
            tr_r["day_net_pnl"] += n_d
            tr_r["day_closed_shares"] += Decimal(str(lr["matched_qty"]))
            tr_r["last_close_et"] = lr["close_time_et"]

            sym_k = lr["symbol"]
            if sym_k not in ticker_rollup:
                ticker_rollup[sym_k] = {
                    "symbol": sym_k,
                    "asset_type": lr["asset_type"],
                    "trade_ids": set(),
                    "win_tids": set(),
                    "loss_tids": set(),
                    "volume": DEC_ZERO,
                    "gross_pnl": DEC_ZERO,
                    "fees_total": DEC_ZERO,
                    "net_pnl": DEC_ZERO,
                }
            tk = ticker_rollup[sym_k]
            tk["trade_ids"].add(tid)
            tk["volume"] += vol_d
            tk["gross_pnl"] += g_d
            tk["fees_total"] += c_d + f_d
            tk["net_pnl"] += n_d

        # Build intraday cumulative curve points
        intraday_curve: List[Dict[str, Any]] = []
        running_cum = DEC_ZERO
        if curve_by_ts:
            first_ts = next(iter(curve_by_ts.keys()))
            intraday_curve.append({"time": first_ts, "pnl": 0.0, "delta": 0.0})
            for ts_s, delta_d in curve_by_ts.items():
                running_cum += delta_d
                intraday_curve.append(
                    {
                        "time": ts_s,
                        "pnl": round(float(running_cum), 2),
                        "delta": round(float(delta_d), 2),
                    }
                )

        # Build trades list for Day Drill-Down
        trades_out: List[Dict[str, Any]] = []
        wins = 0
        losses = 0
        scratches = 0
        win_sum = DEC_ZERO
        loss_sum = DEC_ZERO
        best_trade: Optional[float] = None
        worst_trade: Optional[float] = None

        for tid, day_r in per_trade_day_rollup.items():
            tr = trades_map.get(tid)
            if not tr:
                continue
            day_active_d = day_r["day_gross_pnl"] if pnl_col == "gross_pnl" else day_r["day_net_pnl"]
            day_active_f = round(float(day_active_d), 2)

            if abs(day_active_f) <= scratch_tol:
                scratches += 1
                outcome = "Scratch"
            elif day_active_f > 0:
                wins += 1
                win_sum += day_active_d
                outcome = "Win"
                ticker_rollup[tr["symbol"]]["win_tids"].add(tid)
            else:
                losses += 1
                loss_sum += abs(day_active_d)
                outcome = "Loss"
                ticker_rollup[tr["symbol"]]["loss_tids"].add(tid)

            if best_trade is None or day_active_f > best_trade:
                best_trade = day_active_f
            if worst_trade is None or day_active_f < worst_trade:
                worst_trade = day_active_f

            is_partial_multiday = (
                tr["status"] != "CLOSED"
                or tr["trade_date_et"] != trade_date_et
                or abs(float(day_r["day_closed_shares"]) - float(tr["total_shares"])) > 1e-6
            )

            ov_r = overrides_map.get(tid)
            ov_state_s = str(ov_r["track_state"] or "default") if ov_r else "default"
            ov_comm_f = float(Decimal(str(ov_r["custom_commissions"]))) if (ov_r and ov_r["custom_commissions"] is not None) else None
            ov_fees_f = float(Decimal(str(ov_r["custom_fees"]))) if (ov_r and ov_r["custom_fees"] is not None) else None

            trades_out.append(
                {
                    "trade_id": tid,
                    "account": tr["account"],
                    "symbol": tr["symbol"],
                    "underlying": tr["underlying"],
                    "asset_type": tr["asset_type"],
                    "status": tr["status"],
                    "side": tr["side"],
                    "entry_time_et": tr["entry_time_et"],
                    "exit_time_et": tr["exit_time_et"] or day_r["last_close_et"],
                    "hold_seconds": tr["hold_seconds"],
                    "total_shares": round(float(tr["total_shares"]), 4),
                    "day_closed_shares": round(float(day_r["day_closed_shares"]), 4),
                    "is_partial_multiday": is_partial_multiday,
                    "avg_entry": round(float(tr["avg_entry"]), 6),
                    "avg_exit": round(float(tr["avg_exit"]), 6) if tr["avg_exit"] is not None else None,
                    "gross_pnl": round(float(day_r["day_gross_pnl"]), 2),
                    "commissions": round(float(day_r["day_commissions"]), 4),
                    "fees": round(float(day_r["day_fees"]), 4),
                    "trade_total_commissions": round(float(tr["commissions"]), 4),
                    "trade_total_fees": round(float(tr["fees"]), 4),
                    "custom_commissions": ov_comm_f,
                    "custom_fees": ov_fees_f,
                    "fees_manual": bool(tr["fees_status"] == "manual"),
                    "can_edit_fees": bool(tr["status"] == "CLOSED"),
                    "track_state": ov_state_s,
                    "net_pnl": round(float(day_r["day_net_pnl"]), 2),
                    "display_pnl": day_active_f,
                    "fees_status": tr["fees_status"],
                    "outcome": outcome,
                    "mae": tr["mae"],
                    "mfe": tr["mfe"],
                    "tags": json.loads(tr["tags_json"] or "[]"),
                    "notes": tr["notes"] or "",
                    "executions": execs_by_trade.get(tid, []),
                    "has_manual_expiry": any(
                        str(ex_item.get("source") or "") == "manual_expiry"
                        for ex_item in execs_by_trade.get(tid, [])
                    ),
                }
            )

        trades_out.sort(key=lambda x: (x["entry_time_et"], x["exit_time_et"] or ""))

        tickers_out: List[Dict[str, Any]] = []
        for sym_k, tk in ticker_rollup.items():
            t_total = len(tk["trade_ids"])
            w_cnt = len(tk["win_tids"])
            l_cnt = len(tk["loss_tids"])
            denom = w_cnt + l_cnt
            active_tk = tk["gross_pnl"] if pnl_col == "gross_pnl" else tk["net_pnl"]
            tickers_out.append(
                {
                    "symbol": sym_k,
                    "asset_type": tk["asset_type"],
                    "trades": t_total,
                    "wins": w_cnt,
                    "losses": l_cnt,
                    "win_rate": round(100.0 * w_cnt / denom, 1) if denom > 0 else 0.0,
                    "volume": round(float(tk["volume"]), 2),
                    "gross_pnl": round(float(tk["gross_pnl"]), 2),
                    "fees_total": round(float(tk["fees_total"]), 2),
                    "net_pnl": round(float(tk["net_pnl"]), 2),
                    "display_pnl": round(float(active_tk), 2),
                }
            )
        tickers_out.sort(key=lambda x: x["display_pnl"], reverse=True)

        total_t = len(trades_out)
        wl_denom = wins + losses
        win_rate = round(100.0 * wins / wl_denom, 1) if wl_denom > 0 else 0.0
        pf: Optional[float] = None
        pf_inf = False
        if loss_sum > DEC_ZERO:
            pf = round(float(win_sum / loss_sum), 2)
        elif win_sum > DEC_ZERO:
            pf_inf = True

        active_day_pnl = day_gross if pnl_col == "gross_pnl" else day_net

        # Build non-deleted excluded/swing trades closing on `trade_date_et` (driven by `lot_matches.close_date_et`)
        excl_rollup: Dict[str, Dict[str, Any]] = {}
        for elr in excl_lot_rows:
            etid = str(elr["trade_id"])
            if etid not in excl_rollup:
                excl_rollup[etid] = {
                    "gross": DEC_ZERO,
                    "net": DEC_ZERO,
                    "shares": DEC_ZERO,
                    "last_close_et": str(elr["close_time_et"]),
                }
            er = excl_rollup[etid]
            er["gross"] += Decimal(str(elr["gross_pnl"]))
            er["net"] += Decimal(str(elr["net_pnl"]))
            er["shares"] += Decimal(str(elr["matched_qty"]))
            er["last_close_et"] = str(elr["close_time_et"])

        excluded_trades_out: List[Dict[str, Any]] = []
        for etid, er in excl_rollup.items():
            etr = trades_map.get(etid)
            if not etr or str(etr["exclude_reason"] or "") == "deleted":
                continue
            eov = overrides_map.get(etid)
            e_act_d = er["gross"] if pnl_col == "gross_pnl" else er["net"]
            excluded_trades_out.append(
                {
                    "trade_id": etid,
                    "account": str(etr["account"]),
                    "symbol": str(etr["symbol"]),
                    "underlying": str(etr["underlying"]),
                    "asset_type": str(etr["asset_type"]),
                    "status": str(etr["status"]),
                    "side": str(etr["side"]),
                    "entry_time_et": str(etr["entry_time_et"]),
                    "exit_time_et": str(etr["exit_time_et"] or er["last_close_et"]),
                    "day_closed_shares": round(float(er["shares"]), 4),
                    "total_shares": round(float(etr["total_shares"]), 4),
                    "avg_entry": round(float(etr["avg_entry"]), 6),
                    "avg_exit": round(float(etr["avg_exit"]), 6) if etr["avg_exit"] is not None else None,
                    "display_pnl": round(float(e_act_d), 2),
                    "exclude_reason": str(etr["exclude_reason"] or ""),
                    "track_state": str(eov["track_state"] or "default") if eov else "default",
                    "has_manual_expiry": etid in excl_manual_exp_tids,
                }
            )
        excluded_trades_out.sort(key=lambda x: (x["entry_time_et"], x["exit_time_et"] or ""))

        open_positions_out: List[Dict[str, Any]] = []
        for otr in open_trade_rows:
            otid = str(otr["trade_id"])
            oov = overrides_map.get(otid)
            o_state = str(oov["track_state"] or "default") if oov else "default"
            o_excl = bool(int(otr["is_excluded"] or 0))
            o_reason = str(otr["exclude_reason"] or "")
            is_overnight = bool(str(otr["entry_date_et"]) < today_et_now)
            # Dynamic query-time classification for unclosed overnight swings when `ignore_swing_trades` is ON (`B4`)
            if not o_excl and o_state != "track" and ignore_swings_active and is_overnight:
                o_excl = True
                o_reason = "swing_rule"
            o_acct_s = str(otr["account"])
            o_sym_s = str(otr["symbol"])
            o_asset_s = str(otr["asset_type"])
            o_side_s = str(otr["side"])
            o_exp_d = extract_canonical_option_expiry_date(o_sym_s, o_asset_s)
            o_is_past_exp = bool(o_exp_d is not None and o_exp_d < today_et_now)
            o_is_wb = o_acct_s.upper().startswith("WEBULL_")
            o_open_qty_d = to_decimal(otr["open_shares"], DEC_ZERO) or DEC_ZERO
            o_mult_d = to_decimal(otr["multiplier"], DEC_ONE) or DEC_ONE
            o_can_expire = bool(
                o_is_wb and o_asset_s.upper() == "OPTION" and o_is_past_exp and o_open_qty_d > DEC_ZERO
            )
            o_is_flip = bool(int(otr["is_flip_origin"] or 0))
            o_est_exp_pnl: Optional[float] = None
            if o_can_expire:
                rem_notional = open_rem_entry_notional_map.get(otid)
                if rem_notional is None:
                    rem_notional = o_open_qty_d * (to_decimal(otr["avg_entry"], DEC_ZERO) or DEC_ZERO)
                exp_sign = Decimal("-1") if o_side_s == "Long" else DEC_ONE
                o_est_exp_pnl = dec_money_float(exp_sign * rem_notional * o_mult_d)
            open_positions_out.append(
                {
                    "trade_id": otid,
                    "account": o_acct_s,
                    "symbol": o_sym_s,
                    "underlying": str(otr["underlying"]),
                    "asset_type": o_asset_s,
                    "multiplier": float(o_mult_d),
                    "side": o_side_s,
                    "entry_time_et": str(otr["entry_time_et"]),
                    "entry_date_et": str(otr["entry_date_et"]),
                    "total_shares": round(float(otr["total_shares"]), 4),
                    "open_shares": round(float(otr["open_shares"]), 4),
                    "avg_entry": round(float(otr["avg_entry"]), 6),
                    "opened_on_session": bool(str(otr["entry_date_et"]) == trade_date_et),
                    "is_overnight_swing": is_overnight,
                    "is_excluded": o_excl,
                    "exclude_reason": o_reason,
                    "track_state": o_state,
                    "expiry_date_et": o_exp_d,
                    "is_past_expiry": o_is_past_exp,
                    "can_expire_worthless": o_can_expire,
                    "is_flip_origin": o_is_flip,
                    "estimated_expiry_pnl": o_est_exp_pnl,
                }
            )

        try:
            day_hol = get_nyse_holiday(dt.date.fromisoformat(str(trade_date_et or "")))
        except ValueError:
            day_hol = None
        return {
            "date": trade_date_et,
            "pnl_mode": "gross" if pnl_col == "gross_pnl" else "net",
            "has_webull_2dp_api_only_fills": has_webull_2dp_api_only_fills,
            "nyse_holiday": day_hol["name"] if day_hol else None,
            "nyse_holiday_full": day_hol["full_name"] if day_hol else None,
            "summary": {
                "day_pnl": round(float(active_day_pnl), 2),
                "gross_pnl": round(float(day_gross), 2),
                "net_pnl": round(float(day_net), 2),
                "commissions_and_fees": round(float(day_comm + day_fees), 2),
                "total_trades": total_t,
                "wins": wins,
                "losses": losses,
                "scratches": scratches,
                "win_rate": win_rate,
                "profit_factor": pf,
                "profit_factor_infinite": pf_inf,
                "volume": round(float(day_volume), 2),
                "best_trade": best_trade,
                "worst_trade": worst_trade,
            },
            "intraday_curve": intraday_curve,
            "tickers": tickers_out,
            "trades": trades_out,
            "excluded_trades": excluded_trades_out,
            "open_positions": open_positions_out,
            "daily_note": {
                "tile_label": normalize_daily_tile_label(note_row["tile_label"]) if note_row else "",
                "notes": note_row["notes"] if note_row else "",
                "tags": json.loads(note_row["tags_json"] or "[]") if note_row else [],
                "mood_discipline": note_row["mood_discipline"] if note_row else "",
                "updated_at_utc": note_row["updated_at_utc"] if note_row else None,
            },
        }

    # --------------------------------------------------------------------------
    # Intraday Execution Chart Fills, Bridges & Permanent OHLCV Bar Cache
    # --------------------------------------------------------------------------

    @staticmethod
    def _build_exact_account_clause(col_expr: str, account: Optional[str]) -> Tuple[str, List[Any]]:
        """Mirrors `_build_date_and_symbol_where`'s 3-case account predicate
        (`ALL`, broker-wide `SCHWAB`/`WEBULL`, or exact canonical account key)."""
        acct_s = str(account or "").strip().upper()
        if not acct_s or acct_s == "ALL":
            return "", []
        if acct_s == "SCHWAB":
            return f" AND UPPER({col_expr}) LIKE 'SCHWAB\\_%' ESCAPE '\\'", []
        if acct_s == "WEBULL":
            return f" AND UPPER({col_expr}) LIKE 'WEBULL\\_%' ESCAPE '\\'", []
        if re.fullmatch(r"[A-Z0-9_]{3,32}", acct_s):
            return f" AND UPPER({col_expr}) = ?", [acct_s]
        return "", []

    def get_chart_session_context(
        self,
        symbol: str,
        trade_date_et: str,
        account: Optional[str] = None,
        pnl_mode: str = "net",
        min_price: Any = None,
        max_price: Any = None,
        max_price_lt: Any = None,
    ) -> Dict[str, Any]:
        """Returns exact session fills, per-trade P&L bridge anchors, asset type, and traded-pair
        verification for `(symbol, trade_date_et)` respecting `is_excluded = 0`, dynamic `B4`
        overnight-open swing exclusion, and the 3-case account + optional price filter."""
        sym = normalize_chart_symbol(symbol)
        et_date_utc_bounds(trade_date_et)
        pnl_col = "gross_pnl" if str(pnl_mode).lower() == "gross" else "net_pnl"
        acct_sql_e, acct_params_e = self._build_exact_account_clause("e.account", account)
        acct_sql_l, acct_params_l = self._build_exact_account_clause("lm.account", account)
        price_sql_t, price_params_t = self._build_price_where_clause(
            "t.avg_entry",
            min_price=min_price,
            max_price=max_price,
            max_price_lt=max_price_lt,
        )
        today_et_now = now_et_date_str()

        conn = self._connect()
        try:
            ignore_swings_active = bool(
                (
                    conn.execute(
                        "SELECT meta_value FROM journal_meta WHERE meta_key = 'ignore_swing_trades'"
                    ).fetchone()
                    or {"meta_value": "0"}
                )["meta_value"]
                == "1"
            )

            exec_rows = conn.execute(
                f"""
                SELECT te.trade_id, te.exec_id, te.leg_role, te.matched_qty, te.price,
                       e.exec_time_utc, e.exec_time_et, e.side, e.pos_effect, e.account,
                       e.asset_type, t.status AS trade_status, t.side AS trade_side,
                       t.entry_date_et, t.trade_date_et AS close_date_et,
                       t.avg_entry, t.avg_exit, t.hold_seconds, t.total_shares,
                       t.is_excluded, t.exclude_reason,
                       COALESCE(ov.track_state, 'default') AS track_state
                  FROM trade_executions te
                  JOIN trades t ON t.trade_id = te.trade_id
                  JOIN executions e ON e.exec_id = te.exec_id
                  LEFT JOIN trade_overrides ov ON ov.trade_id = t.trade_id
                 WHERE e.trade_date_et = ?
                   AND UPPER(e.symbol) = ?
                   AND COALESCE(t.exclude_reason, '') != 'deleted'
                   AND t.is_excluded = 0
                   {acct_sql_e}
                   {price_sql_t}
                 ORDER BY e.exec_time_utc ASC, e.source_seq ASC, te.leg_role ASC, e.exec_id ASC
                """,
                [trade_date_et, sym, *acct_params_e, *price_params_t],
            ).fetchall()

            lot_rows = conn.execute(
                f"""
                SELECT lm.trade_id, lm.account, lm.asset_type, lm.side,
                       lm.matched_qty, lm.entry_price, lm.exit_price,
                       lm.entry_time_et, lm.close_time_et, lm.entry_date_et, lm.close_date_et,
                       lm.gross_pnl, lm.net_pnl,
                       t.status AS trade_status, t.side AS trade_side,
                       t.avg_entry, t.avg_exit, t.hold_seconds, t.total_shares
                  FROM lot_matches lm
                  JOIN trades t ON t.trade_id = lm.trade_id
                 WHERE lm.is_excluded = 0
                   AND lm.close_date_et = ?
                   AND UPPER(lm.symbol) = ?
                   {acct_sql_l}
                   {price_sql_t}
                 ORDER BY lm.close_time_et ASC, lm.match_id ASC
                """,
                [trade_date_et, sym, *acct_params_l, *price_params_t],
            ).fetchall()
        finally:
            conn.close()

        lot_tids: set[str] = {str(lr["trade_id"]) for lr in lot_rows}
        fills_out: List[Dict[str, Any]] = []
        accounts_set: set[str] = set()
        asset_types_seen: set[str] = set()
        max_exec_ts_utc: Optional[int] = None

        trade_meta: Dict[str, Dict[str, Any]] = {}
        day_entries_by_tid: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
        day_exits_by_tid: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)

        for r in exec_rows:
            # Dynamic query-time B4 classification for unclosed overnight swings (only when no non-excluded day lot exists)
            if (
                str(r["trade_id"]) not in lot_tids
                and str(r["trade_status"]) == "OPEN"
                and str(r["track_state"] or "default") != "track"
                and ignore_swings_active
                and str(r["entry_date_et"]) < today_et_now
            ):
                continue

            utc_s = str(r["exec_time_utc"] or "").strip()
            et_s = str(r["exec_time_et"] or "").strip()
            try:
                utc_dt = dt.datetime.strptime(utc_s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
                ts_sec = int(utc_dt.timestamp())
            except ValueError:
                _, _, _, ep_us = parse_iso_to_utc_et_and_us(utc_s)
                ts_sec = int(ep_us // 1_000_000)

            t_part = et_s.split(" ")[1] if " " in et_s else et_s
            t_bits = t_part.split(":")
            hh = int(t_bits[0]) if len(t_bits) >= 1 and t_bits[0].isdigit() else 9
            mm = int(t_bits[1]) if len(t_bits) >= 2 and t_bits[1].isdigit() else 30
            ss = int(t_bits[2]) if len(t_bits) >= 3 and t_bits[2].isdigit() else 0
            min_et = max(0, min(1439, hh * 60 + mm))
            sec_et = max(0, min(59, ss))

            tid = str(r["trade_id"])
            acct_k = str(r["account"])
            atype = str(r["asset_type"] or "").upper()
            accounts_set.add(acct_k)
            if atype:
                asset_types_seen.add(atype)
            if max_exec_ts_utc is None or ts_sec > max_exec_ts_utc:
                max_exec_ts_utc = ts_sec

            fill_item = {
                "exec_id": str(r["exec_id"]),
                "trade_id": tid,
                "leg_role": str(r["leg_role"]),
                "side": str(r["side"]),
                "pos_effect": str(r["pos_effect"] or ""),
                "matched_qty": round(float(r["matched_qty"]), 4),
                "price": round(float(r["price"]), 10),
                "exec_ts_utc": ts_sec,
                "time_et": f"{hh:02d}:{mm:02d}:{sec_et:02d}",
                "min_et": min_et,
                "sec_et": sec_et,
                "account": acct_k,
                "trade_status": str(r["trade_status"]),
                "trade_side": str(r["trade_side"]),
            }
            fills_out.append(fill_item)
            if fill_item["leg_role"] == "ENTRY":
                day_entries_by_tid[tid].append(fill_item)
            else:
                day_exits_by_tid[tid].append(fill_item)

            if tid not in trade_meta:
                trade_meta[tid] = {
                    "trade_id": tid,
                    "account": acct_k,
                    "side": str(r["trade_side"]),
                    "status": str(r["trade_status"]),
                    "entry_date_et": str(r["entry_date_et"]),
                    "avg_entry": float(r["avg_entry"]),
                    "hold_seconds": r["hold_seconds"],
                    "day_pnl": DEC_ZERO,
                    "day_closed_shares": DEC_ZERO,
                    "has_day_lots": False,
                }

        for lr in lot_rows:
            tid = str(lr["trade_id"])
            acct_k = str(lr["account"])
            atype = str(lr["asset_type"] or "").upper()
            accounts_set.add(acct_k)
            if atype:
                asset_types_seen.add(atype)
            if tid not in trade_meta:
                trade_meta[tid] = {
                    "trade_id": tid,
                    "account": acct_k,
                    "side": str(lr["trade_side"]),
                    "status": str(lr["trade_status"]),
                    "entry_date_et": str(lr["entry_date_et"]),
                    "avg_entry": float(lr["avg_entry"]),
                    "hold_seconds": lr["hold_seconds"],
                    "day_pnl": DEC_ZERO,
                    "day_closed_shares": DEC_ZERO,
                    "has_day_lots": False,
                }
            tm = trade_meta[tid]
            tm["has_day_lots"] = True
            tm["day_pnl"] += Decimal(str(lr[pnl_col]))
            tm["day_closed_shares"] += Decimal(str(lr["matched_qty"]))

        def _vwap_price(fill_list: Sequence[Dict[str, Any]], fallback: float) -> float:
            tot_q = sum(float(x["matched_qty"]) for x in fill_list)
            if tot_q <= 0.0:
                return fallback
            return sum(float(x["matched_qty"]) * float(x["price"]) for x in fill_list) / tot_q

        trade_bridges: List[Dict[str, Any]] = []
        for tid, tm in trade_meta.items():
            ent_fills = day_entries_by_tid.get(tid, [])
            ext_fills = day_exits_by_tid.get(tid, [])
            carried_in = bool(tm["entry_date_et"] < trade_date_et and not ent_fills)
            still_open_or_future = bool(not ext_fills)

            if ent_fills:
                first_ent = ent_fills[0]
                ent_price = _vwap_price(ent_fills, tm["avg_entry"])
                ent_ts_utc: Optional[int] = first_ent["exec_ts_utc"]
                ent_min_et: Optional[int] = first_ent["min_et"]
                ent_sec_et: Optional[int] = first_ent["sec_et"]
            else:
                ent_price = tm["avg_entry"]
                ent_ts_utc = None
                ent_min_et = None
                ent_sec_et = None

            if ext_fills:
                last_ext = ext_fills[-1]
                ext_price: Optional[float] = round(_vwap_price(ext_fills, float(last_ext["price"])), 6)
                ext_ts_utc: Optional[int] = last_ext["exec_ts_utc"]
                ext_min_et: Optional[int] = last_ext["min_et"]
                ext_sec_et: Optional[int] = last_ext["sec_et"]
            else:
                ext_price = None
                ext_ts_utc = None
                ext_min_et = None
                ext_sec_et = None

            trade_bridges.append(
                {
                    "trade_id": tid,
                    "account": tm["account"],
                    "side": tm["side"],
                    "status": tm["status"],
                    "entry_date_et": tm["entry_date_et"],
                    "carried_in": carried_in,
                    "still_open_or_future_exit": still_open_or_future,
                    "has_day_lots": tm["has_day_lots"],
                    "entry_price": round(float(ent_price), 6),
                    "exit_price": ext_price,
                    "entry_ts_utc": ent_ts_utc,
                    "entry_min_et": ent_min_et,
                    "entry_sec_et": ent_sec_et,
                    "exit_ts_utc": ext_ts_utc,
                    "exit_min_et": ext_min_et,
                    "exit_sec_et": ext_sec_et,
                    "entry_exec_ids": [str(f["exec_id"]) for f in ent_fills],
                    "exit_exec_ids": [str(f["exec_id"]) for f in ext_fills],
                    "day_pnl": round(float(tm["day_pnl"]), 2),
                    "day_closed_shares": round(float(tm["day_closed_shares"]), 4),
                    "hold_seconds": tm["hold_seconds"],
                }
            )

        trade_bridges.sort(
            key=lambda b: (
                b["entry_ts_utc"] if b["entry_ts_utc"] is not None else -1,
                b["exit_ts_utc"] if b["exit_ts_utc"] is not None else -1,
                b["trade_id"],
            )
        )

        if "OPTION" in asset_types_seen and "EQUITY" not in asset_types_seen:
            eff_asset_type = "OPTION"
        elif "EQUITY" in asset_types_seen:
            eff_asset_type = "EQUITY"
        elif not is_equity_chart_symbol(sym):
            eff_asset_type = "OPTION"
        else:
            eff_asset_type = ""

        return {
            "symbol": sym,
            "date": trade_date_et,
            "traded": bool(fills_out or lot_rows),
            "asset_type": eff_asset_type,
            "accounts": sorted(accounts_set),
            "max_exec_ts_utc": max_exec_ts_utc,
            "fills": fills_out,
            "trade_bridges": trade_bridges,
        }

    def verify_symbol_traded_on_date(self, symbol: str, trade_date_et: str) -> Dict[str, Any]:
        """Verifies `(symbol, trade_date_et)` was traded (non-deleted, non-excluded) across all
        accounts using the exact same predicate as `get_chart_session_context`."""
        return self.get_chart_session_context(symbol=symbol, trade_date_et=trade_date_et, account=None)

    @staticmethod
    def _read_day_bars_in_tx(
        conn: sqlite3.Connection,
        sym: str,
        start_utc: int,
        end_utc_excl: int,
        existing_row: Optional[sqlite3.Row],
    ) -> List[Tuple[int, float, float, float, float, float]]:
        """Reads existing cached bars for `(sym, [start_utc, end_utc_excl))` inside an open
        transaction, preferring `ohlcv_bars` rows and falling back to `ohlcv_days.bars_zblob`."""
        bar_rows = conn.execute(
            """
            SELECT bar_ts_utc, open, high, low, close, volume
              FROM ohlcv_bars
             WHERE symbol = ? AND bar_ts_utc >= ? AND bar_ts_utc < ?
             ORDER BY bar_ts_utc ASC
            """,
            (sym, start_utc, end_utc_excl),
        ).fetchall()
        if bar_rows:
            return [
                (
                    int(r["bar_ts_utc"]),
                    float(r["open"]),
                    float(r["high"]),
                    float(r["low"]),
                    float(r["close"]),
                    float(r["volume"] or 0.0),
                )
                for r in bar_rows
            ]
        if existing_row is not None and existing_row["bars_zblob"] is not None:
            decoded = decode_ohlcv_day_zblob(
                existing_row["bars_zblob"],
                start_utc=start_utc,
                end_utc_excl=end_utc_excl,
                expected_count=int(existing_row["bar_count"] or 0),
            )
            if decoded:
                return decoded
        return []

    def upsert_ohlcv_day_bars(
        self,
        symbol: str,
        trade_date_et: str,
        bars: Sequence[Dict[str, Any]],
        source: str,
        *,
        has_volume: bool = True,
        is_complete: bool = False,
        protect_csv: bool = True,
        bar_interval_min: Optional[int] = None,
        session_fills: Optional[Sequence[Dict[str, Any]]] = None,
        allow_stale_partial_replace: bool = False,
        store_as_zblob: bool = False,
        lookback_attempted: int = 0,
        lock_timeout_sec: float = 1.5,
    ) -> Dict[str, Any]:
        """Permanently caches valid `1m`, `5m`, or `15m` OHLCV bars for `(symbol, trade_date_et)`
        inside `ohlcv_bars` / `ohlcv_days` (`WITHOUT ROWID`). Enforces strict grid alignment on
        `5m`/`15m` (zero floor-snapping), never writes empty/negative tombstones, protects CSV and
        finer-resolution caches against unintended API overwrites/downgrades, preserves
        `lookback_attempted` monotonically, and maintains strict mutual exclusion between
        `ohlcv_bars` rows and `ohlcv_days.bars_zblob`."""
        sym = normalize_chart_symbol(symbol)
        start_utc, end_utc_excl, _ = et_date_utc_bounds(trade_date_et)
        src_clean = re.sub(r"[^a-z0-9_.-]", "_", str(source or "unknown").strip().lower())[:24] or "unknown"
        new_iv = int(bar_interval_min) if bar_interval_min is not None else infer_ohlcv_interval_min(src_clean)
        if new_iv not in VALID_OHLCV_INTERVALS:
            raise ValueError(f"Unsupported OHLCV bar interval: {new_iv}m (expected 1, 5, or 15).")
        new_is_csv = is_csv_ohlcv_source(src_clean)
        eff_store_zblob = bool(store_as_zblob and not new_is_csv)
        lb_flag = 1 if int(lookback_attempted or 0) else 0

        valid_by_ts, misaligned = _sanitize_ohlcv_day_bars(bars, start_utc, end_utc_excl, new_iv)
        if misaligned:
            return {
                "saved": 0,
                "bar_count": 0,
                "skipped_csv_protected": False,
                "skipped_finer_resolution": False,
                "skipped_misaligned": True,
                "bar_interval_min": new_iv,
            }

        # Strict zero-tombstone guarantee: never write ohlcv_bars or ohlcv_days when 0 valid bars
        if not valid_by_ts:
            return {
                "saved": 0,
                "bar_count": 0,
                "skipped_csv_protected": False,
                "skipped_finer_resolution": False,
                "skipped_misaligned": False,
                "bar_interval_min": new_iv,
            }

        fetched_at = now_utc_iso()
        acquired = self._write_lock.acquire(timeout=max(0.1, float(lock_timeout_sec)))
        if not acquired:
            raise JournalDBBusyError(
                "Database is busy importing or syncing trades — wait a moment and try again."
            )
        try:
            conn = self._connect()
            try:
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                except sqlite3.OperationalError as oe:
                    if "locked" in str(oe).lower() or "busy" in str(oe).lower():
                        raise JournalDBBusyError(
                            "Database is busy importing or syncing trades — wait a moment and try again."
                        ) from oe
                    raise

                existing = conn.execute(
                    """
                    SELECT source, bar_count, has_volume, is_complete, lookback_attempted, bars_zblob
                      FROM ohlcv_days
                     WHERE symbol = ? AND trade_date_et = ?
                    """,
                    (sym, trade_date_et),
                ).fetchone()
                orphan_row = None
                if existing is None:
                    orphan_row = conn.execute(
                        "SELECT source FROM ohlcv_bars WHERE symbol = ? AND bar_ts_utc >= ? AND bar_ts_utc < ? LIMIT 1",
                        (sym, start_utc, end_utc_excl),
                    ).fetchone()

                existing_src = (
                    str(existing["source"])
                    if existing is not None
                    else (str(orphan_row["source"]) if orphan_row is not None else "")
                )
                existing_is_csv = is_csv_ohlcv_source(existing_src)
                existing_iv = infer_ohlcv_interval_min(existing_src) if existing_src else 0
                existing_complete = bool(existing is not None and int(existing["is_complete"] or 0) == 1)
                existing_cnt = int(existing["bar_count"] or 0) if existing is not None else 0

                # H2: API fetches may NEVER overwrite CSV at equal/coarser resolution (nor any CSV when protect_csv=True)
                if not new_is_csv and existing_is_csv:
                    if protect_csv or new_iv >= existing_iv:
                        conn.execute("ROLLBACK;")
                        return {
                            "saved": 0,
                            "bar_count": existing_cnt,
                            "skipped_csv_protected": True,
                            "skipped_finer_resolution": False,
                            "skipped_misaligned": False,
                            "bar_interval_min": existing_iv or 1,
                        }

                # B1/H1: API fetches may NEVER downgrade a finer cached resolution, except replacing an
                # incomplete partial day past the finer cliff that misses traded fills with strictly better coverage
                if not new_is_csv and existing_src and not existing_is_csv and new_iv > existing_iv:
                    allow_downgrade = False
                    if allow_stale_partial_replace and not existing_complete and session_fills:
                        old_bars = self._read_day_bars_in_tx(conn, sym, start_utc, end_utc_excl, existing)
                        old_ts_list = [b[0] for b in old_bars]
                        old_cov, old_tot = _count_covered_fill_buckets(old_ts_list, session_fills, existing_iv)
                        new_cov, new_tot = _count_covered_fill_buckets(valid_by_ts.keys(), session_fills, new_iv)
                        if old_tot > 0 and old_cov < old_tot and new_tot > 0 and new_cov > old_cov:
                            allow_downgrade = True
                    if not allow_downgrade:
                        conn.execute("ROLLBACK;")
                        return {
                            "saved": 0,
                            "bar_count": existing_cnt,
                            "skipped_csv_protected": False,
                            "skipped_finer_resolution": True,
                            "skipped_misaligned": False,
                            "bar_interval_min": existing_iv or 1,
                        }

                # L4: When API upgrades coarser -> finer, ensure incoming bars cover at least as many traded fill buckets
                if not new_is_csv and existing_src and new_iv < existing_iv and session_fills:
                    old_bars = self._read_day_bars_in_tx(conn, sym, start_utc, end_utc_excl, existing)
                    old_ts_list = [b[0] for b in old_bars]
                    old_cov, old_tot = _count_covered_fill_buckets(old_ts_list, session_fills, existing_iv)
                    new_cov, _ = _count_covered_fill_buckets(valid_by_ts.keys(), session_fills, new_iv)
                    if old_tot > 0 and new_cov < old_cov:
                        conn.execute("ROLLBACK;")
                        return {
                            "saved": 0,
                            "bar_count": existing_cnt or len(old_ts_list),
                            "skipped_csv_protected": False,
                            "skipped_finer_resolution": False,
                            "skipped_incomplete_upgrade": True,
                            "skipped_misaligned": False,
                            "bar_interval_min": existing_iv or 1,
                        }

                # Clean-slate DELETE whenever importing CSV or switching interval/source family (prevents interval interleaving)
                did_clean_delete = bool(
                    new_is_csv
                    or (existing_src and (existing_iv != new_iv or existing_is_csv != new_is_csv))
                )
                merged_by_ts: Dict[int, Tuple[float, float, float, float, float]] = {}
                if not did_clean_delete and existing is not None and (existing["bars_zblob"] is not None or eff_store_zblob):
                    for old_b in self._read_day_bars_in_tx(conn, sym, start_utc, end_utc_excl, existing):
                        merged_by_ts[old_b[0]] = (old_b[1], old_b[2], old_b[3], old_b[4], old_b[5])
                merged_by_ts.update(valid_by_ts)

                if eff_store_zblob:
                    sorted_tuples = [
                        (ts_i, vals[0], vals[1], vals[2], vals[3], vals[4])
                        for ts_i, vals in sorted(merged_by_ts.items())
                    ]
                    zblob = encode_ohlcv_day_zblob(sorted_tuples)
                    conn.execute(
                        "DELETE FROM ohlcv_bars WHERE symbol = ? AND bar_ts_utc >= ? AND bar_ts_utc < ?",
                        (sym, start_utc, end_utc_excl),
                    )
                    bar_cnt = len(sorted_tuples)
                    max_v = max((t[5] for t in sorted_tuples), default=0.0)
                    eff_has_vol = 1 if (has_volume and max_v > 0.0) else (
                        1 if (has_volume and not new_is_csv) else 0
                    )
                    eff_complete = 1 if (
                        bool(is_complete)
                        or (not did_clean_delete and not new_is_csv and existing_complete)
                    ) else 0
                    conn.execute(
                        """
                        INSERT INTO ohlcv_days (
                            symbol, trade_date_et, source, bar_count, has_volume,
                            fetched_at_utc, is_complete, lookback_attempted, bars_zblob
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(symbol, trade_date_et) DO UPDATE SET
                            source = excluded.source,
                            bar_count = excluded.bar_count,
                            has_volume = excluded.has_volume,
                            fetched_at_utc = excluded.fetched_at_utc,
                            is_complete = excluded.is_complete,
                            lookback_attempted = MAX(ohlcv_days.lookback_attempted, excluded.lookback_attempted),
                            bars_zblob = excluded.bars_zblob
                        """,
                        (sym, trade_date_et, src_clean, bar_cnt, eff_has_vol, fetched_at, eff_complete, lb_flag, zblob),
                    )
                    saved_n = len(valid_by_ts)
                else:
                    if did_clean_delete:
                        conn.execute(
                            "DELETE FROM ohlcv_bars WHERE symbol = ? AND bar_ts_utc >= ? AND bar_ts_utc < ?",
                            (sym, start_utc, end_utc_excl),
                        )

                    rows_to_insert = [
                        (sym, ts_i, vals[0], vals[1], vals[2], vals[3], vals[4], src_clean)
                        for ts_i, vals in sorted(merged_by_ts.items())
                    ]
                    conn.executemany(
                        """
                        INSERT INTO ohlcv_bars (symbol, bar_ts_utc, open, high, low, close, volume, source)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(symbol, bar_ts_utc) DO UPDATE SET
                            open = excluded.open,
                            high = excluded.high,
                            low = excluded.low,
                            close = excluded.close,
                            volume = excluded.volume,
                            source = excluded.source
                        """,
                        rows_to_insert,
                    )

                    cnt_row = conn.execute(
                        "SELECT COUNT(*) AS c, MAX(volume) AS max_v FROM ohlcv_bars WHERE symbol = ? AND bar_ts_utc >= ? AND bar_ts_utc < ?",
                        (sym, start_utc, end_utc_excl),
                    ).fetchone()
                    bar_cnt = int(cnt_row["c"] if cnt_row else len(rows_to_insert))
                    eff_has_vol = 1 if (has_volume and float((cnt_row["max_v"] if cnt_row else 0.0) or 0.0) > 0.0) else (
                        1 if (has_volume and not new_is_csv) else 0
                    )
                    # H2: Never inherit `is_complete` across a clean-slate DELETE!
                    eff_complete = 1 if (
                        bool(is_complete)
                        or (not did_clean_delete and not new_is_csv and existing_complete)
                    ) else 0

                    conn.execute(
                        """
                        INSERT INTO ohlcv_days (
                            symbol, trade_date_et, source, bar_count, has_volume,
                            fetched_at_utc, is_complete, lookback_attempted, bars_zblob
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
                        ON CONFLICT(symbol, trade_date_et) DO UPDATE SET
                            source = excluded.source,
                            bar_count = excluded.bar_count,
                            has_volume = excluded.has_volume,
                            fetched_at_utc = excluded.fetched_at_utc,
                            is_complete = excluded.is_complete,
                            lookback_attempted = MAX(ohlcv_days.lookback_attempted, excluded.lookback_attempted),
                            bars_zblob = NULL
                        """,
                        (sym, trade_date_et, src_clean, bar_cnt, eff_has_vol, fetched_at, eff_complete, lb_flag),
                    )
                    saved_n = len(valid_by_ts)

                conn.execute("COMMIT;")
                return {
                    "saved": saved_n,
                    "bar_count": bar_cnt,
                    "has_volume": bool(eff_has_vol),
                    "is_complete": bool(eff_complete),
                    "bar_interval_min": new_iv,
                    "skipped_csv_protected": False,
                    "skipped_finer_resolution": False,
                    "skipped_misaligned": False,
                }
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()
        finally:
            self._write_lock.release()

    def upsert_ohlcv_lookback_batch(
        self,
        symbol: str,
        trade_date_et: str,
        bars_by_date: Dict[str, Sequence[Dict[str, Any]]],
        source: str,
        *,
        has_volume: bool = True,
        bar_interval_min: Optional[int] = None,
        target_is_complete: bool = False,
        target_protect_csv: bool = True,
        session_fills: Optional[Sequence[Dict[str, Any]]] = None,
        allow_stale_partial_replace: bool = False,
        mark_lookback_attempted: bool = True,
        update_target: bool = True,
        restamp_target_fetched_at: bool = False,
        win_start_date_et: Optional[str] = None,
        lock_timeout_sec: float = 1.5,
    ) -> Dict[str, Any]:
        """Atomically upserts a multi-day Schwab lookback batch in ONE `BEGIN IMMEDIATE` transaction
        sharing a single `batch_fetched_at` timestamp across every written day (`H3`/`M3`).
        - Traded days (having rows in `executions` for `(symbol, d_str)`, plus `trade_date_et`
          when `update_target=True`) store bars in `ohlcv_bars` with `bars_zblob = NULL`.
        - Untraded prior lookback-context days store ONLY `ohlcv_days.bars_zblob` (0 `ohlcv_bars`
          rows), preserving `.prev` rollback compatibility on traded days and exact `.pnlbak` counts.
        - Never overwrites CSV-protected days or strictly finer cached resolutions, never writes
          empty tombstones, and applies the `M5` earliest-bar truncation & interval age gates."""
        sym = normalize_chart_symbol(symbol)
        t_start_utc, t_end_utc_excl, _ = et_date_utc_bounds(trade_date_et)
        src_clean = re.sub(r"[^a-z0-9_.-]", "_", str(source or "unknown").strip().lower())[:24] or "unknown"
        new_iv = int(bar_interval_min) if bar_interval_min is not None else infer_ohlcv_interval_min(src_clean)
        if new_iv not in VALID_OHLCV_INTERVALS:
            raise ValueError(f"Unsupported OHLCV bar interval: {new_iv}m (expected 1, 5, or 15).")
        new_is_csv = is_csv_ohlcv_source(src_clean)
        d_target_obj = dt.date.fromisoformat(trade_date_et)
        eff_win_start = (
            win_start_date_et
            if (isinstance(win_start_date_et, str) and len(win_start_date_et) == 10)
            else (d_target_obj - dt.timedelta(days=CHART_LOOKBACK_CAL_DAYS)).isoformat()
        )

        target_valid_by_ts: Dict[int, Tuple[float, float, float, float, float]] = {}
        if update_target:
            target_valid_by_ts, t_misaligned = _sanitize_ohlcv_day_bars(
                bars_by_date.get(trade_date_et, ()), t_start_utc, t_end_utc_excl, new_iv
            )
            if t_misaligned:
                return {
                    "saved": 0,
                    "bar_count": 0,
                    "prior_days_saved": 0,
                    "prior_bars_saved": 0,
                    "skipped_csv_protected": False,
                    "skipped_finer_resolution": False,
                    "skipped_misaligned": True,
                    "bar_interval_min": new_iv,
                }
            if not target_valid_by_ts:
                return {
                    "saved": 0,
                    "bar_count": 0,
                    "prior_days_saved": 0,
                    "prior_bars_saved": 0,
                    "skipped_csv_protected": False,
                    "skipped_finer_resolution": False,
                    "skipped_misaligned": False,
                    "bar_interval_min": new_iv,
                }

        prior_sanitized: List[Tuple[str, int, int, int, List[Tuple[int, float, float, float, float, float]]]] = []
        for d_str in sorted(k for k in (bars_by_date or {}).keys() if isinstance(k, str) and k < trade_date_et):
            try:
                d_start, d_end, d_2005 = et_date_utc_bounds(d_str)
            except ValueError:
                continue
            d_valid, d_mis = _sanitize_ohlcv_day_bars(bars_by_date.get(d_str, ()), d_start, d_end, new_iv)
            if d_mis or not d_valid:
                continue
            sorted_t = [
                (ts_i, vals[0], vals[1], vals[2], vals[3], vals[4])
                for ts_i, vals in sorted(d_valid.items())
            ]
            prior_sanitized.append((d_str, d_start, d_end, d_2005, sorted_t))

        oldest_prior_date = prior_sanitized[0][0] if prior_sanitized else ""
        today_obj = dt.date.fromisoformat(now_et_date_str())
        now_ts = int(time.time())
        lb_flag = 1 if mark_lookback_attempted else 0

        acquired = self._write_lock.acquire(timeout=max(0.1, float(lock_timeout_sec)))
        if not acquired:
            raise JournalDBBusyError(
                "Database is busy importing or syncing trades — wait a moment and try again."
            )
        try:
            conn = self._connect()
            try:
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                except sqlite3.OperationalError as oe:
                    if "locked" in str(oe).lower() or "busy" in str(oe).lower():
                        raise JournalDBBusyError(
                            "Database is busy importing or syncing trades — wait a moment and try again."
                        ) from oe
                    raise

                batch_fetched_at = now_utc_iso()
                target_saved = 0
                target_bar_cnt = 0
                target_eff_has_vol = 0
                target_eff_complete = 0

                if update_target and target_valid_by_ts:
                    existing_t = conn.execute(
                        """
                        SELECT source, bar_count, has_volume, is_complete, lookback_attempted, bars_zblob
                          FROM ohlcv_days
                         WHERE symbol = ? AND trade_date_et = ?
                        """,
                        (sym, trade_date_et),
                    ).fetchone()
                    orphan_t = None
                    if existing_t is None:
                        orphan_t = conn.execute(
                            "SELECT source FROM ohlcv_bars WHERE symbol = ? AND bar_ts_utc >= ? AND bar_ts_utc < ? LIMIT 1",
                            (sym, t_start_utc, t_end_utc_excl),
                        ).fetchone()

                    ex_t_src = (
                        str(existing_t["source"])
                        if existing_t is not None
                        else (str(orphan_t["source"]) if orphan_t is not None else "")
                    )
                    ex_t_is_csv = is_csv_ohlcv_source(ex_t_src)
                    ex_t_iv = infer_ohlcv_interval_min(ex_t_src) if ex_t_src else 0
                    ex_t_complete = bool(existing_t is not None and int(existing_t["is_complete"] or 0) == 1)
                    ex_t_cnt = int(existing_t["bar_count"] or 0) if existing_t is not None else 0

                    if not new_is_csv and ex_t_is_csv and (target_protect_csv or new_iv >= ex_t_iv):
                        conn.execute("ROLLBACK;")
                        return {
                            "saved": 0,
                            "bar_count": ex_t_cnt,
                            "prior_days_saved": 0,
                            "prior_bars_saved": 0,
                            "skipped_csv_protected": True,
                            "skipped_finer_resolution": False,
                            "skipped_misaligned": False,
                            "bar_interval_min": ex_t_iv or 1,
                        }

                    if not new_is_csv and ex_t_src and not ex_t_is_csv and new_iv > ex_t_iv:
                        allow_dg = False
                        if allow_stale_partial_replace and not ex_t_complete and session_fills:
                            old_t_bars = self._read_day_bars_in_tx(conn, sym, t_start_utc, t_end_utc_excl, existing_t)
                            old_cov, old_tot = _count_covered_fill_buckets([b[0] for b in old_t_bars], session_fills, ex_t_iv)
                            new_cov, new_tot = _count_covered_fill_buckets(target_valid_by_ts.keys(), session_fills, new_iv)
                            if old_tot > 0 and old_cov < old_tot and new_tot > 0 and new_cov > old_cov:
                                allow_dg = True
                        if not allow_dg:
                            conn.execute("ROLLBACK;")
                            return {
                                "saved": 0,
                                "bar_count": ex_t_cnt,
                                "prior_days_saved": 0,
                                "prior_bars_saved": 0,
                                "skipped_csv_protected": False,
                                "skipped_finer_resolution": True,
                                "skipped_misaligned": False,
                                "bar_interval_min": ex_t_iv or 1,
                            }

                    if not new_is_csv and ex_t_src and new_iv < ex_t_iv and session_fills:
                        old_t_bars = self._read_day_bars_in_tx(conn, sym, t_start_utc, t_end_utc_excl, existing_t)
                        old_cov, old_tot = _count_covered_fill_buckets([b[0] for b in old_t_bars], session_fills, ex_t_iv)
                        new_cov, _ = _count_covered_fill_buckets(target_valid_by_ts.keys(), session_fills, new_iv)
                        if old_tot > 0 and new_cov < old_cov:
                            conn.execute("ROLLBACK;")
                            return {
                                "saved": 0,
                                "bar_count": ex_t_cnt or len(old_t_bars),
                                "prior_days_saved": 0,
                                "prior_bars_saved": 0,
                                "skipped_csv_protected": False,
                                "skipped_finer_resolution": False,
                                "skipped_incomplete_upgrade": True,
                                "skipped_misaligned": False,
                                "bar_interval_min": ex_t_iv or 1,
                            }

                    t_clean_del = bool(
                        new_is_csv
                        or (ex_t_src and (ex_t_iv != new_iv or ex_t_is_csv != new_is_csv))
                    )
                    t_merged: Dict[int, Tuple[float, float, float, float, float]] = {}
                    if not t_clean_del and existing_t is not None and existing_t["bars_zblob"] is not None:
                        for old_b in self._read_day_bars_in_tx(conn, sym, t_start_utc, t_end_utc_excl, existing_t):
                            t_merged[old_b[0]] = (old_b[1], old_b[2], old_b[3], old_b[4], old_b[5])
                    t_merged.update(target_valid_by_ts)

                    if t_clean_del:
                        conn.execute(
                            "DELETE FROM ohlcv_bars WHERE symbol = ? AND bar_ts_utc >= ? AND bar_ts_utc < ?",
                            (sym, t_start_utc, t_end_utc_excl),
                        )
                    t_rows = [
                        (sym, ts_i, vals[0], vals[1], vals[2], vals[3], vals[4], src_clean)
                        for ts_i, vals in sorted(t_merged.items())
                    ]
                    conn.executemany(
                        """
                        INSERT INTO ohlcv_bars (symbol, bar_ts_utc, open, high, low, close, volume, source)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(symbol, bar_ts_utc) DO UPDATE SET
                            open = excluded.open,
                            high = excluded.high,
                            low = excluded.low,
                            close = excluded.close,
                            volume = excluded.volume,
                            source = excluded.source
                        """,
                        t_rows,
                    )
                    cnt_r = conn.execute(
                        "SELECT COUNT(*) AS c, MAX(volume) AS max_v FROM ohlcv_bars WHERE symbol = ? AND bar_ts_utc >= ? AND bar_ts_utc < ?",
                        (sym, t_start_utc, t_end_utc_excl),
                    ).fetchone()
                    target_bar_cnt = int(cnt_r["c"] if cnt_r else len(t_rows))
                    target_eff_has_vol = 1 if (has_volume and float((cnt_r["max_v"] if cnt_r else 0.0) or 0.0) > 0.0) else (
                        1 if (has_volume and not new_is_csv) else 0
                    )
                    target_eff_complete = 1 if (
                        bool(target_is_complete)
                        or (not t_clean_del and not new_is_csv and ex_t_complete)
                    ) else 0
                    conn.execute(
                        """
                        INSERT INTO ohlcv_days (
                            symbol, trade_date_et, source, bar_count, has_volume,
                            fetched_at_utc, is_complete, lookback_attempted, bars_zblob
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
                        ON CONFLICT(symbol, trade_date_et) DO UPDATE SET
                            source = excluded.source,
                            bar_count = excluded.bar_count,
                            has_volume = excluded.has_volume,
                            fetched_at_utc = excluded.fetched_at_utc,
                            is_complete = excluded.is_complete,
                            lookback_attempted = MAX(ohlcv_days.lookback_attempted, excluded.lookback_attempted),
                            bars_zblob = NULL
                        """,
                        (
                            sym,
                            trade_date_et,
                            src_clean,
                            target_bar_cnt,
                            target_eff_has_vol,
                            batch_fetched_at,
                            target_eff_complete,
                            lb_flag,
                        ),
                    )
                    target_saved = len(target_valid_by_ts)

                prior_days_saved = 0
                prior_bars_saved = 0
                if prior_sanitized:
                    min_p_date = prior_sanitized[0][0]
                    traded_prior_dates = {
                        str(r[0])
                        for r in conn.execute(
                            """
                            SELECT DISTINCT trade_date_et
                              FROM executions
                             WHERE symbol = ?
                               AND trade_date_et >= ?
                               AND trade_date_et < ?
                            """,
                            (sym, min_p_date, trade_date_et),
                        ).fetchall()
                    }
                    for d_str, d_start, d_end, d_2005, sorted_d in prior_sanitized:
                        ex_d = conn.execute(
                            """
                            SELECT source, bar_count, has_volume, is_complete, lookback_attempted, bars_zblob
                              FROM ohlcv_days
                             WHERE symbol = ? AND trade_date_et = ?
                            """,
                            (sym, d_str),
                        ).fetchone()
                        orph_d = None
                        if ex_d is None:
                            orph_d = conn.execute(
                                "SELECT source FROM ohlcv_bars WHERE symbol = ? AND bar_ts_utc >= ? AND bar_ts_utc < ? LIMIT 1",
                                (sym, d_start, d_end),
                            ).fetchone()
                        ex_d_src = (
                            str(ex_d["source"])
                            if ex_d is not None
                            else (str(orph_d["source"]) if orph_d is not None else "")
                        )
                        ex_d_is_csv = is_csv_ohlcv_source(ex_d_src)
                        ex_d_iv = infer_ohlcv_interval_min(ex_d_src) if ex_d_src else 0
                        ex_d_complete = bool(ex_d is not None and int(ex_d["is_complete"] or 0) == 1)
                        ex_d_cnt = int(ex_d["bar_count"] or 0) if ex_d is not None else 0

                        if ex_d_is_csv:
                            continue
                        if ex_d_src and new_iv > ex_d_iv:
                            continue

                        d_base_complete = bool(now_ts >= d_2005)
                        first_ts = sorted_d[0][0]
                        if (d_end - d_start) == 86400:
                            earliest_min_et = (first_ts - d_start) // 60
                        else:
                            f_et = utc_naive_to_et(
                                dt.datetime.fromtimestamp(first_ts, tz=dt.timezone.utc).replace(tzinfo=None)
                            )
                            earliest_min_et = f_et.hour * 60 + f_et.minute
                        if d_str == oldest_prior_date and earliest_min_et > 570:
                            d_base_complete = False

                        d_age_days = max(0, (today_obj - dt.date.fromisoformat(d_str)).days)
                        if new_iv == 1:
                            d_eff_complete = d_base_complete
                        elif new_iv == 5:
                            d_eff_complete = bool(d_base_complete and d_age_days >= 50)
                        else:
                            d_eff_complete = bool(d_base_complete and d_age_days >= 205)

                        # Never downgrade a complete same-interval cache with incomplete/truncated bars,
                        # and never shrink an existing incomplete same-interval cache with fewer incomplete bars
                        if ex_d is not None and ex_d_iv == new_iv:
                            if ex_d_complete and (not d_eff_complete or len(sorted_d) < int(ex_d_cnt * 0.9)):
                                continue
                            if not d_eff_complete and len(sorted_d) < ex_d_cnt:
                                continue

                        d_max_v = max((t[5] for t in sorted_d), default=0.0)
                        d_eff_has_vol = 1 if (has_volume and d_max_v > 0.0) else (
                            1 if (has_volume and not new_is_csv) else 0
                        )
                        d_bar_cnt = len(sorted_d)
                        is_traded_d = d_str in traded_prior_dates

                        conn.execute(
                            "DELETE FROM ohlcv_bars WHERE symbol = ? AND bar_ts_utc >= ? AND bar_ts_utc < ?",
                            (sym, d_start, d_end),
                        )
                        if is_traded_d:
                            conn.executemany(
                                """
                                INSERT INTO ohlcv_bars (symbol, bar_ts_utc, open, high, low, close, volume, source)
                                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                                """,
                                [
                                    (sym, t[0], t[1], t[2], t[3], t[4], t[5], src_clean)
                                    for t in sorted_d
                                ],
                            )
                            conn.execute(
                                """
                                INSERT INTO ohlcv_days (
                                    symbol, trade_date_et, source, bar_count, has_volume,
                                    fetched_at_utc, is_complete, lookback_attempted, bars_zblob
                                )
                                VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL)
                                ON CONFLICT(symbol, trade_date_et) DO UPDATE SET
                                    source = excluded.source,
                                    bar_count = excluded.bar_count,
                                    has_volume = excluded.has_volume,
                                    fetched_at_utc = excluded.fetched_at_utc,
                                    is_complete = excluded.is_complete,
                                    lookback_attempted = MAX(ohlcv_days.lookback_attempted, excluded.lookback_attempted),
                                    bars_zblob = NULL
                                """,
                                (sym, d_str, src_clean, d_bar_cnt, d_eff_has_vol, batch_fetched_at, int(d_eff_complete)),
                            )
                        else:
                            zblob = encode_ohlcv_day_zblob(sorted_d)
                            conn.execute(
                                """
                                INSERT INTO ohlcv_days (
                                    symbol, trade_date_et, source, bar_count, has_volume,
                                    fetched_at_utc, is_complete, lookback_attempted, bars_zblob
                                )
                                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                                ON CONFLICT(symbol, trade_date_et) DO UPDATE SET
                                    source = excluded.source,
                                    bar_count = excluded.bar_count,
                                    has_volume = excluded.has_volume,
                                    fetched_at_utc = excluded.fetched_at_utc,
                                    is_complete = excluded.is_complete,
                                    lookback_attempted = MAX(ohlcv_days.lookback_attempted, excluded.lookback_attempted),
                                    bars_zblob = excluded.bars_zblob
                                """,
                                (sym, d_str, src_clean, d_bar_cnt, d_eff_has_vol, batch_fetched_at, int(d_eff_complete), zblob),
                            )
                        prior_days_saved += 1
                        prior_bars_saved += d_bar_cnt

                # Stamp target row `lookback_attempted = 1` (and optional `fetched_at_utc = batch_fetched_at`)
                # ONLY if `(sym, trade_date_et)` already exists in `ohlcv_days` (zero tombstones).
                if mark_lookback_attempted and not (update_target and target_saved > 0):
                    if restamp_target_fetched_at:
                        conn.execute(
                            """
                            UPDATE ohlcv_days
                               SET lookback_attempted = 1,
                                   fetched_at_utc = ?
                             WHERE symbol = ? AND trade_date_et = ?
                            """,
                            (batch_fetched_at, sym, trade_date_et),
                        )
                    else:
                        conn.execute(
                            """
                            UPDATE ohlcv_days
                               SET lookback_attempted = 1
                             WHERE symbol = ? AND trade_date_et = ?
                            """,
                            (sym, trade_date_et),
                        )

                conn.execute("COMMIT;")
                return {
                    "saved": target_saved,
                    "bar_count": target_bar_cnt,
                    "has_volume": bool(target_eff_has_vol),
                    "is_complete": bool(target_eff_complete),
                    "prior_days_saved": prior_days_saved,
                    "prior_bars_saved": prior_bars_saved,
                    "batch_fetched_at": batch_fetched_at,
                    "bar_interval_min": new_iv,
                    "skipped_csv_protected": False,
                    "skipped_finer_resolution": False,
                    "skipped_misaligned": False,
                }
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()
        finally:
            self._write_lock.release()

    def mark_ohlcv_lookback_attempted(
        self,
        symbol: str,
        trade_date_et: str,
        *,
        lock_timeout_sec: float = 1.0,
    ) -> bool:
        """Stamps `lookback_attempted = 1` on an existing `(symbol, trade_date_et)` row in
        `ohlcv_days` (preserving zero tombstones when no row exists)."""
        sym = normalize_chart_symbol(symbol)
        acquired = self._write_lock.acquire(timeout=max(0.1, float(lock_timeout_sec)))
        if not acquired:
            return False
        try:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                cur = conn.execute(
                    """
                    UPDATE ohlcv_days
                       SET lookback_attempted = 1
                     WHERE symbol = ? AND trade_date_et = ? AND lookback_attempted = 0
                    """,
                    (sym, trade_date_et),
                )
                changed = cur.rowcount > 0
                conn.execute("COMMIT;")
                return changed
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                return False
            finally:
                conn.close()
        finally:
            self._write_lock.release()

    def finalize_ohlcv_day_complete(
        self,
        symbol: str,
        trade_date_et: str,
        *,
        lock_timeout_sec: float = 1.0,
    ) -> bool:
        """Marks an existing partial `ohlcv_days` row complete (`is_complete = 1`) once its finer
        tier has aged past broker retention and the cached bars already cover every traded fill."""
        sym = normalize_chart_symbol(symbol)
        acquired = self._write_lock.acquire(timeout=max(0.1, float(lock_timeout_sec)))
        if not acquired:
            return False
        try:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                cur = conn.execute(
                    "UPDATE ohlcv_days SET is_complete = 1 WHERE symbol = ? AND trade_date_et = ? AND is_complete = 0",
                    (sym, trade_date_et),
                )
                changed = cur.rowcount > 0
                conn.execute("COMMIT;")
                return changed
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                return False
            finally:
                conn.close()
        finally:
            self._write_lock.release()

    def get_ohlcv_day_bars(self, symbol: str, trade_date_et: str) -> Dict[str, Any]:
        """Reads cached intraday OHLCV bars (`1m`, `5m`, or `15m`) for `(symbol, trade_date_et)`
        preferring `ohlcv_bars` rows (`WITHOUT ROWID` PK scan) and falling back to compressed
        `ohlcv_days.bars_zblob` (`PNLBAR01`), computing canonical US Eastern `min_et` and `t_et`."""
        sym = normalize_chart_symbol(symbol)
        start_utc, end_utc_excl, _ = et_date_utc_bounds(trade_date_et)
        is_std_day = (end_utc_excl - start_utc) == 86400

        conn = self._connect()
        try:
            bar_rows = conn.execute(
                """
                SELECT bar_ts_utc, open, high, low, close, volume, source
                  FROM ohlcv_bars
                 WHERE symbol = ?
                   AND bar_ts_utc >= ?
                   AND bar_ts_utc < ?
                 ORDER BY bar_ts_utc ASC
                """,
                (sym, start_utc, end_utc_excl),
            ).fetchall()
            day_row = conn.execute(
                """
                SELECT source, bar_count, has_volume, fetched_at_utc, is_complete, lookback_attempted, bars_zblob
                  FROM ohlcv_days
                 WHERE symbol = ? AND trade_date_et = ?
                """,
                (sym, trade_date_et),
            ).fetchone()
        finally:
            conn.close()

        raw_tuples: List[Tuple[int, float, float, float, float, float]] = []
        first_src = ""
        if bar_rows:
            for r in bar_rows:
                if not first_src:
                    first_src = str(r["source"] or "")
                raw_tuples.append(
                    (
                        int(r["bar_ts_utc"]),
                        float(r["open"]),
                        float(r["high"]),
                        float(r["low"]),
                        float(r["close"]),
                        float(r["volume"] or 0.0),
                    )
                )
        elif day_row is not None and day_row["bars_zblob"] is not None:
            decoded = decode_ohlcv_day_zblob(
                day_row["bars_zblob"],
                start_utc=start_utc,
                end_utc_excl=end_utc_excl,
                expected_count=int(day_row["bar_count"] or 0),
            )
            if decoded is not None:
                raw_tuples = decoded

        bars_out: List[Dict[str, Any]] = []
        any_pos_vol = False
        for ts_i, o_f, h_f, l_f, c_f, vol_f in raw_tuples:
            if is_std_day:
                min_et = (ts_i - start_utc) // 60
                hh, mm = divmod(min_et, 60)
            else:
                et_dt = utc_naive_to_et(dt.datetime.fromtimestamp(ts_i, tz=dt.timezone.utc).replace(tzinfo=None))
                hh, mm = et_dt.hour, et_dt.minute
                min_et = hh * 60 + mm
            if vol_f > 0.0:
                any_pos_vol = True
            bars_out.append(
                {
                    "ts": ts_i,
                    "t_et": f"{hh:02d}:{mm:02d}",
                    "min_et": min_et,
                    "o": o_f,
                    "h": h_f,
                    "l": l_f,
                    "c": c_f,
                    "v": vol_f,
                }
            )

        day_meta: Optional[Dict[str, Any]] = None
        iv_min = 1
        if day_row is not None and bars_out:
            src_s = str(day_row["source"])
            iv_min = infer_ohlcv_interval_min(src_s, bars_out)
            day_meta = {
                "source": src_s,
                "bar_interval_min": iv_min,
                "bar_count": len(bars_out),
                "has_volume": bool(int(day_row["has_volume"] or 0) and any_pos_vol) if is_csv_ohlcv_source(src_s) else bool(int(day_row["has_volume"] or 0)),
                "fetched_at_utc": str(day_row["fetched_at_utc"]),
                "is_complete": bool(int(day_row["is_complete"] or 0)),
                "lookback_attempted": bool(int(day_row["lookback_attempted"] or 0)),
            }
        elif bars_out:
            src_s = first_src or "cached"
            iv_min = infer_ohlcv_interval_min(src_s, bars_out)
            day_meta = {
                "source": src_s,
                "bar_interval_min": iv_min,
                "bar_count": len(bars_out),
                "has_volume": any_pos_vol,
                "fetched_at_utc": "",
                "is_complete": False,
                "lookback_attempted": False,
            }

        return {
            "symbol": sym,
            "date": trade_date_et,
            "bar_interval_min": iv_min,
            "bars": bars_out,
            "day_meta": day_meta,
        }

    def get_ohlcv_prior_sessions_raw(
        self,
        symbol: str,
        start_date_et: str,
        end_date_et_excl: str,
    ) -> Dict[str, Dict[str, Any]]:
        """Reads all cached OHLCV sessions for `symbol` in `[start_date_et, end_date_et_excl)`
        via one `ohlcv_days` range query plus one `ohlcv_bars` PK range scan, seamlessly combining
        traded `ohlcv_bars` rows and untraded `ohlcv_days.bars_zblob` blobs."""
        sym = normalize_chart_symbol(symbol)
        d_cur = dt.date.fromisoformat(start_date_et)
        d_end_excl = dt.date.fromisoformat(end_date_et_excl)
        if d_cur >= d_end_excl:
            return {}

        date_bounds: List[Tuple[str, int, int]] = []
        while d_cur < d_end_excl:
            ds = d_cur.isoformat()
            s_u, e_u, _ = et_date_utc_bounds(ds)
            date_bounds.append((ds, s_u, e_u))
            d_cur += dt.timedelta(days=1)

        win_start_utc = date_bounds[0][1]
        win_end_utc_excl = date_bounds[-1][2]

        conn = self._connect()
        try:
            day_rows = conn.execute(
                """
                SELECT trade_date_et, source, bar_count, has_volume, fetched_at_utc,
                       is_complete, lookback_attempted, bars_zblob
                  FROM ohlcv_days
                 WHERE symbol = ?
                   AND trade_date_et >= ?
                   AND trade_date_et < ?
                 ORDER BY trade_date_et ASC
                """,
                (sym, start_date_et, end_date_et_excl),
            ).fetchall()
            bar_rows = conn.execute(
                """
                SELECT bar_ts_utc, open, high, low, close, volume, source
                  FROM ohlcv_bars
                 WHERE symbol = ?
                   AND bar_ts_utc >= ?
                   AND bar_ts_utc < ?
                 ORDER BY bar_ts_utc ASC
                """,
                (sym, win_start_utc, win_end_utc_excl),
            ).fetchall()
        finally:
            conn.close()

        day_meta_by_date: Dict[str, sqlite3.Row] = {str(r["trade_date_et"]): r for r in day_rows}
        bars_by_date: Dict[str, List[Tuple[int, float, float, float, float, float]]] = {}
        first_src_by_date: Dict[str, str] = {}

        b_idx = 0
        n_bounds = len(date_bounds)
        for r in bar_rows:
            ts_i = int(r["bar_ts_utc"])
            while b_idx < n_bounds and ts_i >= date_bounds[b_idx][2]:
                b_idx += 1
            if b_idx >= n_bounds:
                break
            ds, s_u, e_u = date_bounds[b_idx]
            if ts_i < s_u:
                continue
            lst = bars_by_date.setdefault(ds, [])
            if ds not in first_src_by_date:
                first_src_by_date[ds] = str(r["source"] or "")
            lst.append(
                (
                    ts_i,
                    float(r["open"]),
                    float(r["high"]),
                    float(r["low"]),
                    float(r["close"]),
                    float(r["volume"] or 0.0),
                )
            )

        out: Dict[str, Dict[str, Any]] = {}
        for ds, s_u, e_u in date_bounds:
            day_row = day_meta_by_date.get(ds)
            tuples = bars_by_date.get(ds)
            if not tuples and day_row is not None and day_row["bars_zblob"] is not None:
                decoded = decode_ohlcv_day_zblob(
                    day_row["bars_zblob"],
                    start_utc=s_u,
                    end_utc_excl=e_u,
                    expected_count=int(day_row["bar_count"] or 0),
                )
                if decoded:
                    tuples = decoded
            if not tuples:
                continue

            src_s = str(day_row["source"]) if day_row is not None else (first_src_by_date.get(ds) or "cached")
            iv_min = infer_ohlcv_interval_min(src_s)
            if iv_min == 1 and not src_s.endswith("_1m") and "_api" not in src_s and not is_csv_ohlcv_source(src_s):
                iv_min = infer_ohlcv_interval_min(src_s, [{"ts": t[0]} for t in tuples[:12]])
            any_pos_vol = any(t[5] > 0.0 for t in tuples)
            if day_row is not None:
                has_vol = (
                    bool(int(day_row["has_volume"] or 0) and any_pos_vol)
                    if is_csv_ohlcv_source(src_s)
                    else bool(int(day_row["has_volume"] or 0))
                )
                fetched_at = str(day_row["fetched_at_utc"] or "")
                is_comp = bool(int(day_row["is_complete"] or 0))
            else:
                has_vol = any_pos_vol
                fetched_at = ""
                is_comp = False

            out[ds] = {
                "date": ds,
                "source": src_s,
                "bar_interval_min": iv_min,
                "has_volume": has_vol,
                "fetched_at_utc": fetched_at,
                "is_complete": is_comp,
                "start_utc": s_u,
                "end_utc_excl": e_u,
                "bars": tuples,
            }
        return out

    # --------------------------------------------------------------------------
    # --------------------------------------------------------------------------
    # Execution Scan, Intraday Behavioral Classifier & Detailed Statistics
    # --------------------------------------------------------------------------

    @staticmethod
    def _subset_win_rate(wins: int, losses: int, total: int) -> Optional[float]:
        denom = wins + losses
        if denom > 0:
            return round(100.0 * wins / denom, 1)
        return 0.0 if total > 0 else None

    @staticmethod
    def _scan_closed_trade_executions(
        conn: sqlite3.Connection,
        t_where: str,
        t_params: Sequence[Any],
    ) -> Dict[str, Dict[str, Any]]:
        """Single linear pass over `trade_executions` for filtered CLOSED non-excluded trades.
        Computes per-trade `(min_fill, max_fill, peak_qty, cluster_count)` collapsing same-second
        partial fills with the same `(leg_role, exec_time_et)` into a single order cluster."""
        exec_rows = conn.execute(
            f"""
            SELECT te.trade_id, te.leg_role, te.matched_qty, te.price, te.exec_time_et
              FROM trade_executions te
             WHERE te.trade_id IN (
                   SELECT trade_id FROM trades
                    WHERE status = 'CLOSED' AND is_excluded = 0 {t_where}
             )
             ORDER BY te.trade_id ASC, te.exec_time_et ASC, te.leg_role ASC, te.exec_id ASC
            """,
            list(t_params),
        ).fetchall()

        out: Dict[str, Dict[str, Any]] = {}
        cur_tid: Optional[str] = None
        min_f: Optional[Decimal] = None
        max_f: Optional[Decimal] = None
        open_q = DEC_ZERO
        peak_q = DEC_ZERO
        clusters = 0
        last_ck: Optional[Tuple[str, str]] = None

        def _flush() -> None:
            if cur_tid is not None:
                out[cur_tid] = {
                    "min_fill": min_f,
                    "max_fill": max_f,
                    "peak_qty": peak_q,
                    "cluster_count": clusters,
                }

        for r in exec_rows:
            tid = str(r["trade_id"])
            if tid != cur_tid:
                _flush()
                cur_tid = tid
                min_f = None
                max_f = None
                open_q = DEC_ZERO
                peak_q = DEC_ZERO
                clusters = 0
                last_ck = None

            p_d = to_decimal(r["price"], None)
            if p_d is not None:
                if min_f is None or p_d < min_f:
                    min_f = p_d
                if max_f is None or p_d > max_f:
                    max_f = p_d

            q_d = to_decimal(r["matched_qty"], DEC_ZERO) or DEC_ZERO
            role = str(r["leg_role"] or "").strip().upper()
            if role == "ENTRY":
                open_q += q_d
                if open_q > peak_q:
                    peak_q = open_q
            else:
                open_q = max(DEC_ZERO, open_q - q_d)

            ck = (role, str(r["exec_time_et"] or ""))
            if ck != last_ck:
                clusters += 1
                last_ck = ck

        _flush()
        return out

    @classmethod
    def _analyze_intraday_behavioral_leaks(
        cls,
        records: Sequence[Dict[str, Any]],
        scratch_tol: float,
    ) -> Dict[str, Any]:
        """Pure deterministic behavioral leak classifier shared by `get_detailed_stats`,
        `get_stats_drilldown`, and `get_calendar_month`.

        - Groups close events by `(close_date_et, account, close_epoch_sec)` so simultaneous
          multi-leg option closes on the same account net together without netting unrelated
          same-second closes across different accounts in `All Accounts` view.
        - Applies strict causality at `close_ep == entry_ep` (excludes self and same-second or
          later intraday entries).
        - Computes per-record `rapid_reentry` (<2m after prior same-account loss), `tilt_streak`
          (entered after >=3 consecutive intraday loss events), and `attempt_num` (ticker churn
          by `(entry_date_et, underlying_key)`), plus per-day `max_day_loss_streak`,
          `rapid_reentry_count`, and `max_losing_tries_one_ticker` for Calendar alerts."""
        n = len(records)
        per_record: List[Dict[str, Any]] = [
            {
                "rapid_reentry": False,
                "gap_seconds": None,
                "is_zero_sec_flip": False,
                "tilt_streak": False,
                "prior_loss_streak": 0,
                "attempt_num": 1,
                "is_ticker_churn": False,
            }
            for _ in range(n)
        ]
        per_day: Dict[str, Dict[str, Any]] = {}

        # 1. Build per-day & per-(day, account) spread-safe close events
        # day -> {(close_ep, acct) -> [items]}
        raw_day_events: Dict[str, Dict[Tuple[int, str], List[Dict[str, Any]]]] = collections.defaultdict(
            lambda: collections.defaultdict(list)
        )
        parsed_meta: List[Dict[str, Any]] = []
        churn_groups: Dict[Tuple[str, str], List[Tuple[str, str, str, int]]] = collections.defaultdict(list)
        losing_tries_day_und: Dict[str, Dict[str, int]] = collections.defaultdict(lambda: collections.defaultdict(int))

        for idx, rec in enumerate(records):
            d_close = str(rec.get("close_date_et") or "").strip()
            d_entry = str(rec.get("entry_date_et") or d_close).strip()
            acct = str(rec.get("account") or "").strip().upper()
            tid = str(rec.get("trade_id") or "")
            sym = str(rec.get("symbol") or "").strip()
            und_key = (str(rec.get("underlying") or "").strip() or sym).upper()
            ent_utc = str(rec.get("entry_time_utc") or "").strip()
            cls_utc = str(rec.get("close_time_utc") or "").strip()
            ent_ep = cls._parse_utc_iso_epoch(ent_utc)
            cls_ep = cls._parse_utc_iso_epoch(cls_utc)
            pnl_d: Decimal = rec["active_pnl_d"]
            carried_in = bool(d_entry and d_close and d_entry != d_close)

            parsed_meta.append(
                {
                    "trade_id": tid,
                    "account": acct,
                    "d_close": d_close,
                    "d_entry": d_entry,
                    "ent_ep": ent_ep,
                    "cls_ep": cls_ep,
                    "intraday": bool(d_entry and d_close and d_entry == d_close),
                }
            )

            if d_close and cls_ep is not None:
                raw_day_events[d_close][(cls_ep, acct)].append(
                    {
                        "trade_id": tid,
                        "entry_ep": ent_ep,
                        "carried_in": carried_in,
                        "pnl_d": pnl_d,
                    }
                )

            churn_groups[(d_entry, und_key)].append((ent_utc, cls_utc, tid, idx))

            if d_close and round(float(pnl_d), 2) < -scratch_tol:
                losing_tries_day_und[d_close][und_key] += 1

        # 2. Assign Ticker Churn attempt numbers per `(entry_date_et, underlying_key)`
        for _grp_key, items_g in churn_groups.items():
            items_g.sort(key=lambda t: (t[0], t[1], t[2]))
            for attempt_i, (_eu, _cu, _tid, rec_idx) in enumerate(items_g, start=1):
                per_record[rec_idx]["attempt_num"] = attempt_i
                per_record[rec_idx]["is_ticker_churn"] = attempt_i >= 4

        # 3. Sort close events per day and per (day, account); compute full-day max_day_loss_streak
        day_events_sorted: Dict[str, List[Tuple[int, str, List[Dict[str, Any]]]]] = {}
        day_acct_events_sorted: Dict[Tuple[str, str], List[Tuple[int, List[Dict[str, Any]]]]] = collections.defaultdict(
            list
        )

        all_days = set(raw_day_events.keys()) | set(losing_tries_day_und.keys())
        for d_k in all_days:
            ev_map = raw_day_events.get(d_k) or {}
            ev_list = [(ts, ac, ev_map[(ts, ac)]) for (ts, ac) in sorted(ev_map.keys())]
            day_events_sorted[d_k] = ev_list
            cur_ls = 0
            max_ls = 0
            for ts, ac, items in ev_list:
                day_acct_events_sorted[(d_k, ac)].append((ts, items))
                tot_ev_d = sum((it["pnl_d"] for it in items), DEC_ZERO)
                tot_ev_f = round(float(tot_ev_d), 2)
                if tot_ev_f < -scratch_tol:
                    cur_ls += 1
                    if cur_ls > max_ls:
                        max_ls = cur_ls
                else:
                    cur_ls = 0

            lt_map = losing_tries_day_und.get(d_k) or {}
            max_lt = 0
            max_lt_tk = ""
            if lt_map:
                best_lt_tk, best_lt_cnt = min(lt_map.items(), key=lambda kv: (-kv[1], kv[0]))
                max_lt = int(best_lt_cnt)
                max_lt_tk = str(best_lt_tk)

            per_day[d_k] = {
                "max_day_loss_streak": max_ls,
                "rapid_reentry_count": 0,
                "max_losing_tries_one_ticker": max_lt,
                "max_losing_ticker": max_lt_tk,
            }

        def _eligible_event_pnl(
            c_ts: int,
            items: Sequence[Dict[str, Any]],
            cand_tid: str,
            cand_ent_ep: int,
        ) -> Optional[Decimal]:
            elig = [
                it
                for it in items
                if it["trade_id"] != cand_tid
                and (
                    c_ts < cand_ent_ep
                    or it["carried_in"]
                    or (it["entry_ep"] is not None and it["entry_ep"] < cand_ent_ep)
                )
            ]
            if not elig:
                return None
            return sum((it["pnl_d"] for it in elig), DEC_ZERO)

        # 4. Evaluate per-record Rapid Re-Entry (<2m) and Intraday Loss Streak (3L+)
        for idx, meta in enumerate(parsed_meta):
            if not meta["intraday"] or meta["ent_ep"] is None:
                continue
            d_k = meta["d_close"]
            cand_tid = meta["trade_id"]
            cand_ent_ep = int(meta["ent_ep"])
            cand_acct = meta["account"]

            # 4a. Rapid Re-Entry (<2m): latest eligible close event on same `(d, account)`
            acct_evs = day_acct_events_sorted.get((d_k, cand_acct)) or []
            for c_ts, items in reversed(acct_evs):
                if c_ts > cand_ent_ep:
                    continue
                ev_pnl = _eligible_event_pnl(c_ts, items, cand_tid, cand_ent_ep)
                if ev_pnl is None:
                    continue
                gap_s = cand_ent_ep - c_ts
                if round(float(ev_pnl), 2) < -scratch_tol and 0 <= gap_s < 120:
                    per_record[idx]["rapid_reentry"] = True
                    per_record[idx]["gap_seconds"] = gap_s
                    per_record[idx]["is_zero_sec_flip"] = gap_s == 0
                    if d_k in per_day:
                        per_day[d_k]["rapid_reentry_count"] += 1
                break

            # 4b. Intraday Loss Streak (3L+): walk day `d`'s eligible `(d, account, close_epoch_sec)` events
            day_evs = day_events_sorted.get(d_k) or []
            loss_streak = 0
            for c_ts, _ac, items in day_evs:
                if c_ts > cand_ent_ep:
                    break
                ev_pnl = _eligible_event_pnl(c_ts, items, cand_tid, cand_ent_ep)
                if ev_pnl is None:
                    continue
                ev_f = round(float(ev_pnl), 2)
                if ev_f < -scratch_tol:
                    loss_streak += 1
                else:
                    loss_streak = 0
            if loss_streak >= 3:
                per_record[idx]["tilt_streak"] = True
                per_record[idx]["prior_loss_streak"] = loss_streak

        return {"per_record": per_record, "per_day": per_day}

    def get_detailed_stats(
        self,
        symbol: Optional[str] = None,
        year: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        pnl_mode: str = "net",
        scratch_threshold: float = 0.0,
        account: Optional[str] = None,
        min_price: Any = None,
        max_price: Any = None,
        max_price_lt: Any = None,
    ) -> Dict[str, Any]:
        pnl_col = "gross_pnl" if str(pnl_mode).lower() == "gross" else "net_pnl"
        scratch_tol = abs(float(scratch_threshold or 0.0))

        t_where, t_params = self._build_date_and_symbol_where(
            "trade_date_et",
            symbol=symbol,
            year=year,
            date_from=date_from,
            date_to=date_to,
            account=account,
            min_price=min_price,
            max_price=max_price,
            max_price_lt=max_price_lt,
            price_target="trades",
        )
        l_where, l_params = self._build_date_and_symbol_where(
            "close_date_et",
            symbol=symbol,
            year=year,
            date_from=date_from,
            date_to=date_to,
            account=account,
            min_price=min_price,
            max_price=max_price,
            max_price_lt=max_price_lt,
            price_target="lot_matches",
        )

        conn = self._connect()
        try:
            # Single read-only WAL snapshot across trades, indexed trade_executions scan, and lot_matches
            conn.execute("BEGIN DEFERRED;")
            closed_trades = conn.execute(
                f"""
                SELECT trade_id, account, symbol, underlying, asset_type, multiplier, side,
                       entry_time_utc, exit_time_utc, entry_time_et, exit_time_et,
                       entry_date_et, trade_date_et, hold_seconds, total_shares,
                       avg_entry, avg_exit, gross_pnl, commissions, fees, net_pnl,
                       fees_status, mae, mfe, entry_bucket_et
                  FROM trades
                 WHERE status = 'CLOSED'
                   AND is_excluded = 0
                   {t_where}
                 ORDER BY exit_time_utc ASC, trade_id ASC
                """,
                t_params,
            ).fetchall()

            exec_scan_map = self._scan_closed_trade_executions(conn, t_where, t_params)

            daily_lot_rows = conn.execute(
                f"""
                SELECT close_date_et AS d,
                       SUM({pnl_col}) AS day_pnl,
                       SUM(matched_qty * 2.0) AS day_vol
                  FROM lot_matches
                 WHERE is_excluded = 0
                   {l_where}
                 GROUP BY close_date_et
                 ORDER BY close_date_et ASC
                """,
                l_params,
            ).fetchall()
            conn.execute("COMMIT;")
        finally:
            try:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
            except Exception:
                pass
            conn.close()

        n_trades = len(closed_trades)
        pnls: List[float] = []
        pnl_decimals: List[Decimal] = []
        wins_list: List[float] = []
        losses_list: List[float] = []
        win_decimals: List[Decimal] = []
        loss_decimals: List[Decimal] = []
        hold_wins: List[int] = []
        hold_losses: List[int] = []
        hold_scratches: List[int] = []
        maes: List[float] = []
        mfes: List[float] = []

        total_gross_d = DEC_ZERO
        total_net_d = DEC_ZERO
        total_comm_d = DEC_ZERO
        total_fees_d = DEC_ZERO
        total_shares_d = DEC_ZERO
        total_win_pnl_d = DEC_ZERO
        total_loss_pnl_d = DEC_ZERO
        total_scratch_pnl_d = DEC_ZERO
        provisional_trades = 0
        unavailable_fee_trades = 0
        non_equity_trades = 0

        max_consec_wins = 0
        max_consec_losses = 0
        cur_wins = 0
        cur_losses = 0

        # Cumulative P&L, peak/trough & drawdown accumulators (exact unrounded Decimal; anchored at $0)
        cum_trade_d = DEC_ZERO
        peak_trade_d = DEC_ZERO
        min_trade_cum_d = DEC_ZERO
        max_dd_trade_d = DEC_ZERO
        by_trade_curve_full: List[Dict[str, Any]] = []
        daily_closed_map: Dict[str, Dict[str, Any]] = {}

        # Breakdown accumulators (Decimal for pnl / win_sum / loss_sum to prevent float drift)
        def _new_bucket(label: str) -> Dict[str, Any]:
            return {
                "label": label,
                "trades": 0,
                "wins": 0,
                "losses": 0,
                "scratches": 0,
                "win_sum": DEC_ZERO,
                "loss_sum": DEC_ZERO,
                "pnl": DEC_ZERO,
                "volume": DEC_ZERO,
            }

        def _make_bucket_map(keys: Sequence[str]) -> Dict[str, Dict[str, Any]]:
            return {k: _new_bucket(k) for k in keys}

        bd_tod_custom = _make_bucket_map(SESSION_BUCKETS_ORDERED)
        bd_tod_1h_raw: Dict[str, Dict[str, Any]] = {}
        bd_tod_30m_raw: Dict[str, Dict[str, Any]] = {}
        bd_tod_15m: Dict[str, Dict[str, Any]] = {}
        active_hours_1h: List[int] = []
        active_slots_30m: List[int] = []
        dow_names = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
        bd_dow = _make_bucket_map(dow_names[:5])
        bd_month = _make_bucket_map(MONTH_NAMES_ORDERED)
        bd_ticker: Dict[str, Dict[str, Any]] = {}
        bd_hold = _make_bucket_map(HOLD_BUCKETS_ORDERED)
        bd_price = _make_bucket_map(PRICE_TIERS_ORDERED)
        bd_vol = _make_bucket_map(VOLUME_TIERS_ORDERED)
        bd_fill_span = _make_bucket_map(FILL_SPAN_BUCKETS_ORDERED)
        bd_side = _make_bucket_map(SIDE_BUCKETS_ORDERED)
        bd_asset = _make_bucket_map(ASSET_TYPE_BUCKETS_ORDERED)

        def _acc_bucket(
            bmap: Dict[str, Dict[str, Any]],
            key: str,
            p_dec: Decimal,
            outcome: str,
            vol_dec: Decimal,
        ) -> None:
            if key not in bmap:
                bmap[key] = _new_bucket(key)
            b = bmap[key]
            b["trades"] += 1
            b["pnl"] += p_dec
            b["volume"] += vol_dec
            if outcome == "W":
                b["wins"] += 1
                b["win_sum"] += p_dec
            elif outcome == "L":
                b["losses"] += 1
                b["loss_sum"] += abs(p_dec)
            else:
                b["scratches"] += 1

        # New KPI accumulators
        def _new_sub_acc() -> Dict[str, Any]:
            return {"count": 0, "wins": 0, "losses": 0, "scratches": 0, "pnl": DEC_ZERO}

        def _acc_sub(acc: Dict[str, Any], p_dec: Decimal, outcome: str) -> None:
            acc["count"] += 1
            acc["pnl"] += p_dec
            if outcome == "W":
                acc["wins"] += 1
            elif outcome == "L":
                acc["losses"] += 1
            else:
                acc["scratches"] += 1

        acc_pre = _new_sub_acc()
        acc_rth = _new_sub_acc()
        acc_ah = _new_sub_acc()
        acc_open_hr = _new_sub_acc()
        acc_rest_rth = _new_sub_acc()
        acc_scaled = _new_sub_acc()
        acc_oneshot = _new_sub_acc()

        eq_peaks: List[Decimal] = []
        opt_peaks: List[Decimal] = []
        other_peaks: List[Decimal] = []
        all_notionals: List[Decimal] = []
        notionals_by_asset: Dict[str, List[Decimal]] = collections.defaultdict(list)
        trade_notional_meta: List[Tuple[str, Decimal, Decimal, str]] = []
        first_trade_by_day: Dict[str, Tuple[Tuple[str, str, str], sqlite3.Row, Decimal, str]] = {}
        beh_records: List[Dict[str, Any]] = []
        trade_outcomes: List[Tuple[Decimal, str]] = []

        for idx_tr, tr in enumerate(closed_trades, start=1):
            tid_s = str(tr["trade_id"])
            g_d = Decimal(str(tr["gross_pnl"]))
            n_d = Decimal(str(tr["net_pnl"]))
            c_d = Decimal(str(tr["commissions"]))
            f_d = Decimal(str(tr["fees"]))
            sh_d = Decimal(str(tr["total_shares"]))

            total_gross_d += g_d
            total_net_d += n_d
            total_comm_d += c_d
            total_fees_d += f_d
            total_shares_d += sh_d
            if tr["fees_status"] == "provisional":
                provisional_trades += 1
            elif tr["fees_status"] == "unavailable":
                unavailable_fee_trades += 1

            asset_lbl = _normalize_asset_type_label(tr["asset_type"])
            if asset_lbl != "Equity":
                non_equity_trades += 1

            p_dec = g_d if pnl_col == "gross_pnl" else n_d
            p_val = float(p_dec)
            pnls.append(p_val)
            pnl_decimals.append(p_dec)

            h_sec = int(tr["hold_seconds"] or 0)
            p_cent = round(p_val, 2)
            if abs(p_cent) <= scratch_tol:
                outcome = "S"
                total_scratch_pnl_d += p_dec
                hold_scratches.append(h_sec)
                cur_wins = 0
                cur_losses = 0
            elif p_cent > 0:
                outcome = "W"
                total_win_pnl_d += p_dec
                wins_list.append(p_val)
                win_decimals.append(p_dec)
                hold_wins.append(h_sec)
                cur_wins += 1
                cur_losses = 0
                if cur_wins > max_consec_wins:
                    max_consec_wins = cur_wins
            else:
                outcome = "L"
                total_loss_pnl_d += p_dec
                losses_list.append(p_val)
                loss_decimals.append(p_dec)
                hold_losses.append(h_sec)
                cur_losses += 1
                cur_wins = 0
                if cur_losses > max_consec_losses:
                    max_consec_losses = cur_losses

            trade_outcomes.append((p_dec, outcome))

            if tr["mae"] is not None:
                maes.append(float(tr["mae"]))
            if tr["mfe"] is not None:
                mfes.append(float(tr["mfe"]))

            exit_d_str = tr["trade_date_et"] or tr["entry_date_et"]
            entry_d_str = tr["entry_date_et"] or exit_d_str
            exit_et_str = tr["exit_time_et"] or tr["entry_time_et"] or ""
            exit_t_part = exit_et_str.split(" ")[1] if " " in exit_et_str else exit_et_str

            # Exact trade-by-trade cumulative P&L, peak/trough, and peak-to-trough drawdown
            cum_trade_d += p_dec
            if cum_trade_d > peak_trade_d:
                peak_trade_d = cum_trade_d
            if cum_trade_d < min_trade_cum_d:
                min_trade_cum_d = cum_trade_d
            dd_trade_d = cum_trade_d - peak_trade_d
            if dd_trade_d < max_dd_trade_d:
                max_dd_trade_d = dd_trade_d

            by_trade_curve_full.append(
                {
                    "idx": idx_tr,
                    "date": exit_d_str,
                    "time": exit_t_part,
                    "symbol": str(tr["symbol"] or ""),
                    "pnl": round(float(p_dec), 2) or 0.0,
                    "cum_pnl": round(float(cum_trade_d), 2) or 0.0,
                    "drawdown": round(float(dd_trade_d), 2) or 0.0,
                }
            )

            # Closed-trade daily aggregation (reconciles 100% with total_pnl and by_trade)
            if exit_d_str not in daily_closed_map:
                daily_closed_map[exit_d_str] = {
                    "pnl": DEC_ZERO,
                    "trades": 0,
                    "wins": 0,
                    "losses": 0,
                    "scratches": 0,
                }
            dc = daily_closed_map[exit_d_str]
            dc["pnl"] += p_dec
            dc["trades"] += 1
            if outcome == "W":
                dc["wins"] += 1
            elif outcome == "L":
                dc["losses"] += 1
            else:
                dc["scratches"] += 1

            rt_vol_d = sh_d * Decimal("2")
            entry_et = tr["entry_time_et"]
            ent_hh, ent_mm = _parse_et_hhmm(entry_et)
            active_hours_1h.append(ent_hh)
            active_slots_30m.append(ent_hh * 2 + (1 if ent_mm >= 30 else 0))

            # Pre / RTH / AH & Opening Hour vs. Rest of RTH
            hm = (ent_hh, ent_mm)
            if hm < (9, 30):
                _acc_sub(acc_pre, p_dec, outcome)
            elif hm < (16, 0):
                _acc_sub(acc_rth, p_dec, outcome)
                if hm < (10, 30):
                    _acc_sub(acc_open_hr, p_dec, outcome)
                else:
                    _acc_sub(acc_rest_rth, p_dec, outcome)
            else:
                _acc_sub(acc_ah, p_dec, outcome)

            _acc_bucket(bd_tod_custom, classify_time_bucket_custom(entry_et), p_dec, outcome, rt_vol_d)
            _acc_bucket(bd_tod_1h_raw, classify_time_bucket_1h(entry_et), p_dec, outcome, rt_vol_d)
            _acc_bucket(bd_tod_30m_raw, classify_time_bucket_30m(entry_et), p_dec, outcome, rt_vol_d)
            _acc_bucket(bd_tod_15m, classify_time_bucket_15m(entry_et), p_dec, outcome, rt_vol_d)

            exit_dt = dt.date.fromisoformat(exit_d_str)
            _acc_bucket(bd_dow, dow_names[exit_dt.weekday()], p_dec, outcome, rt_vol_d)
            _acc_bucket(bd_month, MONTH_NAMES_ORDERED[exit_dt.month - 1], p_dec, outcome, rt_vol_d)

            _acc_bucket(bd_ticker, tr["symbol"], p_dec, outcome, rt_vol_d)
            is_multiday_tr = bool(entry_d_str and exit_d_str and entry_d_str != exit_d_str)
            _acc_bucket(bd_hold, classify_hold_bucket(h_sec, is_multiday=is_multiday_tr), p_dec, outcome, rt_vol_d)
            _acc_bucket(bd_price, classify_price_tier(tr["avg_entry"]), p_dec, outcome, rt_vol_d)
            _acc_bucket(bd_vol, classify_volume_tier(rt_vol_d), p_dec, outcome, rt_vol_d)

            # Indexed execution scan metrics: fill span, peak position size, scale in/out clusters
            scan_info = exec_scan_map.get(tid_s)
            if scan_info is not None:
                min_fill_v = scan_info["min_fill"]
                max_fill_v = scan_info["max_fill"]
                peak_qty_d = scan_info["peak_qty"] if scan_info["peak_qty"] > DEC_ZERO else sh_d
                cluster_cnt = int(scan_info["cluster_count"])
            else:
                min_fill_v = None
                max_fill_v = None
                peak_qty_d = sh_d
                cluster_cnt = 2

            if min_fill_v is not None and max_fill_v is not None:
                span_d = max(DEC_ZERO, max_fill_v - min_fill_v)
            elif tr["avg_exit"] is not None:
                span_d = abs(Decimal(str(tr["avg_exit"])) - Decimal(str(tr["avg_entry"])))
            else:
                span_d = DEC_ZERO
            _acc_bucket(bd_fill_span, classify_fill_price_span(span_d), p_dec, outcome, rt_vol_d)

            if asset_lbl == "Equity":
                eq_peaks.append(peak_qty_d)
            elif asset_lbl == "Option":
                opt_peaks.append(peak_qty_d)
            else:
                other_peaks.append(peak_qty_d)

            mult_d = to_decimal(tr["multiplier"], Decimal("1")) or Decimal("1")
            avg_ent_d = to_decimal(tr["avg_entry"], DEC_ZERO) or DEC_ZERO
            entry_notional_d = sh_d * avg_ent_d * mult_d
            all_notionals.append(entry_notional_d)
            notionals_by_asset[asset_lbl].append(entry_notional_d)
            trade_notional_meta.append((asset_lbl, entry_notional_d, p_dec, outcome))

            if cluster_cnt >= 3:
                _acc_sub(acc_scaled, p_dec, outcome)
            else:
                _acc_sub(acc_oneshot, p_dec, outcome)

            side_lbl = str(tr["side"] or "Long")
            _acc_bucket(bd_side, side_lbl, p_dec, outcome, rt_vol_d)
            _acc_bucket(bd_asset, asset_lbl, p_dec, outcome, rt_vol_d)

            # Earliest intraday 1st trade of day (`entry_date_et == trade_date_et == d`)
            if entry_d_str and exit_d_str and entry_d_str == exit_d_str:
                ft_sort_key = (str(tr["entry_time_utc"] or ""), str(tr["exit_time_utc"] or ""), tid_s)
                prev_ft = first_trade_by_day.get(exit_d_str)
                if prev_ft is None or ft_sort_key < prev_ft[0]:
                    first_trade_by_day[exit_d_str] = (ft_sort_key, tr, p_dec, outcome)

            beh_records.append(
                {
                    "trade_id": tid_s,
                    "account": str(tr["account"] or ""),
                    "symbol": str(tr["symbol"] or ""),
                    "underlying": str(tr["underlying"] or tr["symbol"] or ""),
                    "entry_date_et": entry_d_str,
                    "close_date_et": exit_d_str,
                    "entry_time_utc": tr["entry_time_utc"],
                    "close_time_utc": tr["exit_time_utc"],
                    "active_pnl_d": p_dec,
                }
            )

        # Build contiguous RTH-anchored 1-hour and 30-min maps extending to earliest/latest active slot
        min_h_1h = min([9] + active_hours_1h)
        max_h_1h = max([15] + active_hours_1h)
        bd_tod_1h = {
            f"{h:02d}:00": bd_tod_1h_raw.get(f"{h:02d}:00", _new_bucket(f"{h:02d}:00"))
            for h in range(min_h_1h, max_h_1h + 1)
        }

        min_s_30m = min([19] + active_slots_30m)  # 09:30
        max_s_30m = max([31] + active_slots_30m)  # 15:30
        bd_tod_30m = {}
        for slot in range(min_s_30m, max_s_30m + 1):
            lbl_30 = f"{slot // 2:02d}:{'30' if slot % 2 else '00'}"
            bd_tod_30m[lbl_30] = bd_tod_30m_raw.get(lbl_30, _new_bucket(lbl_30))

        # Build daily closed-trade cumulative curve & max daily drawdown (exact Decimal accumulation)
        daily_curve_out: List[Dict[str, Any]] = []
        cum_day_d = DEC_ZERO
        peak_day_d = DEC_ZERO
        max_dd_day_d = DEC_ZERO
        for d_key in sorted(daily_closed_map.keys()):
            dc = daily_closed_map[d_key]
            day_p_d = dc["pnl"]
            cum_day_d += day_p_d
            if cum_day_d > peak_day_d:
                peak_day_d = cum_day_d
            dd_day_d = cum_day_d - peak_day_d
            if dd_day_d < max_dd_day_d:
                max_dd_day_d = dd_day_d
            daily_curve_out.append(
                {
                    "date": d_key,
                    "pnl": round(float(day_p_d), 2) or 0.0,
                    "cum_pnl": round(float(cum_day_d), 2) or 0.0,
                    "drawdown": round(float(dd_day_d), 2) or 0.0,
                    "trades": dc["trades"],
                    "wins": dc["wins"],
                    "losses": dc["losses"],
                    "scratches": dc["scratches"],
                }
            )

        by_trade_downsampled = len(by_trade_curve_full) > 2000
        by_trade_curve_out = (
            _decimate_trade_curve(by_trade_curve_full, max_points=800)
            if by_trade_downsampled
            else by_trade_curve_full
        )

        active_total_d = total_gross_d if pnl_col == "gross_pnl" else total_net_d
        total_pnl = round(float(active_total_d), 2)

        lot_day_pnl_by_date: Dict[str, float] = {
            str(r["d"]): float(r["day_pnl"] or 0.0) for r in daily_lot_rows
        }
        lot_day_pnl_sum_d = sum(
            ((to_decimal(r["day_pnl"], DEC_ZERO) or DEC_ZERO) for r in daily_lot_rows),
            DEC_ZERO,
        )
        lot_basis_diff = round(float(lot_day_pnl_sum_d - active_total_d), 2) or 0.0

        n_days = len(daily_lot_rows)
        avg_daily_pnl = round(float(lot_day_pnl_sum_d) / n_days, 2) if n_days > 0 else 0.0
        avg_daily_vol = round(sum(float(r["day_vol"] or 0.0) for r in daily_lot_rows) / n_days, 2) if n_days > 0 else 0.0
        win_days = sum(1 for r in daily_lot_rows if float(r["day_pnl"] or 0.0) > 0)
        loss_days = sum(1 for r in daily_lot_rows if float(r["day_pnl"] or 0.0) < 0)

        avg_per_share = round(float(active_total_d / total_shares_d), 4) if total_shares_d > DEC_ZERO else 0.0
        avg_trade_pnl = round(float(active_total_d) / n_trades, 2) if n_trades > 0 else 0.0

        n_wins = len(wins_list)
        n_losses = len(losses_list)
        n_scratches = n_trades - n_wins - n_losses

        avg_win = round(float(total_win_pnl_d) / n_wins, 2) if n_wins > 0 else 0.0
        avg_loss = round(float(total_loss_pnl_d) / n_losses, 2) if n_losses > 0 else 0.0
        largest_gain = round(max(wins_list), 2) if wins_list else 0.0
        largest_loss = round(min(losses_list), 2) if losses_list else 0.0

        win_pct = round(100.0 * n_wins / n_trades, 2) if n_trades > 0 else 0.0
        loss_pct = round(100.0 * n_losses / n_trades, 2) if n_trades > 0 else 0.0
        scratch_pct = round(100.0 * n_scratches / n_trades, 2) if n_trades > 0 else 0.0
        wl_total = n_wins + n_losses
        win_pct_ex_scratch = round(100.0 * n_wins / wl_total, 2) if wl_total > 0 else 0.0
        loss_pct_ex_scratch = round(100.0 * n_losses / wl_total, 2) if wl_total > 0 else 0.0

        sum_wins = float(total_win_pnl_d)
        sum_abs_losses = float(abs(total_loss_pnl_d))
        profit_factor: Optional[float] = None
        profit_factor_inf = False
        if sum_abs_losses > 0.0:
            profit_factor = round(sum_wins / sum_abs_losses, 2)
        elif sum_wins > 0.0:
            profit_factor_inf = True

        # Sample Std Dev, SQN, and Probability of Random Chance
        std_dev: Optional[float] = None
        sqn: Optional[float] = None
        prob_random_pct: Optional[float] = None

        if n_trades >= 2:
            mean_p = sum(pnls) / n_trades
            var_s = sum((x - mean_p) ** 2 for x in pnls) / (n_trades - 1)
            s_val = math.sqrt(max(0.0, var_s))
            std_dev = round(s_val, 2)
            if s_val > 1e-12:
                t_val = math.sqrt(n_trades) * (mean_p / s_val)
                sqn = round(t_val, 2)
                p_one_tail = student_t_one_tailed_pvalue(t_val, n_trades - 1)
                prob_random_pct = round(100.0 * p_one_tail, 2)

        # Kelly %, Payoff Ratio, and Breakeven Win Rate over non-scratch trades
        kelly_pct: Optional[float] = None
        payoff_ratio: Optional[float] = None
        breakeven_win_rate_pct: Optional[float] = None
        win_rate_edge_pts: Optional[float] = None
        if n_wins > 0 and n_losses > 0:
            w_prob = n_wins / wl_total
            mean_win_raw = sum_wins / n_wins
            mean_loss_abs_raw = sum_abs_losses / n_losses
            if mean_loss_abs_raw > 0:
                r_ratio = mean_win_raw / mean_loss_abs_raw
                if r_ratio > 0:
                    payoff_ratio = round(r_ratio, 2)
                    kelly_pct = round(100.0 * (w_prob - (1.0 - w_prob) / r_ratio), 2)
                    be_raw = 100.0 / (1.0 + r_ratio)
                    breakeven_win_rate_pct = round(be_raw, 2)
                    win_rate_edge_pts = round((100.0 * w_prob) - be_raw, 2)

        # K-Ratio (OLS slope of cumulative P&L C_i over x = 1..N, fitted intercept, N >= 3)
        k_ratio: Optional[float] = None
        if n_trades >= 3:
            cum_y: List[float] = []
            c_acc = 0.0
            for p_v in pnls:
                c_acc += p_v
                cum_y.append(c_acc)
            x_mean = (n_trades + 1) / 2.0
            y_mean = sum(cum_y) / n_trades
            sxx = sum((i + 1 - x_mean) ** 2 for i in range(n_trades))
            sxy = sum((i + 1 - x_mean) * (cum_y[i] - y_mean) for i in range(n_trades))
            if sxx > 0:
                slope = sxy / sxx
                intercept = y_mean - slope * x_mean
                sse = sum((cum_y[i] - (intercept + slope * (i + 1))) ** 2 for i in range(n_trades))
                mse = sse / (n_trades - 2)
                se_slope = math.sqrt(max(0.0, mse / sxx))
                if se_slope > 1e-12:
                    k_ratio = round(slope / (se_slope * math.sqrt(n_trades)), 3)

        # New KPI #2: Median Win / Loss & Median Payoff Ratio
        med_win_d: Optional[Decimal] = Decimal(str(statistics.median(win_decimals))) if win_decimals else None
        med_loss_d: Optional[Decimal] = Decimal(str(statistics.median(loss_decimals))) if loss_decimals else None
        med_trade_d: Optional[Decimal] = Decimal(str(statistics.median(pnl_decimals))) if pnl_decimals else None
        median_winning_trade = round(float(med_win_d), 2) if med_win_d is not None else None
        median_losing_trade = round(float(med_loss_d), 2) if med_loss_d is not None else None
        median_trade_pnl = round(float(med_trade_d), 2) if med_trade_d is not None else None
        median_payoff_ratio = (
            round(float(med_win_d / abs(med_loss_d)), 2)
            if (med_win_d is not None and med_loss_d is not None and abs(med_loss_d) > DEC_ZERO)
            else None
        )

        # New KPI #3: Ex-Outlier P&L
        if n_trades > 0:
            max_win_d = max(win_decimals) if win_decimals else DEC_ZERO
            min_loss_d = min(loss_decimals) if loss_decimals else DEC_ZERO
            ex_largest_win_pnl = round(float(active_total_d - max_win_d), 2)
            ex_largest_loss_pnl = round(float(active_total_d - min_loss_d), 2)
            largest_win_pct_of_gross_profit = (
                round(100.0 * float(max_win_d / total_win_pnl_d), 1)
                if total_win_pnl_d > DEC_ZERO
                else None
            )
        else:
            ex_largest_win_pnl = 0.0
            ex_largest_loss_pnl = 0.0
            largest_win_pct_of_gross_profit = None

        # New KPI #4: Tail Losses (>2x Median |Loss|, gated at n_losses >= 3)
        tail_loss_ready = n_losses >= 3
        tail_loss_count = 0
        tail_loss_pnl = 0.0
        tail_loss_threshold: Optional[float] = None
        tail_loss_pct_of_gross_loss: Optional[float] = None
        if tail_loss_ready:
            med_abs_loss_d = Decimal(str(statistics.median([abs(d) for d in loss_decimals])))
            thr_d = Decimal("2") * med_abs_loss_d
            tail_sum_d = DEC_ZERO
            for p_dec_i, oc_i in trade_outcomes:
                if oc_i == "L" and abs(p_dec_i) > thr_d:
                    tail_loss_count += 1
                    tail_sum_d += p_dec_i
            tail_loss_pnl = round(float(tail_sum_d), 2) or 0.0
            tail_loss_threshold = round(float(thr_d), 2)
            tail_loss_pct_of_gross_loss = (
                round(100.0 * float(abs(tail_sum_d) / abs(total_loss_pnl_d)), 1)
                if total_loss_pnl_d < DEC_ZERO
                else 0.0
            )

        # New KPIs #5, #6, #7: Rapid Re-Entry (<2m), Tilt Streak (3L+), Ticker Churn (Try 4+)
        beh_res = self._analyze_intraday_behavioral_leaks(beh_records, scratch_tol)
        beh_per_rec = beh_res["per_record"]
        acc_rr = _new_sub_acc()
        rr_zero_sec = 0
        acc_tilt = _new_sub_acc()
        acc_churn = _new_sub_acc()
        acc_tries_1_3 = _new_sub_acc()
        for idx_b, b_info in enumerate(beh_per_rec):
            p_dec_i, oc_i = trade_outcomes[idx_b]
            if b_info["rapid_reentry"]:
                _acc_sub(acc_rr, p_dec_i, oc_i)
                if b_info["is_zero_sec_flip"]:
                    rr_zero_sec += 1
            if b_info["tilt_streak"]:
                _acc_sub(acc_tilt, p_dec_i, oc_i)
            if b_info["is_ticker_churn"]:
                _acc_sub(acc_churn, p_dec_i, oc_i)
            else:
                _acc_sub(acc_tries_1_3, p_dec_i, oc_i)

        # New KPI #8: 1st Trade of Day
        acc_first = _new_sub_acc()
        first_win_green_days = 0
        for d_ft, (_sk, _tr_ft, ft_p_d, ft_oc) in first_trade_by_day.items():
            _acc_sub(acc_first, ft_p_d, ft_oc)
            if ft_oc == "W" and lot_day_pnl_by_date.get(d_ft, 0.0) > 0.0:
                first_win_green_days += 1
        first_trade_green_day_after_win_pct = (
            round(100.0 * first_win_green_days / acc_first["wins"], 1)
            if acc_first["wins"] > 0
            else None
        )
        first_trade_single: Optional[Dict[str, Any]] = None
        if n_days == 1 and acc_first["count"] == 1:
            d_only, (_sk, tr_only, p_only_d, oc_only) = next(iter(first_trade_by_day.items()))
            first_trade_single = {
                "symbol": str(tr_only["symbol"] or ""),
                "time_et": str(tr_only["entry_time_et"] or ""),
                "pnl": round(float(p_only_d), 2),
                "outcome": oc_only,
                "date": d_only,
            }

        # New KPI #9: Long vs. Short (exact parity with bd_side)
        b_long = bd_side.get("Long", _new_bucket("Long"))
        b_short = bd_side.get("Short", _new_bucket("Short"))

        # New KPI #12: Best & Worst Ticker (unrounded Decimal comparison)
        unique_tickers = len(bd_ticker)
        best_ticker_obj: Optional[Dict[str, Any]] = None
        worst_ticker_obj: Optional[Dict[str, Any]] = None
        if unique_tickers >= 1:
            best_b = min(bd_ticker.values(), key=lambda b: (-b["pnl"], -b["trades"], b["label"]))
            best_ticker_obj = {
                "symbol": best_b["label"],
                "pnl": round(float(best_b["pnl"]), 2),
                "trades": best_b["trades"],
                "win_rate": self._subset_win_rate(best_b["wins"], best_b["losses"], best_b["trades"]),
            }
            if unique_tickers >= 2:
                other_tks = [b for b in bd_ticker.values() if b["label"] != best_b["label"]]
                worst_b = min(other_tks, key=lambda b: (b["pnl"], -b["trades"], b["label"]))
                worst_ticker_obj = {
                    "symbol": worst_b["label"],
                    "pnl": round(float(worst_b["pnl"]), 2),
                    "trades": worst_b["trades"],
                    "win_rate": self._subset_win_rate(worst_b["wins"], worst_b["losses"], worst_b["trades"]),
                }

        # New KPI #13: Avg / Max Position Size & Oversized Trades (>1.5x per-asset median notional, >=5 trades)
        avg_peak_equity_shares = (
            round(float(sum(eq_peaks, DEC_ZERO) / len(eq_peaks)), 2) if eq_peaks else None
        )
        max_peak_equity_shares = round(float(max(eq_peaks)), 2) if eq_peaks else None
        avg_peak_option_contracts = (
            round(float(sum(opt_peaks, DEC_ZERO) / len(opt_peaks)), 2) if opt_peaks else None
        )
        max_peak_option_contracts = round(float(max(opt_peaks)), 2) if opt_peaks else None
        avg_peak_other_contracts = (
            round(float(sum(other_peaks, DEC_ZERO) / len(other_peaks)), 2) if other_peaks else None
        )
        max_peak_other_contracts = round(float(max(other_peaks)), 2) if other_peaks else None
        avg_position_notional = (
            round(float(sum(all_notionals, DEC_ZERO) / len(all_notionals)), 2) if all_notionals else None
        )
        med_notional_by_asset: Dict[str, Decimal] = {
            a_lbl: Decimal(str(statistics.median(n_list)))
            for a_lbl, n_list in notionals_by_asset.items()
            if len(n_list) >= 5
        }
        oversized_ready = bool(med_notional_by_asset)
        acc_oversized = _new_sub_acc()
        if oversized_ready:
            for a_lbl, not_d, p_dec_i, oc_i in trade_notional_meta:
                med_n = med_notional_by_asset.get(a_lbl)
                if med_n is not None and med_n > DEC_ZERO and not_d > Decimal("1.5") * med_n:
                    _acc_sub(acc_oversized, p_dec_i, oc_i)

        # New KPI #15: Median Hold & Ratio
        med_hold_win_raw = float(statistics.median(hold_wins)) if hold_wins else None
        med_hold_loss_raw = float(statistics.median(hold_losses)) if hold_losses else None
        median_hold_win_seconds = int(round(med_hold_win_raw)) if med_hold_win_raw is not None else None
        median_hold_loss_seconds = int(round(med_hold_loss_raw)) if med_hold_loss_raw is not None else None
        hold_loss_to_win_ratio = (
            round(med_hold_loss_raw / med_hold_win_raw, 2)
            if (med_hold_win_raw is not None and med_hold_loss_raw is not None and med_hold_win_raw > 0)
            else None
        )

        # New KPI #16: Peak Giveback & Bounce
        cum_peak_d = max(DEC_ZERO, peak_trade_d)
        cum_peak_pnl = round(float(cum_peak_d), 2) or 0.0
        peak_giveback_pnl = round(float(cum_peak_d - cum_trade_d), 2) or 0.0
        min_cum_d = min(DEC_ZERO, min_trade_cum_d)
        cum_trough_pnl = round(float(min_cum_d), 2) or 0.0
        trough_bounce_pnl = (
            (round(float(cum_trade_d - min_cum_d), 2) or 0.0) if min_cum_d < DEC_ZERO else None
        )

        # New KPI #17: Green Days & Recovery / 1-Traded-Day Trade Cadence
        winning_days_pct = round(100.0 * win_days / n_days, 1) if n_days > 0 else None
        recovery_factor = (
            round(float(active_total_d / abs(max_dd_trade_d)), 2) if max_dd_trade_d < DEC_ZERO else None
        )
        recovery_factor_infinite = bool(n_trades > 0 and max_dd_trade_d == DEC_ZERO and active_total_d > DEC_ZERO)
        cadence_span_seconds: Optional[int] = None
        trades_per_active_hour: Optional[float] = None
        if n_days == 1 and n_trades >= 1:
            d_single = str(daily_lot_rows[0]["d"])
            try:
                rth_open_ep = self._parse_utc_iso_epoch(et_str_to_utc_iso(f"{d_single} 09:30:00"))
            except Exception:
                rth_open_ep = None
            same_day_activity: List[int] = []
            for tr in closed_trades:
                en_ep = self._parse_utc_iso_epoch(tr["entry_time_utc"])
                ex_ep = self._parse_utc_iso_epoch(tr["exit_time_utc"])
                if str(tr["entry_date_et"] or "") == d_single and en_ep is not None:
                    same_day_activity.append(en_ep)
                if str(tr["trade_date_et"] or "") == d_single and ex_ep is not None:
                    same_day_activity.append(ex_ep)
            earliest_same_day = min(same_day_activity) if same_day_activity else None
            starts_ep: List[int] = []
            ends_ep: List[int] = []
            for tr in closed_trades:
                en_ep = self._parse_utc_iso_epoch(tr["entry_time_utc"])
                ex_ep = self._parse_utc_iso_epoch(tr["exit_time_utc"])
                if str(tr["entry_date_et"] or "") == d_single and en_ep is not None:
                    starts_ep.append(en_ep)
                else:
                    clamp_cands = [x for x in (rth_open_ep, earliest_same_day, ex_ep) if x is not None]
                    if clamp_cands:
                        starts_ep.append(min(clamp_cands))
                if ex_ep is not None:
                    ends_ep.append(ex_ep)
            if starts_ep and ends_ep:
                cadence_span_seconds = max(0, max(ends_ep) - min(starts_ep))
            else:
                cadence_span_seconds = 0
            if n_trades >= 2 and cadence_span_seconds >= 1800:
                trades_per_active_hour = round(n_trades / (cadence_span_seconds / 3600.0), 1)

        def _finalize_breakdown(
            bmap: Dict[str, Dict[str, Any]],
            sort_by: Optional[str] = None,
            attach_price_bounds: bool = False,
        ) -> List[Dict[str, Any]]:
            out: List[Dict[str, Any]] = []
            for _, b in bmap.items():
                t_c = b["trades"]
                w_c = b["wins"]
                l_c = b["losses"]
                denom = w_c + l_c
                win_sum_f = float(b["win_sum"])
                loss_sum_f = float(b["loss_sum"])
                pnl_f = float(b["pnl"])
                vol_f = float(b["volume"])
                pf_b: Optional[float] = None
                pf_b_inf = False
                if loss_sum_f > 0.0:
                    pf_b = round(win_sum_f / loss_sum_f, 2)
                elif win_sum_f > 0.0:
                    pf_b_inf = True
                item_d: Dict[str, Any] = {
                    "label": b["label"],
                    "trades": t_c,
                    "wins": w_c,
                    "losses": l_c,
                    "scratches": b["scratches"],
                    "win_rate": round(100.0 * w_c / denom, 1) if denom > 0 else 0.0,
                    "profit_factor": pf_b,
                    "profit_factor_infinite": pf_b_inf,
                    "pnl": round(pnl_f, 2),
                    "avg_pnl": round(pnl_f / t_c, 2) if t_c > 0 else 0.0,
                    "volume": round(vol_f, 2),
                }
                if attach_price_bounds:
                    lo_hi = PRICE_TIER_BOUNDS_BY_LABEL.get(b["label"])
                    if lo_hi is not None:
                        item_d["lo"] = lo_hi[0]
                        item_d["hi"] = lo_hi[1]
                out.append(item_d)
            if sort_by == "key_asc":
                out.sort(key=lambda r: r["label"])
            elif sort_by == "dow":
                dow_order = {name: i for i, name in enumerate(dow_names)}
                out.sort(key=lambda r: dow_order.get(r["label"], 99))
            elif sort_by == "pnl_desc":
                out.sort(key=lambda r: (r["pnl"], r["trades"]), reverse=True)
            return out

        return {
            "pnl_mode": "gross" if pnl_col == "gross_pnl" else "net",
            "metrics": {
                "total_pnl": total_pnl,
                "gross_pnl": round(float(total_gross_d), 2),
                "net_pnl": round(float(total_net_d), 2),
                "total_winning_pnl": round(float(total_win_pnl_d), 2),
                "total_losing_pnl": round(float(total_loss_pnl_d), 2),
                "total_scratch_pnl": round(float(total_scratch_pnl_d), 2),
                "avg_daily_pnl": avg_daily_pnl,
                "avg_daily_volume": avg_daily_vol,
                "trading_days": n_days,
                "winning_days": win_days,
                "losing_days": loss_days,
                "avg_per_share_pnl": avg_per_share,
                "avg_trade_pnl": avg_trade_pnl,
                "avg_winning_trade": avg_win,
                "avg_losing_trade": avg_loss,
                "largest_gain": largest_gain,
                "largest_loss": largest_loss,
                "total_trades": n_trades,
                "winning_trades": n_wins,
                "winning_pct": win_pct,
                "winning_pct_ex_scratch": win_pct_ex_scratch,
                "losing_trades": n_losses,
                "losing_pct": loss_pct,
                "losing_pct_ex_scratch": loss_pct_ex_scratch,
                "scratch_trades": n_scratches,
                "scratch_pct": scratch_pct,
                "profit_factor": profit_factor,
                "profit_factor_infinite": profit_factor_inf,
                "payoff_ratio": payoff_ratio,
                "max_drawdown": round(float(max_dd_trade_d), 2) or 0.0,
                "max_drawdown_daily": round(float(max_dd_day_d), 2) or 0.0,
                "avg_hold_win_seconds": int(round(sum(hold_wins) / len(hold_wins))) if hold_wins else None,
                "avg_hold_loss_seconds": int(round(sum(hold_losses) / len(hold_losses))) if hold_losses else None,
                "avg_hold_scratch_seconds": int(round(sum(hold_scratches) / len(hold_scratches))) if hold_scratches else None,
                "max_consecutive_wins": max_consec_wins,
                "max_consecutive_losses": max_consec_losses,
                "trade_pnl_std_dev": std_dev,
                "sqn": sqn,
                "kelly_pct": kelly_pct,
                "k_ratio": k_ratio,
                "prob_random_chance_pct": prob_random_pct,
                "total_commissions": round(float(total_comm_d), 2),
                "total_fees": round(float(total_fees_d), 2),
                "total_commissions_and_fees": round(float(total_comm_d + total_fees_d), 2),
                "provisional_fee_trades": provisional_trades,
                "unavailable_fee_trades": unavailable_fee_trades,
                "non_equity_trades": non_equity_trades,
                "avg_mae": round(sum(maes) / len(maes), 2) if maes else None,
                "avg_mfe": round(sum(mfes) / len(mfes), 2) if mfes else None,
                # 17 new KPI metrics (v2.8.0 42-tile grid)
                "breakeven_win_rate_pct": breakeven_win_rate_pct,
                "win_rate_edge_pts": win_rate_edge_pts,
                "median_winning_trade": median_winning_trade,
                "median_losing_trade": median_losing_trade,
                "median_payoff_ratio": median_payoff_ratio,
                "median_trade_pnl": median_trade_pnl,
                "ex_largest_win_pnl": ex_largest_win_pnl,
                "ex_largest_loss_pnl": ex_largest_loss_pnl,
                "largest_win_pct_of_gross_profit": largest_win_pct_of_gross_profit,
                "tail_loss_ready": tail_loss_ready,
                "tail_loss_count": tail_loss_count,
                "tail_loss_pnl": tail_loss_pnl,
                "tail_loss_threshold": tail_loss_threshold,
                "tail_loss_pct_of_gross_loss": tail_loss_pct_of_gross_loss,
                "rapid_reentry_count": acc_rr["count"],
                "rapid_reentry_pnl": round(float(acc_rr["pnl"]), 2),
                "rapid_reentry_win_rate": self._subset_win_rate(acc_rr["wins"], acc_rr["losses"], acc_rr["count"]),
                "rapid_reentry_zero_sec_count": rr_zero_sec,
                "tilt_streak_count": acc_tilt["count"],
                "tilt_streak_pnl": round(float(acc_tilt["pnl"]), 2),
                "tilt_streak_win_rate": self._subset_win_rate(acc_tilt["wins"], acc_tilt["losses"], acc_tilt["count"]),
                "ticker_churn_count": acc_churn["count"],
                "ticker_churn_pnl": round(float(acc_churn["pnl"]), 2),
                "ticker_churn_win_rate": self._subset_win_rate(acc_churn["wins"], acc_churn["losses"], acc_churn["count"]),
                "ticker_tries_1_3_count": acc_tries_1_3["count"],
                "ticker_tries_1_3_pnl": round(float(acc_tries_1_3["pnl"]), 2),
                "first_trade_days": acc_first["count"],
                "first_trade_pnl": round(float(acc_first["pnl"]), 2),
                "first_trade_win_rate": self._subset_win_rate(acc_first["wins"], acc_first["losses"], acc_first["count"]),
                "first_trade_wins": acc_first["wins"],
                "first_trade_win_green_days": first_win_green_days,
                "first_trade_green_day_after_win_pct": first_trade_green_day_after_win_pct,
                "first_trade_single": first_trade_single,
                "long_trades": b_long["trades"],
                "long_pnl": round(float(b_long["pnl"]), 2),
                "long_win_rate": self._subset_win_rate(b_long["wins"], b_long["losses"], b_long["trades"]),
                "short_trades": b_short["trades"],
                "short_pnl": round(float(b_short["pnl"]), 2),
                "short_win_rate": self._subset_win_rate(b_short["wins"], b_short["losses"], b_short["trades"]),
                "premarket_pnl": round(float(acc_pre["pnl"]), 2),
                "premarket_trades": acc_pre["count"],
                "premarket_win_rate": self._subset_win_rate(acc_pre["wins"], acc_pre["losses"], acc_pre["count"]),
                "rth_pnl": round(float(acc_rth["pnl"]), 2),
                "rth_trades": acc_rth["count"],
                "rth_win_rate": self._subset_win_rate(acc_rth["wins"], acc_rth["losses"], acc_rth["count"]),
                "afterhours_pnl": round(float(acc_ah["pnl"]), 2),
                "afterhours_trades": acc_ah["count"],
                "afterhours_win_rate": self._subset_win_rate(acc_ah["wins"], acc_ah["losses"], acc_ah["count"]),
                "opening_hour_pnl": round(float(acc_open_hr["pnl"]), 2),
                "opening_hour_trades": acc_open_hr["count"],
                "opening_hour_win_rate": self._subset_win_rate(acc_open_hr["wins"], acc_open_hr["losses"], acc_open_hr["count"]),
                "rest_of_rth_pnl": round(float(acc_rest_rth["pnl"]), 2),
                "rest_of_rth_trades": acc_rest_rth["count"],
                "rest_of_rth_win_rate": self._subset_win_rate(acc_rest_rth["wins"], acc_rest_rth["losses"], acc_rest_rth["count"]),
                "unique_tickers": unique_tickers,
                "best_ticker": best_ticker_obj,
                "worst_ticker": worst_ticker_obj,
                "avg_peak_equity_shares": avg_peak_equity_shares,
                "max_peak_equity_shares": max_peak_equity_shares,
                "equity_trades_count": len(eq_peaks),
                "avg_peak_option_contracts": avg_peak_option_contracts,
                "max_peak_option_contracts": max_peak_option_contracts,
                "option_trades_count": len(opt_peaks),
                "avg_peak_other_contracts": avg_peak_other_contracts,
                "max_peak_other_contracts": max_peak_other_contracts,
                "other_trades_count": len(other_peaks),
                "avg_position_notional": avg_position_notional,
                "oversized_ready": oversized_ready,
                "oversized_trades_count": acc_oversized["count"],
                "oversized_trades_pnl": round(float(acc_oversized["pnl"]), 2),
                "oversized_trades_win_rate": self._subset_win_rate(
                    acc_oversized["wins"], acc_oversized["losses"], acc_oversized["count"]
                ),
                "scaled_trades_count": acc_scaled["count"],
                "scaled_trades_pnl": round(float(acc_scaled["pnl"]), 2),
                "scaled_trades_win_rate": self._subset_win_rate(acc_scaled["wins"], acc_scaled["losses"], acc_scaled["count"]),
                "oneshot_trades_count": acc_oneshot["count"],
                "oneshot_trades_pnl": round(float(acc_oneshot["pnl"]), 2),
                "oneshot_trades_win_rate": self._subset_win_rate(acc_oneshot["wins"], acc_oneshot["losses"], acc_oneshot["count"]),
                "median_hold_win_seconds": median_hold_win_seconds,
                "median_hold_loss_seconds": median_hold_loss_seconds,
                "hold_loss_to_win_ratio": hold_loss_to_win_ratio,
                "cum_peak_pnl": cum_peak_pnl,
                "peak_giveback_pnl": peak_giveback_pnl,
                "cum_trough_pnl": cum_trough_pnl,
                "trough_bounce_pnl": trough_bounce_pnl,
                "winning_days_pct": winning_days_pct,
                "recovery_factor": recovery_factor,
                "recovery_factor_infinite": recovery_factor_infinite,
                "cadence_span_seconds": cadence_span_seconds,
                "trades_per_active_hour": trades_per_active_hour,
            },
            "breakdowns": {
                "time_of_day_custom": _finalize_breakdown(bd_tod_custom),
                "time_of_day_1h": _finalize_breakdown(bd_tod_1h),
                "time_of_day_30m": _finalize_breakdown(bd_tod_30m),
                "time_of_day_15m": _finalize_breakdown(bd_tod_15m, sort_by="key_asc"),
                "day_of_week": _finalize_breakdown(bd_dow, sort_by="dow"),
                "month_of_year": _finalize_breakdown(bd_month),
                "ticker": _finalize_breakdown(bd_ticker, sort_by="pnl_desc"),
                "hold_duration": _finalize_breakdown(bd_hold),
                "price_tiers": _finalize_breakdown(bd_price, attach_price_bounds=True),
                "volume_tiers": _finalize_breakdown(bd_vol),
                "fill_price_span": _finalize_breakdown(bd_fill_span),
                "side": _finalize_breakdown(bd_side),
                "asset_type": _finalize_breakdown(bd_asset),
            },
            "equity_curve": {
                "basis": "trade_close",
                "lot_basis_diff": lot_basis_diff,
                "daily": daily_curve_out,
                "by_trade": by_trade_curve_out,
                "by_trade_total": n_trades,
                "by_trade_downsampled": by_trade_downsampled,
            },
        }

    def get_stats_drilldown(
        self,
        subset: str,
        symbol: Optional[str] = None,
        year: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        pnl_mode: str = "net",
        scratch_threshold: float = 0.0,
        account: Optional[str] = None,
        min_price: Any = None,
        max_price: Any = None,
        max_price_lt: Any = None,
        limit: int = 500,
    ) -> Dict[str, Any]:
        """Lazy drill-down endpoint backend for clickable KPI leak / ticker tiles.
        Reuses exact `get_detailed_stats` filtering and `_analyze_intraday_behavioral_leaks`."""
        sub_norm = str(subset or "").strip().lower()
        if sub_norm not in STATS_DRILLDOWN_SUBSETS:
            raise ValueError(f"Invalid drilldown subset: {subset!r}")
        if isinstance(limit, bool) or isinstance(limit, (list, dict, tuple, set)):
            raise ValueError("Invalid integer 'limit'")
        try:
            cap = int(limit if limit not in (None, "") else 500)
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid integer 'limit'") from exc
        cap = max(1, min(500, cap))

        pnl_col = "gross_pnl" if str(pnl_mode).lower() == "gross" else "net_pnl"
        scratch_tol = abs(float(scratch_threshold or 0.0))
        t_where, t_params = self._build_date_and_symbol_where(
            "trade_date_et",
            symbol=symbol,
            year=year,
            date_from=date_from,
            date_to=date_to,
            account=account,
            min_price=min_price,
            max_price=max_price,
            max_price_lt=max_price_lt,
            price_target="trades",
        )

        conn = self._connect()
        try:
            closed_trades = conn.execute(
                f"""
                SELECT trade_id, account, symbol, underlying, asset_type, side,
                       entry_time_utc, exit_time_utc, entry_time_et, exit_time_et,
                       entry_date_et, trade_date_et, hold_seconds, total_shares,
                       avg_entry, avg_exit, gross_pnl, net_pnl
                  FROM trades
                 WHERE status = 'CLOSED'
                   AND is_excluded = 0
                   {t_where}
                 ORDER BY exit_time_utc ASC, trade_id ASC
                """,
                t_params,
            ).fetchall()
        finally:
            conn.close()

        trade_meta: List[Tuple[sqlite3.Row, Decimal, str]] = []
        loss_decimals: List[Decimal] = []
        beh_records: List[Dict[str, Any]] = []
        tk_agg: Dict[str, Dict[str, Any]] = {}

        for tr in closed_trades:
            p_dec = Decimal(str(tr[pnl_col]))
            p_cent = round(float(p_dec), 2)
            if abs(p_cent) <= scratch_tol:
                oc = "S"
            elif p_cent > 0:
                oc = "W"
            else:
                oc = "L"
                loss_decimals.append(p_dec)
            trade_meta.append((tr, p_dec, oc))
            exit_d = str(tr["trade_date_et"] or tr["entry_date_et"] or "")
            entry_d = str(tr["entry_date_et"] or exit_d)
            beh_records.append(
                {
                    "trade_id": str(tr["trade_id"]),
                    "account": str(tr["account"] or ""),
                    "symbol": str(tr["symbol"] or ""),
                    "underlying": str(tr["underlying"] or tr["symbol"] or ""),
                    "entry_date_et": entry_d,
                    "close_date_et": exit_d,
                    "entry_time_utc": tr["entry_time_utc"],
                    "close_time_utc": tr["exit_time_utc"],
                    "active_pnl_d": p_dec,
                }
            )
            sym_s = str(tr["symbol"] or "")
            if sym_s not in tk_agg:
                tk_agg[sym_s] = {"label": sym_s, "pnl": DEC_ZERO, "trades": 0}
            tk_agg[sym_s]["pnl"] += p_dec
            tk_agg[sym_s]["trades"] += 1

        matched_rows: List[Tuple[Tuple[Any, ...], Dict[str, Any], Decimal, str]] = []
        best_sym: Optional[str] = None
        worst_sym: Optional[str] = None
        tail_threshold: Optional[float] = None

        def _make_item(tr: sqlite3.Row, p_dec: Decimal, badge: str) -> Dict[str, Any]:
            exit_d = str(tr["trade_date_et"] or tr["entry_date_et"] or "")
            return {
                "trade_id": str(tr["trade_id"]),
                "date": exit_d,
                "entry_time_et": str(tr["entry_time_et"] or ""),
                "exit_time_et": str(tr["exit_time_et"] or ""),
                "account": str(tr["account"] or ""),
                "symbol": str(tr["symbol"] or ""),
                "underlying": str(tr["underlying"] or tr["symbol"] or ""),
                "side": str(tr["side"] or "Long"),
                "asset_type": _normalize_asset_type_label(tr["asset_type"]),
                "shares": round(float(tr["total_shares"] or 0.0), 4),
                "avg_entry": round(float(tr["avg_entry"] or 0.0), 6),
                "avg_exit": round(float(tr["avg_exit"]), 6) if tr["avg_exit"] is not None else None,
                "hold_seconds": int(tr["hold_seconds"] or 0),
                "pnl": round(float(p_dec), 2),
                "badge": badge,
            }

        if sub_norm == "tail_losses":
            if len(loss_decimals) >= 3:
                med_abs_loss_d = Decimal(str(statistics.median([abs(d) for d in loss_decimals])))
                thr_d = Decimal("2") * med_abs_loss_d
                tail_threshold = round(float(thr_d), 2)
                for tr, p_dec, oc in trade_meta:
                    if oc == "L" and abs(p_dec) > thr_d:
                        mult_txt = (
                            f"{float(abs(p_dec) / med_abs_loss_d):.1f}x med"
                            if med_abs_loss_d > DEC_ZERO
                            else ">2x med"
                        )
                        matched_rows.append(
                            ((p_dec, str(tr["exit_time_utc"] or ""), str(tr["trade_id"])), _make_item(tr, p_dec, mult_txt), p_dec, oc)
                        )
                matched_rows.sort(key=lambda x: x[0])
        elif sub_norm in ("rapid_reentry", "tilt_streak", "ticker_churn"):
            beh_per_rec = self._analyze_intraday_behavioral_leaks(beh_records, scratch_tol)["per_record"]
            for idx_m, (tr, p_dec, oc) in enumerate(trade_meta):
                bi = beh_per_rec[idx_m]
                if sub_norm == "rapid_reentry" and bi["rapid_reentry"]:
                    badge = "0s flip" if bi["is_zero_sec_flip"] else f"{int(bi['gap_seconds'])}s after loss"
                    matched_rows.append(
                        ((str(tr["exit_time_utc"] or ""), str(tr["trade_id"])), _make_item(tr, p_dec, badge), p_dec, oc)
                    )
                elif sub_norm == "tilt_streak" and bi["tilt_streak"]:
                    badge = f"After {int(bi['prior_loss_streak'])}L"
                    matched_rows.append(
                        ((str(tr["exit_time_utc"] or ""), str(tr["trade_id"])), _make_item(tr, p_dec, badge), p_dec, oc)
                    )
                elif sub_norm == "ticker_churn" and bi["is_ticker_churn"]:
                    badge = f"Try #{int(bi['attempt_num'])}"
                    matched_rows.append(
                        ((str(tr["exit_time_utc"] or ""), str(tr["trade_id"])), _make_item(tr, p_dec, badge), p_dec, oc)
                    )
            matched_rows.sort(key=lambda x: x[0], reverse=True)
        elif sub_norm == "best_worst_ticker":
            if tk_agg:
                best_b = min(tk_agg.values(), key=lambda b: (-b["pnl"], -b["trades"], b["label"]))
                best_sym = best_b["label"]
                if len(tk_agg) >= 2:
                    others = [b for b in tk_agg.values() if b["label"] != best_sym]
                    worst_b = min(others, key=lambda b: (b["pnl"], -b["trades"], b["label"]))
                    worst_sym = worst_b["label"]
                for tr, p_dec, oc in trade_meta:
                    sym_s = str(tr["symbol"] or "")
                    if sym_s == best_sym:
                        matched_rows.append(
                            ((str(tr["exit_time_utc"] or ""), str(tr["trade_id"])), _make_item(tr, p_dec, "Best Ticker"), p_dec, oc)
                        )
                    elif worst_sym is not None and sym_s == worst_sym:
                        matched_rows.append(
                            ((str(tr["exit_time_utc"] or ""), str(tr["trade_id"])), _make_item(tr, p_dec, "Worst Ticker"), p_dec, oc)
                        )
                matched_rows.sort(key=lambda x: x[0], reverse=True)

        total_count = len(matched_rows)
        total_pnl_d = sum((x[2] for x in matched_rows), DEC_ZERO)
        w_cnt = sum(1 for x in matched_rows if x[3] == "W")
        l_cnt = sum(1 for x in matched_rows if x[3] == "L")
        s_cnt = total_count - w_cnt - l_cnt

        if sub_norm == "best_worst_ticker" and worst_sym is not None and total_count > cap:
            best_only = [x for x in matched_rows if x[1]["symbol"] == best_sym]
            worst_only = [x for x in matched_rows if x[1]["symbol"] == worst_sym]
            half = cap // 2
            take_best = min(len(best_only), half)
            take_worst = min(len(worst_only), cap - take_best)
            rem = cap - (take_best + take_worst)
            if rem > 0 and take_best < len(best_only):
                take_best = min(len(best_only), take_best + rem)
            selected_rows = best_only[:take_best] + worst_only[:take_worst]
            selected_rows.sort(key=lambda x: x[0], reverse=True)
        else:
            selected_rows = matched_rows[:cap]

        return {
            "subset": sub_norm,
            "pnl_mode": "gross" if pnl_col == "gross_pnl" else "net",
            "total_count": total_count,
            "total_pnl": round(float(total_pnl_d), 2),
            "wins": w_cnt,
            "losses": l_cnt,
            "scratches": s_cnt,
            "win_rate": self._subset_win_rate(w_cnt, l_cnt, total_count),
            "truncated": total_count > cap,
            "limit": cap,
            "best_symbol": best_sym,
            "worst_symbol": worst_sym,
            "tail_loss_threshold": tail_threshold,
            "trades": [x[1] for x in selected_rows],
        }

    # --------------------------------------------------------------------------
    # AI Reviews Storage & Behavioral Coaching Digest Engine (Shared Pass 1 & 2)
    # --------------------------------------------------------------------------

    @staticmethod
    def canonicalize_ai_scope(
        scope_type: str,
        *,
        trade_date_et: Optional[str] = None,
        year: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        account: Optional[str] = None,
        symbol: Optional[str] = None,
        pnl_mode: str = "net",
        scratch_threshold: float = 0.0,
        min_price: Any = None,
        max_price: Any = None,
        max_price_lt: Any = None,
    ) -> Dict[str, Any]:
        """Normalizes a session or range review scope into a deterministic, account-key-free
        `scope_key` + privacy-safe `scope_label` + structured filter columns."""
        st = str(scope_type or "").strip().lower()
        if st not in ALLOWED_AI_SCOPE_TYPES:
            raise ValueError(f"Unsupported scope_type: {scope_type!r}")

        acct_raw = str(account or "ALL").strip().upper() or "ALL"
        if acct_raw != "ALL" and not re.match(r"^[A-Z0-9_]{3,32}$", acct_raw):
            raise ValueError("Invalid account filter")

        sym_norm = str(symbol or "").strip().upper()[:24]
        if sym_norm and not re.match(r"^[A-Z0-9 ./_-]{1,24}$", sym_norm):
            raise ValueError("Invalid symbol filter")

        min_f, max_f, max_lt_f = normalize_price_filter_bounds(
            min_price=min_price, max_price=max_price, max_price_lt=max_price_lt
        )
        price_spec, price_label = _format_price_filter_canon_and_label(min_f, max_f, max_lt_f)

        mode_norm = "gross" if str(pnl_mode or "net").strip().lower() == "gross" else "net"
        if isinstance(scratch_threshold, bool) or isinstance(scratch_threshold, (list, dict, tuple, set)):
            raise ValueError("Invalid numeric scratch_threshold")
        try:
            st_raw = float(scratch_threshold if scratch_threshold not in (None, "") else 0.0)
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid numeric scratch_threshold") from exc
        if not math.isfinite(st_raw):
            raise ValueError("scratch_threshold must be a finite number")
        scratch_norm = round(max(0.0, abs(st_raw)), 4)

        # Generic privacy-safe account scope label (never includes raw IDs or masked suffixes)
        if acct_raw == "ALL":
            acct_display = "All Accounts"
        elif acct_raw == "SCHWAB":
            acct_display = "All Schwab Accounts"
        elif acct_raw == "WEBULL":
            acct_display = "All Webull Accounts"
        elif acct_raw.startswith("SCHWAB_"):
            acct_display = "Selected Schwab Account"
        elif acct_raw.startswith("WEBULL_"):
            acct_display = "Selected Webull Account"
        else:
            acct_display = "Selected Account"

        if st == "session":
            d_s = str(trade_date_et or "").strip()
            if len(d_s) != 10:
                raise ValueError("Valid YYYY-MM-DD session date is required")
            dt.date.fromisoformat(d_s)
            scope_key = f"{d_s}|SYM:{sym_norm}" if sym_norm else d_s
            if price_spec:
                scope_key = f"{scope_key}|PRC:{price_spec}"
            lbl_parts = [f"Session {d_s}"]
            if sym_norm:
                lbl_parts.append(sym_norm)
            if price_label:
                lbl_parts.append(price_label)
            if acct_raw != "ALL":
                lbl_parts.append(acct_display)
            return {
                "scope_type": "session",
                "scope_key": scope_key,
                "base_date": d_s,
                "date_from": d_s,
                "date_to": d_s,
                "year": "",
                "account_filter": acct_raw,
                "account_display": acct_display,
                "symbol_filter": sym_norm,
                "min_price": min_f,
                "max_price": max_f,
                "max_price_lt": max_lt_f,
                "price_spec": price_spec,
                "price_label": price_label,
                "pnl_mode": mode_norm,
                "scratch_threshold": scratch_norm,
                "scope_label": " · ".join(lbl_parts),
            }

        # Range scope: resolve concrete ISO bounds from `year`, `date_from`, `date_to`
        yr_s = str(year or "").strip()
        if yr_s.upper() == "ALL":
            yr_s = ""
        if yr_s and not re.match(r"^\d{4}$", yr_s):
            raise ValueError("Invalid 4-digit year filter")

        df_s = str(date_from or "").strip()
        if df_s:
            if len(df_s) != 10:
                raise ValueError("Invalid date_from (expected YYYY-MM-DD)")
            dt.date.fromisoformat(df_s)
        dt_s = str(date_to or "").strip()
        if dt_s:
            if len(dt_s) != 10:
                raise ValueError("Invalid date_to (expected YYYY-MM-DD)")
            dt.date.fromisoformat(dt_s)

        eff_from = df_s
        eff_to = dt_s
        if yr_s:
            y_start = f"{yr_s}-01-01"
            y_end = f"{yr_s}-12-31"
            eff_from = max(eff_from, y_start) if eff_from else y_start
            eff_to = min(eff_to, y_end) if eff_to else y_end

        if eff_from and eff_to and eff_from > eff_to:
            raise ValueError(f"Invalid date range: {eff_from} is after {eff_to}")

        if eff_from and eff_to:
            span_key = f"{eff_from}..{eff_to}"
            if yr_s and eff_from == f"{yr_s}-01-01" and eff_to == f"{yr_s}-12-31" and not df_s and not dt_s:
                span_lbl = f"Year {yr_s}"
            elif eff_from == eff_to:
                span_lbl = eff_from
            else:
                span_lbl = f"{eff_from} to {eff_to}"
        elif eff_from:
            span_key = f"{eff_from}..OPEN"
            span_lbl = f"From {eff_from}"
        elif eff_to:
            span_key = f"OPEN..{eff_to}"
            span_lbl = f"Through {eff_to}"
        else:
            span_key = "ALL_DATES"
            span_lbl = "All Dates"

        scope_key = f"{span_key}|SYM:{sym_norm}" if sym_norm else span_key
        if price_spec:
            scope_key = f"{scope_key}|PRC:{price_spec}"
        lbl_parts = [span_lbl]
        if sym_norm:
            lbl_parts.append(sym_norm)
        if price_label:
            lbl_parts.append(price_label)
        if acct_raw != "ALL":
            lbl_parts.append(acct_display)

        return {
            "scope_type": "range",
            "scope_key": scope_key,
            "base_date": "",
            "date_from": eff_from,
            "date_to": eff_to,
            "year": yr_s,
            "account_filter": acct_raw,
            "account_display": acct_display,
            "symbol_filter": sym_norm,
            "min_price": min_f,
            "max_price": max_f,
            "max_price_lt": max_lt_f,
            "price_spec": price_spec,
            "price_label": price_label,
            "pnl_mode": mode_norm,
            "scratch_threshold": scratch_norm,
            "scope_label": " · ".join(lbl_parts),
        }

    @staticmethod
    def _row_to_ai_review_dict(r: sqlite3.Row) -> Dict[str, Any]:
        try:
            meta = json.loads(r["meta_json"] or "{}")
            if not isinstance(meta, dict):
                meta = {}
        except Exception:
            meta = {}
        return {
            "review_id": int(r["review_id"]),
            "scope_type": str(r["scope_type"]),
            "scope_key": str(r["scope_key"]),
            "scope_label": str(r["scope_label"] or ""),
            "date_from": str(r["date_from"] or ""),
            "date_to": str(r["date_to"] or ""),
            "account_filter": str(r["account_filter"] or "ALL"),
            "symbol_filter": str(r["symbol_filter"] or ""),
            "pnl_mode": str(r["pnl_mode"] or "net"),
            "scratch_threshold": float(r["scratch_threshold"] or 0.0),
            "source": str(r["source"] or "handoff"),
            "provider": str(r["provider"] or "manual"),
            "model": str(r["model"] or ""),
            "mask_dollars": bool(int(r["mask_dollars"] or 0)),
            "prompt_version": int(r["prompt_version"] or 1),
            "prompt_hash": str(r["prompt_hash"] or ""),
            "review_md": str(r["review_md"] or ""),
            "meta": meta,
            "created_at_utc": str(r["created_at_utc"]),
            "updated_at_utc": str(r["updated_at_utc"]),
        }

    def save_ai_review(
        self,
        *,
        review_md: str,
        review_id: Optional[int] = None,
        scope_type: str = "session",
        trade_date_et: Optional[str] = None,
        year: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        account: Optional[str] = None,
        symbol: Optional[str] = None,
        pnl_mode: str = "net",
        scratch_threshold: float = 0.0,
        min_price: Any = None,
        max_price: Any = None,
        max_price_lt: Any = None,
        source: str = "handoff",
        provider: str = "manual",
        model: str = "",
        mask_dollars: bool = False,
        prompt_version: int = AI_PROMPT_SCHEMA_VERSION,
        prompt_hash: str = "",
        meta: Optional[Dict[str, Any]] = None,
        lock_timeout_sec: float = 3.0,
    ) -> Dict[str, Any]:
        """Creates or updates a saved AI coaching review inside `ai_reviews` without touching
        manual `daily_notes` or `trade_annotations`. On edit (`review_id` given), updates
        `review_md` and `updated_at_utc` only (preserving original scope, source, and provider)."""
        if not isinstance(review_md, str):
            raise ValueError("Expected string 'review_md'.")
        cleaned_md = review_md.replace("\r\n", "\n").replace("\r", "\n").strip()
        if not cleaned_md:
            raise ValueError("Review text cannot be empty.")
        if len(cleaned_md) > MAX_AI_REVIEW_CHARS:
            raise ValueError(f"Review text exceeds maximum length ({MAX_AI_REVIEW_CHARS:,} chars).")

        src_norm = str(source or "handoff").strip().lower()
        if src_norm not in ALLOWED_AI_SOURCES:
            raise ValueError(f"Unsupported review source: {source!r}")

        prov_norm = str(provider or "manual").strip().lower()
        if prov_norm not in ALLOWED_AI_PROVIDERS:
            prov_norm = "other"

        model_clean = re.sub(r"[\x00-\x1f\x7f]", "", str(model or "").strip())[:120]
        phash_clean = re.sub(r"[^A-Fa-f0-9]", "", str(prompt_hash or "").strip().lower())[:64]
        meta_json_s = json.dumps(meta if isinstance(meta, dict) else {}, ensure_ascii=False)
        if len(meta_json_s) > 16_384:
            meta_json_s = "{}"

        if isinstance(prompt_version, bool) or isinstance(prompt_version, (list, dict, tuple, set)):
            raise ValueError("Invalid integer 'prompt_version'.")
        try:
            pver_int = int(prompt_version if prompt_version not in (None, "") else AI_PROMPT_SCHEMA_VERSION)
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid integer 'prompt_version'.") from exc

        scope_info: Optional[Dict[str, Any]] = None
        if review_id is None:
            scope_info = self.canonicalize_ai_scope(
                scope_type,
                trade_date_et=trade_date_et,
                year=year,
                date_from=date_from,
                date_to=date_to,
                account=account,
                symbol=symbol,
                pnl_mode=pnl_mode,
                scratch_threshold=scratch_threshold,
                min_price=min_price,
                max_price=max_price,
                max_price_lt=max_price_lt,
            )

        ts = now_utc_iso()
        acquired = self._write_lock.acquire(timeout=max(0.1, float(lock_timeout_sec)))
        if not acquired:
            raise JournalDBBusyError(
                "Database is busy importing or syncing trades — wait a moment and click Save again."
            )
        try:
            conn = self._connect()
            try:
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                except sqlite3.OperationalError as oe:
                    if "locked" in str(oe).lower() or "busy" in str(oe).lower():
                        raise JournalDBBusyError(
                            "Database is busy importing or syncing trades — wait a moment and click Save again."
                        ) from oe
                    raise

                if review_id is not None:
                    rid = int(review_id)
                    existing = conn.execute(
                        "SELECT review_id FROM ai_reviews WHERE review_id = ?",
                        (rid,),
                    ).fetchone()
                    if existing is None:
                        conn.execute("ROLLBACK;")
                        raise KeyError(f"AI review #{rid} not found.")
                    conn.execute(
                        """
                        UPDATE ai_reviews
                           SET review_md = ?,
                               updated_at_utc = ?
                         WHERE review_id = ?
                        """,
                        (cleaned_md, ts, rid),
                    )
                    target_id = rid
                else:
                    assert scope_info is not None
                    dup_row: Optional[sqlite3.Row] = None
                    if src_norm == "handoff":
                        cutoff_utc = (
                            dt.datetime.now(dt.timezone.utc).replace(microsecond=0) - dt.timedelta(seconds=180)
                        ).strftime("%Y-%m-%dT%H:%M:%SZ")
                        dup_row = conn.execute(
                            """
                            SELECT review_id
                              FROM ai_reviews
                             WHERE scope_type = ?
                               AND scope_key = ?
                               AND UPPER(account_filter) = ?
                               AND source = 'handoff'
                               AND review_md = ?
                               AND created_at_utc >= ?
                             ORDER BY review_id DESC
                             LIMIT 1
                            """,
                            (
                                scope_info["scope_type"],
                                scope_info["scope_key"],
                                scope_info["account_filter"],
                                cleaned_md,
                                cutoff_utc,
                            ),
                        ).fetchone()

                    if dup_row is not None:
                        target_id = int(dup_row["review_id"])
                        conn.execute(
                            "UPDATE ai_reviews SET provider = ?, updated_at_utc = ? WHERE review_id = ?",
                            (prov_norm, ts, target_id),
                        )
                    else:
                        cur = conn.execute(
                            """
                            INSERT INTO ai_reviews (
                                scope_type, scope_key, scope_label, date_from, date_to,
                                account_filter, symbol_filter, pnl_mode, scratch_threshold,
                                source, provider, model, mask_dollars, prompt_version,
                                prompt_hash, review_md, meta_json, created_at_utc, updated_at_utc
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                scope_info["scope_type"],
                                scope_info["scope_key"],
                                scope_info["scope_label"],
                                scope_info["date_from"],
                                scope_info["date_to"],
                                scope_info["account_filter"],
                                scope_info["symbol_filter"],
                                scope_info["pnl_mode"],
                                scope_info["scratch_threshold"],
                                src_norm,
                                prov_norm,
                                model_clean,
                                1 if mask_dollars else 0,
                                pver_int,
                                phash_clean,
                                cleaned_md,
                                meta_json_s,
                                ts,
                                ts,
                            ),
                        )
                        target_id = int(cur.lastrowid or 0)

                saved_row = conn.execute(
                    "SELECT * FROM ai_reviews WHERE review_id = ?",
                    (target_id,),
                ).fetchone()
                conn.execute("COMMIT;")
                assert saved_row is not None
                return self._row_to_ai_review_dict(saved_row)
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()
        finally:
            self._write_lock.release()

    def list_ai_reviews(
        self,
        *,
        scope_type: str,
        trade_date_et: Optional[str] = None,
        year: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        account: Optional[str] = None,
        symbol: Optional[str] = None,
        pnl_mode: str = "net",
        scratch_threshold: float = 0.0,
        min_price: Any = None,
        max_price: Any = None,
        max_price_lt: Any = None,
        limit: int = 30,
    ) -> Dict[str, Any]:
        """Lists saved AI reviews for `scope_type`:
        - `session`: returns all saved reviews for `trade_date_et` (across symbol/account/price sub-filters on that day) newest-first.
        - `range`: returns `reviews` matching the active `scope_key` newest-first PLUS `recent_other_reviews`
          so historical weekly/monthly range reviews remain accessible after dates or filters change."""
        scope_info = self.canonicalize_ai_scope(
            scope_type,
            trade_date_et=trade_date_et,
            year=year,
            date_from=date_from,
            date_to=date_to,
            account=account,
            symbol=symbol,
            pnl_mode=pnl_mode,
            scratch_threshold=scratch_threshold,
            min_price=min_price,
            max_price=max_price,
            max_price_lt=max_price_lt,
        )
        if isinstance(limit, bool) or isinstance(limit, (list, dict, tuple, set)):
            raise ValueError("Invalid integer 'limit'.")
        try:
            cap = max(1, min(100, int(limit if limit not in (None, "") else 30)))
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid integer 'limit'.") from exc
        conn = self._connect()
        try:
            total_all_row = conn.execute("SELECT COUNT(*) AS c FROM ai_reviews").fetchone()
            total_all_cnt = int(total_all_row["c"] if total_all_row else 0)
            session_total_row = conn.execute(
                "SELECT COUNT(*) AS c FROM ai_reviews WHERE scope_type = 'session'"
            ).fetchone()
            session_total_cnt = int(session_total_row["c"] if session_total_row else 0)

            if scope_info["scope_type"] == "session":
                base_d = scope_info["base_date"]
                rows = conn.execute(
                    """
                    SELECT *
                      FROM ai_reviews
                     WHERE scope_type = 'session'
                       AND (scope_key = ? OR scope_key LIKE ? ESCAPE '\\' OR date_from = ?)
                     ORDER BY created_at_utc DESC, review_id DESC
                     LIMIT ?
                    """,
                    (base_d, f"{base_d}|%", base_d, cap),
                ).fetchall()
                return {
                    "scope": scope_info,
                    "reviews": [self._row_to_ai_review_dict(r) for r in rows],
                    "recent_other_reviews": [],
                    "total_saved_all_scopes": total_all_cnt,
                    "total_session_reviews": session_total_cnt,
                }

            acct_f = scope_info["account_filter"]
            if acct_f == "ALL":
                exact_rows = conn.execute(
                    """
                    SELECT *
                      FROM ai_reviews
                     WHERE scope_type = 'range'
                       AND scope_key = ?
                     ORDER BY created_at_utc DESC, review_id DESC
                     LIMIT ?
                    """,
                    (scope_info["scope_key"], cap),
                ).fetchall()
                other_rows = conn.execute(
                    """
                    SELECT *
                      FROM ai_reviews
                     WHERE scope_type = 'range'
                       AND NOT (scope_key = ?)
                     ORDER BY created_at_utc DESC, review_id DESC
                     LIMIT 15
                    """,
                    (scope_info["scope_key"],),
                ).fetchall()
            elif acct_f in ("SCHWAB", "WEBULL"):
                pfx_like = f"{acct_f}_%"
                exact_rows = conn.execute(
                    """
                    SELECT *
                      FROM ai_reviews
                     WHERE scope_type = 'range'
                       AND scope_key = ?
                       AND (UPPER(account_filter) = ? OR UPPER(account_filter) LIKE ?)
                     ORDER BY created_at_utc DESC, review_id DESC
                     LIMIT ?
                    """,
                    (scope_info["scope_key"], acct_f, pfx_like, cap),
                ).fetchall()
                other_rows = conn.execute(
                    """
                    SELECT *
                      FROM ai_reviews
                     WHERE scope_type = 'range'
                       AND NOT (scope_key = ? AND (UPPER(account_filter) = ? OR UPPER(account_filter) LIKE ?))
                     ORDER BY created_at_utc DESC, review_id DESC
                     LIMIT 15
                    """,
                    (scope_info["scope_key"], acct_f, pfx_like),
                ).fetchall()
            else:
                exact_rows = conn.execute(
                    """
                    SELECT *
                      FROM ai_reviews
                     WHERE scope_type = 'range'
                       AND scope_key = ?
                       AND UPPER(account_filter) = ?
                     ORDER BY created_at_utc DESC, review_id DESC
                     LIMIT ?
                    """,
                    (scope_info["scope_key"], acct_f, cap),
                ).fetchall()
                other_rows = conn.execute(
                    """
                    SELECT *
                      FROM ai_reviews
                     WHERE scope_type = 'range'
                       AND NOT (scope_key = ? AND UPPER(account_filter) = ?)
                     ORDER BY created_at_utc DESC, review_id DESC
                     LIMIT 15
                    """,
                    (scope_info["scope_key"], acct_f),
                ).fetchall()
            return {
                "scope": scope_info,
                "reviews": [self._row_to_ai_review_dict(r) for r in exact_rows],
                "recent_other_reviews": [self._row_to_ai_review_dict(r) for r in other_rows],
                "total_saved_all_scopes": total_all_cnt,
                "total_session_reviews": session_total_cnt,
            }
        finally:
            conn.close()

    def delete_ai_review(self, review_id: int, lock_timeout_sec: float = 3.0) -> bool:
        rid = int(review_id)
        acquired = self._write_lock.acquire(timeout=max(0.1, float(lock_timeout_sec)))
        if not acquired:
            raise JournalDBBusyError(
                "Database is busy importing or syncing trades — wait a moment and try again."
            )
        try:
            conn = self._connect()
            try:
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                except sqlite3.OperationalError as oe:
                    if "locked" in str(oe).lower() or "busy" in str(oe).lower():
                        raise JournalDBBusyError(
                            "Database is busy importing or syncing trades — wait a moment and try again."
                        ) from oe
                    raise
                cur = conn.execute("DELETE FROM ai_reviews WHERE review_id = ?", (rid,))
                deleted = int(cur.rowcount or 0) > 0
                conn.execute("COMMIT;")
                return deleted
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()
        finally:
            self._write_lock.release()

    @staticmethod
    def _parse_utc_iso_epoch(utc_iso: Optional[str]) -> Optional[int]:
        s = str(utc_iso or "").strip()
        if not s:
            return None
        try:
            if s.endswith("Z"):
                s = s[:-1] + "+00:00"
            return int(dt.datetime.fromisoformat(s).timestamp())
        except Exception:
            return None

    def _compute_trailing_loss_unit_r(
        self,
        *,
        anchor_date_et: Optional[str],
        pnl_col: str,
        scratch_tol: float,
        account: Optional[str],
        limit_losses: int = 30,
    ) -> Tuple[Optional[float], int]:
        """Computes mean absolute loss over up to `limit_losses` trailing CLOSED losing trades
        on or before `anchor_date_et` so single-session reviews with 0 or 1 loss still have a
        stable empirical 1.00R benchmark."""
        t_where, t_params = self._build_date_and_symbol_where(
            "trade_date_et",
            date_to=anchor_date_et if anchor_date_et else None,
            account=account,
        )
        conn = self._connect()
        try:
            rows = conn.execute(
                f"""
                SELECT {pnl_col} AS p
                  FROM trades
                 WHERE status = 'CLOSED'
                   AND is_excluded = 0
                   AND {pnl_col} < ?
                   {t_where}
                 ORDER BY exit_time_utc DESC, trade_id DESC
                 LIMIT ?
                """,
                [-scratch_tol, *t_params, int(limit_losses)],
            ).fetchall()
        finally:
            conn.close()
        vals = [abs(float(r["p"])) for r in rows if r["p"] is not None and abs(float(r["p"])) > max(scratch_tol, 0.01)]
        if len(vals) < 2:
            return None, len(vals)
        mean_v = round(sum(vals) / len(vals), 4)
        return (mean_v if mean_v > max(scratch_tol, 0.01) else None), len(vals)

    def build_behavioral_digest(
        self,
        *,
        scope_type: str,
        trade_date_et: Optional[str] = None,
        symbol: Optional[str] = None,
        year: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        pnl_mode: str = "net",
        scratch_threshold: float = 0.0,
        account: Optional[str] = None,
        min_price: Any = None,
        max_price: Any = None,
        max_price_lt: Any = None,
    ) -> Dict[str, Any]:
        """Pre-computes compact, high-signal behavioral coaching stats directly reconciled against
        `get_day_detail` (`session` mode) and `get_detailed_stats` (`range` mode):
          - Time-of-Day behavioral buckets (with `Carried-In Overnight` separation in session mode)
          - Spread-safe Same-Day Post-Loss Tilt check (UTC close-before-entry, 0s flip vs <5m re-entry,
            same-asset-type notional sizing change vs prior loss and scope median)
          - Winner vs. Loser mean & median hold times (excluding multi-day partials in session mode)
          - Commission & Fee drag (computed strictly over fee-known trades, isolating Webull `unavailable`)
          - Non-overlapping Top Best & Top Worst trades (with % price move & relative notional for `mask_dollars`)
          - User session notes & empirical `1.00R` unit metadata."""
        scope_info = self.canonicalize_ai_scope(
            scope_type,
            trade_date_et=trade_date_et,
            year=year,
            date_from=date_from,
            date_to=date_to,
            account=account,
            symbol=symbol,
            pnl_mode=pnl_mode,
            scratch_threshold=scratch_threshold,
            min_price=min_price,
            max_price=max_price,
            max_price_lt=max_price_lt,
        )
        pnl_col = "gross_pnl" if scope_info["pnl_mode"] == "gross" else "net_pnl"
        scratch_tol = scope_info["scratch_threshold"]
        p_min = scope_info["min_price"]
        p_max = scope_info["max_price"]
        p_max_lt = scope_info["max_price_lt"]

        normalized_trades: List[Dict[str, Any]] = []
        session_notes_list: List[Dict[str, Any]] = []
        headline: Dict[str, Any] = {}
        tickers_ranked: List[Dict[str, Any]] = []

        if scope_info["scope_type"] == "session":
            target_d = scope_info["base_date"]
            day_detail = self.get_day_detail(
                trade_date_et=target_d,
                symbol=scope_info["symbol_filter"] or None,
                pnl_mode=scope_info["pnl_mode"],
                scratch_threshold=scratch_tol,
                account=scope_info["account_filter"],
                min_price=p_min,
                max_price=p_max,
                max_price_lt=p_max_lt,
            )
            s = day_detail["summary"]
            headline = {
                "total_pnl": s["day_pnl"],
                "gross_pnl": s["gross_pnl"],
                "net_pnl": s["net_pnl"],
                "commissions_and_fees": s["commissions_and_fees"],
                "total_trades": s["total_trades"],
                "wins": s["wins"],
                "losses": s["losses"],
                "scratches": s["scratches"],
                "win_rate": s["win_rate"],
                "profit_factor": s["profit_factor"],
                "profit_factor_infinite": s["profit_factor_infinite"],
                "trading_days": 1 if s["total_trades"] > 0 else 0,
                "winning_days": 1 if s["total_trades"] > 0 and s["day_pnl"] > 0 else 0,
                "losing_days": 1 if s["total_trades"] > 0 and s["day_pnl"] < 0 else 0,
                "avg_daily_pnl": s["day_pnl"],
                "sqn": None,
                "max_consecutive_wins": None,
                "max_consecutive_losses": None,
            }
            tickers_ranked = list(day_detail.get("tickers") or [])
            dn = day_detail.get("daily_note") or {}
            if (dn.get("notes") or "").strip() or (dn.get("mood_discipline") or "").strip() or (dn.get("tags") or []):
                session_notes_list.append(
                    {
                        "date": target_d,
                        "tile_label": normalize_daily_tile_label(dn.get("tile_label")),
                        "notes": str(dn.get("notes") or ""),
                        "tags": list(dn.get("tags") or []),
                        "mood_discipline": str(dn.get("mood_discipline") or ""),
                    }
                )

            # Fetch exact per-day lot exit prices, close UTC timestamps, entry UTC, and multiplier
            tids = [str(t["trade_id"]) for t in (day_detail.get("trades") or [])]
            tr_extra: Dict[str, sqlite3.Row] = {}
            day_lot_agg: Dict[str, Dict[str, Any]] = {}
            if tids:
                sym_where, sym_params = self._build_date_and_symbol_where(
                    "close_date_et",
                    symbol=scope_info["symbol_filter"] or None,
                    account=scope_info["account_filter"],
                    min_price=p_min,
                    max_price=p_max,
                    max_price_lt=p_max_lt,
                    price_target="lot_matches",
                )
                placeholders = ",".join("?" for _ in tids)
                conn = self._connect()
                try:
                    for r_tr in conn.execute(
                        f"""
                        SELECT trade_id, entry_time_utc, entry_date_et, multiplier
                          FROM trades
                         WHERE trade_id IN ({placeholders})
                        """,
                        tids,
                    ).fetchall():
                        tr_extra[str(r_tr["trade_id"])] = r_tr

                    for r_lm in conn.execute(
                        f"""
                        SELECT trade_id,
                               matched_qty,
                               entry_price,
                               exit_price,
                               close_time_et,
                               (SELECT ex_c.exec_time_utc
                                  FROM executions ex_c
                                 WHERE ex_c.exec_id = lot_matches.close_exec_id) AS close_time_utc
                          FROM lot_matches
                         WHERE is_excluded = 0
                           AND close_date_et = ?
                           {sym_where}
                         ORDER BY close_time_et ASC, match_id ASC
                        """,
                        [target_d, *sym_params],
                    ).fetchall():
                        tid_k = str(r_lm["trade_id"])
                        mq = Decimal(str(r_lm["matched_qty"]))
                        ep = Decimal(str(r_lm["entry_price"]))
                        xp = Decimal(str(r_lm["exit_price"]))
                        agg = day_lot_agg.get(tid_k)
                        if agg is None:
                            agg = {
                                "qty": DEC_ZERO,
                                "entry_notional_raw": DEC_ZERO,
                                "exit_notional_raw": DEC_ZERO,
                                "last_close_et": str(r_lm["close_time_et"]),
                                "last_close_utc": str(r_lm["close_time_utc"] or ""),
                            }
                            day_lot_agg[tid_k] = agg
                        agg["qty"] += mq
                        agg["entry_notional_raw"] += mq * ep
                        agg["exit_notional_raw"] += mq * xp
                        agg["last_close_et"] = str(r_lm["close_time_et"])
                        if r_lm["close_time_utc"]:
                            agg["last_close_utc"] = str(r_lm["close_time_utc"])
                finally:
                    conn.close()

            for t_item in (day_detail.get("trades") or []):
                tid_k = str(t_item["trade_id"])
                ex_meta = tr_extra.get(tid_k)
                lot_m = day_lot_agg.get(tid_k, {})
                mult_f = float(ex_meta["multiplier"]) if ex_meta and ex_meta["multiplier"] is not None else (
                    100.0 if t_item["asset_type"] == "OPTION" else 1.0
                )
                entry_date_s = str(ex_meta["entry_date_et"]) if ex_meta else str(t_item["entry_time_et"])[:10]
                entry_utc_s = str(ex_meta["entry_time_utc"]) if ex_meta else et_str_to_utc_iso(str(t_item["entry_time_et"]))
                last_close_et_s = str(lot_m.get("last_close_et") or t_item.get("exit_time_et") or "")
                last_close_utc_s = str(lot_m.get("last_close_utc") or "")
                if not last_close_utc_s and last_close_et_s and " " in last_close_et_s:
                    try:
                        last_close_utc_s = et_str_to_utc_iso(last_close_et_s)
                    except Exception:
                        last_close_utc_s = ""

                lot_q = lot_m.get("qty", DEC_ZERO)
                if isinstance(lot_q, Decimal) and lot_q > DEC_ZERO:
                    day_avg_entry_f = float(lot_m["entry_notional_raw"] / lot_q)
                    day_avg_exit_f: Optional[float] = float(lot_m["exit_notional_raw"] / lot_q)
                else:
                    day_avg_entry_f = float(t_item["avg_entry"] or 0.0)
                    day_avg_exit_f = float(t_item["avg_exit"]) if t_item.get("avg_exit") is not None else None

                shares_f = float(t_item["day_closed_shares"] or 0.0)
                is_partial = bool(t_item.get("is_partial_multiday"))
                carried_in = bool(entry_date_s != target_d)
                hold_sec_val = None if (is_partial or carried_in) else (
                    int(t_item["hold_seconds"]) if t_item.get("hold_seconds") is not None else None
                )
                normalized_trades.append(
                    {
                        "trade_id": tid_k,
                        "symbol": str(t_item["symbol"]),
                        "asset_type": str(t_item["asset_type"]),
                        "multiplier": mult_f,
                        "side": str(t_item["side"]),
                        "entry_date_et": entry_date_s,
                        "close_date_et": target_d,
                        "entry_time_et": str(t_item["entry_time_et"]),
                        "exit_time_et": last_close_et_s,
                        "entry_time_utc": entry_utc_s,
                        "exit_time_utc": last_close_utc_s,
                        "hold_seconds": hold_sec_val,
                        "is_partial_multiday": is_partial or carried_in,
                        "carried_in": carried_in,
                        "shares": shares_f,
                        "avg_entry": day_avg_entry_f,
                        "avg_exit": day_avg_exit_f,
                        "entry_notional": round(shares_f * day_avg_entry_f * mult_f, 2),
                        "gross_pnl": float(t_item["gross_pnl"]),
                        "commissions": float(t_item["commissions"]),
                        "fees": float(t_item["fees"]),
                        "net_pnl": float(t_item["net_pnl"]),
                        "active_pnl": float(t_item["display_pnl"]),
                        "fees_status": str(t_item["fees_status"]),
                        "tags": list(t_item.get("tags") or []),
                        "notes": str(t_item.get("notes") or ""),
                    }
                )
        else:
            detailed = self.get_detailed_stats(
                symbol=scope_info["symbol_filter"] or None,
                year=scope_info["year"] or None,
                date_from=scope_info["date_from"] or None,
                date_to=scope_info["date_to"] or None,
                pnl_mode=scope_info["pnl_mode"],
                scratch_threshold=scratch_tol,
                account=scope_info["account_filter"],
                min_price=p_min,
                max_price=p_max,
                max_price_lt=p_max_lt,
            )
            m = detailed["metrics"]
            wl_denom = int(m["winning_trades"]) + int(m["losing_trades"])
            headline = {
                "total_pnl": m["total_pnl"],
                "gross_pnl": m["gross_pnl"],
                "net_pnl": m["net_pnl"],
                "commissions_and_fees": m["total_commissions_and_fees"],
                "total_trades": m["total_trades"],
                "wins": m["winning_trades"],
                "losses": m["losing_trades"],
                "scratches": m["scratch_trades"],
                "win_rate": round(100.0 * int(m["winning_trades"]) / wl_denom, 1) if wl_denom > 0 else 0.0,
                "profit_factor": m["profit_factor"],
                "profit_factor_infinite": m["profit_factor_infinite"],
                "trading_days": m["trading_days"],
                "winning_days": m["winning_days"],
                "losing_days": m["losing_days"],
                "avg_daily_pnl": m["avg_daily_pnl"],
                "sqn": m["sqn"],
                "max_consecutive_wins": m["max_consecutive_wins"],
                "max_consecutive_losses": m["max_consecutive_losses"],
            }
            tickers_ranked = list((detailed.get("breakdowns") or {}).get("ticker") or [])

            t_where, t_params = self._build_date_and_symbol_where(
                "trade_date_et",
                symbol=scope_info["symbol_filter"] or None,
                year=scope_info["year"] or None,
                date_from=scope_info["date_from"] or None,
                date_to=scope_info["date_to"] or None,
                account=scope_info["account_filter"],
                min_price=p_min,
                max_price=p_max,
                max_price_lt=p_max_lt,
                price_target="trades",
            )
            n_where: List[str] = []
            n_params: List[Any] = []
            if scope_info["date_from"]:
                n_where.append("trade_date_et >= ?")
                n_params.append(scope_info["date_from"])
            if scope_info["date_to"]:
                n_where.append("trade_date_et <= ?")
                n_params.append(scope_info["date_to"])
            n_sql = (" AND " + " AND ".join(n_where)) if n_where else ""

            conn = self._connect()
            try:
                closed_rows = conn.execute(
                    f"""
                    SELECT trade_id, symbol, asset_type, multiplier, side,
                           entry_time_utc, exit_time_utc, entry_time_et, exit_time_et,
                           entry_date_et, trade_date_et, hold_seconds, total_shares,
                           avg_entry, avg_exit, gross_pnl, commissions, fees, net_pnl,
                           fees_status, tags_json, notes
                      FROM trades
                     WHERE status = 'CLOSED'
                       AND is_excluded = 0
                       {t_where}
                     ORDER BY exit_time_utc ASC, trade_id ASC
                    """,
                    t_params,
                ).fetchall()

                note_rows = conn.execute(
                    f"""
                    SELECT trade_date_et, tile_label, notes, tags_json, mood_discipline
                      FROM daily_notes
                     WHERE (TRIM(notes) != '' OR TRIM(mood_discipline) != '' OR tags_json != '[]')
                       {n_sql}
                     ORDER BY trade_date_et DESC
                     LIMIT 10
                    """,
                    n_params,
                ).fetchall()
            finally:
                conn.close()

            for nr in reversed(note_rows):
                try:
                    n_tags = json.loads(nr["tags_json"] or "[]")
                except Exception:
                    n_tags = []
                session_notes_list.append(
                    {
                        "date": str(nr["trade_date_et"]),
                        "tile_label": normalize_daily_tile_label(nr["tile_label"]),
                        "notes": str(nr["notes"] or ""),
                        "tags": list(n_tags) if isinstance(n_tags, list) else [],
                        "mood_discipline": str(nr["mood_discipline"] or ""),
                    }
                )

            for r in closed_rows:
                g_f = float(r["gross_pnl"])
                n_f = float(r["net_pnl"])
                act_f = g_f if pnl_col == "gross_pnl" else n_f
                sh_f = float(r["total_shares"] or 0.0)
                ae_f = float(r["avg_entry"] or 0.0)
                ax_f = float(r["avg_exit"]) if r["avg_exit"] is not None else None
                mult_f = float(r["multiplier"] or (100.0 if r["asset_type"] == "OPTION" else 1.0))
                try:
                    t_tags = json.loads(r["tags_json"] or "[]")
                except Exception:
                    t_tags = []
                is_multiday_closed = bool(r["entry_date_et"] and r["trade_date_et"] and r["entry_date_et"] != r["trade_date_et"])
                normalized_trades.append(
                    {
                        "trade_id": str(r["trade_id"]),
                        "symbol": str(r["symbol"]),
                        "asset_type": str(r["asset_type"]),
                        "multiplier": mult_f,
                        "side": str(r["side"]),
                        "entry_date_et": str(r["entry_date_et"]),
                        "close_date_et": str(r["trade_date_et"] or r["entry_date_et"]),
                        "entry_time_et": str(r["entry_time_et"]),
                        "exit_time_et": str(r["exit_time_et"] or ""),
                        "entry_time_utc": str(r["entry_time_utc"]),
                        "exit_time_utc": str(r["exit_time_utc"] or ""),
                        "hold_seconds": int(r["hold_seconds"]) if r["hold_seconds"] is not None else None,
                        "is_partial_multiday": is_multiday_closed,
                        "carried_in": False,
                        "shares": sh_f,
                        "avg_entry": ae_f,
                        "avg_exit": ax_f,
                        "entry_notional": round(sh_f * ae_f * mult_f, 2),
                        "gross_pnl": g_f,
                        "commissions": float(r["commissions"] or 0.0),
                        "fees": float(r["fees"] or 0.0),
                        "net_pnl": n_f,
                        "active_pnl": round(act_f, 2),
                        "fees_status": str(r["fees_status"]),
                        "tags": list(t_tags) if isinstance(t_tags, list) else [],
                        "notes": str(r["notes"] or ""),
                    }
                )

        # Classify outcomes & asset-type median total entry notional
        win_pnls: List[float] = []
        loss_abs_pnls: List[float] = []
        notionals_by_asset: Dict[str, List[float]] = collections.defaultdict(list)

        for nt in normalized_trades:
            p_c = round(nt["active_pnl"], 2)
            if abs(p_c) <= scratch_tol:
                nt["outcome"] = "S"
            elif p_c > 0:
                nt["outcome"] = "W"
                win_pnls.append(nt["active_pnl"])
            else:
                nt["outcome"] = "L"
                loss_abs_pnls.append(abs(nt["active_pnl"]))

            if nt["entry_notional"] > 0:
                notionals_by_asset[nt["asset_type"]].append(nt["entry_notional"])

            # Price move % (favorable positive, adverse negative)
            ae = nt["avg_entry"]
            ax = nt["avg_exit"]
            if ae > 1e-9 and ax is not None:
                raw_pct = ((ax - ae) / ae) * 100.0
                nt["price_move_pct"] = round(raw_pct if nt["side"] == "Long" else -raw_pct, 2)
            else:
                nt["price_move_pct"] = None

        median_notional_by_asset: Dict[str, float] = {
            at: float(statistics.median(vals))
            for at, vals in notionals_by_asset.items()
            if vals
        }
        for nt in normalized_trades:
            med_n = median_notional_by_asset.get(nt["asset_type"], 0.0)
            nt["rel_notional_vs_median"] = (
                round(nt["entry_notional"] / med_n, 2)
                if med_n > 0 and len(notionals_by_asset.get(nt["asset_type"], ())) >= 2
                else None
            )

        # Empirical 1.00R unit resolution (with trailing-30-loss fallback for 0/1-loss sessions)
        floor_r = max(scratch_tol, 0.01)
        scope_avg_loss_abs = (sum(loss_abs_pnls) / len(loss_abs_pnls)) if loss_abs_pnls else 0.0
        scope_avg_win_abs = (sum(win_pnls) / len(win_pnls)) if win_pnls else 0.0

        unit_r: Optional[float] = None
        unit_symbol = ""
        unit_label = "No R unit (0 non-scratch trades)"
        if len(loss_abs_pnls) >= 2 and scope_avg_loss_abs > floor_r:
            unit_r = round(scope_avg_loss_abs, 4)
            unit_symbol = "R"
            unit_label = f"1.00R = Avg Losing Trade in Scope (n={len(loss_abs_pnls)} losses)"
        elif scope_info["scope_type"] == "session":
            trail_r, trail_n = self._compute_trailing_loss_unit_r(
                anchor_date_et=scope_info["base_date"],
                pnl_col=pnl_col,
                scratch_tol=scratch_tol,
                account=scope_info["account_filter"],
            )
            if trail_r is not None:
                unit_r = trail_r
                unit_symbol = "R"
                unit_label = f"1.00R = Trailing {trail_n}-Loss Avg"
            elif len(loss_abs_pnls) == 1 and scope_avg_loss_abs > floor_r:
                unit_r = round(scope_avg_loss_abs, 4)
                unit_symbol = "R"
                unit_label = "1.00R = Single Session Loss (n=1)"
            elif len(win_pnls) >= 1 and scope_avg_win_abs > floor_r:
                unit_r = round(scope_avg_win_abs, 4)
                unit_symbol = "U"
                unit_label = f"1.00U = Avg Winning Trade (0 losses in history, n={len(win_pnls)} wins)"
        else:
            if len(loss_abs_pnls) == 1 and scope_avg_loss_abs > floor_r:
                unit_r = round(scope_avg_loss_abs, 4)
                unit_symbol = "R"
                unit_label = "1.00R = Single Loss in Range (n=1)"
            elif len(win_pnls) >= 1 and scope_avg_win_abs > floor_r:
                unit_r = round(scope_avg_win_abs, 4)
                unit_symbol = "U"
                unit_label = f"1.00U = Avg Winning Trade (0 losses in range, n={len(win_pnls)} wins)"

        # 1. Time-of-Day Behavioral Buckets
        tod_order = list(BEHAVIORAL_TOD_BUCKETS_ORDERED)
        if any(nt["carried_in"] for nt in normalized_trades):
            tod_order = [BEHAVIORAL_CARRIED_IN_BUCKET] + tod_order
        tod_map: Dict[str, Dict[str, Any]] = {
            k: {"label": k, "trades": 0, "wins": 0, "losses": 0, "scratches": 0, "win_sum": 0.0, "loss_sum": 0.0, "pnl": 0.0}
            for k in tod_order
        }
        for nt in normalized_trades:
            bk = classify_behavioral_tod_bucket(nt["entry_time_et"], carried_in=nt["carried_in"])
            if bk not in tod_map:
                tod_map[bk] = {"label": bk, "trades": 0, "wins": 0, "losses": 0, "scratches": 0, "win_sum": 0.0, "loss_sum": 0.0, "pnl": 0.0}
            b = tod_map[bk]
            b["trades"] += 1
            b["pnl"] += nt["active_pnl"]
            if nt["outcome"] == "W":
                b["wins"] += 1
                b["win_sum"] += nt["active_pnl"]
            elif nt["outcome"] == "L":
                b["losses"] += 1
                b["loss_sum"] += abs(nt["active_pnl"])
            else:
                b["scratches"] += 1

        tod_buckets: List[Dict[str, Any]] = []
        for k in tod_order:
            b = tod_map[k]
            denom = b["wins"] + b["losses"]
            pf_b: Optional[float] = None
            pf_inf_b = False
            if b["loss_sum"] > 0:
                pf_b = round(b["win_sum"] / b["loss_sum"], 2)
            elif b["win_sum"] > 0:
                pf_inf_b = True
            tod_buckets.append(
                {
                    "label": b["label"],
                    "trades": b["trades"],
                    "wins": b["wins"],
                    "losses": b["losses"],
                    "scratches": b["scratches"],
                    "win_rate": round(100.0 * b["wins"] / denom, 1) if denom > 0 else 0.0,
                    "profit_factor": pf_b,
                    "profit_factor_infinite": pf_inf_b,
                    "pnl": round(b["pnl"], 2),
                    "avg_pnl": round(b["pnl"] / b["trades"], 2) if b["trades"] > 0 else 0.0,
                }
            )

        # 2. Spread-Safe Same-Day Post-Loss Tilt Check
        # Group close events by (close_date_et, close_epoch) summing tied multi-leg exits,
        # and evaluate intraday entries on that exact `entry_date_et`.
        close_events_by_day: Dict[str, Dict[int, Dict[str, Any]]] = collections.defaultdict(dict)
        entries_by_day: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)

        for nt in normalized_trades:
            c_ep = self._parse_utc_iso_epoch(nt["exit_time_utc"])
            e_ep = self._parse_utc_iso_epoch(nt["entry_time_utc"])
            nt["_entry_ep"] = e_ep
            nt["_close_ep"] = c_ep
            if c_ep is not None and nt["close_date_et"]:
                day_ev = close_events_by_day[nt["close_date_et"]].get(c_ep)
                if day_ev is None:
                    day_ev = {
                        "close_ep": c_ep,
                        "items": [],
                    }
                    close_events_by_day[nt["close_date_et"]][c_ep] = day_ev
                day_ev["items"].append(nt)

            if not nt["carried_in"] and e_ep is not None and nt["entry_date_et"]:
                entries_by_day[nt["entry_date_et"]].append(nt)

        post_loss_trades: List[Dict[str, Any]] = []
        non_post_loss_trades: List[Dict[str, Any]] = []
        post_loss_gaps_nonzero: List[int] = []
        same_second_flips = 0
        rapid_under_5m: List[Dict[str, Any]] = []
        sizing_vs_prior_loss: List[float] = []
        sizing_vs_median_after_loss: List[float] = []
        size_up_over_125pct_count = 0

        for d_key, day_entries in entries_by_day.items():
            day_close_list = sorted(
                close_events_by_day.get(d_key, {}).values(),
                key=lambda ev: ev["close_ep"],
            )
            day_entries_sorted = sorted(day_entries, key=lambda x: (x["_entry_ep"], x["trade_id"]))
            for cand in day_entries_sorted:
                e_ep = cand["_entry_ep"]
                # Latest close event on or before `e_ep`. At exact timestamp ties (`close_ep == e_ep`),
                # ONLY trades that entered strictly prior to `e_ep` (or carried-in prior-day trades)
                # can have closed *before* `cand` entered — preventing co-entered 0s scalps/spreads
                # or `cand`'s own 0s stop-out from contaminating `latest_ev`!
                latest_ev_info: Optional[Tuple[int, float, Dict[str, float]]] = None
                for ev in day_close_list:
                    c_ts = ev["close_ep"]
                    if c_ts > e_ep:
                        break
                    valid_items: List[Dict[str, Any]] = []
                    for it in ev["items"]:
                        if it["trade_id"] == cand["trade_id"]:
                            continue
                        if c_ts == e_ep:
                            it_en = it["_entry_ep"]
                            if not it["carried_in"] and (it_en is None or it_en >= e_ep):
                                continue
                        valid_items.append(it)
                    if not valid_items:
                        continue
                    ev_pnl = sum(x["active_pnl"] for x in valid_items)
                    ev_notional: Dict[str, float] = collections.defaultdict(float)
                    for x in valid_items:
                        if x["entry_notional"] > 0:
                            ev_notional[x["asset_type"]] += x["entry_notional"]
                    latest_ev_info = (c_ts, ev_pnl, ev_notional)

                if latest_ev_info is not None and round(latest_ev_info[1], 2) < -scratch_tol:
                    gap_s = max(0, int(e_ep - latest_ev_info[0]))
                    post_loss_trades.append(cand)
                    if gap_s == 0:
                        same_second_flips += 1
                    else:
                        post_loss_gaps_nonzero.append(gap_s)
                        if gap_s <= 300:
                            rapid_under_5m.append(cand)

                    prior_asset_notional = latest_ev_info[2].get(cand["asset_type"], 0.0)
                    if prior_asset_notional > 0 and cand["entry_notional"] > 0:
                        ratio_prev = cand["entry_notional"] / prior_asset_notional
                        sizing_vs_prior_loss.append(ratio_prev)
                        if ratio_prev > 1.25:
                            size_up_over_125pct_count += 1
                    if cand["rel_notional_vs_median"] is not None:
                        sizing_vs_median_after_loss.append(float(cand["rel_notional_vs_median"]))
                else:
                    non_post_loss_trades.append(cand)

        def _subset_wl_stats(sub: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
            w_c = sum(1 for x in sub if x["outcome"] == "W")
            l_c = sum(1 for x in sub if x["outcome"] == "L")
            s_c = len(sub) - w_c - l_c
            denom = w_c + l_c
            return {
                "trades": len(sub),
                "wins": w_c,
                "losses": l_c,
                "scratches": s_c,
                "win_rate": round(100.0 * w_c / denom, 1) if denom > 0 else None,
                "pnl": round(sum(x["active_pnl"] for x in sub), 2),
            }

        pl_stats = _subset_wl_stats(post_loss_trades)
        base_stats = _subset_wl_stats(non_post_loss_trades)
        rapid_stats = _subset_wl_stats(rapid_under_5m)

        tilt_summary = {
            "post_loss": pl_stats,
            "baseline_non_post_loss": base_stats,
            "same_second_flips": same_second_flips,
            "rapid_reentry_under_5m": rapid_stats,
            "median_gap_seconds": int(round(statistics.median(post_loss_gaps_nonzero))) if post_loss_gaps_nonzero else None,
            "min_gap_seconds": min(post_loss_gaps_nonzero) if post_loss_gaps_nonzero else None,
            "median_sizing_vs_prior_loss": round(float(statistics.median(sizing_vs_prior_loss)), 2) if sizing_vs_prior_loss else None,
            "max_sizing_vs_prior_loss": round(max(sizing_vs_prior_loss), 2) if sizing_vs_prior_loss else None,
            "median_sizing_vs_scope_median": round(float(statistics.median(sizing_vs_median_after_loss)), 2) if sizing_vs_median_after_loss else None,
            "size_up_over_125pct_count": size_up_over_125pct_count,
            "sufficient_sample": bool(pl_stats["trades"] >= 5 and base_stats["trades"] >= 5),
        }

        # 3. Winner vs. Loser Hold Times (Intraday-clean in session mode; reports excluded multi-day partials)
        hold_w: List[int] = []
        hold_l: List[int] = []
        hold_s: List[int] = []
        excluded_hold_count = 0
        for nt in normalized_trades:
            if (scope_info["scope_type"] == "session" and nt["is_partial_multiday"]) or nt["hold_seconds"] is None:
                excluded_hold_count += 1
                continue
            hs = max(0, int(nt["hold_seconds"]))
            if nt["outcome"] == "W":
                hold_w.append(hs)
            elif nt["outcome"] == "L":
                hold_l.append(hs)
            else:
                hold_s.append(hs)

        mean_hold_w = int(round(sum(hold_w) / len(hold_w))) if hold_w else None
        med_hold_w = int(round(statistics.median(hold_w))) if hold_w else None
        mean_hold_l = int(round(sum(hold_l) / len(hold_l))) if hold_l else None
        med_hold_l = int(round(statistics.median(hold_l))) if hold_l else None
        mean_hold_s = int(round(sum(hold_s) / len(hold_s))) if hold_s else None

        hold_summary = {
            "win_count": len(hold_w),
            "loss_count": len(hold_l),
            "scratch_count": len(hold_s),
            "excluded_multiday_or_open_count": excluded_hold_count,
            "avg_win_seconds": mean_hold_w,
            "median_win_seconds": med_hold_w,
            "avg_loss_seconds": mean_hold_l,
            "median_loss_seconds": med_hold_l,
            "avg_scratch_seconds": mean_hold_s,
            "loss_to_win_mean_ratio": (
                round(mean_hold_l / mean_hold_w, 2)
                if (mean_hold_l is not None and mean_hold_w is not None and mean_hold_w > 0)
                else None
            ),
            "loss_to_win_median_ratio": (
                round(med_hold_l / med_hold_w, 2)
                if (med_hold_l is not None and med_hold_w is not None and med_hold_w > 0)
                else None
            ),
        }

        # 4. Commission & Fee Drag (computed strictly over fee-known trades)
        fee_known_trades = [nt for nt in normalized_trades if nt["fees_status"] != "unavailable"]
        unavail_fee_count = sum(1 for nt in normalized_trades if nt["fees_status"] == "unavailable")
        provisional_fee_count = sum(1 for nt in normalized_trades if nt["fees_status"] == "provisional")

        known_gross = round(sum(nt["gross_pnl"] for nt in fee_known_trades), 2)
        known_fees = round(sum(nt["commissions"] + nt["fees"] for nt in fee_known_trades), 2)
        known_net = round(sum(nt["net_pnl"] for nt in fee_known_trades), 2)
        fee_drag_pct: Optional[float] = (
            round(100.0 * known_fees / abs(known_gross), 1)
            if (fee_known_trades and abs(known_gross) >= 1.0)
            else None
        )
        fee_summary = {
            "fee_known_trades": len(fee_known_trades),
            "unavailable_fee_trades": unavail_fee_count,
            "provisional_fee_trades": provisional_fee_count,
            "known_gross_pnl": known_gross,
            "known_fees_total": known_fees,
            "known_net_pnl": known_net,
            "avg_fee_per_known_trade": round(known_fees / len(fee_known_trades), 2) if fee_known_trades else None,
            "fee_drag_pct_of_abs_gross": fee_drag_pct,
        }

        # 5. Non-Overlapping Top Best / Top Worst Trades + Optional Compact Session Tape
        cap_top = 3 if (scope_info["scope_type"] == "session" and len(normalized_trades) <= 12) else 5
        winners_sorted = sorted(
            [nt for nt in normalized_trades if nt["outcome"] == "W"],
            key=lambda x: (x["active_pnl"], x["entry_time_et"]),
            reverse=True,
        )
        losers_sorted = sorted(
            [nt for nt in normalized_trades if nt["outcome"] == "L"],
            key=lambda x: (x["active_pnl"], x["entry_time_et"]),
        )

        def _public_trade_item(nt: Dict[str, Any]) -> Dict[str, Any]:
            return {
                "symbol": nt["symbol"],
                "asset_type": nt["asset_type"],
                "side": nt["side"],
                "entry_time_et": nt["entry_time_et"],
                "exit_time_et": nt["exit_time_et"],
                "hold_seconds": nt["hold_seconds"],
                "is_partial_multiday": nt["is_partial_multiday"],
                "carried_in": nt["carried_in"],
                "shares": nt["shares"],
                "avg_entry": nt["avg_entry"],
                "avg_exit": nt["avg_exit"],
                "price_move_pct": nt["price_move_pct"],
                "rel_notional_vs_median": nt["rel_notional_vs_median"],
                "pnl": nt["active_pnl"],
                "fees": round(nt["commissions"] + nt["fees"], 2),
                "fees_status": nt["fees_status"],
                "outcome": nt["outcome"],
                "tags": nt["tags"],
                "notes": nt["notes"],
            }

        chronological_tape: List[Dict[str, Any]] = []
        if scope_info["scope_type"] == "session" and len(normalized_trades) <= 12:
            chronological_tape = [
                _public_trade_item(nt)
                for nt in sorted(normalized_trades, key=lambda x: (x["entry_time_et"], x["exit_time_et"]))
            ]

        top_tickers_best = [t for t in tickers_ranked if float(t.get("pnl", t.get("display_pnl", 0.0)) or 0.0) > 0][:5]
        top_tickers_worst = sorted(
            [t for t in tickers_ranked if float(t.get("pnl", t.get("display_pnl", 0.0)) or 0.0) < 0],
            key=lambda x: float(x.get("pnl", x.get("display_pnl", 0.0)) or 0.0),
        )[:5]

        return {
            "prompt_version": AI_PROMPT_SCHEMA_VERSION,
            "scope": scope_info,
            "headline": headline,
            "unit_r": {
                "value": unit_r,
                "symbol": unit_symbol,
                "label": unit_label,
            },
            "time_of_day": tod_buckets,
            "post_loss_tilt": tilt_summary,
            "hold_times": hold_summary,
            "fee_drag": fee_summary,
            "top_best_trades": [_public_trade_item(x) for x in winners_sorted[:cap_top]],
            "top_worst_trades": [_public_trade_item(x) for x in losers_sorted[:cap_top]],
            "chronological_tape": chronological_tape,
            "top_tickers_best": top_tickers_best,
            "top_tickers_worst": top_tickers_worst,
            "session_notes": session_notes_list,
        }

    # --------------------------------------------------------------------------
    # Strictly Read-Only Diagnostic Health & Tripwire Helpers (Support Bundles)
    # --------------------------------------------------------------------------

    def get_diagnostic_db_health(self, recent_imports_limit: int = 15) -> Dict[str, Any]:
        """Single-transaction `PRAGMA query_only=ON` aggregate health snapshot for Support Bundles.
        Returns exact non-financial counts, closed-enum source histograms, strict prefix-classified
        quarantine reasons, and sanitized recent `import_log` rows (zero tickers, dates of trades,
        P&L, account numbers, notes, `summary_json`, or raw file paths)."""
        lim = max(1, min(30, int(recent_imports_limit or 15)))
        wal_bucket = "0"
        try:
            wal_p = f"{self.db_path}-wal"
            if os.path.isfile(wal_p):
                wal_sz = int(os.path.getsize(wal_p))
                if wal_sz <= 0:
                    wal_bucket = "0"
                elif wal_sz < 1_048_576:
                    wal_bucket = "lt_1mb"
                elif wal_sz < 10_485_760:
                    wal_bucket = "1mb_to_10mb"
                elif wal_sz < 52_428_800:
                    wal_bucket = "10mb_to_50mb"
                else:
                    wal_bucket = "gt_50mb"
        except OSError:
            wal_bucket = "unknown"

        conn = self._connect()
        try:
            conn.execute("PRAGMA query_only = ON;")
            conn.execute("BEGIN;")
            ver_row = conn.execute("PRAGMA user_version;").fetchone()
            db_ver = int(ver_row[0] if ver_row else SCHEMA_VERSION)

            ex_cnt = int((conn.execute("SELECT COUNT(*) AS c FROM executions").fetchone() or {"c": 0})["c"] or 0)
            closed_cnt = int(
                (conn.execute("SELECT COUNT(*) AS c FROM trades WHERE status = 'CLOSED' AND is_excluded = 0").fetchone() or {"c": 0})["c"]
                or 0
            )
            open_cnt = int(
                (conn.execute("SELECT COUNT(*) AS c FROM trades WHERE status = 'OPEN' AND is_excluded = 0").fetchone() or {"c": 0})["c"]
                or 0
            )
            excl_cnt = int(
                (conn.execute("SELECT COUNT(*) AS c FROM trades WHERE is_excluded = 1").fetchone() or {"c": 0})["c"]
                or 0
            )
            q_cnt = int((conn.execute("SELECT COUNT(*) AS c FROM quarantined_fills").fetchone() or {"c": 0})["c"] or 0)
            ohlcv_days_cnt = int((conn.execute("SELECT COUNT(*) AS c FROM ohlcv_days").fetchone() or {"c": 0})["c"] or 0)

            src_counts: Dict[str, int] = {}
            for r in conn.execute("SELECT source, COUNT(*) AS c FROM executions GROUP BY source").fetchall():
                k = classify_import_source_strict(r["source"])
                src_counts[k] = src_counts.get(k, 0) + int(r["c"] or 0)

            today_et_diag = now_et_date_str()
            cutoff_2d_et = (dt.date.fromisoformat(today_et_diag) - dt.timedelta(days=2)).isoformat()
            wb_pair_row = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN has_csv = 1 AND has_api = 1 THEN 1 ELSE 0 END) AS paired_cnt,
                    SUM(CASE WHEN has_csv = 0 AND has_api = 1 THEN 1 ELSE 0 END) AS unpaired_api_cnt,
                    SUM(CASE WHEN has_csv = 0 AND has_api = 1 AND trade_date_et < ? THEN 1 ELSE 0 END) AS unpaired_older_2d_cnt
                  FROM (
                      SELECT e.exec_id, e.trade_date_et,
                             EXISTS (
                                 SELECT 1 FROM exec_aliases ac
                                  WHERE ac.exec_id = e.exec_id AND ac.source = 'webull_csv'
                             ) AS has_csv,
                             EXISTS (
                                 SELECT 1 FROM exec_aliases aa
                                  WHERE aa.exec_id = e.exec_id AND aa.source = 'webull_api'
                             ) AS has_api
                        FROM executions e
                       WHERE UPPER(e.account) LIKE 'WEBULL\\_%' ESCAPE '\\'
                         AND e.source != 'manual_expiry'
                  )
                """,
                (cutoff_2d_et,),
            ).fetchone()
            paired_wb_cnt = int((wb_pair_row["paired_cnt"] if wb_pair_row else 0) or 0)
            unpaired_wb_api_cnt = int((wb_pair_row["unpaired_api_cnt"] if wb_pair_row else 0) or 0)
            unpaired_wb_older_2d_cnt = int((wb_pair_row["unpaired_older_2d_cnt"] if wb_pair_row else 0) or 0)

            open_past_exp_cnt = 0
            for opt_r in conn.execute(
                """
                SELECT symbol, asset_type
                  FROM trades
                 WHERE status = 'OPEN'
                   AND exclude_reason != 'deleted'
                   AND asset_type = 'OPTION'
                """
            ).fetchall():
                exp_d = extract_canonical_option_expiry_date(opt_r["symbol"], opt_r["asset_type"])
                if exp_d is not None and exp_d < today_et_diag:
                    open_past_exp_cnt += 1

            open_flip_origin_cnt = int(
                (
                    conn.execute(
                        "SELECT COUNT(*) AS c FROM trades WHERE status = 'OPEN' AND exclude_reason != 'deleted' AND is_flip_origin = 1"
                    ).fetchone()
                    or {"c": 0}
                )["c"]
                or 0
            )
            manual_expiry_cnt = int(
                (
                    conn.execute(
                        "SELECT COUNT(*) AS c FROM executions WHERE source = 'manual_expiry'"
                    ).fetchone()
                    or {"c": 0}
                )["c"]
                or 0
            )
            healed_wb_row = conn.execute(
                "SELECT meta_value FROM journal_meta WHERE meta_key = 'webull_dedup_healed_total'"
            ).fetchone()
            try:
                healed_wb_total = int(healed_wb_row["meta_value"]) if healed_wb_row else 0
            except (TypeError, ValueError):
                healed_wb_total = 0

            # Closed Zero-PII 58-day Webull reconciliation telemetry (`[cutoff_58d_et .. yesterday_et]`)
            today_d_diag = dt.date.fromisoformat(today_et_diag)
            yesterday_et_diag = (today_d_diag - dt.timedelta(days=1)).isoformat()
            cutoff_58d_et_diag = (today_d_diag - dt.timedelta(days=57)).isoformat()
            wb_58d_rows = conn.execute(
                """
                SELECT e.exec_id, UPPER(e.account) AS account, e.exec_time_utc, e.trade_date_et,
                       e.symbol, e.underlying, e.asset_type, e.side, e.qty, e.price,
                       e.commission, e.fees, e.fees_status, e.raw_ref,
                       EXISTS (
                           SELECT 1 FROM exec_aliases ac
                            WHERE ac.exec_id = e.exec_id AND ac.source = 'webull_csv'
                       ) AS has_csv,
                       EXISTS (
                           SELECT 1 FROM exec_aliases aa
                            WHERE aa.exec_id = e.exec_id AND aa.source = 'webull_api'
                       ) AS has_api,
                       (
                           SELECT ac2.source_key FROM exec_aliases ac2
                            WHERE ac2.exec_id = e.exec_id AND ac2.source = 'webull_csv'
                            LIMIT 1
                       ) AS csv_source_key
                  FROM executions e
                 WHERE UPPER(e.account) LIKE 'WEBULL\\_%' ESCAPE '\\'
                   AND e.source != 'manual_expiry'
                   AND e.trade_date_et BETWEEN ? AND ?
                """,
                (cutoff_58d_et_diag, yesterday_et_diag),
            ).fetchall()

            active_api_wb_accts_diag = self._query_active_webull_api_accounts(conn)
            att_diag_row = conn.execute(
                "SELECT meta_value FROM journal_meta WHERE meta_key = 'webull_fee_attempted_dates_v1'"
            ).fetchone()
            now_epoch_diag = int(dt.datetime.now(dt.timezone.utc).timestamp())
            att_diag_parsed = parse_active_webull_fee_attempted_dates(
                att_diag_row["meta_value"] if att_diag_row else "",
                now_epoch_diag,
                verified_api_accounts=active_api_wb_accts_diag,
            )
            active_att_diag: Dict[str, Set[str]] = {
                a_u: set(d_map.keys()) for a_u, d_map in att_diag_parsed.items()
            }

            wb58_parsed: List[Dict[str, Any]] = []
            api_by_acct_date: Dict[Tuple[str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
            unpaired_api_by_acct_date: Dict[Tuple[str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
            unpaired_csv_by_acct_date: Dict[Tuple[str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
            api_by_date_all: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
            unpaired_csv_cells: Set[Tuple[str, str, str, str, str]] = set()
            unpaired_api_cells: Set[Tuple[str, str, str, str, str]] = set()
            csv_missing_placed_cnt = 0
            unpaired_csv_58d_cnt = 0
            unpaired_api_settled_58d_cnt = 0
            paired_missing_fee_cnt = 0
            missing_fee_rows_58d: List[Dict[str, Any]] = []
            missing_fee_acct_dates: Set[Tuple[str, str]] = set()

            for wr in wb_58d_rows:
                w_dt = _parse_utc_naive_dt_safe(wr["exec_time_utc"])
                has_c = bool(wr["has_csv"])
                has_a = bool(wr["has_api"])
                acct_u = str(wr["account"] or "").strip().upper()
                td_s = str(wr["trade_date_et"] or "").strip()
                sym_s = str(wr["symbol"] or "").strip()
                und_s = str(wr["underlying"] or "").strip()
                at_s = str(wr["asset_type"] or "").strip().upper()
                side_s = str(wr["side"] or "").strip().upper()
                qty_s = _canonical_wb_qty_str(wr["qty"])
                placed_s = _resolve_webull_placed_utc(wr["raw_ref"], wr["csv_source_key"])
                placed_dt = _parse_utc_naive_dt_safe(placed_s) if placed_s else None
                item_w = {
                    "exec_id": str(wr["exec_id"] or ""),
                    "account": acct_u,
                    "trade_date_et": td_s,
                    "exec_dt": w_dt,
                    "placed_dt": placed_dt,
                    "symbol": sym_s,
                    "underlying": und_s,
                    "asset_type": at_s,
                    "side": side_s,
                    "qty": qty_s,
                    "price": str(wr["price"] or ""),
                    "has_csv": has_c,
                    "has_api": has_a,
                    "has_ft_placed": _has_webull_placed_time_fallback(wr["raw_ref"]),
                    "has_ft_update": _has_webull_update_time_fallback(wr["raw_ref"]),
                }
                wb58_parsed.append(item_w)
                if has_c and placed_s is None:
                    csv_missing_placed_cnt += 1
                cell_k = (acct_u, sym_s, at_s, side_s, td_s)
                if has_c and not has_a:
                    unpaired_csv_58d_cnt += 1
                    unpaired_csv_cells.add(cell_k)
                    unpaired_csv_by_acct_date[(acct_u, td_s)].append(item_w)
                if has_a:
                    api_by_acct_date[(acct_u, td_s)].append(item_w)
                    api_by_date_all[td_s].append(item_w)
                    if not has_c:
                        unpaired_api_cells.add(cell_k)
                        if td_s <= cutoff_2d_et:
                            unpaired_api_settled_58d_cnt += 1
                is_missing_fee = (
                    str(wr["fees_status"] or "") != "final"
                    and wr["commission"] is None
                    and wr["fees"] is None
                )
                if is_missing_fee:
                    missing_fee_rows_58d.append(item_w)
                    missing_fee_acct_dates.add((acct_u, td_s))
                    if has_c and has_a:
                        paired_missing_fee_cnt += 1

            same_cell_both_unpaired_cnt = len(unpaired_csv_cells & unpaired_api_cells)
            api_only_no_unpaired_csv_cnt = sum(
                1
                for it in wb58_parsed
                if it["has_api"]
                and not it["has_csv"]
                and it["trade_date_et"] <= cutoff_2d_et
                and (it["account"], it["symbol"], it["asset_type"], it["side"], it["trade_date_et"])
                not in unpaired_csv_cells
            )
            for it in wb58_parsed:
                if it["has_api"] and not it["has_csv"]:
                    unpaired_api_by_acct_date[(it["account"], it["trade_date_et"])].append(it)

            attempted_locked_date_cnt = sum(
                1 for (a_u, td_s) in missing_fee_acct_dates if td_s in active_att_diag.get(a_u, set())
            )

            reason_counts: Dict[str, int] = {
                "paired_api_omitted_fee_count": 0,
                "equity_buy_zero_fee_candidate": 0,
                "same_day_time_delta_gt_60s": 0,
                "same_day_subpenny_5s_to_60s": 0,
                "same_day_value_delta_gt_tol": 0,
                "same_day_size_split_candidate": 0,
                "same_day_contract_or_side_mismatch": 0,
                "cross_account_twin_candidate": 0,
                "no_api_order_on_date": 0,
            }
            no_api_breakdown: Dict[str, int] = {
                "inactive_api_account_count": 0,
                "placed_before_58d_count": 0,
                "date_has_other_api_orders_count": 0,
                "age_ge_50d_zero_api_on_date_count": 0,
                "age_lt_50d_zero_api_on_date_count": 0,
            }
            subpenny_60s_gates: Dict[str, int] = {
                "csv_ft_placed_count": 0,
                "api_ft_update_count": 0,
                "api_missing_placed_count": 0,
                "unparseable_ts_count": 0,
                "p_diff_le_2s_count": 0,
                "p_diff_2s_to_5s_count": 0,
                "p_diff_gt_5s_count": 0,
                "e_diff_le_5s_count": 0,
                "e_diff_5s_to_60s_count": 0,
                "causality_csv_lt_api_placed_count": 0,
                "causality_api_lt_csv_placed_count": 0,
                "deg_60s_one_to_one_count": 0,
                "deg_60s_ambiguous_count": 0,
                "settled_2d_count": 0,
                "past_expiry_option_count": 0,
            }

            def _record_no_api_reason(r_row: Dict[str, Any], has_other_api_on_date: bool) -> None:
                reason_counts["no_api_order_on_date"] += 1
                a_key = r_row["account"]
                if a_key not in active_api_wb_accts_diag:
                    no_api_breakdown["inactive_api_account_count"] += 1
                    return
                pl_dt = r_row.get("placed_dt")
                if pl_dt is not None:
                    pl_et_s = utc_naive_to_et(pl_dt).date().isoformat()
                    if pl_et_s < cutoff_58d_et_diag:
                        no_api_breakdown["placed_before_58d_count"] += 1
                        return
                if has_other_api_on_date:
                    no_api_breakdown["date_has_other_api_orders_count"] += 1
                    return
                try:
                    td_d = dt.date.fromisoformat(r_row["trade_date_et"])
                    age_days = (today_d_diag - td_d).days
                except Exception:
                    age_days = 0
                if age_days >= 50:
                    no_api_breakdown["age_ge_50d_zero_api_on_date_count"] += 1
                else:
                    no_api_breakdown["age_lt_50d_zero_api_on_date_count"] += 1

            for r_m in missing_fee_rows_58d:
                if r_m["has_api"]:
                    if r_m["asset_type"] == "EQUITY" and r_m["side"] == "BUY":
                        reason_counts["equity_buy_zero_fee_candidate"] += 1
                    else:
                        reason_counts["paired_api_omitted_fee_count"] += 1
                    continue

                acct_u = r_m["account"]
                td_s = r_m["trade_date_et"]
                r_dt = r_m["exec_dt"]
                acct_apis = api_by_acct_date.get((acct_u, td_s), [])
                unp_apis = unpaired_api_by_acct_date.get((acct_u, td_s), [])

                def _has_cross_acct_twin() -> bool:
                    for oa in api_by_date_all.get(td_s, []):
                        if oa["account"] == acct_u:
                            continue
                        if (
                            oa["symbol"] == r_m["symbol"]
                            and oa["asset_type"] == r_m["asset_type"]
                            and oa["side"] == r_m["side"]
                            and oa["qty"] == r_m["qty"]
                        ):
                            if r_dt is None or oa["exec_dt"] is None or abs((oa["exec_dt"] - r_dt).total_seconds()) <= 3600.0:
                                return True
                    return False

                if not acct_apis:
                    if _has_cross_acct_twin():
                        reason_counts["cross_account_twin_candidate"] += 1
                    else:
                        _record_no_api_reason(r_m, False)
                    continue

                same_cell_qty = [
                    a
                    for a in unp_apis
                    if a["symbol"] == r_m["symbol"]
                    and a["asset_type"] == r_m["asset_type"]
                    and a["side"] == r_m["side"]
                    and a["qty"] == r_m["qty"]
                ]
                if same_cell_qty:
                    price_matched = [
                        a
                        for a in same_cell_qty
                        if _prices_match_ulp(r_m["price"], a["price"], min_scale=4)
                        or _webull_prices_match_placed_tier(r_m["price"], a["price"], True, False)
                    ]
                    if price_matched:
                        paired_diffs = [
                            (abs((a["exec_dt"] - r_dt).total_seconds()), a)
                            for a in price_matched
                            if r_dt is not None and a["exec_dt"] is not None
                        ]
                        if not paired_diffs:
                            reason_counts["same_day_subpenny_5s_to_60s"] += 1
                            subpenny_60s_gates["unparseable_ts_count"] += 1
                            if r_m["has_ft_placed"]:
                                subpenny_60s_gates["csv_ft_placed_count"] += 1
                            best_unp_a = min(price_matched, key=lambda a: a["exec_id"])
                            if best_unp_a["has_ft_update"]:
                                subpenny_60s_gates["api_ft_update_count"] += 1
                            if best_unp_a["placed_dt"] is None:
                                subpenny_60s_gates["api_missing_placed_count"] += 1
                            if td_s <= cutoff_2d_et:
                                subpenny_60s_gates["settled_2d_count"] += 1
                            if r_m["asset_type"] == "OPTION":
                                exp_d_unp = extract_canonical_option_expiry_date(r_m["symbol"], r_m["asset_type"])
                                if exp_d_unp is not None and exp_d_unp < today_et_diag:
                                    subpenny_60s_gates["past_expiry_option_count"] += 1
                        else:
                            min_diff, best_a = min(paired_diffs, key=lambda pair: (pair[0], pair[1]["exec_id"]))
                            if min_diff > 60.0:
                                reason_counts["same_day_time_delta_gt_60s"] += 1
                            else:
                                reason_counts["same_day_subpenny_5s_to_60s"] += 1
                                if r_m["has_ft_placed"]:
                                    subpenny_60s_gates["csv_ft_placed_count"] += 1
                                if best_a["has_ft_update"]:
                                    subpenny_60s_gates["api_ft_update_count"] += 1
                                if best_a["placed_dt"] is None:
                                    subpenny_60s_gates["api_missing_placed_count"] += 1
                                if r_m["placed_dt"] is not None and best_a["placed_dt"] is not None:
                                    pd_s = abs((r_m["placed_dt"] - best_a["placed_dt"]).total_seconds())
                                    if pd_s <= 2.0:
                                        subpenny_60s_gates["p_diff_le_2s_count"] += 1
                                    elif pd_s <= 5.0:
                                        subpenny_60s_gates["p_diff_2s_to_5s_count"] += 1
                                    else:
                                        subpenny_60s_gates["p_diff_gt_5s_count"] += 1
                                if min_diff <= 5.0:
                                    subpenny_60s_gates["e_diff_le_5s_count"] += 1
                                else:
                                    subpenny_60s_gates["e_diff_5s_to_60s_count"] += 1
                                if best_a["placed_dt"] is not None and (r_dt - best_a["placed_dt"]).total_seconds() < -2.0:
                                    subpenny_60s_gates["causality_csv_lt_api_placed_count"] += 1
                                if r_m["placed_dt"] is not None and (best_a["exec_dt"] - r_m["placed_dt"]).total_seconds() < -2.0:
                                    subpenny_60s_gates["causality_api_lt_csv_placed_count"] += 1
                                a_within_60 = [a for d_s, a in paired_diffs if d_s <= 60.0]
                                c_within_60 = [
                                    c
                                    for c in unpaired_csv_by_acct_date.get((acct_u, td_s), [])
                                    if c["symbol"] == r_m["symbol"]
                                    and c["asset_type"] == r_m["asset_type"]
                                    and c["side"] == r_m["side"]
                                    and c["qty"] == r_m["qty"]
                                    and c["exec_dt"] is not None
                                    and abs((c["exec_dt"] - best_a["exec_dt"]).total_seconds()) <= 60.0
                                    and (
                                        _prices_match_ulp(c["price"], best_a["price"], min_scale=4)
                                        or _webull_prices_match_placed_tier(c["price"], best_a["price"], True, False)
                                    )
                                ]
                                if len(a_within_60) == 1 and len(c_within_60) == 1:
                                    subpenny_60s_gates["deg_60s_one_to_one_count"] += 1
                                else:
                                    subpenny_60s_gates["deg_60s_ambiguous_count"] += 1
                                if td_s <= cutoff_2d_et:
                                    subpenny_60s_gates["settled_2d_count"] += 1
                                if r_m["asset_type"] == "OPTION":
                                    exp_d_s = extract_canonical_option_expiry_date(r_m["symbol"], r_m["asset_type"])
                                    if exp_d_s is not None and exp_d_s < today_et_diag:
                                        subpenny_60s_gates["past_expiry_option_count"] += 1
                    else:
                        reason_counts["same_day_value_delta_gt_tol"] += 1
                    continue

                same_cell_diff_qty = [
                    a
                    for a in unp_apis
                    if a["symbol"] == r_m["symbol"]
                    and a["asset_type"] == r_m["asset_type"]
                    and a["side"] == r_m["side"]
                    and a["qty"] != r_m["qty"]
                ]
                if same_cell_diff_qty:
                    reason_counts["same_day_size_split_candidate"] += 1
                    continue

                same_und_or_sym = [
                    a
                    for a in unp_apis
                    if a["symbol"] == r_m["symbol"]
                    or a["underlying"] == r_m["underlying"]
                    or (
                        r_m["asset_type"] == "OPTION"
                        and a["asset_type"] == "OPTION"
                        and r_m["underlying"]
                        and a["underlying"]
                        and (
                            a["underlying"].startswith(r_m["underlying"])
                            or r_m["underlying"].startswith(a["underlying"])
                        )
                    )
                ]
                if same_und_or_sym:
                    reason_counts["same_day_contract_or_side_mismatch"] += 1
                    continue

                if _has_cross_acct_twin():
                    reason_counts["cross_account_twin_candidate"] += 1
                else:
                    _record_no_api_reason(r_m, True)

            wb_reconciliation_58d = {
                "missing_fee_date_count": len(missing_fee_acct_dates),
                "missing_fee_exec_count": len(missing_fee_rows_58d),
                "csv_missing_placed_count": csv_missing_placed_cnt,
                "unpaired_csv_58d_count": unpaired_csv_58d_cnt,
                "unpaired_api_settled_58d_count": unpaired_api_settled_58d_cnt,
                "paired_missing_fee_count": paired_missing_fee_cnt,
                "attempted_locked_date_count": attempted_locked_date_cnt,
                "same_cell_both_unpaired_count": same_cell_both_unpaired_cnt,
                "api_only_no_unpaired_csv_in_cell_count": api_only_no_unpaired_csv_cnt,
                "missing_fee_reason_counts": reason_counts,
                "no_api_breakdown": no_api_breakdown,
                "subpenny_60s_gates": subpenny_60s_gates,
            }

            q_grouped: Dict[Tuple[str, str], int] = {}
            for r in conn.execute(
                "SELECT source, reason, COUNT(*) AS c FROM quarantined_fills GROUP BY source, reason"
            ).fetchall():
                s_code = classify_import_source_strict(r["source"])
                r_code = classify_quarantine_reason_strict(r["reason"])
                q_grouped[(s_code, r_code)] = q_grouped.get((s_code, r_code), 0) + int(r["c"] or 0)
            quarantine_reasons = [
                {"source": sk, "reason_code": rk, "count": cnt}
                for (sk, rk), cnt in sorted(q_grouped.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1]))
            ]

            recent_imports: List[Dict[str, Any]] = []
            for r in conn.execute(
                """
                SELECT timestamp_utc, source, target_ref, files_scanned,
                       new_fills, skipped_fills, upgraded_fills, warnings_count, trades_built
                FROM import_log
                ORDER BY import_id DESC
                LIMIT ?
                """,
                (lim,),
            ).fetchall():
                recent_imports.append(
                    {
                        "ts_utc": str(r["timestamp_utc"] or "")[:32],
                        "source": classify_import_source_strict(r["source"]),
                        "target_kind": classify_import_target_kind(r["target_ref"]),
                        "files_scanned": int(r["files_scanned"] or 0),
                        "new_fills": int(r["new_fills"] or 0),
                        "skipped_fills": int(r["skipped_fills"] or 0),
                        "upgraded_fills": int(r["upgraded_fills"] or 0),
                        "warnings_count": int(r["warnings_count"] or 0),
                        "trades_built": int(r["trades_built"] or 0),
                    }
                )
            conn.execute("ROLLBACK;")
        finally:
            conn.close()

        return {
            "db_schema_version": db_ver,
            "wal_size_bucket": wal_bucket,
            "executions_count": ex_cnt,
            "closed_trades_count": closed_cnt,
            "open_trades_count": open_cnt,
            "excluded_trades_count": excl_cnt,
            "quarantined_count": q_cnt,
            "ohlcv_days_count": ohlcv_days_cnt,
            "executions_by_source": src_counts,
            "paired_webull_cross_source_count": paired_wb_cnt,
            "unpaired_webull_api_count": unpaired_wb_api_cnt,
            "unpaired_webull_older_than_2d_count": unpaired_wb_older_2d_cnt,
            "open_past_expiry_options_count": open_past_exp_cnt,
            "open_flip_origin_count": open_flip_origin_cnt,
            "manual_expiry_count": manual_expiry_cnt,
            "healed_webull_twins_total": healed_wb_total,
            "wb_reconciliation_58d": wb_reconciliation_58d,
            "quarantine_reasons": quarantine_reasons,
            "recent_imports": recent_imports,
        }

    def get_tripwire_identifiers(self) -> Dict[str, List[str]]:
        """Read-only `PRAGMA query_only=ON` helper returning distinct symbols and accounts from
        local SQLite for server-side redaction verification (NEVER serialized into any bundle)."""
        syms: set[str] = set()
        accts: set[str] = set()
        conn = self._connect()
        try:
            conn.execute("PRAGMA query_only = ON;")
            conn.execute("BEGIN;")
            for sql_q in (
                "SELECT DISTINCT symbol, underlying, account FROM executions",
                "SELECT DISTINCT symbol, '' AS underlying, account FROM quarantined_fills",
            ):
                for r in conn.execute(sql_q).fetchall():
                    for col in ("symbol", "underlying"):
                        val = str(r[col] or "").strip()
                        if val:
                            syms.add(val)
                    ac = str(r["account"] or "").strip()
                    if ac:
                        accts.add(ac)
            conn.execute("ROLLBACK;")
        finally:
            conn.close()
        return {
            "symbols": sorted(syms),
            "accounts": sorted(accts),
        }

    def get_page_size(self) -> int:
        """Returns the current SQLite `PRAGMA page_size` of this database (default 4096)."""
        conn = self._connect()
        try:
            row = conn.execute("PRAGMA page_size;").fetchone()
            ps = int(row[0]) if row and row[0] else 4096
            return ps if (512 <= ps <= 65536 and (ps & (ps - 1)) == 0) else 4096
        finally:
            conn.close()

    def get_data_epoch(self) -> str:
        """Pure read-only lookup of the current `data_epoch` stored in `journal_meta`."""
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._connect()
            row = conn.execute(
                "SELECT meta_value FROM journal_meta WHERE meta_key = 'data_epoch'"
            ).fetchone()
            return str(row["meta_value"] or "").strip() if row else ""
        except sqlite3.OperationalError as exc:
            low_e = str(exc).lower()
            if "no such table" in low_e:
                return ""
            if "locked" in low_e or "busy" in low_e:
                raise JournalDBBusyError("Database is currently busy reading data epoch.") from exc
            raise
        finally:
            if conn is not None:
                conn.close()

    def get_or_init_data_epoch(self) -> str:
        """Returns the current opaque `data_epoch` token stored in `journal_meta`, initializing one
        on first boot if absent. Rotated atomically on every `.pnlbak` restore so stale open browser
        tabs fail closed with HTTP 409 instead of overwriting restored notes or overrides."""
        with self._write_lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT meta_value FROM journal_meta WHERE meta_key = 'data_epoch'"
                ).fetchone()
                if row and str(row["meta_value"] or "").strip():
                    return str(row["meta_value"]).strip()
                new_epoch = secrets.token_hex(12)
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    row2 = conn.execute(
                        "SELECT meta_value FROM journal_meta WHERE meta_key = 'data_epoch'"
                    ).fetchone()
                    if row2 and str(row2["meta_value"] or "").strip():
                        val = str(row2["meta_value"]).strip()
                        conn.execute("COMMIT;")
                        return val
                    conn.execute(
                        "INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc) VALUES ('data_epoch', ?, ?)",
                        (new_epoch, now_utc_iso()),
                    )
                    conn.execute("COMMIT;")
                    return new_epoch
                except Exception:
                    try:
                        if conn.in_transaction:
                            conn.execute("ROLLBACK;")
                    except Exception:
                        pass
                    raise
            finally:
                conn.close()

    def rotate_data_epoch(self, conn: Optional[sqlite3.Connection] = None) -> str:
        """Mints and persists a fresh `data_epoch` token distinct from any existing value."""
        with self._write_lock:
            own_conn = conn is None
            c = self._connect() if own_conn else conn
            assert c is not None
            try:
                old_row = c.execute(
                    "SELECT meta_value FROM journal_meta WHERE meta_key = 'data_epoch'"
                ).fetchone()
                old_val = str(old_row[0] or "").strip() if old_row else ""
                new_epoch = secrets.token_hex(12)
                while new_epoch == old_val:
                    new_epoch = secrets.token_hex(12)
                manage_tx = not c.in_transaction
                if manage_tx:
                    c.execute("BEGIN IMMEDIATE;")
                try:
                    c.execute(
                        "INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc) VALUES ('data_epoch', ?, ?)",
                        (new_epoch, now_utc_iso()),
                    )
                    c.execute(
                        "DELETE FROM journal_meta WHERE meta_key = 'broker_sync_watermarks_v1'"
                    )
                    if manage_tx:
                        c.execute("COMMIT;")
                except Exception:
                    if manage_tx:
                        try:
                            if c.in_transaction:
                                c.execute("ROLLBACK;")
                        except Exception:
                            pass
                    raise
                return new_epoch
            finally:
                if own_conn:
                    c.close()

    def resolve_adaptive_auto_sync_plan(
        self,
        accounts: Sequence[str],
        *,
        today_et_str: str,
        app_version: str = "",
    ) -> Dict[str, Any]:
        """Computes the minimal safe startup Auto-Sync lookback (`1..7` ET days) and per-account
        working-order floor (`open_floor_et`) from SQLite `broker_sync_watermarks_v1` plus a single
        `idx_exec_date`-backed 7-day provisional/NULL-fee query."""
        today_d = dt.date.fromisoformat(str(today_et_str).strip())
        floor_7d = today_d - dt.timedelta(days=6)
        floor_14d = today_d - dt.timedelta(days=14)
        floor_7d_str = floor_7d.isoformat()
        floor_14d_str = floor_14d.isoformat()
        today_str = today_d.isoformat()
        app_ver_norm = str(app_version or "").strip()

        norm_accounts: List[str] = []
        seen_norm: Set[str] = set()
        for a_raw in accounts:
            a_u = str(a_raw or "").strip().upper()
            if a_u and a_u not in seen_norm:
                seen_norm.add(a_u)
                norm_accounts.append(a_u)

        if not norm_accounts:
            return {
                "lookback_days": 7,
                "per_account_days": {},
                "per_account_open_floor_et": {},
            }

        conn = self._connect()
        try:
            conn.execute("PRAGMA query_only = ON;")
            conn.execute("BEGIN;")
            ep_row = conn.execute(
                "SELECT meta_value FROM journal_meta WHERE meta_key = 'data_epoch'"
            ).fetchone()
            cur_epoch = str(ep_row["meta_value"] or "").strip() if ep_row else ""

            wm_by_acct: Dict[str, Dict[str, Any]] = {}
            wm_row = conn.execute(
                "SELECT meta_value FROM journal_meta WHERE meta_key = 'broker_sync_watermarks_v1'"
            ).fetchone()
            if wm_row and wm_row["meta_value"]:
                try:
                    raw_wm = json.loads(str(wm_row["meta_value"]))
                except Exception:
                    raw_wm = None
                if isinstance(raw_wm, dict):
                    for k_raw, v_raw in raw_wm.items():
                        k_u = str(k_raw or "").strip().upper()
                        if k_u and isinstance(v_raw, dict):
                            wm_by_acct[k_u] = v_raw

            prov_rows = conn.execute(
                """
                SELECT account, trade_date_et
                  FROM executions
                 WHERE trade_date_et >= ?
                   AND trade_date_et <= ?
                   AND source != 'manual_expiry'
                   AND (
                         fees_status = 'provisional'
                      OR (
                           (commission IS NULL OR fees IS NULL)
                       AND COALESCE(fees_status, '') != 'final'
                         )
                       )
                """,
                (floor_7d_str, today_str),
            ).fetchall()

            prov_dates_by_acct: Dict[str, Set[str]] = collections.defaultdict(set)
            for pr in prov_rows:
                a_u = str(pr["account"] or "").strip().upper()
                if a_u not in seen_norm:
                    continue
                d_p = _parse_iso_date_safe(pr["trade_date_et"])
                if d_p is not None and floor_7d <= d_p <= today_d:
                    prov_dates_by_acct[a_u].add(d_p.isoformat())
        finally:
            try:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
            except Exception:
                pass
            conn.close()

        per_account_days: Dict[str, int] = {}
        per_account_open_floor_et: Dict[str, str] = {}
        for acct in norm_accounts:
            wm = wm_by_acct.get(acct)
            same_epoch = bool(wm and cur_epoch and str(wm.get("data_epoch") or "").strip() == cur_epoch)

            open_floor_val = ""
            if same_epoch and wm is not None:
                of_d = _parse_iso_date_safe(wm.get("open_floor_et"))
                if of_d is not None and floor_14d <= of_d <= today_d:
                    open_floor_val = of_d.isoformat()
            per_account_open_floor_et[acct] = open_floor_val

            clean_d = _parse_iso_date_safe(wm.get("clean_through_et")) if (same_epoch and wm is not None) else None
            if (
                wm is None
                or not same_epoch
                or bool(wm.get("dirty"))
                or (app_ver_norm and str(wm.get("app_ver") or "").strip() != app_ver_norm)
                or clean_d is None
                or not (floor_7d <= clean_d <= today_d)
            ):
                per_account_days[acct] = 7
                continue

            raw_tried = wm.get("settled_tried_dates")
            tried_set = (
                {str(x).strip() for x in raw_tried if str(x or "").strip()}
                if isinstance(raw_tried, list)
                else set()
            )
            untried_prov = prov_dates_by_acct.get(acct, set()) - tried_set
            candidates: List[dt.date] = [clean_d]
            if untried_prov:
                candidates.append(dt.date.fromisoformat(min(untried_prov)))
            pend_d = _parse_iso_date_safe(wm.get("pending_from_et"))
            if pend_d is not None and floor_7d <= pend_d <= today_d:
                candidates.append(pend_d)
            reach_d = max(floor_7d, min(today_d, min(candidates)))
            per_account_days[acct] = max(1, min(7, (today_d - reach_d).days + 1))

        return {
            "lookback_days": max(per_account_days.values()) if per_account_days else 7,
            "per_account_days": per_account_days,
            "per_account_open_floor_et": per_account_open_floor_et,
        }

    def record_broker_sync_watermarks(
        self,
        *,
        attempted_accounts: Sequence[str],
        clean_accounts: Sequence[str],
        start_et_str: str,
        sync_started_et: str,
        sync_started_utc: str,
        days_clamped: int,
        app_version: str = "",
        pending_from_by_acct: Optional[Dict[str, str]] = None,
        obs_open_floor_by_acct: Optional[Dict[str, str]] = None,
        scanned_open_floor_by_acct: Optional[Dict[str, str]] = None,
    ) -> None:
        """Atomically updates `broker_sync_watermarks_v1` in `journal_meta` for strictly the
        broker accounts attempted in a non-backfill sync."""
        norm_attempted: List[str] = []
        seen_att: Set[str] = set()
        for a_raw in attempted_accounts:
            a_u = str(a_raw or "").strip().upper()
            if a_u and a_u not in seen_att:
                seen_att.add(a_u)
                norm_attempted.append(a_u)
        if not norm_attempted:
            return

        clean_set = {str(a).strip().upper() for a in clean_accounts if str(a or "").strip()}
        pend_map = {
            str(k).strip().upper(): str(v or "").strip()
            for k, v in (pending_from_by_acct or {}).items()
            if str(k or "").strip()
        }
        obs_open_map = {
            str(k).strip().upper(): str(v or "").strip()
            for k, v in (obs_open_floor_by_acct or {}).items()
            if str(k or "").strip()
        }
        scanned_open_map = {
            str(k).strip().upper(): str(v or "").strip()
            for k, v in (scanned_open_floor_by_acct or {}).items()
            if str(k or "").strip()
        }

        sync_d = dt.date.fromisoformat(str(sync_started_et).strip())
        start_d = dt.date.fromisoformat(str(start_et_str).strip())
        sync_et = sync_d.isoformat()
        start_et = start_d.isoformat()
        floor_7d_d = sync_d - dt.timedelta(days=6)
        floor_7d_str = floor_7d_d.isoformat()
        floor_14d_str = (sync_d - dt.timedelta(days=14)).isoformat()
        settled_cutoff_d = _subtract_weekdays(sync_d, 2)
        days_c = max(1, int(days_clamped))
        app_ver_norm = str(app_version or "").strip()
        ts_utc = str(sync_started_utc or "").strip() or now_utc_iso()

        with self._write_lock:
            cur_epoch = self.get_or_init_data_epoch()
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                wm_row = conn.execute(
                    "SELECT meta_value FROM journal_meta WHERE meta_key = 'broker_sync_watermarks_v1'"
                ).fetchone()
                raw_doc: Dict[str, Any] = {}
                if wm_row and wm_row["meta_value"]:
                    try:
                        parsed = json.loads(str(wm_row["meta_value"]))
                        if isinstance(parsed, dict):
                            raw_doc = parsed
                    except Exception:
                        raw_doc = {}

                # Prune stale entries from mismatched `data_epoch` when touched
                wm_doc: Dict[str, Dict[str, Any]] = {}
                for k_raw, v_raw in raw_doc.items():
                    k_u = str(k_raw or "").strip().upper()
                    if (
                        k_u
                        and isinstance(v_raw, dict)
                        and str(v_raw.get("data_epoch") or "").strip() == cur_epoch
                    ):
                        wm_doc[k_u] = dict(v_raw)

                for acct in norm_attempted:
                    prev = wm_doc.get(acct) or {}

                    prev_pend_d = _parse_iso_date_safe(prev.get("pending_from_et"))
                    prev_pend = (
                        prev_pend_d.isoformat()
                        if (prev_pend_d is not None and floor_7d_str <= prev_pend_d.isoformat() <= sync_et)
                        else ""
                    )
                    obs_pend_d = _parse_iso_date_safe(pend_map.get(acct, ""))
                    obs_pend = (
                        obs_pend_d.isoformat()
                        if (obs_pend_d is not None and floor_7d_str <= obs_pend_d.isoformat() <= sync_et)
                        else ""
                    )
                    if acct in clean_set:
                        prev_pend_carried = prev_pend if (prev_pend and prev_pend < start_et) else ""
                    else:
                        prev_pend_carried = prev_pend
                    pend_cands = [x for x in (prev_pend_carried, obs_pend) if x]
                    next_pending = min(pend_cands) if pend_cands else ""

                    prev_open_d = _parse_iso_date_safe(prev.get("open_floor_et"))
                    prev_open = (
                        prev_open_d.isoformat()
                        if (prev_open_d is not None and floor_14d_str <= prev_open_d.isoformat() <= sync_et)
                        else ""
                    )
                    obs_open_d = _parse_iso_date_safe(obs_open_map.get(acct, ""))
                    obs_open = (
                        max(floor_14d_str, min(sync_et, obs_open_d.isoformat()))
                        if obs_open_d is not None
                        else ""
                    )
                    scanned_floor_d = _parse_iso_date_safe(scanned_open_map.get(acct, ""))
                    scanned_floor = scanned_floor_d.isoformat() if scanned_floor_d is not None else ""
                    if scanned_floor and not prev_pend_carried:
                        prev_open_carried = prev_open if (prev_open and prev_open < scanned_floor) else ""
                        open_cands = [x for x in (prev_open_carried, obs_open) if x]
                    else:
                        open_cands = [x for x in (prev_open, obs_open) if x]
                    next_open_floor = min(open_cands) if open_cands else ""

                    prev_tried: Set[str] = set()
                    raw_prev_tried = prev.get("settled_tried_dates")
                    if isinstance(raw_prev_tried, list):
                        for d_item in raw_prev_tried:
                            d_p = _parse_iso_date_safe(d_item)
                            if d_p is not None:
                                d_iso = d_p.isoformat()
                                if floor_7d_str <= d_iso <= sync_et:
                                    prev_tried.add(d_iso)

                    if acct not in clean_set:
                        wm_doc[acct] = {
                            "clean_through_et": str(prev.get("clean_through_et") or ""),
                            "clean_through_ts_utc": str(prev.get("clean_through_ts_utc") or ""),
                            "data_epoch": cur_epoch,
                            "app_ver": str(prev.get("app_ver") or ""),
                            "dirty": True,
                            "settled_tried_dates": sorted(prev_tried),
                            "pending_from_et": next_pending,
                            "open_floor_et": next_open_floor,
                        }
                        continue

                    prev_clean_d = _parse_iso_date_safe(prev.get("clean_through_et"))
                    prev_clean_str = prev_clean_d.isoformat() if prev_clean_d is not None else ""
                    prev_valid = bool(
                        prev
                        and not bool(prev.get("dirty"))
                        and (not app_ver_norm or str(prev.get("app_ver") or "").strip() == app_ver_norm)
                        and prev_clean_d is not None
                    )

                    tried_dates: Set[str] = set(prev_tried)
                    cov_start = max(floor_7d_d, start_d)
                    if cov_start <= settled_cutoff_d:
                        cur_td = cov_start
                        while cur_td <= settled_cutoff_d:
                            tried_dates.add(cur_td.isoformat())
                            cur_td += dt.timedelta(days=1)

                    if days_c >= 7 or start_et <= floor_7d_str:
                        wm_doc[acct] = {
                            "clean_through_et": sync_et,
                            "clean_through_ts_utc": ts_utc,
                            "data_epoch": cur_epoch,
                            "app_ver": app_ver_norm,
                            "dirty": False,
                            "settled_tried_dates": sorted(tried_dates),
                            "pending_from_et": next_pending,
                            "open_floor_et": next_open_floor,
                        }
                    elif prev_valid and start_et <= prev_clean_str <= sync_et:
                        wm_doc[acct] = {
                            "clean_through_et": max(prev_clean_str, sync_et),
                            "clean_through_ts_utc": ts_utc,
                            "data_epoch": cur_epoch,
                            "app_ver": app_ver_norm,
                            "dirty": False,
                            "settled_tried_dates": sorted(tried_dates),
                            "pending_from_et": next_pending,
                            "open_floor_et": next_open_floor,
                        }
                    else:
                        wm_doc[acct] = {
                            "clean_through_et": str(prev.get("clean_through_et") or ""),
                            "clean_through_ts_utc": str(prev.get("clean_through_ts_utc") or ""),
                            "data_epoch": cur_epoch,
                            "app_ver": str(prev.get("app_ver") or ""),
                            "dirty": bool(prev.get("dirty", False)),
                            "settled_tried_dates": sorted(tried_dates),
                            "pending_from_et": next_pending,
                            "open_floor_et": next_open_floor,
                        }

                conn.execute(
                    """
                    INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc)
                    VALUES ('broker_sync_watermarks_v1', ?, ?)
                    """,
                    (json.dumps(wm_doc, separators=(",", ":")), ts_utc),
                )
                conn.execute("COMMIT;")
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
            finally:
                conn.close()

    def create_backup_file(self, dest_path: str, **kwargs: Any) -> Dict[str, Any]:
        """Convenience wrapper around `write_journal_backup_file(self, dest_path, **kwargs)`."""
        return write_journal_backup_file(self, dest_path, **kwargs)

    def peek_support_tester_id(self) -> Optional[str]:
        """Pure read-only lookup of the persisted anonymous `support_tester_id` in `journal_meta`.
        Used by `GET /api/settings` so GET requests never perform SQLite writes."""
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._connect()
            row = conn.execute(
                "SELECT meta_value FROM journal_meta WHERE meta_key = 'support_tester_id'"
            ).fetchone()
            if row is None:
                return None
            val = str(row["meta_value"] or "").strip().lower()
            return val if _SUPPORT_TESTER_ID_RE.fullmatch(val) else None
        except sqlite3.OperationalError as exc:
            low_e = str(exc).lower()
            if "no such table" in low_e:
                return None
            if "locked" in low_e or "busy" in low_e:
                raise JournalDBBusyError("Database is currently busy reading support tester ID.") from exc
            raise
        finally:
            if conn is not None:
                conn.close()

    def get_or_init_support_tester_id(
        self, candidate_fn: Optional[Callable[[], Optional[str]]] = None
    ) -> str:
        """Returns the persistent anonymous 6..8-hex `support_tester_id` from `journal_meta`,
        initializing it once on first use (optionally adopting a valid Enforcer ID via
        `candidate_fn` invoked strictly outside SQLite locks). Raises `JournalDBBusyError`
        if the database is locked — NEVER falls back to an uncommitted ephemeral ID."""
        existing = self.peek_support_tester_id()
        if existing is not None:
            return existing

        cand_val = ""
        if callable(candidate_fn):
            try:
                raw_cand = candidate_fn()
                if isinstance(raw_cand, str):
                    cand_val = raw_cand.strip().lower()
            except Exception:
                cand_val = ""

        if _SUPPORT_TESTER_ID_RE.fullmatch(cand_val):
            chosen, source = cand_val, "enforcer"
        else:
            chosen, source = os.urandom(3).hex(), "generated"

        if not self._write_lock.acquire(timeout=2.0):
            raise JournalDBBusyError(
                "Database is currently busy initializing support tester ID. Please retry."
            )
        try:
            conn: Optional[sqlite3.Connection] = None
            try:
                conn = self._connect()
                conn.execute("PRAGMA busy_timeout = 2000;")
                conn.execute("BEGIN IMMEDIATE;")
                row2 = conn.execute(
                    "SELECT meta_value FROM journal_meta WHERE meta_key = 'support_tester_id'"
                ).fetchone()
                if row2 is not None:
                    winner = str(row2["meta_value"] or "").strip().lower()
                    if _SUPPORT_TESTER_ID_RE.fullmatch(winner):
                        conn.execute("COMMIT;")
                        return winner
                ts_now = now_utc_iso()
                conn.execute(
                    "INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc) VALUES ('support_tester_id', ?, ?)",
                    (chosen, ts_now),
                )
                conn.execute(
                    "INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc) VALUES ('support_tester_id_source', ?, ?)",
                    (source, ts_now),
                )
                conn.execute("COMMIT;")
                return chosen
            except sqlite3.OperationalError as exc:
                if conn is not None:
                    try:
                        if conn.in_transaction:
                            conn.execute("ROLLBACK;")
                    except Exception:
                        pass
                low_e = str(exc).lower()
                if "locked" in low_e or "busy" in low_e:
                    raise JournalDBBusyError(
                        "Database is currently locked while initializing support tester ID. Please retry."
                    ) from exc
                raise
            except Exception:
                if conn is not None:
                    try:
                        if conn.in_transaction:
                            conn.execute("ROLLBACK;")
                    except Exception:
                        pass
                raise
            finally:
                if conn is not None:
                    conn.close()
        finally:
            self._write_lock.release()


_SUPPORT_TESTER_ID_RE = re.compile(r"^[a-f0-9]{6,8}$")


DIAG_ALLOWED_SOURCES = frozenset(
    {
        "tos_csv",
        "webull_csv",
        "mixed_csv",
        "schwab_api",
        "schwab_tx",
        "schwab_orders",
        "webull_api",
        "fifo_engine",
        "manual_expiry",
    }
)

DIAG_ALLOWED_QUARANTINE_REASONS = frozenset(
    {
        "orphan_close_without_prior_open",
        "orphan_excess_close_exceeded_open_qty",
        "unsupported_asset_type",
        "webull_unrecognized_side",
        "webull_unrecognized_symbol",
        "webull_multi_leg_no_leg_price",
        "webull_invalid_qty",
        "webull_invalid_price",
        "webull_unparseable_time",
        "webull_missing_symbol",
        "unsupported_option_symbol",
        "unrecognized_symbol",
        "invalid_qty",
        "invalid_price",
    }
)

_SYNC_TARGET_REF_RE = re.compile(r"^(schwab|webull)_sync_([1-9]|[1-4][0-9]|5[0-8])d$")


def classify_import_source_strict(raw_source: Any) -> str:
    s = str(raw_source or "").strip().lower()
    return s if s in DIAG_ALLOWED_SOURCES else "other"


def classify_quarantine_reason_strict(raw_reason: Any) -> str:
    """Strictly classifies `quarantined_fills.reason` by matching ONLY the prefix before the first `:`
    against a closed set — NEVER emits dynamic suffixes (raw CSV cell text, tickers, etc.)."""
    s = str(raw_reason or "").strip()
    if not s:
        return "other"
    prefix = s.split(":", 1)[0].strip().lower()
    return prefix if prefix in DIAG_ALLOWED_QUARANTINE_REASONS else "other"


def classify_import_target_kind(raw_target_ref: Any) -> str:
    """Reduces `import_log.target_ref` to a strictly closed ASCII tag (never leaking OS folder paths
    or user CSV filenames)."""
    s = str(raw_target_ref or "").strip()
    if not s:
        return "other"
    m = _SYNC_TARGET_REF_RE.fullmatch(s)
    if m:
        return f"{m.group(1)}_sync_{m.group(2)}d"
    if s == "manual_expiry" or s.startswith("manual_expiry:"):
        return "manual_expiry"
    if s.startswith("upload:"):
        return "csv_upload"
    if s.startswith("folder:") or os.path.isabs(s) or ("\\" in s) or ("/" in s):
        return "folder_scan"
    return "other"


def classify_import_warning_code(raw_warning: Any) -> str:
    """Classifies parser/FIFO/import warning prose into a closed ASCII code without leaking
    filenames, tickers, prices, or raw cell text."""
    low = str(raw_warning or "").strip().lower()
    if not low:
        return "other"
    if "missing filled time" in low and "fell back to placed time" in low:
        return "missing_filled_time_fallback"
    if "skipped active non-terminal order" in low or "until order completes or cancels" in low:
        return "active_partial_order_deferred"
    if "status=filled row had filled=" in low:
        return "filled_status_zero_qty"
    if "skipped unrecognized webull status" in low:
        return "unrecognized_order_status"
    if "container_with_top_fill_and_suborders" in low:
        return "container_with_top_fill_and_suborders"
    if "skipped filled webull order" in low and "missing/non-positive fill price" in low:
        return "filled_order_missing_price"
    if "possible ticker rename detected" in low:
        return "possible_ticker_rename"
    if "could not read file" in low:
        return "file_read_error"
    if "utf-16" in low or "utf16" in low:
        return "excel_utf16_encoding"
    if "stripped" in low and ("second" in low or "time" in low):
        return "excel_stripped_timestamps"
    if "webull_unrecognized_side" in low or "unrecognized side" in low:
        return "webull_unrecognized_side"
    if "multi-leg" in low or "multileg" in low or "per-leg" in low or "no_leg_price" in low:
        return "multileg_missing_leg_price"
    if "cross-account" in low or "different webull" in low:
        return "webull_cross_account_twin"
    if "orphan" in low and "close" in low:
        return "orphan_to_close"
    if "future" in low:
        return "unsupported_instrument_future"
    if "forex" in low:
        return "unsupported_instrument_forex"
    if "combo" in low or ("unrecognized" in low and ("symbol" in low or "option" in low)):
        return "unrecognized_option_or_combo_symbol"
    if "header" in low or "unrecognized" in low or "unknown format" in low:
        return "unrecognized_csv_header"
    if "avg price" in low or "price" in low:
        return "invalid_fill_price"
    if "qty" in low or "quantity" in low:
        return "invalid_fill_quantity"
    if "rate limit" in low or "http 429" in low:
        return "broker_rate_limited"
    if (
        "safety budget" in low
        or "payload size limit" in low
        or "irreducible cap" in low
        or "safety cap" in low
        or "chunk budget" in low
        or "page budget" in low
        or "cursor" in low
    ):
        return "broker_cap_truncation"
    if "incomplete day" in low or "incomplete window" in low or "withheld" in low or "skipped incomplete" in low:
        return "incomplete_day_skipped"
    if "supersede" in low or "total qty" in low or "reconcil" in low:
        return "day_reconciliation_notice"
    return "csv_parse_warning"


# ==============================================================================
# `.pnlbak` Portable Backup & Staged Online Restore Engine (Pure Stdlib)
# ==============================================================================

PNLBAK_MAGIC = b"PNLBAK01"
PNLBAK_INNER_MAGIC = b"PNLINR01"
PNLBAK_FORMAT_VERSION = 1
PNLBAK_CHUNK_BYTES = 65_536
PNLBAK_PBKDF2_ITERATIONS = 600_000
PNLBAK_MIN_PBKDF2_ITERATIONS = 100_000
PNLBAK_MAX_PBKDF2_ITERATIONS = 5_000_000
MAX_PNLBAK_HEADER_BYTES = 16_384
MAX_PNLBAK_WIRE_BYTES = 128 * 1024 * 1024
MAX_PNLBAK_UNCOMPRESSED_BYTES = 512 * 1024 * 1024
MAX_PNLBAK_DB_BYTES = 500 * 1024 * 1024
MAX_PNLBAK_CONFIG_BYTES = 1 * 1024 * 1024
PNLBAK_MIN_PASSPHRASE_LEN = 8
PNLBAK_MIN_SECRETS_PASSPHRASE_LEN = 10
PNLBAK_MAX_PASSPHRASE_LEN = 1024
PNLBAK_PRE_RESTORE_KEEP = 5
PNLBAK_TAG_BYTES = 32

_PNLBAK_HEADER_KEYS = frozenset(
    {
        "app",
        "app_version",
        "cipher",
        "compression",
        "created_at_utc",
        "encrypted",
        "format_version",
        "includes_secrets",
        "kdf",
        "kdf_iterations",
        "nonce_hex",
        "payload_bytes",
        "salt_hex",
        "schema_version",
    }
)

_PNLBAK_INNER_MANIFEST_KEYS = frozenset(
    {
        "config_bytes",
        "config_present",
        "config_sha256",
        "config_status",
        "db_bytes",
        "db_sha256",
        "includes_secrets",
    }
)

_PNLBAK_ALLOWED_SQLITE_TABLES = frozenset(
    {
        "executions",
        "exec_aliases",
        "quarantined_fills",
        "trades",
        "trade_annotations",
        "tos_day_snapshots",
        "trade_executions",
        "lot_matches",
        "daily_notes",
        "import_files",
        "import_log",
        "ai_reviews",
        "trade_overrides",
        "ignored_tickers",
        "journal_meta",
        "ohlcv_bars",
        "ohlcv_days",
        "sqlite_sequence",
    }
)

_PNLBAK_ALLOWED_SQLITE_INDEXES = frozenset(
    {
        "idx_exec_fifo",
        "idx_exec_date",
        "idx_exec_acct_date",
        "idx_exec_acct_time",
        "idx_exec_aliases_exec_id",
        "idx_trades_date",
        "idx_trades_symbol",
        "idx_trades_excl_date",
        "idx_trade_exec_tid",
        "idx_lot_matches_close_date",
        "idx_lot_matches_trade_id",
        "idx_lot_matches_excl_close_date",
        "idx_ai_reviews_scope",
        "idx_ai_reviews_recent",
        "idx_trade_overrides_acct_sym",
    }
)

_PNLBAK_ALLOWED_CONFIG_TOP_KEYS = frozenset(
    {
        "schema_version",
        "auto_check_updates",
        "auto_fetch_chart_bars",
        "auto_stop_on_tab_close",
        "skipped_release_version",
        "dismissed_update_optin_hint",
        "hide_support_prompt",
        "auto_send_daily_bug_report",
        "bug_report_schema_consent",
        "disabled_sync_accounts",
        "default_tos_folder",
        "ai_review",
        "brokers",
        "discovered_accounts_cache",
        "bug_report_url",
        "use_enforcer_credentials",
        "chart_prefs",
    }
)

_PNLBAK_SECRET_KEY_RE = re.compile(
    r"^(?:.*(?:api_?key|app_?key|app_?secret|access_?token|refresh_?token|"
    r"secret|password|passphrase|private_?key|client_?secret|auth_?token|"
    r"bearer_?token|cookie|session_?token|hashvalue|selected_account_id|cached_accounts))$",
    re.IGNORECASE,
)

_PNLBAK_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_PNLBAK_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_PNLBAK_CREATE_TABLE_RE = re.compile(r"^\s*CREATE\s+TABLE\b", re.IGNORECASE)
_PNLBAK_CREATE_INDEX_RE = re.compile(r"^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\b", re.IGNORECASE)
_PNLBAK_WIN_USER_HOME_RE = re.compile(
    r"[A-Za-z]:[\\/]+(?:Users|Documents and Settings)[\\/]+[^\\/\"'\s,\]\}]+",
    re.IGNORECASE,
)
_PNLBAK_POSIX_USER_HOME_RE = re.compile(r"/(?:Users|home)/[^/\"'\s,\]\}]+")
_PNLBAK_PRE_RESTORE_RE = re.compile(r"^(.+)\.pre_restore\.([0-9]{8}_[0-9]{6}(?:_[0-9a-f]{4})?)\.bak$")


class BackupValidationError(ValueError):
    """Typed backup/restore validation error with a strictly sanitized static user message."""

    def __init__(self, code: str, user_message: str, http_status: int = 400) -> None:
        super().__init__(user_message)
        self.code = str(code or "backup_error")
        self.user_message = str(user_message or "Invalid backup file.")
        self.http_status = int(http_status)


def _json_loads_no_duplicate_keys(raw_bytes: bytes, *, err_code: str = "invalid_header") -> Dict[str, Any]:
    """Strictly decodes a UTF-8 JSON object, rejecting duplicate keys and non-dict roots."""
    def _no_dups(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise BackupValidationError(err_code, "Backup metadata contains duplicate JSON keys.", 400)
            out[k] = v
        return out

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BackupValidationError(err_code, "Backup metadata is not valid UTF-8.", 400) from exc
    try:
        obj = json.loads(text, object_pairs_hook=_no_dups)
    except BackupValidationError:
        raise
    except Exception as exc:
        raise BackupValidationError(err_code, "Backup metadata is malformed JSON.", 400) from exc
    if not isinstance(obj, dict):
        raise BackupValidationError(err_code, "Backup metadata must be a JSON object.", 400)
    return obj


def normalize_pnlbak_passphrase(
    raw_passphrase: Any,
    *,
    for_export: bool = False,
    include_secrets: bool = False,
) -> str:
    """Normalizes a `.pnlbak` passphrase using Unicode NFC (never `.strip()`), rejecting NUL
    bytes, lone surrogates, whitespace-only passphrases, and oversized inputs."""
    if raw_passphrase is None:
        raw_passphrase = ""
    if not isinstance(raw_passphrase, str):
        raise BackupValidationError("invalid_passphrase", "Passphrase must be a text string.", 400)
    if "\x00" in raw_passphrase:
        raise BackupValidationError("invalid_passphrase", "Passphrase contains an unsupported control character.", 400)
    try:
        raw_passphrase.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise BackupValidationError("invalid_passphrase", "Passphrase contains invalid Unicode characters.", 400) from exc

    nfc_pw = unicodedata.normalize("NFC", raw_passphrase)
    if len(nfc_pw) > PNLBAK_MAX_PASSPHRASE_LEN:
        raise BackupValidationError(
            "passphrase_too_long",
            f"Passphrase exceeds the {PNLBAK_MAX_PASSPHRASE_LEN}-character maximum.",
            400,
        )
    if nfc_pw != "" and not nfc_pw.strip():
        raise BackupValidationError(
            "invalid_passphrase",
            "Passphrase cannot consist solely of whitespace.",
            400,
        )
    if for_export:
        if include_secrets:
            if not nfc_pw:
                raise BackupValidationError(
                    "passphrase_required_for_secrets",
                    f"A passphrase (at least {PNLBAK_MIN_SECRETS_PASSPHRASE_LEN} characters) is required when including standalone API keys & broker secrets.",
                    400,
                )
            if len(nfc_pw) < PNLBAK_MIN_SECRETS_PASSPHRASE_LEN:
                raise BackupValidationError(
                    "passphrase_too_short",
                    f"Passphrase must be at least {PNLBAK_MIN_SECRETS_PASSPHRASE_LEN} characters when including standalone API keys & broker secrets.",
                    400,
                )
        elif nfc_pw and len(nfc_pw) < PNLBAK_MIN_PASSPHRASE_LEN:
            raise BackupValidationError(
                "passphrase_too_short",
                f"Passphrase must be at least {PNLBAK_MIN_PASSPHRASE_LEN} characters.",
                400,
            )
    return nfc_pw


def _derive_pnlbak_keys(nfc_pw: str, salt_16b: bytes, iterations: int) -> Tuple[bytes, bytes]:
    master_key = hashlib.pbkdf2_hmac("sha256", nfc_pw.encode("utf-8"), salt_16b, iterations, dklen=32)
    enc_key = hmac.new(master_key, b"PNLBAK01-ENC-KEY", hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b"PNLBAK01-MAC-KEY", hashlib.sha256).digest()
    return enc_key, mac_key


def _pnlbak_xor_chunk(enc_key: bytes, nonce_16b: bytes, chunk_idx: int, data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return b""
    ks = hashlib.shake_256(
        b"PNLBAK01-STREAM\x00" + enc_key + nonce_16b + struct.pack(">Q", chunk_idx)
    ).digest(n)
    x = int.from_bytes(data, "little") ^ int.from_bytes(ks, "little")
    return x.to_bytes(n, "little")


def _validate_pnlbak_outer_header_dict(
    header: Dict[str, Any],
    *,
    header_len: int,
    total_size: Optional[int] = None,
) -> Dict[str, Any]:
    if set(header.keys()) != _PNLBAK_HEADER_KEYS:
        raise BackupValidationError(
            "invalid_header",
            "Backup header is missing required fields or contains unsupported fields.",
            400,
        )
    if header.get("app") != "pnl-journal":
        raise BackupValidationError("invalid_header", "This file is not a PnL Journal backup.", 400)
    app_ver = header.get("app_version")
    if type(app_ver) is not str or len(app_ver) > 64:
        raise BackupValidationError("invalid_header", "Backup header has an invalid app_version.", 400)
    fmt_ver = header.get("format_version")
    if type(fmt_ver) is not int:
        raise BackupValidationError("invalid_header", "Backup header has an invalid format_version.", 400)
    if fmt_ver > PNLBAK_FORMAT_VERSION:
        raise BackupValidationError(
            "unsupported_format_version",
            "This backup was created by a newer version of PnL Journal. Please update PnL Journal before restoring it.",
            400,
        )
    if fmt_ver != PNLBAK_FORMAT_VERSION:
        raise BackupValidationError("invalid_header", "Unsupported backup format version.", 400)
    sch_ver = header.get("schema_version")
    if type(sch_ver) is not int or sch_ver < 0:
        raise BackupValidationError("invalid_header", "Backup header has an invalid schema_version.", 400)
    if sch_ver > SCHEMA_VERSION:
        raise BackupValidationError(
            "unsupported_schema_version",
            "This backup was created by a newer database schema. Please update PnL Journal before restoring it.",
            400,
        )
    created = header.get("created_at_utc")
    if type(created) is not str or not created.strip() or len(created) > 64:
        raise BackupValidationError("invalid_header", "Backup header has an invalid created_at_utc timestamp.", 400)
    if header.get("compression") != "zlib":
        raise BackupValidationError("invalid_header", "Unsupported backup compression algorithm.", 400)

    encrypted = header.get("encrypted")
    includes_secrets = header.get("includes_secrets")
    if type(encrypted) is not bool or type(includes_secrets) is not bool:
        raise BackupValidationError("invalid_header", "Backup header has invalid boolean flags.", 400)
    if not encrypted and includes_secrets:
        raise BackupValidationError(
            "invalid_header",
            "Invalid backup header: unencrypted backups cannot declare included secrets.",
            400,
        )

    kdf = header.get("kdf")
    kdf_iters = header.get("kdf_iterations")
    cipher = header.get("cipher")
    salt_hex = header.get("salt_hex")
    nonce_hex = header.get("nonce_hex")

    if encrypted:
        if kdf != "pbkdf2-hmac-sha256" or cipher != "shake256-ctr-hmac-sha256":
            raise BackupValidationError("invalid_header", "Unsupported backup encryption parameters.", 400)
        if type(kdf_iters) is not int or not (PNLBAK_MIN_PBKDF2_ITERATIONS <= kdf_iters <= PNLBAK_MAX_PBKDF2_ITERATIONS):
            raise BackupValidationError("invalid_header", "Backup KDF iteration count is out of safe bounds.", 400)
        if type(salt_hex) is not str or not _PNLBAK_HEX32_RE.fullmatch(salt_hex):
            raise BackupValidationError("invalid_header", "Backup header has an invalid encryption salt.", 400)
        if type(nonce_hex) is not str or not _PNLBAK_HEX32_RE.fullmatch(nonce_hex):
            raise BackupValidationError("invalid_header", "Backup header has an invalid encryption nonce.", 400)
    else:
        if kdf != "none" or cipher != "none":
            raise BackupValidationError("invalid_header", "Unencrypted backup header has unexpected crypto parameters.", 400)
        if type(kdf_iters) is not int or kdf_iters != 0:
            raise BackupValidationError("invalid_header", "Unencrypted backup header has non-zero KDF iterations.", 400)
        if salt_hex != "" or nonce_hex != "":
            raise BackupValidationError("invalid_header", "Unencrypted backup header has unexpected salt or nonce.", 400)

    payload_bytes = header.get("payload_bytes")
    if type(payload_bytes) is not int or payload_bytes < 1 or payload_bytes > MAX_PNLBAK_WIRE_BYTES:
        raise BackupValidationError("invalid_header", "Backup header declares an invalid payload size.", 400)

    if total_size is not None:
        if total_size > MAX_PNLBAK_WIRE_BYTES:
            raise BackupValidationError(
                "backup_too_large",
                f"Backup file exceeds the {MAX_PNLBAK_WIRE_BYTES // (1024 * 1024)} MB maximum size limit.",
                413,
            )
        expected_total = 12 + header_len + payload_bytes + PNLBAK_TAG_BYTES
        if total_size != expected_total:
            raise BackupValidationError(
                "truncated_or_trailing_bytes",
                "Backup file size does not match its header (file may be truncated or have trailing bytes).",
                400,
            )
    return header


def parse_pnlbak_outer_header(
    source: Any,
    *,
    total_size: Optional[int] = None,
) -> Tuple[Dict[str, Any], bytes, int]:
    """Parses and strictly validates the outer `PNLBAK01` envelope header.
    Accepts a filesystem path (`str`/`os.PathLike`), an open binary stream, or raw `bytes`.
    Returns `(header_dict, header_bytes, header_len)`."""
    if isinstance(source, (str, os.PathLike)):
        abs_p = os.path.abspath(os.fspath(source))
        try:
            st = os.stat(abs_p)
        except OSError as exc:
            raise BackupValidationError("backup_unreadable", "Backup file could not be opened.", 400) from exc
        eff_total = int(st.st_size) if total_size is None else int(total_size)
        if eff_total > MAX_PNLBAK_WIRE_BYTES:
            raise BackupValidationError(
                "backup_too_large",
                f"Backup file exceeds the {MAX_PNLBAK_WIRE_BYTES // (1024 * 1024)} MB maximum size limit.",
                413,
            )
        with open(abs_p, "rb") as fh:
            return parse_pnlbak_outer_header(fh, total_size=eff_total)

    if isinstance(source, (bytes, bytearray, memoryview)):
        raw = bytes(source)
        eff_total = len(raw) if total_size is None else int(total_size)
        if len(raw) < 12:
            raise BackupValidationError("invalid_magic", "File is too small to be a valid .pnlbak backup.", 400)
        magic = raw[:8]
        if magic != PNLBAK_MAGIC:
            raise BackupValidationError("invalid_magic", "This file is not a valid PnL Journal (.pnlbak) backup.", 400)
        (header_len,) = struct.unpack(">I", raw[8:12])
        if header_len == 0 or header_len > MAX_PNLBAK_HEADER_BYTES:
            raise BackupValidationError("invalid_header", "Backup header length is out of allowed bounds.", 400)
        if len(raw) < 12 + header_len:
            raise BackupValidationError("truncated_or_trailing_bytes", "Backup header is truncated.", 400)
        header_bytes = raw[12 : 12 + header_len]
        header = _json_loads_no_duplicate_keys(header_bytes, err_code="invalid_header")
        _validate_pnlbak_outer_header_dict(header, header_len=header_len, total_size=eff_total)
        return header, header_bytes, header_len

    # Binary file-like object
    prefix = source.read(12)
    if not isinstance(prefix, (bytes, bytearray)) or len(prefix) < 12:
        raise BackupValidationError("invalid_magic", "File is too small to be a valid .pnlbak backup.", 400)
    if prefix[:8] != PNLBAK_MAGIC:
        raise BackupValidationError("invalid_magic", "This file is not a valid PnL Journal (.pnlbak) backup.", 400)
    (header_len,) = struct.unpack(">I", prefix[8:12])
    if header_len == 0 or header_len > MAX_PNLBAK_HEADER_BYTES:
        raise BackupValidationError("invalid_header", "Backup header length is out of allowed bounds.", 400)
    header_bytes = source.read(header_len)
    if len(header_bytes) != header_len:
        raise BackupValidationError("truncated_or_trailing_bytes", "Backup header is truncated.", 400)
    header = _json_loads_no_duplicate_keys(header_bytes, err_code="invalid_header")
    _validate_pnlbak_outer_header_dict(header, header_len=header_len, total_size=total_size)
    return header, header_bytes, header_len


def _scrub_host_paths_in_text(text: str) -> str:
    """Scrubs local OS home directories (including dynamic `expanduser('~')` and realpath
    variants) and cross-platform Windows/POSIX user-profile prefixes from backup metadata text."""
    s = str(text or "")
    if not s:
        return s
    home_roots: List[str] = []
    seen_roots: set[str] = set()
    for raw_cand in (os.path.expanduser("~"), USER_HOME):
        if not raw_cand or len(raw_cand) < 3:
            continue
        for cand in (os.path.abspath(raw_cand), os.path.realpath(raw_cand)):
            norm_home = cand.rstrip("\\/")
            if len(norm_home) >= 3 and norm_home not in seen_roots:
                seen_roots.add(norm_home)
                home_roots.append(norm_home)
    home_roots.sort(key=len, reverse=True)
    for norm_home in home_roots:
        fwd = norm_home.replace("\\", "/")
        bwd = norm_home.replace("/", "\\")
        variants = [norm_home, fwd, bwd]
        if "\\" in bwd:
            variants.append(bwd.replace("\\", "\\\\"))
        for variant in dict.fromkeys(v for v in variants if v):
            if os.name == "nt" or (len(variant) >= 2 and variant[1] == ":"):
                s = re.sub(re.escape(variant), "~", s, flags=re.IGNORECASE)
            elif variant in s:
                s = s.replace(variant, "~")
    s = _PNLBAK_WIN_USER_HOME_RE.sub("~", s)
    s = _PNLBAK_POSIX_USER_HOME_RE.sub("~", s)
    return s


def _scrub_json_host_paths_recursive(val: Any) -> Any:
    if isinstance(val, str):
        return _scrub_host_paths_in_text(val)
    if isinstance(val, list):
        return [_scrub_json_host_paths_recursive(item) for item in val]
    if isinstance(val, dict):
        return {k: _scrub_json_host_paths_recursive(v) for k, v in val.items()}
    return val


def _scrub_snapshot_db_paths(snap_conn: sqlite3.Connection) -> None:
    """Scrubs any raw host paths from `import_log`, `import_files`, `executions.raw_ref`,
    and `quarantined_fills.raw_ref` on a backup snapshot copy."""
    has_imp_log = snap_conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='import_log'"
    ).fetchone()
    if has_imp_log:
        rows = snap_conn.execute("SELECT import_id, target_ref, summary_json FROM import_log").fetchall()
        for imp_id, raw_ref, raw_sum in rows:
            clean_ref = _scrub_host_paths_in_text(str(raw_ref or ""))
            clean_sum = str(raw_sum or "{}")
            try:
                parsed_sum = json.loads(clean_sum)
                clean_sum = json.dumps(_scrub_json_host_paths_recursive(parsed_sum), ensure_ascii=False)
            except Exception:
                clean_sum = _scrub_host_paths_in_text(clean_sum)
            if clean_ref != str(raw_ref or "") or clean_sum != str(raw_sum or "{}"):
                snap_conn.execute(
                    "UPDATE import_log SET target_ref = ?, summary_json = ? WHERE import_id = ?",
                    (clean_ref, clean_sum, imp_id),
                )
    has_imp_files = snap_conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='import_files'"
    ).fetchone()
    if has_imp_files:
        f_rows = snap_conn.execute("SELECT file_sha256, file_name FROM import_files").fetchall()
        for f_sha, f_name in f_rows:
            fn_s = str(f_name or "")
            if "/" in fn_s or "\\" in fn_s:
                base_fn = _safe_csv_basename(fn_s, "imported.csv")
                snap_conn.execute(
                    "UPDATE import_files SET file_name = ? WHERE file_sha256 = ?",
                    (base_fn, f_sha),
                )
    for tbl_name, pk_col in (("executions", "exec_id"), ("quarantined_fills", "quarantine_id")):
        has_tbl = snap_conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (tbl_name,),
        ).fetchone()
        if not has_tbl:
            continue
        r_rows = snap_conn.execute(
            f"SELECT {pk_col}, raw_ref FROM {tbl_name} "
            "WHERE raw_ref IS NOT NULL AND (instr(raw_ref, '/') > 0 OR instr(raw_ref, '\\') > 0)"
        ).fetchall()
        for pk_val, raw_ref in r_rows:
            r_s = str(raw_ref or "")
            clean_r = _scrub_host_paths_in_text(_safe_csv_basename(r_s, "imported.csv"))
            if clean_r != r_s:
                snap_conn.execute(
                    f"UPDATE {tbl_name} SET raw_ref = ? WHERE {pk_col} = ?",
                    (clean_r, pk_val),
                )


def _strip_secret_keys_recursive(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if _PNLBAK_SECRET_KEY_RE.fullmatch(ks):
                continue
            out[ks] = _strip_secret_keys_recursive(v)
        return out
    if isinstance(obj, list):
        return [_strip_secret_keys_recursive(item) for item in obj]
    return obj


def sanitize_config_for_backup_export(
    doc: Dict[str, Any],
    *,
    include_secrets: bool = False,
    canary_secrets: Sequence[str] = (),
) -> Dict[str, Any]:
    """Returns a deep-copied config dict sanitized for `.pnlbak` export.
    When `include_secrets=False`, strips all broker keys/secrets, selected account IDs,
    cached accounts, AI provider API keys, `bug_report_url`, `discovered_accounts_cache`,
    any key matching the anchored secret-key regex, scrubs OS user home paths from
    `default_tos_folder`, and fails closed if any `canary_secrets` token survives."""
    if not isinstance(doc, dict):
        return {}
    cleaned = copy.deepcopy(doc)
    # Host-local Tailscale Serve opt-in must never be exported across machines in `.pnlbak`
    cleaned.pop("allow_tailscale_serve", None)

    # Always scrub OS home directory username from remembered folder path before packing
    raw_tos_dir = cleaned.get("default_tos_folder")
    if isinstance(raw_tos_dir, str) and raw_tos_dir.strip():
        cleaned["default_tos_folder"] = _scrub_host_paths_in_text(raw_tos_dir.strip())

    if not include_secrets:
        cleaned.pop("bug_report_url", None)
        cleaned.pop("discovered_accounts_cache", None)
        brokers = cleaned.get("brokers")
        if isinstance(brokers, dict):
            for b_key in list(brokers.keys()):
                b_val = brokers.get(b_key)
                if isinstance(b_val, dict):
                    for s_field in ("app_key", "app_secret", "selected_account_id", "cached_accounts"):
                        b_val.pop(s_field, None)
        ai_d = cleaned.get("ai_review")
        if isinstance(ai_d, dict):
            ai_d.pop("api_key", None)
            provs = ai_d.get("providers")
            if isinstance(provs, dict):
                for p_val in provs.values():
                    if isinstance(p_val, dict):
                        p_val.pop("api_key", None)
        cleaned = _strip_secret_keys_recursive(cleaned)

        # Fail-closed canary scan over canonical JSON serialization
        if canary_secrets:
            serialized = json.dumps(cleaned, sort_keys=True, ensure_ascii=False)
            for tok in canary_secrets:
                s_tok = str(tok or "").strip()
                if len(s_tok) >= 6 and s_tok in serialized:
                    raise BackupValidationError(
                        "export_canary_tripped",
                        "Backup export aborted: a protected secret value was detected in sanitized settings.",
                        500,
                    )
    return cleaned


def write_journal_backup_file(
    db: JournalDB,
    dest_path: str,
    *,
    config_doc: Optional[Dict[str, Any]] = None,
    config_status: Optional[str] = None,
    journal_config_path: Optional[str] = None,
    passphrase: str = "",
    include_secrets: bool = False,
    app_version: str = "",
    canary_secrets: Sequence[str] = (),
    extra_forbidden: Sequence[str] = (),
) -> Dict[str, Any]:
    """Creates a self-contained, verified `.pnlbak` backup archive (compressed `PNLINR01`
    containing a `VACUUM`'d `DELETE`-mode SQLite snapshot + sanitized `pnl_journal_config.json`,
    optionally encrypted with PBKDF2-HMAC-SHA256 + SHAKE256-CTR + Encrypt-then-MAC HMAC-SHA256).
    Reusable by both v1 browser download and future v2 auto-backup-to-folder callers."""
    if type(include_secrets) is not bool:
        raise BackupValidationError("invalid_options", "Expected boolean include_secrets.", 400)
    nfc_pw = normalize_pnlbak_passphrase(passphrase, for_export=True, include_secrets=include_secrets)
    encrypted = bool(nfc_pw)

    if not db.db_path or db.db_path == ":memory:" or not os.path.isfile(db.db_path):
        raise BackupValidationError("db_not_file", "In-memory or missing databases cannot be exported.", 400)
    if not isinstance(dest_path, str) or not dest_path.strip():
        raise BackupValidationError("invalid_dest_path", "Destination backup path is required.", 400)
    abs_dest = os.path.abspath(dest_path)
    assert_never_enforcer_path_base(abs_dest, extra_forbidden=extra_forbidden)
    if os.path.islink(abs_dest):
        raise BackupValidationError("invalid_dest_path", "Destination backup path cannot be a symbolic link.", 400)

    dest_parent = os.path.dirname(abs_dest)
    if dest_parent:
        assert_never_enforcer_path_base(dest_parent, extra_forbidden=extra_forbidden)
        ensure_private_dir(dest_parent)

    db_abs = os.path.abspath(db.db_path)
    db_parent = os.path.dirname(db_abs)
    work_dir = os.path.join(
        db_parent,
        f".pnlbak_work_{os.getpid()}_{threading.get_ident()}_{secrets.token_hex(4)}",
    )
    assert_never_enforcer_path_base(work_dir, extra_forbidden=extra_forbidden)

    # Estimate disk usage before snapshotting
    est_db_bytes = 0
    for cand_p in (db_abs, f"{db_abs}-wal"):
        try:
            if os.path.isfile(cand_p):
                est_db_bytes += int(os.path.getsize(cand_p))
        except OSError:
            pass
    min_work_free = max(16 * 1024 * 1024, est_db_bytes * 3)
    min_dest_free = max(16 * 1024 * 1024, est_db_bytes * 2)
    try:
        if shutil.disk_usage(db_parent).free < min_work_free:
            raise BackupValidationError(
                "insufficient_disk_space",
                "Not enough free disk space in the journal data folder to create a backup.",
                507,
            )
        if dest_parent and shutil.disk_usage(dest_parent).free < min_dest_free:
            raise BackupValidationError(
                "insufficient_disk_space",
                "Not enough free disk space at the backup destination.",
                507,
            )
    except BackupValidationError:
        raise
    except OSError:
        pass

    tmp_dest = f"{abs_dest}.tmp.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(5)}"
    assert_never_enforcer_path_base(tmp_dest, extra_forbidden=extra_forbidden)
    ensure_private_dir(work_dir)

    try:
        snap_db_path = os.path.join(work_dir, "snapshot.db")
        src_conn = sqlite3.connect(db_abs, timeout=10.0)
        try:
            src_conn.execute("PRAGMA busy_timeout = 5000;")
            snap_conn = sqlite3.connect(snap_db_path, timeout=10.0, isolation_level=None)
            try:
                src_conn.backup(snap_conn)
                snap_conn.execute("BEGIN IMMEDIATE;")
                try:
                    _scrub_snapshot_db_paths(snap_conn)
                    if not include_secrets:
                        has_jmeta = snap_conn.execute(
                            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='journal_meta'"
                        ).fetchone()
                        if has_jmeta:
                            snap_conn.execute(
                                "DELETE FROM journal_meta WHERE meta_key IN ('support_tester_id', 'support_tester_id_source')"
                            )
                    snap_conn.execute("COMMIT;")
                except Exception:
                    try:
                        if snap_conn.in_transaction:
                            snap_conn.execute("ROLLBACK;")
                    except Exception:
                        pass
                    raise
                ver_row = snap_conn.execute("PRAGMA user_version;").fetchone()
                snap_schema_ver = int(ver_row[0] if ver_row else SCHEMA_VERSION)
                snap_ohlcv_cols = {
                    str(r[1]) for r in snap_conn.execute("PRAGMA table_info(ohlcv_days)").fetchall()
                }
                ohlcv_count_sql = (
                    "SELECT COALESCE((SELECT SUM(bar_count) FROM ohlcv_days WHERE bars_zblob IS NOT NULL), 0) + (SELECT COUNT(*) FROM ohlcv_bars)"
                    if "bars_zblob" in snap_ohlcv_cols
                    else "SELECT COUNT(*) FROM ohlcv_bars"
                )
                counts: Dict[str, int] = {}
                for tbl_k, sql_c in (
                    ("executions", "SELECT COUNT(*) FROM executions"),
                    ("closed_trades", "SELECT COUNT(*) FROM trades WHERE status = 'CLOSED' AND is_excluded = 0"),
                    ("excluded_trades", "SELECT COUNT(*) FROM trades WHERE is_excluded = 1"),
                    ("daily_notes", "SELECT COUNT(*) FROM daily_notes"),
                    ("ai_reviews", "SELECT COUNT(*) FROM ai_reviews"),
                    ("ohlcv_bars", ohlcv_count_sql),
                ):
                    try:
                        r_c = snap_conn.execute(sql_c).fetchone()
                        counts[tbl_k] = int(r_c[0] or 0) if r_c else 0
                    except sqlite3.OperationalError:
                        counts[tbl_k] = 0
                snap_conn.execute("PRAGMA journal_mode = DELETE;")
                snap_conn.execute("VACUUM;")
            finally:
                snap_conn.close()
        finally:
            src_conn.close()

        if not JournalDB._verify_sqlite_file_quick_check(snap_db_path):
            raise BackupValidationError(
                "snapshot_integrity_failed",
                "Backup aborted: snapshot database failed integrity verification.",
                500,
            )
        db_bytes_len = int(os.path.getsize(snap_db_path))
        if db_bytes_len <= 0 or db_bytes_len > MAX_PNLBAK_DB_BYTES:
            raise BackupValidationError(
                "backup_db_too_large",
                f"Database snapshot exceeds the {MAX_PNLBAK_DB_BYTES // (1024 * 1024)} MB backup limit.",
                413,
            )

        # Resolve config_doc (use pre-supplied snapshot if passed, else read journal_config_path directly)
        eff_cfg_doc: Optional[Dict[str, Any]] = None
        if config_doc is not None:
            eff_cfg_status = str(config_status or "included")
            if eff_cfg_status == "included":
                eff_cfg_doc = config_doc
        elif journal_config_path:
            cfg_abs = os.path.abspath(journal_config_path)
            if not os.path.isfile(cfg_abs):
                eff_cfg_status = "absent"
            else:
                try:
                    with open(cfg_abs, "r", encoding="utf-8") as cfh:
                        parsed_c = json.load(cfh)
                    if isinstance(parsed_c, dict):
                        eff_cfg_doc = parsed_c
                        eff_cfg_status = "included"
                    else:
                        eff_cfg_status = "corrupt_skipped"
                except Exception:
                    eff_cfg_status = "corrupt_skipped"
        else:
            eff_cfg_status = str(config_status or "absent")

        if eff_cfg_doc is not None:
            sanitized_cfg = sanitize_config_for_backup_export(
                eff_cfg_doc,
                include_secrets=bool(include_secrets and encrypted),
                canary_secrets=canary_secrets,
            )
            config_bytes = json.dumps(
                sanitized_cfg, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            if len(config_bytes) > MAX_PNLBAK_CONFIG_BYTES:
                raise BackupValidationError(
                    "backup_config_too_large",
                    "Settings configuration exceeds the 1 MB backup limit.",
                    413,
                )
            config_present = True
            config_sha256 = hashlib.sha256(config_bytes).hexdigest()
        else:
            config_bytes = b""
            config_present = False
            config_sha256 = ""

        db_sha256 = _sha256_file(snap_db_path)
        inner_manifest = {
            "config_bytes": len(config_bytes),
            "config_present": config_present,
            "config_sha256": config_sha256,
            "config_status": eff_cfg_status,
            "db_bytes": db_bytes_len,
            "db_sha256": db_sha256,
            "includes_secrets": bool(include_secrets and encrypted),
        }
        inner_manifest_bytes = json.dumps(
            inner_manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        if len(inner_manifest_bytes) > MAX_PNLBAK_HEADER_BYTES:
            raise BackupValidationError("invalid_header", "Internal backup manifest exceeds size limit.", 500)

        total_uncomp_bytes = 12 + len(inner_manifest_bytes) + db_bytes_len + len(config_bytes)
        if total_uncomp_bytes > MAX_PNLBAK_UNCOMPRESSED_BYTES:
            raise BackupValidationError(
                "backup_uncompressed_limit",
                f"Backup content exceeds the {MAX_PNLBAK_UNCOMPRESSED_BYTES // (1024 * 1024)} MB uncompressed limit.",
                413,
            )

        # Derive encryption keys if passphrase supplied
        if encrypted:
            salt_16b = secrets.token_bytes(16)
            nonce_16b = secrets.token_bytes(16)
            enc_key, mac_key = _derive_pnlbak_keys(nfc_pw, salt_16b, PNLBAK_PBKDF2_ITERATIONS)
        else:
            salt_16b = b""
            nonce_16b = b""
            enc_key = b""
            mac_key = b""

        # Stream PNLINR01 -> zlib(level=4) -> optional 64KB-chunked SHAKE256-CTR into work_dir/payload.bin
        payload_tmp_path = os.path.join(work_dir, "payload.bin")
        comp = zlib.compressobj(level=4)
        enc_buf = bytearray()
        chunk_idx = 0
        payload_bytes_written = 0

        with open(payload_tmp_path, "wb") as pfh:
            def _emit_compressed(comp_chunk: bytes) -> None:
                nonlocal chunk_idx, payload_bytes_written
                if not comp_chunk:
                    return
                if encrypted:
                    enc_buf.extend(comp_chunk)
                    while len(enc_buf) >= PNLBAK_CHUNK_BYTES:
                        block = bytes(enc_buf[:PNLBAK_CHUNK_BYTES])
                        del enc_buf[:PNLBAK_CHUNK_BYTES]
                        ct = _pnlbak_xor_chunk(enc_key, nonce_16b, chunk_idx, block)
                        chunk_idx += 1
                        payload_bytes_written += len(ct)
                        if payload_bytes_written > MAX_PNLBAK_WIRE_BYTES:
                            raise BackupValidationError(
                                "backup_too_large",
                                f"Backup archive exceeds the {MAX_PNLBAK_WIRE_BYTES // (1024 * 1024)} MB maximum size.",
                                413,
                            )
                        pfh.write(ct)
                else:
                    payload_bytes_written += len(comp_chunk)
                    if payload_bytes_written > MAX_PNLBAK_WIRE_BYTES:
                        raise BackupValidationError(
                            "backup_too_large",
                            f"Backup archive exceeds the {MAX_PNLBAK_WIRE_BYTES // (1024 * 1024)} MB maximum size.",
                            413,
                        )
                    pfh.write(comp_chunk)

            _emit_compressed(comp.compress(PNLBAK_INNER_MAGIC + struct.pack(">I", len(inner_manifest_bytes))))
            _emit_compressed(comp.compress(inner_manifest_bytes))
            with open(snap_db_path, "rb") as sfh:
                while True:
                    blk = sfh.read(PNLBAK_CHUNK_BYTES)
                    if not blk:
                        break
                    _emit_compressed(comp.compress(blk))
            if config_bytes:
                _emit_compressed(comp.compress(config_bytes))
            _emit_compressed(comp.flush(zlib.Z_FINISH))
            if encrypted and enc_buf:
                ct_tail = _pnlbak_xor_chunk(enc_key, nonce_16b, chunk_idx, bytes(enc_buf))
                enc_buf.clear()
                chunk_idx += 1
                payload_bytes_written += len(ct_tail)
                if payload_bytes_written > MAX_PNLBAK_WIRE_BYTES:
                    raise BackupValidationError(
                        "backup_too_large",
                        f"Backup archive exceeds the {MAX_PNLBAK_WIRE_BYTES // (1024 * 1024)} MB maximum size.",
                        413,
                    )
                pfh.write(ct_tail)

        created_at_utc = now_utc_iso()
        outer_header = {
            "app": "pnl-journal",
            "app_version": str(app_version or "")[:64],
            "cipher": "shake256-ctr-hmac-sha256" if encrypted else "none",
            "compression": "zlib",
            "created_at_utc": created_at_utc,
            "encrypted": encrypted,
            "format_version": PNLBAK_FORMAT_VERSION,
            "includes_secrets": bool(include_secrets and encrypted),
            "kdf": "pbkdf2-hmac-sha256" if encrypted else "none",
            "kdf_iterations": PNLBAK_PBKDF2_ITERATIONS if encrypted else 0,
            "nonce_hex": nonce_16b.hex() if encrypted else "",
            "payload_bytes": payload_bytes_written,
            "salt_hex": salt_16b.hex() if encrypted else "",
            "schema_version": snap_schema_ver,
        }
        header_bytes = json.dumps(
            outer_header, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        if len(header_bytes) > MAX_PNLBAK_HEADER_BYTES:
            raise BackupValidationError("invalid_header", "Outer backup header exceeds maximum size.", 500)

        total_wire_bytes = 12 + len(header_bytes) + payload_bytes_written + PNLBAK_TAG_BYTES
        if total_wire_bytes > MAX_PNLBAK_WIRE_BYTES:
            raise BackupValidationError(
                "backup_too_large",
                f"Backup archive exceeds the {MAX_PNLBAK_WIRE_BYTES // (1024 * 1024)} MB maximum size.",
                413,
            )

        tag_hasher: Any = hmac.new(mac_key, digestmod=hashlib.sha256) if encrypted else hashlib.sha256()
        prefix_bytes = PNLBAK_MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes
        tag_hasher.update(prefix_bytes)

        fd = os.open(tmp_dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as dfh:
                dfh.write(prefix_bytes)
                with open(payload_tmp_path, "rb") as pfh_in:
                    while True:
                        blk = pfh_in.read(PNLBAK_CHUNK_BYTES)
                        if not blk:
                            break
                        tag_hasher.update(blk)
                        dfh.write(blk)
                dfh.write(tag_hasher.digest())
                dfh.flush()
                os.fsync(dfh.fileno())
        except Exception:
            try:
                if os.path.exists(tmp_dest):
                    os.remove(tmp_dest)
            except OSError:
                pass
            raise

        os.replace(tmp_dest, abs_dest)
        _fsync_dir_posix(dest_parent)

        return {
            "ok": True,
            "path": abs_dest,
            "wire_bytes": total_wire_bytes,
            "uncompressed_bytes": total_uncomp_bytes,
            "db_bytes": db_bytes_len,
            "config_status": eff_cfg_status,
            "encrypted": encrypted,
            "includes_secrets": bool(include_secrets and encrypted),
            "format_version": PNLBAK_FORMAT_VERSION,
            "schema_version": snap_schema_ver,
            "created_at_utc": created_at_utc,
            "counts": counts,
        }
    finally:
        if os.path.exists(tmp_dest):
            try:
                os.remove(tmp_dest)
            except OSError:
                pass
        shutil.rmtree(work_dir, ignore_errors=True)


def _inspect_staged_sqlite_hardened(staged_db_path: str) -> int:
    """Hardened read-only pre-heal inspection of an extracted SQLite database BEFORE
    instantiating `JournalDB` on it. Rejects non-SQLite headers, newer/negative `user_version`,
    any trigger/view/virtual table or non-allowlisted table/index in `sqlite_master`,
    integrity errors, and foreign-key violations."""
    try:
        with open(staged_db_path, "rb") as fh:
            hdr16 = fh.read(16)
    except OSError as exc:
        raise BackupValidationError("invalid_sqlite", "Extracted backup database could not be read.", 400) from exc
    if hdr16 != b"SQLite format 3\x00":
        raise BackupValidationError("invalid_sqlite", "Backup payload does not contain a valid SQLite database.", 400)

    conn: Optional[sqlite3.Connection] = None
    try:
        conn = _open_sqlite_readonly(staged_db_path)
        if hasattr(conn, "setconfig") and hasattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE"):
            try:
                conn.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
            except Exception:
                pass
        conn.execute("PRAGMA trusted_schema = OFF;")
        conn.execute("PRAGMA cell_size_check = ON;")

        ver_row = conn.execute("PRAGMA user_version;").fetchone()
        u_ver = int(ver_row[0] if ver_row else 0)
        if u_ver < 0:
            raise BackupValidationError("invalid_sqlite", "Backup database has an invalid schema version.", 400)
        if u_ver > SCHEMA_VERSION:
            raise BackupValidationError(
                "unsupported_schema_version",
                "This backup requires a newer version of PnL Journal (database schema is newer than supported).",
                400,
            )

        master_rows = conn.execute("SELECT type, name, tbl_name, sql FROM sqlite_master").fetchall()
        found_tables: set[str] = set()
        for m_type, m_name, m_tbl, m_sql in master_rows:
            t_s = str(m_type or "").lower()
            n_s = str(m_name or "")
            tbl_s = str(m_tbl or "")
            sql_s = str(m_sql or "") if m_sql is not None else ""
            if t_s == "table":
                if n_s not in _PNLBAK_ALLOWED_SQLITE_TABLES:
                    raise BackupValidationError(
                        "disallowed_sqlite_schema",
                        "Backup database contains unrecognized SQLite tables and was rejected for safety.",
                        400,
                    )
                if n_s != "sqlite_sequence" and not _PNLBAK_CREATE_TABLE_RE.match(sql_s):
                    raise BackupValidationError(
                        "disallowed_sqlite_schema",
                        "Backup database contains disallowed or virtual table definitions and was rejected for safety.",
                        400,
                    )
                found_tables.add(n_s)
            elif t_s == "index":
                is_auto = n_s.startswith("sqlite_autoindex_") and m_sql is None and tbl_s in _PNLBAK_ALLOWED_SQLITE_TABLES
                if not is_auto and (
                    n_s not in _PNLBAK_ALLOWED_SQLITE_INDEXES
                    or tbl_s not in _PNLBAK_ALLOWED_SQLITE_TABLES
                    or not _PNLBAK_CREATE_INDEX_RE.match(sql_s)
                ):
                    raise BackupValidationError(
                        "disallowed_sqlite_schema",
                        "Backup database contains unrecognized SQLite indexes and was rejected for safety.",
                        400,
                    )
            else:
                # Reject triggers, views, and any other sqlite_master object type
                raise BackupValidationError(
                    "disallowed_sqlite_schema",
                    "Backup database contains disallowed SQLite objects (triggers or views) and was rejected for safety.",
                    400,
                )

        if "executions" not in found_tables:
            raise BackupValidationError(
                "invalid_sqlite",
                "Backup database is missing core PnL Journal tables.",
                400,
            )

        ic_rows = conn.execute("PRAGMA integrity_check(20);").fetchall()
        if len(ic_rows) != 1 or str(ic_rows[0][0]).strip().lower() != "ok":
            raise BackupValidationError(
                "corrupt_sqlite",
                "Backup database failed SQLite integrity verification.",
                400,
            )

        fk_rows = conn.execute("PRAGMA foreign_key_check;").fetchall()
        if fk_rows:
            raise BackupValidationError(
                "corrupt_sqlite",
                "Backup database failed SQLite foreign-key verification.",
                400,
            )
        return u_ver
    except BackupValidationError:
        raise
    except sqlite3.DatabaseError as exc:
        raise BackupValidationError(
            "corrupt_sqlite",
            "Backup database is corrupted or unreadable by SQLite.",
            400,
        ) from exc
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def stage_journal_backup_restore(
    pnlbak_path: str,
    stage_dir: str,
    *,
    passphrase: str = "",
    target_page_size: int = 4096,
    extra_forbidden: Sequence[str] = (),
) -> Dict[str, Any]:
    """Verifies a `.pnlbak` file end-to-end (outer header, full-file HMAC/SHA-256 tag before
    decompression, bounded streaming decrypt + zlib inflate, inner SHA-256 digests, hardened
    SQLite inspection, isolated `JournalDB` schema/self-heal upgrade, and `page_size` normalization)
    strictly inside `stage_dir` without touching the live database or config."""
    abs_stage = os.path.abspath(stage_dir)
    assert_never_enforcer_path_base(abs_stage, extra_forbidden=extra_forbidden)
    ensure_private_dir(abs_stage)

    abs_bak = os.path.abspath(pnlbak_path)
    try:
        total_size = int(os.path.getsize(abs_bak))
    except OSError as exc:
        raise BackupValidationError("backup_unreadable", "Backup file could not be read.", 400) from exc

    header, header_bytes, header_len = parse_pnlbak_outer_header(abs_bak, total_size=total_size)
    nfc_pw = normalize_pnlbak_passphrase(passphrase, for_export=False)
    encrypted = bool(header["encrypted"])
    if not encrypted and nfc_pw != "":
        raise BackupValidationError(
            "unexpected_passphrase",
            "This backup is not encrypted; leave the passphrase blank to restore it.",
            400,
        )
    if encrypted and nfc_pw == "":
        raise BackupValidationError(
            "passphrase_required",
            "This backup is encrypted. Please enter the passphrase to restore it.",
            400,
        )

    payload_offset = 12 + header_len
    payload_bytes = int(header["payload_bytes"])
    if encrypted:
        salt_16b = bytes.fromhex(header["salt_hex"])
        nonce_16b = bytes.fromhex(header["nonce_hex"])
        enc_key, mac_key = _derive_pnlbak_keys(nfc_pw, salt_16b, int(header["kdf_iterations"]))
    else:
        salt_16b = b""
        nonce_16b = b""
        enc_key = b""
        mac_key = b""

    # Pass 1: Verify full-file trailing 32B tag in streaming 64 KB chunks BEFORE decrypting/decompressing
    with open(abs_bak, "rb") as fh:
        tag_hasher: Any = hmac.new(mac_key, digestmod=hashlib.sha256) if encrypted else hashlib.sha256()
        tag_hasher.update(PNLBAK_MAGIC + struct.pack(">I", header_len) + header_bytes)
        fh.seek(payload_offset)
        rem = payload_bytes
        while rem > 0:
            blk = fh.read(min(PNLBAK_CHUNK_BYTES, rem))
            if not blk:
                raise BackupValidationError(
                    "truncated_or_trailing_bytes",
                    "Backup file ended unexpectedly during verification.",
                    400,
                )
            tag_hasher.update(blk)
            rem -= len(blk)
        stored_tag = fh.read(PNLBAK_TAG_BYTES)
        extra_eof = fh.read(1)
        if len(stored_tag) != PNLBAK_TAG_BYTES or extra_eof:
            raise BackupValidationError(
                "truncated_or_trailing_bytes",
                "Backup file size mismatch (truncated tag or unexpected trailing bytes).",
                400,
            )
        if not hmac.compare_digest(tag_hasher.digest(), stored_tag):
            if encrypted:
                raise BackupValidationError(
                    "invalid_passphrase_or_tampered",
                    "Could not verify backup: incorrect passphrase or the backup file is damaged.",
                    400,
                )
            raise BackupValidationError(
                "corrupt_backup_checksum",
                "Backup checksum verification failed: the file appears corrupted or modified.",
                400,
            )

    # Pass 2: Stream-decrypt + bounded zlib inflate directly to staged_restore.db + config buffer
    staged_db_path = os.path.join(abs_stage, "staged_restore.db")
    assert_never_enforcer_path_base(staged_db_path, extra_forbidden=extra_forbidden)

    decomp = zlib.decompressobj()
    total_uncomp = 0
    phase = "prefix"  # prefix -> manifest -> db -> config -> done
    pending = bytearray()
    manifest_len = 0
    manifest: Optional[Dict[str, Any]] = None
    db_remaining = 0
    cfg_remaining = 0
    db_hasher = hashlib.sha256()
    cfg_hasher = hashlib.sha256()
    cfg_buf = bytearray()

    db_fd = os.open(staged_db_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(db_fd, "wb") as db_out:
            def _consume_plain(plain: bytes) -> None:
                nonlocal total_uncomp, phase, manifest_len, manifest, db_remaining, cfg_remaining
                if not plain:
                    return
                total_uncomp += len(plain)
                if total_uncomp > MAX_PNLBAK_UNCOMPRESSED_BYTES:
                    raise BackupValidationError(
                        "backup_uncompressed_limit",
                        "Backup exceeds the maximum safe uncompressed size limit.",
                        400,
                    )
                mv = memoryview(plain)
                pos = 0
                n = len(plain)
                while pos < n:
                    if phase == "prefix":
                        need = 12 - len(pending)
                        take = min(need, n - pos)
                        pending.extend(mv[pos : pos + take])
                        pos += take
                        if len(pending) == 12:
                            if bytes(pending[:8]) != PNLBAK_INNER_MAGIC:
                                raise BackupValidationError(
                                    "invalid_inner_format",
                                    "Backup inner container header is invalid.",
                                    400,
                                )
                            (manifest_len,) = struct.unpack(">I", pending[8:12])
                            if manifest_len == 0 or manifest_len > MAX_PNLBAK_HEADER_BYTES:
                                raise BackupValidationError(
                                    "invalid_inner_format",
                                    "Backup inner manifest length is out of bounds.",
                                    400,
                                )
                            pending.clear()
                            phase = "manifest"
                    elif phase == "manifest":
                        need = manifest_len - len(pending)
                        take = min(need, n - pos)
                        pending.extend(mv[pos : pos + take])
                        pos += take
                        if len(pending) == manifest_len:
                            m_obj = _json_loads_no_duplicate_keys(bytes(pending), err_code="invalid_inner_format")
                            pending.clear()
                            if set(m_obj.keys()) != _PNLBAK_INNER_MANIFEST_KEYS:
                                raise BackupValidationError(
                                    "invalid_inner_format",
                                    "Backup inner manifest has unexpected fields.",
                                    400,
                                )
                            d_len = m_obj.get("db_bytes")
                            d_sha = m_obj.get("db_sha256")
                            c_pres = m_obj.get("config_present")
                            c_len = m_obj.get("config_bytes")
                            c_sha = m_obj.get("config_sha256")
                            inc_s = m_obj.get("includes_secrets")
                            if type(d_len) is not int or not (1 <= d_len <= MAX_PNLBAK_DB_BYTES):
                                raise BackupValidationError("invalid_inner_format", "Invalid database size in backup manifest.", 400)
                            if type(d_sha) is not str or not _PNLBAK_HEX64_RE.fullmatch(d_sha):
                                raise BackupValidationError("invalid_inner_format", "Invalid database digest in backup manifest.", 400)
                            if type(c_pres) is not bool or type(inc_s) is not bool:
                                raise BackupValidationError("invalid_inner_format", "Invalid flags in backup manifest.", 400)
                            if type(c_len) is not int or not (0 <= c_len <= MAX_PNLBAK_CONFIG_BYTES):
                                raise BackupValidationError("invalid_inner_format", "Invalid settings size in backup manifest.", 400)
                            if c_pres:
                                if c_len == 0 or type(c_sha) is not str or not _PNLBAK_HEX64_RE.fullmatch(c_sha):
                                    raise BackupValidationError("invalid_inner_format", "Invalid settings digest in backup manifest.", 400)
                            else:
                                if c_len != 0 or c_sha != "":
                                    raise BackupValidationError("invalid_inner_format", "Unexpected settings data in backup manifest.", 400)
                            if inc_s != bool(header["includes_secrets"]):
                                raise BackupValidationError("invalid_inner_format", "Backup header and manifest flags do not match.", 400)
                            manifest = m_obj
                            db_remaining = d_len
                            cfg_remaining = c_len
                            phase = "db"
                    elif phase == "db":
                        take = min(db_remaining, n - pos)
                        chunk_b = bytes(mv[pos : pos + take])
                        db_out.write(chunk_b)
                        db_hasher.update(chunk_b)
                        db_remaining -= take
                        pos += take
                        if db_remaining == 0:
                            phase = "config" if cfg_remaining > 0 else "done"
                    elif phase == "config":
                        take = min(cfg_remaining, n - pos)
                        chunk_b = bytes(mv[pos : pos + take])
                        cfg_buf.extend(chunk_b)
                        cfg_hasher.update(chunk_b)
                        cfg_remaining -= take
                        pos += take
                        if cfg_remaining == 0:
                            phase = "done"
                    else:
                        raise BackupValidationError(
                            "truncated_or_trailing_bytes",
                            "Backup stream contains unexpected trailing uncompressed data.",
                            400,
                        )

            with open(abs_bak, "rb") as fh:
                fh.seek(payload_offset)
                rem = payload_bytes
                chunk_idx = 0
                while rem > 0:
                    blk = fh.read(min(PNLBAK_CHUNK_BYTES, rem))
                    if not blk:
                        raise BackupValidationError("truncated_or_trailing_bytes", "Backup file ended unexpectedly.", 400)
                    rem -= len(blk)
                    comp_blk = _pnlbak_xor_chunk(enc_key, nonce_16b, chunk_idx, blk) if encrypted else blk
                    chunk_idx += 1
                    try:
                        out_p = decomp.decompress(comp_blk, PNLBAK_CHUNK_BYTES)
                        _consume_plain(out_p)
                        while decomp.unconsumed_tail:
                            out_p = decomp.decompress(decomp.unconsumed_tail, PNLBAK_CHUNK_BYTES)
                            if not out_p and decomp.unconsumed_tail:
                                break
                            _consume_plain(out_p)
                        if decomp.unused_data or (decomp.eof and rem > 0):
                            raise BackupValidationError(
                                "corrupt_compressed_stream",
                                "Backup compressed stream is incomplete or contains trailing garbage.",
                                400,
                            )
                    except zlib.error as exc:
                        raise BackupValidationError(
                            "corrupt_compressed_stream",
                            "Backup compressed payload is damaged and could not be extracted.",
                            400,
                        ) from exc
                try:
                    tail_p = decomp.flush(PNLBAK_CHUNK_BYTES)
                    if tail_p:
                        _consume_plain(tail_p)
                except zlib.error as exc:
                    raise BackupValidationError(
                        "corrupt_compressed_stream",
                        "Backup compressed payload failed to finalize cleanly.",
                        400,
                    ) from exc

            db_out.flush()
            os.fsync(db_out.fileno())
    except Exception:
        raise

    if not decomp.eof or decomp.unused_data:
        raise BackupValidationError(
            "corrupt_compressed_stream",
            "Backup compressed stream is incomplete or contains trailing garbage.",
            400,
        )
    if manifest is None or phase != "done" or db_remaining != 0 or cfg_remaining != 0:
        raise BackupValidationError(
            "truncated_or_trailing_bytes",
            "Backup inner archive is incomplete.",
            400,
        )
    if db_hasher.hexdigest() != manifest["db_sha256"]:
        raise BackupValidationError(
            "corrupt_backup_checksum",
            "Extracted database digest does not match backup manifest.",
            400,
        )

    staged_config_doc: Optional[Dict[str, Any]] = None
    config_present = bool(manifest["config_present"])
    if config_present:
        if cfg_hasher.hexdigest() != manifest["config_sha256"]:
            raise BackupValidationError(
                "corrupt_backup_checksum",
                "Extracted settings digest does not match backup manifest.",
                400,
            )
        staged_config_doc = _json_loads_no_duplicate_keys(bytes(cfg_buf), err_code="invalid_config_json")

    # Hardened read-only SQLite pre-heal inspection BEFORE instantiating JournalDB
    _inspect_staged_sqlite_hardened(staged_db_path)

    # Run JournalDB schema init, column migrations, and startup self-heals inside isolated stage_dir
    try:
        staged_db = JournalDB(staged_db_path)
        del staged_db
    except Exception as exc:
        raise BackupValidationError(
            "staged_upgrade_failed",
            "Backup database failed isolated schema verification/upgrade.",
            400,
        ) from exc

    # Normalize PRAGMA page_size to match live DB & switch to clean single-file DELETE mode
    eff_target_ps = (
        int(target_page_size)
        if (isinstance(target_page_size, int) and 512 <= target_page_size <= 65536 and (target_page_size & (target_page_size - 1)) == 0)
        else 4096
    )
    norm_conn = sqlite3.connect(staged_db_path, timeout=10.0, isolation_level=None)
    try:
        norm_conn.execute("PRAGMA journal_mode = DELETE;")
        ps_row = norm_conn.execute("PRAGMA page_size;").fetchone()
        cur_ps = int(ps_row[0] if ps_row and ps_row[0] else 4096)
        if cur_ps != eff_target_ps:
            norm_conn.execute(f"PRAGMA page_size = {eff_target_ps};")
            norm_conn.execute("VACUUM;")
            norm_conn.execute("PRAGMA journal_mode = DELETE;")
        norm_ohlcv_cols = {
            str(r[1]) for r in norm_conn.execute("PRAGMA table_info(ohlcv_days)").fetchall()
        }
        norm_ohlcv_count_sql = (
            "SELECT COALESCE((SELECT SUM(bar_count) FROM ohlcv_days WHERE bars_zblob IS NOT NULL), 0) + (SELECT COUNT(*) FROM ohlcv_bars)"
            if "bars_zblob" in norm_ohlcv_cols
            else "SELECT COUNT(*) FROM ohlcv_bars"
        )
        counts: Dict[str, int] = {}
        for tbl_k, sql_c in (
            ("executions", "SELECT COUNT(*) FROM executions"),
            ("closed_trades", "SELECT COUNT(*) FROM trades WHERE status = 'CLOSED' AND is_excluded = 0"),
            ("excluded_trades", "SELECT COUNT(*) FROM trades WHERE is_excluded = 1"),
            ("daily_notes", "SELECT COUNT(*) FROM daily_notes"),
            ("ai_reviews", "SELECT COUNT(*) FROM ai_reviews"),
            ("ohlcv_bars", norm_ohlcv_count_sql),
        ):
            r_c = norm_conn.execute(sql_c).fetchone()
            counts[tbl_k] = int(r_c[0] or 0) if r_c else 0
    except sqlite3.DatabaseError as exc:
        raise BackupValidationError(
            "corrupt_sqlite",
            "Staged backup database failed schema or page-size normalization checks.",
            400,
        ) from exc
    finally:
        norm_conn.close()

    if not JournalDB._verify_sqlite_file_quick_check(staged_db_path):
        raise BackupValidationError(
            "corrupt_sqlite",
            "Staged backup database failed final integrity verification.",
            400,
        )

    return {
        "staged_db_path": staged_db_path,
        "staged_config_doc": staged_config_doc,
        "config_present": config_present,
        "config_status": str(manifest.get("config_status") or ("included" if config_present else "absent")),
        "header": header,
        "counts": counts,
    }


def sanitize_and_merge_restored_config(
    staged_config_doc: Optional[Dict[str, Any]],
    *,
    config_present: bool,
    includes_secrets: bool,
    existing_local_doc: Optional[Dict[str, Any]] = None,
    preserve_local_secrets: bool = True,
    enforcer_detected: bool = False,
    enforcer_schwab_app_key: str = "",
    extra_forbidden: Sequence[str] = (),
) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """Reconstructs restored `pnl_journal_config.json` via strict top-level key allowlist and
    cross-machine safety rules. Returns `(merged_doc_or_None, notices)`. When `not config_present`,
    returns `(None, [])` so the target PC's local config stays completely untouched."""
    if not config_present or not isinstance(staged_config_doc, dict):
        return None, []

    notices: List[str] = []
    cleaned: Dict[str, Any] = {}
    for k, v in staged_config_doc.items():
        if k in _PNLBAK_ALLOWED_CONFIG_TOP_KEYS:
            cleaned[k] = copy.deepcopy(v)

    if not includes_secrets:
        cleaned = sanitize_config_for_backup_export(cleaned, include_secrets=False)

    if type(cleaned.get("schema_version")) is not int:
        cleaned["schema_version"] = 1

    # Normalize container types on allowlisted config keys so malformed nested values never crash post-swap
    if "brokers" in cleaned:
        raw_br = cleaned["brokers"]
        if isinstance(raw_br, dict):
            cleaned["brokers"] = {bk: bv for bk, bv in raw_br.items() if isinstance(bk, str) and isinstance(bv, dict)}
        else:
            cleaned.pop("brokers", None)
    if "ai_review" in cleaned:
        raw_ai = cleaned["ai_review"]
        if isinstance(raw_ai, dict):
            if "providers" in raw_ai:
                if isinstance(raw_ai["providers"], dict):
                    raw_ai["providers"] = {
                        pk: pv for pk, pv in raw_ai["providers"].items() if isinstance(pk, str) and isinstance(pv, dict)
                    }
                else:
                    raw_ai.pop("providers", None)
        else:
            cleaned.pop("ai_review", None)
    if "discovered_accounts_cache" in cleaned and not isinstance(cleaned["discovered_accounts_cache"], dict):
        cleaned.pop("discovered_accounts_cache", None)
    if "disabled_sync_accounts" in cleaned and not isinstance(cleaned["disabled_sync_accounts"], list):
        cleaned.pop("disabled_sync_accounts", None)
    if "auto_stop_on_tab_close" in cleaned and type(cleaned["auto_stop_on_tab_close"]) is not bool:
        cleaned.pop("auto_stop_on_tab_close", None)
    if "chart_prefs" in cleaned:
        norm_cp = normalize_chart_prefs(cleaned["chart_prefs"], strict=False)
        if norm_cp is not None:
            cleaned["chart_prefs"] = norm_cp
        else:
            cleaned.pop("chart_prefs", None)

    # 1. Cross-machine `default_tos_folder` check
    raw_tos = cleaned.get("default_tos_folder")
    if isinstance(raw_tos, str) and raw_tos.strip():
        cand = raw_tos.strip()
        if cand == "~" or cand.startswith("~/") or cand.startswith("~\\"):
            cand = os.path.expanduser(cand)
        is_unc = cand.startswith("\\\\") or cand.startswith("//")
        if (
            not is_unc
            and os.path.isabs(cand)
            and os.path.isdir(cand)
            and not is_enforcer_protected_path(cand, extra_forbidden=extra_forbidden)
        ):
            cleaned["default_tos_folder"] = os.path.abspath(cand)
        else:
            cleaned.pop("default_tos_folder", None)
            notices.append("Cleared remembered CSV folder from backup because that directory does not exist on this PC.")
    else:
        cleaned.pop("default_tos_folder", None)

    # 2. `use_enforcer_credentials` cross-machine safety (never flip False -> True from an import)
    backup_had_enforcer = cleaned.get("use_enforcer_credentials") is True
    local_doc = existing_local_doc if isinstance(existing_local_doc, dict) else {}
    if "chart_prefs" not in staged_config_doc and "chart_prefs" not in cleaned and "chart_prefs" in local_doc:
        local_cp = normalize_chart_prefs(local_doc.get("chart_prefs"), strict=False)
        if local_cp is not None:
            cleaned["chart_prefs"] = local_cp
    # Preserve host-local Tailscale Serve opt-in without ever importing it from a `.pnlbak` archive
    if local_doc.get("allow_tailscale_serve") is True:
        cleaned["allow_tailscale_serve"] = True
    local_toggle = (
        local_doc["use_enforcer_credentials"]
        if type(local_doc.get("use_enforcer_credentials")) is bool
        else None
    )
    if not enforcer_detected:
        cleaned["use_enforcer_credentials"] = False
        if backup_had_enforcer:
            notices.append("Disabled PnL Enforcer Link because PnL Enforcer was not detected on this PC.")
    else:
        if local_toggle is not None:
            cleaned["use_enforcer_credentials"] = local_toggle
            if backup_had_enforcer and not local_toggle:
                notices.append("Kept local standalone mode (restoring a backup never auto-enables PnL Enforcer Link).")
        else:
            cleaned["use_enforcer_credentials"] = False
            if backup_had_enforcer:
                notices.append("PnL Enforcer Link from the backup was not auto-enabled; toggle it in Settings if desired.")

    # 3. Preserve local secrets when backup has no secrets and `preserve_local_secrets=True`
    if not includes_secrets and preserve_local_secrets and local_doc:
        local_brokers = local_doc.get("brokers") if isinstance(local_doc.get("brokers"), dict) else {}
        if local_brokers:
            dst_brokers = cleaned.get("brokers") if isinstance(cleaned.get("brokers"), dict) else {}
            cleaned["brokers"] = dst_brokers
            for b_name in ("SCHWAB", "WEBULL"):
                lb = local_brokers.get(b_name)
                if isinstance(lb, dict) and lb:
                    dst_brokers[b_name] = copy.deepcopy(lb)

        local_ai = local_doc.get("ai_review") if isinstance(local_doc.get("ai_review"), dict) else {}
        if local_ai:
            dst_ai = cleaned.get("ai_review") if isinstance(cleaned.get("ai_review"), dict) else {}
            if isinstance(local_ai.get("api_key"), str) and local_ai["api_key"].strip():
                dst_ai["api_key"] = local_ai["api_key"]
                cleaned["ai_review"] = dst_ai
            l_provs = local_ai.get("providers") if isinstance(local_ai.get("providers"), dict) else {}
            for p_name, p_cfg in l_provs.items():
                if isinstance(p_cfg, dict) and isinstance(p_cfg.get("api_key"), str) and p_cfg["api_key"].strip():
                    dst_provs = dst_ai.get("providers") if isinstance(dst_ai.get("providers"), dict) else {}
                    dst_p = dst_provs.get(p_name) if isinstance(dst_provs.get(p_name), dict) else {}
                    dst_p["api_key"] = p_cfg["api_key"]
                    dst_provs[p_name] = dst_p
                    dst_ai["providers"] = dst_provs
                    cleaned["ai_review"] = dst_ai

        if "discovered_accounts_cache" in local_doc and isinstance(local_doc["discovered_accounts_cache"], dict):
            cleaned["discovered_accounts_cache"] = copy.deepcopy(local_doc["discovered_accounts_cache"])
        if isinstance(local_doc.get("bug_report_url"), str) and local_doc["bug_report_url"].strip():
            cleaned["bug_report_url"] = local_doc["bug_report_url"]

    # 4. Guard against standalone Schwab App Key colliding with PnL Enforcer's Schwab App Key
    enf_sc_key = str(enforcer_schwab_app_key or "").strip()
    if enf_sc_key:
        dst_brokers = cleaned.get("brokers") if isinstance(cleaned.get("brokers"), dict) else None
        if isinstance(dst_brokers, dict) and isinstance(dst_brokers.get("SCHWAB"), dict):
            sc_doc = dst_brokers["SCHWAB"]
            if str(sc_doc.get("app_key") or "").strip() == enf_sc_key:
                for f_rm in ("app_key", "app_secret", "selected_account_id", "cached_accounts"):
                    sc_doc.pop(f_rm, None)
                notices.append(
                    "Removed standalone Schwab API credentials from restored config because the App Key collides with PnL Enforcer."
                )

    return cleaned, notices


def _prune_pre_restore_backups(
    backups_dir: str,
    db_basename: str,
    cfg_basename: Optional[str],
    *,
    keep: int = PNLBAK_PRE_RESTORE_KEEP,
    extra_forbidden: Sequence[str] = (),
) -> int:
    """Prunes `.pre_restore.<ts>.bak` DB/config pairs beyond the newest `keep` entries."""
    if not backups_dir or not os.path.isdir(backups_dir):
        return 0
    db_entries: List[Tuple[int, str, str, str]] = []
    try:
        for entry in os.listdir(backups_dir):
            m = _PNLBAK_PRE_RESTORE_RE.fullmatch(entry)
            if not m or m.group(1) != db_basename:
                continue
            full_p = os.path.join(backups_dir, entry)
            try:
                st = os.stat(full_p)
                mtime_ns = int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000)))
            except OSError:
                mtime_ns = 0
            db_entries.append((mtime_ns, entry, m.group(2), full_p))
    except OSError:
        return 0

    db_entries.sort(key=lambda t: (t[0], t[1]), reverse=True)
    removed = 0
    for _, _, ts_tag, db_p in db_entries[max(1, int(keep)):]:
        targets = [db_p]
        if cfg_basename:
            targets.append(os.path.join(backups_dir, f"{cfg_basename}.pre_restore.{ts_tag}.bak"))
        for tgt in targets:
            if not os.path.exists(tgt):
                continue
            try:
                assert_never_enforcer_path_base(tgt, extra_forbidden=extra_forbidden)
                os.remove(tgt)
                removed += 1
            except OSError:
                pass
    return removed


def apply_staged_db_restore(
    db: JournalDB,
    staged_db_path: str,
    *,
    backups_dir: Optional[str] = None,
    journal_config_path: Optional[str] = None,
    extra_forbidden: Sequence[str] = (),
    busy_deadline_sec: float = 5.0,
) -> Dict[str, Any]:
    """Atomically swaps a verified, page-size-normalized staged SQLite DB onto `db` using
    SQLite's online `.backup()` API (preserving open WAL readers on Windows with zero
    `WinError 32` and stable `SERVER_DB_ID`), taking `.pre_restore.<ts>.bak` safety copies first,
    rotating `data_epoch`, and pruning old `.pre_restore` pairs beyond the newest 5."""
    if not db.db_path or db.db_path == ":memory:":
        raise BackupValidationError("db_not_file", "Cannot restore onto an in-memory database.", 400)
    db_abs = os.path.abspath(db.db_path)
    assert_never_enforcer_path_base(db_abs, extra_forbidden=extra_forbidden)
    bak_dir = os.path.abspath(
        backups_dir or os.path.join(os.path.dirname(db_abs), JOURNAL_BACKUPS_DIR_NAME)
    )
    assert_never_enforcer_path_base(bak_dir, extra_forbidden=extra_forbidden)
    ensure_private_dir(bak_dir)

    timeout_ms = max(200, int(float(busy_deadline_sec) * 1000))
    db_basename = os.path.basename(db_abs)
    cfg_basename = os.path.basename(os.path.abspath(journal_config_path)) if journal_config_path else None

    with db._write_lock:
        # 1. Probe live DB write lock up front so an external BEGIN IMMEDIATE lock aborts cleanly
        #    within busy_deadline_sec leaving live DB byte-identical.
        probe_conn = sqlite3.connect(db_abs, timeout=max(0.2, float(busy_deadline_sec)), isolation_level=None)
        try:
            probe_conn.execute(f"PRAGMA busy_timeout = {timeout_ms};")
            try:
                probe_conn.execute("BEGIN IMMEDIATE;")
                probe_conn.execute("ROLLBACK;")
            except sqlite3.OperationalError as exc:
                low_e = str(exc).lower()
                if "locked" in low_e or "busy" in low_e:
                    raise JournalDBBusyError(
                        "Database is currently locked by another process. Close any external tool holding the database and try again."
                    ) from exc
                raise
        finally:
            probe_conn.close()

        # 2. Take verified `.pre_restore.<ts>.bak` DB safety backup + companion config backup
        ts_tag = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S") + "_" + secrets.token_hex(2)
        pre_db_bak = os.path.join(bak_dir, f"{db_basename}.pre_restore.{ts_tag}.bak")
        assert_never_enforcer_path_base(pre_db_bak, extra_forbidden=extra_forbidden)
        tmp_pre_db = f"{pre_db_bak}.tmp.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}"
        assert_never_enforcer_path_base(tmp_pre_db, extra_forbidden=extra_forbidden)
        try:
            s_c = sqlite3.connect(db_abs, timeout=10.0)
            try:
                s_c.execute("PRAGMA busy_timeout = 5000;")
                b_c = sqlite3.connect(tmp_pre_db, timeout=10.0)
                try:
                    s_c.backup(b_c)
                    b_c.execute("PRAGMA journal_mode = DELETE;")
                finally:
                    b_c.close()
            finally:
                s_c.close()
            if not JournalDB._verify_sqlite_file_quick_check(tmp_pre_db):
                raise BackupValidationError(
                    "pre_restore_backup_failed",
                    "Restore aborted: automatic pre-restore safety backup failed integrity verification.",
                    500,
                )
            os.replace(tmp_pre_db, pre_db_bak)
        finally:
            for p_cl in (tmp_pre_db, f"{tmp_pre_db}-wal", f"{tmp_pre_db}-shm", f"{tmp_pre_db}-journal"):
                if os.path.exists(p_cl):
                    try:
                        os.remove(p_cl)
                    except OSError:
                        pass

        pre_cfg_bak: Optional[str] = None
        if journal_config_path and os.path.isfile(journal_config_path):
            cfg_abs = os.path.abspath(journal_config_path)
            pre_cfg_bak = os.path.join(bak_dir, f"{os.path.basename(cfg_abs)}.pre_restore.{ts_tag}.bak")
            assert_never_enforcer_path_base(pre_cfg_bak, extra_forbidden=extra_forbidden)
            tmp_pre_cfg = f"{pre_cfg_bak}.tmp.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}"
            assert_never_enforcer_path_base(tmp_pre_cfg, extra_forbidden=extra_forbidden)
            try:
                with open(cfg_abs, "rb") as rf:
                    raw_cfg = rf.read()
                fd_c = os.open(tmp_pre_cfg, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd_c, "wb") as wf:
                    wf.write(raw_cfg)
                    wf.flush()
                    os.fsync(wf.fileno())
                os.replace(tmp_pre_cfg, pre_cfg_bak)
            finally:
                if os.path.exists(tmp_pre_cfg):
                    try:
                        os.remove(tmp_pre_cfg)
                    except OSError:
                        pass

        # 3. Atomic online swap via SQLite `.backup(live_conn, pages=-1, progress=deadline_cb)`
        # Preserve any already-established local machine `support_tester_id` across older backup restores.
        local_tester_id = db.peek_support_tester_id()
        local_tester_source: Optional[str] = None
        if local_tester_id:
            try:
                _src_meta_conn = db._connect()
                try:
                    _src_row = _src_meta_conn.execute(
                        "SELECT meta_value FROM journal_meta WHERE meta_key = 'support_tester_id_source'"
                    ).fetchone()
                    if _src_row and str(_src_row["meta_value"] or "").strip():
                        local_tester_source = str(_src_row["meta_value"]).strip()
                finally:
                    _src_meta_conn.close()
            except Exception:
                local_tester_source = None

        deadline_mono = time.monotonic() + max(0.5, float(busy_deadline_sec))

        def _deadline_cb(status: int, remaining: int, _total: int) -> None:
            if remaining > 0 and status in (5, 6) and time.monotonic() > deadline_mono:
                raise JournalDBBusyError("Restore timed out waiting for database lock.")

        staged_conn = _open_sqlite_readonly(staged_db_path)
        live_conn = sqlite3.connect(db_abs, timeout=max(0.2, float(busy_deadline_sec)), isolation_level=None)
        try:
            live_conn.execute(f"PRAGMA busy_timeout = {timeout_ms};")
            try:
                staged_conn.backup(live_conn, pages=-1, progress=_deadline_cb)
            except sqlite3.OperationalError as exc:
                low_e = str(exc).lower()
                if "locked" in low_e or "busy" in low_e:
                    raise JournalDBBusyError(
                        "Database is currently locked by another process. Please retry once the lock clears."
                    ) from exc
                raise
            live_conn.execute("PRAGMA journal_mode = WAL;")
            try:
                live_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except sqlite3.OperationalError:
                pass
            new_epoch = db.rotate_data_epoch(conn=live_conn)
            if local_tester_id and _SUPPORT_TESTER_ID_RE.fullmatch(local_tester_id):
                ts_now = now_utc_iso()
                live_conn.execute("BEGIN IMMEDIATE;")
                try:
                    live_conn.execute(
                        "INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc) VALUES ('support_tester_id', ?, ?)",
                        (local_tester_id, ts_now),
                    )
                    if local_tester_source:
                        live_conn.execute(
                            "INSERT OR REPLACE INTO journal_meta (meta_key, meta_value, updated_at_utc) VALUES ('support_tester_id_source', ?, ?)",
                            (local_tester_source, ts_now),
                        )
                    else:
                        live_conn.execute(
                            "DELETE FROM journal_meta WHERE meta_key = 'support_tester_id_source'"
                        )
                    live_conn.execute("COMMIT;")
                except Exception:
                    try:
                        if live_conn.in_transaction:
                            live_conn.execute("ROLLBACK;")
                    except Exception:
                        pass
                    raise
        finally:
            try:
                staged_conn.close()
            except Exception:
                pass
            try:
                live_conn.close()
            except Exception:
                pass

        _prune_pre_restore_backups(
            bak_dir,
            db_basename,
            cfg_basename,
            keep=PNLBAK_PRE_RESTORE_KEEP,
            extra_forbidden=extra_forbidden,
        )

        return {
            "ok": True,
            "data_epoch": new_epoch,
            "pre_restore_db_path": pre_db_bak,
            "pre_restore_db_name": os.path.basename(pre_db_bak),
            "pre_restore_cfg_path": pre_cfg_bak,
        }


def rollback_db_from_pre_restore(
    db: JournalDB,
    pre_restore_db_path: str,
    *,
    busy_deadline_sec: float = 5.0,
) -> None:
    """Best-effort rollback of `db` from a `.pre_restore.*.bak` snapshot via SQLite `.backup()`
    if a subsequent config replacement step fails during restore commit."""
    if not db.db_path or db.db_path == ":memory:" or not os.path.isfile(pre_restore_db_path):
        return
    timeout_ms = max(200, int(float(busy_deadline_sec) * 1000))
    with db._write_lock:
        pre_conn = _open_sqlite_readonly(pre_restore_db_path)
        live_conn = sqlite3.connect(db.db_path, timeout=max(0.5, float(busy_deadline_sec)), isolation_level=None)
        try:
            live_conn.execute(f"PRAGMA busy_timeout = {timeout_ms};")
            pre_conn.backup(live_conn, pages=-1)
            live_conn.execute("PRAGMA journal_mode = WAL;")
            try:
                live_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except sqlite3.OperationalError:
                pass
        finally:
            try:
                pre_conn.close()
            except Exception:
                pass
            try:
                live_conn.close()
            except Exception:
                pass


def sweep_orphan_pnlbak_staging_dirs(
    base_dir: str,
    *,
    max_age_sec: float = 0.0,
    extra_forbidden: Sequence[str] = (),
) -> int:
    """Removes abandoned `.pnlbak_work_*` and `.pnlbak_stage_*` staging directories left behind
    after an unclean process termination."""
    if not base_dir or not os.path.isdir(base_dir):
        return 0
    abs_base = os.path.abspath(base_dir)
    assert_never_enforcer_path_base(abs_base, extra_forbidden=extra_forbidden)
    now_t = time.time()
    swept = 0
    try:
        for entry in os.listdir(abs_base):
            if not (entry.startswith(".pnlbak_work_") or entry.startswith(".pnlbak_stage_")):
                continue
            cand = os.path.join(abs_base, entry)
            if not os.path.isdir(cand) or os.path.islink(cand):
                continue
            if max_age_sec > 0.0:
                try:
                    if (now_t - os.path.getmtime(cand)) < max_age_sec:
                        continue
                except OSError:
                    continue
            try:
                assert_never_enforcer_path_base(cand, extra_forbidden=extra_forbidden)
                shutil.rmtree(cand, ignore_errors=True)
                if not os.path.exists(cand):
                    swept += 1
            except Exception:
                pass
    except OSError:
        pass
    return swept
