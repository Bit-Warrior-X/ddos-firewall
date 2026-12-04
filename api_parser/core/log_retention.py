# core/log_retention.py
"""Bounded retention for the edge logs under /usr/local/share/dorian/logs.

  logs/sparta/attacks/*-req_<id>.log    ATTACK_ARCHIVE_RETENTION_DAYS (30) and
                                        ATTACK_ARCHIVE_MAX_BYTES (1 GB), oldest first
  logs/sparta/<prefix>-YYYYMMDD-HH.log  SPARTA_LOG_RETENTION_DAYS (14)
  logs/angelos/angelos.log              rotated at ROTATE_MAX_BYTES (copy + truncate:
  logs/athens/athens_error.log          writers use O_APPEND), rotated copies kept
                                        ROTATED_LOG_RETENTION_DAYS (14)

An archive is never deleted while Sparta still writes to it or while reports
for its req_id are waiting in the report spool. Athens prunes its own access
logs (resty.access_logs).
"""
from __future__ import annotations

import os
import re
import shutil
import threading
import time
from typing import Set

import config
from core import l4_attack_archive, report_spool

ARCHIVE_RETENTION_DAYS = int(getattr(config, "ATTACK_ARCHIVE_RETENTION_DAYS", 30))
ARCHIVE_MAX_BYTES = int(getattr(config, "ATTACK_ARCHIVE_MAX_BYTES", 1024 ** 3))
SPARTA_LOG_RETENTION_DAYS = int(getattr(config, "SPARTA_LOG_RETENTION_DAYS", 14))
ROTATED_LOGS = tuple(getattr(config, "ROTATED_LOG_FILES", (
    "/usr/local/share/dorian/logs/angelos/angelos.log",
    "/usr/local/share/dorian/logs/athens/athens_error.log",
)))
ROTATE_MAX_BYTES = int(getattr(config, "ROTATE_MAX_BYTES", 50 * 1024 * 1024))
ROTATED_LOG_RETENTION_DAYS = int(getattr(config, "ROTATED_LOG_RETENTION_DAYS", 14))
INTERVAL = int(getattr(config, "LOG_RETENTION_INTERVAL", 600))

HOURLY_LOG_RE = re.compile(r"^.+-(\d{8}-\d{2})\.log$")
ROTATED_SUFFIX_RE = r"-\d{8}-\d{6}\.log$"


def _log(msg: str) -> None:
    print("[LOG_RETENTION] " + msg, flush=True)


def _remove(path: str) -> bool:
    try:
        os.remove(path)
        return True
    except OSError as exc:
        _log(f"remove {path} failed: {exc}")
        return False


def prune_attack_archives(now: float, pending: Set[str]) -> int:
    directory = l4_attack_archive.archive_dir()
    current = l4_attack_archive.open_archive_path(directory)
    archives = l4_attack_archive.list_archives(directory)
    archives.sort(key=lambda a: a[2].st_mtime)

    def protected(path: str, req_id: str) -> bool:
        return path == current or req_id in pending

    cutoff = now - ARCHIVE_RETENTION_DAYS * 86400
    removed = 0
    kept = []
    for path, req_id, st in archives:
        if st.st_mtime < cutoff and not protected(path, req_id) and _remove(path):
            removed += 1
        else:
            kept.append((path, req_id, st))

    total = sum(st.st_size for _, _, st in kept)
    for path, req_id, st in kept:
        if total <= ARCHIVE_MAX_BYTES:
            break
        if protected(path, req_id):
            continue
        if _remove(path):
            removed += 1
            total -= st.st_size
    return removed


def prune_sparta_hourly_logs(now: float) -> int:
    directory = l4_attack_archive.main_log_dir()
    cutoff = time.strftime("%Y%m%d-%H", time.localtime(now - SPARTA_LOG_RETENTION_DAYS * 86400))
    removed = 0
    try:
        names = os.listdir(directory)
    except OSError:
        return 0
    for name in names:
        m = HOURLY_LOG_RE.match(name)
        if not m or m.group(1) >= cutoff:
            continue
        path = os.path.join(directory, name)
        if os.path.isfile(path) and not os.path.islink(path) and _remove(path):
            removed += 1
    return removed


def rotate_logs(now: float) -> int:
    """Rotate oversized append-only logs and prune old rotated copies."""
    rotated = 0
    cutoff = now - ROTATED_LOG_RETENTION_DAYS * 86400
    for path in ROTATED_LOGS:
        base, _ext = os.path.splitext(os.path.basename(path))
        directory = os.path.dirname(path)
        try:
            if os.path.getsize(path) > ROTATE_MAX_BYTES:
                dest = os.path.join(
                    directory, f"{base}-{time.strftime('%Y%m%d-%H%M%S', time.localtime(now))}.log")
                shutil.copyfile(path, dest)
                os.truncate(path, 0)
                rotated += 1
        except FileNotFoundError:
            pass
        except OSError as exc:
            _log(f"rotate {path} failed: {exc}")
        pattern = re.compile("^" + re.escape(base) + ROTATED_SUFFIX_RE)
        try:
            names = os.listdir(directory)
        except OSError:
            continue
        for name in names:
            old = os.path.join(directory, name)
            if pattern.match(name):
                try:
                    if os.path.getmtime(old) < cutoff:
                        _remove(old)
                except OSError:
                    pass
    return rotated


def prune_once() -> None:
    now = time.time()
    rotate_logs(now)
    try:
        pending = report_spool.pending_req_ids()
    except Exception as exc:
        # Without the spool we cannot tell which archives are still needed.
        _log(f"report spool unavailable ({exc}); skipping attack archive pruning")
        pending = None
    archives = prune_attack_archives(now, pending) if pending is not None else 0
    hourly = prune_sparta_hourly_logs(now)
    if archives or hourly:
        _log(f"removed {archives} attack archive(s), {hourly} hourly log(s)")


def _run_loop() -> None:
    _log(f"started archives={ARCHIVE_RETENTION_DAYS}d/{ARCHIVE_MAX_BYTES}B "
         f"hourly={SPARTA_LOG_RETENTION_DAYS}d rotate={ROTATE_MAX_BYTES}B/"
         f"{ROTATED_LOG_RETENTION_DAYS}d interval={INTERVAL}s")
    while True:
        try:
            prune_once()
        except Exception as exc:
            _log(f"error: {exc}")
        time.sleep(INTERVAL)


def start_log_retention() -> threading.Thread:
    thread = threading.Thread(target=_run_loop, daemon=True, name="log_retention")
    thread.start()
    return thread
