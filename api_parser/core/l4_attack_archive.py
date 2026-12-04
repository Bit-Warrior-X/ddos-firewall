# core/l4_attack_archive.py
"""Read Sparta's per-attack archives (logs/sparta/attacks/<stamp>-req_<id>.log).

Header / footer written by Sparta (ebpf_firewall_log.c attack_log_open/close):

    # req_id   : 1883284568014849
    # started  : 2026-11-30 13:02:03
    # classes  : RST
    # class join: ACK
    ...
    # ended    : 2026-11-30 13:02:14
    # duration : 11 s

Times are the edge's local wall clock.
"""
from __future__ import annotations

import os
import re
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

import config

ARCHIVE_NAME_RE = re.compile(r"^(\d{8}-\d{6})-req_(\d+)\.log$")
# An unclosed archive that is not the one Sparta has open was cut off
# (crash / kill -9); report it ended at its last write.
_UNCLOSED_ACTIVE_MAX_AGE = 3600

_cache: Dict[str, Tuple[int, int, Dict[str, Any]]] = {}
_cache_lock = threading.Lock()


def _firewall_config_value(key: str) -> Optional[str]:
    try:
        with open(config.FIREWALL_CONFIG_PATH, "r") as fh:
            for line in fh:
                text = line.split("#", 1)[0].strip()
                if "=" not in text:
                    continue
                name, value = text.split("=", 1)
                if name.strip() == key:
                    return value.strip()
    except OSError:
        pass
    return None


def archive_dir() -> str:
    """Resolved path (sparta/logs may be a compatibility symlink to logs/sparta)."""
    value = _firewall_config_value("attack_log_dir")
    if not value or value in ("off", "none", "0", "-"):
        value = getattr(config, "SPARTA_ATTACK_LOG_DIR",
                        "/usr/local/share/dorian/logs/sparta/attacks")
    return os.path.realpath(value)


def main_log_dir() -> str:
    value = _firewall_config_value("log")
    if value and value not in ("off", "none", "0", "-"):
        value = os.path.dirname(value) if value.endswith(".log") else value
    else:
        value = getattr(config, "SPARTA_LOG_DIR", "/usr/local/share/dorian/logs/sparta")
    return os.path.realpath(value)


def open_archive_path(directory: Optional[str] = None) -> Optional[str]:
    """Archive Sparta currently writes to (target of attacks/latest.log)."""
    link = os.path.join(directory or archive_dir(), "latest.log")
    try:
        return os.path.realpath(link) if os.path.islink(link) else None
    except OSError:
        return None


def list_archives(directory: Optional[str] = None) -> List[Tuple[str, str, os.stat_result]]:
    """[(path, req_id, stat)] for every archive file, oldest name first."""
    directory = directory or archive_dir()
    out = []
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return out
    for name in names:
        m = ARCHIVE_NAME_RE.match(name)
        if not m:
            continue
        path = os.path.join(directory, name)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if not os.path.isfile(path) or os.path.islink(path):
            continue
        out.append((path, m.group(2), st))
    return out


def _local_ts(text: str) -> Optional[int]:
    try:
        return int(time.mktime(time.strptime(text.strip(), "%Y-%m-%d %H:%M:%S")))
    except (ValueError, OverflowError):
        return None


def _add_classes(out: List[str], value: str) -> None:
    for part in value.split(","):
        part = part.strip()
        if part and part != "-" and part not in out:
            out.append(part)


def _parse(path: str) -> Dict[str, Any]:
    meta: Dict[str, Any] = {"classes": []}
    with open(path, "rb") as fh:
        for raw in fh:
            if not raw.startswith(b"# "):
                continue
            line = raw.decode("utf-8", errors="replace")[2:].strip()
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key = key.strip()
            value = value.strip()
            if key == "started" and "started_at" not in meta:
                meta["started_at"] = _local_ts(value)
            elif key == "ended":
                meta["ended_at"] = _local_ts(value)
            elif key in ("classes", "class join"):
                _add_classes(meta["classes"], value)
    return meta


def read_archive(path: str, st: Optional[os.stat_result] = None) -> Dict[str, Any]:
    st = st or os.stat(path)
    with _cache_lock:
        hit = _cache.get(path)
        if hit and hit[0] == st.st_mtime_ns and hit[1] == st.st_size:
            return hit[2]
    meta = _parse(path)
    with _cache_lock:
        _cache[path] = (st.st_mtime_ns, st.st_size, meta)
    return meta


def list_attacks(since: int, limit: int) -> List[Dict[str, Any]]:
    """L4 attacks active at or after `since`, oldest first (panel reconciliation)."""
    directory = archive_dir()
    current = open_archive_path(directory)
    now = time.time()
    items = []
    seen = set()
    for path, req_id, st in list_archives(directory):
        try:
            meta = read_archive(path, st)
        except OSError:
            continue
        started = meta.get("started_at") or int(st.st_mtime)
        ended = meta.get("ended_at")
        status = "ended"
        if ended is None:
            if path == current and now - st.st_mtime < _UNCLOSED_ACTIVE_MAX_AGE:
                status = "active"
            else:
                ended = int(st.st_mtime)
        if status == "ended" and ended < since and started < since:
            continue
        seen.add(path)
        item = {
            "req_id": req_id,
            "layer": "L4",
            "status": status,
            "started_at": int(started),
            "classes": list(meta.get("classes") or []),
        }
        if status == "ended":
            item["ended_at"] = int(ended)
        items.append(item)
    with _cache_lock:
        for stale in [p for p in _cache if p not in seen and not os.path.exists(p)]:
            _cache.pop(stale, None)
    items.sort(key=lambda i: i["started_at"])
    return items[:limit]
