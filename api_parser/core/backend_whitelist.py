# core/backend_whitelist.py
"""Ensure critical IPs are on the L4 whitelist before / while Sparta runs.

Sources:
  - Panel backend IPs (PANEL_BACKEND_IPS; the panel host is behind Cloudflare,
    so DNS of API_BASE_URL does not return the real backend address)
  - L7 upstream (origin) IPs from Redis
  - GeoDB download hosts (GEODB_DOWNLOAD_HOSTS, resolved via DNS)
  - Optional static L4_INFRA_WHITELIST_IPS
"""
import socket
import threading
import time
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlparse

import config
from core.database import DatabaseManager
from core.firewall import execute_sparta_command
from core.redis_client import RedisClient

BACKEND_WHITELIST_REASON = "L7 upstream backend"
PANEL_WHITELIST_REASON = "panel backend"
GEODB_WHITELIST_REASON = "geodb download"
INFRA_WHITELIST_REASON = "infra whitelist"


def _is_ipv4(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def ip_from_ip_port(ip_port: str) -> Optional[str]:
    """Extract IPv4 host from `ip`, `ip:port`, or `http(s)://ip:port` forms."""
    raw = (ip_port or "").strip()
    if not raw:
        return None

    if "://" in raw:
        host = urlparse(raw).hostname
        if host and _is_ipv4(host):
            return host
        return None

    # Strip brackets for rare [ipv4]:port misuse; IPv6 not supported by L4 map.
    if raw.startswith("["):
        end = raw.find("]")
        if end > 1:
            host = raw[1:end]
            return host if _is_ipv4(host) else None
        return None

    host = raw.rsplit(":", 1)[0].strip() if raw.count(":") == 1 else raw
    # IPv6 has multiple colons — skip (Sparta allowed_ips is IPv4-only).
    if raw.count(":") > 1:
        return None
    return host if _is_ipv4(host) else None


def resolve_host_ipv4s(host: str) -> List[str]:
    """Resolve a hostname (or pass through an IPv4 literal) to IPv4 addresses."""
    host = (host or "").strip().rstrip(".")
    if not host:
        return []
    if _is_ipv4(host):
        return [host]
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        print(f"[BACKEND_WL] DNS resolve failed for {host}: {exc}", flush=True)
        return []
    found: Set[str] = set()
    for info in infos:
        addr = info[4][0] if info and info[4] else None
        if addr and _is_ipv4(addr):
            found.add(addr)
    result = list(found)
    result.sort()
    return result


def _config_tuple(name: str) -> List[str]:
    value = getattr(config, name, None)
    if not value:
        return []
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value]


def collect_backend_ips() -> List[str]:
    """Unique IPv4 backend/origin addresses from upstreamservers and originroutes keys."""
    found: Set[str] = set()
    entries = RedisClient.get_all_upstreamservers() + RedisClient.get_all_origin_route_upstreams()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        ip = ip_from_ip_port(str(entry.get("ip_port") or ""))
        if ip:
            found.add(ip)
    result = list(found)
    result.sort()
    return result


def collect_whitelist_targets() -> List[Tuple[str, str]]:
    """(ip, reason) pairs that must stay L4-whitelisted; first reason wins."""
    by_ip: Dict[str, str] = {}

    def _add(ip: str, reason: str) -> None:
        ip = (ip or "").strip()
        if _is_ipv4(ip) and ip not in by_ip:
            by_ip[ip] = reason

    # Panel backend first: static config, independent of Redis and DNS.
    for item in _config_tuple("PANEL_BACKEND_IPS"):
        for ip in resolve_host_ipv4s(item):
            _add(ip, PANEL_WHITELIST_REASON)

    try:
        for ip in collect_backend_ips():
            _add(ip, BACKEND_WHITELIST_REASON)
    except Exception as exc:
        print(f"[BACKEND_WL] Failed to collect upstream IPs: {exc}", flush=True)

    for host in _config_tuple("GEODB_DOWNLOAD_HOSTS"):
        for ip in resolve_host_ipv4s(host):
            _add(ip, GEODB_WHITELIST_REASON)

    for ip in _config_tuple("L4_INFRA_WHITELIST_IPS"):
        _add(ip, INFRA_WHITELIST_REASON)

    ips = list(by_ip.keys())
    ips.sort()
    return [(ip, by_ip[ip]) for ip in ips]


def _apply_live_sparta(ips: Iterable[str]) -> bool:
    """Best-effort live map update when Sparta is already running.

    Same ADD_ALLOW_IP / CLEAR_BLOCK_IP lines `sparta_cli` would forward, sent
    straight to the control socket (one request per connection, as the daemon
    handles them) instead of forking two sparta_cli processes per IP.
    Returns True when every ADD_ALLOW_IP succeeded.
    """
    all_ok = True
    for ip in ips:
        allow = execute_sparta_command(["ADD_ALLOW_IP", ip])
        if allow.get("status") == "success":
            print(f"[BACKEND_WL] ADD_ALLOW_IP {ip} -> ok", flush=True)
        else:
            all_ok = False
            # Sparta not up yet is expected; SQLite load covers cold start.
            msg = (allow.get("message") or "")[:120]
            print(f"[BACKEND_WL] ADD_ALLOW_IP {ip} skipped/failed: {msg}", flush=True)

        clear = execute_sparta_command(["CLEAR_BLOCK_IP", ip])
        if clear.get("status") == "success":
            print(f"[BACKEND_WL] CLEAR_BLOCK_IP {ip} -> ok", flush=True)
    return all_ok


# Last completed run: targets, whether the SQLite merge and the live push
# succeeded, and when. Lets the license monitor's first tick reuse the boot
# run (initializer) instead of repeating it right after.
_last_run_lock = threading.Lock()
_last_run: Dict[str, object] = {"targets": None, "db_ok": False, "live_ok": False, "at": 0.0}


def ensure_backend_ips_whitelisted(apply_live: bool = True, reuse_within: float = 0.0) -> List[str]:
    """
    Merge panel backend, L7 origin, and geodb download IPs into SQLite
    white_ips (and clear matching local blocks).

    Call this *before* starting/restarting Sparta so load_config populates
    allowed_ips ahead of XDP attach. When Sparta is already running, also
    push ADD_ALLOW_IP / CLEAR_BLOCK_IP.

    reuse_within > 0: skip the parts a run with the same targets already
    completed successfully less than that many seconds ago (SQLite merge;
    live push when it succeeded for every IP). 0 (default) always runs all.
    """
    targets = collect_whitelist_targets()
    if not targets:
        print("[BACKEND_WL] No whitelist target IPs found", flush=True)
        return []

    do_db = True
    do_live = apply_live
    if reuse_within > 0:
        with _last_run_lock:
            last = dict(_last_run)
        if (
            last["targets"] == targets
            and (time.monotonic() - float(last["at"])) < reuse_within
        ):
            do_db = not last["db_ok"]
            do_live = apply_live and not last["live_ok"]
        if not do_db and not do_live:
            print(
                f"[BACKEND_WL] {len(targets)} IP(s) already whitelisted "
                f"{time.monotonic() - float(last['at']):.0f}s ago; skipping",
                flush=True,
            )
            return [ip for ip, _ in targets]
        if not do_db:
            print("[BACKEND_WL] SQLite whitelist unchanged since last run; live push only", flush=True)

    created = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    entries = [
        {"ip": ip, "reason": reason, "created": created}
        for ip, reason in targets
    ]
    ips = [ip for ip, _ in targets]

    db_ok = not do_db
    if do_db:
        for ip, reason in targets:
            print(f"[BACKEND_WL] whitelist {ip} ({reason})", flush=True)

        try:
            DatabaseManager.init_database()
            ok, msg = DatabaseManager.merge_whitelist(entries)
            if ok:
                print(f"[BACKEND_WL] {msg}", flush=True)
            else:
                print(f"[BACKEND_WL] merge_whitelist failed: {msg}", flush=True)

            removed = DatabaseManager.remove_blocked_ips(ips)
            if removed:
                print(
                    f"[BACKEND_WL] Removed {removed} IP(s) from blocked_ips",
                    flush=True,
                )
            db_ok = bool(ok)
        except Exception as exc:
            print(f"[BACKEND_WL] SQLite update failed: {exc}", flush=True)

    live_ok = False
    if do_live:
        try:
            live_ok = _apply_live_sparta(ips)
        except Exception as exc:
            print(f"[BACKEND_WL] Live Sparta update failed: {exc}", flush=True)
    elif apply_live:
        live_ok = True  # reused: the previous run's push succeeded

    with _last_run_lock:
        if _last_run["targets"] == targets and not do_db:
            # Partial (live-only) run: keep the earlier merge's timestamp.
            _last_run["live_ok"] = bool(_last_run["live_ok"]) or live_ok
        else:
            _last_run.update(targets=targets, db_ok=db_ok, live_ok=live_ok, at=time.monotonic())

    return ips
