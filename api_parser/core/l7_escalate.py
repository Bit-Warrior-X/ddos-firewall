# core/l7_escalate.py
"""L7 network IP escalation: Sparta (unified) or nftables (L7-only).

Athens never opens the Sparta control socket. The flusher POSTs here and
angelos picks the backend from the current license.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import subprocess
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import config
from core import license_check as license_check_mod
from core.license_check import get_license_info

SPARTA_SOCK = getattr(config, "SPARTA_CONTROL_SOCK", "/tmp/ebpf_fw.sock")
NFT_TABLE = getattr(config, "L7_NFT_TABLE", "dorian")
NFT_SET = getattr(config, "L7_NFT_SET", "l7_block")
NFT_FAMILY = "inet"
REASON_DEFAULT = "l7-guard"
BACKEND_REDIS_KEY = "l7guard:backend"

# ensure_nft_table() costs 3-4 nft processes and the Athens flusher posts up
# to 5 batches/s during an attack. After a successful ensure, batches within
# this many seconds only run `nft add element` (a failure re-ensures and
# retries once). Re-verified every TTL so an external chain flush still
# self-heals. <= 0: ensure before every batch (old behaviour).
NFT_ENSURE_TTL = float(getattr(config, "L7_NFT_ENSURE_TTL", 10) or 0)
_nft_ready_at = 0.0  # time.monotonic() of the last successful ensure; 0 = unknown


def invalidate_nft_ready() -> None:
    """Force the next escalation to re-check table/set/chain/rule."""
    global _nft_ready_at
    _nft_ready_at = 0.0


def _nft_ready() -> bool:
    if NFT_ENSURE_TTL <= 0 or not _nft_ready_at:
        return False
    return (time.monotonic() - _nft_ready_at) < NFT_ENSURE_TTL


def current_backend() -> str:
    """Return 'sparta', 'nft', or 'none' from cached/fresh license info."""
    info = license_check_mod.license_info
    if info is None:
        try:
            info = get_license_info()
            license_check_mod.license_info = info
        except Exception:
            return "none"
    if not info.allows_l7:
        return "none"
    if info.allows_l4:
        return "sparta"
    return "nft"


def _valid_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return False
    return isinstance(addr, ipaddress.IPv4Address)


def _normalize_ips(ips: Iterable[Any]) -> List[str]:
    out: List[str] = []
    seen = set()
    for raw in ips or []:
        ip = str(raw or "").strip()
        if not ip or ip in seen or not _valid_ipv4(ip):
            continue
        seen.add(ip)
        out.append(ip)
    return out


def _nft(*args: str) -> Tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["nft", *args],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except FileNotFoundError:
        return False, "nft not found"
    except subprocess.TimeoutExpired:
        return False, "nft timed out"
    except Exception as exc:
        return False, str(exc)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        return False, err or f"nft exit {proc.returncode}"
    return True, (proc.stdout or "").strip()


# Layout of `inet dorian` (one base chain per feature so neither flushes the
# other's rule; every chain is policy accept with drop-only rules, so the split
# keeps the old single-chain verdicts whatever the priorities):
#   chain l7_escalate  hook input prio -100: ip saddr @l7_block drop    (here)
#   chain feeds        hook input prio 0:    iif != lo ip saddr @shield_feeds drop
#                                                                (feed_sync.py)
# Older builds put both rules in one chain `input`; each feature migrates its
# own rule out of it in one nft transaction (new rule added and legacy rule
# deleted atomically) and the last one out deletes the empty legacy chain.
NFT_CHAIN = "l7_escalate"
NFT_LEGACY_CHAIN = "input"

_HANDLE_RE = re.compile(r"\s#\s*handle\s+(\d+)\s*$")
# Serializes list+transaction pairs of feed sync and escalate in this process
# so a migration never acts on handles the other thread just removed.
NFT_LOCK = threading.Lock()
ENSURE_LOCK_WAIT_SEC = 5.0


def nft_list_table(family: str = NFT_FAMILY, table: str = NFT_TABLE) -> Optional[Dict[str, Any]]:
    """Parse `nft -a -t list table` (terse: no set elements) into
    {"chains": {name: [(rule_text, handle), ...]}, "objects": {name, ...}}.
    None when the table does not exist (or nft fails)."""
    ok, out = _nft("-a", "-t", "list", "table", family, table)
    if not ok:
        return None
    chains: Dict[str, List[Tuple[str, int]]] = {}
    objects = set()
    depth = 0
    chain = None
    for raw in out.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.endswith("{") or "{ #" in line:
            depth += 1
            if depth == 2:
                parts = line.split()
                kind = parts[0]
                name = parts[1] if len(parts) > 1 else ""
                if kind == "chain":
                    chain = name
                    chains[name] = []
                else:
                    chain = None
                    objects.add(name)
            continue
        if line.startswith("}"):
            depth -= 1
            if depth < 2:
                chain = None
            continue
        if chain is not None and depth == 2:
            m = _HANDLE_RE.search(line)
            if m:
                chains[chain].append((line[: m.start()].strip(), int(m.group(1))))
    return {"chains": chains, "objects": objects}


def nft_run_script(lines: Sequence[str], timeout: int = 30) -> Tuple[bool, str]:
    """Apply nft commands as one atomic transaction (`nft -f -`)."""
    try:
        proc = subprocess.run(
            ["nft", "-f", "-"],
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return False, "nft not found"
    except subprocess.TimeoutExpired:
        return False, "nft timed out"
    except Exception as exc:
        return False, str(exc)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        return False, err or f"nft exit {proc.returncode}"
    return True, ""


def legacy_rule_cleanup(layout: Optional[Dict[str, Any]], set_name: str,
                        family: str = NFT_FAMILY, table: str = NFT_TABLE) -> List[str]:
    """nft commands that remove rules referencing @set_name from the legacy
    `input` chain, plus the chain itself once nothing else is left in it."""
    if not layout:
        return []
    rules = layout["chains"].get(NFT_LEGACY_CHAIN)
    if rules is None:
        return []
    needle = "@" + set_name
    cmds = [
        f"delete rule {family} {table} {NFT_LEGACY_CHAIN} handle {h}"
        for text, h in rules
        if needle in text
    ]
    if all(needle in text for text, _ in rules):
        cmds.append(f"delete chain {family} {table} {NFT_LEGACY_CHAIN}")
    return cmds


def _escalate_ready(layout: Optional[Dict[str, Any]]) -> bool:
    if not layout or NFT_SET not in layout["objects"]:
        return False
    needle = f"ip saddr @{NFT_SET} drop"
    if not any(needle in t for t, _ in layout["chains"].get(NFT_CHAIN, ())):
        return False
    legacy = layout["chains"].get(NFT_LEGACY_CHAIN)
    # Not ready while our rule is still in the legacy chain, or the legacy
    # chain is left empty (concurrent migration from another process).
    return legacy is None or not all("@" + NFT_SET in t for t, _ in legacy)


def ensure_nft_table() -> Tuple[bool, str]:
    """Create table/set/l7_escalate chain+drop rule for L7-only escalate and
    migrate the rule out of the legacy shared `input` chain (idempotent).
    Steady state: one `nft list`; changes go in one atomic transaction."""
    # The hourly feed apply holds NFT_LOCK for its whole `nft -f` run (up to
    # 60 s if nft is slow). Escalation must not stall behind it: wait a
    # little, then check without the lock. If the set and drop rule are
    # already in place, adding elements needs no lock (nft applies each
    # command atomically, and the lock only guards rule-handle edits).
    if not NFT_LOCK.acquire(timeout=ENSURE_LOCK_WAIT_SEC):
        if _escalate_ready(nft_list_table()):
            return True, "ok (feed apply running)"
        return False, "ensure: nft busy (feed apply running)"
    try:
        return _ensure_locked()
    finally:
        NFT_LOCK.release()


def _ensure_locked() -> Tuple[bool, str]:
    global _nft_ready_at
    err = ""
    for _attempt in range(2):
        layout = nft_list_table()
        if _escalate_ready(layout):
            _nft_ready_at = time.monotonic()
            return True, "ok"
        t = f"{NFT_FAMILY} {NFT_TABLE}"
        script = [
            f"add table {t}",
            f"add set {t} {NFT_SET} {{ type ipv4_addr; flags timeout; }}",
            f"add chain {t} {NFT_CHAIN} {{ type filter hook input priority -100; policy accept; }}",
        ]
        needle = f"ip saddr @{NFT_SET} drop"
        have_rule = bool(layout) and any(
            needle in x for x, _ in layout["chains"].get(NFT_CHAIN, ())
        )
        if not have_rule:
            script.append(f"add rule {t} {NFT_CHAIN} ip saddr @{NFT_SET} drop")
        script += legacy_rule_cleanup(layout, NFT_SET)
        ok, err = nft_run_script(script)
        if ok:
            _nft_ready_at = time.monotonic()
            return True, "ok"
        # A concurrent feed sync may have changed legacy handles: re-list once.
    return False, f"ensure: {err}"


def teardown_nft_table() -> Tuple[bool, str]:
    """Remove only the L7 escalate objects (chain, set, legacy rule) when L7 is
    not licensed or unified uses Sparta. Feed objects (shield_feeds/feeds)
    stay; the table is deleted only once it is empty."""
    invalidate_nft_ready()
    with NFT_LOCK:
        return _teardown_locked()


def _teardown_locked() -> Tuple[bool, str]:
    err = ""
    for _attempt in range(2):
        layout = nft_list_table()
        if layout is None:
            return True, "absent"
        t = f"{NFT_FAMILY} {NFT_TABLE}"
        script = legacy_rule_cleanup(layout, NFT_SET)
        chains = dict(layout["chains"])
        objects = set(layout["objects"])
        if NFT_CHAIN in chains:
            script.insert(0, f"delete chain {t} {NFT_CHAIN}")
            chains.pop(NFT_CHAIN)
        if f"delete chain {t} {NFT_LEGACY_CHAIN}" in script:
            chains.pop(NFT_LEGACY_CHAIN, None)
        if NFT_SET in objects:
            script.append(f"delete set {t} {NFT_SET}")
            objects.discard(NFT_SET)
        if not chains and not objects:
            script = [f"delete table {t}"]
        if not script:
            return True, "absent"
        ok, err = nft_run_script(script)
        if ok:
            return True, "deleted"
    return False, err


SPARTA_UNREACHABLE_PREFIX = "sparta unreachable: "


def _sparta_add_block_ips(ips: Sequence[str], ttl: int, reason: str) -> Tuple[bool, str]:
    """Send ADD_BLOCK_IPS to Sparta.

    A detail starting with SPARTA_UNREACHABLE_PREFIX means nothing reached
    Sparta (socket missing or connect/send failed), so the caller may fall
    back to nftables. Any other failure is Sparta's own answer.
    """
    if not os.path.exists(SPARTA_SOCK):
        return False, f"{SPARTA_UNREACHABLE_PREFIX}sock missing: {SPARTA_SOCK}"
    tag = (reason or REASON_DEFAULT).replace(" ", "_")[:64] or REASON_DEFAULT
    payload = f"ADD_BLOCK_IPS {int(ttl)} {tag}\n" + "\n".join(ips) + "\nEND\n"
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(5.0)
        sock.connect(SPARTA_SOCK)
        sock.sendall(payload.encode("utf-8"))
        chunks: List[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data and len(chunks) > 0:
                joined = b"".join(chunks)
                if joined.count(b"\n") >= 1:
                    # status line is enough; detail may follow
                    if joined.count(b"\n") >= 2 or len(joined) > 16:
                        break
        sock.close()
    except OSError as exc:
        if not chunks:
            return False, f"{SPARTA_UNREACHABLE_PREFIX}{exc}"
        return False, f"sparta sock: {exc}"
    raw = b"".join(chunks).decode("utf-8", errors="replace")
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    if not lines or lines[0] != "ok":
        return False, raw.strip() or "sparta ADD_BLOCK_IPS failed"
    detail = lines[1] if len(lines) > 1 else "ok"
    return True, detail


def _nft_add_elements(ips: Sequence[str], ttl: int) -> Tuple[bool, str]:
    cached = _nft_ready()
    if not cached:
        ok, err = ensure_nft_table()
        if not ok:
            return False, err
    secs = max(1, int(ttl))
    # One element command is enough; batch for speed.
    elems = ", ".join(f"{ip} timeout {secs}s" for ip in ips)
    add_args = ("add", "element", NFT_FAMILY, NFT_TABLE, NFT_SET, "{", elems, "}")
    ok, err = _nft(*add_args)
    if not ok and cached:
        # Table/set may have been removed since the last ensure: rebuild, retry.
        invalidate_nft_ready()
        ok, err = ensure_nft_table()
        if not ok:
            return False, err
        ok, err = _nft(*add_args)
    if not ok:
        return False, err
    return True, f"added:{len(ips)}"


def escalate_ips(
    ips: Sequence[Any],
    ttl: int,
    reason: str = REASON_DEFAULT,
) -> Dict[str, Any]:
    """Block IPs at the network layer. Returns a JSON-serializable result dict."""
    clean = _normalize_ips(ips)
    try:
        ttl_i = int(ttl)
    except (TypeError, ValueError):
        ttl_i = int(getattr(config, "DEFAULT_BLOCK_DURATION", 3600))
    if ttl_i <= 0:
        ttl_i = int(getattr(config, "DEFAULT_BLOCK_DURATION", 3600))

    backend = current_backend()
    if backend == "none":
        return {
            "status": "error",
            "message": "L7 escalate not allowed for current license",
            "backend": backend,
            "added": 0,
        }
    if not clean:
        return {
            "status": "error",
            "message": "no valid IPv4 addresses",
            "backend": backend,
            "added": 0,
        }

    if backend == "sparta":
        ok, detail = _sparta_add_block_ips(clean, ttl_i, reason)
        if not ok and detail.startswith(SPARTA_UNREACHABLE_PREFIX):
            # L4 is licensed but Sparta is not running (not installed, or
            # down/restarting). Block in nftables rather than drop the batch;
            # the set's per-element timeout expires these on its own.
            nft_ok, nft_detail = _nft_add_elements(clean, ttl_i)
            print(f"[L7_ESCALATE] {detail}; nft fallback -> "
                  f"{'ok' if nft_ok else 'fail'}: {nft_detail}", flush=True)
            if nft_ok:
                backend = "nft-fallback"
            ok, detail = nft_ok, (nft_detail if nft_ok else f"{detail}; nft fallback: {nft_detail}")
    else:
        ok, detail = _nft_add_elements(clean, ttl_i)

    if not ok:
        return {
            "status": "error",
            "message": detail,
            "backend": backend,
            "added": 0,
            "ips": clean,
            "ttl": ttl_i,
        }
    return {
        "status": "success",
        "backend": backend,
        "added": len(clean),
        "detail": detail,
        "ips": clean,
        "ttl": ttl_i,
        "reason": reason or REASON_DEFAULT,
    }


def sync_escalate_backend() -> str:
    """Install/teardown nft and publish Redis backend flag from license."""
    backend = current_backend()
    try:
        from core.redis_client import RedisClient

        rcli = RedisClient.get_client()
        if backend == "none":
            try:
                rcli.delete(BACKEND_REDIS_KEY)
            except Exception:
                pass
        else:
            rcli.set(BACKEND_REDIS_KEY, backend)
    except Exception as exc:
        print(f"[L7_ESCALATE] Redis backend flag update failed: {exc}", flush=True)

    if backend == "nft":
        ok, msg = ensure_nft_table()
        print(f"[L7_ESCALATE] nft ensure -> {'ok' if ok else 'fail'}: {msg}", flush=True)
    else:
        ok, msg = teardown_nft_table()
        print(f"[L7_ESCALATE] nft teardown -> {'ok' if ok else 'fail'}: {msg}", flush=True)
    return backend


