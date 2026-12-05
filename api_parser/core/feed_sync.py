# core/feed_sync.py
"""Sync Spamhaus DROP + FireHOL level1 into Redis (Athens deny) + optional nft."""
from __future__ import annotations

import ipaddress
import re
import subprocess
import threading
import time
from typing import Dict, List, Optional, Set, Tuple

import requests

import config
from core.redis_client import RedisClient

_CIDR_RE = re.compile(
    r"^\s*([0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:/[0-9]{1,2})?)\b"
)

NFT_FAMILY = "inet"
NFT_TABLE = getattr(config, "L7_NFT_TABLE", "dorian")
NFT_FEED_SET = "shield_feeds"


def _parse_feed_text(text: str) -> List[str]:
    out: List[str] = []
    seen: Set[str] = set()
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        # Spamhaus: "cidr ; SBL..." — FireHOL: bare cidr
        m = _CIDR_RE.match(line)
        if not m:
            continue
        raw = m.group(1)
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            continue
        if not isinstance(net, ipaddress.IPv4Network):
            continue
        cidr = str(net)
        if cidr not in seen:
            seen.add(cidr)
            out.append(cidr)
    return out


def _fetch(url: str, timeout: int = 60) -> Tuple[bool, str]:
    try:
        resp = requests.get(url, timeout=timeout)
        resp.raise_for_status()
        return True, resp.text
    except Exception as exc:
        return False, str(exc)


def _nft(*args: str) -> Tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["nft", *args],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except FileNotFoundError:
        return False, "nft not found"
    except Exception as exc:
        return False, str(exc)
    if proc.returncode != 0:
        return False, (proc.stderr or proc.stdout or "").strip()
    return True, (proc.stdout or "").strip()


# FireHOL level1 includes bogons (0/8, 127/8, RFC1918, …). Dropping those on
# the host input hook blackholes localhost and private management paths.
_NFT_SKIP_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)


def _collapse_cidrs(cidrs: List[str]) -> List[str]:
    """Merge overlapping/adjacent IPv4 CIDRs so nft interval sets accept them."""
    nets = []
    for c in cidrs:
        try:
            net = ipaddress.ip_network(c, strict=False)
        except ValueError:
            continue
        if isinstance(net, ipaddress.IPv4Network):
            nets.append(net)
    return [str(n) for n in ipaddress.collapse_addresses(nets)]


def _nft_safe_cidrs(cidrs: List[str]) -> List[str]:
    """Collapse and strip reserved ranges unsafe for host input drops."""
    safe: List[ipaddress.IPv4Network] = []
    for c in _collapse_cidrs(cidrs):
        try:
            net = ipaddress.ip_network(c, strict=False)
        except ValueError:
            continue
        if not isinstance(net, ipaddress.IPv4Network):
            continue
        # Skip bogon/private/reserved — FireHOL level1 includes these, but
        # dropping them on host input blackholes lo / RFC1918 management.
        if any(net.overlaps(skip) for skip in _NFT_SKIP_NETS):
            continue
        safe.append(net)
    return [str(n) for n in ipaddress.collapse_addresses(safe)]


def _apply_nft_cidrs(cidrs: List[str]) -> Tuple[bool, str]:
    """Replace inet dorian shield_feeds interval set (best-effort)."""
    ok, err = _nft("list", "table", NFT_FAMILY, NFT_TABLE)
    if not ok:
        ok, err = _nft("add", "table", NFT_FAMILY, NFT_TABLE)
        if not ok:
            return False, f"add table: {err}"

    # Recreate set with interval flag for CIDRs.
    _nft("delete", "set", NFT_FAMILY, NFT_TABLE, NFT_FEED_SET)
    ok, err = _nft(
        "add",
        "set",
        NFT_FAMILY,
        NFT_TABLE,
        NFT_FEED_SET,
        "{",
        "type",
        "ipv4_addr;",
        "flags",
        "interval;",
        "}",
    )
    if not ok:
        return False, f"add set: {err}"

    # Ensure input drop rule exists (idempotent — ignore failures).
    _nft(
        "add",
        "chain",
        NFT_FAMILY,
        NFT_TABLE,
        "input",
        "{",
        "type",
        "filter",
        "hook",
        "input",
        "priority",
        "0;",
        "policy",
        "accept;",
        "}",
    )
    # Replace rules so we never stack duplicates; skip loopback.
    _nft("flush", "chain", NFT_FAMILY, NFT_TABLE, "input")
    # The flush also removes the L7 escalate drop rule (same chain): make the
    # next escalation re-check instead of trusting its cached ensure.
    try:
        from core import l7_escalate

        l7_escalate.invalidate_nft_ready()
    except Exception:
        pass
    _nft(
        "add",
        "rule",
        NFT_FAMILY,
        NFT_TABLE,
        "input",
        "iif",
        "!=",
        "lo",
        "ip",
        "saddr",
        "@" + NFT_FEED_SET,
        "drop",
    )

    # Batch add elements (chunk to avoid huge argv).
    chunk = 200
    added = 0
    for i in range(0, len(cidrs), chunk):
        part = cidrs[i : i + chunk]
        elems = ", ".join(part)
        ok, err = _nft(
            "add",
            "element",
            NFT_FAMILY,
            NFT_TABLE,
            NFT_FEED_SET,
            "{",
            elems,
            "}",
        )
        if not ok:
            return False, f"add element: {err}"
        added += len(part)
    return True, f"nft loaded {added} cidrs"


def sync_feeds_once() -> Dict:
    spamhaus_url = getattr(config, "SHIELD_FEED_SPAMHAUS_URL", "")
    firehol_url = getattr(config, "SHIELD_FEED_FIREHOL_URL", "")
    now = int(time.time())
    health: Dict = {
        "updated_at": now,
        "ok": False,
        "spamhaus": {"ok": False, "count": 0, "error": ""},
        "firehol": {"ok": False, "count": 0, "error": ""},
        "total_cidrs": 0,
        "nft": {"ok": False, "detail": ""},
    }

    all_cidrs: List[str] = []
    seen: Set[str] = set()

    for name, url in (("spamhaus", spamhaus_url), ("firehol", firehol_url)):
        if not url:
            health[name]["error"] = "url not configured"
            continue
        ok, body = _fetch(url)
        if not ok:
            health[name]["error"] = body
            continue
        cidrs = _parse_feed_text(body)
        health[name]["ok"] = True
        health[name]["count"] = len(cidrs)
        for c in cidrs:
            if c not in seen:
                seen.add(c)
                all_cidrs.append(c)

    health["total_cidrs"] = len(all_cidrs)
    health["ok"] = bool(all_cidrs) and (
        health["spamhaus"]["ok"] or health["firehol"]["ok"]
    )

    if all_cidrs:
        RedisClient.store_shield_feed_cidrs(all_cidrs)
        nft_cidrs = _nft_safe_cidrs(all_cidrs)
        nft_ok, nft_detail = _apply_nft_cidrs(nft_cidrs)
        if nft_ok:
            nft_detail = (
                f"{nft_detail} (collapsed/safe {len(all_cidrs)}->{len(nft_cidrs)})"
            )
        health["nft"] = {"ok": nft_ok, "detail": nft_detail}

    RedisClient.store_shield_feeds_health(health)
    print(
        f"[FEEDS] sync ok={health['ok']} cidrs={health['total_cidrs']} "
        f"spamhaus={health['spamhaus']} firehol={health['firehol']} "
        f"nft={health['nft']}",
        flush=True,
    )
    return health


def _run_loop():
    interval = int(getattr(config, "SHIELD_FEED_SYNC_INTERVAL", 3600) or 3600)
    print(f"[FEEDS] sync started interval={interval}s", flush=True)
    # First run shortly after boot.
    time.sleep(5)
    while True:
        try:
            sync_feeds_once()
        except Exception as exc:
            print(f"[FEEDS] sync error: {exc}", flush=True)
            try:
                RedisClient.store_shield_feeds_health(
                    {
                        "updated_at": int(time.time()),
                        "ok": False,
                        "error": str(exc),
                    }
                )
            except Exception:
                pass
        time.sleep(max(60, interval))


def start_feed_sync() -> threading.Thread:
    thread = threading.Thread(target=_run_loop, daemon=True, name="feed_sync")
    thread.start()
    return thread
