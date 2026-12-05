# core/feed_sync.py
"""Sync Spamhaus DROP + FireHOL level1 into Redis (Athens deny) + optional nft."""
from __future__ import annotations

import ipaddress
import re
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
NFT_FEED_CHAIN = "feeds"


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
    """Replace inet dorian shield_feeds and its drop rule in one atomic nft
    transaction (one process; no window without the feed drop, no stale
    elements). The rule lives in its own base chain `feeds` so this never
    touches the L7 escalate rule (chain l7_escalate); a feed rule left in
    the legacy shared `input` chain is migrated in the same transaction."""
    from core import l7_escalate as esc

    with esc.NFT_LOCK:
        return _apply_nft_locked(esc, cidrs)


def _apply_nft_locked(esc, cidrs: List[str]) -> Tuple[bool, str]:
    t = f"{NFT_FAMILY} {NFT_TABLE}"
    err = ""
    for _attempt in range(2):
        layout = esc.nft_list_table(NFT_FAMILY, NFT_TABLE)
        script = [
            f"add table {t}",
            f"add set {t} {NFT_FEED_SET} {{ type ipv4_addr; flags interval; }}",
            f"flush set {t} {NFT_FEED_SET}",
        ]
        chunk = 1000
        for i in range(0, len(cidrs), chunk):
            script.append(
                f"add element {t} {NFT_FEED_SET} {{ {', '.join(cidrs[i : i + chunk])} }}"
            )
        script += [
            f"add chain {t} {NFT_FEED_CHAIN} {{ type filter hook input priority 0; policy accept; }}",
            # Replace rules so we never stack duplicates; skip loopback.
            f"flush chain {t} {NFT_FEED_CHAIN}",
            f'add rule {t} {NFT_FEED_CHAIN} iif != "lo" ip saddr @{NFT_FEED_SET} drop',
        ]
        script += esc.legacy_rule_cleanup(layout, NFT_FEED_SET, NFT_FAMILY, NFT_TABLE)
        ok, err = esc.nft_run_script(script, timeout=60)
        if ok:
            return True, f"nft loaded {len(cidrs)} cidrs"
        # Legacy handles may have moved under a concurrent escalate ensure.
    return False, f"nft apply: {err}"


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
