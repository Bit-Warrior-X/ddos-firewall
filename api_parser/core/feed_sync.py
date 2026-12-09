# core/feed_sync.py
"""Sync Spamhaus DROP + FireHOL level1 into Redis (Athens deny) + optional nft,
and the Tor exit list for Proxy Shield's per-site Block Tor."""
from __future__ import annotations

import ipaddress
import json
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

# Read by Athens resty.shield_tor. Not a deny list: only sites with Block Tor
# refuse these addresses, so they stay out of the nft feed set.
TOR_EXITS_KEY = "shield:feeds:tor"
# A real list has ~1000+ exits; far fewer means a broken or truncated fetch.
TOR_MIN_EXITS = 100
DEFAULT_TOR_URL = "https://check.torproject.org/torbulkexitlist"

# VPN / datacenter ASNs for Block VPN / Block datacenter (X4BNet lists_vpn),
# read by Athens resty.shield_asn_lists. Like Tor, not a deny list.
ASN_LISTS_KEY = "shield:feeds:asn"
DEFAULT_VPN_ASN_URL = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/input/vpn/ASN.txt"
DEFAULT_DC_ASN_URL = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/input/datacenter/ASN.txt"
# Live lists have ~25 VPN and ~950 datacenter ASNs; far fewer is a bad fetch.
ASN_MIN = {"vpn": 5, "dc": 100}
_ASN_RE = re.compile(r"^\s*AS(\d+)\b", re.IGNORECASE)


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


def _parse_tor_exits(text: str) -> List[str]:
    """One address per line (IPv4 or IPv6); anything else is skipped."""
    out: List[str] = []
    seen: Set[str] = set()
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            ip = str(ipaddress.ip_address(line.split()[0]))
        except ValueError:
            continue
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def sync_tor_exits(url: str) -> Dict:
    """Fetch the Tor exit list into Redis. A failed or implausibly short fetch
    keeps the previous list (Block Tor must not silently empty)."""
    state: Dict = {"ok": False, "count": 0, "error": ""}
    if not url:
        state["error"] = "url not configured"
        return state
    ok, body = _fetch(url)
    if not ok:
        state["error"] = body
        return state
    ips = _parse_tor_exits(body)
    state["count"] = len(ips)
    if len(ips) < TOR_MIN_EXITS:
        state["error"] = f"only {len(ips)} exits; kept the previous list"
        return state
    try:
        RedisClient.get_client().set(
            TOR_EXITS_KEY,
            json.dumps(
                {"ips": ips, "updated_at": int(time.time())},
                separators=(",", ":"),
            ),
        )
        state["ok"] = True
    except Exception as exc:
        state["error"] = f"redis: {exc}"
    return state


def _parse_asn_list(text: str) -> List[int]:
    """Lines like "AS16509 # AMAZON-02"; anything else is skipped."""
    out: List[int] = []
    seen: Set[int] = set()
    for line in (text or "").splitlines():
        m = _ASN_RE.match(line)
        if not m:
            continue
        asn = int(m.group(1))
        if 0 < asn < 2**32 and asn not in seen:
            seen.add(asn)
            out.append(asn)
    return out


def sync_asn_lists(urls: Dict[str, str]) -> Dict:
    """Fetch the VPN and datacenter ASN lists into Redis. A list whose fetch
    fails or comes back implausibly short keeps its previous value; the other
    one still updates."""
    state: Dict = {"ok": False, "vpn": 0, "dc": 0, "error": ""}
    rcli = RedisClient.get_client()
    try:
        prev = json.loads(rcli.get(ASN_LISTS_KEY) or "{}")
        if not isinstance(prev, dict):
            prev = {}
    except Exception:
        prev = {}
    doc = {"vpn": prev.get("vpn") or [], "dc": prev.get("dc") or []}
    errors = []
    fresh = 0
    for name in ("vpn", "dc"):
        url = urls.get(name) or ""
        if not url:
            errors.append(f"{name}: url not configured")
            continue
        ok, body = _fetch(url)
        if not ok:
            errors.append(f"{name}: {body}")
            continue
        asns = _parse_asn_list(body)
        if len(asns) < ASN_MIN[name]:
            errors.append(f"{name}: only {len(asns)} ASNs; kept the previous list")
            continue
        doc[name] = asns
        fresh += 1
    state["vpn"], state["dc"] = len(doc["vpn"]), len(doc["dc"])
    state["error"] = "; ".join(errors)
    if fresh:
        doc["updated_at"] = int(time.time())
        try:
            rcli.set(ASN_LISTS_KEY, json.dumps(doc, separators=(",", ":")))
        except Exception as exc:
            state["error"] = f"redis: {exc}"
            return state
    state["ok"] = fresh == 2
    return state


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

    tor_url = getattr(config, "SHIELD_FEED_TOR_URL", DEFAULT_TOR_URL)
    try:
        health["tor"] = sync_tor_exits(tor_url)
    except Exception as exc:
        health["tor"] = {"ok": False, "count": 0, "error": str(exc)}

    try:
        health["asn"] = sync_asn_lists({
            "vpn": getattr(config, "SHIELD_FEED_VPN_ASN_URL", DEFAULT_VPN_ASN_URL),
            "dc": getattr(config, "SHIELD_FEED_DC_ASN_URL", DEFAULT_DC_ASN_URL),
        })
    except Exception as exc:
        health["asn"] = {"ok": False, "vpn": 0, "dc": 0, "error": str(exc)}

    RedisClient.store_shield_feeds_health(health)
    print(
        f"[FEEDS] sync ok={health['ok']} cidrs={health['total_cidrs']} "
        f"spamhaus={health['spamhaus']} firehol={health['firehol']} "
        f"nft={health['nft']} tor={health['tor']} asn={health['asn']}",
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
