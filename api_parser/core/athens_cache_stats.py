# core/athens_cache_stats.py
"""Fetch L7 cache stats from Athens internal API (:9000)."""
from __future__ import annotations

import http.client
import json
import socket
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

import requests
from urllib.parse import urlencode, urlsplit

import config

ATHENS_STATS_BASE = getattr(config, "L7_CACHE_PURGE_BASE", "http://127.0.0.1:9000").rstrip("/")
REQUEST_TIMEOUT = float(getattr(config, "ATHENS_STATS_TIMEOUT", 5))
TOP_MISS_URLS_LIMIT = int(getattr(config, "CACHE_HIT_TOP_MISS_URLS", 50))


_tls = threading.local()

_BASE = urlsplit(ATHENS_STATS_BASE)
# Plain-http Athens (the default http://127.0.0.1:9000) goes through a thin
# http.client keep-alive connection: requests/urllib3 cost ~2.5 ms CPU per
# GET here (12-25 GETs per metrics tick). Anything else keeps using requests.
_FAST = _BASE.scheme == "http" and bool(_BASE.hostname)
_PREFIX = _BASE.path.rstrip("/")


def _session() -> requests.Session:
    """Per-thread keep-alive session (cache-hit and metrics sync threads)."""
    session = getattr(_tls, "session", None)
    if session is None:
        session = _tls.session = requests.Session()
        # Athens is on localhost: skip the per-request proxy-env and ~/.netrc
        # lookups (requests parses ~/.netrc with shlex on every call).
        session.trust_env = False
    return session


def _conn() -> http.client.HTTPConnection:
    conn = getattr(_tls, "conn", None)
    if conn is None:
        conn = _tls.conn = http.client.HTTPConnection(
            _BASE.hostname, _BASE.port or 80, timeout=REQUEST_TIMEOUT)
    return conn


def athens_get(path: str, params: Optional[Dict[str, Any]] = None) -> Tuple[bool, Any, Any]:
    """GET an Athens JSON endpoint. Returns (ok, status, data). ok is False on
    a connection error or timeout (status None), HTTP >= 400 or a body that is
    not JSON; data is then the error text."""
    if not _FAST:
        try:
            resp = _session().get(f"{ATHENS_STATS_BASE}{path}", params=params or {},
                                  timeout=REQUEST_TIMEOUT)
        except requests.exceptions.RequestException as exc:
            return False, None, str(exc)
        status, body = resp.status_code, resp.content
    else:
        target = _PREFIX + path
        if params:
            target += "?" + urlencode(params, doseq=True)
        for attempt in (0, 1):
            conn = _conn()
            reused = conn.sock is not None
            try:
                conn.request("GET", target)
                resp = conn.getresponse()
                body = resp.read()
                status = resp.status
                break
            except (http.client.HTTPException, OSError) as exc:
                conn.close()
                # Athens closed the idle keep-alive connection: retry once on
                # a new one (not after a timeout: that would double the wait).
                if attempt == 0 and reused and not isinstance(exc, socket.timeout):
                    continue
                return False, None, str(exc) or type(exc).__name__
    if status >= 400:
        return False, status, f"HTTP {status} for {path}"
    try:
        return True, status, json.loads(body)
    except ValueError as exc:
        return False, status, f"invalid JSON from {path}: {exc}"


def _get_json(path: str, params: Optional[Dict[str, Any]] = None) -> Tuple[bool, Any]:
    ok, _, data = athens_get(path, params)
    return ok, data


# Athens 278885b+ answers /<endpoint>/timestamps?after=<ts> with only the
# entries newer than ts (a few bytes instead of the ~19 KB, 1440-entry list).
# Older builds ignore the parameter and send the whole list, so callers must
# still filter by `> after` themselves. A 400 means this Athens rejects the
# parameter: retry without it and leave it off for a while.
_AFTER_RETRY_SEC = 600.0
_after_off_until = 0.0


def list_closed_timestamps(endpoint: str, after=None) -> Tuple[bool, Any]:
    """Return closed bucket timestamps (oldest first) for an Athens stats endpoint.

    With `after` (a unix ts > 0) Athens may return only the newer entries, or
    (older Athens) the full list: the caller filters by `> after` either way.
    """
    global _after_off_until
    path = f"/{endpoint}/timestamps"
    if after is not None and after > 0 and time.monotonic() >= _after_off_until:
        ok, status, data = athens_get(path, {"after": int(after)})
        if ok or status != 400:
            return ok, data
        _after_off_until = time.monotonic() + _AFTER_RETRY_SEC
    return _get_json(path)


def latest_closed_timestamp(endpoint: str, after=None) -> Tuple[bool, Any]:
    """Newest closed bucket timestamp. With `after`, when Athens reports
    nothing newer than it, returns (True, after)."""
    ok, data = list_closed_timestamps(endpoint, after)
    if not ok:
        return False, data
    if after is not None and after > 0 and isinstance(data, list) and not data:
        return True, int(after)
    if not isinstance(data, list) or not data:
        return False, "no closed timestamps"
    try:
        return True, int(data[-1])
    except (TypeError, ValueError):
        return False, f"invalid timestamp list: {data[-1]!r}"


def _hit_ratio(cached: int, total: int) -> float:
    if total <= 0:
        return 0.0
    return round(min(float(cached) / float(total), 1.0), 6)


def normalize_content_types(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for raw in items or []:
        if not isinstance(raw, dict):
            continue
        try:
            site_id = int(raw.get("site_id") or 0)
        except (TypeError, ValueError):
            continue
        content_type = str(raw.get("content_type") or "").strip() or "other"
        try:
            request_count = int(raw.get("request_count") or 0)
            cached_request_count = int(raw.get("cached_request_count") or 0)
            traffic_l7_tx = int(raw.get("traffic_l7_tx") or 0)
            traffic_cached_tx = int(raw.get("traffic_cached_tx") or 0)
        except (TypeError, ValueError):
            continue
        if request_count <= 0 and cached_request_count <= 0:
            continue
        out.append(
            {
                "site_id": site_id,
                "content_type": content_type,
                "request_count": request_count,
                "cached_request_count": cached_request_count,
                "cache_hit_ratio": _hit_ratio(cached_request_count, request_count),
                "traffic_l7_tx": traffic_l7_tx,
                "traffic_cached_tx": traffic_cached_tx,
            }
        )
    out.sort(key=lambda r: (r["site_id"], -r["request_count"], r["content_type"]))
    return out


def normalize_top_miss_urls(
    items: List[Dict[str, Any]], limit_per_site: int = TOP_MISS_URLS_LIMIT
) -> List[Dict[str, Any]]:
    per_site: Dict[int, List[Dict[str, Any]]] = {}
    for raw in items or []:
        if not isinstance(raw, dict):
            continue
        try:
            site_id = int(raw.get("site_id") or 0)
            miss_count = int(raw.get("miss_count") or 0)
            request_count = int(raw.get("request_count") or 0)
        except (TypeError, ValueError):
            continue
        if miss_count <= 0:
            continue
        domain = str(raw.get("domain") or "").strip()
        url = str(raw.get("url") or "").strip()
        if not url:
            continue
        per_site.setdefault(site_id, []).append(
            {
                "site_id": site_id,
                "domain": domain,
                "url": url,
                "miss_count": miss_count,
                "request_count": request_count,
            }
        )

    out: List[Dict[str, Any]] = []
    for site_id in sorted(per_site.keys()):
        rows = per_site[site_id]
        rows.sort(key=lambda r: (-r["miss_count"], r["url"]))
        out.extend(rows[: max(1, int(limit_per_site))])
    return out


def fetch_cache_hit_bucket(timestamp: Optional[int] = None) -> Tuple[bool, Any]:
    """
    Fetch one closed Athens bucket for cache-hit UI fields.

    Returns (True, payload_dict) or (False, error_string).
    """
    if timestamp is None:
        ok_ts, ts_or_err = latest_closed_timestamp("content_type_request_stats")
        if not ok_ts:
            return False, ts_or_err
        timestamp = int(ts_or_err)

    params = {"timestamp": int(timestamp)}
    ok_ct, ct_body = _get_json("/content_type_request_stats", params)
    if not ok_ct:
        return False, f"content_type_request_stats: {ct_body}"
    ok_miss, miss_body = _get_json("/cache_miss_url_stats", params)
    if not ok_miss:
        return False, f"cache_miss_url_stats: {miss_body}"

    ct_items = []
    miss_items = []
    if isinstance(ct_body, dict):
        ct_items = ct_body.get("content_type_request_stats") or []
        try:
            timestamp = int(ct_body.get("timestamp") or timestamp)
        except (TypeError, ValueError):
            pass
    if isinstance(miss_body, dict):
        miss_items = miss_body.get("cache_miss_url_stats") or []

    content_types = normalize_content_types(ct_items if isinstance(ct_items, list) else [])
    top_miss_urls = normalize_top_miss_urls(miss_items if isinstance(miss_items, list) else [])

    return True, {
        "timestamp": int(timestamp),
        "content_types": content_types,
        "top_miss_urls": top_miss_urls,
        # Athens raw names (same arrays) for backends that mirror metrics API.
        "content_type_request_stats": content_types,
        "cache_miss_url_stats": top_miss_urls,
    }
