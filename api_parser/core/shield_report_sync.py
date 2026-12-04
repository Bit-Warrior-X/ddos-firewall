# core/shield_report_sync.py
"""Drain Redis shield:report_queue → panel report_* endpoints."""
from __future__ import annotations

import json
import threading
import time
from typing import Any, Dict

import config
from core.api_client import APIClient
from core.redis_client import RedisClient

_KIND_HANDLERS = {
    "sharing": APIClient.report_sharing_event,
    "sharing_event": APIClient.report_sharing_event,
    "mac_scan": APIClient.report_mac_scan,
    "mac": APIClient.report_mac_scan,
    "decision": APIClient.report_shield_decision,
    "shield_decision": APIClient.report_shield_decision,
}

# Auth / bad-request: do not spin the queue forever.
_DROP_HTTP = {400, 401, 403, 404, 422}
_DECISION_KINDS = {"decision", "shield_decision"}
_SKIP_LOG_INTERVAL = 300

_skipped = 0
_last_skip_log = 0.0


def _decision_complete(payload: Dict[str, Any]) -> bool:
    """The panel requires a site id, ip and decision (HTTP 400 otherwise).

    Refusals before a site is matched (bare-IP host, unknown-host trap,
    fleet feed on an unmapped host) have site_id 0 and are not reported.
    """
    try:
        site_id = int(payload.get("site_id") or 0)
    except (TypeError, ValueError):
        site_id = 0
    return (site_id > 0
            and bool(str(payload.get("ip") or "").strip())
            and bool(str(payload.get("decision") or "").strip()))


def _note_skipped(payload: Dict[str, Any]) -> None:
    global _skipped, _last_skip_log
    _skipped += 1
    now = time.time()
    if now - _last_skip_log >= _SKIP_LOG_INTERVAL:
        print(
            f"[SHIELD] skipped {_skipped} decision(s) without site_id/ip/decision "
            f"(last: site_id={payload.get('site_id')!r} ip={payload.get('ip')!r} "
            f"decision={payload.get('decision')!r})",
            flush=True,
        )
        _skipped = 0
        _last_skip_log = now


def _flush_once(batch_max: int) -> int:
    rcli = RedisClient.get_client()
    sent = 0
    for _ in range(max(1, batch_max)):
        raw = rcli.lpop(RedisClient.SHIELD_REPORT_QUEUE)
        if not raw:
            break
        try:
            item = json.loads(raw)
        except Exception:
            continue
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind") or "").strip().lower()
        payload = item.get("payload")
        if not isinstance(payload, dict):
            continue
        handler = _KIND_HANDLERS.get(kind)
        if not handler:
            print(f"[SHIELD] unknown report kind={kind!r}, dropping", flush=True)
            continue
        if kind in _DECISION_KINDS and not _decision_complete(payload):
            _note_skipped(payload)
            continue
        ok, status = handler(payload)
        if ok:
            sent += 1
            continue
        if status in _DROP_HTTP:
            print(
                f"[SHIELD] dropping kind={kind} after HTTP {status} (not requeued)",
                flush=True,
            )
            continue
        try:
            rcli.lpush(RedisClient.SHIELD_REPORT_QUEUE, raw)
        except Exception:
            pass
        time.sleep(1.0)
        break
    return sent


def _run_loop():
    interval = float(getattr(config, "SHIELD_REPORT_FLUSH_INTERVAL", 2) or 2)
    batch_max = int(getattr(config, "SHIELD_REPORT_BATCH_MAX", 50) or 50)
    print(
        f"[SHIELD] report sync started interval={interval}s batch={batch_max}",
        flush=True,
    )
    while True:
        try:
            _flush_once(batch_max)
        except Exception as exc:
            print(f"[SHIELD] report sync error: {exc}", flush=True)
        time.sleep(max(0.5, interval))


def start_shield_report_sync() -> threading.Thread:
    thread = threading.Thread(
        target=_run_loop, daemon=True, name="shield_report_sync"
    )
    thread.start()
    return thread


def enqueue_from_internal(kind: str, payload: Dict[str, Any]) -> bool:
    """Used by /internal/shield_report from Athens."""
    return RedisClient.enqueue_shield_report(kind, payload)
