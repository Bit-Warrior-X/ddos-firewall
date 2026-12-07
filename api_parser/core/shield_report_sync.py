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


_dropped = 0
_last_drop_log = 0.0


def _note_dropped(kind: str, status) -> None:
    """Log rejected (not requeued) reports at most once per _SKIP_LOG_INTERVAL;
    a panel rejecting every event used to get one line per event."""
    global _dropped, _last_drop_log
    _dropped += 1
    now = time.time()
    if now - _last_drop_log >= _SKIP_LOG_INTERVAL:
        print(
            f"[SHIELD] dropped {_dropped} report(s) rejected by the panel "
            f"(not requeued; last kind={kind} HTTP {status})",
            flush=True,
        )
        _dropped = 0
        _last_drop_log = now


_lpop_count_supported = None  # Redis >= 6.2: LPOP key count


def _supports_lpop_count(rcli) -> bool:
    global _lpop_count_supported
    if _lpop_count_supported is None:
        try:
            version = str(rcli.info("server").get("redis_version") or "0")
            parts = [int(p) for p in version.split(".")[:2]]
            _lpop_count_supported = tuple(parts) >= (6, 2)
        except Exception:
            return False
    return _lpop_count_supported


def _pop_batch(rcli, count: int) -> list:
    """Atomically pop up to count items from the head of the queue."""
    key = RedisClient.SHIELD_REPORT_QUEUE
    if _supports_lpop_count(rcli):
        return rcli.lpop(key, count) or []
    # Redis < 6.2: LRANGE + LTRIM inside MULTI is the same atomic pop.
    pipe = rcli.pipeline(transaction=True)
    pipe.lrange(key, 0, count - 1)
    pipe.ltrim(key, count, -1)
    items, _ = pipe.execute()
    return items or []


def _requeue_front(rcli, raws: list) -> None:
    """Put unsent items back at the head, keeping their original order."""
    if not raws:
        return
    try:
        rcli.lpush(RedisClient.SHIELD_REPORT_QUEUE, *reversed(raws))
    except Exception:
        pass


def _parse(raw):
    """Decode one queued item. Returns (kind, handler, payload) or None (drop)."""
    try:
        item = json.loads(raw)
    except Exception:
        return None
    if not isinstance(item, dict):
        return None
    kind = str(item.get("kind") or "").strip().lower()
    payload = item.get("payload")
    if not isinstance(payload, dict):
        return None
    handler = _KIND_HANDLERS.get(kind)
    if not handler:
        print(f"[SHIELD] unknown report kind={kind!r}, dropping", flush=True)
        return None
    if kind in _DECISION_KINDS and not _decision_complete(payload):
        _note_skipped(payload)
        return None
    return kind, handler, payload


def _lane_key(payload: Dict[str, Any]) -> str:
    """Events about one subject (site + user, else site + ip) share a lane, so
    the panel sees them in queue order (e.g. a sharing alert before its close)."""
    return f"{payload.get('site_id')}|{payload.get('username') or payload.get('ip') or ''}"


def _send_lane(lane: list) -> tuple:
    """POST one lane's events in order; stop at the first retryable failure.

    Returns (sent, unsent batch indexes, dropped [(kind, status)], retry, exc).
    The event whose handler raised is dropped, as before; the rest go back.
    """
    sent = 0
    dropped = []
    for pos, (idx, kind, handler, payload) in enumerate(lane):
        try:
            ok, status = handler(payload)
        except Exception as exc:
            return sent, [e[0] for e in lane[pos + 1:]], dropped, False, exc
        if ok:
            sent += 1
        elif status in _DROP_HTTP:
            dropped.append((kind, status))
        else:
            return sent, [e[0] for e in lane[pos:]], dropped, True, None
    return sent, [], dropped, False, None


_pool = None


def _get_pool(workers: int):
    global _pool
    if _pool is None:
        from concurrent.futures import ThreadPoolExecutor

        _pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="shield_report_sync")
    return _pool


def _flush_once(batch_max: int, workers: int = 1) -> tuple:
    """Send one batch. Returns (sent, more): more=True when the batch came
    back full and nothing failed, i.e. the caller should drain again now.

    The panel takes one event per POST; with workers > 1 the batch is split
    into lanes by subject and the lanes are posted concurrently (per-subject
    order is kept). Unsent events go back to the head in queue order.
    """
    rcli = RedisClient.get_client()
    batch_max = max(1, batch_max)
    batch = _pop_batch(rcli, batch_max)
    workers = max(1, workers)
    lanes = [[] for _ in range(workers)]
    for idx, raw in enumerate(batch):
        parsed = _parse(raw)
        if parsed is None:
            continue
        kind, handler, payload = parsed
        lane = lanes[hash(_lane_key(payload)) % workers] if workers > 1 else lanes[0]
        lane.append((idx, kind, handler, payload))
    lanes = [lane for lane in lanes if lane]
    if len(lanes) > 1:
        results = list(_get_pool(workers).map(_send_lane, lanes))
    else:
        results = [_send_lane(lane) for lane in lanes]
    sent = 0
    unsent = []
    retry = False
    error = None
    for lane_sent, lane_unsent, dropped, lane_retry, exc in results:
        sent += lane_sent
        unsent.extend(lane_unsent)
        for kind, status in dropped:
            _note_dropped(kind, status)
        retry = retry or lane_retry
        if exc is not None and error is None:
            error = exc
    if unsent:
        unsent.sort()
        _requeue_front(rcli, [batch[i] for i in unsent])
    if error is not None:
        raise error
    if retry:
        time.sleep(1.0)
        return sent, False
    return sent, len(batch) >= batch_max


def _run_loop():
    interval = float(getattr(config, "SHIELD_REPORT_FLUSH_INTERVAL", 2) or 2)
    batch_max = int(getattr(config, "SHIELD_REPORT_BATCH_MAX", 50) or 50)
    workers = int(getattr(config, "SHIELD_REPORT_WORKERS", 4) or 1)
    print(
        f"[SHIELD] report sync started interval={interval}s batch={batch_max} workers={workers}",
        flush=True,
    )
    while True:
        more = False
        try:
            _, more = _flush_once(batch_max, workers)
        except Exception as exc:
            print(f"[SHIELD] report sync error: {exc}", flush=True)
        if not more:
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


def enqueue_many_from_internal(items) -> int:
    """Batch form of enqueue_from_internal: items is [(kind, payload), ...]."""
    return RedisClient.enqueue_shield_reports(items)
