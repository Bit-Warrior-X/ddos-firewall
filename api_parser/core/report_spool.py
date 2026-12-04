# core/report_spool.py
"""Durable outbound spool for edge -> panel attack reports.

Every /report_xdp (report_attack, report_protection, report_block_ip,
report_license) and /report_l7_attack event is written to SQLite before it is
sent and removed only after the panel answers 2xx, so a panel restart, deploy
or proxy 502 no longer loses attacks, and neither does an angelos restart or a
reboot.

Delivery (one background thread):
  - connection error, timeout, 408, 429, 5xx  keep, retry 1s, 2s, 4s ... 60s
  - 2xx                                        delivered, delete
  - 401 / 403                                  keep, retry every 5 min, ERROR
  - other 4xx                                  drop, ERROR with payload + body
  - older than REPORT_SPOOL_EXPIRE_DAYS        drop, ERROR with payload

Ordering is kept per (endpoint, req_id): attack / protection / license / L7
events are barriers, so START is delivered before any later event of the same
req_id and END only after everything before it. report_block_ip events of one
req_id are not ordered among themselves. Different req_ids are independent.

Every event carries a stable `event_id` (identical on every retry) that the
panel uses to drop duplicates. `time` is the edge event time as RFC 3339 with
the local UTC offset.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import config
from core.api_client import APIClient
from utils.auth import get_token

SPOOL_DB = getattr(config, "REPORT_SPOOL_DB", "/usr/local/share/dorian/spool/angelos/reports.db")
MAX_EVENTS = int(getattr(config, "REPORT_SPOOL_MAX_EVENTS", 50000))
MAX_BYTES = int(getattr(config, "REPORT_SPOOL_MAX_BYTES", 50 * 1024 * 1024))
EXPIRE_SECONDS = int(getattr(config, "REPORT_SPOOL_EXPIRE_DAYS", 7)) * 86400
BATCH_MAX = max(1, int(getattr(config, "REPORT_SPOOL_BATCH_MAX", 100)))
BACKOFF_MAX = 60
AUTH_RETRY_SECONDS = 300
HOUSEKEEPING_INTERVAL = 60
IDLE_WAIT = 5.0

ENDPOINT_XDP = "xdp"
ENDPOINT_L7 = "l7"

# The only events that may be evicted when the spool is full.
EVICTABLE_COMMAND = "report_block_ip"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id        TEXT NOT NULL UNIQUE,
    endpoint        TEXT NOT NULL,
    chain           TEXT NOT NULL,
    barrier         INTEGER NOT NULL,
    command         TEXT NOT NULL,
    data            TEXT NOT NULL,
    req_id          TEXT NOT NULL,
    coalesce_key    TEXT,
    payload         TEXT NOT NULL,
    size            INTEGER NOT NULL,
    created_at      REAL NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at REAL NOT NULL DEFAULT 0,
    last_status     INTEGER,
    last_error      TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_chain ON events(chain, id);
CREATE INDEX IF NOT EXISTS idx_events_chain_barrier ON events(chain, barrier, id);
CREATE INDEX IF NOT EXISTS idx_events_command ON events(command, id);
CREATE INDEX IF NOT EXISTS idx_events_coalesce ON events(coalesce_key);
"""

# A row is eligible when it is due and nothing earlier in its chain blocks it:
# barriers wait for every earlier event, block_ip waits for earlier barriers.
_ELIGIBLE_SQL = """
SELECT id, event_id, endpoint, barrier, command, data, req_id, payload, attempts, created_at
FROM events e
WHERE e.next_attempt_at <= ?
  AND (e.chain = '' OR (
        NOT EXISTS (SELECT 1 FROM events p
                    WHERE p.chain = e.chain AND p.barrier = 1 AND p.id < e.id)
        AND (e.barrier = 0 OR NOT EXISTS (SELECT 1 FROM events p
                                          WHERE p.chain = e.chain AND p.id < e.id))))
ORDER BY e.id
LIMIT ?
"""


def _log(msg: str) -> None:
    print("[API_PARSER] " + msg, flush=True)


# ---------------------------------------------------------------------------
# Event time and identity
# ---------------------------------------------------------------------------

def rfc3339_local(ts: float) -> str:
    """Unix seconds -> '2026-11-30T13:02:03+01:00' in the edge's local zone."""
    return datetime.fromtimestamp(int(ts)).astimezone().isoformat(timespec="seconds")


def parse_event_time(raw: Any, default: Optional[float] = None) -> float:
    """Edge event time -> unix seconds.

    Accepts unix seconds / milliseconds, RFC 3339 with offset, and the legacy
    naive 'YYYY-MM-DD HH:MM:SS' local time (older Sparta builds). Anything
    unparseable falls back to `default` (or now).
    """
    fallback = time.time() if default is None else default
    if raw is None:
        return fallback
    if isinstance(raw, (int, float)):
        value = float(raw)
        return value / 1000.0 if value > 1e11 else value
    text = str(raw).strip()
    if not text or text.lower() == "unknown":
        return fallback
    if text.isdigit():
        value = float(text)
        return value / 1000.0 if len(text) >= 13 else value
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return fallback
    if dt.tzinfo is None:
        # Naive wall-clock time from this host: interpret in the local zone.
        return time.mktime(dt.timetuple())
    return dt.timestamp()


def build_event_id(payload: Dict[str, Any], event_ts: float) -> str:
    """<req_id>:<command>:<data>[:<ip>:<block time>] (see panel EDGE reporting spec)."""
    command = str(payload.get("command") or "")
    req_id = str(payload.get("req_id") or "") or "-"
    stamp = str(int(event_ts))
    if command == "report_block_ip":
        return f"{req_id}:report_block_ip:{payload.get('ip') or '-'}:{stamp}"
    data = str(payload.get("data") or "")
    if command == "report_l7_attack" and data == "attack_update":
        attack = payload.get("attack") or {}
        updated = attack.get("updated_at") if isinstance(attack, dict) else None
        return f"{req_id}:report_l7_attack:attack_update:{int(updated or event_ts)}"
    if command == "report_license" or req_id == "-":
        # No episode id: the time keeps distinct state reports apart.
        return f"{req_id}:{command}:{data}:{stamp}"
    return f"{req_id}:{command}:{data}"


def _classify(status: Optional[int]) -> str:
    if status is None:
        return "retry"
    if 200 <= status < 300:
        return "ok"
    if status in (401, 403):
        return "auth"
    if status in (408, 429) or status >= 500:
        return "retry"
    if 400 <= status < 500:
        return "drop"
    return "retry"


def _backoff(attempts: int) -> float:
    return float(min(BACKOFF_MAX, 2 ** max(0, attempts - 1)))


# ---------------------------------------------------------------------------
# Spool
# ---------------------------------------------------------------------------

class ReportSpool:
    def __init__(self, path: str = SPOOL_DB) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._conn = self._open()
        self._count, self._bytes = self._totals()
        self._hold_until = 0.0
        self._fail_streak = 0
        self._last_housekeeping = 0.0
        self._evicted = 0
        self._rejected = 0
        if self._count:
            _log(f"spool loaded depth={self._count} bytes={self._bytes} path={self.path}")

    # -- storage ------------------------------------------------------------

    def _open(self) -> sqlite3.Connection:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        conn = sqlite3.connect(self.path, timeout=30, check_same_thread=False,
                               isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        # FULL: a committed event survives power loss, not only a process crash.
        conn.execute("PRAGMA synchronous=FULL")
        conn.executescript(_SCHEMA)
        return conn

    @contextmanager
    def _tx(self):
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                self._count, self._bytes = self._totals()
                raise

    def _totals(self) -> Tuple[int, int]:
        row = self._conn.execute("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM events").fetchone()
        return int(row[0]), int(row[1])

    def _evict_for(self, add_count: int, add_bytes: int) -> int:
        """Delete oldest report_block_ip rows until the new rows fit. Returns rows evicted."""
        over_n = self._count + add_count - MAX_EVENTS
        over_b = self._bytes + add_bytes - MAX_BYTES
        if over_n <= 0 and over_b <= 0:
            return 0
        evicted = 0
        while over_n > 0 or over_b > 0:
            rows = self._conn.execute(
                "SELECT id, size FROM events WHERE command = ? ORDER BY id LIMIT 500",
                (EVICTABLE_COMMAND,),
            ).fetchall()
            if not rows:
                break
            ids = []
            for row in rows:
                ids.append(row["id"])
                over_n -= 1
                over_b -= int(row["size"])
                self._count -= 1
                self._bytes -= int(row["size"])
                if over_n <= 0 and over_b <= 0:
                    break
            self._conn.executemany("DELETE FROM events WHERE id = ?", [(i,) for i in ids])
            evicted += len(ids)
        return evicted

    def enqueue_many(self, endpoint: str, payloads: Iterable[Dict[str, Any]],
                     coalesce_key: Optional[str] = None) -> int:
        """Persist events (token is added at send time). Returns rows stored.

        `payload["time"]` is normalized to RFC 3339 with offset and an
        `event_id` is assigned unless the caller set one. Events already in the
        spool (same event_id) are ignored. With `coalesce_key`, undelivered
        events with the same key are replaced (latest L7 update wins).
        """
        rows = []
        now = time.time()
        for payload in payloads:
            body = dict(payload)
            body.pop("token", None)
            event_ts = parse_event_time(body.get("time"), now)
            body["time"] = rfc3339_local(event_ts)
            body.setdefault("event_id", build_event_id(body, event_ts))
            command = str(body.get("command") or "")
            req_id = str(body.get("req_id") or "")
            text = json.dumps(body, separators=(",", ":"))
            rows.append((
                body["event_id"], endpoint,
                f"{endpoint}:{req_id}" if req_id else "",
                0 if command == EVICTABLE_COMMAND else 1,
                command, str(body.get("data") or body.get("attack_type") or ""), req_id,
                coalesce_key, text, len(text), now,
            ))
        if not rows:
            return 0

        stored = 0
        with self._tx() as conn:
            if coalesce_key:
                for old in conn.execute(
                    "SELECT id, size FROM events WHERE coalesce_key = ?", (coalesce_key,)
                ).fetchall():
                    conn.execute("DELETE FROM events WHERE id = ?", (old["id"],))
                    self._count -= 1
                    self._bytes -= int(old["size"])
            # Make room for the whole batch at once; per-row eviction ran one
            # SELECT ... LIMIT 500 per row whenever the spool was full.
            self._evicted += self._evict_for(len(rows), sum(r[9] for r in rows))
            for row in rows:
                size = row[9]
                evictable = row[3] == 0
                self._evicted += self._evict_for(1, size)
                if evictable and (self._count + 1 > MAX_EVENTS or self._bytes + size > MAX_BYTES):
                    self._rejected += 1
                    continue
                cur = conn.execute(
                    "INSERT OR IGNORE INTO events (event_id, endpoint, chain, barrier, command, "
                    "data, req_id, coalesce_key, payload, size, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    row,
                )
                if cur.rowcount == 1:
                    stored += 1
                    self._count += 1
                    self._bytes += size
        if stored:
            self._wake.set()
        return stored

    def enqueue(self, endpoint: str, payload: Dict[str, Any],
                coalesce_key: Optional[str] = None) -> bool:
        """Persist one event. True when it is in the spool (new or already queued)."""
        try:
            self.enqueue_many(endpoint, [payload], coalesce_key=coalesce_key)
            return True
        except Exception as exc:
            _log(f"spool write failed command={payload.get('command')} "
                 f"data={payload.get('data')} req_id={payload.get('req_id')} error={exc}")
            return False

    def pending_req_ids(self, endpoint: str = ENDPOINT_XDP) -> Set[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT req_id FROM events WHERE endpoint = ? AND req_id != ''",
                (endpoint,),
            ).fetchall()
        return {r[0] for r in rows}

    def depth(self) -> Tuple[int, float]:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*), MIN(created_at) FROM events").fetchone()
        oldest = (time.time() - row[1]) if row[1] else 0.0
        return int(row[0]), oldest

    def _fetch_eligible(self, now: float, limit: int) -> List[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(_ELIGIBLE_SQL, (now, limit)).fetchall()

    def _next_due(self) -> Optional[float]:
        with self._lock:
            row = self._conn.execute("SELECT MIN(next_attempt_at) FROM events").fetchone()
        return row[0]

    def _delete(self, rows: List[sqlite3.Row]) -> None:
        with self._tx() as conn:
            for row in rows:
                # The row may already be gone (evicted or coalesced while in flight).
                size_row = conn.execute(
                    "SELECT size FROM events WHERE id = ?", (row["id"],)).fetchone()
                if size_row is None:
                    continue
                conn.execute("DELETE FROM events WHERE id = ?", (row["id"],))
                self._count -= 1
                self._bytes -= int(size_row[0])

    def _reschedule(self, rows: List[sqlite3.Row], delay_fn, status: Optional[int],
                    error: str) -> None:
        with self._tx() as conn:
            for row in rows:
                attempts = int(row["attempts"]) + 1
                conn.execute(
                    "UPDATE events SET attempts = ?, next_attempt_at = ?, last_status = ?, "
                    "last_error = ? WHERE id = ?",
                    (attempts, time.time() + delay_fn(attempts), status, error[:500], row["id"]),
                )

    # -- delivery -----------------------------------------------------------

    @staticmethod
    def _url(endpoint: str) -> str:
        if endpoint == ENDPOINT_L7:
            return getattr(config, "L7_ATTACK_REPORT_URL", None) or f"{config.API_BASE_URL}/report_l7_attack"
        return getattr(config, "REPORT_XDP_API_URL", None) or f"{config.API_BASE_URL}/report_xdp"

    @staticmethod
    def _describe(rows: List[sqlite3.Row]) -> str:
        first = rows[0]
        text = (f"command={first['command']} data={first['data']} req_id={first['req_id']} "
                f"event_id={first['event_id']}")
        if len(rows) > 1:
            text = f"events={len(rows)} first: " + text
        return text

    def _post(self, endpoint: str, rows: List[sqlite3.Row], token: str) -> Tuple[Optional[int], str, str]:
        bodies = []
        for row in rows:
            body = json.loads(row["payload"])
            body["token"] = token
            bodies.append(body)
        return APIClient.post_report(self._url(endpoint), bodies[0] if len(bodies) == 1 else bodies, token)

    def _deliver(self, endpoint: str, rows: List[sqlite3.Row], token: str) -> str:
        status, body, error = self._post(endpoint, rows, token)
        outcome = _classify(status)
        now = time.time()

        if outcome == "ok":
            self._delete(rows)
            self._fail_streak = 0
            self._hold_until = 0.0
            for row in rows:
                if row["barrier"]:
                    _log(f"report delivered endpoint={endpoint} command={row['command']} "
                         f"data={row['data']} req_id={row['req_id']} event_id={row['event_id']} "
                         f"attempt={int(row['attempts']) + 1} "
                         f"delay={int(now - row['created_at'])}s")
            return outcome

        if outcome == "drop" and len(rows) > 1:
            # One bad event must not drop the whole batch: isolate it.
            for row in rows:
                if self._deliver(endpoint, [row], token) in ("retry", "auth"):
                    return "retry"
            return "ok"

        if outcome == "drop":
            row = rows[0]
            _log(f"ERROR report dropped (HTTP {status}, not retriable) endpoint={endpoint} "
                 f"{self._describe(rows)} payload={row['payload']} response={body}")
            self._delete(rows)
            return outcome

        if outcome == "auth":
            self._reschedule(rows, lambda _a: AUTH_RETRY_SECONDS, status, error or body)
            self._hold_until = now + AUTH_RETRY_SECONDS
            _log(f"ERROR report rejected by panel auth (HTTP {status}) endpoint={endpoint} "
                 f"{self._describe(rows)} response={body}; keeping, retry in {AUTH_RETRY_SECONDS}s")
            return outcome

        self._reschedule(rows, _backoff, status, error or body)
        self._fail_streak += 1
        delay = _backoff(self._fail_streak)
        self._hold_until = now + delay
        _log(f"report failed endpoint={endpoint} {self._describe(rows)} status={status} "
             f"error={error} body={body[:300]}; kept in spool, retry in {int(delay)}s")
        return outcome

    def _expire(self, now: float) -> None:
        cutoff = now - EXPIRE_SECONDS
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, event_id, endpoint, barrier, command, data, req_id, payload, attempts, "
                "created_at, last_status, last_error FROM events WHERE created_at < ? "
                "ORDER BY id LIMIT 1000",
                (cutoff,),
            ).fetchall()
        if not rows:
            return
        for row in rows:
            _log(f"ERROR report expired after {EXPIRE_SECONDS // 86400}d endpoint={row['endpoint']} "
                 f"event_id={row['event_id']} attempts={row['attempts']} "
                 f"last_status={row['last_status']} last_error={row['last_error']} "
                 f"payload={row['payload']}")
        self._delete(rows)

    def _housekeeping(self, now: float) -> None:
        if now - self._last_housekeeping < HOUSEKEEPING_INTERVAL:
            return
        self._last_housekeeping = now
        try:
            self._expire(now)
        except Exception as exc:
            _log(f"spool expire failed: {exc}")
        with self._lock:
            self._count, self._bytes = self._totals()
            evicted, rejected = self._evicted, self._rejected
            self._evicted = self._rejected = 0
        if evicted or rejected:
            _log(f"WARNING spool full (max_events={MAX_EVENTS} max_bytes={MAX_BYTES}): "
                 f"evicted {evicted} oldest report_block_ip, rejected {rejected} new report_block_ip")
        depth, oldest = self.depth()
        if depth:
            _log(f"spool depth={depth} oldest={int(oldest)}s")

    def run_once(self) -> bool:
        """Send one batch. Returns True when something was attempted."""
        now = time.time()
        if now < self._hold_until:
            return False
        rows = self._fetch_eligible(now, BATCH_MAX)
        if not rows:
            return False
        token = get_token()
        if not token:
            self._hold_until = now + AUTH_RETRY_SECONDS
            _log(f"ERROR no API token configured; {len(rows)}+ reports kept in spool, "
                 f"retry in {AUTH_RETRY_SECONDS}s")
            return False

        xdp = [r for r in rows if r["endpoint"] == ENDPOINT_XDP]
        if xdp and self._deliver(ENDPOINT_XDP, xdp, token) in ("retry", "auth"):
            return True
        for row in rows:
            if row["endpoint"] == ENDPOINT_L7:
                if self._deliver(ENDPOINT_L7, [row], token) in ("retry", "auth"):
                    break
        return True

    def run_forever(self) -> None:
        _log(f"report spool started path={self.path} batch={BATCH_MAX} "
             f"max_events={MAX_EVENTS} max_bytes={MAX_BYTES} expire={EXPIRE_SECONDS // 86400}d")
        while True:
            try:
                now = time.time()
                self._housekeeping(now)
                if self.run_once():
                    continue
                wait = IDLE_WAIT
                if self._hold_until > now:
                    wait = min(wait, self._hold_until - now)
                else:
                    due = self._next_due()
                    if due is not None:
                        wait = min(wait, max(0.05, due - now))
                self._wake.wait(timeout=max(0.05, wait))
                self._wake.clear()
            except Exception as exc:
                _log(f"spool worker error: {exc}")
                time.sleep(1)


_spool: Optional[ReportSpool] = None
_spool_lock = threading.Lock()
_worker: Optional[threading.Thread] = None


def get_spool() -> ReportSpool:
    global _spool
    if _spool is None:
        with _spool_lock:
            if _spool is None:
                _spool = ReportSpool()
    return _spool


def enqueue(endpoint: str, payload: Dict[str, Any], coalesce_key: Optional[str] = None) -> bool:
    try:
        spool = get_spool()
    except Exception as exc:
        _log(f"ERROR report spool unavailable ({exc}); event command={payload.get('command')} "
             f"data={payload.get('data')} req_id={payload.get('req_id')} not stored")
        return False
    return spool.enqueue(endpoint, payload, coalesce_key=coalesce_key)


def pending_req_ids(endpoint: str = ENDPOINT_XDP) -> Set[str]:
    return get_spool().pending_req_ids(endpoint)


def start_report_spool() -> threading.Thread:
    global _worker
    with _spool_lock:
        if _worker is not None and _worker.is_alive():
            return _worker
    spool = get_spool()
    _worker = threading.Thread(target=spool.run_forever, daemon=True, name="report_spool")
    _worker.start()
    return _worker
