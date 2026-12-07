# core/license_check.py
"""License validation: classic bridge (native) + dorian.v2 entitlements."""
from __future__ import annotations

import base64
import calendar
import os
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple

import config

try:
    from core._license_native import get_license_info as _native_get_license_info
except ImportError:
    _native_get_license_info = None

L4_LICENSE_TYPES = frozenset({"trial", "l4", "unified"})
L7_LICENSE_TYPES = frozenset({"trial", "l7", "unified"})
VALID_LICENSE_TYPES = L4_LICENSE_TYPES | L7_LICENSE_TYPES

STATE_ACTIVE = "active"
STATE_PAST_DUE = "past_due"
STATE_EXPIRED = "expired"
STATE_MANIPULATED = "manipulated"
STATE_CLOCK_ROLLBACK = "clock_rollback"
STATE_MISSING = "missing"

STATUS_OK = 0
STATUS_MISSING_PATH = 1
STATUS_MANIPULATED = -1
STATUS_EXPIRED = -2
STATUS_TRANSIENT = -3
STATUS_CLOCK_ROLLBACK = -4


@dataclass(frozen=True)
class LicenseInfo:
    status: int
    feature: int
    license_type: str
    days_left: int
    days_overdue: int
    state: str
    components: Dict[str, Any] = field(default_factory=dict)

    @property
    def allows_l4(self) -> bool:
        if self.status in (STATUS_MANIPULATED, STATUS_CLOCK_ROLLBACK, STATUS_MISSING_PATH):
            return False
        if self.license_type not in L4_LICENSE_TYPES:
            return False
        if self.state in (STATE_ACTIVE, STATE_PAST_DUE, STATE_EXPIRED):
            return True
        return False

    @property
    def allows_l7(self) -> bool:
        if self.status in (STATUS_MANIPULATED, STATUS_CLOCK_ROLLBACK, STATUS_MISSING_PATH):
            return False
        if self.license_type not in L7_LICENSE_TYPES:
            return False
        if self.state in (STATE_ACTIVE, STATE_PAST_DUE, STATE_EXPIRED):
            return True
        return False

    @property
    def config_locked(self) -> bool:
        if self.state == STATE_EXPIRED:
            return True
        return self.status in (
            STATUS_MANIPULATED,
            STATUS_CLOCK_ROLLBACK,
            STATUS_MISSING_PATH,
        )

    @property
    def is_hard_fail(self) -> bool:
        return self.status in (STATUS_MANIPULATED, STATUS_CLOCK_ROLLBACK, STATUS_MISSING_PATH)


def _ensure_license_env() -> None:
    from core import component_licenses as comp

    comp.migrate_classic_to_bridge_if_needed()
    comp.ensure_bridge_symlink()
    if not os.environ.get("LICENSE_PATH"):
        os.environ["LICENSE_PATH"] = config.LICENSE_FILE
    if not os.environ.get("PUBKEY_PATH") and getattr(config, "PUBKEY_FILE", None):
        os.environ["PUBKEY_PATH"] = config.PUBKEY_FILE
    if not os.environ.get("DORIAN_LICENSE_KEY_MODE"):
        mode = getattr(config, "LICENSE_KEY_MODE", "dual")
        os.environ["DORIAN_LICENSE_KEY_MODE"] = str(mode)


def _grace_days() -> int:
    return int(getattr(config, "LICENSE_PAST_DUE_GRACE_DAYS", 14) or 14)


def _classify_state(status: int, days_left: int, days_overdue: int) -> str:
    if status == STATUS_CLOCK_ROLLBACK:
        return STATE_CLOCK_ROLLBACK
    if status == STATUS_TRANSIENT:
        return STATE_ACTIVE
    if status == STATUS_OK:
        return STATE_ACTIVE
    if status == STATUS_EXPIRED:
        grace = _grace_days()
        if days_overdue > 0 and days_overdue <= grace:
            return STATE_PAST_DUE
        return STATE_EXPIRED
    return STATE_MANIPULATED


def _snapshot_components(info: "LicenseInfo") -> Dict[str, Any]:
    from core import component_licenses as comp

    if info.is_hard_fail:
        comp.clear_component_files()
        return {
            "files": {},
            "sites": {"count": 0, "ids": [], "enforcement": comp.site_license_enforcement_active()},
            "cleared": True,
        }

    # Migration aid: remove plaintext leftovers; do not invent unsigned JSON.
    comp.ensure_license_dirs()
    comp.migrate_classic_to_bridge_if_needed()
    comp.remove_legacy_plaintext_components()

    allow_sparta = info.license_type in L4_LICENSE_TYPES
    allow_athens = info.license_type in L7_LICENSE_TYPES
    snap = comp.component_status_snapshot(
        allow_sparta=allow_sparta,
        allow_athens=allow_athens,
        edge_state=info.state,
    )
    # If edge.dlic is manipulated, treat as hard fail for reporting.
    edge_file = (snap.get("files") or {}).get("edge") or {}
    if edge_file.get("present") and edge_file.get("state") == STATE_MANIPULATED:
        snap["edge_token_invalid"] = True
    try:
        site_statuses: Dict[int, Any] = {}
        snap["site_projection"] = comp.project_site_entitlements_to_redis(
            _statuses_out=site_statuses
        )
        snap["sites_removed"] = comp.reconcile_expired_sites(statuses=site_statuses)
    except Exception as exc:
        snap["site_error"] = str(exc)
    return snap


# --- Native bridge-license result cache --------------------------------------
#
# The native check (machine id from DMI/NIC/disk, base64 + RSA verify of the
# bridge license, clock-rollback check, edge_clock_state update) used to run on
# every 10 s license tick. Its outcome only changes when the license / PEM
# files, the key-mode environment, the hardware or the clock change. The
# result is reused while the files are unchanged, and the time-dependent part
# of the native logic is reproduced on every call:
#   - clock rollback against edge_clock_state (same file, same 300 s skew)
#     -> any rollback falls through to the native call, which decides;
#   - expiry / days_left / days_overdue from the payload's updated_at+duration;
#   - edge_clock_state max-seen update on an active result, as native does.
# Any status change (active <-> expired) is re-decided by the native call, and
# the native check still runs at least every _NATIVE_MAX_AGE_SEC (hardware /
# machine id, signature). Only status 0 / -2 results are cached, and only
# when the Python view of the payload reproduces the native days exactly.
_NATIVE_MAX_AGE_SEC = 600
_NATIVE_CLOCK_SKEW_SEC = 300  # DORIAN_CLOCK_SKEW_SEC (license/embedded_pubkey.h)
_NATIVE_DEFAULT_CLOCK_STATE = "/usr/local/share/dorian/license/edge_clock_state"
_native_lock = threading.Lock()
# (files key, expiry, raw native dict, monotonic time of the native call)
_native_cache: Optional[Tuple[Any, int, Dict[str, Any], float]] = None
_LLONG_RE = re.compile(rb"\s*([+-]?[0-9]+)")
_INT_RE = re.compile(r"\s*([+-]?[0-9]+)")


def _stat_key(path, follow: bool = True):
    try:
        st = os.stat(path) if follow else os.lstat(path)
    except (OSError, ValueError):
        return None
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _native_files_key() -> Tuple:
    lic = os.environ.get("LICENSE_PATH")
    pub = os.environ.get("PUBKEY_PATH")
    mode = os.environ.get("DORIAN_LICENSE_KEY_MODE")
    return (
        lic, pub, mode,
        _stat_key(lic, follow=False) if lic else None,
        _stat_key(lic) if lic else None,
        _stat_key(pub) if pub else None,
    )


def _clock_state_path(lic_path) -> str:
    """dorian_clock_state_path(): edge_clock_state next to LICENSE_PATH."""
    if not lic_path:
        return _NATIVE_DEFAULT_CLOCK_STATE
    slash = lic_path.rfind("/")
    if slash < 0:
        return "edge_clock_state"
    if len(os.fsencode(lic_path[:slash])) + 18 >= 512:
        return _NATIVE_DEFAULT_CLOCK_STATE
    return lic_path[:slash] + "/edge_clock_state"


def _read_max_seen_clock(path: str) -> int:
    """dorian_read_max_seen_clock(): fscanf("%lld"), 0 when missing/unparsable."""
    try:
        with open(path, "rb") as handle:
            head = handle.read(64)
    except OSError:
        return 0
    m = _LLONG_RE.match(head)
    if not m:
        return 0
    return max(-(2 ** 63), min(2 ** 63 - 1, int(m.group(1))))


def _write_max_seen_clock(path: str, now: int) -> None:
    """dorian_write_max_seen_clock(): only ever moves forward."""
    if now <= 0 or now <= _read_max_seen_clock(path):
        return
    try:
        with open(path, "w") as handle:
            handle.write(f"{now}\n")
    except OSError:
        pass


def _payload_raw(text: str) -> Optional[str]:
    """extract_payload_raw(): first balanced {...} after the "payload" key."""
    kpos = text.find('"payload"')
    if kpos < 0:
        return None
    pos = text.find("{", kpos)
    if pos < 0:
        return None
    depth = 0
    in_str = False
    esc = False
    for i in range(pos, len(text)):
        c = text[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[pos:i + 1]
    return None


def _value_after_key(text: str, key: str) -> Optional[str]:
    """find_key(): text after the first `"key"` that is followed by a colon."""
    quoted = '"' + key + '"'
    start = 0
    while True:
        p = text.find(quoted, start)
        if p < 0:
            return None
        q = p + len(quoted)
        while q < len(text) and text[q].isspace():
            q += 1
        if q < len(text) and text[q] == ":":
            return text[q + 1:]
        start = p + 1


def _bridge_expiry(lic_path: str) -> Optional[int]:
    """Expiry (updated_at + duration days) as the native check computes it."""
    try:
        with open(lic_path, "rb") as handle:
            raw = handle.read()
        doc = base64.b64decode(raw.strip()).decode("utf-8")
        payload = _payload_raw(doc)
        if payload is None:
            return None
        rest = _value_after_key(payload, "updated_at")
        if rest is None or not rest.lstrip().startswith('"'):
            return None
        rest = rest.lstrip()[1:]
        end = rest.find('"')
        if end < 0 or "\\" in rest[:end]:
            return None
        created = calendar.timegm(time.strptime(rest[:end], "%Y-%m-%dT%H:%M:%SZ"))
        duration = 0
        rest = _value_after_key(payload, "duration")
        if rest is not None:
            m = _INT_RE.match(rest)
            if m:
                duration = int(m.group(1))
        return int(created) + duration * 86400
    except Exception:
        return None


def _days_from_expiry(expiry: int, now: int) -> Tuple[int, int, int]:
    """(status, days_left, days_overdue) exactly as validate_license_common()."""
    if now >= expiry:
        overdue = (now - expiry + 86399) // 86400
        return STATUS_EXPIRED, 0, max(1, overdue)
    return STATUS_OK, max(0, (expiry - now + 86399) // 86400), 0


def _native_call_and_cache(key: Tuple) -> Dict[str, Any]:
    global _native_cache

    _native_cache = None
    t0 = int(time.time())
    raw = dict(_native_get_license_info())
    t1 = int(time.time())
    status = int(raw.get("status", -1))
    lic = key[0]
    if status in (STATUS_OK, STATUS_EXPIRED) and lic and t0 == t1:
        expiry = _bridge_expiry(lic)
        if expiry is not None:
            expect = _days_from_expiry(expiry, t0)
            got = (status, int(raw.get("days_left") or 0), int(raw.get("days_overdue") or 0))
            # Cache only when the files did not change during the call and the
            # Python view of the payload reproduces the native result.
            if expect == got and _native_files_key() == key:
                _native_cache = (key, expiry, raw, time.monotonic())
    return raw


def _native_license_info() -> Dict[str, Any]:
    """_native_get_license_info(), reusing an unchanged file's verify result."""
    with _native_lock:
        key = _native_files_key()
        cached = _native_cache
        if (
            cached is None
            or cached[0] != key
            or (time.monotonic() - cached[3]) >= _NATIVE_MAX_AGE_SEC
        ):
            return _native_call_and_cache(key)
        _key, expiry, raw, _at = cached
        now = int(time.time())
        clock_path = _clock_state_path(key[0])
        max_seen = _read_max_seen_clock(clock_path)
        if max_seen > 0 and now > 0 and now + _NATIVE_CLOCK_SKEW_SEC < max_seen:
            return _native_call_and_cache(key)  # clock rollback: native decides
        status, days_left, days_overdue = _days_from_expiry(expiry, now)
        if status != int(raw["status"]):
            return _native_call_and_cache(key)  # active <-> expired: native decides
        if status == STATUS_OK:
            _write_max_seen_clock(clock_path, now)
        out = dict(raw)
        out["days_left"] = days_left
        out["days_overdue"] = days_overdue
        return out


def get_license_info(*, materialize: bool = True) -> LicenseInfo:
    """
    Validate classic bridge via native RSA, then project dorian.v2 file status.

    status codes (native bridge):
        0  - within paid period
        1  - LICENSE_PATH missing
       -1  - invalid/manipulated
       -2  - past file expiry (mapped to past_due/expired via grace)
       -3  - transient
       -4  - clock rollback
    """
    if _native_get_license_info is None:
        raise RuntimeError(
            "core._license_native is not built; run api_parser/build.sh to compile the extension"
        )

    from core.license_token import begin_snapshot, end_snapshot

    # One consistent view of the key set / site files for this evaluation.
    begin_snapshot()
    try:
        return _get_license_info(materialize)
    finally:
        end_snapshot()


def _get_license_info(materialize: bool) -> LicenseInfo:
    _ensure_license_env()
    raw = _native_license_info()
    status = int(raw["status"])
    days_left = int(raw.get("days_left") or 0)
    days_overdue = int(raw.get("days_overdue") or 0)
    state = _classify_state(status, days_left, days_overdue)
    info = LicenseInfo(
        status=status,
        feature=int(raw["feature"]),
        license_type=str(raw.get("license_type") or ""),
        days_left=days_left,
        days_overdue=days_overdue,
        state=state,
    )
    components: Dict[str, Any] = {}
    if materialize and status != STATUS_TRANSIENT:
        # Prefer edge.dlic timeline when present and valid. Resolved before the
        # (single) component snapshot so it is built once, from the final info.
        # Hard-fail native statuses never take this branch, so the snapshot's
        # clear_component_files() ordering relative to edge.dlic is unchanged.
        try:
            from core import component_licenses as comp
            from core.license_token import timeline_state

            edge = comp.read_edge_token() if status in (STATUS_OK, STATUS_EXPIRED) else None
            if edge is not None:
                st2, left2, overdue2 = timeline_state(edge.exp)
                # Keep native status codes for hard fails; otherwise align days from v2.
                if status in (STATUS_OK, STATUS_EXPIRED):
                    days_left, days_overdue = left2, overdue2
                    state = st2
                    if st2 == STATE_ACTIVE:
                        status = STATUS_OK
                    elif st2 in (STATE_PAST_DUE, STATE_EXPIRED):
                        status = STATUS_EXPIRED
                    lt = edge.license_type or info.license_type
                    info = LicenseInfo(
                        status=status,
                        feature=int(edge.payload.get("fid") or info.feature),
                        license_type=lt,
                        days_left=days_left,
                        days_overdue=days_overdue,
                        state=state,
                    )
        except Exception:
            pass
        components = _snapshot_components(info)
    return LicenseInfo(
        status=info.status,
        feature=info.feature,
        license_type=info.license_type,
        days_left=info.days_left,
        days_overdue=info.days_overdue,
        state=info.state,
        components=components,
    )


def get_license_status() -> int:
    return get_license_info(materialize=False).status


license_info: Optional[LicenseInfo] = None


def current_license_info() -> Optional[LicenseInfo]:
    global license_info
    if license_info is not None:
        return license_info
    try:
        license_info = get_license_info()
    except Exception:
        return None
    return license_info


def license_gate_response(layer: str, *, write: bool = True):
    from flask import jsonify

    info = current_license_info()
    if info is None:
        return jsonify({
            "status": "error",
            "message": "License unavailable",
            "license_state": STATE_MANIPULATED,
        }), 403

    allowed = info.allows_l4 if layer == "l4" else info.allows_l7
    if not allowed:
        return jsonify({
            "status": "error",
            "message": f"{layer.upper()} not allowed for current license",
            "license_type": info.license_type,
            "license_state": info.state,
        }), 403

    if write and info.config_locked:
        return jsonify({
            "status": "error",
            "message": "License config locked",
            "license_type": info.license_type,
            "license_state": info.state,
        }), 423

    return None


def site_license_gate_response(site_id: int):
    from flask import jsonify
    from core import component_licenses as comp

    if not comp.site_license_enforcement_active():
        return None
    st = comp.evaluate_site_license(int(site_id))
    if st.state in (comp.STATE_ACTIVE, comp.STATE_PAST_DUE):
        return None
    code = 423 if st.state == STATE_EXPIRED else 402
    return jsonify({
        "status": "error",
        "message": "Site not entitled on this edge",
        "site_id": int(site_id),
        "license_state": st.state,
        "detail": st.detail,
    }), code
