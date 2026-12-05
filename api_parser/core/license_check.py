# core/license_check.py
"""License validation: classic bridge (native) + dorian.v2 entitlements."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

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

    _ensure_license_env()
    raw = _native_get_license_info()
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
