# core/license_check.py
"""License validation wrapper around ebpf_firewall get_license_info()."""
import os
from dataclasses import dataclass
from typing import Optional

import config

try:
    from core._license_native import get_license_info as _native_get_license_info
except ImportError:
    _native_get_license_info = None

L4_LICENSE_TYPES = frozenset({"trial", "l4", "unified"})
L7_LICENSE_TYPES = frozenset({"trial", "l7", "unified"})
VALID_LICENSE_TYPES = L4_LICENSE_TYPES | L7_LICENSE_TYPES

# report_license / heartbeat states (panel Licensing alarms)
STATE_ACTIVE = "active"
STATE_PAST_DUE = "past_due"
STATE_EXPIRED = "expired"
STATE_MANIPULATED = "manipulated"
STATE_CLOCK_ROLLBACK = "clock_rollback"

# status codes from native validation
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
    state: str

    @property
    def allows_l4(self) -> bool:
        """L4 data plane may keep running (active, past_due, or expired freeze)."""
        if self.status in (STATUS_MANIPULATED, STATUS_CLOCK_ROLLBACK, STATUS_MISSING_PATH):
            return False
        if self.license_type not in L4_LICENSE_TYPES:
            return False
        return self.status in (STATUS_OK, STATUS_EXPIRED)

    @property
    def allows_l7(self) -> bool:
        """L7 data plane may keep running (active, past_due, or expired freeze)."""
        if self.status in (STATUS_MANIPULATED, STATUS_CLOCK_ROLLBACK, STATUS_MISSING_PATH):
            return False
        if self.license_type not in L7_LICENSE_TYPES:
            return False
        return self.status in (STATUS_OK, STATUS_EXPIRED)

    @property
    def config_locked(self) -> bool:
        """Panel/order lock: reject config pushes (423) while traffic may continue.

        Transient check failures do not lock config; the monitor keeps the
        previous license_info until a definitive result arrives.
        """
        return self.status in (
            STATUS_EXPIRED,
            STATUS_MANIPULATED,
            STATUS_CLOCK_ROLLBACK,
            STATUS_MISSING_PATH,
        )

    @property
    def is_hard_fail(self) -> bool:
        """Stop components instead of freeze."""
        return self.status in (STATUS_MANIPULATED, STATUS_CLOCK_ROLLBACK, STATUS_MISSING_PATH)


def _ensure_license_env() -> None:
    """Point native validation at the license file.

    Public key: compiled-in, with optional PUBKEY_PATH fallback when
    DORIAN_LICENSE_KEY_MODE=dual (default).
    """
    if not os.environ.get("LICENSE_PATH"):
        os.environ["LICENSE_PATH"] = config.LICENSE_FILE
    if not os.environ.get("PUBKEY_PATH") and getattr(config, "PUBKEY_FILE", None):
        # Dual-run only; ignored when DORIAN_LICENSE_KEY_MODE=embedded.
        os.environ["PUBKEY_PATH"] = config.PUBKEY_FILE
    if not os.environ.get("DORIAN_LICENSE_KEY_MODE"):
        mode = getattr(config, "LICENSE_KEY_MODE", "dual")
        os.environ["DORIAN_LICENSE_KEY_MODE"] = str(mode)


def _classify_state(status: int, days_left: int) -> str:
    if status == STATUS_CLOCK_ROLLBACK:
        return STATE_CLOCK_ROLLBACK
    if status == STATUS_EXPIRED:
        return STATE_EXPIRED
    if status == STATUS_OK:
        warn_days = int(getattr(config, "LICENSE_PAST_DUE_DAYS", 3) or 0)
        if warn_days > 0 and days_left <= warn_days:
            return STATE_PAST_DUE
        return STATE_ACTIVE
    if status == STATUS_TRANSIENT:
        # Not published by the monitor; kept for completeness only.
        return STATE_ACTIVE
    return STATE_MANIPULATED


def get_license_info() -> LicenseInfo:
    """
    Validate the license file using the same logic as ebpf_firewall_utils.c.

    status codes:
        0  - valid license
        1  - LICENSE_PATH env var missing
       -1  - invalid/manipulated license or machine id mismatch
       -2  - expired
       -3  - transient failure (e.g. fd pressure); caller should retry
       -4  - clock rollback vs edge_clock_state
    """
    if _native_get_license_info is None:
        raise RuntimeError(
            "core._license_native is not built; run api_parser/build.sh to compile the extension"
        )

    _ensure_license_env()
    raw = _native_get_license_info()
    status = int(raw["status"])
    days_left = int(raw.get("days_left") or 0)
    return LicenseInfo(
        status=status,
        feature=int(raw["feature"]),
        license_type=str(raw.get("license_type") or ""),
        days_left=days_left,
        state=_classify_state(status, days_left),
    )


def get_license_status() -> int:
    """Return only the license status code."""
    return get_license_info().status


# Last known info for other modules (None = not checked yet).
license_info: Optional[LicenseInfo] = None


def current_license_info() -> Optional[LicenseInfo]:
    """Cached license_info, refreshing once if missing."""
    global license_info
    if license_info is not None:
        return license_info
    try:
        license_info = get_license_info()
    except Exception:
        return None
    return license_info


def license_gate_response(layer: str, *, write: bool = True):
    """
    Return (jsonify_dict, http_status) when the request must be rejected, else None.

    layer: 'l4' or 'l7'
    write: True for config mutations (423 when locked); False for reads (403 only)
    """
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
