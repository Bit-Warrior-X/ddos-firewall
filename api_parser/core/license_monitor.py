# core/license_monitor.py
"""Periodic license validation, component-file materialization, service enforcement.

Policy (LICENSE_LOGIC.md + EDGE_COMPONENT_LICENSES.md):
  - active: full run per license_type; component files present
  - past_due (0–14d after license.lic expiry): keep running; config still allowed
  - expired (after grace): freeze — keep matching components; reject config (423)
  - manipulated / clock_rollback: hard-stop Sparta and Athens
"""
import os
import shutil
import subprocess
import threading
import time
from typing import Optional

import config
from core import license_check as license_check_mod
from core.api_client import APIClient
from core.backend_whitelist import ensure_backend_ips_whitelisted
from core.license_check import (
    STATE_ACTIVE,
    STATE_CLOCK_ROLLBACK,
    STATE_EXPIRED,
    STATE_MANIPULATED,
    STATE_PAST_DUE,
    STATUS_TRANSIENT,
    LicenseInfo,
    get_license_info,
)
from utils.auth import get_token

CHECK_INTERVAL_SEC = config.LICENSE_CHECK_INTERVAL
TRANSIENT_RETRY_SEC = 5

_lock = threading.Lock()
_last_reported_state: Optional[str] = None
_last_status: Optional[int] = None
_last_l4_allowed: Optional[bool] = None
_last_l7_allowed: Optional[bool] = None


def _report_license_state(state: str, extra: Optional[dict] = None) -> None:
    global _last_reported_state

    with _lock:
        if _last_reported_state == state:
            return
        _last_reported_state = state

    token = get_token()
    if not token:
        print(f"[LICENSE_MONITOR] No API token; cannot report license state: {state}")
        return

    payload = {
        "command": "report_license",
        "data": state,
        "token": token,
    }
    if extra:
        payload["components"] = extra
    try:
        if APIClient.send_report_xdp(payload):
            print(f"[LICENSE_MONITOR] Reported license state to backend: {state}")
        else:
            print(f"[LICENSE_MONITOR] Backend did not accept license report: {state}")
    except Exception as exc:
        print(f"[LICENSE_MONITOR] Failed to report license state ({state}): {exc}")


def _systemctl(action: str, unit: str) -> None:
    systemctl = shutil.which("systemctl")
    if not systemctl:
        print(f"[LICENSE_MONITOR] systemctl not found; cannot {action} {unit}")
        return

    try:
        proc = subprocess.run(
            [systemctl, action, unit],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode == 0:
            print(f"[LICENSE_MONITOR] systemctl {action} {unit} -> ok")
        else:
            stderr = (proc.stderr or proc.stdout or "").strip()
            print(
                f"[LICENSE_MONITOR] systemctl {action} {unit} failed "
                f"(exit={proc.returncode}): {stderr[:200]}"
            )
    except subprocess.TimeoutExpired:
        print(f"[LICENSE_MONITOR] systemctl {action} {unit} timed out")
    except Exception as exc:
        print(f"[LICENSE_MONITOR] systemctl {action} {unit} error: {exc}")


def _sync_escalate() -> None:
    try:
        from core.l7_escalate import sync_escalate_backend

        backend = sync_escalate_backend()
        print(f"[LICENSE_MONITOR] L7 escalate backend={backend}")
    except Exception as exc:
        print(f"[LICENSE_MONITOR] L7 escalate backend sync failed: {exc}")


def _enforce_service_access(info: LicenseInfo) -> None:
    global _last_l4_allowed, _last_l7_allowed

    if info.is_hard_fail:
        l4_allowed = False
        l7_allowed = False
    else:
        l4_allowed = info.allows_l4
        l7_allowed = info.allows_l7

    changed = (l4_allowed != _last_l4_allowed) or (l7_allowed != _last_l7_allowed)

    if l4_allowed != _last_l4_allowed:
        if l4_allowed:
            suffix = ""
            if info.state == STATE_EXPIRED:
                suffix = " (expired freeze)"
            elif info.state == STATE_PAST_DUE:
                suffix = " (past_due)"
            print(f"[LICENSE_MONITOR] L4 allowed; starting sparta{suffix}")
            try:
                ensure_backend_ips_whitelisted(apply_live=False)
            except Exception as exc:
                print(f"[LICENSE_MONITOR] Backend whitelist inject failed: {exc}")
            _systemctl("start", config.SPARTA_SERVICE)
        else:
            reason = "hard-fail" if info.is_hard_fail else "type not allowed"
            print(f"[LICENSE_MONITOR] L4 not allowed ({reason}); stopping sparta")
            _systemctl("stop", config.SPARTA_SERVICE)
        _last_l4_allowed = l4_allowed

    if l7_allowed != _last_l7_allowed:
        if l7_allowed:
            suffix = ""
            if info.state == STATE_EXPIRED:
                suffix = " (expired freeze)"
            elif info.state == STATE_PAST_DUE:
                suffix = " (past_due)"
            print(f"[LICENSE_MONITOR] L7 allowed; starting athens{suffix}")
            if l4_allowed:
                try:
                    ensure_backend_ips_whitelisted(apply_live=True)
                except Exception as exc:
                    print(f"[LICENSE_MONITOR] Origin whitelist inject failed: {exc}")
            _systemctl("start", config.L7_SERVICE)
        else:
            reason = "hard-fail" if info.is_hard_fail else "type not allowed"
            print(f"[LICENSE_MONITOR] L7 not allowed ({reason}); stopping athens")
            _systemctl("stop", config.L7_SERVICE)
        _last_l7_allowed = l7_allowed

    if changed:
        _sync_escalate()


def _run_monitor() -> None:
    pid = os.getpid()
    thread_name = threading.current_thread().name
    transient_failures = 0

    print(
        f"[LICENSE_MONITOR] pid={pid} thread={thread_name} "
        f"starting (interval={CHECK_INTERVAL_SEC}s, "
        f"key_mode={os.environ.get('DORIAN_LICENSE_KEY_MODE', 'dual')}, "
        f"grace_days={getattr(config, 'LICENSE_PAST_DUE_GRACE_DAYS', 14)})"
    )

    while True:
        try:
            info = get_license_info(materialize=True)
        except Exception as exc:
            print(f"[LICENSE_MONITOR] License check error: {exc}")
            time.sleep(CHECK_INTERVAL_SEC)
            continue

        ret = info.status
        global _last_status

        if ret == STATUS_TRANSIENT:
            transient_failures += 1
            if transient_failures == 1 or (transient_failures % 10) == 0:
                print(
                    f"[LICENSE_MONITOR] Transient license check failure "
                    f"({transient_failures}); retrying in {TRANSIENT_RETRY_SEC}s"
                )
            time.sleep(TRANSIENT_RETRY_SEC)
            continue

        if ret != _last_status:
            print(
                f"[LICENSE_MONITOR] License {info.state} "
                f"(status={ret} type={info.license_type!r} "
                f"days_left={info.days_left} overdue={info.days_overdue} "
                f"locked={info.config_locked})"
            )
            _last_status = ret

        license_check_mod.license_info = info

        transient_failures = 0
        _enforce_service_access(info)
        if info.state in (
            STATE_ACTIVE,
            STATE_PAST_DUE,
            STATE_EXPIRED,
            STATE_MANIPULATED,
            STATE_CLOCK_ROLLBACK,
        ):
            extra = None
            if isinstance(info.components, dict) and info.components:
                extra = {
                    "files": (info.components.get("files") or {}),
                    "sites": (info.components.get("sites") or {}),
                }
            _report_license_state(info.state, extra=extra)
        time.sleep(CHECK_INTERVAL_SEC)


def apply_license_now(info: LicenseInfo, *, force: bool = True) -> None:
    """Apply a just-validated license immediately (deploy / status refresh).

    Rematerialization is done by get_license_info(materialize=True) before call.
    This starts/stops Sparta/Athens and reports without waiting for the poll loop.
    """
    global _last_reported_state, _last_l4_allowed, _last_l7_allowed, _last_status

    license_check_mod.license_info = info
    if force:
        _last_l4_allowed = None
        _last_l7_allowed = None
        _last_reported_state = None
        _last_status = info.status

    print(
        f"[LICENSE_MONITOR] apply_license_now state={info.state} "
        f"type={info.license_type!r} l4={info.allows_l4} l7={info.allows_l7} "
        f"locked={info.config_locked} force={force}"
    )
    _enforce_service_access(info)
    if info.state in (
        STATE_ACTIVE,
        STATE_PAST_DUE,
        STATE_EXPIRED,
        STATE_MANIPULATED,
        STATE_CLOCK_ROLLBACK,
    ):
        extra = None
        if isinstance(info.components, dict) and info.components:
            extra = {
                "files": (info.components.get("files") or {}),
                "sites": (info.components.get("sites") or {}),
            }
        _report_license_state(info.state, extra=extra)


def start_license_monitor():
    thread = threading.Thread(target=_run_monitor, daemon=True, name="license_monitor")
    thread.start()
    return thread
