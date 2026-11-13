# core/license_monitor.py
"""Periodic license validation and license_type-based service enforcement.

Policy (order-driven licensing, near-term):
  - active / past_due: run Sparta/Athens per license_type; accept config
  - expired: freeze — keep matching components running with last config;
    Angelos rejects config pushes (423); Sparta locks unix mutations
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


def _report_license_state(state: str) -> None:
    """Tell the panel the edge license truth (active/past_due/expired/...)."""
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
    """Start/stop Sparta and Athens from license_type and hard-fail vs freeze."""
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
            print(
                "[LICENSE_MONITOR] L4 allowed; whitelisting backends then starting sparta"
                + (" (expired freeze)" if info.state == STATE_EXPIRED else "")
            )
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
            print(
                "[LICENSE_MONITOR] L7 allowed; starting athens"
                + (" (expired freeze)" if info.state == STATE_EXPIRED else "")
            )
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
        f"key_mode={os.environ.get('DORIAN_LICENSE_KEY_MODE', 'dual')})"
    )

    while True:
        try:
            info = get_license_info()
        except Exception as exc:
            print(f"[LICENSE_MONITOR] License check error: {exc}")
            time.sleep(CHECK_INTERVAL_SEC)
            continue

        ret = info.status
        global _last_status

        if ret == STATUS_TRANSIENT:
            # Keep the last definitive license_info so API gates / escalate
            # do not flap to "not allowed" on FD pressure.
            transient_failures += 1
            if transient_failures == 1 or (transient_failures % 10) == 0:
                print(
                    f"[LICENSE_MONITOR] Transient license check failure "
                    f"({transient_failures}); retrying in {TRANSIENT_RETRY_SEC}s"
                )
            time.sleep(TRANSIENT_RETRY_SEC)
            continue

        if ret != _last_status:
            if ret == 0:
                print(
                    f"[LICENSE_MONITOR] License {info.state} "
                    f"(type={info.license_type}, days_left={info.days_left})"
                )
            else:
                print(
                    f"[LICENSE_MONITOR] License check failed "
                    f"(ret={ret} state={info.state} type={info.license_type!r})"
                )
            _last_status = ret

        license_check_mod.license_info = info

        transient_failures = 0
        _enforce_service_access(info)
        # Report classified state on change (active/past_due/expired/...).
        if info.state in (
            STATE_ACTIVE,
            STATE_PAST_DUE,
            STATE_EXPIRED,
            STATE_MANIPULATED,
            STATE_CLOCK_ROLLBACK,
        ):
            _report_license_state(info.state)
        time.sleep(CHECK_INTERVAL_SEC)


def start_license_monitor():
    """Start the periodic license monitor in a daemon thread."""
    thread = threading.Thread(target=_run_monitor, daemon=True, name="license_monitor")
    thread.start()
    return thread
