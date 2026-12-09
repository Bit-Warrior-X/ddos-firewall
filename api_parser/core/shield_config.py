# core/shield_config.py
"""Proxy Shield settings defaults and normalization (panel camelCase)."""
from __future__ import annotations

import re
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

# Matches plan/PROXY_SHIELD_EDGE_IMPLEMENTATION §4
# Shield is an opt-in add-on: "enabled" turns on the profile's application
# checks (Xtream: user blocks, sharing, MAC scans, stream and API limits). The
# general rules (access mode, direct IP, traps, filters, ASN / nettype, smart)
# apply to every site and are off until the site turns them on.
SHIELD_SETTINGS_DEFAULTS: Dict[str, Any] = {
    "enabled": False,
    "profile": "xtream",
    "tier": "full",
    "attackMode": "auto",
    "attackThresholdRpm": 3000,
    "attackMultiple": 5.0,
    "whitelistOnly": False,
    "maintenanceMode": False,
    "maintenanceMessage": "Service temporarily unavailable",
    "apiLimitPerIpMinute": 120,
    "concurrentStreamsPerIp": 3,
    "concurrentStreamsPerUser": 3,
    "autoBanHits": 30,
    "autoBanWindowMinutes": 5,
    "autoBanDurationMinutes": 60,
    "sharingEnabled": True,
    "sharingAlertIps": 3,
    "sharingAlertProviders": 2,
    "sharingCloseIps": 5,
    "sharingCloseProviders": 3,
    "sharingCloseHours": 24,
    "sharingMaxReopen": 2,
    "sharingWindowMinutes": 60,
    "macScanEnabled": True,
    "macScanLimit": 10,
    "macScanWindowSeconds": 60,
    "macScanBanMinutes": 120,
    "smartMode": "off",
    "blockVpn": False,
    "blockTor": False,
    "blockDatacenter": False,
    "asnAllow": [],
    "asnDeny": [],
    "denyDirectIp": False,
    "scanTrapEnabled": False,
    "scanTrapBanMinutes": 120,
}

_BOOL_KEYS = {
    "enabled",
    "whitelistOnly",
    "maintenanceMode",
    "sharingEnabled",
    "macScanEnabled",
    "blockVpn",
    "blockTor",
    "blockDatacenter",
    "denyDirectIp",
    "scanTrapEnabled",
}

_INT_KEYS = {
    "attackThresholdRpm",
    "apiLimitPerIpMinute",
    "concurrentStreamsPerIp",
    "concurrentStreamsPerUser",
    "autoBanHits",
    "autoBanWindowMinutes",
    "autoBanDurationMinutes",
    "sharingAlertIps",
    "sharingAlertProviders",
    "sharingCloseIps",
    "sharingCloseProviders",
    "sharingCloseHours",
    "sharingMaxReopen",
    "sharingWindowMinutes",
    "macScanLimit",
    "macScanWindowSeconds",
    "macScanBanMinutes",
    "scanTrapBanMinutes",
}

_FLOAT_KEYS = {"attackMultiple"}

_STR_KEYS = {
    "profile",
    "tier",
    "attackMode",
    "maintenanceMessage",
    "smartMode",
}

_LIST_STR_KEYS = {"asnAllow", "asnDeny"}

_ATTACK_MODES = {"off", "auto", "always"}
_SMART_MODES = {"off", "monitor", "on"}
_TIERS = {"full", "limited"}
_PROFILES = {"xtream"}

_FILTER_FIELDS = {
    "user_agent",
    "referrer",
    "path",
    "query",
    "method",
    "empty_ua",
}
_FILTER_OPS = {"regex", "equals", "contains", "empty"}


def _as_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return default


def _as_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_float(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _as_str_list(value: Any) -> List[str]:
    if not isinstance(value, list):
        return []
    out: List[str] = []
    for item in value:
        s = str(item or "").strip()
        if s:
            out.append(s)
    return out


def normalize_settings(raw: Optional[Dict]) -> Dict[str, Any]:
    """Merge panel settings with defaults; coerce types."""
    out = deepcopy(SHIELD_SETTINGS_DEFAULTS)
    if not isinstance(raw, dict):
        return out

    for key in _BOOL_KEYS:
        if key in raw:
            out[key] = _as_bool(raw[key], out[key])

    for key in _INT_KEYS:
        if key in raw:
            out[key] = _as_int(raw[key], out[key])

    for key in _FLOAT_KEYS:
        if key in raw:
            out[key] = _as_float(raw[key], out[key])

    for key in _STR_KEYS:
        if key in raw and raw[key] is not None:
            out[key] = str(raw[key])

    for key in _LIST_STR_KEYS:
        if key in raw:
            out[key] = _as_str_list(raw[key])

    profile = str(out.get("profile") or "xtream").strip().lower()
    out["profile"] = profile if profile in _PROFILES else "xtream"

    tier = str(out.get("tier") or "full").strip().lower()
    out["tier"] = tier if tier in _TIERS else "full"

    attack = str(out.get("attackMode") or "auto").strip().lower()
    out["attackMode"] = attack if attack in _ATTACK_MODES else "auto"

    smart = str(out.get("smartMode") or "off").strip().lower()
    out["smartMode"] = smart if smart in _SMART_MODES else "off"

    out["maintenanceMessage"] = str(out.get("maintenanceMessage") or "")[:2000]

    # Floor sensible minima
    out["attackThresholdRpm"] = max(1, out["attackThresholdRpm"])
    out["attackMultiple"] = max(1.0, out["attackMultiple"])
    out["apiLimitPerIpMinute"] = max(1, out["apiLimitPerIpMinute"])
    out["concurrentStreamsPerIp"] = max(0, out["concurrentStreamsPerIp"])
    out["concurrentStreamsPerUser"] = max(0, out["concurrentStreamsPerUser"])
    out["autoBanHits"] = max(1, out["autoBanHits"])
    out["autoBanWindowMinutes"] = max(1, out["autoBanWindowMinutes"])
    out["autoBanDurationMinutes"] = max(1, out["autoBanDurationMinutes"])
    out["sharingWindowMinutes"] = max(1, out["sharingWindowMinutes"])
    out["macScanLimit"] = max(1, out["macScanLimit"])
    out["macScanWindowSeconds"] = max(1, out["macScanWindowSeconds"])
    out["macScanBanMinutes"] = max(1, out["macScanBanMinutes"])
    out["scanTrapBanMinutes"] = max(1, out["scanTrapBanMinutes"])

    return out


def normalize_filters(raw: Any) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    if raw is None:
        return [], None
    if not isinstance(raw, list):
        return [], "'filters' must be an array"
    out: List[Dict[str, Any]] = []
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            return [], f"filters[{i}] must be an object"
        match_field = str(
            item.get("matchField") or item.get("match_field") or ""
        ).strip()
        match_op = str(item.get("matchOp") or item.get("match_op") or "").strip()
        if match_field and match_field not in _FILTER_FIELDS:
            return [], f"filters[{i}].matchField invalid"
        if match_op and match_op not in _FILTER_OPS:
            return [], f"filters[{i}].matchOp invalid"
        fid = item.get("id")
        try:
            fid_i = int(fid) if fid is not None else i + 1
        except (TypeError, ValueError):
            return [], f"filters[{i}].id must be integer"
        out.append(
            {
                "id": fid_i,
                "name": str(item.get("name") or "")[:200],
                "enabled": _as_bool(item.get("enabled", True), True),
                "dryRun": _as_bool(
                    item.get("dryRun", item.get("dry_run", False)), False
                ),
                "matchField": match_field or "user_agent",
                "matchOp": match_op or "contains",
                "matchValue": str(
                    item.get("matchValue") or item.get("match_value") or ""
                )[:4000],
                "description": str(item.get("description") or "")[:500],
            }
        )
    return out, None


def to_epoch(value: Any) -> Optional[int]:
    """Expiry as epoch seconds: number, numeric string or RFC 3339 time
    ("2026-12-08T10:00:00Z", offsets and fractions allowed). None when empty;
    an unreadable value is kept as-is so Athens fails closed on it."""
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip()
    try:
        return int(float(text))
    except ValueError:
        pass
    # Go sends up to 9 fraction digits; Python 3.10 reads at most 6. Drop them.
    text = re.sub(r"(T\d\d:\d\d:\d\d)\.\d+", r"\1", text)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00").replace("z", "+00:00"))
    except ValueError:
        return value  # type: ignore[return-value]
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp())


def normalize_user_blocks(raw: Any) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    if raw is None:
        return [], None
    if not isinstance(raw, list):
        return [], "'user_blocks' must be an array"
    out: List[Dict[str, Any]] = []
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            return [], f"user_blocks[{i}] must be an object"
        username = str(
            item.get("username") or item.get("user") or ""
        ).strip()
        if not username:
            continue
        out.append(
            {
                "username": username[:200],
                "permanent": _as_bool(item.get("permanent", True), True),
                "reason": str(item.get("reason") or "")[:500],
                "expiresAt": to_epoch(item.get("expiresAt") or item.get("expires_at")),
            }
        )
    return out, None


def normalize_closed_users(raw: Any) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    if raw is None:
        return [], None
    if not isinstance(raw, list):
        return [], "'closed_users' must be an array"
    out: List[Dict[str, Any]] = []
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            return [], f"closed_users[{i}] must be an object"
        username = str(item.get("username") or item.get("user") or "").strip()
        if not username:
            continue
        status = str(item.get("status") or "closed").strip().lower()
        if status not in ("closed", "permanent", "open"):
            status = "closed"
        out.append(
            {
                "username": username[:200],
                "status": status,
                "opensAt": to_epoch(item.get("opensAt") or item.get("opens_at")),
            }
        )
    return out, None


def build_shield_payload(
    settings_in: Any,
    filters_in: Any,
    user_blocks_in: Any,
    closed_users_in: Any,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Build normalized shield Redis document or return (None, error)."""
    if settings_in is not None and not isinstance(settings_in, dict):
        return None, "'settings' must be an object"
    filters, err = normalize_filters(filters_in)
    if err:
        return None, err
    user_blocks, err = normalize_user_blocks(user_blocks_in)
    if err:
        return None, err
    closed_users, err = normalize_closed_users(closed_users_in)
    if err:
        return None, err
    return {
        "settings": normalize_settings(settings_in if isinstance(settings_in, dict) else {}),
        "filters": filters,
        "user_blocks": user_blocks,
        "closed_users": closed_users,
    }, None
