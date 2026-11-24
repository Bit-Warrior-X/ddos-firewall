# routes/license_routes.py
"""Deploy dorian.v2 entitlements + classic bridge (DORIAN_V2_SPEC.md)."""
from __future__ import annotations

import base64
from pathlib import Path

from flask import Blueprint, jsonify, request

import config
from core import component_licenses as comp
from core import license_check as license_check_mod
from core.license_check import get_license_info
from core.license_monitor import apply_license_now
from core.license_token import TokenError, is_dorian_v2_token
from utils.auth import token_required

license_bp = Blueprint("license", __name__, url_prefix="/API/license")


def _decode_bridge(raw, encoding: str) -> str:
    text = str(raw).strip()
    enc = (encoding or "plain").strip().lower()
    if enc in ("base64", "b64"):
        text = base64.b64decode(text).decode("utf-8").strip()
    return text


def _edge_info_or_refresh():
    info = license_check_mod.current_license_info()
    if info is not None:
        return info
    try:
        return get_license_info(materialize=True)
    except Exception:
        return None


@license_bp.route("/status", methods=["GET", "POST"])
@token_required
def license_status():
    """Edge license + dorian.v2 component-file snapshot."""
    try:
        info = get_license_info(materialize=True)
        license_check_mod.license_info = info
    except Exception as exc:
        return jsonify({"status": "error", "message": str(exc)}), 500

    return jsonify({
        "status": "success",
        "format": "dorian.v2",
        "license_type": info.license_type,
        "license_state": info.state,
        "native_status": info.status,
        "days_left": info.days_left,
        "days_overdue": info.days_overdue,
        "allows_l4": info.allows_l4,
        "allows_l7": info.allows_l7,
        "config_locked": info.config_locked,
        "components": info.components,
        "classic_license_path": config.LICENSE_FILE,
        "bridge_license_path": str(comp.bridge_lic_path()),
        "edge_dlic_path": str(comp.edge_dlic_path()),
        "component_licenses_dir": str(comp.licenses_root()),
    }), 200


@license_bp.route("/deploy", methods=["POST"])
@token_required
def license_deploy():
    """Install dorian.v2 bundle (+ classic bridge) or legacy classic-only license.

    Preferred:
      {
        "format": "dorian.v2",
        "edge": "dorian.v2....",
        "components": {"node": "...", "sparta": "...", "athens": "..."},
        "bridge_license": "<classic license.lic body>",
        "bridge_license_encoding": "plain|base64"
      }

    Legacy migration:
      { "license": "<classic body>", "license_encoding": "plain|base64" }
    """
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"status": "error", "message": "Body must be JSON object"}), 400

    fmt = str(data.get("format") or "").strip().lower()
    try:
        if fmt in ("dorian.v2", "v2", "dorian_v2"):
            edge_tok = data.get("edge") or data.get("edge_token")
            components = data.get("components") or {}
            if not isinstance(components, dict):
                return jsonify({"status": "error", "message": "components must be object"}), 400
            bridge_raw = data.get("bridge_license") or data.get("bridge") or data.get("license")
            if not edge_tok or not is_dorian_v2_token(str(edge_tok)):
                return jsonify({"status": "error", "message": "Missing dorian.v2 edge token"}), 400
            if bridge_raw is None or str(bridge_raw).strip() == "":
                return jsonify({"status": "error", "message": "Missing bridge_license"}), 400
            bridge = _decode_bridge(
                bridge_raw,
                str(data.get("bridge_license_encoding") or data.get("license_encoding") or "plain"),
            )
            mid = comp.local_machine_id()
            edge, _statuses = comp.install_signed_bundle(
                edge_token=str(edge_tok).strip(),
                components={k: str(v).strip() for k, v in components.items() if v},
                bridge_license=bridge,
                machine_id=mid,
            )
            _ = edge
        else:
            # Legacy classic-only deploy (bridge only; no plaintext component invent).
            raw = data.get("license") or data.get("license_lic") or data.get("data")
            if raw is None or str(raw).strip() == "":
                return jsonify({
                    "status": "error",
                    "message": "Missing 'license' or format=dorian.v2 bundle",
                }), 400
            bridge = _decode_bridge(raw, str(data.get("license_encoding") or "plain"))
            comp.ensure_license_dirs()
            comp.write_bridge_license(bridge)
            comp.remove_legacy_plaintext_components()
    except TokenError as exc:
        return jsonify({"status": "error", "message": str(exc)}), 400
    except Exception as exc:
        return jsonify({"status": "error", "message": f"Deploy failed: {exc}"}), 400

    try:
        info = get_license_info(materialize=True)
    except Exception as exc:
        return jsonify({
            "status": "error",
            "message": f"License written but validation failed: {exc}",
        }), 400

    if info.is_hard_fail or info.status not in (0, -2):
        return jsonify({
            "status": "error",
            "message": "License failed validation",
            "license_state": info.state,
            "native_status": info.status,
        }), 400

    try:
        apply_license_now(info, force=True)
    except Exception as exc:
        print(f"[LICENSE] apply_license_now after deploy failed: {exc}", flush=True)

    license_check_mod.license_info = info
    return jsonify({
        "status": "success",
        "message": "License deployed and services applied",
        "format": fmt or "classic-bridge",
        "license_type": info.license_type,
        "license_state": info.state,
        "days_left": info.days_left,
        "days_overdue": info.days_overdue,
        "allows_l4": info.allows_l4,
        "allows_l7": info.allows_l7,
        "config_locked": info.config_locked,
        "components": info.components,
    }), 200


@license_bp.route("/sites", methods=["GET"])
@token_required
def list_site_licenses():
    ids = comp.list_site_license_ids()
    sites = []
    mid = comp.local_machine_id()
    for site_id in ids:
        st = comp.evaluate_site_license(site_id, machine_id=mid)
        sites.append({
            "site_id": site_id,
            "state": st.state,
            "path": st.path,
            "detail": st.detail,
            "typ": st.typ,
            "kid": st.kid,
            "exp": st.exp,
            "entitled": st.state in ("active", "past_due"),
        })
    return jsonify({
        "status": "success",
        "enforcement": comp.site_license_enforcement_active(),
        "sites": sites,
    }), 200


@license_bp.route("/sites", methods=["POST"])
@token_required
def upsert_site_license():
    """Install sites/<id>.dlic from a signed dorian.v2 token (unsigned JSON rejected)."""
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"status": "error", "message": "Body must be JSON object"}), 400

    site_id = data.get("site_id", data.get("siteId"))
    try:
        site_id = int(site_id)
    except (TypeError, ValueError):
        return jsonify({"status": "error", "message": "Invalid 'site_id'"}), 400
    if site_id <= 0:
        return jsonify({"status": "error", "message": "Invalid 'site_id'"}), 400

    payload = data.get("license") or data.get("payload") or data.get("entitlement")
    fmt = str(data.get("format") or "").strip().lower()
    if isinstance(payload, dict) or (payload is not None and not is_dorian_v2_token(str(payload))):
        return jsonify({
            "status": "error",
            "message": "Unsigned site license rejected; send format=dorian.v2 token string",
        }), 400
    if payload is None or str(payload).strip() == "":
        return jsonify({"status": "error", "message": "Missing dorian.v2 license token"}), 400
    if fmt and fmt not in ("dorian.v2", "v2", "dorian_v2"):
        return jsonify({"status": "error", "message": "format must be dorian.v2"}), 400

    edge = _edge_info_or_refresh()
    if edge is None:
        return jsonify({"status": "error", "message": "Edge license unavailable"}), 403
    if not edge.allows_l7:
        return jsonify({
            "status": "error",
            "message": "L7 not allowed for current license",
            "license_type": edge.license_type,
            "license_state": edge.state,
        }), 403
    if edge.config_locked:
        return jsonify({
            "status": "error",
            "message": "License config locked",
            "license_state": edge.state,
        }), 423

    mid = comp.local_machine_id()
    try:
        st = comp.install_site_token(site_id, str(payload).strip(), machine_id=mid)
    except TokenError as exc:
        return jsonify({"status": "error", "message": str(exc)}), 400
    except Exception as exc:
        return jsonify({"status": "error", "message": str(exc)}), 500

    try:
        comp.project_site_entitlements_to_redis(machine_id=mid)
    except Exception:
        pass

    return jsonify({
        "status": "success",
        "site_id": site_id,
        "license_state": st.state,
        "path": st.path,
        "typ": st.typ,
        "kid": st.kid,
        "exp": st.exp,
        "enforcement": comp.site_license_enforcement_active(),
    }), 200


@license_bp.route("/sites/<int:site_id>", methods=["DELETE", "POST"])
@token_required
def delete_site_license(site_id: int):
    """Remove sites/<site_id>.dlic only (use l7_delete_site to drop Redis/Athens config)."""
    data = request.get_json(silent=True) or {}
    if request.method == "POST":
        action = str((data or {}).get("action") or "delete").strip().lower()
        if action not in ("delete", "remove", "revoke"):
            return jsonify({"status": "error", "message": "Use action=delete"}), 400

    if not comp.remove_site_license(site_id):
        return jsonify({"status": "error", "message": "Failed to remove site license"}), 500

    domain = ""
    try:
        from core.redis_client import RedisClient

        rcli = RedisClient.get_client()
        raw = rcli.get(f"site:{site_id}:domain")
        if raw:
            domain = raw.decode() if isinstance(raw, bytes) else str(raw)
        rcli.delete(f"ent:{site_id}")
        comp.project_site_entitlements_to_redis()
    except Exception as exc:
        print(f"[LICENSE] site {site_id} entitlement cleanup failed: {exc}", flush=True)

    return jsonify({
        "status": "success",
        "site_id": site_id,
        "message": "Site license removed (L7 Redis config kept; use l7_delete_site to remove traffic config)",
        "domain": domain,
        "enforcement": comp.site_license_enforcement_active(),
    }), 200
