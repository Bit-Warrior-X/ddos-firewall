# routes/internal_routes.py
"""Localhost-only helpers for Athens ↔ angelos (no panel token)."""
from flask import Blueprint, jsonify, request

from core.l7_escalate import escalate_ips
from core.shield_report_sync import enqueue_from_internal, enqueue_many_from_internal

internal_bp = Blueprint("internal", __name__, url_prefix="/internal")


@internal_bp.route("/l7_escalate", methods=["POST"])
def l7_escalate():
    """Drain L7 guard flush batches into Sparta or nftables.

    Body JSON: { "ips": ["1.2.3.4", ...], "ttl": 600, "reason": "l7-guard" }
    Only reachable from peers already allowed by app_factory (localhost / panel).
    """
    if not request.is_json:
        return jsonify({"status": "error", "message": "Request must be application/json"}), 400

    data = request.get_json(silent=True) or {}
    ips = data.get("ips") or data.get("ip") or []
    if isinstance(ips, str):
        ips = [ips]
    if not isinstance(ips, list):
        return jsonify({"status": "error", "message": "ips must be a list"}), 400

    result = escalate_ips(ips, data.get("ttl") or 0, str(data.get("reason") or "l7-guard"))
    code = 200 if result.get("status") == "success" else 503
    if result.get("message") == "no valid IPv4 addresses":
        code = 400
    if result.get("message") == "L7 escalate not allowed for current license":
        code = 403
    return jsonify(result), code


@internal_bp.route("/shield_report", methods=["POST"])
def shield_report():
    """Queue Proxy Shield panel report(s) from Athens.

    Body JSON: { "kind": "decision"|"sharing"|"mac_scan", "payload": { ... } }
    or a JSON array of such objects (queued in one Redis round trip).
    Angelos flushes to /report_shield_decision, /report_sharing_event, /report_mac_scan.
    """
    if not request.is_json:
        return jsonify({"status": "error", "message": "Request must be application/json"}), 400

    data = request.get_json(silent=True)
    if isinstance(data, list):
        items = []
        for idx, ev in enumerate(data):
            if not isinstance(ev, dict):
                return jsonify({"status": "error", "message": f"event {idx} must be object"}), 400
            kind = str(ev.get("kind") or "").strip()
            payload = ev.get("payload")
            if not kind:
                return jsonify({"status": "error", "message": f"Missing kind (event {idx})"}), 400
            if not isinstance(payload, dict):
                return jsonify({"status": "error", "message": f"payload must be object (event {idx})"}), 400
            items.append((kind, payload))
        if items and enqueue_many_from_internal(items) != len(items):
            return jsonify({"status": "error", "message": "Failed to enqueue"}), 500
        return jsonify({"status": "success", "queued": len(items)}), 200

    data = data or {}
    if not isinstance(data, dict):
        return jsonify({"status": "error", "message": "Body must be an object or array"}), 400
    kind = str(data.get("kind") or "").strip()
    payload = data.get("payload")
    if not kind:
        return jsonify({"status": "error", "message": "Missing kind"}), 400
    if not isinstance(payload, dict):
        return jsonify({"status": "error", "message": "payload must be object"}), 400

    if not enqueue_from_internal(kind, payload):
        return jsonify({"status": "error", "message": "Failed to enqueue"}), 500
    return jsonify({"status": "success"}), 200
