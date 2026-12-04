# routes/attack_routes.py
"""Attack list for panel reconciliation (L4 Sparta archives + L7 incidents)."""
from flask import Blueprint, jsonify, request

from core import l4_attack_archive, l7_attack_sync
from utils.auth import panel_auth_required

attacks_bp = Blueprint("attacks", __name__, url_prefix="/API")

DEFAULT_LIMIT = 200
MAX_LIMIT = 1000


@attacks_bp.route("/attacks", methods=["GET"])
@panel_auth_required
def attacks_list():
    """GET /API/attacks?since=<unix seconds>&limit=200

    Every L4 / L7 attack that started, ended or is still active at or after
    `since`, oldest first. Times are unix seconds (UTC); active attacks have
    no `ended_at`.
    """
    try:
        since = int(request.args.get("since") or 0)
        limit = int(request.args.get("limit") or DEFAULT_LIMIT)
    except ValueError:
        return jsonify({"status": "error", "message": "'since' and 'limit' must be integers"}), 400
    limit = max(1, min(MAX_LIMIT, limit))

    try:
        items = l4_attack_archive.list_attacks(since, limit)
        items += l7_attack_sync.list_for_reconcile(since, limit)
    except Exception as exc:
        return jsonify({"status": "error", "message": f"Failed to read attacks: {exc}"}), 500
    items.sort(key=lambda i: (i["started_at"], i["req_id"]))
    return jsonify({"items": items[:limit]}), 200
