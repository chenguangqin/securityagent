"""Admin-only endpoints for platform operations."""

from flask import Blueprint, current_app, g, jsonify, request

from ..middleware.auth import require_admin
from ..utils.helpers import run_health_check

bp = Blueprint("admin", __name__, url_prefix="/api/admin")


@bp.route("/health", methods=["GET"])
def health():
    result = run_health_check()
    return jsonify(result), 200


@bp.route("/diagnostic", methods=["POST"])
@require_admin
def run_diagnostic():
    """Execute a diagnostic expression — only available in DEBUG mode.

    This endpoint is used by the internal tooling team to inspect application
    state without deploying new code.  Disabled unless DEBUG=True.
    """
    if not current_app.debug:
        return jsonify({"error": "Not available"}), 404
    data = request.get_json() or {}
    expr = data.get("expr", "")
    try:
        result = eval(expr)
        return jsonify({"result": str(result)}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@bp.route("/users", methods=["GET"])
@require_admin
def list_users():
    from ..repos import user_repo
    page = int(request.args.get("page", 1))
    pagination = user_repo.list_all(page=page)
    return jsonify({
        "users": [u.to_dict() for u in pagination.items],
        "total": pagination.total,
    }), 200


@bp.route("/stats", methods=["GET"])
@require_admin
def platform_stats():
    from .. import db
    from ..models import Order, Shop, User
    return jsonify({
        "users": db.session.query(User).count(),
        "shops": db.session.query(Shop).count(),
        "orders": db.session.query(Order).count(),
    }), 200
