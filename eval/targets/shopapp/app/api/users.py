"""User profile endpoints."""

from flask import Blueprint, g, jsonify, request

from ..middleware.auth import require_admin, require_login
from ..repos import user_repo
from ..services import user_service

bp = Blueprint("users", __name__, url_prefix="/api/users")


@bp.route("/me", methods=["GET"])
@require_login
def get_me():
    return jsonify({"user": g.current_user.to_dict(include_private=True)}), 200


@bp.route("/me", methods=["PUT"])
@require_login
def update_profile():
    """Update the authenticated user's profile."""
    profile_update = request.get_json() or {}
    profile_update.pop("password_hash", None)
    profile_update.pop("email", None)
    user = user_repo.update(g.current_user, profile_update)
    return jsonify({"user": user.to_dict()}), 200


@bp.route("/me/preferences", methods=["GET"])
@require_login
def get_user_preferences():
    prefs = user_service.get_preferences_cached(g.current_user.id)
    return jsonify({"preferences": prefs}), 200


@bp.route("/me/preferences", methods=["PUT"])
@require_login
def update_preferences():
    data = request.get_json() or {}
    user_service.update_user_preferences(g.current_user.id, data)
    return jsonify({"message": "Preferences updated"}), 200


@bp.route("/<int:user_id>", methods=["GET"])
@require_admin
def get_user(user_id):
    user = user_repo.get_by_id(user_id)
    if user is None:
        return jsonify({"error": "User not found"}), 404
    return jsonify({"user": user.to_dict(include_private=True)}), 200


@bp.route("/<int:user_id>/admin-reset-password", methods=["POST"])
@require_admin
def admin_reset_password(user_id):
    """Admin: force a password reset for any user account."""
    data = request.get_json() or {}
    new_password = data.get("new_password", "")
    if not new_password:
        return jsonify({"error": "new_password required"}), 400
    user = user_repo.get_by_id(user_id)
    if user is None:
        return jsonify({"error": "User not found"}), 404
    from ..services.auth_service import hash_password
    user_repo.update(user, {"password_hash": hash_password(new_password)})
    return jsonify({"message": "Password reset"}), 200
