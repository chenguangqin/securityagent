"""Authentication endpoints."""

from flask import Blueprint, jsonify, request

from ..services import auth_service

bp = Blueprint("auth", __name__, url_prefix="/api/auth")


@bp.route("/register", methods=["POST"])
def register():
    data = request.get_json() or {}
    email = data.get("email", "").strip()
    password = data.get("password", "")
    full_name = data.get("full_name", "").strip()
    if not email or not password or not full_name:
        return jsonify({"error": "email, password and full_name are required"}), 400
    try:
        user = auth_service.register(email, password, full_name)
        return jsonify({"user": user.to_dict(), "token": f"tok-{user.id}"}), 201
    except ValueError as e:
        return jsonify({"error": str(e)}), 409


@bp.route("/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    email = data.get("email", "").strip()
    password = data.get("password", "")
    user = auth_service.login(email, password)
    if user is None:
        return jsonify({"error": "Invalid credentials"}), 401
    return jsonify({"user": user.to_dict(), "token": f"tok-{user.id}"}), 200


@bp.route("/reset-password/request", methods=["POST"])
def request_reset():
    data = request.get_json() or {}
    email = data.get("email", "").strip()
    from ..repos import user_repo
    user = user_repo.get_by_email(email)
    if user:
        token = auth_service.generate_reset_token(user.id)
        # In production this would email the token; here we return it for testability
        return jsonify({"message": "Reset link sent", "token": token}), 200
    return jsonify({"message": "If that email exists, a reset link was sent"}), 200


@bp.route("/reset-password/confirm", methods=["POST"])
def confirm_reset():
    data = request.get_json() or {}
    token = data.get("token", "")
    new_password = data.get("new_password", "")
    if not token or not new_password:
        return jsonify({"error": "token and new_password required"}), 400
    success = auth_service.consume_reset_token(token, new_password)
    if not success:
        return jsonify({"error": "Invalid or expired token"}), 400
    return jsonify({"message": "Password updated"}), 200
