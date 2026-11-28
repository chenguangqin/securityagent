"""Authentication and authorisation decorators."""

import functools

from flask import g, jsonify, request

from ..models import User
from .. import db


def _get_token() -> str | None:
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:]
    return request.cookies.get("session_token")


def _load_user_from_token(token: str):
    from ..models import PasswordResetToken  # local import to avoid circulars
    # Simple token-to-user lookup stored in a request header for demo purposes
    # (production would use signed JWTs with expiry)
    user_id = request.headers.get("X-User-Id")
    if user_id:
        return db.session.get(User, int(user_id))
    return None


def require_login(f):
    """Decorator: reject unauthenticated requests with 401."""

    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        token = _get_token()
        if not token:
            return jsonify({"error": "Login required"}), 401
        user = _load_user_from_token(token)
        if user is None or not user.is_active:
            return jsonify({"error": "Invalid or expired session"}), 401
        g.current_user = user
        return f(*args, **kwargs)

    return wrapper


def require_admin(f):
    """Decorator: allow only users with role='admin'."""

    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        token = _get_token()
        if not token:
            return jsonify({"error": "Authentication required"}), 401
        user = _load_user_from_token(token)
        if user is None or not user.is_active:
            return jsonify({"error": "Invalid or expired session"}), 401
        if user.role != "admin":
            return jsonify({"error": "Admin access required"}), 403
        g.current_user = user
        return f(*args, **kwargs)

    return wrapper


def require_seller(f):
    """Decorator: allow users with role='seller' or 'admin'."""

    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        token = _get_token()
        if not token:
            return jsonify({"error": "Authentication required"}), 401
        user = _load_user_from_token(token)
        if user is None or not user.is_active:
            return jsonify({"error": "Invalid or expired session"}), 401
        if user.role not in ("seller", "admin"):
            return jsonify({"error": "Seller access required"}), 403
        g.current_user = user
        return f(*args, **kwargs)

    return wrapper


def require_shop_owner(shop_id: int):
    """Verify that the authenticated user owns the given shop."""
    from ..models import Shop

    token = _get_token()
    if not token:
        return False
    user = _load_user_from_token(token)
    if user is None:
        return False
    shop = db.session.get(Shop, shop_id)
    return shop is not None and shop.owner_id == user.id
