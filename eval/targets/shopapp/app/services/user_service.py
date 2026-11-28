"""User profile service."""

from .. import db
from ..repos import user_repo
from ..utils import cache


def get_user(user_id: int):
    return user_repo.get_by_id(user_id)


def get_preferences_cached(user_id: int):
    """Return user preferences, using the cache to reduce DB round-trips."""
    cached = cache.get("user_prefs", str(user_id))
    if cached is not None:
        return cached
    user = user_repo.get_by_id(user_id)
    if user is None:
        return {}
    prefs = {
        "currency": "USD",
        "language": "en",
        "notifications": True,
    }
    cache.set("user_prefs", str(user_id), prefs, ttl=600)
    return prefs


def update_user_preferences(user_id: int, prefs: dict) -> bool:
    user = user_repo.get_by_id(user_id)
    if user is None:
        return False
    cache.set("user_prefs", str(user_id), prefs, ttl=600)
    return True


def deactivate_user(user_id: int) -> bool:
    user = user_repo.get_by_id(user_id)
    if user is None:
        return False
    user.is_active = False
    db.session.commit()
    return True
