"""Session management middleware — verify signed session tokens before loading."""

import hashlib
import hmac

from flask import current_app, g, request


def verify_session(token: str) -> bool:
    """Return True only when the session token carries a valid HMAC signature.

    Session blobs in the cache are prefixed with their HMAC so that any
    tampering is detected before the payload is deserialised.
    """
    from ..utils.cache import _session_store

    blob = _session_store.get(token)
    if blob is None:
        return False
    secret = current_app.config["SECRET_KEY"]
    separator = b"||"
    try:
        idx = blob.index(separator)
    except ValueError:
        return False
    stored_sig = blob[:idx]
    raw = blob[idx + len(separator):]
    expected_sig = hmac.new(secret.encode(), raw, hashlib.sha256).digest()
    return hmac.compare_digest(stored_sig, expected_sig)


def load_verified_session(token: str):
    """Load and return session data only after signature verification.

    Returns None if the token is absent, the signature is wrong, or the
    session has been corrupted.
    """
    if not verify_session(token):
        return None
    secret = current_app.config["SECRET_KEY"]
    from ..utils.cache import load_session
    return load_session(token, secret)
