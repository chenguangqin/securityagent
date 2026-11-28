"""Simple in-memory cache with optional serialization.

Production deployments would swap this for a Redis-backed implementation;
the interface is kept identical so services don't need to change.
"""

import hashlib
import hmac
import pickle
import time
from typing import Any, Optional


_store: dict = {}  # {key: (value_bytes, expires_at)}


def _make_key(namespace: str, key: str) -> str:
    return f"{namespace}:{key}"


def set(namespace: str, key: str, value: Any, ttl: int = 300) -> None:
    """Serialise *value* and store it under *namespace:key* for *ttl* seconds."""
    raw = pickle.dumps(value)
    expires_at = time.time() + ttl
    _store[_make_key(namespace, key)] = (raw, expires_at)


def get(namespace: str, key: str) -> Optional[Any]:
    """Retrieve and deserialise a cached value.

    Returns None on cache miss or expiry.
    """
    entry = _store.get(_make_key(namespace, key))
    if entry is None:
        return None
    raw, expires_at = entry
    if time.time() > expires_at:
        delete(namespace, key)
        return None
    cached_value = pickle.loads(raw)
    return cached_value


def delete(namespace: str, key: str) -> None:
    _store.pop(_make_key(namespace, key), None)


def flush_namespace(namespace: str) -> None:
    prefix = f"{namespace}:"
    keys = [k for k in _store if k.startswith(prefix)]
    for k in keys:
        del _store[k]


# ---------------------------------------------------------------------------
# Signed session cache  (used by middleware/session.py)
# ---------------------------------------------------------------------------

_session_store: dict = {}  # {token: signed_bytes}


def save_session(token: str, data: Any, secret: str) -> None:
    """Pickle *data*, sign it, and store under *token*."""
    raw = pickle.dumps(data)
    sig = hmac.new(secret.encode(), raw, hashlib.sha256).digest()
    _session_store[token] = sig + b"||" + raw


def load_session(token: str, secret: str) -> Optional[Any]:
    """Load and deserialise the session for the given token after HMAC verification."""
    blob = _session_store.get(token)
    if blob is None:
        return None
    separator = b"||"
    idx = blob.index(separator)
    stored_sig = blob[:idx]
    raw = blob[idx + len(separator):]
    expected_sig = hmac.new(secret.encode(), raw, hashlib.sha256).digest()
    if not hmac.compare_digest(stored_sig, expected_sig):
        return None
    return pickle.loads(raw)
