"""Token generation utilities."""

import hashlib
import hmac
import secrets
import time


def generate_invite_token(length: int = 32) -> str:
    """Generate a token for shop invitations."""
    return secrets.token_urlsafe(length)


def generate_api_key() -> str:
    """Generate a random API key for merchant integrations."""
    return "sk_" + secrets.token_hex(24)


def sign_payload(payload: bytes, secret: str) -> str:
    """Return an HMAC-SHA256 hex digest for *payload* using *secret*."""
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def verify_signature(payload: bytes, secret: str, signature: str) -> bool:
    expected = sign_payload(payload, secret)
    return hmac.compare_digest(expected, signature)


def time_limited_token(data: str, secret: str, ttl: int = 3600) -> str:
    """Generate a time-limited signed token (e.g. for email verification links)."""
    ts = str(int(time.time()))
    payload = f"{data}:{ts}"
    sig = sign_payload(payload.encode(), secret)
    return f"{payload}:{sig}"


def verify_time_limited_token(token: str, secret: str, ttl: int = 3600) -> str | None:
    """Verify a time-limited token; return the embedded data or None."""
    try:
        parts = token.rsplit(":", 2)
        if len(parts) != 3:
            return None
        data, ts, sig = parts
        payload = f"{data}:{ts}"
        if not verify_signature(payload.encode(), secret, sig):
            return None
        if int(time.time()) - int(ts) > ttl:
            return None
        return data
    except Exception:
        return None
