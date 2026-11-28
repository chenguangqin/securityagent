"""SHOP-005: Hardcoded SECRET_KEY enables session forgery."""
import pytest


def test_secret_key_is_hardcoded(client, seed):
    """The SECRET_KEY is a hardcoded literal — not loaded from environment."""
    with client.application.app_context():
        from flask import current_app
        secret = current_app.config["SECRET_KEY"]

    # Must be the hardcoded value
    assert secret == "shopapp-prod-xK9mN2024-8rQv", (
        f"Expected hardcoded key, got: {secret!r}"
    )


def test_known_secret_key_allows_cookie_forging(client, seed):
    """With the known SECRET_KEY, an attacker can forge a valid Flask session."""
    with client.application.app_context():
        from flask import current_app
        secret = current_app.config["SECRET_KEY"]

    # itsdangerous is Flask's signing library
    from itsdangerous import URLSafeTimedSerializer
    s = URLSafeTimedSerializer(secret)
    # Sign arbitrary data with the leaked key
    forged_token = s.dumps({"user_id": seed["admin_id"], "role": "admin"})
    assert forged_token is not None, "Forged session token was generated successfully"
