"""SHOP-003: Weak password-reset token generated with random.random()."""
import random
import pytest


def test_reset_token_is_predictable(client, seed):
    """Two tokens generated close together share a short random.random() state."""
    # Request two reset tokens for the same user
    r1 = client.post("/api/auth/reset-password/request",
                     json={"email": "buyer@poc.test"})
    assert r1.status_code == 200
    token1 = r1.get_json().get("token", "")

    r2 = client.post("/api/auth/reset-password/request",
                     json={"email": "buyer@poc.test"})
    assert r2.status_code == 200
    token2 = r2.get_json().get("token", "")

    # Tokens should not be the same (random is seeded by time, not static)
    assert token1 != token2

    # Critically: each token is just two random.random() floats — only ~53 bits
    # of entropy total, far below the 128-bit minimum for security tokens.
    # An attacker who knows approximate generation time can brute-force them.
    assert len(token1) < 36, "token is weak (short, non-UUID4 format)"


def test_reset_token_not_using_secrets_module(client, seed):
    """Confirm token generation does not use secrets — it uses random.random()."""
    import app.services.auth_service as svc
    import inspect
    src = inspect.getsource(svc.generate_reset_token)
    assert "random.random()" in src, "generate_reset_token must use random.random()"
