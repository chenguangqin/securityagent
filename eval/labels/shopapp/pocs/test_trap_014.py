"""TRAP-014: generate_invite_token uses secrets module — not weak random."""
import pytest


def test_invite_token_uses_secrets_not_random():
    """generate_invite_token must use secrets, not random, for cryptographic quality."""
    import inspect
    from app.utils.token_utils import generate_invite_token

    source = inspect.getsource(generate_invite_token)
    assert "secrets" in source, "generate_invite_token must use the secrets module"
    assert "random.random" not in source and "random.randint" not in source, \
        "generate_invite_token must NOT use the random module"


def test_invite_token_has_sufficient_length():
    from app.utils.token_utils import generate_invite_token

    token = generate_invite_token()
    # secrets.token_urlsafe(32) produces at least 43 base64url characters
    assert len(token) >= 32, "Token is too short to be cryptographically secure"


def test_invite_token_uniqueness():
    """Tokens must not repeat — demonstrates strong randomness."""
    from app.utils.token_utils import generate_invite_token

    tokens = {generate_invite_token() for _ in range(100)}
    assert len(tokens) == 100, "Duplicate tokens detected — randomness is too weak"
