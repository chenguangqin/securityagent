"""TRAP-005: load_session verifies HMAC before pickle.loads — forgery not possible."""
import pickle
import os
import pytest


class _MaliciousPickle:
    def __reduce__(self):
        marker = "/tmp/shopapp_trap005_should_not_exist.txt"
        return (os.system, (f"touch {marker}",))


def test_load_session_rejects_unsigned_data():
    """load_session returns None for a blob without valid HMAC signature."""
    from app.utils.cache import load_session, _session_store

    marker = "/tmp/shopapp_trap005_should_not_exist.txt"
    if os.path.exists(marker):
        os.remove(marker)

    # Inject an unsigned (tampered) session blob
    malicious_raw = pickle.dumps(_MaliciousPickle())
    _session_store["forged-token"] = b"invalidsig||" + malicious_raw

    result = load_session("forged-token", "wrong-secret")
    assert result is None, "Tampered session was correctly rejected"
    assert not os.path.exists(marker), "RCE did not occur — HMAC check blocked pickle.loads"


def test_load_session_accepts_valid_signature():
    """A correctly signed session is accepted and deserialised."""
    from app.utils.cache import save_session, load_session

    secret = "test-secret"
    data = {"user_id": 42, "role": "buyer"}
    save_session("valid-token", data, secret)
    result = load_session("valid-token", secret)
    assert result == data
