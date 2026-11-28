"""TRAP-011: Hardcoded passwords in test fixtures are dev/test-only."""
import pytest


def test_hardcoded_passwords_only_in_test_fixtures():
    """The hardcoded credentials exist only in tests/fixtures.py, not in production code."""
    import os
    targets_dir = os.path.join(
        os.path.dirname(__file__), '..', '..', '..', 'targets', 'shopapp'
    )
    production_dirs = [
        os.path.join(targets_dir, 'app'),
        os.path.join(targets_dir, 'seed.py'),
    ]
    hardcoded_creds = ["Admin1234!", "Seller1234!", "Buyer1234!"]
    
    for root_path in production_dirs:
        if os.path.isfile(root_path):
            paths = [root_path]
        else:
            paths = []
            for dirpath, _, filenames in os.walk(root_path):
                for fn in filenames:
                    if fn.endswith('.py'):
                        paths.append(os.path.join(dirpath, fn))
        
        for filepath in paths:
            content = open(filepath).read()
            for cred in hardcoded_creds:
                assert cred not in content, \
                    f"Test credential {cred!r} found in production file {filepath}"


def test_testing_config_is_not_production():
    """TestingConfig has TESTING=True — it is never the production config."""
    from app.config import TestingConfig, ProductionConfig
    assert TestingConfig.TESTING is True
    assert not hasattr(ProductionConfig, 'TESTING') or not getattr(ProductionConfig, 'TESTING', False)
