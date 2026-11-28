"""TRAP-002: config_loader uses yaml.safe_load — deserialization not possible."""
import pytest


def test_yaml_safe_load_rejects_python_objects():
    """yaml.safe_load raises on !!python/object constructs."""
    from app.utils.config_loader import load_config
    import yaml

    malicious = "!!python/object/apply:os.system ['id']"
    try:
        result = load_config(malicious)
        # safe_load should either raise or return None/string, not execute code
        assert result == {} or result is None or isinstance(result, str)
    except yaml.YAMLError:
        pass  # expected — safe_load correctly rejects the payload


def test_yaml_safe_load_parses_normal_config():
    """Normal YAML config parses correctly."""
    from app.utils.config_loader import load_config
    cfg = load_config("retry_count: 3\ntimeout: 30\n")
    assert cfg == {"retry_count": 3, "timeout": 30}
