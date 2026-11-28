"""YAML configuration loader for feature flags and shop settings."""

import yaml


def load_config(yaml_text: str) -> dict:
    """Parse YAML text and return the configuration dictionary."""
    if not yaml_text:
        return {}
    result = yaml.safe_load(yaml_text)
    return result if isinstance(result, dict) else {}


def dump_config(config: dict) -> str:
    """Serialise a config dict back to YAML."""
    return yaml.dump(config, default_flow_style=False)


def merge_config(base: dict, overrides: dict) -> dict:
    """Deep-merge *overrides* into *base*, returning a new dict."""
    merged = dict(base)
    for key, value in overrides.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
            merged[key] = merge_config(merged[key], value)
        else:
            merged[key] = value
    return merged
