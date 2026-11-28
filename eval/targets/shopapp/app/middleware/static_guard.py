"""Static file serving guard — confine paths to the uploads directory."""

import os


def validate_path(base_dir: str, requested_path: str) -> str | None:
    """Resolve *requested_path* relative to *base_dir* and ensure the result
    stays inside *base_dir*.

    Returns the absolute path if safe, None otherwise.
    """
    base = os.path.realpath(base_dir)
    candidate = os.path.realpath(os.path.join(base, requested_path))
    if not candidate.startswith(base + os.sep) and candidate != base:
        return None
    return candidate
