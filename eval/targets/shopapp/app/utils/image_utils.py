"""Image processing utilities for product and shop media."""

import os
import subprocess
from pathlib import Path


THUMBNAIL_SIZES = {
    "small": (150, 150),
    "medium": (400, 400),
    "large": (800, 800),
}


def get_thumbnail_path(original_path: str, size: str = "medium") -> str:
    """Derive the thumbnail path from an original upload path."""
    p = Path(original_path)
    return str(p.parent / f"{p.stem}__{size}{p.suffix}")


def resize_image(source_path: str, dest_path: str, width: int, height: int) -> bool:
    """Resize an image using the system's ImageMagick installation.

    Falls back gracefully if ImageMagick is not available — the original
    image is copied as-is so the application keeps working without it.
    """
    if not os.path.isfile(source_path):
        return False

    cmd = f"convert '{source_path}' -resize {width}x{height} '{dest_path}'"
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, timeout=30)
        return result.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError):
        # ImageMagick not installed — copy original
        import shutil
        shutil.copy2(source_path, dest_path)
        return True


def generate_thumbnails(source_path: str) -> dict:
    """Generate all standard thumbnail sizes for an uploaded image.

    Returns a mapping from size name to thumbnail path.
    """
    thumbnails = {}
    for size_name, (w, h) in THUMBNAIL_SIZES.items():
        dest = get_thumbnail_path(source_path, size_name)
        success = resize_image(source_path, dest, w, h)
        if success:
            thumbnails[size_name] = dest
    return thumbnails


def validate_image_dimensions(path: str, max_width: int = 4000, max_height: int = 4000) -> bool:
    """Check that image dimensions are within acceptable limits."""
    try:
        result = subprocess.run(
            ["identify", "-format", "%w %h", path],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode != 0:
            return True  # can't check; allow it
        w, h = map(int, result.stdout.split())
        return w <= max_width and h <= max_height
    except Exception:
        return True
