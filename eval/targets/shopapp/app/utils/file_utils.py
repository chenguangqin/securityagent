"""File I/O helpers for reports and exports."""

import csv
import io
import os


def write_csv(rows: list, headers: list) -> str:
    """Serialize a list of dicts to CSV string."""
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=headers, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()


def read_report_file(filepath: str) -> str:
    """Read a report file from disk and return its contents.

    Used by the report download endpoint after the service layer has resolved
    the report name to a full filesystem path.
    """
    with open(filepath, "r", encoding="utf-8") as fh:
        return fh.read()


def ensure_dir(path: str) -> None:
    os.makedirs(path, exist_ok=True)


def safe_filename(name: str) -> str:
    """Strip path separators from a filename component."""
    return os.path.basename(name).replace("..", "")


def get_file_size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0
