import pytest


@pytest.fixture
def tmp_target(tmp_path):
    """Create a small target directory containing two .py files and return its path."""
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text(
        'password = "hunter2"\n'
        "\n"
        "def run():\n"
        "    return password\n"
    )
    (target / "util.py").write_text(
        "def add(a, b):\n"
        "    return a + b\n"
    )
    return target
