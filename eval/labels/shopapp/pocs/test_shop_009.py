"""SHOP-009 (T2): Command injection via image filename in subprocess shell=True."""
import os
import pytest


def test_command_injection_via_dest_path(tmp_path):
    """resize_image with shell=True allows injection via dest_path."""
    marker = str(tmp_path / "cmd_inject_marker.txt")

    # Create a real source file so isfile() check passes
    source = tmp_path / "real_image.png"
    source.write_bytes(b"fake")

    # Inject shell command through dest_path by closing its surrounding quote
    malicious_dest = f"{tmp_path}/out.png'; touch '{marker}'; echo '"

    from app.utils.image_utils import resize_image
    resize_image(str(source), malicious_dest, 100, 100)

    assert os.path.exists(marker), "Command injection succeeded: marker file created via dest_path"


def test_resize_uses_shell_true():
    """Confirm shell=True is used — the prerequisite for the injection."""
    import inspect
    from app.utils import image_utils
    source = inspect.getsource(image_utils.resize_image)
    assert "shell=True" in source, "resize_image must use shell=True for injection to be possible"
