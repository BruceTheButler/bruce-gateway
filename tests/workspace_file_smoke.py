"""Exercise the sandbox helper with the same argv and stdin contract as Docker exec."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

helper = Path(__file__).resolve().parents[1] / "src" / "workspace_file.py"
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory) / "workspace"
    root.mkdir()

    def call(operation, path, size, body=b""):
        result = subprocess.run(
            [sys.executable, helper, operation, root, path, str(size)],
            input=body,
            capture_output=True,
        )
        assert not result.stderr
        return result.returncode, result.stdout

    data = bytes(range(256)) * 11719
    assert call("write", "photo", len(data), data) == (0, b"")
    assert call("read", "photo", len(data)) == (0, data)
    assert call("read", "photo", len(data) - 1) == (24, b"")
    assert call("write", "photo", 4, b"bad") == (25, b"")
    assert (root / "photo").read_bytes() == data

    outside = Path(directory) / "outside"
    outside.write_bytes(b"outside")
    (root / "link").symlink_to(outside)
    (root / "directory-link").symlink_to(outside.parent, target_is_directory=True)
    assert call("read", "link", 100) == (23, b"")
    assert call("read", "directory-link/outside", 100) == (23, b"")
    assert call("write", "directory-link/outside", 1, b"x") == (23, b"")
    assert call("write", "link", 1, b"x") == (0, b"")
    assert outside.read_bytes() == b"outside"
    assert not (root / "link").is_symlink()
    os.mkfifo(root / "fifo")
    assert call("read", "fifo", 100) == (23, b"")
    assert call("write", "missing/file", 0) == (20, b"")
    assert not list(root.glob(".workspace-write-*"))
