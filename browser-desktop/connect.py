#!/usr/bin/env python3
"""Open a VNC viewer over LAN SSH after Bruce starts the agent desktop."""

import argparse
from contextlib import closing
import re
import socket
import subprocess
import tempfile
import time
from pathlib import Path


def connect(host, agent):
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", agent):
        raise SystemExit("Invalid agent ID")
    container = f"bruce-browser-{agent}"
    ssh = ["ssh", "-T", "--", host]
    mapping = subprocess.check_output(
        [*ssh, "docker", "port", container, "5900/tcp"], text=True).strip()
    match = re.fullmatch(r"127\.0\.0\.1:([0-9]+)", mapping)
    if not match:
        raise SystemExit("Expected a single loopback VNC mapping")
    remote_port = int(match[1])
    with tempfile.TemporaryDirectory(prefix="bruce-vnc-") as directory:
        password = Path(directory) / "passwd"
        password.write_bytes(subprocess.check_output(
            [*ssh, "docker", "exec", container, "cat", "/profile/.vnc-passwd"]))
        password.chmod(0o600)
        with closing(socket.socket()) as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        tunnel = subprocess.Popen([
            "ssh", "-NT", "-o", "ExitOnForwardFailure=yes", "-L",
            f"127.0.0.1:{port}:127.0.0.1:{remote_port}", "--", host,
        ])
        try:
            for _ in range(40):
                if tunnel.poll() is not None:
                    raise SystemExit("SSH could not open the VNC tunnel")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                        break
                except OSError:
                    time.sleep(0.25)
            else:
                raise SystemExit("SSH VNC tunnel did not become ready")
            subprocess.run(["vncviewer", "-passwd", str(password), f"127.0.0.1::{port}"],
                           check=True)
        finally:
            if tunnel.poll() is None:
                tunnel.terminate()
                tunnel.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", help="LAN SSH host or SSH config alias")
    parser.add_argument("agent", help="Gateway agent ID")
    arguments = parser.parse_args()
    connect(arguments.host, arguments.agent)
