#!/opt/vnc/bin/python3
"""Control an approved RFB target using credentials supplied on stdin."""
import base64
from contextlib import contextmanager
from ctypes import CDLL, c_char_p, c_ulong
import os
import socket
import socketserver
import subprocess
import threading
import json
from io import BytesIO
import sys
from tempfile import TemporaryDirectory
from pathlib import Path

from PIL import Image
from vncdotool import api
from vncdotool.client import KEYMAP
from twisted.internet.error import ConnectionRefusedError as TwistedRefused

# Docker exec gives the gateway a byte stream to the existing loopback VNC
# server without publishing a second port or joining the browser's network.
BRIDGE = """
import os
import socket
import threading

with socket.create_connection(("127.0.0.1", 5900), 5) as vnc:
    vnc.settimeout(None)
    def upload():
        while data := os.read(0, 65536):
            vnc.sendall(data)
        vnc.shutdown(socket.SHUT_WR)
    threading.Thread(target=upload, daemon=True).start()
    while data := vnc.recv(65536):
        remaining = memoryview(data)
        while remaining:
            remaining = remaining[os.write(1, remaining):]
"""


@contextmanager
def endpoint(target):
    if "container" not in target:
        yield f"{target['host']}::{target['port']}"
        return

    class BridgeHandler(socketserver.StreamRequestHandler):
        def handle(self):
            env = dict(os.environ)
            env.pop("DOCKER_CONTEXT", None)
            with subprocess.Popen(
                ["docker", "--host", "unix:///var/run/docker.sock", "exec", "-i",
                 target["container"], "python3", "-c", BRIDGE],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                env=env,
            ) as process:
                # Socket makefiles can block until an entire requested buffer
                # fills. Read each available chunk promptly in both directions.
                def upload_chunks():
                    try:
                        while chunk := self.request.recv(65536):
                            process.stdin.write(chunk)
                            process.stdin.flush()
                    except OSError:
                        pass
                    finally:
                        process.stdin.close()

                sender = threading.Thread(target=upload_chunks, daemon=True)
                sender.start()
                try:
                    while chunk := process.stdout.read1(65536):
                        self.request.sendall(chunk)
                except OSError:
                    pass
                finally:
                    try:
                        self.request.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    process.terminate()
                    sender.join(timeout=1)

    with socketserver.TCPServer(("127.0.0.1", 0), BridgeHandler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"127.0.0.1::{server.server_address[1]}"
        finally:
            server.shutdown()


KEYS = {"command": "meta", "cmd": "meta", "control": "ctrl", "return": "enter"}
X11 = CDLL("libX11.so.6")
X11.XStringToKeysym.argtypes = [c_char_p]
X11.XStringToKeysym.restype = c_ulong


def key_combination(value):
    parts = value.split("+")
    for index, part in enumerate(parts):
        name = KEYS.get(part.lower(), part.lower())
        if name in KEYMAP:
            parts[index] = name
        elif len(part) != 1:
            keysym = X11.XStringToKeysym(part.encode("ascii"))
            if not keysym:
                raise ValueError("Unknown key")
            KEYMAP[part] = keysym
    return "-".join(parts)


def point(command, x, y):
    values = command[x], command[y]
    if any(type(value) is not int or not 0 <= value <= 65535 for value in values):
        raise ValueError("Invalid desktop coordinates")
    return values


def execute(client, command):
    action = command["action"]
    if action == "open":
        return {"ok": True}
    if action == "screenshot":
        with TemporaryDirectory() as directory:
            path = Path(directory) / "frame.png"
            client.captureScreen(str(path))
            with Image.open(path) as image:
                width, height = image.size
                output = BytesIO()
                image.convert("RGB").save(output, format="JPEG", quality=70)
        return {"content": [
            {"type": "text", "text": f"Desktop dimensions {width} × {height}"},
            {"type": "image", "mimeType": "image/jpeg",
             "data": base64.b64encode(output.getvalue()).decode("ascii")},
        ]}
    if action in ("click", "drag", "scroll"):
        start = point(command, "x", "y")
        if action == "drag":
            end = point(command, "to_x", "to_y")
        if action == "scroll":
            steps = command["steps"]
            if type(steps) is not int or not 1 <= abs(steps) <= 20:
                raise ValueError("Invalid scroll steps")
        client.mouseMove(*start)
        if action == "click":
            client.mousePress(1)
        elif action == "drag":
            client.mouseDown(1)
            try:
                client.mouseMove(*end)
            finally:
                client.mouseUp(1)
        else:
            for _ in range(abs(steps)):
                client.mousePress(5 if steps > 0 else 4)
    elif action == "key":
        client.keyPress(key_combination(command["key"]))
    elif action == "type":
        text = command["text"]
        if not isinstance(text, str) or len(text) > 4000:
            raise ValueError("Expected text of at most 4000 characters")
        for character in text:
            if ord(character) > 255:
                KEYMAP[character] = 0x01000000 | ord(character)
            client.keyPress({"\n": "enter", "\t": "tab"}.get(character, character))
    else:
        raise ValueError("Unsupported VNC action")
    return {"ok": True}


def main():
    request = json.load(sys.stdin)
    with endpoint(request["target"]) as address:
        return connect_and_execute(address, request)


def connect_and_execute(address, request):
    try:
        client = api.connect(
            address, username=request.get("username"), password=request["password"], timeout=8
        )
        # The API connects asynchronously. A refresh confirms handshake and auth.
        with TemporaryDirectory() as directory:
            client.captureScreen(str(Path(directory) / "ready.png"))
    except Exception as error:
        api.shutdown()
        if isinstance(error, (ConnectionRefusedError, TwistedRefused)):
            return {"reason": "vnc_connection_refused"}
        if isinstance(error, TimeoutError):
            return {"reason": "vnc_handshake_timeout"}
        if "auth" in type(error).__name__.lower():
            return {"reason": "vnc_auth_rejected"}
        return {"reason": "vnc_initial_refresh_failed"}
    try:
        return execute(client, request["command"])
    except (KeyError, ValueError, TypeError, AttributeError):
        return {"reason": "invalid_vnc_input"}
    except Exception:
        return {"reason": "vnc_action_failed"}
    finally:
        client.disconnect()
        api.shutdown()


if __name__ == "__main__":
    print(json.dumps(main()))
