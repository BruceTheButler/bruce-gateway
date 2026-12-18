#!/usr/bin/python3
"""One bounded desktop action. JSON request on stdin, MCP-style result on stdout."""

import base64
import json
import re
import subprocess
import sys
import urllib.request
from urllib.parse import urlsplit

import websocket

WIDTH, HEIGHT = 1600, 1000
DEVTOOLS_RESULT_LIMIT = 256 * 1024


class CommandRejected(ValueError):
    pass


def xdotool(*args):
    subprocess.run(["xdotool", *map(str, args)], check=True, timeout=8,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def move(action):
    x, y = action["x"], action["y"]
    if type(x) is not int or type(y) is not int or not (0 <= x < WIDTH and 0 <= y < HEIGHT):
        raise ValueError("Coordinates outside desktop")
    xdotool("mousemove", x, y)


def tabs():
    with urllib.request.urlopen("http://127.0.0.1:9222/json/list", timeout=3) as response:
        return [tab for tab in json.load(response) if tab["type"] == "page"]


def cdp(tab_id, method, params, *, strict=False):
    tab = next(tab for tab in tabs() if tab["id"] == tab_id)
    connection = websocket.create_connection(tab["webSocketDebuggerUrl"],
                                             timeout=5, suppress_origin=True)
    try:
        connection.send(json.dumps({"id": 1, "method": method, "params": params}))
        while True:
            message = json.loads(connection.recv())
            if message.get("id") == 1:
                if "error" in message:
                    raise CommandRejected("Chrome rejected the action")
                if strict and not isinstance(message.get("result"), dict):
                    raise ValueError("Invalid Chrome reply")
                return message.get("result", {})
    finally:
        connection.close()


def devtools(action):
    tab = action.get("tab")
    method = action.get("method")
    params = action.get("params", {})
    if (
        not isinstance(tab, str)
        or not isinstance(method, str)
        or not re.fullmatch(r"[A-Za-z]+\.[A-Za-z][A-Za-z0-9]*", method)
        or not isinstance(params, dict)
    ):
        return {"ok": False, "reason": "invalid_devtools_command"}
    if method == "Page.navigate":
        url = params.get("url")
        try:
            allowed = isinstance(url, str) and urlsplit(url).scheme in ("http", "https")
        except ValueError:
            allowed = False
        if not allowed:
            return {"ok": False, "reason": "invalid_devtools_command"}
    try:
        result = cdp(tab, method, params, strict=True)
    except CommandRejected:
        return {"ok": False, "reason": "devtools_command_rejected"}
    except StopIteration:
        return {"ok": False, "reason": "devtools_tab_unavailable"}
    except (TimeoutError, websocket.WebSocketTimeoutException):
        return {"ok": False, "reason": "devtools_timeout"}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"ok": False, "reason": "invalid_devtools_reply"}
    except (OSError, websocket.WebSocketException):
        return {"ok": False, "reason": "devtools_connection_failed"}
    if len(json.dumps(result)) > DEVTOOLS_RESULT_LIMIT:
        return {"ok": False, "reason": "devtools_result_too_large"}
    return {"ok": True, "result": result}


def execute(action):
    operation = action["action"]
    if operation == "devtools":
        return devtools(action)
    if operation == "screenshot":
        image = subprocess.run(
            ["import", "-window", "root", "-quality", "70", "jpeg:-"],
            check=True, capture_output=True, timeout=8).stdout
        return {"content": [
            {"type": "text", "text": f"Desktop dimensions {WIDTH} × {HEIGHT}"},
            {"type": "image", "mimeType": "image/jpeg",
             "data": base64.b64encode(image).decode("ascii")},
        ]}
    if operation == "tabs":
        return {"tabs": [{key: tab[key] for key in ("id", "title", "url")} for tab in tabs()]}
    if operation == "navigate":
        url = action["url"]
        if urlsplit(url).scheme not in ("http", "https"):
            raise ValueError("Expected an HTTP or HTTPS URL")
        return cdp(action["tab"], "Page.navigate", {"url": url})
    if operation == "read":
        result = cdp(action["tab"], "Runtime.evaluate", {
            "expression": "(document.body?.innerText || '').slice(0, 20000)",
            "returnByValue": True})
        return {"text": result.get("result", {}).get("value", "")}
    if operation == "focus":
        return cdp(action["tab"], "Page.bringToFront", {})
    if operation == "click":
        move(action)
        xdotool("click", 1)
    elif operation == "drag":
        move(action)
        xdotool("mousedown", 1)
        try:
            move({"x": action["to_x"], "y": action["to_y"]})
        finally:
            xdotool("mouseup", 1)
    elif operation == "scroll":
        move(action)
        amount = action["steps"]
        if type(amount) is not int or not 1 <= abs(amount) <= 20:
            raise ValueError("Scroll steps must be between 1 and 20 in either direction")
        xdotool("click", "--repeat", abs(amount), 5 if amount > 0 else 4)
    elif operation == "type":
        text = action["text"]
        if not isinstance(text, str) or len(text) > 4000:
            raise ValueError("Expected text of at most 4000 characters")
        xdotool("type", "--clearmodifiers", "--", text)
    elif operation == "key":
        key = action["key"]
        if not isinstance(key, str) or not key.isascii() or not key.replace("+", "").replace("_", "").isalnum():
            raise ValueError("Expected an X11 key combination")
        xdotool("key", "--clearmodifiers", key)
    else:
        raise ValueError("Unknown browser action")
    return {"ok": True}


if __name__ == "__main__":
    try:
        output = execute(json.loads(sys.stdin.buffer.read(32768)))
    except (OSError, ValueError, KeyError, TypeError, StopIteration,
            subprocess.SubprocessError, websocket.WebSocketException):
        print("browser_desktop action_failed", file=sys.stderr)
        output = {"ok": False, "error": "Browser action failed"}
    print(json.dumps(output))
