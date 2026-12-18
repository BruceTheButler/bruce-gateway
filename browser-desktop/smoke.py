"""Exercise one running browser desktop container without contacting a public site."""
import base64
import json
import subprocess
import time


def control(action, **arguments):
    output = subprocess.check_output(
        ["docker", "exec", "-i", "browser-smoke", "browser-control"],
        input=json.dumps({"action": action, **arguments}), text=True, timeout=20)
    return json.loads(output)


def until(function, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = function()
        if result:
            return result
        time.sleep(0.25)
    raise RuntimeError("Desktop did not reach the expected state")


tab = until(lambda: control("tabs").get("tabs"))[0]["id"]
page = """<style>button{position:fixed;inset:0;width:100%;height:100%}</style>
<button onclick="this.textContent='Clicked'">Ready</button>"""
server = subprocess.Popen([
    "docker", "exec", "browser-smoke", "python3", "-c",
    "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
    "class Handler(BaseHTTPRequestHandler):\n"
    " def do_GET(self):\n"
    "  self.send_response(200); self.send_header('Content-Type','text/html'); self.end_headers()\n"
    f"  self.wfile.write({page.encode()!r})\n"
    "HTTPServer(('127.0.0.1', 8042), Handler).serve_forever()",
])
try:
    def ready():
        control("navigate", tab=tab, url="http://127.0.0.1:8042/")
        time.sleep(0.5)
        return "Ready" in control("read", tab=tab).get("text", "")
    until(ready)
    reply = control("devtools", tab=tab, method="Runtime.evaluate",
                    params={"expression": "document.querySelector('button').textContent",
                            "returnByValue": True})
    assert reply["result"]["result"]["value"] == "Ready", reply
    rejected = control("devtools", tab=tab, method="Runtime.noSuchMethod")
    assert rejected == {"ok": False, "reason": "devtools_command_rejected"}
    blocked = control("devtools", tab=tab, method="Page.navigate",
                      params={"url": "file:///tmp/"})
    assert blocked == {"ok": False, "reason": "invalid_devtools_command"}
    control("focus", tab=tab)
    first = control("screenshot")["content"][1]
    assert first["mimeType"] == "image/jpeg"
    assert base64.b64decode(first["data"]).startswith(b"\xff\xd8")
    assert control("click", x=800, y=500)["ok"]
    until(lambda: "Clicked" in control("read", tab=tab).get("text", ""))
    assert control("screenshot")["content"][1]["data"] != first["data"]
finally:
    server.terminate()
    server.wait(timeout=5)
