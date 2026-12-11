"""Local process smoke test. Never sends to Slack: all test events are rejected or ignored."""
import hashlib
import hmac
import json
import os
import pathlib
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

from docker_fixture import install_fake_docker

with tempfile.TemporaryDirectory() as tmp:
    install_fake_docker(pathlib.Path(tmp))
    db = str(pathlib.Path(tmp) / "state.sqlite")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    env = dict(os.environ, SLACK_SIGNING_SECRET="smoke-secret", SLACK_BOT_TOKEN="fixture",
               SLACK_TEAM_ID="T1", SLACK_USER_ID="U1", SLACK_CHANNEL_ID="D1",
               PATH=tmp, FIXTURE_DOCKER_LOG=str(pathlib.Path(tmp) / "docker.jsonl"),
               HOSTNAME="fixture-gateway",
               BRUCE_SANDBOX_IMAGE="fixture-sandbox:custom",
               BRUCE_SANDBOX_MOUNTS_FILE=str(pathlib.Path(tmp) / "sandbox-mounts.json"), BRUCE_SANDBOX_NETWORK="none",
               BRUCE_DB=db, BRUCE_BIND=f"127.0.0.1:{port}")

    def request(data, key=b"smoke-secret"):
        body = json.dumps(data).encode()
        ts = str(int(time.time()))
        sig = hmac.new(key, f"v0:{ts}:".encode() + body, hashlib.sha256).hexdigest()
        req = urllib.request.Request(base + "/slack/events", body, {
            "X-Slack-Request-Timestamp": ts, "X-Slack-Signature": "v0=" + sig,
        })
        try:
            with opener.open(req, timeout=2) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    for restart in (False, True):
        proc = subprocess.Popen([sys.argv[1]], env=env, cwd=tmp)
        try:
            for _ in range(100):
                try:
                    with opener.open(base + "/healthz", timeout=1) as response:
                        assert response.read() == b"ok"
                    assert not (pathlib.Path(tmp) / "main-sandbox.json").exists()
                    break
                except urllib.error.URLError:
                    if proc.poll() is not None:
                        raise RuntimeError("gateway exited during startup")
                    time.sleep(0.03)
            else:
                raise RuntimeError("gateway failed to become healthy")
            probe = {"type": "url_verification", "challenge": "check"}
            assert request(probe, b"wrong")[0] == 401
            status, body = request(probe)
            assert status == 200 and json.loads(body) == {"challenge": "check"}
            assert request({"type": "event_callback", "team_id": "T1", "event_id": "e1",
                            "event": {"type": "message", "user": "U2", "channel": "D1",
                                      "ts": "1.0", "text": "ping"}})[0] == 200
            with sqlite3.connect(db) as conn:
                assert conn.execute("select count(*) from inbox").fetchone() == (0,)
                if not restart:
                    conn.execute("insert into outbox(channel,thread,text,state) values ('D1','1.0','fixture','sending')")
                else:
                    assert conn.execute("select state from outbox").fetchone() == ("unknown",)
        finally:
            proc.kill()
            proc.wait(timeout=5)
print("PASS: loopback HTTP signature, challenge, rejected sender and process-restart recovery")
