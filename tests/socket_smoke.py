"""Exercise native Socket Mode, Codex App Server turns and sandbox exec through local fixtures."""
import base64
import hashlib
import http.server
import json
import re
import os
from pathlib import Path
import queue
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

from codex_fixture import (
    DEFAULT_MODEL, NEXT_MODEL, TOOL_TURN, TOOL_CASES,
    GET_MODEL, LIST_MODELS, SET_MODEL, UNKNOWN_MODEL, LONG_REPLY,
)


from docker_fixture import install_fake_docker


sent = queue.Queue()
working_statuses = queue.Queue()
finish_first_reply = threading.Event()
frames = queue.Queue()
acks = queue.Queue()
connections = queue.Queue()
secondary_frames = queue.Queue()
secondary_acks = queue.Queue()
secondary_connections = queue.Queue()
secondary_sent = queue.Queue()


class Fixture(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        key = self.headers["Sec-WebSocket-Key"]
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.close_connection = True
        inbound, receipts, opened = (
            (secondary_frames, secondary_acks, secondary_connections)
            if self.path == "/secondary" else (frames, acks, connections)
        )
        opened.put(True)
        while True:
            raw = inbound.get(timeout=20)
            if raw is None:
                return
            body = json.dumps(raw).encode()
            self.wfile.write(bytes([0x81, 126]) + struct.pack("!H", len(body)) + body
                             if len(body) > 125 else bytes([0x81, len(body)]) + body)
            self.wfile.flush()
            if raw["type"] == "disconnect":
                return
            head = self.rfile.read(2)
            assert head[0] == 0x81 and head[1] & 128
            mask = self.rfile.read(4)
            encoded = self.rfile.read(head[1] & 127)
            reply = bytes(b ^ mask[i % 4] for i, b in enumerate(encoded))
            receipts.put(json.loads(reply)["envelope_id"])

    def do_POST(self):
        if self.path == "/api/apps.connections.open":
            auth = self.headers["Authorization"]
            assert auth in ("Bearer xapp-mock", "Bearer xapp-secondary"), auth
            route = "secondary" if auth == "Bearer xapp-secondary" else "socket"
            self.reply({"ok": True, "url": f"ws://127.0.0.1:{self.server.server_port}/{route}"})
            return
        if self.path == "/api/auth.test":
            auth = self.headers["Authorization"]
            assert auth in ("Bearer fake", "Bearer secondary-bot"), auth
            user_id, handle = (("U99", "bruce-secondary") if auth == "Bearer secondary-bot"
                               else ("U98", "bruce-test"))
            self.reply({"ok": True, "team_id": "T1", "user_id": user_id, "user": handle})
            return
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/api/agents.sessions.setStatus":
            secondary = data["channel_id"] in ("D2", "D3", "G2", "C2")
            expected_bot = "secondary-bot" if secondary else "fake"
            assert self.headers["Authorization"] == f"Bearer {expected_bot}"
            if (data["channel_id"], data["thread_ts"]) in (("C1", "1.0"), ("C1", "31.0"), ("D1", "14.0")):
                working_statuses.put(data)
            self.reply({"ok": True})
            return
        assert self.path in ("/api/chat.postMessage", "/api/chat.update"), self.path
        auth = self.headers["Authorization"]
        assert auth in ("Bearer fake", "Bearer secondary-bot"), auth
        if "ABCD-1234" in data["text"]:
            assert self.path == "/api/chat.postMessage" and data["thread_ts"] == "17.0"
        (secondary_sent if auth == "Bearer secondary-bot" else sent).put(data)
        if data["text"] == "echo: <@U98> Tagged public post":
            assert finish_first_reply.wait(timeout=8), "test did not release reply"
        if self.path == "/api/chat.postMessage" and data.get("thread_ts") == "31.0":
            self.server.progress_posts = getattr(self.server, "progress_posts", 0) + 1
            self.reply({"ok": True, "ts": f"31.{self.server.progress_posts}"})
        else:
            self.reply({"ok": True, "ts": "10.1"})

    def reply(self, result):
        body = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        self.wfile.write(body)


with tempfile.TemporaryDirectory() as tmp:
    state = Path(tmp)
    db = str(state / "state.sqlite")
    codex_log = state / "codex.jsonl"
    codex_home = state / "codex-home"
    codex_home.mkdir()
    fake_codex = Path(__file__).with_name("codex_fixture.py").resolve()
    executable = state / "codex"
    executable.write_text(f"#!{sys.executable}\n"
                          "import os, sys\n"
                          "assert set(os.environ) <= {'HOME', 'PATH', 'CODEX_HOME', 'LC_CTYPE'}\n"
                          f"assert os.environ['CODEX_HOME'] == {str(codex_home)!r}\n"
                          "assert os.getcwd() == '/tmp'\n"
                          "assert sys.argv[-3:] == ['app-server', '--listen', 'stdio://']\n"
                          "assert 'forced_login_method=\"chatgpt\"' in sys.argv\n"
                          "assert all(flag in sys.argv for flag in ('shell_tool', 'unified_exec', 'hooks'))\n"
                          f"os.environ['FIXTURE_CODEX_LOG'] = {str(codex_log)!r}\n"
                          + fake_codex.read_text())
    executable.chmod(0o700)
    docker_log = state / "docker.jsonl"
    gateway_cwd = state / "gateway"
    gateway_cwd.mkdir()
    install_fake_docker(gateway_cwd, db)
    for scope, name, summary in [
        ("skills", "shared-name", "Local description"),
        ("global-skills", "shared-name", "Overridden description"),
        ("global-skills", "global-example", "Global description"),
    ]:
        skill = gateway_cwd / ".agents" / scope / name / "SKILL.md"
        skill.parent.mkdir(parents=True)
        skill.write_text(f"---\ndescription: {summary}\n---\nPrivate skill body\n")
    binary = Path(sys.argv[1]).resolve()
    fixture = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    threading.Thread(target=fixture.serve_forever, daemon=True).start()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    existing_workspace = gateway_cwd / "data/workspaces/bruce"
    docker_log.with_name("bruce-sandbox.json").write_text(json.dumps({
        "Id": "bruce-id", "Image": "sha256:sandbox-image",
        "Config": {"Labels": {"org.bruce.gateway.sandbox-agent": "bruce"}},
        "Mounts": [{"Type": "bind", "Destination": "/workspace", "RW": True,
                    "Source": str(gateway_cwd / "host-workspaces/bruce")}],
        "HostConfig": {"NetworkMode": "none"}, "State": {"Running": True},
    }))
    (existing_workspace / "existing.txt").write_text("existing workspace file")
    (gateway_cwd / "slack-fixture.json").write_text(json.dumps({
        "app_token": "xapp-mock", "bot_token": "fake",
        "workspace": "T1", "user": "U1",
    }))
    env = dict(os.environ, BRUCE_TEST_SOCKET_PORT=str(fixture.server_port),
               BRUCE_AGENT_STATE_DIR=str(state),
               BRUCE_DB=db, BRUCE_BIND=f"127.0.0.1:{port}",
               NO_PROXY="127.0.0.1", no_proxy="127.0.0.1",
               BRUCE_TEST_SLACK_PORT=str(fixture.server_port),
               BRUCE_TEST_CODEX_PATH=str(executable), BRUCE_TEST_CODEX_HOME=str(codex_home),
               BRUCE_TEST_DOCKER_PATH=str(gateway_cwd),
               PATH=str(gateway_cwd), FIXTURE_DOCKER_LOG=str(docker_log),
               HOSTNAME="fixture-gateway",
               FIXTURE_EXISTING_WORKSPACE="1",
               BRUCE_REPOS_ROOT=str(gateway_cwd / "repo-storage"),
               FIXTURE_SKILL_SCRIPT=str(Path(__file__).resolve().parents[1] / "src/skill_catalog.py"),
               DOCKER_CONTEXT="fixture-must-not-leak")
    for key in ("OPENAI_API_KEY", "CODEX_API_KEY", "BRUCE_OPENAI_KEY_FILE", "BRUCE_OPENAI_URL"):
        env.pop(key, None)
    http = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def frame(id_, channel, kind, ts, text, user="U2", **event):
        return {"envelope_id": "socket-" + id_, "type": "events_api",
            "payload": {"type": "event_callback", "team_id": "T1", "event_id": id_,
                     "event": {"type": "message", "channel": channel, "channel_type": kind,
                               "ts": ts, "text": text, "user": user, **event}}}

    def send(f, ignored=False):
        frames.put(f)
        assert acks.get(timeout=8) == f["envelope_id"]
        with sqlite3.connect(db) as conn:
            assert bool(conn.execute("SELECT 1 FROM inbox WHERE id=?", (f["payload"]["event_id"],)).fetchone()) != ignored

    seen = 0

    def result(channel, thread, text, *, model=DEFAULT_MODEL, answer=None, resumed=False):
        reply = sent.get(timeout=8)
        assert (reply["channel"], reply["thread_ts"], reply["text"]) == (
            channel, thread, answer if answer is not None else "echo: " + text), (reply, gateway_log.read_text().splitlines()[-20:])
        assert reply["blocks"] == [{"type": "markdown", "text": reply["text"]}], reply
        assert codex_log.exists(), "gateway did not launch the Codex fixture"
        calls = [json.loads(line) for line in codex_log.read_text().splitlines()]
        assert len(calls) == seen + 1, calls
        call = calls[-1]
        assert call["model"] == model, call
        assert text in call["prompt"], call
        assert call["resumed"] is resumed, call
        if resumed:
            assert call["prompt"] == text, call
        for other in ("<@U98> Tagged public post", "Sibling post", "Private channel",
                      "private owner context"):
            if other != text:
                assert other not in call["prompt"], call
        return len(calls)

    def approval_result(thread, decision, model):
        reply = sent.get(timeout=8)
        assert (reply["channel"], reply["thread_ts"], reply["text"]) == (
            "D1", thread, "Received the approval result.")
        calls = [json.loads(line) for line in codex_log.read_text().splitlines()]
        assert len(calls) == seen + 1
        assert calls[-1]["model"] == model
        assert decision in calls[-1]["prompt"]
        return len(calls)

    def saved_model():
        with sqlite3.connect(db) as conn:
            return conn.execute("SELECT value FROM settings WHERE key='model'").fetchone()

    gateway_log = state / "gateway-stderr.log"
    for launch in ("initial", "after_shutdown", "after_crash"):
        with gateway_log.open("ab") as stderr:
            proc = subprocess.Popen([binary], env=env, cwd=gateway_cwd, stderr=stderr)
        try:
            for _ in range(100):
                try:
                    with http.open(base + "/healthz", timeout=.5):
                        break
                except OSError:
                    assert proc.poll() is None
                    time.sleep(.03)
            else:
                raise AssertionError("gateway not healthy")
            assert connections.get(timeout=8)
            if sys.argv[2:] == ["--startup-only"]:
                frames.put({"type": "hello", "envelope_id": "release-smoke"})
                assert acks.get(timeout=8) == "release-smoke"
                sys.exit(0)
            if launch == "initial":
                with sqlite3.connect(db) as conn:
                    conn.execute("INSERT INTO agent_settings(agent_id,key,value) VALUES ('bruce','slack_allowed_users', ?)",
                                 (json.dumps(["U2"]),))
                f = frame("a", "C1", "channel", "1.0", "<@U98> Tagged public post")
                send(f)
                seen = result("C1", "1.0", "<@U98> Tagged public post")
                session = {"channel_id": "C1", "thread_ts": "1.0"}
                assert working_statuses.get(timeout=8) == dict(session, status="processing")
                assert working_statuses.empty()
                finish_first_reply.set()
                assert working_statuses.get(timeout=8) == dict(session, status="active")
                frames.put({"type": "disconnect"})
                assert connections.get(timeout=8)
                send(f)
                send(frame("b", "C1", "channel", "2.0", "Sibling post"))
                seen = result("C1", "2.0", "Sibling post")
                send(frame("c", "G1", "group", "1.0", "Private channel"))
                seen = result("G1", "1.0", "Private channel", answer=LONG_REPLY)
                send(frame("quiet", "C1", "channel", "32.0", "Unrelated chatter"))
                deadline = time.monotonic() + 8
                while True:
                    with sqlite3.connect(db) as conn:
                        quiet = conn.execute("SELECT state FROM updates WHERE thread='32.0'").fetchone()
                        posts = conn.execute("SELECT count(*) FROM outbox WHERE thread='32.0'").fetchone()[0]
                    if quiet == ("silent",):
                        assert posts == 0
                        break
                    assert time.monotonic() < deadline, quiet
                    time.sleep(.02)
                send(frame("direct-followup", "C1", "channel", "33.0", "Bruce, please help",
                           thread_ts="32.0"))
                seen += 1
                seen = result("C1", "32.0", "Bruce, please help", resumed=True)
                send(frame("progress", "C1", "channel", "31.0", "<@U98> Exercise live progress"))
                for segment, (first, followup) in enumerate((
                    ("Found the relevant Slack event.", "Verified the update timestamp."),
                    ("Verified the update timestamp.", "Checked the first steer."),
                    ("Checked the second steer.", "Confirmed the final reply uses a separate post."),
                ), start=1):
                    index = 2 * (segment - 1)
                    if index:
                        send(frame(f"progress-steer-{index}", "C1", "channel", f"31.{index}0",
                                   f"Steer {index}", thread_ts="31.0"))
                    post = sent.get(timeout=8)
                    assert (post["channel"], post["thread_ts"], post["text"]) == (
                        "C1", "31.0", first), post
                    assert "ts" not in post, post
                    codex_log.with_suffix(f".progress-{index}").touch()
                    edit = sent.get(timeout=8)
                    assert (edit["channel"], edit["ts"], edit["text"]) == (
                        "C1", f"31.{segment}", first + "\n\n" + followup), edit
                    assert "thread_ts" not in edit, edit
                    codex_log.with_suffix(f".progress-{index + 1}").touch()
                seen = result("C1", "31.0", "<@U98> Exercise live progress")
                session = {"channel_id": "C1", "thread_ts": "31.0"}
                assert working_statuses.get(timeout=8) == dict(session, status="processing")
                assert working_statuses.get(timeout=8) == dict(session, status="active")
                assert working_statuses.empty()
                upload = frame("EvUpload", "D1", "im", "32.1", "Check the screenshot",
                               user="U1", subtype="file_share", thread_ts="32.0",
                               files=[{"id": "F1", "url_private": "https://files.slack.com/private-fixture"}])
                send(upload)
                metadata = json.dumps(
                    {"files": [{"id": "F1"}], "message_ts": "32.1"}, separators=(",", ":")
                )
                seen = result(
                    "D1", "32.0", "Check the screenshot",
                    answer="echo: Check the screenshot\n\nSlack files (message metadata): " + metadata,
                )
                broadcast = frame("EvBroadcast", "C1", "channel", "33.1", "<@U98> Broadcast reply",
                                  subtype="thread_broadcast", thread_ts="33.0")
                send(broadcast)
                seen = result("C1", "33.0", "<@U98> Broadcast reply")
                edit = frame("EvEdit", "D1", "im", "32.2", "private-edit-fixture",
                             user="U1", subtype="message_changed")
                send(edit, ignored=True)
                file_notice = frame("EvFileNotice", "D1", "im", "32.3", "")
                file_notice["payload"]["event"] = {"type": "file_shared", "channel_id": "D1", "file_id": "F1"}
                send(file_notice, ignored=True)
                logs = gateway_log.read_text()
                assert "reason=file_share event_id=EvUpload message_ts=32.1" in logs, logs
                assert "reason=unsupported_message_subtype event_id=EvEdit message_ts=32.2" in logs, logs
                assert "reason=unsupported_event_type event_type=file_shared event_id=EvFileNotice message_ts=-" in logs, logs
                assert all(secret not in logs for secret in (
                    "Check the screenshot", "private-edit-fixture", "private-fixture"
                )), logs
                send(frame("d", "C1", "channel", "3.0", "bot", bot_id="B1"), ignored=True)
                send(frame("e", "D2", "im", "4.0", "unlisted DM", user="U5"), ignored=True)
                wrong_team = frame("f", "C1", "channel", "5.0", "wrong team")
                wrong_team["payload"]["team_id"] = "T2"
                send(wrong_team, ignored=True)
                send(frame("g", "D1", "im", "1.0", "private owner context", user="U1"))
                seen = result("D1", "1.0", "private owner context")
                calls = [json.loads(line) for line in codex_log.read_text().splitlines()]
                assert all("Workspace skill catalog" in call["instructions"] for call in calls), gateway_log.read_text().splitlines()[-40:]
                instructions = calls[-1]["instructions"]
                catalog = json.loads(instructions.split("Workspace skill catalog (JSON): ")[1])
                assert catalog == {"skills": {
                    "global-example": {"description": "Global description",
                                       "path": "/workspace/.agents/global-skills/global-example/SKILL.md"},
                    "shared-name": {"description": "Local description",
                                    "path": "/workspace/.agents/skills/shared-name/SKILL.md"},
                }, "truncated": False}, catalog
                assert "Private skill body" not in instructions
                skill = gateway_cwd / ".agents/skills/shared-name/SKILL.md"
                send(frame("get", "D1", "im", "8.0", GET_MODEL, user="U1"))
                seen = result("D1", "8.0", GET_MODEL, answer="current model: " + DEFAULT_MODEL)
                send(frame("list", "D1", "im", "9.0", LIST_MODELS, user="U1"))
                seen = result("D1", "9.0", LIST_MODELS,
                              answer=f"available models: {DEFAULT_MODEL}, {NEXT_MODEL}")
                send(frame("unknown", "D1", "im", "11.0", UNKNOWN_MODEL, user="U1"))
                seen = result("D1", "11.0", UNKNOWN_MODEL, answer="model change refused: unknown model")
                assert saved_model() is None
                send(frame("set", "D1", "im", "12.0", SET_MODEL, user="U1"))
                card = sent.get(timeout=8)
                assert card["channel"] == "D1" and card["thread_ts"] == "12.0", card
                assert f'Current value\n"{DEFAULT_MODEL}"\n\nProposed value\n"{NEXT_MODEL}"' in card["text"], card
                buttons = card["blocks"][1]["elements"]
                assert [b["action_id"] for b in buttons] == ["bruce_approve", "bruce_deny"]
                approval_id = buttons[0]["value"]
                seen = result("D1", "12.0", SET_MODEL, answer="approval requested: " + NEXT_MODEL)
                assert saved_model() is None

                def click(user, uid, action="bruce_approve", thread="12.0"):
                    frames.put({"type":"interactive", "envelope_id":uid, "payload":{
                        "type":"block_actions", "team":{"id":"T1"}, "user":{"id":user},
                        "container":{"type":"message","channel_id":"D1","thread_ts":thread,"message_ts":"10.1"},
                        "actions":[{"action_id":action,"value":approval_id}]}})
                    assert acks.get(timeout=8) == uid

                def check_update(result_text):
                    update = sent.get(timeout=8)
                    text = result_text + "\n\n" + card["text"].removeprefix("Approval requested: ")
                    assert update == {"channel": "D1", "ts": "10.1", "mrkdwn": False,
                                      "text": text, "blocks": [
                                          {"type": "section", "text": {"type": "plain_text", "text": text}}
                                      ]}, update

                click("U1", "owner-deny", "bruce_deny")
                check_update(f"Denied approval {approval_id}. No change was applied.")
                seen = approval_result("12.0", "Slack decision=denied, state=denied", DEFAULT_MODEL)
                assert saved_model() is None

                send(frame("set-again", "D1", "im", "16.0", SET_MODEL, user="U1"))
                card = sent.get(timeout=8)
                assert card["channel"] == "D1" and card["thread_ts"] == "16.0", card
                approval_id = card["blocks"][1]["elements"][0]["value"]
                seen = result("D1", "16.0", SET_MODEL, answer="approval requested: " + NEXT_MODEL)

                click("U5", "unlisted-click", thread="16.0")
                click("U1", "wrong-thread-click", thread="16.1")
                logs = gateway_log.read_text()
                for reason in ("sender_not_allowed", "delivery_thread_mismatch"):
                    assert any(f"stage=approval_action outcome={reason}" in line
                               and f"approval={approval_id}" in line for line in logs.splitlines())
                assert saved_model() is None
                click("U2", "allowed-click", thread="16.0")
                check_update("Approved change to default model (deployment-wide).")
                click("U1", "owner-replayed-click", thread="16.0")
                assert saved_model() == (NEXT_MODEL,)
                seen = approval_result("16.0", "Slack decision=approved, state=approved", NEXT_MODEL)
                send(frame("next", "C1", "channel", "13.0", "First turn with the new model"))
                seen = result("C1", "13.0", "First turn with the new model", model=NEXT_MODEL)

                for ts, prompt, answer in (
                    ("40.0", "Wait for Slack steer", "Steered in the same turn"),
                    ("41.0", "Reject Slack steer", "echo: Reject Slack steer"),
                ):
                    send(frame("start-" + ts, "C1", "channel", ts, prompt, user="U1"))
                    deadline = time.monotonic() + 8
                    while prompt not in codex_log.read_text():
                        assert time.monotonic() < deadline, "Codex did not start"
                        time.sleep(.03)
                    followup = frame("steer-" + ts, "C1", "channel", "42.0", "Change direction",
                                     user="U1", thread_ts=ts)
                    send(followup)
                    send(followup)
                    # A rejected steer may already have started its own turn by
                    # the time Slack delivers the first reply. Check order in SQLite.
                    if ts == "40.0":
                        seen = result("C1", ts, prompt, model=NEXT_MODEL, answer=answer)
                        send(frame("after-steer", "C1", "channel", "43.0", "Follow up",
                                   user="U1", thread_ts=ts))
                        seen = result("C1", ts, "Follow up", model=NEXT_MODEL, resumed=True)
                    else:
                        assert sent.get(timeout=8)["text"] == answer
                        fallback = sent.get(timeout=8)
                        assert fallback["thread_ts"] == ts and fallback["text"].endswith("Change direction")
                        seen += 2
                    with sqlite3.connect(db) as conn:
                        states = conn.execute("SELECT state FROM updates WHERE thread=? ORDER BY id", (ts,)).fetchall()
                    assert states == ([("answered",), ("steered",), ("answered",)] if ts == "40.0"
                                      else [("answered",), ("answered",)]), states

                send(frame("wait", "D1", "im", "14.0", "Wait for Slack Stop", user="U1"))
                session = {"channel_id": "D1", "thread_ts": "14.0"}
                assert working_statuses.get(timeout=8) == dict(session, status="processing")
                deadline = time.monotonic() + 8
                while "Wait for Slack Stop" not in codex_log.read_text():
                    assert time.monotonic() < deadline, "Codex did not start"
                    time.sleep(.03)
                seen += 1
                send(frame("queued", "D1", "im", "15.0", "Skip this request",
                           user="U1", thread_ts="14.0"))
                stop = frame("stop", "D1", "im", "16.0", "", user="U1")
                stop["payload"]["event"] = {
                    "type": "agent_session_stopped", "channel": "D1",
                    "thread_ts": "14.0", "event_ts": "16.0",
                    "user": "U1", "streaming_message_ts": [],
                }
                send(stop)
                stopped = sent.get(timeout=8)
                assert (stopped["thread_ts"], stopped["text"]) == ("14.0", "Stopped the requested work.")
                assert working_statuses.get(timeout=8) == dict(session, status="active")
                send(stop)
                assert sent.empty()
                with sqlite3.connect(db) as conn:
                    states = conn.execute("SELECT state FROM updates WHERE channel='D1' AND thread='14.0'").fetchall()
                    assert states and all(state == "cancelled" for (state,) in states), states
                send(frame("automation", "D1", "im", "48.0", "Schedule the automation fixture", user="U1"))
                seen = result("D1", "48.0", "Schedule the automation fixture", model=NEXT_MODEL,
                              answer="Automation saved.")
                send(frame("manual-automation", "D1", "im", "49.0", "Run the saved automation now", user="U1"))
                seen = result("D1", "49.0", "Run the saved automation now", model=NEXT_MODEL,
                              answer="Automation queued.")
                root = sent.get(timeout=8)
                assert root["channel"] == "C3" and "thread_ts" not in root, root
                assert root["text"] == "Scheduled check started.", root
                send(frame("automation-followup", "D1", "im", "48.1", "Answer in my DM",
                           user="U1", thread_ts="48.0"))
                deadline = time.monotonic() + 5
                while True:
                    with sqlite3.connect(db) as conn:
                        queued = conn.execute("SELECT state FROM updates WHERE request='Answer in my DM'").fetchone()
                    if queued is not None:
                        assert queued == ("queued",), queued
                        break
                    assert time.monotonic() < deadline, "follow-up was not queued"
                    time.sleep(.03)
                (state / "automation-finish").touch()
                final = sent.get(timeout=8)
                assert (final["channel"], final["thread_ts"], final["text"]) == (
                    "C3", "10.1", "Scheduled check complete."), final
                calls = [json.loads(line) for line in codex_log.read_text().splitlines()]
                assert calls[seen]["prompt"] == "Run the automation fixture", calls[seen]
                followup = sent.get(timeout=8)
                assert (followup["channel"], followup["thread_ts"], followup["text"]) == (
                    "D1", "48.0", "echo: Answer in my DM"), followup
                calls = [json.loads(line) for line in codex_log.read_text().splitlines()]
                assert len(calls) == seen + 2 and calls[-1]["prompt"] == "Answer in my DM", calls[-1]
                manual_thread = calls[seen]["thread_id"]
                with sqlite3.connect(db) as conn:
                    assert conn.execute("SELECT next_due > 0 FROM automation_jobs").fetchone() == (1,)
                    conn.execute("UPDATE automation_jobs SET next_due=0 WHERE agent_id='bruce'")
                seen = len(calls)
                assert sent.get(timeout=8)["text"] == "Scheduled check started."
                assert sent.get(timeout=8)["text"] == "Scheduled check complete."
                calls = [json.loads(line) for line in codex_log.read_text().splitlines()]
                assert calls[seen]["prompt"] == "Run the automation fixture", calls[seen]
                assert calls[seen]["thread_id"] != manual_thread, calls[seen]
                with http.open(f"http://127.0.0.1:{port}/metrics", timeout=2) as response:
                    metrics = response.read().decode()
                assert 'bruce_gateway_automation_dispatch_total{outcome="enqueued"} 2' in metrics
                assert 'bruce_gateway_automation_dispatch_total{outcome="failure"} 1' in metrics
                seen = len(calls)
                send(frame("learn-checkout", "D1", "im", "50.0", "Learn a checkout path", user="U1"))
                seen = result("D1", "50.0", "Learn a checkout path", model=NEXT_MODEL,
                              answer="I found the checkout.")
                docker_log.unlink()
                checkout_thread = json.loads(codex_log.read_text().splitlines()[-1])["thread_id"]
                # Stand in for Codex compaction by retaining only its working checkpoint.
                rollout = codex_home / f"{checkout_thread}.json"
                saved = json.loads(rollout.read_text())
                rollout.write_text(json.dumps({key: saved[key] for key in
                                               ("dynamicTools", "checkout_checkpoint")}))
            elif launch == "after_shutdown":
                seen = result("D1", "61.0", "The gateway restarted while this turn was running.",
                              model=NEXT_MODEL, answer="Finished after gateway restart.")
                assert saved_model() == (NEXT_MODEL,)
                send(frame("h", "C1", "channel", "6.0", "Follow up", thread_ts="1.0"))
                seen = result("C1", "1.0", "Follow up",
                       model=NEXT_MODEL, resumed=True)
                assert json.loads(docker_log.with_name("bruce-sandbox.json").read_text())["State"]["Running"]
                assert not docker_log.exists(), "plain model turns must not execute a command"
                send(frame("recall-checkout", "D1", "im", "51.0", "Where was the checkout?",
                           user="U1", thread_ts="50.0"))
                seen = result("D1", "50.0", "Where was the checkout?", model=NEXT_MODEL,
                              answer="/workspace/sub dir", resumed=True)
                assert json.loads(codex_log.read_text().splitlines()[-1])["thread_id"] == checkout_thread
                rollout.unlink()
                send(frame("recover-checkout", "D1", "im", "52.0", "Recover the checkout path",
                           user="U1", thread_ts="50.0"))
                seen = result("D1", "50.0", "Recover the checkout path", model=NEXT_MODEL,
                              answer="/workspace/sub dir")
                assert json.loads(codex_log.read_text().splitlines()[-1])["thread_id"] != checkout_thread

                send(frame("image-wrapper", "D1", "im", "53.0", "Exercise image wrapper", user="U1"))
                seen = result("D1", "53.0", "Exercise image wrapper", model=NEXT_MODEL,
                              answer="Image saved in workspace")
                workspace = gateway_cwd / "data/workspaces/bruce"
                saved, = workspace.glob("bruce-image-*.png")
                assert saved.read_bytes() == b"\x89PNG\r\n\x1a\nfixture image"
                send(frame("image-reject", "D1", "im", "54.0", "Exercise image wrapper reject", user="U1"))
                seen = result("D1", "54.0", "Exercise image wrapper reject", model=NEXT_MODEL,
                              answer="Blocked image outside permitted directory")
                assert list(workspace.glob("bruce-image-*.png")) == [saved]
                rejection = next(line for line in gateway_log.read_text().splitlines()
                                 if "stage=workspace_source outcome=path_outside_thread" in line)
                assert "turn=-" not in rejection and "outside.png" not in rejection, rejection

                send(frame("subagent", "C1", "channel", "6.9", "Exercise project subagent", user="U2"))
                seen = result("C1", "6.9", "Exercise project subagent", model=NEXT_MODEL,
                       answer="Project reviewer and inherited tools worked.")
                with sqlite3.connect(db) as conn:
                    assert dict(conn.execute("SELECT outcome, count FROM codex_subagent_metrics")) == {
                        "success": 3, "failure": 2,
                    }
                assert "component=codex_subagent stage=turn outcome=tool_not_granted_or_repeated turn=" in gateway_log.read_text()
                with http.open(f"http://127.0.0.1:{port}/metrics", timeout=2) as response:
                    metrics = response.read().decode()
                for outcome, total in (("success", 3), ("failure", 2)):
                    assert f'bruce_gateway_codex_subagent_runs_total{{outcome="{outcome}"}} {total}' in metrics
                send(frame("i", "C1", "channel", "7.0", TOOL_TURN, user="U2"))
                seen = result("C1", "7.0", TOOL_TURN, model=NEXT_MODEL)
                logs = gateway_log.read_text()
                for stage in ("subagent", "unknown_item"):
                    event = next(line for line in logs.splitlines()
                                 if f"stage={stage} outcome=ignored_notification" in line)
                    assert re.search(r"turn=[0-9]+ ", event), event
                assert "fixture-private-future-type" not in logs
                assert "fixture-private-item-detail" not in logs
                invocations = [json.loads(line) for line in docker_log.read_text().splitlines()]
                assert invocations == [
                    {"argv": [
                        "--host", "unix:///var/run/docker.sock", "exec", "--user", "1000:1000",
                        "--workdir", workdir, "bruce-id",
                        *(["/usr/bin/timeout", "--kill-after=5s", f"{args.get('timeout_seconds', 120)}s"]
                          if args.get("timeout_seconds", 120) else []),
                        "/bin/sh", "-c", args["command"],
                    ], "cwd": str(gateway_cwd.resolve()), "context": None}
                    for args, workdir, _ in TOOL_CASES
                ], invocations
                sandbox_state = docker_log.with_name("bruce-sandbox.json")
                with sqlite3.connect(db) as conn:
                    raw, = conn.execute("SELECT value FROM agent_settings WHERE agent_id='bruce' AND key='sandbox'").fetchone()
                workspace, proxy = json.loads(raw)["mounts"]
                alternate = gateway_cwd / "host-workspaces/bruce/alternate"
                assert not alternate.exists()
                changes = [
                    ([proxy, workspace], False),
                    ([workspace], True),
                    ([workspace, proxy], True),
                    ([workspace, dict(proxy, target="/new-proxy")], True),
                    ([workspace, dict(proxy, target="/new-proxy"),
                      {"source": str(alternate), "target": "/extra"}], True),
                    ([workspace, dict(proxy, target="/new-proxy"),
                      {"source": str(alternate), "target": "/extra", "read_only": True}], True),
                    ([workspace, dict(proxy, target="/new-proxy"),
                      {"source": workspace["source"], "target": "/extra", "read_only": True}], True),
                    ([workspace, dict(proxy, target="/new-proxy"),
                      {"source": workspace["source"], "target": "/extra", "read_only": True}], False),
                ]
                final_binds = changes[-1][0]
                settings = {"mounts": final_binds, "network": "bridge"}
                new_image = dict(settings, image="fixture-sandbox:updated")
                changes.extend([
                    (settings, True),
                    (settings, False),
                    (new_image, True),
                    (new_image, False),
                    (final_binds, True),
                ])
                for index, (config, replace) in enumerate(changes):
                    current = json.loads(sandbox_state.read_text())
                    current["fixture_generation"] = index
                    sandbox_state.write_text(json.dumps(current))
                    if isinstance(config, list):
                        config = {"mounts": config}
                    with sqlite3.connect(db) as conn:
                        conn.execute(
                            "UPDATE agent_settings SET value=? WHERE agent_id='bruce' AND key='sandbox'", (json.dumps(config),)
                        )

                    ts = f"30.{index}"
                    send(frame(f"sandbox-change-{index}", "C1", "channel", ts, TOOL_TURN, user="U1"))
                    seen = result("C1", ts, TOOL_TURN, model=NEXT_MODEL)
                    current = json.loads(sandbox_state.read_text())
                    assert current["State"]["Running"]
                    assert current.get("fixture_generation") == (None if replace else index), config
                # An approved image read must not hold the socket acknowledgement.
                avatar_png = base64.b64decode(
                    (Path(__file__).resolve().parents[1] / "src/settings/icons/apple-touch-icon.png.base64").read_text()
                )
                (gateway_cwd / "data/workspaces/bruce/fixture-avatar.png").write_bytes(avatar_png)
                snapshot = json.dumps({
                    "source_agent": "bruce", "path": "fixture-avatar.png",
                    "sha256": hashlib.sha256(avatar_png).hexdigest(),
                })
                with sqlite3.connect(db) as conn:
                    outbox = conn.execute(
                        "INSERT INTO outbox(agent_id,channel,thread,text,state,receipt) "
                        "VALUES ('bruce','D1','99.0','Approval requested: avatar','sent','99.1')"
                    ).lastrowid
                    avatar_approval = conn.execute(
                        "INSERT INTO config_approvals(outbox_id,channel,thread,previous,proposed,"
                        "setting_key,label,target_agent) VALUES (?,'D1','99.0','null',?,"
                        "'agent_avatar','avatar','bruce')",
                        (outbox, snapshot),
                    ).lastrowid
                frames.put({"type": "interactive", "envelope_id": "approve-avatar", "payload": {
                    "type": "block_actions", "team": {"id": "T1"}, "user": {"id": "U1"},
                    "container": {"channel_id": "D1", "thread_ts": "99.0", "message_ts": "99.1"},
                    "actions": [{"action_id": "bruce_approve", "value": str(avatar_approval)}],
                }})
                assert acks.get(timeout=3) == "approve-avatar"
                deadline = time.monotonic() + 5
                while not (gateway_cwd / "fixture-avatar-copy-started").exists():
                    assert time.monotonic() < deadline
                    time.sleep(.025)
                frames.put({"type": "interactive", "envelope_id": "late-avatar-deny", "payload": {
                    "type": "block_actions", "team": {"id": "T1"}, "user": {"id": "U1"},
                    "container": {"channel_id": "D1", "thread_ts": "99.0", "message_ts": "99.1"},
                    "actions": [{"action_id": "bruce_deny", "value": str(avatar_approval)}],
                }})
                assert acks.get(timeout=3) == "late-avatar-deny"
                frames.put({"type": "hello", "envelope_id": "during-avatar-copy"})
                assert acks.get(timeout=3) == "during-avatar-copy"
                with sqlite3.connect(db) as conn:
                    assert not conn.execute("SELECT 1 FROM agent_avatar_images").fetchone()
                (gateway_cwd / "fixture-avatar-copy-release").touch()
                update = sent.get(timeout=8)
                assert "Approved change to avatar" in update["text"], update
                seen = approval_result("99.0", "Slack decision=approved, state=approved", NEXT_MODEL)
                with sqlite3.connect(db) as conn:
                    assert conn.execute("SELECT png FROM agent_avatar_images").fetchone() == (avatar_png,)
                    assert not conn.execute("SELECT 1 FROM avatar_approval_jobs").fetchone()
                (gateway_cwd / "fixture-avatar-copy-started").unlink()
                (gateway_cwd / "fixture-avatar-copy-release").unlink()
                with sqlite3.connect(db) as conn:
                    outbox = conn.execute(
                        "INSERT INTO outbox(agent_id,channel,thread,text,state,receipt) "
                        "VALUES ('bruce','D1','98.0','Approval requested: avatar','sent','98.1')"
                    ).lastrowid
                    failed_approval = conn.execute(
                        "INSERT INTO config_approvals(outbox_id,channel,thread,previous,proposed,"
                        "setting_key,label,target_agent,originating_turn) VALUES (?,'D1','98.0',?,?,"
                        "'agent_avatar','avatar','bruce',729)",
                        (outbox, snapshot, snapshot.replace("fixture-avatar.png", "fixture-avatar-failure.png")),
                    ).lastrowid
                frames.put({"type": "interactive", "envelope_id": "approve-unreadable-avatar", "payload": {
                    "type": "block_actions", "team": {"id": "T1"}, "user": {"id": "U1"},
                    "container": {"channel_id": "D1", "thread_ts": "98.0", "message_ts": "98.1"},
                    "actions": [{"action_id": "bruce_approve", "value": str(failed_approval)}],
                }})
                assert acks.get(timeout=3) == "approve-unreadable-avatar"
                deadline = time.monotonic() + 5
                while not (gateway_cwd / "fixture-avatar-copy-started").exists():
                    assert time.monotonic() < deadline
                    time.sleep(.025)
                (gateway_cwd / "fixture-avatar-copy-release").touch()
                update = sent.get(timeout=8)
                assert "could not copy the verified PNG" in update["text"], update
                seen = approval_result("98.0", "Slack decision=approved, state=stale", NEXT_MODEL)
                assert any(
                    f"stage=read outcome=subprocess_failed turn=729 approval={failed_approval}" in line
                    and 'exit_code=Some(125) incomplete=false stderr="fixture-approval-workspace-read-failed' in line
                    for line in gateway_log.read_text().splitlines()
                )
                with sqlite3.connect(db) as conn:
                    assert conn.execute("SELECT png FROM agent_avatar_images").fetchone() == (avatar_png,)
                    assert not conn.execute("SELECT 1 FROM avatar_approval_jobs").fetchone()
            else:
                seen = result("D1", "62.0", "The gateway restarted while this turn was running.",
                              model=NEXT_MODEL, answer="Finished after gateway restart.")
                with sqlite3.connect(db) as conn:
                    conn.execute("""
                        CREATE TRIGGER reject_status_intent BEFORE INSERT ON working_sessions
                        WHEN NEW.thread = '63.0'
                        BEGIN SELECT RAISE(ABORT, 'fixture private error'); END
                    """)
                send(frame("status-intent-failure", "D1", "im", "63.0", "Test status failure", user="U1"))
                deadline = time.monotonic() + 8
                while True:
                    logs = gateway_log.read_text()
                    if "stage=record_status_intent outcome=database_error" in logs:
                        assert "channel=D1 thread_ts=63.0 sqlite_code=Some(ConstraintViolation)" in logs
                        assert "fixture private error" not in logs
                        break
                    assert time.monotonic() < deadline, logs[-2000:]
                    time.sleep(.02)
                result("D1", "63.0", "Test status failure", model=NEXT_MODEL)
            if launch != "after_crash":
                thread = "61.0" if launch == "initial" else "62.0"
                send(frame("restart-" + launch, "D1", "im", thread, "Wait for gateway restart", user="U1"))
                deadline = time.monotonic() + 8
                while len(codex_log.read_text().splitlines()) == seen:
                    assert time.monotonic() < deadline
                    time.sleep(.02)
                seen += 1
                assert sent.empty()
        finally:
            frames.put(None)
            if launch == "after_shutdown":
                proc.kill()
            else:
                proc.terminate()
            proc.wait(timeout=5)
        if launch != "after_crash":
            with sqlite3.connect(db) as conn:
                assert conn.execute("SELECT state FROM updates WHERE thread=?", (thread,)).fetchone() == ("running",)
                assert conn.execute("SELECT count(*) FROM outbox WHERE thread=?", (thread,)).fetchone() == (0,)
    agent_state = Path(db).parent / "agents" / "secondary"
    primary_instructions = gateway_cwd / "AGENTS.md"
    primary_instructions.write_text("Primary fixture persona")
    secondary_instructions = gateway_cwd / "data/workspaces/secondary/AGENTS.md"
    secondary_instructions.parent.mkdir(parents=True, exist_ok=True)
    secondary_instructions.write_text("Secondary fixture persona")
    env.pop("BRUCE_TEST_CODEX_HOME")
    env.update(CODEX_HOME=str(codex_home), BRUCE_AGENT_ID="bruce",
               BRUCE_SANDBOX_IMAGE="fixture-sandbox:deployment")
    with sqlite3.connect(db) as conn:
        conn.execute("INSERT INTO settings VALUES (?, ?)",
                     ("additional_instructions", "Shared fixture instructions"))
    with gateway_log.open("ab") as stderr:
        proc = subprocess.Popen([binary], env=env, cwd=gateway_cwd, stderr=stderr)
    try:
        assert connections.get(timeout=8)
        with sqlite3.connect(db) as conn:
            conn.execute("INSERT INTO registered_agents VALUES ('secondary')")
            conn.execute("""INSERT INTO integration_accounts (service,endpoint,account,secret,all_agents,label)
                VALUES ('gateway_slack','https://slack.com/api','fixture-secondary',?,0,NULL)""",
                (json.dumps({"kind": "password", "username": "xapp-secondary", "password": "secondary-bot"}),))
            conn.execute("INSERT INTO integration_account_grants VALUES ('gateway_slack','https://slack.com/api','fixture-secondary','secondary')")
            conn.execute("INSERT INTO slack_bindings VALUES ('secondary','T2','A2','fixture-secondary')")
            conn.execute("INSERT INTO agent_settings VALUES ('secondary','slack_allowed_users',?)", (json.dumps(["U2"]),))
        assert secondary_connections.get(timeout=8)
        send(frame("shared-id", "D1", "im", "20.0", "ping", user="U1"))
        reply = sent.get(timeout=8)
        assert (reply["channel"], reply["thread_ts"]) == ("D1", "20.0")

        def send_secondary(event):
            event["payload"]["team_id"] = "T2"
            secondary_frames.put(event)
            assert secondary_acks.get(timeout=8) == event["envelope_id"]

        send_secondary(frame("unauthorized", "D2", "im", "20.0", "ping", user="U1"))
        send_secondary(frame("unauthorized-channel", "C2", "channel", "20.0", "ping", user="U1"))
        send_secondary(frame("unconfigured-channel", "C2", "channel", "20.0", "ping", user="U3"))
        send_secondary(frame("shared-id", "D2", "im", "20.0", "ping", user="U2"))
        reply = secondary_sent.get(timeout=8)
        assert (reply["channel"], reply["thread_ts"], reply["text"]) == (
            "D2", "20.0", "Bruce 2.0 is running.",
        )
        with sqlite3.connect(db) as conn:
            assert conn.execute("SELECT agent_id FROM inbox WHERE id='shared-id' ORDER BY agent_id").fetchall() == [("bruce",), ("secondary",)]
            assert not (agent_state / "gateway.sqlite").exists()
            assert conn.execute("SELECT value FROM agent_settings WHERE agent_id='secondary' AND key='model'").fetchone() is None
        assert saved_model() == (NEXT_MODEL,)

        sandbox_state = docker_log.with_name("secondary-sandbox.json")
        assert not sandbox_state.exists(), "sandbox should be created on first use"
        send_secondary(frame("codex-turn", "D2", "im", "21.0", "Shared Codex login", user="U2"))
        reply = secondary_sent.get(timeout=8)
        assert (reply["channel"], reply["thread_ts"], reply["text"]) == (
            "D2", "21.0", "echo: Shared Codex login",
        )
        send(frame("primary-codex", "D1", "im", "21.0", "Primary Codex login", user="U1"))
        assert sent.get(timeout=8)["text"] == "echo: Primary Codex login"
        calls = [json.loads(line) for line in codex_log.read_text().splitlines()]
        for prompt, persona, other in [
            ("Shared Codex login", "Secondary fixture persona", "Primary fixture persona"),
            ("Primary Codex login", "Primary fixture persona", "Secondary fixture persona"),
        ]:
            call = next(call for call in reversed(calls) if prompt in call["prompt"])
            assert persona in call["instructions"] and other not in call["instructions"]
            assert "Shared fixture instructions" in call["instructions"]
        sandbox = json.loads(sandbox_state.read_text())
        assert sandbox["Image"] == "sha256:deployment-image"
        assert sandbox["Mounts"] == [{
            "Destination": "/repos", "Type": "bind", "RW": True,
            "Source": str(gateway_cwd / "host-repos/secondary"),
        }]
        assert sandbox["State"]["Running"]
        sandbox["State"]["Running"] = False
        sandbox_state.write_text(json.dumps(sandbox))
        send_secondary(frame("restart-sandbox", "D2", "im", "22.0", TOOL_TURN, user="U2"))
        reply = secondary_sent.get(timeout=8)
        assert (reply["channel"], reply["thread_ts"]) == ("D2", "22.0")
        assert json.loads(sandbox_state.read_text())["State"]["Running"]
        invocations = [json.loads(line)["argv"] for line in docker_log.read_text().splitlines()]
        assert any("secondary-id" in argv for argv in invocations), invocations

        send_secondary(frame("configuration-denied", "D2", "im", "24.5",
                             "Check configuration permission", user="U2"))
        assert secondary_sent.get(timeout=8)["text"] == "Configuration denied."
        assert "component=configuration stage=discover outcome=policy_rejected turn=" in gateway_log.read_text()
        with http.open(f"http://127.0.0.1:{port}/metrics", timeout=2) as response:
            sample = next(line for line in response.read().decode().splitlines()
                          if line.startswith('bruce_gateway_configuration_access_total{outcome="rejected"} '))
            assert int(sample.rsplit(" ", 1)[1]) > 0
        with sqlite3.connect(db) as conn:
            conn.execute("INSERT INTO agent_settings VALUES ('secondary','tool_policies',?)",
                         (json.dumps({"configuration": {"decision": "allow"}}),))

        send_secondary(frame("set-slack-users", "D2", "im", "25.0", "Set Slack allowed users", user="U2"))
        card = secondary_sent.get(timeout=8)
        approval = card["blocks"][1]["elements"][0]["value"]
        assert secondary_sent.get(timeout=8)["text"] == "Slack allowed users pending approval."
        with sqlite3.connect(db) as conn:
            assert json.loads(conn.execute("SELECT value FROM agent_settings WHERE agent_id='secondary' AND key='slack_allowed_users'").fetchone()[0]) == ["U2"]
        secondary_frames.put({"type": "interactive", "envelope_id": "approve-slack-users", "payload": {
            "type": "block_actions", "team": {"id": "T2"}, "user": {"id": "U2"},
            "channel": {"id": "D2"}, "message": {"thread_ts": "25.0", "ts": "10.1"},
            "actions": [{"action_id": "bruce_approve", "value": approval}]}})
        assert secondary_acks.get(timeout=8) == "approve-slack-users"
        assert secondary_sent.get(timeout=8)["text"].startswith("Approved change to Slack allowed users (agent secondary).")
        followup = secondary_sent.get(timeout=8)
        assert (followup["thread_ts"], followup["text"]) == ("25.0", "Received the approval result.")
        with sqlite3.connect(db) as conn:
            raw, = conn.execute("SELECT value FROM agent_settings WHERE agent_id='secondary' AND key='slack_allowed_users'").fetchone()
            assert json.loads(raw) == ["U2", "U3", "U4"]
        for user, channel, kind in [("U3", "D3", "im"), ("U4", "G2", "group"),
                                    ("U2", "C2", "channel")]:
            send_secondary(frame("allowed-" + user, channel, kind, "23.0", "ping", user=user))
            reply = secondary_sent.get(timeout=8)
            assert (reply["channel"], reply["thread_ts"]) == (channel, "23.0")
        send_secondary(frame("denied-default-operator", "C2", "channel", "24.0", "ping", user="U1"))
        send_secondary(frame("denied-dm", "D4", "im", "24.0", "ping", user="U5"))
        send_secondary(frame("denied-channel", "C2", "channel", "24.0", "ping", user="U5"))
        with sqlite3.connect(db) as conn:
            assert conn.execute("SELECT id FROM inbox WHERE agent_id='secondary' AND id LIKE 'denied-%'").fetchall() == []
        send(frame("isolated-dm", "D3", "im", "23.0", "ping", user="U3"), ignored=True)
        send(frame("unlisted-channel", "C1", "channel", "24.0", "ping", user="U5"), ignored=True)
        send(frame("allowed-default-dm", "D5", "im", "24.0", "ping", user="U2"))
        assert (reply := sent.get(timeout=8))["thread_ts"] == "24.0" and reply["channel"] == "D5"
    finally:
        frames.put(None)
        secondary_frames.put(None)
        proc.terminate()
        assert proc.wait(timeout=5) == 0
    assert not sent.qsize() and not secondary_sent.qsize()

    fixture.shutdown()

print("PASS: native Socket Mode ack and reconnect, public/private messages, redelivery, thread isolation, restart, Agent Sessions Stop, Codex turns, allowlisted model configuration and fake Docker exec")

print("PASS: configured Slack agents use separate app and bot tokens, member lists, inboxes and settings")
