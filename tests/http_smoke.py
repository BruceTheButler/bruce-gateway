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
    db = str(pathlib.Path(tmp) / "state.sqlite")
    install_fake_docker(pathlib.Path(tmp), db)
    (pathlib.Path(tmp) / "fixture-create-conflict").touch()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    (pathlib.Path(tmp) / "slack-fixture.json").write_text(json.dumps({
        "signing_secret": "smoke-secret", "bot_token": "fixture",
        "workspace": "T1", "user": "U1",
    }))
    env = dict(os.environ,
               PATH=tmp, FIXTURE_DOCKER_LOG=str(pathlib.Path(tmp) / "docker.jsonl"),
               HOSTNAME="fixture-gateway",
               BRUCE_REPOS_ROOT=str(pathlib.Path(tmp) / "repo-storage"),
               BRUCE_TEST_SLACK_PORT=str(port), BRUCE_DB=db, BRUCE_BIND=f"127.0.0.1:{port}")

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
        log_path = pathlib.Path(tmp) / "gateway.stderr"
        with log_path.open("w") as log:
            proc = subprocess.Popen([sys.argv[1]], env=env, cwd=tmp, stderr=log)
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
                            "event": {"type": "message", "user": "U2", "channel": "D1", "channel_type": "im",
                                      "ts": "1.0", "text": "ping"}})[0] == 200
            with sqlite3.connect(db) as conn:
                assert conn.execute("select count(*) from inbox").fetchone() == (0,)
                if not restart:
                    conn.execute("insert into outbox(agent_id,channel,thread,text,state) values ('bruce','D1','1.0','fixture','sending')")
                else:
                    assert conn.execute("select state from outbox").fetchone() == ("unknown",)
            with opener.open(base + "/metrics", timeout=2) as response:
                assert response.headers.get_content_type() == "text/plain"
                metrics = response.read().decode()
            assert '# TYPE bruce_gateway_build_info gauge' in metrics
            assert any(line.startswith('bruce_gateway_build_info{version="')
                       and line.endswith('"} 1') for line in metrics.splitlines())
            assert 'bruce_gateway_http_requests_total{method="POST",route="/slack/events",status="401"} 1' in metrics
            assert 'bruce_gateway_http_request_duration_seconds_count{method="POST",route="/slack/events"} 3' in metrics
            assert 'bruce_gateway_http_requests_in_flight 0' in metrics
            assert 'bruce_gateway_queue_metrics_up 1' in metrics
            assert 'bruce_gateway_mcp_discovery_total{outcome="partial"} 0' in metrics
            assert 'bruce_gateway_mcp_discovery_duration_seconds_count{outcome="partial"} 0' in metrics
            for outcome in ("success", "failure", "timeout"):
                assert f'bruce_gateway_codex_subagent_runs_total{{outcome="{outcome}"}} 0' in metrics
            assert "bruce_gateway_automation_completed_removed_total 0" in metrics
            for outcome in ("enqueued", "failure"):
                assert f'bruce_gateway_automation_dispatch_total{{outcome="{outcome}"}} 0' in metrics
            for transport in ("http", "https_git"):
                for outcome in ("success", "failure"):
                    assert f'bruce_gateway_credential_requests_total{{outcome="{outcome}",transport="{transport}"}} 0' in metrics
            assert 'bruce_gateway_turns{state="queued"} 0' in metrics
            state = "unknown" if restart else "sending"
            assert f'bruce_gateway_outbox_messages{{state="{state}"}} 1' in metrics
            assert 'bruce_gateway_voice_active_sessions 0' in metrics
            assert 'bruce_gateway_voice_starts_total{outcome="failure"} 0' in metrics
            assert 'bruce_gateway_voice_start_duration_seconds_count 0' in metrics
            assert 'bruce_gateway_websocket_active_sessions 0' in metrics
            assert 'bruce_gateway_websocket_operations_total{operation="connect",outcome="failure"} 0' in metrics
            assert 'bruce_gateway_websocket_operation_duration_seconds_count{operation="receive",outcome="success"} 0' in metrics
            assert 'process_start_time_seconds ' in metrics
            if restart:
                with sqlite3.connect(db) as conn:
                    conn.execute("INSERT INTO automation_jobs"
                                 "(agent_id,definition,channel,thread,enabled,next_due) "
                                 "VALUES ('bruce','invalid definition','D1','1.0',1,0)")
                    conn.execute("INSERT INTO outbox(agent_id,channel,thread,text,slack_post_params) "
                                 "VALUES ('bruce','D1','1.0','invalid stored post','[]')")
                    conn.execute("INSERT INTO updates(id,agent_id,channel,thread,request,state) "
                                 "VALUES (101,'bruce','D1','1.0','Upload fixture','answered')")
                    conn.execute("INSERT INTO automation_runs(id,job_id,destination) VALUES (101,1,'C2')")
                    conn.execute("INSERT INTO outbox(agent_id,channel,thread,text,automation_run,slack_upload_params) "
                                 "VALUES ('bruce','C2','','',101,'{}')")
                deadline = time.monotonic() + 5
                while True:
                    with opener.open(base + "/metrics", timeout=2) as response:
                        metrics = response.read().decode()
                    if ('bruce_gateway_automation_dispatch_total{outcome="failure"} 1' in metrics
                            and 'bruce_gateway_outbox_messages{state="failed"} 2' in metrics):
                        break
                    assert time.monotonic() < deadline, metrics
                    time.sleep(.05)
                with sqlite3.connect(db) as conn:
                    conn.execute("CREATE TRIGGER block_automation_cleanup BEFORE DELETE ON automation_jobs "
                                 "BEGIN SELECT RAISE(ABORT, 'private fixture payload'); END")
                    conn.execute("INSERT INTO automation_jobs"
                                 "(agent_id,definition,channel,thread,enabled,last_turn) "
                                 "VALUES ('bruce','{}','D1','1.0',1,101)")
                deadline = time.monotonic() + 5
                while True:
                    logs = log_path.read_text()
                    if "component=automation stage=remove_completed outcome=database_error" in logs:
                        assert "private fixture payload" not in logs
                        break
                    assert time.monotonic() < deadline, logs
                    time.sleep(.05)
                with sqlite3.connect(db) as conn:
                    assert conn.execute("SELECT COUNT(*) FROM automation_jobs").fetchone() == (2,)
                    conn.execute("DROP TRIGGER block_automation_cleanup")
                deadline = time.monotonic() + 5
                while True:
                    with opener.open(base + "/metrics", timeout=2) as response:
                        metrics = response.read().decode()
                    if "bruce_gateway_automation_completed_removed_total 1" in metrics:
                        break
                    assert time.monotonic() < deadline, metrics
                    time.sleep(.05)
                with sqlite3.connect(db) as conn:
                    scripts = [
                        """
                        const result = await tool("authenticated_http", {action: "list"});
                        if (!Array.isArray(result.connections)) throw Error("missing connections");
                        if (!tool("unregistered__fixture", {}).error) throw Error("unexpected grant");
                        const read = tool("read_workspace_file", {path: "../fixture"});
                        if (read.error !== "invalid_relative_path") throw Error("workspace read missing");
                        const write = tool("write_workspace_file", {
                            path: "fixture", base64: "fixture-private-body!"
                        });
                        if (write.error !== "invalid_base64") throw Error("workspace write missing");
                        const data = "AQID".repeat(1000000);
                        const saved = tool("write_workspace_file", {path: "photo", base64: data});
                        if (!saved.ok || saved.byte_count !== 3000000) throw Error("photo write failed");
                        const photo = tool("read_workspace_file", {path: "photo", encoding: "base64"});
                        if (!photo.ok || photo.base64 !== data) throw Error("photo round trip failed");
                        const outage = tool("write_workspace_file", {path: "fixture-docker-failure", text: "fixture-private-file-body"});
                        if (outage.error !== "docker_daemon_unreachable") throw Error("docker failure missing");
                        const readOutage = tool("read_workspace_file", {path: "fixture-docker-failure", encoding: "base64"});
                        if (readOutage.error !== "docker_daemon_unreachable") throw Error("docker read failure missing");
                        const marker = tool("write_workspace_file", {path: "fixture-provision-outage", text: "marker"});
                        if (!marker.ok) throw Error("provisioning fixture setup failed");
                        const failedProvision = tool("read_workspace_file", {path: "photo", encoding: "base64"});
                        if (failedProvision.error !== "sandbox_execution_failed") throw Error("provisioning failure missing");
                        """,
                        'await Promise.resolve(); throw new Error("fixture script exception");',
                    ]
                    for script in scripts:
                        definition = json.dumps({
                            "name": "Script fixture",
                            "script": script,
                            "schedule": {"kind": "once", "at": "2000-01-01T00:00:00Z"},
                        })
                        conn.execute(
                            "INSERT INTO automation_jobs "
                            "(agent_id,definition,channel,thread,enabled,next_due) "
                            "VALUES ('bruce',?,'D1','1.0',1,0)", (definition,))
                deadline = time.monotonic() + 5
                while True:
                    with opener.open(base + "/metrics", timeout=2) as response:
                        metrics = response.read().decode()
                    if all(f'bruce_gateway_automation_script_runs_total{{outcome="{outcome}"}} 1'
                           in metrics for outcome in ("completed", "failed")):
                        break
                    assert time.monotonic() < deadline, (metrics, log_path.read_text())
                    time.sleep(.05)
                with sqlite3.connect(db) as conn:
                    failure, = conn.execute(
                        "SELECT u.id FROM updates u JOIN automation_runs r ON r.id=u.id "
                        "WHERE r.script IS NOT NULL AND u.state='failed'").fetchone()
                logs = log_path.read_text()
                assert f"component=automation stage=script outcome=script_evaluation_failed turn={failure}" in logs
                assert 'bruce_gateway_workspace_file_operations_total{operation="read",outcome="failure"} 3' in metrics
                assert 'bruce_gateway_workspace_file_operations_total{operation="write",outcome="failure"} 2' in metrics
                assert "component=workspace_file stage=write outcome=invalid_base64 turn=" in logs
                assert "fixture-private-body!" not in logs
                assert 'bruce_gateway_workspace_file_operations_total{operation="read",outcome="success"} 1' in metrics
                assert 'bruce_gateway_workspace_file_operations_total{operation="write",outcome="success"} 2' in metrics
                assert "AQID" * 20 not in logs
                assert "fixture-private-file-body" not in logs
                for operation in ("read", "write"):
                    assert any(
                        f"component=workspace_file stage={operation} outcome=subprocess_failed turn=" in line
                        and "turn=- " not in line
                        and 'exit_code=Some(125) incomplete=false stderr="Cannot connect to the Docker daemon: fixture-private-diagnostic' in line
                        for line in logs.splitlines()
                    )
                assert any(
                    "component=sandbox stage=image lookup outcome=docker_rejected turn=" in line
                    and "turn=- " not in line
                    and 'exit_code=Some(125) stderr="fixture-image-inspection-diagnostic' in line
                    for line in logs.splitlines()
                )
                assert any(
                    "component=sandbox stage=creation outcome=concurrent_container_creation turn=" in line
                    and "turn=- " not in line
                    and 'exit_code=Some(125) stderr="container name is already in use: fixture-create-conflict-diagnostic' in line
                    for line in logs.splitlines()
                )
                assert any(
                    "component=sandbox stage=container_lookup outcome=container_missing turn=" in line
                    and "turn=- " not in line
                    and 'exit_code=Some(1) stderr="Error: No such container: bruce-managed-sandbox-bruce' in line
                    for line in logs.splitlines()
                )
                assert "fixture-docker-failure" not in logs
                diagnostic, = (
                    line for line in logs.splitlines()
                    if f"stage=script_evaluate outcome=script_evaluation_failed turn={failure} " in line
                )
                assert 'message=Some("fixture script exception")' in diagnostic, diagnostic
                assert "stack=Some(" in diagnostic and "eval_script:" in diagnostic, diagnostic
        finally:
            proc.kill()
            proc.wait(timeout=5)
print("PASS: loopback HTTP signature, challenge, rejected sender and process-restart recovery")
