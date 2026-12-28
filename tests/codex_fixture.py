"""Fake Codex app-server: JSON-RPC over stdin/stdout, no network or credentials."""
import itertools
import json
import os
import time
import uuid
from pathlib import Path
import sys

DEFAULT_MODEL = "gpt-6.2-sol"
NEXT_MODEL = "fixture-alternate"
LONG_REPLY = "A long reply " + "🌿" * 3100 + " End of reply."
TOOL_TURN = "Exercise sandbox workdirs"
GET_MODEL = "Which model are you using by default?"
LIST_MODELS = "Which Codex models can I choose from?"
SET_MODEL = f"Could you use {NEXT_MODEL} as your default for future turns?"
UNKNOWN_MODEL = "Could you use not-in-the-catalog as your default for future turns?"
TOOL_CASES = [
    ({"command": "pwd"}, "/workspace", 0),
    ({"command": "pwd", "workdir": None}, "/workspace", 0),
    ({"command": "printf '%s' 'two words'; exit 7", "workdir": "sub dir"},
     "/workspace/sub dir", 7),
    ({"command": "pwd", "workdir": "/tmp", "timeout_seconds": 600}, "/tmp", 0),
    ({"command": "pwd", "timeout_seconds": 0}, "/workspace", 0),
] + [({"command": f"echo step {i}"}, "/workspace", 0) for i in range(5)]


def message(**fields):
    print(json.dumps(fields), flush=True)


def reply(request, **result):
    message(id=request["id"], result=result)


def serve():
    assert "app-server" in sys.argv[1:], sys.argv
    assert not any(os.environ.get(key) for key in ("OPENAI_API_KEY", "CODEX_API_KEY")), (
        "fixture must not receive API credentials"
    )
    assert any(sys.argv[i:i + 2] == ["--disable", "multi_agent"]
               for i in range(len(sys.argv) - 1)), sys.argv
    worker = "features.image_generation=true" in sys.argv
    assert "skills.bundled.enabled=false" in sys.argv
    assert worker or "features.image_generation=false" in sys.argv
    requests = iter(sys.stdin)
    threads = {}
    ids = itertools.count(1)
    sessions = Path(os.environ["CODEX_HOME"])
    initialized = False
    catalog_read = False

    def catalog(request):
        nonlocal catalog_read
        catalog_read = True
        reply(request, data=[{"id": name, "model": name} for name in (DEFAULT_MODEL, NEXT_MODEL)],
              nextCursor=None)

    for line in requests:
        request = json.loads(line)
        method = request["method"]
        params = request.get("params") or {}
        if method == "initialize":
            assert params["capabilities"]["experimentalApi"] is True, request
            reply(request, userAgent="codex-fixture/1", codexHome=os.environ["CODEX_HOME"],
                  platformFamily="unix", platformOs="linux")
        elif method == "initialized":
            initialized = True
        elif method == "account/read":
            assert initialized
            reply(request, account={"type": "chatgpt", "email": "example@example.invalid",
                                    "planType": "plus"}, requiresOpenaiAuth=True)
        elif method == "model/list":
            assert initialized
            catalog(request)
        elif method == "config/read":
            assert initialized
            reply(request, config={"chatgpt_base_url": "https://chatgpt.com/backend-api/"},
                  origins={}, layers=None)
        elif method == "thread/start":
            assert initialized
            for tool in params["dynamicTools"]:
                assert isinstance(tool.get("inputSchema"), dict), tool["name"]
            guidance = params["developerInstructions"]
            delegated = not worker and params["ephemeral"]
            if worker:
                assert params["ephemeral"] is True and params["dynamicTools"] == [], params
            else:
                assert "Generate and edit raster images using Bruce's image_gen tool." in guidance
            if not worker:
                assert "For the final chat reply delivered to Slack" in guidance, params
                assert "not files, tool arguments, or other artifacts" in guidance, params
            thread_id = f"fixture-thread-{uuid.uuid4()}"
            threads[thread_id] = params
            assert params["environments"] == [] and params["ephemeral"] is (worker or delegated), params
            assert params["sandbox"] == "read-only" and params["approvalPolicy"] == "never", params
            reply(request, thread={"id": thread_id, "environments": []}, model=params["model"],
                  modelProvider="openai", approvalPolicy="never",
                  sandbox={"type": "readOnly", "networkAccess": False})
        elif method == "thread/resume":
            assert initialized and params["excludeTurns"] is True, request
            assert params["sandbox"] == "read-only" and params["approvalPolicy"] == "never", params
            thread_id = params["threadId"]
            path = sessions / f"{thread_id}.json"
            if not path.exists():
                message(id=request["id"], error={"code": -32600, "message": "fixture-private-error"})
                continue
            threads[thread_id] = json.loads(path.read_text())
            threads[thread_id].update(params)
            reply(request, thread={"id": thread_id, "turns": []}, model=params["model"],
                  modelProvider="openai", approvalPolicy="never",
                  sandbox={"type": "readOnly", "networkAccess": False})
        elif method == "turn/start":
            assert params["environments"] == [] and params["approvalPolicy"] == "never", params
            assert params["sandboxPolicy"] == {"type": "readOnly", "networkAccess": False}, params
            thread_id = params["threadId"]
            turn_id = f"fixture-turn-{next(ids)}"
            thread = threads[thread_id]
            model = params.get("model") or thread.get("model")
            assert model in (DEFAULT_MODEL, NEXT_MODEL), (params, thread)
            prompt = "\n".join(item["text"] for item in params["input"] if item["type"] == "text")
            if not thread.get("ephemeral", False) or prompt == "Run the automation fixture":
                with Path(os.environ["FIXTURE_CODEX_LOG"]).open("a") as log:
                    log.write(json.dumps({"model": model, "prompt": prompt,
                                          "instructions": thread["developerInstructions"],
                                          "thread_id": thread_id, "resumed": "threadId" in thread}) + "\n")
            reply(request, turn={"id": turn_id, "items": [], "status": "inProgress"})
            if worker:
                assert "paint a magpie" in prompt and "Transparent background requested: true" in prompt, prompt
                folder = sessions / "generated_images" / thread_id
                folder.mkdir(parents=True)
                path = folder / "worker.png"
                if "outside" in prompt:
                    outside = sessions / "outside.png"
                    outside.write_bytes(b"\x89PNG\r\n\x1a\nfixture outside permitted directory")
                    path.symlink_to(outside)
                else:
                    path.write_bytes(b"\x89PNG\r\n\x1a\nfixture image")
                item = {"type": "imageGeneration", "id": "worker-image", "status": "completed",
                        "savedPath": str(path), "result": ""}
                message(method="item/completed", params={"threadId": thread_id,
                        "turnId": turn_id, "item": item})
                message(method="turn/completed", params={"threadId": thread_id,
                        "turn": {"id": turn_id, "items": [], "status": "completed"}})
                continue
            if prompt in ("Wait for Slack Stop", "Wait for gateway restart"):
                continue
            tools = {item["name"]: item for item in thread.get("dynamicTools", [])}

            def call(tool, arguments):
                assert tool in tools, tools
                call_id = f"fixture-call-{next(ids)}"
                message(id=call_id, method="item/tool/call",
                        params={"threadId": thread_id, "turnId": turn_id,
                                "callId": call_id, "namespace": None, "tool": tool,
                                "arguments": arguments})
                for reply_line in requests:
                    response = json.loads(reply_line)
                    if response.get("method") == "model/list":
                        catalog(response)
                        continue
                    assert response["id"] == call_id, response
                    break
                else:
                    raise EOFError(f"gateway did not reply to {tool}")
                content, = response["result"]["contentItems"]
                assert content["type"] == "inputText", response
                return json.loads(content["text"])

            answer = "echo: " + prompt
            # Identify the user request without conflating it with any injected history.
            for text in (GET_MODEL, LIST_MODELS, SET_MODEL, UNKNOWN_MODEL, TOOL_TURN,
                         "<@U98> Tagged public post", "Bruce, please help", "Sibling post", "Private channel",
                         "private owner context", "First turn with the new model", "Follow up"):
                if text in prompt:
                    answer = "echo: " + text
                    break
            if "Follow up" in prompt:
                answer = "echo: Follow up"
            latest = prompt.rsplit("\n\nLatest user request:\n", 1)[-1]
            if latest == "Private channel":
                answer = LONG_REPLY
            elif latest.startswith("Gateway approval result"):
                assert "Slack decision=" in latest, latest
                answer = "Received the approval result."
            elif latest.startswith("The gateway restarted while this turn was running."):
                assert "Wait for gateway restart" in latest, latest
                answer = "Finished after gateway restart."
            elif prompt == "Learn a checkout path":
                thread["checkout_checkpoint"] = call(
                    "sandbox_exec", {"command": "pwd", "workdir": "sub dir"})["stdout"].removeprefix("fake stdout: ").strip()
                answer = "I found the checkout."
            elif prompt == "Where was the checkout?":
                answer = thread["checkout_checkpoint"]
            elif prompt.endswith("Latest user request:\nRecover the checkout path"):
                assert "/workspace/sub dir" in prompt, prompt
                answer = "/workspace/sub dir"
            elif prompt == "Schedule the automation fixture":
                job = call("automation", {"action": "create", "definition": {
                    "name": "Smoke automation", "prompt": "Run the automation fixture",
                    "schedule": {"kind": "once", "at": "2090-01-01T00:00:00Z"},
                    "delivery": {"kind": "new_message", "channel": "C3"},
                }})
                assert job["id"] and job["definition"]["delivery"]["channel"] == "C3", job
                answer = "Automation saved."
            elif prompt == "Run the saved automation now":
                jobs = call("automation", {"action": "list"})["automations"]
                assert len(jobs) == 1, jobs
                missing = call("automation", {"action": "run", "id": -1})
                assert missing == {"error": "Automation not found."}, missing
                queued = call("automation", {"action": "run", "id": jobs[0]["id"]})
                assert queued["state"] == "queued", queued
                answer = "Automation queued."
            elif prompt == "Run the automation fixture":
                instructions = thread["developerInstructions"]
                assert 'Trusted scheduled Slack delivery: {"channel":"C3","mode":"new_message"}' in instructions, instructions
                assert '("D1", "48.0")' not in instructions, instructions
                post = call("slack_api", {"method": "chat.postMessage",
                                           "params": {"text": "Scheduled check started."}})
                assert post["ok"] and post["channel"] == "C3", post
                release = Path(os.environ["FIXTURE_CODEX_LOG"]).with_name("automation-finish")
                deadline = time.monotonic() + 8
                while not release.exists():
                    assert time.monotonic() < deadline, "test did not release scheduled turn"
                    time.sleep(.02)
                answer = "Scheduled check complete."
            elif prompt == "Check configuration permission":
                assert "configuration" not in tools, tools
                answer = "Configuration denied."
            elif prompt == "Set Slack allowed users":
                result = call("configuration", {"action": "get", "key": "slack_allowed_users"})
                assert result["value"] == ["U2"], result
                result = call("configuration", {"action": "propose", "key": "slack_allowed_users",
                                                "value": ["U2", "U3", "U4"]})
                assert result["value"] == ["U2", "U3", "U4"] and result["approval_id"], result
                answer = "Slack allowed users pending approval."
            elif GET_MODEL in prompt:
                result = call("configuration", {"action": "get", "key": "model"})
                assert result["key"] == "model" and result["value"] == DEFAULT_MODEL, result
                answer = "current model: " + result["value"]
            elif LIST_MODELS in prompt:
                result = call("configuration", {"action": "list"})
                setting = next(setting for setting in result["settings"] if setting["key"] == "model")
                values = setting["value_schema"]
                assert catalog_read and values == {"type": "string", "enum": [DEFAULT_MODEL, NEXT_MODEL]}, result
                answer = "available models: " + ", ".join(values["enum"])
            elif SET_MODEL in prompt or UNKNOWN_MODEL in prompt:
                unknown = UNKNOWN_MODEL in prompt
                result = call("configuration", {"action": "propose", "key": "model",
                                                     "value": "not-in-the-catalog" if unknown else NEXT_MODEL})
                if "error" in result:
                    assert unknown and "exact model ID" in result["error"], result
                    answer = "model change refused: unknown model"
                else:
                    assert not unknown and catalog_read and result["value"] == NEXT_MODEL, result
                    assert result["status"].startswith("pending Slack approval"), result
                    answer = "approval requested: " + NEXT_MODEL
            elif latest.startswith("Exercise image wrapper"):
                brief = "paint a magpie"
                if latest.endswith("reject"):
                    brief += " outside"
                result = call("image_gen", {"prompt": brief, "transparent_background": True})
                if latest.endswith("reject"):
                    assert result == {"ok": False, "error": "an image was generated but could not be saved in the workspace"}, result
                    answer = "Blocked image outside permitted directory"
                else:
                    assert result["ok"] and result["path"].startswith("/workspace/bruce-image-"), result
                    answer = "Image saved in workspace"
            elif prompt == "Exercise project subagent":
                args = {"task": "Review fixture diff", "workdir": "/workspace/fixture-review",
                        "agent": "guidelines-reviewer", "scopes": ["src"]}
                result = call("run_subagent", args)
                assert result == {"ok": True, "answer": "Reviewed fixture."}, result
                result = call("run_subagent", {"task": "Exercise inherited tools"})
                assert result == {"ok": True, "answer": "Inherited tools worked."}, result
                result = call("run_subagent", {"task": "Exercise narrowed delegation", "tools": ["run_subagent"]})
                assert result == {"ok": True, "answer": "Nested access stayed narrow."}, result
                result = call("run_subagent", dict(args, task="Attempt forbidden child tool"))
                assert result == {"ok": False, "stage": "turn", "error": "tool_not_granted_or_repeated"}, result
                answer = "Project reviewer and inherited tools worked."
            elif prompt == "Review fixture diff":
                for expected in ("Fixture repository instructions", "Fixture scoped instructions",
                                 "Fixture reviewer instructions"):
                    assert expected in thread["developerInstructions"], thread
                assert set(tools) == {"read_workspace_file"}, tools
                result = call("read_workspace_file", {"path": "AGENTS.md"})
                assert result["ok"] and "Fixture repository instructions" in result["stdout"], result
                answer = "Reviewed fixture."
            elif prompt == "Exercise inherited tools":
                assert {"sandbox_exec", "configuration", "run_subagent", "slack_api"} <= set(tools), tools
                result = call("sandbox_exec", {"command": "fixture-child-sandbox"})
                assert result["ok"] and result["stdout"] == "child ran in sandbox\n", result
                result = call("configuration", {"action": "get", "key": "model"})
                assert result["value"] == NEXT_MODEL, result
                saved = call("write_workspace_file", {"path": "fixture-text", "text": "G'day 🌿"})
                assert saved == {"ok": True, "byte_count": 10}, saved
                result = call("read_workspace_file", {"path": "fixture-text"})
                assert result["ok"] and result["stdout"] == "G'day 🌿", result
                answer = "Inherited tools worked."
            elif prompt == "Exercise narrowed delegation":
                assert set(tools) == {"run_subagent"}, tools
                result = call("run_subagent", {"task": "Do not start", "tools": ["sandbox_exec"]})
                assert result == {
                    "ok": False,
                    "stage": "request",
                    "error": "tool_not_granted",
                    "unavailable_tools": ["sandbox_exec"],
                }, result
                answer = "Nested access stayed narrow."
            elif prompt == "Attempt forbidden child tool":
                assert set(tools) == {"read_workspace_file"}, tools
                message(id=987, method="item/tool/call",
                        params={"threadId": thread_id, "turnId": turn_id, "callId": "forbidden",
                                "tool": "sandbox_exec",
                                "arguments": {"command": "fixture-child-must-not-execute"}})
                assert json.loads(next(requests)).get("error"), "child tool request was not rejected"
                continue
            elif TOOL_TURN in prompt:
                for event, kind in (("item/started", "collabAgentToolCall"),
                                    ("item/completed", "collabAgentToolCall"),
                                    ("item/completed", "subAgentActivity"),
                                    ("item/completed", "fixture-private-future-type")):
                    message(method=event, params={"threadId": thread_id, "turnId": turn_id,
                            "item": {"id": "fixture-notification", "type": kind,
                                     "status": "failed", "detail": "fixture-private-item-detail"}})
                schema = tools["sandbox_exec"]["inputSchema"]
                assert set(schema["properties"]) == {"command", "target", "workdir", "timeout_seconds"}, schema
                assert schema["properties"]["target"]["type"] == "string", schema
                assert schema["required"] == ["command"], schema
                assert schema["properties"]["command"]["type"] == "string", schema
                assert schema["additionalProperties"] is False, schema
                for args, workdir, code in TOOL_CASES:
                    result = call("sandbox_exec", args)
                    assert result == {"ok": code == 0, "exit_code": code,
                                      "stdout": f"fake stdout: {workdir}\n",
                                      "stderr": "fake stderr\n", "truncated": False}, result
            item = {"id": f"fixture-message-{next(ids)}", "type": "agentMessage", "text": answer}
            if prompt == "Unrelated chatter":
                assert '"explicitly_mentioned_bot":false' in thread["developerInstructions"]
                item.update(text="NO_REPLY", phase="final_answer")
                message(method="item/completed", params={"threadId": thread_id, "turnId": turn_id,
                        "item": dict(item, id="quiet-commentary", text="Do not send", phase="commentary")})
            if prompt == "<@U98> Exercise live progress":
                guidance = thread["developerInstructions"]
                assert '"handle":"bruce-test"' in guidance
                assert '"user_id":"U98"' in guidance
                assert '"explicitly_mentioned_bot":true' in guidance
                item["phase"] = "final_answer"
                progress = {"id": "progress-empty", "type": "agentMessage",
                            "text": " ", "phase": "commentary"}
                for event_item in (
                    {"id": "reasoning", "type": "reasoning", "content": ["private"]},
                    progress,
                ):
                    message(method="item/completed",
                            params={"threadId": thread_id, "turnId": turn_id, "item": event_item})
                for index, text in enumerate((
                    "Found the relevant Slack event.",
                    "Verified the update timestamp.",
                    "Verified the update timestamp.",
                    "Checked the first steer.",
                    "Checked the second steer.",
                    "Confirmed the final reply uses a separate post.",
                )):
                    if index in (2, 4):
                        steer = json.loads(next(requests))
                        assert steer["method"] == "turn/steer", steer
                        assert steer["params"] == {
                            "threadId": thread_id, "expectedTurnId": turn_id,
                            "input": [{"type": "text", "text": f"Steer {index}", "textElements": []}],
                        }, steer
                        reply(steer, turnId=turn_id)
                    update = dict(progress, id=f"progress-{index}", text=text)
                    message(method="item/completed",
                            params={"threadId": thread_id, "turnId": turn_id, "item": update})
                    marker = Path(os.environ["FIXTURE_CODEX_LOG"]).with_suffix(f".progress-{index}")
                    deadline = time.monotonic() + 8
                    while not marker.exists():
                        assert time.monotonic() < deadline, "progress did not arrive during the turn"
                        time.sleep(.02)
            steer = None
            if prompt in ("Wait for Slack steer", "Reject Slack steer"):
                steer = json.loads(next(requests))
                assert steer["method"] == "turn/steer", steer
                assert steer["params"] == {
                    "threadId": thread_id, "expectedTurnId": turn_id,
                    "input": [{"type": "text", "text": "Change direction", "textElements": []}],
                }, steer
                if prompt == "Wait for Slack steer":
                    reply(steer, turnId=turn_id)
                    item["text"] = "Steered in the same turn"
            (sessions / f"{thread_id}.json").write_text(json.dumps(thread))
            message(method="item/completed",
                    params={"threadId": thread_id, "turnId": turn_id, "item": item})
            message(method="turn/completed", params={"threadId": thread_id,
                    "turn": {"id": turn_id, "items": [], "status": "completed", "error": None}})
            if prompt == "Reject Slack steer":
                message(id=steer["id"], error={"code": -32600, "message": "fixture-private-error"})
        else:
            raise AssertionError(f"unexpected Codex request: {request}")


if __name__ == "__main__":
    serve()
