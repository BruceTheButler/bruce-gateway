"""Fake Docker CLI for gateway process smoke tests."""
import json
import sqlite3
import sys


def install_fake_docker(gateway_cwd, db):
    workspace = gateway_cwd / "data/workspaces/bruce"
    workspace.mkdir(parents=True)
    (gateway_cwd / "repo-storage").mkdir()
    proxy = gateway_cwd / "proxy-socket"
    proxy.mkdir()
    settings = {"image": "fixture-sandbox:custom", "mounts": [
        {"source": str(gateway_cwd / "host-workspaces/bruce"), "target": "/workspace"},
        {"source": str(gateway_cwd / "host-proxy"), "target": "/proxy", "read_only": True},
    ]}
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        conn.execute("INSERT INTO settings VALUES ('sandbox', ?)", (json.dumps(settings),))
    path = gateway_cwd / "docker"
    path.write_text(f"#!{sys.executable}\n" + """
import json
import os
import sqlite3
import subprocess
from pathlib import Path
import sys

# Execute only the fixed catalog fixture script. Record model commands as argv.
args = sys.argv[1:]
assert args[:2] == ["--host", "unix:///var/run/docker.sock"], args
verb = args[2]
image_ids = {
    "bruce-gateway-sandbox:latest": "sha256:sandbox-image",
    "fixture-sandbox:custom": "sha256:sandbox-image",
    "fixture-sandbox:deployment": "sha256:deployment-image",
    "fixture-sandbox:updated": "sha256:updated-image",
}
if verb == "image":
    marker = Path.cwd() / "data/workspaces/bruce/fixture-provision-outage"
    if marker.exists():
        marker.unlink()
        print("fixture-image-inspection-diagnostic", file=sys.stderr)
        sys.exit(125)
    assert args[3:6] == ["inspect", "--format", "{{.Id}}"], args
    print(image_ids[args[6]])
    sys.exit(0)
if verb == "container" and args[3:5] == ["inspect", "--"]:
    assert args[5:] == [os.environ["HOSTNAME"]], args
    print(json.dumps([{"Mounts": [{
        "Destination": str(Path.cwd() / "data/workspaces"),
        "Type": "bind", "Source": str(Path.cwd() / "host-workspaces"), "RW": True,
    }, {
        "Destination": str(Path.cwd() / "proxy-socket"),
        "Type": "bind", "Source": str(Path.cwd() / "host-proxy"), "RW": False,
    }, {
        "Destination": os.environ["BRUCE_REPOS_ROOT"],
        "Type": "bind", "Source": str(Path.cwd() / "host-repos"), "RW": True,
    }]}]))
    sys.exit(0)
if verb == "container":
    agent = args[4].removeprefix("bruce-managed-sandbox-")
elif verb == "create":
    agent = args[args.index("--name") + 1].removeprefix("bruce-managed-sandbox-")
elif verb in ("start", "rm"):
    agent = args[-1].removesuffix("-id")
else:
    assert verb == "exec", args
    agent = args[args.index("--workdir") + 2].removesuffix("-id")
assert agent in ("bruce", "primary", "secondary"), args
name = f"bruce-managed-sandbox-{agent}"
container = f"{agent}-id"
sandbox_state = Path(os.environ["FIXTURE_DOCKER_LOG"]).with_name(f"{agent}-sandbox.json")
if verb == "container":
    assert args[3:] == ["inspect", name], args
    if not sandbox_state.exists():
        sys.exit(f"Error: No such container: {name}")
    print(json.dumps([json.loads(sandbox_state.read_text())]))
    sys.exit(0)
if verb == "rm":
    assert args[3:] == ["--force", "--volumes", container], args
    sandbox_state.unlink()
    sys.exit(0)
if verb == "create":
    conflict = Path.cwd() / "fixture-create-conflict"
    if conflict.exists():
        conflict.unlink()
        print("container name is already in use: fixture-create-conflict-diagnostic", file=sys.stderr)
        sys.exit(125)
    assert not sandbox_state.exists(), args
    assert args[args.index("--name") + 1] == name
    mounts = [args[i + 1] for i, arg in enumerate(args) if arg == "--mount"]
    assert "--entrypoint" not in args and "--env" not in args, args
    with sqlite3.connect(os.environ["BRUCE_DB"]) as conn:
        row = conn.execute("SELECT value FROM agent_settings WHERE agent_id=? AND key='sandbox'", (agent,)).fetchone()
    settings = json.loads(row[0]) if row else {}
    network = settings.get("network", "none")
    image_id = image_ids[settings.get("image", os.environ.get("BRUCE_SANDBOX_IMAGE", "bruce-gateway-sandbox:latest"))]
    assert args[args.index("--network") + 1] == network, args
    assert args[-1] == image_id, args
    expected = []
    for mount in settings.get("mounts", []):
        mode = ",readonly" if mount.get("read_only") else ""
        expected.append(f"type=bind,source={mount['source']},target={mount['target']}{mode}")
    expected.append(f"type=bind,source={Path.cwd() / 'host-repos' / agent},target=/repos")
    assert (Path(os.environ["BRUCE_REPOS_ROOT"]) / agent).is_dir()
    assert mounts == expected, args
    if agent == "bruce" and os.environ.get("FIXTURE_EXISTING_WORKSPACE"):
        existing = Path.cwd() / "data/workspaces/bruce/existing.txt"
        assert existing.read_text() == "existing workspace file"
    actual = []
    for mount in mounts:
        fields = dict(part.split("=", 1) for part in mount.split(",") if "=" in part)
        actual.append({"Destination": fields["target"], "Type": fields["type"],
                       "Source": fields["source"], "RW": not mount.endswith(",readonly")})
    labels = dict(args[i + 1].split("=", 1) for i, arg in enumerate(args) if arg == "--label")
    assert args[args.index("--user") + 1] == "1000:1000"
    sandbox_state.write_text(json.dumps({
        "Id": container, "Image": image_id,
        "Config": {"Labels": labels}, "Mounts": actual,
        "HostConfig": {"NetworkMode": network}, "State": {"Running": False},
    }))
    print(container)
    sys.exit(0)
if verb == "start":
    assert args[3:] == [container], args
    sandbox = json.loads(sandbox_state.read_text())
    assert not sandbox["State"]["Running"], args
    sandbox["State"]["Running"] = True
    sandbox_state.write_text(json.dumps(sandbox))
    sys.exit(0)
assert json.loads(sandbox_state.read_text())["State"]["Running"], args
if args[-1] == "if [ -f AGENTS.md ]; then cat -- AGENTS.md; fi":
    workspace = Path.cwd() / "data/workspaces" / agent if agent == "secondary" else Path.cwd()
    instructions = workspace / "AGENTS.md"
    if instructions.is_file():
        print(instructions.read_text(), end="")
    sys.exit(0)
if args[-1] == "fixture-child-sandbox":
    print("child ran in sandbox")
    sys.exit(0)
if args[args.index("--workdir") + 1] == "/workspace/fixture-review":
    files = {
        "AGENTS.md": "Fixture repository instructions",
        "src/AGENTS.md": "Fixture scoped instructions",
        ".codex/agents/guidelines-reviewer.toml":
            'name = "guidelines-reviewer"\\ndeveloper_instructions = "Fixture reviewer instructions"\\nsandbox_mode = "read-only"',
    }
    for filename, content in files.items():
        if args[-1] in (f"if [ -f '{filename}' ]; then cat -- '{filename}'; fi",
                        f"test -f '{filename}' && cat -- '{filename}'"):
            print(content)
            sys.exit(0)
if args[-1].startswith("/usr/bin/python3 -I - <<'BRUCE_SKILL_CATALOG'"):
    script = Path(os.environ["FIXTURE_SKILL_SCRIPT"]).read_text()
    assert args[-1].splitlines()[1:-1] == script.splitlines(), args
    exec(compile(script, "skill_catalog.py", "exec"))
    sys.exit(0)
if args[-8:-5] == ["/usr/bin/python3", "-I", "-c"]:
    interpreter, isolated, command_flag, source, operation, root, filename, size = args[-8:]
    assert isolated == "-I" and command_flag == "-c"
    assert operation in ("read", "write") and root in ("/workspace", "/repos")
    assert ("--interactive" in args) == (operation == "write")
    if filename in ("fixture-avatar.png", "fixture-avatar-failure.png") and operation == "read":
        import time
        Path.cwd().joinpath("fixture-avatar-copy-started").touch()
        deadline = time.monotonic() + 12
        while not Path.cwd().joinpath("fixture-avatar-copy-release").exists():
            if time.monotonic() >= deadline:
                sys.exit("fixture avatar read timed out")
            time.sleep(.025)
        if filename == "fixture-avatar-failure.png":
            print("fixture-approval-workspace-read-failed", file=sys.stderr)
            sys.exit(125)
    if filename == "fixture-docker-failure":
        print("Cannot connect to the Docker daemon: fixture-private-diagnostic", file=sys.stderr)
        sys.exit(125)
    fixture_root = Path.cwd() / ("data/workspaces" if root == "/workspace" else "repo-storage") / agent
    if filename == "fixture-review/AGENTS.md":
        fixture = fixture_root / filename
        fixture.parent.mkdir(parents=True, exist_ok=True)
        fixture.write_text("Fixture repository instructions")
    sys.exit(subprocess.run(
        [interpreter, isolated, command_flag, source, operation, str(fixture_root), filename, size],
    ).returncode)
if "--interactive" in args:
    assert args[-5:-3] == ["/bin/sh", "-c"], args
    assert args[-2] == "save-generated-image"
    sys.exit(subprocess.run(args[-5:], cwd=Path.cwd() / "data/workspaces" / agent,
                            env=dict(os.environ, PATH=os.defpath)).returncode)
with Path(os.environ["FIXTURE_DOCKER_LOG"]).open("a") as log:
    log.write(json.dumps({"argv": args, "cwd": os.getcwd(),
                          "context": os.environ.get("DOCKER_CONTEXT")}) + "\\n")
workdir = args[args.index("--workdir") + 1]
print(f"fake stdout: {workdir}")
print("fake stderr", file=sys.stderr)
sys.exit(7 if args[-1].endswith("exit 7") else 0)
""")
    path.chmod(0o700)
