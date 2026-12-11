"""Fake Docker CLI for gateway process smoke tests."""
import sys


def install_fake_docker(gateway_cwd):
    host_root = gateway_cwd / "host-workspaces"
    host_root.mkdir()
    (gateway_cwd / "data").mkdir()
    (gateway_cwd / "data/workspaces").symlink_to(host_root, target_is_directory=True)
    path = gateway_cwd / "docker"
    path.write_text(f"#!{sys.executable}\n" + """
import json
import os
from pathlib import Path
import sys

# Execute only the fixed catalog fixture script. Record model commands as argv.
args = sys.argv[1:]
assert args[:2] == ["--host", "unix:///var/run/docker.sock"], args
verb = args[2]
if verb == "image":
    assert args[3:] == ["inspect", "--format", "{{.Id}}", "fixture-sandbox:custom"], args
    print("sha256:sandbox-image")
    sys.exit(0)
if verb == "container" and args[3:5] == ["inspect", "--"]:
    assert args[5:] == [os.environ["HOSTNAME"]], args
    print(json.dumps([{"Mounts": [{
        "Destination": str(Path.cwd() / "data/workspaces"),
        "Type": "bind", "Source": str(Path.cwd() / "host-workspaces"), "RW": True,
    }]}]))
    sys.exit(0)
if verb == "container":
    agent = args[4].removeprefix("bruce-managed-sandbox-")
elif verb == "create":
    agent = args[args.index("--name") + 1].removeprefix("bruce-managed-sandbox-")
elif verb == "start":
    agent = args[3].removesuffix("-id")
else:
    assert verb == "exec", args
    agent = args[args.index("--workdir") + 2].removesuffix("-id")
assert agent in ("bruce", "secondary"), args
name = f"bruce-managed-sandbox-{agent}"
container = f"{agent}-id"
sandbox_state = Path(os.environ["FIXTURE_DOCKER_LOG"]).with_name(f"{agent}-sandbox.json")
if verb == "container":
    assert args[3:] == ["inspect", name], args
    if not sandbox_state.exists():
        sys.exit(f"Error: No such container: {name}")
    print(json.dumps([json.loads(sandbox_state.read_text())]))
    sys.exit(0)
if verb == "create":
    assert not sandbox_state.exists(), args
    assert args[args.index("--name") + 1] == name
    assert args[args.index("--network") + 1] == "none"
    source = Path.cwd() / "host-workspaces" / agent
    assert source.is_dir(), source
    if agent == "bruce" and os.environ.get("FIXTURE_EXISTING_WORKSPACE"):
        assert (source / "existing.txt").read_text() == "existing workspace file"
    assert args[args.index("--mount") + 1] == f"type=bind,source={source},target=/workspace"
    assert args[args.index("--user") + 1] == "1000:1000"
    sandbox_state.write_text(json.dumps({
        "Id": container, "Image": "sha256:sandbox-image",
        "Config": {"Labels": {
            "org.bruce.gateway.sandbox-agent": agent,
        }},
        "Mounts": [{"Destination": "/workspace", "Type": "bind", "Source": str(source), "RW": True}],
        "HostConfig": {"NetworkMode": "none"}, "State": {"Running": False},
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
if args[-1].startswith("/usr/bin/python3 -I - <<'BRUCE_SKILL_CATALOG'"):
    script = Path(os.environ["FIXTURE_SKILL_SCRIPT"]).read_text()
    assert args[-1].splitlines()[1:-1] == script.splitlines(), args
    exec(compile(script, "skill_catalog.py", "exec"))
    sys.exit(0)
with Path(os.environ["FIXTURE_DOCKER_LOG"]).open("a") as log:
    log.write(json.dumps({"argv": args, "cwd": os.getcwd(),
                          "context": os.environ.get("DOCKER_CONTEXT")}) + "\\n")
workdir = args[args.index("--workdir") + 1]
print(f"fake stdout: {workdir}")
print("fake stderr", file=sys.stderr)
sys.exit(7 if args[-1].endswith("exit 7") else 0)
""")
    path.chmod(0o700)
