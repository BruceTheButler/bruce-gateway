"""Remote sandbox job supervisor. Invoke via SSH with one JSON request on stdin."""

import base64
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time

ROOT = Path.home() / ".bruce-remote" / "jobs"
OUTPUT_LIMIT = 12_000
OUTPUT_LOCK = threading.Lock()
OUTPUT_CLOSED = False


def save(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value), encoding="utf-8")
    temporary.replace(path)


def inspect(job):
    try:
        result = json.loads((job / "result").read_text())
    except FileNotFoundError:
        try:
            with (job / "running").open("rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
                # The supervisor might have finished between the two reads.
                if (job / "result").exists():
                    return inspect(job)
        except BlockingIOError:
            return {"state": "pending"}
        except FileNotFoundError:
            pass
        return {"state": "unknown"}
    return result


def send(frame, terminal=False):
    global OUTPUT_CLOSED
    with OUTPUT_LOCK:
        if OUTPUT_CLOSED:
            return False
        if terminal:
            OUTPUT_CLOSED = True
        try:
            print(json.dumps(frame), flush=True)
        except OSError:
            OUTPUT_CLOSED = True
            # Keep draining the command after the SSH channel closes.
            return False
    return True


def capture(source, truncated, name):
    remaining = OUTPUT_LIMIT
    connected = True
    while chunk := source.read1(4096):
        if connected and remaining:
            encoded = base64.b64encode(chunk[:remaining]).decode("ascii")
            connected = send({"stream": name, "data": encoded})
        truncated[name] |= len(chunk) > remaining
        remaining = max(0, remaining - len(chunk))


def finish(job, status, truncated=False):
    save(job / "result", status)
    send(dict(status, truncated=truncated), terminal=True)


def supervise(job):
    request = json.load(sys.stdin)
    if job.with_suffix(".cancel").exists():
        finish(job, {"state": "cancelled"})
        return
    try:
        child = subprocess.Popen(
            ["/bin/sh", "-c", request["command"]],
            cwd=request["workdir"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as error:
        finish(job, {"state": "spawn_failed", "errno": error.errno})
        return

    truncated = {"stdout": False, "stderr": False}
    readers = [
        threading.Thread(
            target=capture,
            args=(getattr(child, stream), truncated, stream),
            daemon=True,
        )
        for stream in truncated
    ]
    for reader in readers:
        reader.start()
    timeout = request.get("timeout_seconds") or 0
    deadline = time.monotonic() + timeout
    state = "finished"
    while child.poll() is None:
        if job.with_suffix(".cancel").exists():
            state = "cancelled"
        elif timeout and time.monotonic() >= deadline:
            state = "timed_out"
        if state != "finished":
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            break
        time.sleep(0.2)
    child.wait()
    for reader in readers:
        reader.join(timeout=1)
    finish(job, {"state": state, "exit_code": child.returncode},
           any(truncated.values()) or any(reader.is_alive() for reader in readers))


def dispatch(request):
    job_id = request["job_id"]
    if not re.fullmatch(r"[a-f0-9]{32}", job_id):
        raise ValueError("invalid job ID")
    job = ROOT / job_id
    operation = request["operation"]
    if operation == "cancel":
        ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        job.with_suffix(".cancel").touch()
        # A start that arrives later observes this marker before launching.
        if not job.is_dir():
            return {"state": "cancelled"}
        return inspect(job)
    if operation == "start":
        ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            job.mkdir(mode=0o700)
        except FileExistsError:
            return inspect(job)
        with (job / "running").open("wb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                supervisor = subprocess.Popen(
                    [sys.executable, str(Path(__file__).resolve()), job_id],
                    stdin=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                    pass_fds=(lock.fileno(),),
                )
            except OSError as error:
                status = {"state": "spawn_failed", "errno": error.errno}
                save(job / "result", status)
                return status
            with supervisor.stdin:
                try:
                    supervisor.stdin.write(json.dumps(request).encode("utf-8"))
                except BrokenPipeError:
                    pass
            # The detached supervisor owns the output channel and sends status.
            return None
    elif operation != "inspect":
        raise ValueError("invalid operation")
    return inspect(job)


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) == 2:
        supervise(ROOT / sys.argv[1])
    else:
        print("BRUCE_HELPER_READY", flush=True)
        response = dispatch(json.load(sys.stdin))
        if response is not None:
            send(response)
