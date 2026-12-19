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
OUTPUT_LIMIT = 64 * 1024


def save(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value), encoding="utf-8")
    temporary.replace(path)


def inspect(job, offsets=None):
    offsets = offsets or {}
    try:
        result = json.loads((job / "result").read_text())
    except FileNotFoundError:
        try:
            with (job / "running").open("rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
                # The supervisor might have finished between the two reads.
                if (job / "result").exists():
                    return inspect(job, offsets)
        except BlockingIOError:
            return {"state": "pending"}
        except FileNotFoundError:
            pass
        return {"state": "unknown"}
    result["truncated"] = {}
    result["next_offset"] = {}
    for stream in ("stdout", "stderr"):
        offset = offsets.get(stream + "_offset", 0)
        with (job / stream).open("rb") as output:
            output.seek(offset)
            data = output.read(OUTPUT_LIMIT + 1)
        result[stream] = base64.b64encode(data[:OUTPUT_LIMIT]).decode("ascii")
        result["truncated"][stream] = len(data) > OUTPUT_LIMIT
        if len(data) > OUTPUT_LIMIT:
            result["next_offset"][stream] = offset + OUTPUT_LIMIT
    return result


def capture(source, destination):
    with destination.open("wb", buffering=0) as output:
        while chunk := source.read1(8192):
            output.write(chunk)


def supervise(job):
    request = json.loads((job / "request").read_text())
    for stream in ("stdout", "stderr"):
        (job / stream).touch()
    if job.with_suffix(".cancel").exists():
        save(job / "result", {"state": "cancelled"})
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
        save(job / "result", {"state": "spawn_failed", "errno": error.errno})
        return

    readers = [
        threading.Thread(
            target=capture,
            args=(getattr(child, stream), job / stream),
            daemon=True,
        )
        for stream in ("stdout", "stderr")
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
    save(job / "result", {
        "state": state,
        "exit_code": child.returncode,
    })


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
        return inspect(job, request)
    if operation == "start":
        ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            job.mkdir(mode=0o700)
        except FileExistsError:
            return inspect(job)
        with (job / "running").open("wb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            save(job / "request", request)
            try:
                subprocess.Popen(
                    [sys.executable, str(Path(__file__).resolve()), job_id],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                    pass_fds=(lock.fileno(),),
                )
            except OSError as error:
                for stream in ("stdout", "stderr"):
                    (job / stream).touch()
                save(job / "result", {"state": "spawn_failed", "errno": error.errno})
    elif operation != "inspect":
        raise ValueError("invalid operation")
    return inspect(job, request)


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) == 2:
        supervise(ROOT / sys.argv[1])
    else:
        print(json.dumps(dispatch(json.load(sys.stdin))))
