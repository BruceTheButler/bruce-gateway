#!/usr/bin/env python3
"""Supervise the isolated public-web relay and sandbox command."""
import ctypes
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time

RELAY = ['socat', 'TCP-LISTEN:3128,bind=127.0.0.1,reuseaddr,fork',
         'UNIX-CONNECT:/proxy/http.sock']
LISTENER = ('127.0.0.1', 3128)


def send_group(process, signum):
    if process is not None:
        try:
            os.killpg(process.pid, signum)
        except ProcessLookupError:
            pass


def stop_group(process):
    if process is None:
        return
    send_group(process, signal.SIGTERM)
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        pass
    send_group(process, signal.SIGKILL)
    process.wait()


def reap_orphans(protected=()):
    # Leave Popen's direct children to Popen; reap adopted descendants.
    children = Path(f'/proc/self/task/{os.getpid()}/children').read_text().split()
    for child in map(int, children):
        if child not in protected:
            try:
                os.waitpid(child, os.WNOHANG)
            except ChildProcessError:
                pass


def main():
    # Linux subreaper works both as PID 1 and without Docker --init.
    if ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), 'Cannot enable child subreaper')
    command = relay = None
    retry_at = 0.0
    received = None

    def shutdown(signum, _frame):
        nonlocal received
        received = signum

    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, shutdown)
    try:
        while received is None:
            if command is not None and command.poll() is not None:
                break
            if relay is not None and relay.poll() is not None:
                print(f'Sandbox proxy relay exited ({relay.returncode}); restarting in 1s',
                      file=sys.stderr, flush=True)
                stop_group(relay)
                relay = None
                retry_at = time.monotonic() + 1
            if relay is None and time.monotonic() >= retry_at:
                try:
                    relay = subprocess.Popen(RELAY, start_new_session=True)
                except OSError as error:
                    print(f'Cannot start sandbox proxy relay: {error}; retrying in 1s',
                          file=sys.stderr, flush=True)
                    retry_at = time.monotonic() + 1
            if command is None and relay is not None and relay.poll() is None:
                try:
                    with socket.create_connection(LISTENER, timeout=0.1):
                        pass
                except OSError:
                    pass
                else:
                    command = subprocess.Popen(sys.argv[1:] or ['sleep', 'infinity'],
                                               start_new_session=True)
            reap_orphans({p.pid for p in (command, relay) if p is not None})
            time.sleep(0.1)
        if received is not None:
            send_group(command, received)
            if command is not None:
                try:
                    command.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
        status = command.poll() if command is not None else None
        if status is None:
            return 128 + received
        return status if status >= 0 else 128 - status
    finally:
        for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(signum, signal.SIG_IGN)
        stop_group(relay)
        stop_group(command)
        until = time.monotonic() + 1
        while time.monotonic() < until:
            reap_orphans()
            if not Path(f'/proc/self/task/{os.getpid()}/children').read_text().strip():
                break
            time.sleep(0.01)


if __name__ == '__main__':
    sys.exit(main())
