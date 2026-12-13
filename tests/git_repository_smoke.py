"""Exercise the real worker against a Git protocol server and a local bare repository."""
from pathlib import Path
import os
import socket
import subprocess
import sys
import tempfile
import time

WORKER = Path(__file__).resolve().parents[1] / 'repository' / 'worker.py'
ENV = dict(os.environ, GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null',
           GIT_AUTHOR_NAME='Test', GIT_AUTHOR_EMAIL='test@example.org',
           GIT_COMMITTER_NAME='Test', GIT_COMMITTER_EMAIL='test@example.org')


def git(path, *args):
    return subprocess.check_output(['git', '-C', str(path), *args], env=ENV).strip()


def worker(action, destination, data=None, commit='', base='', expected=0):
    result = subprocess.run(
        [sys.executable, str(WORKER), action, str(destination), 'release/main', commit, base],
        input=data or b'', capture_output=True, env=ENV, timeout=10,
    )
    assert result.returncode == expected, (action, result.returncode, result.stderr)
    return result.stdout


def commit(path, name):
    (path / name).write_text(name)
    git(path, 'add', name)
    git(path, 'commit', '-m', name)
    return git(path, 'rev-parse', 'HEAD').decode()


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    bare, upstream, checkout = (root / name for name in ('bare.git', 'upstream', 'checkout'))
    git(root, 'init', '--bare', str(bare))
    git(root, 'init', '-b', 'release/main', str(upstream))
    first = commit(upstream, 'first')
    git(upstream, 'push', str(bare), 'release/main')
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        port = listener.getsockname()[1]
    remote = f'git://127.0.0.1:{port}/bare.git'
    server = subprocess.Popen([
        'git', 'daemon', '--listen=127.0.0.1', f'--port={port}', f'--base-path={root}',
        '--export-all', '--enable=receive-pack', str(root),
    ], env=ENV, stderr=subprocess.PIPE)
    try:
        for attempt in range(100):
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                    break
            except OSError:
                assert server.poll() is None
                time.sleep(0.02)
        else:
            raise RuntimeError('Git daemon did not start')
        worker('clone', checkout, worker('export', remote))
        assert git(checkout, 'rev-parse', 'HEAD').decode() == first
        second = commit(upstream, 'second')
        git(upstream, 'push', str(bare), 'release/main')
        update = worker('export', remote)
        worker('fetch', checkout, update)
        assert git(checkout, 'rev-parse', 'HEAD').decode() == first
        assert git(checkout, 'rev-parse', 'origin/release/main').decode() == second
        worker('pull', checkout, update)
        assert git(checkout, 'rev-parse', 'HEAD').decode() == second
        candidate = commit(checkout, 'candidate')
        assert b'candidate' in worker('inspect', checkout, commit=candidate)
        base = worker('head', remote).decode().strip()
        candidate_bundle = worker('bundle', checkout, commit=candidate)
        worker('push', remote, candidate_bundle, candidate, base)
        assert worker('head', remote).decode().strip() == candidate
        git(upstream, 'pull', '--ff-only', str(bare), 'release/main')
        losing = commit(checkout, 'losing')
        losing_bundle = worker('bundle', checkout, commit=losing)
        winner = commit(upstream, 'winner')
        git(upstream, 'push', str(bare), 'release/main')
        worker('push', remote, losing_bundle, losing, candidate, expected=24)
        worker('push', remote, losing_bundle, losing, winner, expected=25)
        assert worker('head', remote).decode().strip() == winner
    finally:
        server.terminate()
        server.communicate(timeout=5)

print('Git remote smoke test passed')


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    remotes = root / 'remotes'
    remotes.mkdir()
    bare = remotes / 'project.git'
    checkout = root / 'checkout'
    upstream = root / 'upstream'
    git(root, 'init', '--bare', str(bare))
    git(root, 'init', '-b', 'release/main', str(upstream))
    first = commit(upstream, 'first')
    git(upstream, 'push', str(bare), 'release/main')

    ENV.pop('BRUCE_LOCAL_GIT_ROOT', None)
    worker('head', bare, expected=33)
    ENV['BRUCE_LOCAL_GIT_ROOT'] = str(remotes)
    (remotes / 'escape.git').symlink_to(upstream)
    worker('head', remotes / 'escape.git', expected=33)
    git(remotes, 'init', str(remotes / 'non-bare'))
    worker('head', remotes / 'non-bare' / '.git', expected=33)

    # A receiver hook must observe the push, just as on a network Git server.
    hook = bare / 'hooks' / 'post-receive'
    hook.write_text('#!/bin/sh\ncat > received\n')
    hook.chmod(0o755)
    worker('clone', checkout, worker('export', bare))
    assert git(checkout, 'rev-parse', 'HEAD').decode() == first
    second = commit(upstream, 'second')
    git(upstream, 'push', str(bare), 'release/main')
    bundle = worker('export', bare)
    worker('fetch', checkout, bundle)
    worker('pull', checkout, bundle)
    assert git(checkout, 'rev-parse', 'HEAD').decode() == second
    candidate = commit(checkout, 'candidate')
    worker('push', bare, worker('bundle', checkout, commit=candidate), candidate, second)
    assert worker('head', bare).decode().strip() == candidate
    assert (bare / 'received').read_text().strip() == f'{second} {candidate} refs/heads/release/main'

print('Local bare Git repository smoke test passed')
