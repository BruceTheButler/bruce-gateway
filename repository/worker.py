"""Runs only in disposable, offline containers. Never on the gateway or host.

Workspace workers never mount the deployment repo. Repository workers never
mount the workspace: only Git bundle data crosses that boundary. Thus even an
edited .git/config, hook or symlink cannot execute with deployment access.
"""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys

REPO = '/home/aj/git/docker'
CHECKOUT = '/workspace/repos/docker'
BUNDLE = '/tmp/transfer.bundle'
QUEUE = Path('/home/aj/.local/state/big-docker-deploy')
os.environ.update(HOME='/tmp', GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null',
                  GIT_TERMINAL_PROMPT='0', GIT_ALLOW_PROTOCOL='file',
                  GIT_LFS_SKIP_SMUDGE='1')


def git(*args, cwd=None):
    # Suppress hooks/filters during workspace operations as defence in depth;
    # the worker's mounts and network are the actual isolation boundary.
    result = subprocess.run(['git', '-c', 'core.hooksPath=/dev/null',
                             '-c', 'core.fsmonitor=false', *args], cwd=cwd,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors='replace')[-4000:])
    return result.stdout


def output_bundle():
    sys.stdout.buffer.write(Path(BUNDLE).read_bytes())


def input_bundle():
    Path(BUNDLE).write_bytes(sys.stdin.buffer.read())


def main():
    action, commit, hook_hash = sys.argv[1:]
    if action == 'export':
        git('--git-dir=' + REPO, 'bundle', 'create', BUNDLE, 'refs/heads/master')
        output_bundle()
    elif action == 'checkout':
        if os.path.lexists(CHECKOUT):
            raise RuntimeError('Checkout already exists; use repo_fetch instead')
        input_bundle()
        git('clone', '--no-local', '--branch', 'master', BUNDLE, CHECKOUT)
        git('remote', 'set-url', 'origin', '/bruce-managed/docker', cwd=CHECKOUT)
        git('config', 'user.name', 'Bruce the Butler', cwd=CHECKOUT)
        git('config', 'user.email', 'bruce@big.lan', cwd=CHECKOUT)
        print('Created /workspace/repos/docker. HEAD ' + git('rev-parse', 'HEAD', cwd=CHECKOUT).decode().strip())
    elif action == 'fetch':
        if not Path(CHECKOUT, '.git').is_dir():
            raise RuntimeError('No checkout; use repo_checkout first')
        input_bundle()
        git('fetch', '--no-tags', BUNDLE, 'refs/heads/master:refs/remotes/origin/master', cwd=CHECKOUT)
        print('Fetched origin/master ' + git('rev-parse', 'refs/remotes/origin/master', cwd=CHECKOUT).decode().strip()
              + '. Working files and local branch unchanged. Merge or rebase locally as needed.')
    elif action == 'bundle':
        if not re.fullmatch('[0-9a-f]{40}', commit):
            raise RuntimeError('Invalid commit SHA')
        if git('rev-parse', 'HEAD', cwd=CHECKOUT).decode().strip() != commit:
            raise RuntimeError('HEAD differs from requested commit; inspect it before requesting another push')
        status = git('status', '--porcelain', '--untracked-files=normal', cwd=CHECKOUT).strip()
        if status:
            raise RuntimeError('Working tree has uncommitted changes; review and commit them first:\n'
                               + status.decode(errors='replace')[:2000])
        git('bundle', 'create', BUNDLE, 'HEAD', cwd=CHECKOUT)
        output_bundle()
    elif action == 'receive':
        if not re.fullmatch('[0-9a-f]{40}', commit):
            raise RuntimeError('Invalid commit SHA')
        hook = Path(REPO, 'hooks/post-receive')
        if hook.is_symlink() or hashlib.sha256(hook.read_bytes()).hexdigest() != hook_hash:
            raise RuntimeError('Host deployment hook is not installed/current; run repository/host/install.sh on big first')
        if not (QUEUE / 'installed').is_file():
            raise RuntimeError('Host deployment service has not been installed')
        input_bundle()
        git('init', '--bare', '/tmp/receive.git')
        git('--git-dir=/tmp/receive.git', 'fetch', BUNDLE, 'HEAD:refs/heads/proposed')
        if git('--git-dir=/tmp/receive.git', 'rev-parse', 'proposed').decode().strip() != commit:
            raise RuntimeError('Bundle does not contain the requested commit')
        # Trusted fresh sender config, trusted bare receiver config and hook.
        # No workspace content executes here. Do NOT disable the receiving hook.
        result = subprocess.run(['git', '--git-dir=/tmp/receive.git', 'push', '--porcelain',
                                 REPO, 'refs/heads/proposed:refs/heads/master'],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if result.returncode:
            if any(line.startswith(b'!\t') and line.endswith((b'(fetch first)', b'(non-fast-forward)'))
                   for line in result.stdout.splitlines()):
                raise RuntimeError('Push rejected: non-fast-forward. Fetch master, integrate it, retest and request approval for the new commit.')
            raise RuntimeError(result.stderr.decode(errors='replace')[-4000:])
        # A failed post-receive hook does not roll back Git's accepted push.
        # Distinguish that from both a queued deployment and an up-to-date push.
        queued = b'Host deployment queued.' in result.stderr
        unchanged = any(line.startswith(b'=\t') for line in result.stdout.splitlines())
        if not queued and not unchanged:
            raise RuntimeError('Git accepted the push, but the hook did not confirm deployment was queued. '
                               'Do not blindly retry; ask the operator to inspect the host queue and journal.')
        print(result.stdout.decode().strip())
        print('Push accepted. Changed master queues host deployment; an already-up-to-date push does not redeploy. '
              'This is not confirmation that deployment completed.')
    else:
        raise RuntimeError('Unknown operation')


try:
    main()
except Exception as error:
    print(str(error), file=sys.stderr)
    sys.exit(1)
