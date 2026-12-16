"""Move Git objects between a remote and an isolated editable checkout."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

action, target, branch, commit, base = sys.argv[1:]
ref = 'refs/heads/' + branch
tracking = 'refs/remotes/origin/' + branch
offline = action in ('clone', 'fetch', 'pull', 'inspect', 'bundle')
local_remote = not offline and target.startswith('/')
os.environ.update(GIT_TERMINAL_PROMPT='0', GIT_NO_REPLACE_OBJECTS='1',
                  GIT_LFS_SKIP_SMUDGE='1', GIT_OPTIONAL_LOCKS='0',
                  GIT_ALLOW_PROTOCOL='file' if offline or local_remote else 'https:ssh:git')
managed_https = not offline and target.startswith('https://') and 'GIT_CONFIG_COUNT' in os.environ
if offline:
    os.environ.update(HOME='/tmp', GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null')


def git(*args, cwd=None, failure=32, bundle_transport=False, receiver_hooks=False):
    options = [] if receiver_hooks else ['-c', 'core.hooksPath=/dev/null']
    classify = managed_https and failure in (28, 30)
    with tempfile.TemporaryFile() as errors:
        result = subprocess.run(
            ['git', '--no-pager', *options,
             '-c', 'core.fsmonitor=false', *args],
            cwd=cwd, stdout=subprocess.PIPE,
            stderr=errors if classify else subprocess.DEVNULL, timeout=90,
            env=dict(os.environ, GIT_ALLOW_PROTOCOL='file', LC_ALL='C') if bundle_transport
            else dict(os.environ, LC_ALL='C'),
        )
        if result.returncode:
            if classify:
                errors.seek(max(0, errors.tell() - 8192))
                sys.exit(https_failure(errors.read().lower(), failure))
            sys.exit(failure)
        return result.stdout


def https_failure(message, fallback):
    if (re.search(rb'requested url returned error: (401|403)\b', message)
            or b'authentication failed' in message
            or b'could not read username' in message):
        return 35
    if b'could not resolve host' in message or b'could not resolve proxy' in message:
        return 36
    if any(marker in message for marker in (
            b'ssl certificate', b'server certificate', b'ssl connect error',
            b'gnutls_handshake', b'tls handshake')):
        return 37
    if b'failed to connect' in message or b'connection timed out' in message:
        return 38
    return fallback


def sha(value):
    return re.fullmatch(r'[0-9a-f]{40}', value)


def copy_bundle(bundle):
    bundle.write_bytes(sys.stdin.buffer.read(256 * 1024 * 1024 + 1))
    if bundle.stat().st_size > 256 * 1024 * 1024:
        sys.exit(32)


def send_bundle(bundle):
    with bundle.open('rb') as source:
        while chunk := source.read(1024 * 1024):
            sys.stdout.buffer.write(chunk)


def remote_head(cwd):
    output = git('ls-remote', '--refs', '--', target, ref, cwd=cwd, failure=28)
    if not output:
        sys.exit(29)
    oid, found = output.decode('ascii').strip().split('\t')
    if found != ref or not sha(oid):
        sys.exit(28)
    return oid


def resolve_local_remote(cwd):
    root_setting = os.environ.get('BRUCE_LOCAL_GIT_ROOT', '')
    if not Path(root_setting).is_absolute():
        sys.exit(33)
    try:
        root = Path(root_setting).resolve(strict=True)
        path = Path(target).resolve(strict=True)
    except (OSError, RuntimeError):
        sys.exit(33)
    if root == Path('/') or not path.is_relative_to(root) or path == root:
        sys.exit(33)
    if git('--git-dir', str(path), 'rev-parse', '--is-bare-repository',
           cwd=cwd, failure=33).strip() != b'true':
        sys.exit(33)
    return str(path)


def remote_work(cwd, bundle):
    if action == 'head':
        print(remote_head(cwd))
        return
    git('init', '--bare', '--template=', cwd=cwd)
    if action == 'export':
        git('fetch', '--no-tags', '--', target, f'{ref}:{ref}', cwd=cwd, failure=28)
        git('bundle', 'create', str(bundle), ref, cwd=cwd)
        send_bundle(bundle)
        return
    if action != 'push' or not (sha(commit) and sha(base)):
        sys.exit(32)
    if remote_head(cwd) != base:
        sys.exit(24)
    copy_bundle(bundle)
    git('fetch', '--no-tags', str(bundle), 'HEAD:refs/heads/proposed', cwd=cwd, failure=27,
        bundle_transport=True)
    if git('rev-parse', 'refs/heads/proposed', cwd=cwd).decode().strip() != commit:
        sys.exit(27)
    git('merge-base', '--is-ancestor', base, commit, cwd=cwd, failure=25)
    # The ancestry check keeps this fast-forward-only. The lease closes the
    # race between observing the remote and its atomic ref update.
    git('push', f'--force-with-lease={ref}:{base}', '--', target,
        f'{commit}:{ref}', cwd=cwd, failure=30, receiver_hooks=local_remote)


def checkout_work(bundle):
    checkout = Path(target)
    if action == 'clone':
        if os.path.lexists(checkout):
            sys.exit(20)
        copy_bundle(bundle)
        git('clone', '--no-local', '--branch', branch, str(bundle), str(checkout))
        git('remote', 'set-url', 'origin', '/bruce-managed/' + target, cwd=checkout)
        print(f'Cloned {branch} at {checkout}.')
        return
    if not (checkout / '.git').is_dir():
        sys.exit(21)
    if action in ('fetch', 'pull'):
        copy_bundle(bundle)
        git('fetch', '--no-tags', str(bundle), f'+{ref}:{tracking}', cwd=checkout)
        if action == 'pull':
            current = git('symbolic-ref', '-q', 'HEAD', cwd=checkout, failure=26)
            if current.decode().strip() != ref:
                sys.exit(26)
            git('merge', '--ff-only', tracking, cwd=checkout, failure=26)
        oid = git('rev-parse', tracking, cwd=checkout).decode().strip()
        print(f'{action.title()} completed for {checkout}. origin/{branch} is {oid}.')
        return
    if not sha(commit) or git('rev-parse', 'HEAD', cwd=checkout).decode().strip() != commit:
        sys.exit(22)
    if git('status', '--porcelain', '--untracked-files=normal', cwd=checkout).strip():
        sys.exit(23)
    if action == 'inspect':
        print(git('show', '--format=%s', '--stat=76,50,20', '--no-color',
                  '--no-ext-diff', '--no-textconv', '--no-notes', '--no-show-signature',
                  commit, '--', cwd=checkout)[:6500].decode(errors='replace'))
    else:
        git('bundle', 'create', str(bundle), 'HEAD', cwd=checkout)
        send_bundle(bundle)


try:
    with tempfile.TemporaryDirectory(prefix='bruce-git-') as directory:
        root = Path(directory)
        bundle = root / 'transfer.bundle'
        if offline:
            checkout_work(bundle)
        else:
            cookies = os.environ.pop('BRUCE_GIT_COOKIES', None)
            if cookies is not None:
                cookie_file = root / 'cookies'
                try:
                    fd = os.open(cookie_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
                        stream.write(cookies)
                except OSError:
                    sys.exit(34)
                os.environ.update(GIT_CONFIG_COUNT='2', GIT_CONFIG_KEY_1='http.cookieFile',
                                  GIT_CONFIG_VALUE_1=str(cookie_file))
            repo = root / 'remote.git'
            repo.mkdir()
            if local_remote:
                target = resolve_local_remote(repo)
            remote_work(repo, bundle)
except subprocess.TimeoutExpired:
    sys.exit(31)

