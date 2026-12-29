"""Binary transfer over the gateway's pinned SSH connection."""
import errno
import json
import os
import shutil
import stat
import sys
import tempfile

sys.stderr.buffer.write(b"BRUCE_HELPER_READY\n")
sys.stderr.buffer.flush()

try:
    direction, size = sys.argv[1:]
    path = json.loads(sys.stdin.buffer.readline())
    if direction == "download":
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode):
                sys.exit(23)
            sys.stdout.buffer.write(b"BRUCEFILE" + info.st_size.to_bytes(8, "big"))
            shutil.copyfileobj(source, sys.stdout.buffer)
            sys.stdout.buffer.flush()
    else:
        remaining = int(size)
        fd, temporary = tempfile.mkstemp(prefix=".bruce-transfer-", dir=os.path.dirname(path))
        try:
            with os.fdopen(fd, "wb") as destination:
                while remaining:
                    chunk = sys.stdin.buffer.read(min(remaining, 65536))
                    if not chunk:
                        sys.exit(25)
                    destination.write(chunk)
                    remaining -= len(chunk)
                if sys.stdin.buffer.read(1):
                    sys.exit(25)
                destination.flush()
                os.fsync(destination.fileno())
            os.replace(temporary, path)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
except FileNotFoundError:
    sys.exit(20)
except PermissionError:
    sys.exit(21)
except OSError as error:
    if error.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR):
        sys.exit(23)
    if error.errno in (errno.ENOSPC, errno.EDQUOT):
        sys.exit(26)
    sys.exit(22)
