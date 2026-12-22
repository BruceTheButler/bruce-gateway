import errno
import os
import stat
import sys
import tempfile


def open_parent(root, path):
    parts = path.split("/")
    directory = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    for part in parts[:-1]:
        child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
        os.close(directory)
        directory = child
    return directory, parts[-1]


def read(directory, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode):
            sys.exit(23)
        if info.st_size > limit:
            sys.exit(24)
        data = file.read(limit + 1)
        if len(data) > limit:
            sys.exit(24)
    sys.stdout.buffer.write(data)


def write(directory, name, expected_size):
    data = sys.stdin.buffer.read(expected_size + 1)
    if len(data) != expected_size:
        sys.exit(25)
    fd, temporary = tempfile.mkstemp(prefix=".workspace-write-", dir=f"/proc/self/fd/{directory}")
    temporary = os.path.basename(temporary)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


operation, root, path, size = sys.argv[1:]
try:
    directory, name = open_parent(root, path)
    if operation == "read":
        read(directory, name, int(size))
    else:
        write(directory, name, int(size))
except FileNotFoundError:
    sys.exit(20)
except PermissionError:
    sys.exit(21)
except OSError as error:
    if error.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR):
        sys.exit(23)
    if error.errno in (errno.ENOSPC, errno.EDQUOT):
        sys.exit(26)
    if error.errno == errno.EROFS:
        sys.exit(27)
    sys.exit(22)
