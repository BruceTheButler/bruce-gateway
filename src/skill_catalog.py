"""List workspace skills from the sandbox's /workspace working directory."""
import json
import os
from pathlib import Path
import re
import stat


def description(directory):
    path = directory / "SKILL.md"
    try:
        # Avoid following file symlinks or blocking on special files.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as skill:
            if not stat.S_ISREG(os.fstat(skill.fileno()).st_mode):
                return None
            lines = skill.read(4096).decode("utf-8", errors="replace").splitlines()
    except OSError:
        return None
    if lines and lines[0] == "---":
        for line in lines[1:]:
            if line == "---":
                break
            if line.startswith("description:"):
                return line.partition(":")[2].strip()[:200]
    return ""


catalog = {}
remaining_bytes = 10_000
truncated = False
if not Path(".agents").is_symlink():
    for scope in ("skills", "global-skills"):
        root = Path(".agents") / scope
        if root.is_symlink() or not root.is_dir():
            continue
        for directory in sorted(root.iterdir()):
            name = directory.name
            if (name in catalog or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", name)
                    or directory.is_symlink() or not directory.is_dir()):
                continue
            summary = description(directory)
            if summary is None:
                continue
            entry = {
                "path": f"/workspace/{directory}/SKILL.md",
                "description": summary,
            }
            remaining_bytes -= len(json.dumps({name: entry}, ensure_ascii=False).encode())
            if remaining_bytes < 0:
                truncated = True
                break
            catalog[name] = entry
        if truncated:
            break
print(json.dumps({"skills": catalog, "truncated": truncated}, ensure_ascii=False))
