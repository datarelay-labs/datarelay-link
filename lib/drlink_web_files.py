#!/usr/bin/env python3
"""Replacing files that another process reads."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path


def write_file(path: Path, data, mode=0o600, group=None):
    """Replace a file so that readers see the old content or the new, never part of it."""
    data = data.encode() if isinstance(data, str) else data
    try:
        info = path.lstat()
        if path.read_bytes() == data and info.st_mode & 0o7777 == mode and (group is None or info.st_gid == group):
            return False
    except FileNotFoundError:
        pass
    fd, temporary = tempfile.mkstemp(prefix=".new-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as stream:
            if group is not None:
                os.fchown(stream.fileno(), -1, group)
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return True
