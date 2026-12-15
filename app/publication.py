"""Publish a staged private file without replacing an existing path."""

import os
import shutil
from pathlib import Path


def remove_if_owned(path: Path, identity: os.stat_result) -> None:
    try:
        if os.path.samestat(path.lstat(), identity):
            path.unlink()
    except FileNotFoundError:
        pass


def publish_new(staged: Path, target: Path) -> os.stat_result:
    identity = staged.stat()
    try:
        target.hardlink_to(staged)
    except FileExistsError:
        raise
    except OSError:
        # FAT and some network mounts do not support hard links.
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        identity = os.fstat(fd)
        try:
            with os.fdopen(fd, "wb") as output, staged.open("rb") as source:
                shutil.copyfileobj(source, output)
                output.flush()
                os.fsync(output.fileno())
        except BaseException:
            remove_if_owned(target, identity)
            raise
    return identity
