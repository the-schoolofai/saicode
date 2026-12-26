"""Read and write files of the project without following a link on the way.

The file tools run outside the sandbox. While they work, a program in the project may
replace a folder with a link that leads somewhere else, after the path was checked. So the
path is not looked up again as a whole: every folder is opened from the one before it, and
a link anywhere is an error.

Windows has no such calls. There the path is used as it is, and only the last part is
checked by the caller.
"""

from __future__ import annotations

import os
from pathlib import Path

_CAN_WALK = os.open in os.supports_dir_fd and os.mkdir in os.supports_dir_fd


def _open(root: Path, target: Path, flags: int, mode: int = 0o666, make: bool = False) -> int:
    if not _CAN_WALK:
        if make:
            target.parent.mkdir(parents=True, exist_ok=True)
        return os.open(target, flags | getattr(os, "O_BINARY", 0), mode)
    *folders, name = target.relative_to(root).parts
    folder_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    at = os.open(root, folder_flags)
    try:
        for part in folders:
            try:
                inner = os.open(part, folder_flags, dir_fd=at)
            except FileNotFoundError:
                if not make:
                    raise
                os.mkdir(part, dir_fd=at)
                inner = os.open(part, folder_flags, dir_fd=at)
            os.close(at)
            at = inner
        # O_NONBLOCK: a pipe that took the place of the file must not stop saicode.
        return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, mode, dir_fd=at)
    finally:
        os.close(at)


def read_bytes(root: Path, target: Path) -> bytes:
    with open(_open(root, target, os.O_RDONLY), "rb") as f:
        return f.read()


def write_bytes(root: Path, target: Path, data: bytes, new: bool) -> None:
    """Write the whole file. With new, a file that exists by now is an error."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_EXCL if new else os.O_TRUNC)
    with open(_open(root, target, flags, make=True), "wb") as f:
        f.write(data)
