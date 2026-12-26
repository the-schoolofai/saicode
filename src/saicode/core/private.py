"""Files and folders that only the current user may read (session logs, prompt history).

On Windows the access rights come from the user's folder and these modes change nothing.
"""

from __future__ import annotations

import contextlib
import os
from pathlib import Path
from typing import TextIO


def private_dir(path: Path, tighten: bool = False) -> Path:
    """Create a folder and its missing parents with access for this user only.

    A folder that exists keeps its access rights unless tighten is true: a log folder
    chosen by the user may be shared on purpose.
    """
    missing = [p for p in (path, *path.parents) if not p.exists()]
    for p in reversed(missing):
        p.mkdir(mode=0o700, exist_ok=True)
    if tighten:
        with contextlib.suppress(OSError):  # for example a folder owned by someone else
            path.chmod(0o700)
    return path


def open_private(path: Path) -> TextIO:
    """Open a text file for appending; nobody else can read it, not even for a moment."""
    file = open(  # noqa: SIM115 - the caller closes it
        path, "a", encoding="utf-8", opener=lambda name, flags: os.open(name, flags, 0o600)
    )
    with contextlib.suppress(OSError):  # the file may be from an older version
        path.chmod(0o600)
    return file
