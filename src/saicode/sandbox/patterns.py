"""Path rules as regular expressions.

The same text is used by the macOS sandbox and by Python's re module (for the Linux
sandbox), so both systems protect the same files. Only syntax that both understand is
used: groups, "|", "*", "?", "." and bracket lists.

Every rule ignores letter case, because ".ENV" and ".env" are one file on most Macs.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Iterator
from pathlib import Path

# Letters outside ASCII that a file system may treat as an ASCII letter.
_LOOKALIKES = {"s": "\u017f", "k": "\u212a"}

# Folders with downloaded packages and tool caches. They hold certificates and test keys
# with names such as "cacert.pem", which programs need. saicode's own default rules skip
# them; rules written by the user or an administrator do not.
DEPENDENCY_DIRS = (
    "node_modules",
    "site-packages",
    "dist-packages",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
)

# The default rule "**/credentials*" is about files with passwords. Source code such as
# credentials.py has to be readable, or the program under test cannot start.
_CODE_FILES = r"\.(py|pyi|pyc|js|jsx|mjs|cjs|ts|tsx|go|rs|java|kt|rb|cs|c|cc|cpp|h|hpp|swift)$"
_CODE_ALLOWED = {"**/credentials*"}

# Files and folders that other programs obey: git, editors and coding agents start
# programs that are named in them. A command must not leave something there that runs
# outside the sandbox later.
AUTOSTART = (
    ".git",
    ".saicode",
    ".vscode",
    ".idea",
    ".husky",
    ".claude",
    ".codex",
    ".cursor",
    ".gemini",
    ".mcp.json",
)

# What git itself has to change for add, commit, branch, merge and fetch. Everything else
# in .git stays read-only: config, hooks, commondir and others can start programs. A list
# of what is allowed cannot miss a new dangerous file; a list of what is blocked can.
GIT_WRITABLE = (
    r"(objects|refs|logs)(/.*)?"
    r"|(HEAD|ORIG_HEAD|FETCH_HEAD|MERGE_HEAD|MERGE_MSG|MERGE_MODE|MERGE_RR|AUTO_MERGE"
    r"|CHERRY_PICK_HEAD|REVERT_HEAD|COMMIT_EDITMSG|SQUASH_MSG|index|packed-refs|shallow)"
    r"(\.lock|\.new)?"
    r"|(next-index-|index\.stash\.)[0-9]+(\.lock)?"
)


def _char(char: str) -> str:
    """One character in every spelling the file system may treat as the same."""
    spellings = {char, char.lower(), char.upper(), _LOOKALIKES.get(char.lower(), char)}
    spellings |= {unicodedata.normalize("NFD", s) for s in spellings}
    spellings |= {unicodedata.normalize("NFC", s) for s in spellings}
    if len(spellings) == 1:
        return _escape(char)
    if all(len(s) == 1 and s.isascii() for s in spellings):
        return f"[{''.join(sorted(spellings))}]"
    return f"({'|'.join(_escape(s) for s in sorted(spellings))})"


def _escape(text: str) -> str:
    # Not re.escape: it also escapes characters such as "-", which others may not know.
    return re.sub(r"([\\.^$|()\[\]{}*+?])", r"\\\1", text)


def exactly(path: Path | str) -> str:
    """A regex for this path as it is written on the disk."""
    return _escape(str(path))


def any_case(text: str) -> str:
    return "".join(map(_char, unicodedata.normalize("NFC", text)))


def _glob_body(glob: str) -> str:
    """A glob as policy.py understands it: "*" also matches "/"."""
    out = []
    for piece in re.split(r"(\*+|\?|\[[^\]]+\])", glob):
        if not piece:
            continue
        if piece[0] == "*":
            out.append(".*")
        elif piece == "?":
            out.append(".")
        elif piece[0] == "[" and piece[-1] == "]" and len(piece) > 2:
            inside = piece[1:-1].replace("\\", "\\\\")
            if inside[0] == "!":
                inside = "^" + inside[1:]
            letters = inside if inside.swapcase() == inside else inside + inside.swapcase()
            out.append(f"[{inside if inside[0] == '^' else letters}]")
        else:
            out.append(any_case(piece))
    return "".join(out)


def _at_any_depth(glob: str) -> bool:
    return glob.startswith("**/") or "/" not in glob.removesuffix("/**")


def under(root: Path, *globs: str) -> str:
    """A regex for the globs anywhere the policy would find them below root.

    The content of a folder that matches is included. Several globs in one regex must all
    be for any depth, or all for one place.
    """
    middle = "(.*/)?" if _at_any_depth(globs[0]) else ""
    bodies = [_glob_body(glob.removesuffix("/**").removeprefix("**/")) for glob in globs]
    body = bodies[0] if len(bodies) == 1 else f"({'|'.join(bodies)})"
    return f"^{exactly(root)}/{middle}{body}(/.*)?$"


def grouped(root: Path, rules: Iterable[tuple[str, bool]]) -> Iterator[tuple[list[str], list[str]]]:
    """(globs, exceptions) for rules (glob, is_default) that fit into one regex.

    One regex for many rules is much faster than many regexes.
    """
    groups: dict[tuple[bool, tuple[str, ...]], list[str]] = {}
    for glob, is_default in rules:
        key = (_at_any_depth(glob), tuple(exceptions(root, glob, is_default)))
        groups.setdefault(key, []).append(glob)
    for (_, unless), globs in groups.items():
        yield globs, list(unless)


def parents_under(root: Path, glob: str) -> Iterator[str]:
    """The folders named in a glob: "private/key.txt" gives "private".

    They must not be renamed, or the file inside would have a path without a rule.
    """
    any_depth = glob.startswith("**/")
    parts = glob.removesuffix("/**").removeprefix("**/").split("/")
    for i in range(1, len(parts)):
        folder = "/".join(parts[:i])
        if folder.strip("*?/"):
            middle = "(.*/)?" if any_depth else ""
            yield f"^{exactly(root)}/{middle}{_glob_body(folder)}$"


def dependency_file(root: Path) -> str:
    """Files in a package folder below root. The project itself may be inside another one."""
    names = "|".join(any_case(name) for name in DEPENDENCY_DIRS)
    return f"^{exactly(root)}/(.*/)?({names})/"


def exceptions(root: Path, glob: str, is_default: bool) -> list[str]:
    """Regexes for files that a default rule does not mean."""
    if not is_default:
        return []
    return [dependency_file(root), *([_CODE_FILES] if glob in _CODE_ALLOWED else [])]


def autostart(root: Path, names: Iterable[str] = AUTOSTART) -> str:
    """The files in AUTOSTART at any depth below root, with everything in them."""
    choices = "|".join(any_case(name) for name in names)
    return f"^{exactly(root)}/(.*/)?({choices})(/.*)?$"
