"""What a sandboxed command may see and change. No system calls to a sandbox happen here.

The idea: everything is closed, and this module lists what is open.

    write   the project and a private temporary folder
    read    the system, language toolchains, and the git folder that belongs to the project
    closed  the rest of the home folder, protected files, other projects, other users

The repository is untrusted. A path that comes from it (a link, a "gitdir:" line, a hooks
folder) can add protection, but never access.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from saicode.core.config import DEFAULTS
from saicode.core.credentials import key_variables
from saicode.core.redact import redact


class SandboxError(Exception):
    """The sandbox cannot be built. The command must not run."""


# Folders below the home folder that hold programs and packages, not personal files.
# Narrow on purpose: ~/.cargo and ~/.m2 also contain files with passwords.
TOOLCHAINS = (
    ".pyenv",
    ".rbenv",
    ".nvm",
    ".fnm",
    ".volta",
    ".asdf",
    ".sdkman/candidates",
    ".rustup",
    ".cargo/bin",
    ".cargo/env",
    ".cargo/git",
    ".cargo/registry",
    ".bun/bin",
    ".bun/install",
    ".deno",
    ".dotnet",
    ".nuget/packages",
    ".m2/repository",
    "go/bin",
    "go/pkg",
    ".local/bin",
    ".local/lib",
    ".local/pipx",
    ".local/share/fnm",
    ".local/share/mise",
    ".local/share/pipx",
    ".local/share/pnpm",
    ".local/share/uv",
    "Library/pnpm",
    "Library/Python",
)

# Settings that tools need. They are readable only while no password is found in them.
TOOL_SETTINGS = (
    ".gitconfig",
    ".gitignore",
    ".gitignore_global",
    ".config/git/config",
    ".config/git/ignore",
    ".cargo/config.toml",
)

# Variables that lead to a program outside the sandbox (an agent, a desktop, a terminal).
_BRIDGES = {
    *("SSH_AUTH_SOCK", "SSH_AGENT_PID", "GPG_AGENT_INFO", "DBUS_SESSION_BUS_ADDRESS"),
    *("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "DOCKER_HOST"),
    *("TMUX", "STY", "WSL_INTEROP", "KRB5CCNAME"),
}
_PROXIES = {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "NO_PROXY"}
_SECRET_NAME = re.compile(
    r"(?i)passw|passphrase|secret|credential|token|api_?key|private_?key|access_?key"
    r"|(^|_)(key|pat|pass|pwd|auth|dsn|cookie)$"
)


@dataclass(frozen=True)
class Rule:
    """A protected file rule (permissions.deny_read)."""

    glob: str
    is_default: bool


@dataclass(frozen=True)
class Layout:
    project: Path
    temp: Path
    home: Path
    writable: tuple[Path, ...]  # the project (unless read-only) and extra folders, not temp
    readable: tuple[Path, ...]  # in addition to the system folders
    rules: tuple[Rule, ...]
    readonly: tuple[Path, ...] = ()  # inside writable folders, found through git's settings
    scanned: tuple[Path, ...] = ()  # where the protected file rules apply
    clean_configs: tuple[Path, ...] = ()  # .git/config files without a password
    closed: tuple[Path, ...] = ()  # .git/config files with one
    git_write: bool = False
    allow_localhost: bool = False

    @property
    def git_dir(self) -> Path | None:
        """The project's own .git, if commands may commit to it."""
        dot_git = self.project / ".git"
        if self.git_write and self.project in self.writable and not dot_git.is_symlink():
            return dot_git if dot_git.is_dir() else None
        return None


@dataclass(frozen=True)
class Settings:
    """The [sandbox] section, already merged and checked by core/config.py."""

    mode: str = "auto"
    allowed_domains: tuple[str, ...] = ()
    denied_domains: tuple[str, ...] = ()
    internal_domains: tuple[str, ...] = ()
    allow_localhost: bool = False
    git_write: bool = False
    read_paths: tuple[str, ...] = ()
    write_paths: tuple[str, ...] = ()
    pass_env: tuple[str, ...] = ()
    deny_read: tuple[str, ...] = field(
        default_factory=lambda: tuple(DEFAULTS["permissions"]["deny_read"])
    )


# ---- small helpers --------------------------------------------------------------------


def _inside(path: Path, folder: Path) -> bool:
    return path == folder or folder in path.parents


def _small_text(path: Path, limit: int = 256 * 1024) -> str | None:
    """The text of a settings file, or None. Never waits: a repository may hold a pipe."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        with open(fd, "rb") as f:
            data = f.read(limit + 1)
    except OSError:
        return None
    return None if data is None or len(data) > limit else data.decode("utf-8", errors="replace")


def _has_no_password(path: Path) -> bool:
    text = _small_text(path)
    return text is not None and redact(text) == text


def _spellings(path: Path) -> list[Path]:
    """The path as written and the place it leads to."""
    real = Path(os.path.realpath(path))
    return [path] if real == path else [path, real]


# ---- git ------------------------------------------------------------------------------


def _pointer(path: Path, prefix: str = "") -> Path | None:
    """The folder named in a one-line file such as .git ("gitdir: ...") or commondir."""
    text = _small_text(path, 8192)
    if text is None or not text.startswith(prefix):
        return None
    target = text[len(prefix) :].strip()
    if not target or "\0" in target or "\n" in target:
        return None
    return Path(os.path.realpath(path.parent / target))


def _is_worktree_of(dot_git: Path, git_dir: Path) -> bool:
    """True if the git folder itself says that this worktree belongs to it.

    The .git file comes with the repository and could name any folder. The answer in the
    other direction is outside the project, where the repository cannot have written it.
    """
    text = _small_text(git_dir / "gitdir", 8192)
    return bool(text) and Path(os.path.realpath(str(text).strip())) == dot_git


def _named_in_config(config: Path, base: Path) -> Iterator[Path]:
    """Files and folders that the git settings use for programs or further settings."""
    text = _small_text(config) or ""
    for value in re.findall(r"(?im)^\s*(?:hookspath|fsmonitor|path)\s*=\s*(.+?)\s*$", text):
        value = value.strip('"')
        if value and "\0" not in value and not value.startswith("~"):
            for start in {base, config.parent}:
                path = Path(os.path.realpath(start / value))
                if path.exists():
                    yield path


def _git(project: Path) -> tuple[list[Path], list[Path], list[Path]]:
    """(folders to read, paths to keep read-only, settings files) for the project's git."""
    read: list[Path] = []
    keep: list[Path] = []
    configs: list[Path] = []
    dot_git = project / ".git"
    if dot_git.is_dir():
        keep.append(Path(os.path.realpath(dot_git)))
        configs.append(keep[0] / "config")
    elif dot_git.is_file():
        git_dir = _pointer(dot_git, "gitdir:")
        if git_dir is not None:
            keep.append(git_dir)
            configs.append(git_dir / "config")
            if not _inside(git_dir, project) and _is_worktree_of(dot_git, git_dir):
                common = _pointer(git_dir / "commondir") or git_dir
                # "commondir" is ../.. for every worktree that git made.
                if common == git_dir.parent.parent:
                    read.append(common)
                    configs.append(common / "config")
    else:
        # saicode was started in a folder inside a repository.
        for parent in project.parents:
            if (parent / ".git").is_dir() and not (parent / ".git").is_symlink():
                read.append(parent / ".git")
                configs.append(parent / ".git" / "config")
                break
    for config in configs:
        keep += [p for p in _named_in_config(config, project) if p != project]
    return read, keep, configs


# ---- the layout -----------------------------------------------------------------------


def _extra(paths: tuple[str, ...], setting: str, home: Path) -> list[Path]:
    """Folders added in the settings. A wrong one is an error, not a smaller sandbox."""
    found = []
    for text in paths:
        path = Path(text).expanduser()
        if not path.is_absolute():
            raise SandboxError(f"'{setting}' needs a full path, not \"{text}\".")
        real = Path(os.path.realpath(path))
        if _inside(home, real):
            raise SandboxError(f"'{setting}' must not open the whole home folder ({text}).")
        if real.exists():
            found += _spellings(path) if setting.endswith("read_paths") else [real]
    return found


def _search_path(home: Path, project: Path) -> Iterator[Path]:
    """Folders on the user's PATH that are below the home folder."""
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        path = Path(entry)
        if path.is_absolute() and path.is_dir():
            for spelling in _spellings(path):
                if _inside(spelling, home) and not _inside(project, spelling):
                    yield spelling


def build_layout(project: Path, temp: Path, settings: Settings, home: Path | None = None) -> Layout:
    project = Path(os.path.realpath(project))
    home = Path(os.path.realpath(home or Path.home()))
    if _inside(home, project):
        raise SandboxError(
            f"The project folder {project} contains your home folder, so a sandbox could not "
            "protect anything. Start saicode in the folder of one project."
        )
    for path in (project, temp, home):
        if re.search(r"[\x00-\x1f\x7f]", str(path)):
            raise SandboxError("The path of the project folder has a control character in it.")

    git_read, git_keep, git_configs = _git(project)
    readable: list[Path] = [project]
    for name in TOOLCHAINS:
        if (home / name).exists():
            readable += _spellings(home / name)
    # The Python that runs saicode and the packages of its environment.
    for prefix in (sys.base_prefix, sys.prefix):
        if not _inside(home, Path(prefix)):
            readable += _spellings(Path(prefix))
    readable += _search_path(home, project)
    for name in TOOL_SETTINGS:
        if _has_no_password(home / name):
            readable += _spellings(home / name)
    readable += git_read
    extra_read = _extra(settings.read_paths, "sandbox.read_paths", home)
    readable += extra_read

    write = _extra(settings.write_paths, "sandbox.write_paths", home)
    if settings.mode != "read-only":
        write.insert(0, project)
    else:
        write = []
    defaults = set(DEFAULTS["permissions"]["deny_read"])
    # A folder that contains the whole home folder is never opened.
    opened = [p for p in dict.fromkeys(readable) if not _inside(home, p)]
    scanned = [p for p in dict.fromkeys((project, *write, *extra_read)) if p.is_dir()]
    clean = [c for c in git_configs if _has_no_password(c)]
    return Layout(
        project=project,
        temp=temp,
        home=home,
        writable=tuple(dict.fromkeys(write)),
        readable=tuple(opened),
        rules=tuple(Rule(glob, glob in defaults) for glob in settings.deny_read),
        readonly=tuple(dict.fromkeys(git_keep)),
        scanned=tuple(p for p in scanned if not any(q in p.parents for q in scanned)),
        clean_configs=tuple(clean),
        closed=tuple(c for c in git_configs if c not in clean),
        git_write=settings.git_write,
        allow_localhost=settings.allow_localhost,
    )


# ---- environment ----------------------------------------------------------------------


def sandbox_environment(settings: Settings, temp: str) -> dict[str, str]:
    """Variables for a sandboxed command: nothing that looks like a password or a bridge."""
    never = key_variables()
    wanted = {name.upper() for name in settings.pass_env}
    env = {}
    for name, value in os.environ.items():
        upper = name.upper()
        if upper in never or upper in _PROXIES:
            continue
        if upper not in wanted and (
            upper in _BRIDGES
            or upper.startswith("VSCODE_")
            or _SECRET_NAME.search(name)
            or redact(value) != value
        ):
            continue
        env[name] = value
    env.update(
        TMPDIR=temp,
        TMP=temp,
        TEMP=temp,
        # The usual caches are in the home folder, which is closed.
        XDG_CACHE_HOME=f"{temp}/cache",
        PIP_CACHE_DIR=f"{temp}/cache/pip",
        UV_CACHE_DIR=f"{temp}/cache/uv",
        GOCACHE=f"{temp}/cache/go",
        npm_config_cache=f"{temp}/cache/npm",
        npm_config_update_notifier="false",
        PIP_DISABLE_PIP_VERSION_CHECK="1",
        GIT_OPTIONAL_LOCKS="0",  # "git status" must not try to write to .git
        GIT_TERMINAL_PROMPT="0",
        SAICODE_SANDBOX="1",
    )
    return env
