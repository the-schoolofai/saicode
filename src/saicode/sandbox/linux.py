"""Linux: namespaces, set up by the system's bubblewrap program, and a system call filter.

The command gets its own view of the computer. It starts empty, and only the folders in
the layout are put into it. Processes, users, shared memory and the network are separate,
and every process of the command is stopped when the command ends.

Mounts can only cover files that exist. Files that must not be created are found after
the command has ended, when nothing can run any more, and are renamed.
"""

from __future__ import annotations

import contextlib
import os
import platform
import re
import socket
import stat
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path

from saicode.sandbox import patterns, seccomp
from saicode.sandbox.layout import Layout, SandboxError
from saicode.sandbox.proxy import Proxy

# Fixed places: a "bwrap" from PATH could come from the project.
_BWRAP = (
    "/usr/bin/bwrap",
    "/usr/local/bin/bwrap",
    "/bin/bwrap",
    "/run/current-system/sw/bin/bwrap",
)
_SYSTEM_READ = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/opt")
_SYSTEM_OPTIONAL = ("/nix/store", "/run/current-system", "/gnu/store")

PROXY_PORT = 3128  # always free: the command has a network of its own
TEMP = "/tmp"
BLOCKED_SUFFIX = ".blocked-by-saicode"

# bwrap accepts 9000 arguments, and each covered path needs three.
MAX_COVERED = 2500
MAX_ENTRIES = 2_000_000

# Runs inside the sandbox before the command. It opens a port in the command's own network
# and gives the open socket to the proxy outside. No other process has to stay inside, and
# no path leads out.
_HELPER = f"""
import os, signal, socket, sys
channel = socket.socket(fileno=int(sys.argv[1]))
server = socket.create_server(("127.0.0.1", {PROXY_PORT}), backlog=64)
socket.send_fds(channel, [b"1"], [server.fileno()])
if channel.recv(1) != b"1":
    sys.exit("saicode: the sandbox network did not start")
channel.close()
server.close()
signal.signal(signal.SIGPIPE, signal.SIG_DFL)
os.execv("/bin/sh", ["/bin/sh", "-c", sys.argv[2]])
"""


def find_bwrap() -> str | None:
    """The system's bwrap, if only an administrator can change it."""
    for name in _BWRAP:
        with contextlib.suppress(OSError):
            info = os.stat(name)
            if stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022:
                return name
    return None


def _isolation() -> list[str]:
    return [
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
        "--unshare-net",
        "--die-with-parent",
        "--new-session",
        *("--cap-drop", "ALL"),
    ]


def problem() -> str | None:
    """Why the sandbox does not work on this computer, or None."""
    if platform.machine() not in seccomp.MACHINES:
        return f"the sandbox does not support {platform.machine()} processors yet."
    bwrap = find_bwrap()
    if bwrap is None:
        return (
            "the program bubblewrap is missing. Install it with your package manager, for "
            "example: sudo apt install bubblewrap"
        )
    test = [
        bwrap,
        *_isolation(),
        *_system(),
        *("--proc", "/proc", "--dev", "/dev"),
        "/usr/bin/true",
    ]
    try:
        result = subprocess.run(test, capture_output=True, timeout=20)
    except (OSError, subprocess.SubprocessError) as e:
        return f"{bwrap} could not be started ({e})."
    if result.returncode == 0:
        return None
    reason = result.stderr.decode("utf-8", errors="replace").strip()[:300]
    return (
        f"bubblewrap cannot create a sandbox here ({reason or result.returncode}). On Ubuntu "
        "24.04 load the AppArmor profile bwrap-userns-restrict from the package "
        "apparmor-profiles. In a container, user namespaces must be allowed."
    )


# ---- what is in the project -----------------------------------------------------------


Identity = tuple[int, int, int]


@dataclass
class Scan:
    autostart: dict[Path, Identity] = field(default_factory=dict)
    hidden: list[Path] = field(default_factory=list)  # protected files and host sockets


def _identity(path: Path) -> Identity:
    """The same for as long as the file is the same, also when its folder is renamed."""
    info = path.lstat()
    # A link cannot be covered, so it can be replaced, and the new one may get its number.
    return info.st_dev, info.st_ino, info.st_ctime_ns if stat.S_ISLNK(info.st_mode) else 0


class Scanner:
    """Finds protected files. Links are never followed."""

    def __init__(self, layout: Layout):
        self.layout = layout
        self._packages = {
            root: re.compile(patterns.dependency_file(root)) for root in layout.scanned
        }
        # Only rules written by the user or an administrator apply to downloaded packages.
        self._everywhere = any(not rule.is_default for rule in layout.rules)
        self._rules = {
            root: [
                (
                    re.compile(patterns.under(root, *globs)),
                    [re.compile(r) for r in unless],
                )
                for globs, unless in patterns.grouped(
                    root, ((rule.glob, rule.is_default) for rule in layout.rules)
                )
            ]
            for root in layout.scanned
        }
        self.closed_folders: set[Path] = set()  # hidden from the command, so unchanged
        self._auto = {root: re.compile(patterns.autostart(root)) for root in layout.scanned}

    def _is_hidden(self, root: Path, path: str) -> bool:
        return any(
            rule.search(path) and not any(e.search(path) for e in unless)
            for rule, unless in self._rules[root]
        )

    def scan(self, hidden: bool = True) -> Scan:
        """With hidden, look for everything; without, for autostart files after a command."""
        found = Scan()
        count = 0
        for root in self.layout.scanned:
            for folder, folders, files in os.walk(root):
                count += len(folders) + len(files)
                if count > MAX_ENTRIES:
                    raise SandboxError(
                        f"The project has more than {MAX_ENTRIES:,} files, too many to check for "
                        "protected ones. Start saicode in a smaller folder."
                    )
                descend = []
                in_packages = self._packages[root].search(folder + "/") is not None
                subfolders = set(folders)
                for name in (*folders, *files):  # this runs for every file: keep it cheap
                    text = f"{folder}/{name}"
                    is_folder = name in subfolders
                    packages = in_packages or name in patterns.DEPENDENCY_DIRS
                    if not packages and self._auto[root].search(text):
                        path = Path(text)
                        with contextlib.suppress(OSError):
                            found.autostart[path] = _identity(path)
                        continue  # read-only as a whole
                    if hidden and self._is_hidden(root, text):
                        found.hidden.append(Path(text))
                    elif not is_folder:
                        if hidden and _is_socket(text):
                            found.hidden.append(Path(text))
                    elif not os.path.islink(text) and (
                        not packages or (hidden and self._everywhere)
                    ):
                        if hidden and not os.access(text, os.R_OK | os.X_OK):
                            # The command could open it with chmod and find a protected file.
                            found.hidden.append(Path(text))
                            continue
                        if not hidden and Path(text) not in self.closed_folders:
                            _make_accessible(text, os.R_OK | os.X_OK)
                        descend.append(name)
                folders[:] = descend
        return found


def _make_accessible(folder: str | Path, needed: int) -> None:
    """A command may take away the rights to a folder to keep saicode from looking inside."""
    if not os.access(folder, needed):
        with contextlib.suppress(OSError):
            os.chmod(folder, stat.S_IMODE(os.stat(folder).st_mode) | 0o700)


def _is_socket(path: str) -> bool:
    try:
        return stat.S_ISSOCK(os.lstat(path).st_mode)
    except OSError:
        return False


def _blocked_name(path: Path) -> Path:
    other = path.with_name(path.name + BLOCKED_SUFFIX)
    number = 1
    while os.path.lexists(other):
        number += 1
        other = path.with_name(f"{path.name}{BLOCKED_SUFFIX}-{number}")
    return other


# ---- the command line -----------------------------------------------------------------


def _system() -> list[str]:
    args = []
    for name in _SYSTEM_READ:
        if os.path.islink(name):
            args += ["--symlink", os.readlink(name), name]
        elif os.path.isdir(name):
            args += ["--ro-bind", name, name]
    return args


class LinuxSandbox:
    """One command: start it with command_line(), then call finish()."""

    def __init__(self, layout: Layout, covers: Path):
        self.layout = layout
        self.scanner = Scanner(layout)
        self.before = Scan()
        self._made: list[Path] = []
        self._git_before: dict[Path, Identity] = {}
        # An empty file and an empty folder that nobody may open, to put over others.
        self._no_file, self._no_folder = covers / "file", covers / "folder"
        if not self._no_file.exists():
            self._no_file.touch(mode=0o000)
        if not self._no_folder.exists():
            self._no_folder.mkdir(mode=0o000)

    def command_line(self, command: str, seccomp_fd: int, channel_fd: int | None) -> list[str]:
        layout = self.layout
        bwrap = find_bwrap()
        if bwrap is None:
            raise SandboxError("bubblewrap is missing.")
        args = [bwrap, *_isolation(), *_system()]
        args += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/run", "--tmpfs", "/var"]
        for name in _SYSTEM_OPTIONAL:
            args += ["--ro-bind-try", name, name]
        args += ["--bind", str(layout.temp), TEMP, "--symlink", TEMP, "/var/tmp"]
        args += ["--dir", str(layout.home)]
        # A folder before the ones inside it, or it would cover them.
        views = {path: "--ro-bind" for path in layout.readable}
        views.update({path: "--bind" for path in layout.writable})
        for path, option in sorted(views.items(), key=lambda item: len(item[0].parts)):
            inside = any(folder in path.parents for folder in layout.writable)
            if option == "--bind" or not inside:
                args += [option, str(path), str(path)]
        args += self._protection()
        args += ["--remount-ro", "/", "--chdir", str(layout.project)]
        args += ["--seccomp", str(seccomp_fd), "--"]
        if channel_fd is None:
            return [*args, "/bin/sh", "-c", command]
        python = os.path.realpath(sys.executable)
        return [*args, python, "-I", "-S", "-c", _HELPER, str(channel_fd), command]

    def _protection(self) -> list[str]:
        layout = self.layout
        self.before = self.scanner.scan()
        self.scanner.closed_folders = set(self.before.hidden)
        readonly: list[Path] = []
        if layout.writable:
            if not layout.git_write:
                self._make_folder(layout.project / ".git")
            self._make_folder(layout.project / ".saicode")
            readonly += [*self.before.autostart, *layout.readonly]
        git_dir = layout.git_dir
        if git_dir is not None:
            readonly = [path for path in readonly if path != git_dir]
            self._git_before = _git_control_files(git_dir)
            readonly += self._git_before
        hidden = [*self.before.hidden, *layout.closed]
        hidden = [path for path in hidden if path not in layout.clean_configs]

        args: list[str] = []
        done: set[Path] = set()
        for path in sorted(readonly, key=lambda p: len(p.parts)):
            # A link cannot be covered, only the place it leads to. finish() checks the link.
            real = Path(os.path.realpath(path))
            if real not in done and real.exists() and self._is_writable(real):
                done.add(real)
                args += ["--ro-bind", str(real), str(real)]
        for path in hidden:
            real = Path(os.path.realpath(path))
            if real in done or not real.exists() or not self._is_visible(real):
                continue
            done.add(real)
            cover = self._no_folder if real.is_dir() else self._no_file
            args += ["--ro-bind", str(cover), str(real)]
        if len(done) > MAX_COVERED:
            raise SandboxError(
                f"The project has {len(done):,} protected files, more than the sandbox can cover. "
                "Start saicode in a smaller folder."
            )
        return args

    def _is_writable(self, path: Path) -> bool:
        return any(path != root and root in path.parents for root in self.layout.writable)

    def _is_visible(self, path: Path) -> bool:
        return any(root == path or root in path.parents for root in self.layout.readable) or (
            self._is_writable(path)
        )

    def _make_folder(self, path: Path) -> None:
        """An empty folder in place of one that must not be created."""
        if not os.path.lexists(path):
            path.mkdir()
            self._made.append(path)
            self.before.autostart[path] = _identity(path)

    def finish(self) -> list[str]:
        """Remove what command_line() made and rename what must not be there."""
        for path in self._made:
            with contextlib.suppress(OSError):  # rmdir: only if it is still empty
                path.rmdir()
                del self.before.autostart[path]
        self._made = []
        if not self.layout.writable:
            return []
        # The files found before were read-only, so they are harmless wherever they are now.
        known = {*self.before.autostart.values(), *self._git_before.values()}
        now = self.scanner.scan(hidden=False).autostart
        git_dir = self.layout.git_dir
        if git_dir is not None:
            now.update(_git_control_files(git_dir))
        found = [path for path, identity in now.items() if identity not in known]
        notes = []
        for path in found:
            other = _blocked_name(path)
            _make_accessible(path.parent, os.W_OK | os.X_OK)
            try:
                path.rename(other)
                what = f"so it was renamed to {other.name}."
            except OSError as e:
                what = f"and could not be renamed ({e.strerror}). DELETE IT before you go on."
            notes.append(f"{path} can start programs outside the sandbox, {what}")
        return notes


def _git_control_files(git_dir: Path) -> dict[Path, Identity]:
    """Everything directly in .git that a commit does not need to change."""
    return {
        path: _identity(path)
        for path in git_dir.iterdir()
        if not re.fullmatch(patterns.GIT_WRITABLE, path.name)
    }


def receive_listener(channel: socket.socket, proxy: Proxy) -> None:
    """Take the socket from _HELPER, in the background, and let the proxy use it."""

    def work() -> None:
        with channel, contextlib.suppress(OSError):
            _, fds, _, _ = socket.recv_fds(channel, 1, 1)
            if fds:
                proxy.listen_on(socket.socket(fileno=fds[0]))
                channel.sendall(b"1")

    threading.Thread(target=work, daemon=True).start()
