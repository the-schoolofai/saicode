"""Command execution behind one interface.

LocalRunner runs a command with all rights of the user. SandboxRunner runs it inside a
sandbox made by the operating system:

    macOS   the kernel sandbox (sandbox-exec)      macos.py
    Linux   namespaces (bubblewrap) and seccomp    linux.py, seccomp.py
    both    what is open and what is closed        layout.py, patterns.py
            the way to the network                 proxy.py, domains.py, tls.py

The rule for errors: if the sandbox cannot be built, the command does not run. It never
runs without the sandbox instead.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import socket
import sys
import tempfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Protocol

from saicode.core.credentials import key_variables
from saicode.sandbox.domains import DomainPolicy
from saicode.sandbox.layout import SandboxError, Settings, build_layout, sandbox_environment
from saicode.sandbox.process import RunResult, execute
from saicode.sandbox.proxy import Proxy

__all__ = [
    "LocalRunner",
    "RefusingRunner",
    "RunResult",
    "Runner",
    "SandboxError",
    "SandboxRunner",
    "create_runner",
    "settings_from",
]


class Runner(Protocol):
    name: str
    isolated: bool
    warning: str  # shown at the start: no sandbox although one was expected, or a weak one

    def run(self, command: str, cwd: Path, timeout: int = 300) -> RunResult: ...

    def describe(self) -> str: ...

    def close(self) -> None: ...


def command_environment() -> dict[str, str]:
    """The environment without a sandbox: everything except saicode's own API keys."""
    hidden = key_variables()
    return {name: value for name, value in os.environ.items() if name.upper() not in hidden}


class LocalRunner:
    """Runs commands directly on this computer. No isolation."""

    name = "local"
    isolated = False

    def __init__(self, warning: str = ""):
        self.warning = warning

    def run(self, command: str, cwd: Path, timeout: int = 300) -> RunResult:
        return execute(command, cwd, command_environment(), timeout, shell=True)

    def describe(self) -> str:
        return "No sandbox: this command runs with all your rights."

    def close(self) -> None:
        pass


class RefusingRunner:
    """Runs nothing: a sandbox is demanded and there is none. Files can still be edited."""

    name = "refused"
    isolated = False

    def __init__(self, reason: str):
        self.warning = f"Commands are refused: {reason}"

    def run(self, command: str, cwd: Path, timeout: int = 300) -> RunResult:
        raise SandboxError(self.warning)

    def describe(self) -> str:
        return self.warning

    def close(self) -> None:
        pass


# ---- the sandbox ----------------------------------------------------------------------


def backend_problem() -> str | None:
    """Why this computer has no sandbox, or None if it works. This starts a test program."""
    platform: str = sys.platform
    if platform == "darwin":
        from saicode.sandbox import macos

        return macos.problem()
    if platform.startswith("linux"):
        from saicode.sandbox import linux

        return linux.problem()
    return "there is no sandbox for this system yet. On Windows, run saicode inside WSL 2."


# The messages of the operating system when the sandbox refuses a file.
_REFUSED = (
    "Operation not permitted",
    "Read-only file system",
    "Permission denied",
    "EPERM",
    "EROFS",
)


_ATTEMPTS = 6  # see macos.never_started


def own_place_warning(project: Path) -> str:
    """A command may change the project. If saicode is in it, that includes saicode."""
    project = Path(os.path.realpath(project))
    for place in (sys.prefix, os.path.dirname(os.path.dirname(__file__))):
        if project in Path(os.path.realpath(place)).parents:
            return (
                "saicode is installed inside the project, so commands could change saicode "
                'itself. Install it outside, for example with "uv tool install saicode".'
            )
    return ""


class SandboxRunner:
    """Runs every command in a new sandbox. The temporary folder is kept for the session."""

    isolated = True

    def __init__(self, project: Path, settings: Settings):
        self.warning = own_place_warning(project)
        self.settings = settings
        self.project = project
        self.name = "macOS sandbox" if sys.platform == "darwin" else "Linux sandbox"
        self.session_domains: list[str] = []
        self._check_domains(())
        # A short path: the name of a unix socket may have only about 100 characters.
        base = "/tmp" if os.path.isdir("/tmp") else None
        # Two folders: the command may write to one, and must not know the other.
        self._folder = Path(os.path.realpath(tempfile.mkdtemp(prefix="saicode-", dir=base)))
        self.temp = self._folder / "tmp"
        self._covers = self._folder / "covers"
        self.temp.mkdir(mode=0o700)
        self._covers.mkdir(mode=0o700)
        try:
            build_layout(self.project, self.temp, self.settings)  # report mistakes at the start
        except BaseException:
            self.close()
            raise

    def _check_domains(self, more: Iterable[str]) -> DomainPolicy:
        settings = self.settings
        try:
            return DomainPolicy.parse(
                (*settings.allowed_domains, *self.session_domains, *more),
                settings.denied_domains,
                settings.internal_domains,
            )
        except ValueError as e:
            raise SandboxError(str(e)) from e

    def allow_domain(self, domain: str) -> None:
        """Open one more domain until saicode ends. Only for the user, never for the model."""
        self._check_domains((domain,))
        if domain not in self.session_domains:
            self.session_domains.append(domain)

    def describe(self) -> str:
        policy = self._check_domains(())
        rules = [*policy.allowed, *policy.internal]
        names = [("*." if r.wildcard else "") + r.host for r in rules]
        shown = ", ".join(names[:4]) + (f" and {len(names) - 4} more" if len(names) > 4 else "")
        where = "nothing in the project" if self.settings.mode == "read-only" else "the project"
        return f"Sandbox: can change {where}; network: {shown or 'none'}."

    def close(self) -> None:
        with contextlib.suppress(OSError):
            (self._covers / "folder").chmod(0o700)
        # rmtree does not follow links, not even ones that appear while it works.
        shutil.rmtree(self._folder, ignore_errors=True)

    # ---- one command -------------------------------------------------------------------

    def run(self, command: str, cwd: Path, timeout: int = 300) -> RunResult:
        if Path(os.path.realpath(cwd)) != Path(os.path.realpath(self.project)):
            # The boundary is the folder saicode was started in, never one from a command.
            raise SandboxError("The sandbox belongs to another folder.")
        if "\0" in command:
            raise ValueError("a command cannot contain a null character")
        policy = self._check_domains(())
        run = self._run_macos if sys.platform == "darwin" else self._run_linux
        result = run(command, policy, timeout)
        result.notes += self._explain(result)
        return result

    def _run_macos(self, command: str, policy: DomainPolicy, timeout: int) -> RunResult:
        from saicode.sandbox import macos

        layout = build_layout(self.project, self.temp, self.settings)
        env = sandbox_environment(self.settings, str(self.temp))
        with Proxy(policy) if policy.is_open else contextlib.nullcontext() as proxy:
            env |= proxy.environment() if proxy else {}
            rules = macos.profile(layout, proxy.port if proxy else None)
            args = macos.command_line(rules, command)
            for _ in range(_ATTEMPTS):
                result = execute(args, layout.project, env, timeout, stop_leftovers=True)
                if not macos.never_started(result.exit_code, result.output):
                    break  # the command ran, whatever came of it: never run it twice
            else:
                raise SandboxError("macOS could not read the rules of the sandbox. Try again.")
            result.network = list(proxy.events) if proxy else []
        return result

    def _run_linux(self, command: str, policy: DomainPolicy, timeout: int) -> RunResult:
        import platform

        from saicode.sandbox import linux, seccomp

        layout = build_layout(self.project, self.temp, self.settings)
        env = sandbox_environment(self.settings, linux.TEMP)
        sandbox = linux.LinuxSandbox(layout, self._covers)
        proxy = Proxy(policy, port=linux.PROXY_PORT) if policy.is_open else None
        inner: socket.socket | None = None
        read_end, write_end = os.pipe()
        try:
            os.write(write_end, seccomp.program(platform.machine()))  # smaller than a pipe
            os.close(write_end)
            write_end = -1
            if proxy is not None:
                env |= proxy.environment()
                outer, inner = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                linux.receive_listener(outer, proxy)
            fds = [read_end, *([inner.fileno()] if inner else [])]
            try:
                args = sandbox.command_line(command, read_end, inner.fileno() if inner else None)
                result = execute(
                    args, layout.project, env, timeout, pass_fds=fds, stop_leftovers=True
                )
            finally:
                notes = sandbox.finish()
            result.notes += notes
            result.network = list(proxy.events) if proxy else []
            return result
        finally:
            for fd in (read_end, write_end):
                if fd >= 0:
                    os.close(fd)
            if inner is not None:
                inner.close()
            if proxy is not None:
                proxy.__exit__()

    def _explain(self, result: RunResult) -> list[str]:
        """Why something may have failed, so that nobody has to guess."""
        notes = []
        for event in result.network:
            if not event["allowed"]:
                notes.append(
                    f"Network: {event['host']}:{event['port']} was refused, {event['reason']}."
                )
        if result.exit_code == 0 or result.timed_out:
            return notes
        if any(text in result.output for text in _REFUSED):
            notes.append(
                "The sandbox may have refused a file. Commands can change the project (not .git, "
                "editor or agent settings) and $TMPDIR, and cannot see the home folder or "
                "protected files."
            )
        if not self._check_domains(()).is_open and any(
            text in result.output for text in ("resolve", "ENOTFOUND", "getaddrinfo", "EAI_AGAIN")
        ):
            notes.append(
                "Commands have no network. The user can open a domain with /sandbox allow."
            )
        return notes


# ---- choosing a runner ----------------------------------------------------------------


def settings_from(config: Any) -> Settings:
    """The [sandbox] section of a loaded Config."""

    def names(key: str) -> tuple[str, ...]:
        return tuple(config.get(f"sandbox.{key}", []))

    return Settings(
        mode=config.get("sandbox.mode", "auto"),
        allowed_domains=names("allowed_domains"),
        denied_domains=names("denied_domains"),
        internal_domains=names("internal_domains"),
        allow_localhost=bool(config.get("sandbox.allow_localhost", False)),
        git_write=bool(config.get("sandbox.git_write", False)),
        read_paths=names("read_paths"),
        write_paths=names("write_paths"),
        pass_env=names("pass_env"),
        deny_read=tuple(config.get("permissions.deny_read", [])),
    )


def create_runner(config: Any, project: Path) -> Runner:
    """The runner for this configuration.

    "auto" continues without a sandbox if this computer has none, with a warning that is
    shown at the start and with every question. In every other case without a sandbox,
    commands are refused.
    """
    settings = settings_from(config)
    if settings.mode == "off":
        return LocalRunner()
    problem = backend_problem()
    if problem is None:
        try:
            return SandboxRunner(project, settings)
        except SandboxError as e:  # a mistake in the settings, or saicode runs in the home folder
            return RefusingRunner(str(e))
    if settings.mode == "auto" and not config.get("sandbox.required", False):
        return LocalRunner(warning=f"There is no sandbox: {problem}")
    return RefusingRunner(f"the sandbox does not work on this computer: {problem}")
