"""Command execution behind one interface.

Phase A1 ships the interface and an unsandboxed local runner. Phase A2 adds
an OS-level sandbox (andbox-runtime) behind the same interface,
so no other code changes when it arrives.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from saicode.core.credentials import key_variables


@dataclass
class RunResult:
    exit_code: int
    output: str
    timed_out: bool = False


class Runner(Protocol):
    name: str
    isolated: bool

    def run(self, command: str, cwd: Path, timeout: int = 300) -> RunResult: ...


def command_environment() -> dict[str, str]:
    """The environment for commands: everything except saicode's own API keys."""
    hidden = key_variables()
    return {name: value for name, value in os.environ.items() if name.upper() not in hidden}


def _stop(process: subprocess.Popen[str]) -> None:
    """Stop the command and every program it started."""
    if os.name == "nt":
        # The full path: Windows would also run a taskkill.exe from the current folder.
        system = os.path.join(os.environ.get("SYSTEMROOT", r"C:\Windows"), "System32")
        taskkill = [os.path.join(system, "taskkill.exe"), "/F", "/T", "/PID", str(process.pid)]
        with contextlib.suppress(OSError):
            subprocess.run(taskkill, capture_output=True)
    else:
        with contextlib.suppress(OSError):  # everything has ended already
            os.killpg(process.pid, signal.SIGKILL)
    process.kill()
    # A program that left the group may keep the output open: do not wait for it forever.
    with contextlib.suppress(subprocess.TimeoutExpired):
        process.communicate(timeout=5)


class LocalRunner:
    """Runs commands directly on this computer. No isolation."""

    name = "local"
    isolated = False

    def run(self, command: str, cwd: Path, timeout: int = 300) -> RunResult:
        # Shell is intentional: this runner executes the agent's shell tool commands.
        process = subprocess.Popen(
            command,
            shell=True,  # nosec B602
            cwd=cwd,
            env=command_environment(),
            stdin=subprocess.DEVNULL,  # a command that asks a question fails, it does not hang
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",  # output may be any bytes
            start_new_session=True,  # its own process group, so that _stop reaches all of it
        )
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            _stop(process)
            return RunResult(exit_code=-1, output=f"timed out after {timeout}s", timed_out=True)
        except BaseException:  # Ctrl-C: the new session does not get it from the terminal
            _stop(process)
            raise
        return RunResult(exit_code=process.returncode, output=(stdout + stderr).strip())


def create_runner(mode: str) -> Runner:
    if mode in ("off", "", None):
        return LocalRunner()
    raise ValueError(
        f"Sandbox mode '{mode}' is not available in this version (coming in phase A2)."
    )
