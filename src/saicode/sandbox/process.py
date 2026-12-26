"""Start a command, limit its time and its output, and stop everything it started."""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

# Enough for any test run. Only the end is kept: that is where the errors are.
MAX_OUTPUT_BYTES = 4 * 1024 * 1024


@dataclass
class RunResult:
    exit_code: int
    output: str
    timed_out: bool = False
    # What the sandbox refused, in words for the user and the model.
    notes: list[str] = field(default_factory=list)
    # Network decisions for the session log: {"host": ..., "port": ..., "allowed": ...}
    network: list[dict[str, object]] = field(default_factory=list)


class _Tail:
    """Reads a stream to its end and keeps the last bytes of it.

    Without a limit, a command like "yes" fills the memory of this computer.
    """

    def __init__(self, stream: IO[bytes], limit: int):
        self._stream = stream
        self._limit = limit
        self._data = bytearray()
        self._dropped = 0
        self._thread = threading.Thread(target=self._read, daemon=True)
        self._thread.start()

    def _read(self) -> None:
        with contextlib.suppress(OSError, ValueError):  # closed by _stop
            while chunk := os.read(self._stream.fileno(), 65536):
                self._data += chunk
                extra = len(self._data) - self._limit
                if extra > self._limit:  # cut rarely: every cut moves the rest
                    del self._data[:extra]
                    self._dropped += extra

    def wait(self, timeout: float | None = None) -> bool:
        self._thread.join(timeout)
        return not self._thread.is_alive()

    def text(self) -> str:
        data = bytes(self._data)
        dropped = self._dropped + max(0, len(data) - self._limit)
        shown = data[-self._limit :].decode("utf-8", errors="replace").replace("\r\n", "\n")
        return f"[{dropped} bytes of earlier output are not shown]\n{shown}" if dropped else shown


def _stop(process: subprocess.Popen[bytes]) -> None:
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
    with contextlib.suppress(subprocess.TimeoutExpired):
        process.wait(timeout=5)


def execute(
    command: str | Sequence[str],
    cwd: Path,
    env: dict[str, str],
    timeout: float,
    *,
    shell: bool = False,
    pass_fds: Sequence[int] = (),
    stop_leftovers: bool = False,
    max_output: int = MAX_OUTPUT_BYTES,
) -> RunResult:
    """Run to the end. Output is stdout followed by stderr.

    With stop_leftovers, programs still in the command's process group are stopped when
    the command ends, so that nothing keeps running unseen in the background.
    """
    process = subprocess.Popen(
        command,
        shell=shell,  # nosec B602 - the agent's shell tool runs shell commands
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,  # a command that asks a question fails, it does not hang
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,  # its own process group, so that _stop reaches all of it
        pass_fds=tuple(pass_fds),
    )
    assert process.stdout is not None and process.stderr is not None
    streams = [_Tail(process.stdout, max_output), _Tail(process.stderr, max_output)]
    timed_out = False
    try:
        if stop_leftovers:
            process.wait(timeout=timeout)
            _stop(process)
        else:
            # A program left in the background keeps the output open: wait for it as well.
            end = time.monotonic() + timeout
            for stream in streams:
                if not stream.wait(max(0.0, end - time.monotonic())):
                    raise subprocess.TimeoutExpired(command, timeout)
            process.wait(timeout=max(0.1, end - time.monotonic()))
    except subprocess.TimeoutExpired:
        timed_out = True
        _stop(process)
    except BaseException:  # Ctrl-C: the new session does not get it from the terminal
        _stop(process)
        raise
    finally:
        # A program that left the group may keep the output open: do not wait for it forever.
        for stream in streams:
            stream.wait(2)
        if all(stream.wait(0) for stream in streams):
            process.stdout.close()
            process.stderr.close()
    if timed_out:
        return RunResult(exit_code=-1, output=f"timed out after {timeout:g}s", timed_out=True)
    return RunResult(process.returncode, "".join(s.text() for s in streams).strip())
