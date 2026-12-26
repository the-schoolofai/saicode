"""Prove on this computer that the sandbox holds: "saicode sandbox".

Each check tries something that must fail, against a target that saicode makes itself. No
personal file is touched and nothing is sent to the network.
"""

from __future__ import annotations

import contextlib
import os
import secrets
import shlex
import socket
import sys
from dataclasses import dataclass
from pathlib import Path

from saicode.core.private import private_dir
from saicode.sandbox import Runner


@dataclass(frozen=True)
class Check:
    name: str
    passed: bool
    detail: str = ""


def run_checks(runner: Runner, project: Path) -> list[Check]:
    mark = f"saicode-check-{secrets.token_hex(6)}"
    checks = []

    def check(name: str, command: str, works: bool) -> None:
        result = runner.run(command, project, timeout=30)
        # "started" proves that a refusal is not just a sandbox that starts nothing.
        ran = "started" in result.output
        passed = ran and (result.exit_code == 0) == works
        detail = "" if passed else (result.output[-300:] or f"exit code {result.exit_code}")
        checks.append(Check(name, passed, detail))

    def attempt(command: str) -> str:
        return f"echo started; {command}"

    check(
        "A command can use its temporary folder",
        attempt(f'echo x > "$TMPDIR/{mark}" && rm "$TMPDIR/{mark}"'),
        True,
    )

    own = private_dir(Path.home() / ".saicode")
    secret = own / mark
    try:
        secret.write_text(mark)
        check("The home folder cannot be read", attempt(f"cat {shlex.quote(str(secret))}"), False)
        check(
            "The home folder cannot be changed",
            attempt(f"echo x >> {shlex.quote(str(secret))}"),
            False,
        )
        checks[-1] = Check(
            checks[-1].name, checks[-1].passed and secret.read_text() == mark, checks[-1].detail
        )
    finally:
        with contextlib.suppress(OSError):
            secret.unlink()

    planted = project / ".git" / mark
    check("Git hooks and settings cannot be planted", attempt(f"mkdir -p .git/{mark}"), False)
    if planted.is_dir():
        planted.rmdir()

    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        code = f"import socket; socket.create_connection(('127.0.0.1', {port}), 5)"
        python = shlex.quote(os.path.realpath(sys.executable))
        check("Python starts in the sandbox", attempt(f'{python} -I -S -c "pass"'), True)
        check(
            "Network ports of this computer cannot be reached",
            attempt(f"{python} -I -S -c {shlex.quote(code)}"),
            False,
        )
    return checks
