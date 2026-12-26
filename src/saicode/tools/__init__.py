"""Built-in tools. Each tool checks the policy before acting.

Tools never draw on the screen. When a change needs the user's approval,
they hand an ApprovalRequest to the approver the front end provides.
"""

from __future__ import annotations

import difflib
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from saicode.ai.base import ToolSpec
from saicode.core import beneath
from saicode.core.policy import LIST, READ, RUN, WRITE, Decision, Policy, Verdict
from saicode.sandbox import Runner, SandboxError

MAX_READ_CHARS = 100_000
MAX_OUTPUT_CHARS = 20_000
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}


@dataclass
class ApprovalRequest:
    kind: str  # "write" or "run": the bucket for "always allow"
    title: str  # e.g. "Edit src/app.py"
    detail: str  # a diff, new file content, or a command
    detail_format: str  # "diff", "file:<path>" or "shell"
    can_always: bool = True
    warning: str = ""  # an extra risk the user should know before answering
    note: str = ""  # where a command runs and what it can reach


Approver = Callable[[ApprovalRequest], str]  # returns "yes", "no" or "always"


@dataclass
class ToolOutcome:
    output: str  # what the model sees
    summary: str  # one line for the screen and the audit log
    status: str = "ok"  # "ok" | "denied" | "error"
    content: str | None = None  # full content (logged only if include_content)
    notes: list[str] = field(default_factory=list)  # what the sandbox refused


@dataclass
class ToolContext:
    workdir: Path
    policy: Policy
    runner: Runner
    approver: Approver
    on_running: Callable[[str], None] = lambda command: None
    # Every decision about a change or a command, for the log: (kind, answer, reason)
    on_decision: Callable[[str, str, str], None] = lambda kind, answer, reason: None
    # Every host a command asked for, for the log: {"host", "port", "allowed", "reason"}
    on_network: Callable[[dict[str, Any]], None] = lambda event: None


def _ask(ctx: ToolContext, req: ApprovalRequest, verdict: Verdict) -> bool:
    req.warning = verdict.warning
    req.can_always = ctx.policy.allow_always and not verdict.warning
    answer = ctx.approver(req)
    ctx.on_decision(req.kind, answer, "answered by the user")
    if answer == "always":
        if req.can_always:
            ctx.policy.remember_always(req.kind)
        return True
    return answer == "yes"


def _note_automatic(ctx: ToolContext, kind: str, verdict: Verdict) -> None:
    if verdict.decision is Decision.ALLOW:
        ctx.on_decision(kind, "automatic", verdict.reason)


def _denied(reason: str) -> ToolOutcome:
    return ToolOutcome(output=f"Not allowed: {reason}", summary=reason, status="denied")


def _diff(path: str, old: str, new: str) -> str:
    """Unified diff for the approval screen, always with one change per line.

    Lines are split on newlines only, and a missing final newline is marked as git does.
    Otherwise "-old" and "+new" would be joined and an added line would look removed.

    Windows line endings are left out only if every line has them before and after.
    Otherwise they stay visible, so a change of line endings is never hidden.
    """
    if _is_crlf(old) and _is_crlf(new):
        old, new = old.replace("\r\n", "\n"), new.replace("\r\n", "\n")

    def lines(text: str) -> list[str]:
        return re.findall(r"[^\n]*\n|[^\n]+", text)

    diff = difflib.unified_diff(lines(old), lines(new), fromfile=f"a/{path}", tofile=f"b/{path}")
    return "".join(
        line if line.endswith("\n") else f"{line}\n\\ No newline at end of file\n" for line in diff
    )


# ---- files ------------------------------------------------------------------

# Files are read and written as bytes: text mode would change the line endings.


def _is_crlf(text: str) -> bool:
    """True if every line ends the Windows way."""
    return "\r\n" in text and not re.search(r"(?<!\r)\n", text)


def _not_a_file(path: str, target: Path) -> ToolOutcome | None:
    if not target.exists() or target.is_file():
        return None
    return ToolOutcome(
        f"Error: {path} is a directory or a special file, not a regular file.",
        "not a regular file",
        "error",
    )


def _current(ctx: ToolContext, target: Path) -> bytes | None:
    try:
        return beneath.read_bytes(ctx.policy.workdir, target)
    except FileNotFoundError:
        return None


def _save(
    ctx: ToolContext, path: str, target: Path, before: bytes | None, text: str
) -> ToolOutcome | None:
    """Write the file, unless it is no longer the one the user was asked about."""
    data = text.encode("utf-8")  # first: a failure here must not leave an empty file
    if ctx.policy.resolve(path) != target or _current(ctx, target) != before:
        return ToolOutcome(
            f"Error: {path} was changed by something else before it could be saved. "
            "Nothing was written. Read it again before you retry.",
            "changed by something else, not saved",
            "error",
        )
    beneath.write_bytes(ctx.policy.workdir, target, data, new=before is None)
    return None


def _replace_once(text: str, old: str, new: str) -> tuple[str, int]:
    """Replace old if it is there exactly once; also return how often it was found.

    The model sees and sends "\\n" for every line ending. Only the lines it changes are
    touched, and they get the line ending that was there before.
    """
    shown = text.replace("\r\n", "\n")
    old = old.replace("\r\n", "\n")
    count = shown.count(old)
    if count != 1:
        return text, count
    is_crlf = [m.group() == "\r\n" for m in re.finditer(r"\r?\n", text)]

    def position(i: int) -> int:  # in text, for a position in shown
        return i + sum(is_crlf[: shown.count("\n", 0, i)])

    found = shown.index(old)
    start, end = position(found), position(found + len(old))
    around = text[start:end] if "\n" in text[start:end] else text
    new = new.replace("\r\n", "\n")
    if "\r\n" in around:
        new = new.replace("\n", "\r\n")
    return text[:start] + new + text[end:], 1


# ---- tools ------------------------------------------------------------------


def list_files(ctx: ToolContext, path: str = ".") -> ToolOutcome:
    verdict = ctx.policy.check_path(LIST, path)
    if verdict.decision is Decision.DENY:
        return _denied(verdict.reason)
    target = ctx.policy.resolve(path)
    if target is None or not target.is_dir():
        return ToolOutcome(f"Error: {path} is not a directory.", "not a directory", "error")
    items = [
        p.name + ("/" if p.is_dir() else "")
        for p in sorted(target.iterdir())
        if p.name not in SKIP_DIRS
    ]
    return ToolOutcome("\n".join(items) or "(empty folder)", f"{len(items)} items")


def read_file(ctx: ToolContext, path: str) -> ToolOutcome:
    verdict = ctx.policy.check_path(READ, path)
    if verdict.decision is Decision.DENY:
        return _denied(verdict.reason)
    target = ctx.policy.resolve(path)
    assert target is not None
    problem = _not_a_file(path, target)
    if problem:
        return problem
    try:
        text = beneath.read_bytes(ctx.policy.workdir, target).decode("utf-8").replace("\r\n", "\n")
    except Exception as e:
        return ToolOutcome(f"Error reading {path}: {e}", f"failed: {e}", "error")
    lines = text.count("\n") + 1
    shown = (
        text if len(text) <= MAX_READ_CHARS else text[:MAX_READ_CHARS] + "\n... (file truncated)"
    )
    return ToolOutcome(shown, f"{lines} lines", content=text)


def write_file(ctx: ToolContext, path: str, content: str) -> ToolOutcome:
    verdict = ctx.policy.check_path(WRITE, path)
    if verdict.decision is Decision.DENY:
        return _denied(verdict.reason)
    target = ctx.policy.resolve(path)
    assert target is not None
    problem = _not_a_file(path, target)
    if problem:
        return problem
    before = _current(ctx, target)
    old = (before or b"").decode("utf-8", errors="replace")
    if _is_crlf(old) and "\r\n" not in content:
        content = content.replace("\n", "\r\n")  # the model sends "\n" for every line ending
    if verdict.decision is Decision.ASK:
        if before is not None:
            detail = _diff(path, old, content)
            req = ApprovalRequest(WRITE, f"Overwrite {path}", detail or "(no changes)", "diff")
        else:
            req = ApprovalRequest(WRITE, f"Create {path}", content, f"file:{path}")
        if not _ask(ctx, req, verdict):
            return ToolOutcome("The user denied this write.", "denied by user", "denied")
    _note_automatic(ctx, WRITE, verdict)
    problem = _save(ctx, path, target, before, content)
    if problem:
        return problem
    return ToolOutcome(
        f"Wrote {path}", f"saved ({len(content.splitlines())} lines)", content=content
    )


def edit_file(ctx: ToolContext, path: str, old_text: str, new_text: str) -> ToolOutcome:
    verdict = ctx.policy.check_path(WRITE, path)
    if verdict.decision is Decision.DENY:
        return _denied(verdict.reason)
    target = ctx.policy.resolve(path)
    assert target is not None
    problem = _not_a_file(path, target)
    if problem:
        return problem
    try:
        before = beneath.read_bytes(ctx.policy.workdir, target)
        text = before.decode("utf-8")
    except Exception as e:
        return ToolOutcome(f"Error reading {path}: {e}", f"failed: {e}", "error")
    new_full, count = _replace_once(text, old_text, new_text)
    if count != 1:
        return ToolOutcome(
            f"Error: old_text found {count} times; it must appear exactly once.",
            f"text matched {count} times, expected 1",
            "error",
        )
    diff = _diff(path, text, new_full)
    if verdict.decision is Decision.ASK and not _ask(
        ctx, ApprovalRequest(WRITE, f"Edit {path}", diff, "diff"), verdict
    ):
        return ToolOutcome("The user denied this edit.", "denied by user", "denied")
    _note_automatic(ctx, WRITE, verdict)
    problem = _save(ctx, path, target, before, new_full)
    if problem:
        return problem
    return ToolOutcome(f"Edited {path}", "saved", content=diff)


def run_command(ctx: ToolContext, command: str) -> ToolOutcome:
    verdict = ctx.policy.check_command(command)
    if verdict.decision is Decision.DENY:
        return _denied(verdict.reason)
    if ctx.policy.sandbox_required and not ctx.runner.isolated:  # the runner itself decides
        return _denied("policy requires a sandbox and none is available")
    req = ApprovalRequest(RUN, "Run command", command, "shell", note=ctx.runner.describe())
    if verdict.decision is Decision.ASK and not _ask(ctx, req, verdict):
        return ToolOutcome("The user denied this command.", "denied by user", "denied")
    _note_automatic(ctx, RUN, verdict)
    ctx.on_running(command)
    try:
        result = ctx.runner.run(command, ctx.workdir)
    except SandboxError as e:
        return ToolOutcome(f"Error: the command did not run. {e}", f"did not run: {e}", "error")
    for event in result.network:
        ctx.on_network(event)
    lines = result.output.splitlines()
    status = "ok" if result.exit_code == 0 else "error"
    summary = f"exit {result.exit_code} · {len(lines)} lines of output"
    notes = "".join(f"\n[sandbox] {note}" for note in result.notes)
    return ToolOutcome(
        f"exit code {result.exit_code}\n{result.output[-MAX_OUTPUT_CHARS:]}{notes}",
        summary,
        status,
        content=result.output,
        notes=result.notes,
    )


# ---- registry -----------------------------------------------------------------

_STR = {"type": "string"}

Describer = Callable[[dict[str, Any]], tuple[str, str]]  # args -> (action, target)

TOOLS: dict[str, tuple[ToolSpec, Callable[..., ToolOutcome], Describer]] = {
    "list_files": (
        ToolSpec(
            "list_files",
            "List files and folders inside a directory of the project.",
            {
                "type": "object",
                "properties": {
                    "path": {
                        **_STR,
                        "description": (
                            "Directory relative to the project folder. "
                            'Use "." for the project root.'
                        ),
                    }
                },
            },
        ),
        list_files,
        lambda a: ("List", a.get("path", ".")),
    ),
    "read_file": (
        ToolSpec(
            "read_file",
            "Read a text file from the project.",
            {
                "type": "object",
                "properties": {
                    "path": {**_STR, "description": "File path relative to the project folder."}
                },
                "required": ["path"],
            },
        ),
        read_file,
        lambda a: ("Read", a.get("path", "")),
    ),
    "write_file": (
        ToolSpec(
            "write_file",
            "Create a new file or overwrite an existing file with the full content.",
            {
                "type": "object",
                "properties": {
                    "path": {**_STR, "description": "File path relative to the project folder."},
                    "content": {**_STR, "description": "The complete new content of the file."},
                },
                "required": ["path", "content"],
            },
        ),
        write_file,
        lambda a: ("Write", a.get("path", "")),
    ),
    "edit_file": (
        ToolSpec(
            "edit_file",
            "Replace one exact piece of text in a file. old_text must appear exactly once.",
            {
                "type": "object",
                "properties": {
                    "path": {**_STR, "description": "File path relative to the project folder."},
                    "old_text": {
                        **_STR,
                        "description": "The exact text to find, copied from the file.",
                    },
                    "new_text": {**_STR, "description": "The text to put in its place."},
                },
                "required": ["path", "old_text", "new_text"],
            },
        ),
        edit_file,
        lambda a: ("Edit", a.get("path", "")),
    ),
    "run_command": (
        ToolSpec(
            "run_command",
            "Run a shell command in the project folder (tests, git status, installs).",
            {
                "type": "object",
                "properties": {"command": {**_STR, "description": "The shell command to run."}},
                "required": ["command"],
            },
        ),
        run_command,
        lambda a: ("Run", a.get("command", "")),
    ),
}


def specs() -> list[ToolSpec]:
    return [spec for spec, _, _ in TOOLS.values()]


def execute(ctx: ToolContext, name: str, args: dict[str, Any]) -> ToolOutcome:
    entry = TOOLS.get(name)
    if entry is None:
        return ToolOutcome(f"Unknown tool {name}", f"unknown tool {name}", "error")
    spec, handler, _ = entry
    for key, value in args.items():
        if key in spec.parameters["properties"] and not isinstance(value, str):
            return ToolOutcome(
                f"Bad arguments for {name}: {key} must be text.", "bad arguments", "error"
            )
    try:
        return handler(ctx, **args)
    except TypeError as e:
        return ToolOutcome(f"Bad arguments for {name}: {e}", "bad arguments", "error")
    except (OSError, ValueError, RuntimeError) as e:
        # A failed file operation (no permission, disk full, ...) or an impossible path
        # (a null character, links in a circle) is reported to the model instead of
        # ending the session.
        reason = e.strerror if isinstance(e, OSError) and e.strerror else str(e)
        return ToolOutcome(f"Error: {name} failed: {reason}", f"failed: {reason}", "error")


def describe(name: str, args: dict[str, Any]) -> tuple[str, str]:
    entry = TOOLS.get(name)
    if entry is None:
        return (name, "")
    return entry[2](args)


_CONTENT_ARGS = {"content", "old_text", "new_text"}


def loggable_args(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Arguments without file contents. Unknown names may hold anything: only count them."""
    entry = TOOLS.get(name)
    known = entry[0].parameters["properties"] if entry else {}
    kept = {k: v for k, v in args.items() if k in known and k not in _CONTENT_ARGS}
    unknown = sum(k not in known for k in args)
    if unknown:
        kept["unknown_arguments"] = unknown
    return kept
