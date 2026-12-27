"""Regression tests: time limits, unusual input, retries, races and line endings."""

from __future__ import annotations

import io
import os
import re
import signal
import sys
import threading
import time
import tomllib
from pathlib import Path

import pytest
from rich.console import Console

from conftest import FakeProvider, reply, write
from saicode import tools
from saicode.ai.base import ProviderError
from saicode.cli.main import run_interactive
from saicode.core import agent as agent_module
from saicode.core.agent import Agent
from saicode.core.config import load_config
from saicode.core.events import EventBus
from saicode.core.policy import Policy
from saicode.sandbox import LocalRunner
from saicode.tui import app

ROOT = Path(__file__).parents[1]
posix_only = pytest.mark.skipif(os.name == "nt", reason="needs POSIX")


def make_ctx(project: Path, approver=lambda req: "yes") -> tools.ToolContext:
    return tools.ToolContext(
        project, Policy(load_config(project), project), LocalRunner(), approver
    )


def make_agent(project: Path, replies: list, sleep=lambda s: None) -> tuple[Agent, list]:
    bus = EventBus(user="tester")
    events: list = []
    bus.subscribe(events.append)
    provider = FakeProvider(replies)
    agent = Agent(provider=provider, model="m1", bus=bus, ctx=make_ctx(project), sleep=sleep)
    return agent, events


def types(events: list) -> list[str]:
    return [e.type for e in events]


def interrupt(*args, **kwargs):
    raise KeyboardInterrupt


@pytest.fixture
def console(monkeypatch):
    fake = Console(
        file=io.StringIO(), width=100, force_terminal=False, color_system=None, legacy_windows=False
    )
    monkeypatch.setattr(app, "console", fake)
    return fake


def make_app(project: Path, workdir: Path | None = None, user: str = "tester") -> app.App:
    agent, _ = make_agent(project, [])
    agent.bus.user = user
    return app.App(
        config=load_config(project),
        provider=agent.provider,
        agent=agent,
        bus=agent.bus,
        policy=agent.ctx.policy,
        log=None,
        key_source="test",
        workdir=workdir or project,
        runner=LocalRunner(),
    )


# ---- V13: the time limit stops everything the command started -------------------

CHILD = """
import pathlib, time
pathlib.Path("started").touch()
time.sleep(3)
pathlib.Path("late").touch()
"""
PARENT = """
import subprocess, sys
subprocess.run([sys.executable, "child.py"])
"""


def start_family(project: Path) -> str:
    write(project / "child.py", CHILD)
    write(project / "parent.py", PARENT)
    return f'"{sys.executable}" parent.py'


def assert_child_was_stopped(project: Path) -> None:
    started = (project / "started").stat().st_mtime  # fails if the child never ran
    time.sleep(max(0, started + 4 - time.time()))
    assert not (project / "late").exists()


def test_time_limit_stops_child_programs(project):
    result = LocalRunner().run(start_family(project), project, timeout=2)
    assert result.timed_out and result.output == "timed out after 2s"
    assert_child_was_stopped(project)


@posix_only
def test_ctrl_c_stops_child_programs(project):
    # Set on purpose: SIGINT is ignored when the tests run as a background job.
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        threading.Timer(1.5, os.kill, (os.getpid(), signal.SIGINT)).start()
        with pytest.raises(KeyboardInterrupt):
            LocalRunner().run(start_family(project), project, timeout=30)
    finally:
        signal.signal(signal.SIGINT, before)
    assert_child_was_stopped(project)


@posix_only
def test_commands_cannot_read_the_keyboard(project):
    write(project / "ask.py", "import sys\nprint(repr(sys.stdin.read()))\n")
    keyboard, typing = os.pipe()
    os.write(typing, b"typed by the user")
    os.close(typing)
    stdin = os.dup(0)
    os.dup2(keyboard, 0)
    try:
        result = LocalRunner().run(f'"{sys.executable}" ask.py', project, timeout=30)
    finally:
        os.dup2(stdin, 0)
        os.close(stdin)
        os.close(keyboard)
    assert result.exit_code == 0 and result.output == "''"


def test_output_and_exit_code_are_returned(project):
    code = "import sys\nprint('out')\nprint('err', file=sys.stderr)\nsys.exit(3)\n"
    write(project / "both.py", code)
    result = LocalRunner().run(f'"{sys.executable}" both.py', project)
    assert (result.exit_code, result.output.split(), result.timed_out) == (3, ["out", "err"], False)


# ---- V14: unusual input does not end the session --------------------------------


@pytest.mark.parametrize(
    ("name", "args"),
    [
        ("read_file", {"path": "a\0b"}),
        ("list_files", {"path": "\0"}),
        ("write_file", {"path": "a\0b", "content": "x"}),
        ("edit_file", {"path": "a\0b", "old_text": "a", "new_text": "b"}),
        ("run_command", {"command": "echo \0"}),
        ("run_command", {"command": 5}),
        ("read_file", {"path": None}),
        ("list_files", {"path": ["."]}),
        ("write_file", {"path": "app.py", "content": None}),
        ("write_file", {"path": "app.py", "content": "half \ud800"}),
        ("edit_file", {"path": "app.py", "old_text": "hi", "new_text": "\ud800"}),
        ("read_file", {"path": "x" * 5000}),
    ],
)
def test_unusual_arguments_are_errors_not_crashes(project, console, name, args):
    agent, events = make_agent(project, [reply(calls=[(name, args)]), reply("ok")])
    agent.bus.subscribe(app.Renderer())
    agent.run_turn("go")
    result = next(e for e in events if e.type == "tool_result")
    assert result.data["status"] == "error"
    assert types(events)[-1] == "turn_end"
    assert (project / "app.py").read_text() == "print('hi')\n"


@posix_only
def test_links_in_a_circle_and_special_files_are_errors(project):
    (project / "a").symlink_to(project / "b")
    (project / "b").symlink_to(project / "a")
    os.mkfifo(project / "pipe")  # reading it would wait forever
    ctx = make_ctx(project)
    for path in ("a", "pipe"):
        for name, args in (
            ("read_file", {}),
            ("write_file", {"content": "x"}),
            ("edit_file", {"old_text": "a", "new_text": "b"}),
        ):
            assert tools.execute(ctx, name, {"path": path, **args}).status == "error"


def test_output_that_is_not_text_is_shown_as_far_as_possible(project):
    write(project / "raw.py", "import sys\nsys.stdout.buffer.write(b'ok \\xff\\xfe\\x81')\n")
    outcome = tools.execute(
        make_ctx(project), "run_command", {"command": f'"{sys.executable}" raw.py'}
    )
    assert outcome.status == "ok" and "ok " in outcome.output


def test_ctrl_c_while_waiting_cancels_the_request_only(project):
    slow = ProviderError("quota", "slow", retry_after=5)
    agent, events = make_agent(project, [slow, reply("later")], sleep=interrupt)
    agent.run_turn("hi")
    assert types(events)[-1] == "cancelled"
    agent.run_turn("again")
    assert types(events)[-1] == "turn_end"


def test_ctrl_c_and_ctrl_d_in_questions_do_not_end_the_program(project, console, monkeypatch):
    def end_of_input(*args, **kwargs):
        raise EOFError

    a = make_app(project)
    for leave in (interrupt, end_of_input):
        monkeypatch.setattr(console, "input", leave)
        assert a.command("/model") is True
        assert a.handle_error(ProviderError("quota", "limit")) is None
    assert app.approver(tools.ApprovalRequest("run", "t", "ls", "shell")) == "no"
    monkeypatch.setattr(a.provider, "list_models", interrupt)
    assert a.command("/models") is True
    assert a.agent.model == "m1"


def test_brackets_in_names_are_not_markup(project, console):
    folder = Path("app[") / "id]"  # "[/id]" would be markup
    a = make_app(project, workdir=folder, user="[/me]")
    a.welcome()
    a.show_status()
    out = console.file.getvalue()
    assert "[/me]" in out and "id]" in out


def test_half_characters_can_be_printed():
    assert app.visible("a\ud800b") == "a\\ud800b"


# ---- V15: automatic retries end -------------------------------------------------


def test_rate_limit_retries_end(project):
    slow = ProviderError("quota", "slow", retry_after=1)
    agent, events = make_agent(project, [slow] * 50)
    agent.run_turn("hi")
    assert types(events).count("waiting") == agent_module.RATE_LIMIT_RETRIES == 5
    assert types(events)[-1] == "error"


def test_retries_start_again_after_the_user_switches_the_model(project):
    slow = ProviderError("quota", "slow", retry_after=1)
    agent, events = make_agent(project, [slow] * 8 + [reply("ok")])
    agent.on_error = lambda e: "retry"
    agent.run_turn("hi")
    assert types(events).count("waiting") == 7 and types(events).count("error") == 1
    assert types(events)[-1] == "turn_end"


def test_a_negative_wait_is_not_used(project):
    agent, events = make_agent(project, [ProviderError("quota", "x", retry_after=-5)])
    agent.run_turn("hi")
    assert "waiting" not in types(events) and types(events)[-1] == "error"


# ---- V16: a file that changes during the question is not overwritten ------------

CHANGES = [
    ("write_file", {"path": "app.py", "content": "NEW"}),
    ("edit_file", {"path": "app.py", "old_text": "hi", "new_text": "NEW"}),
]


@pytest.mark.parametrize(("name", "args"), CHANGES)
def test_a_file_changed_during_the_question_is_kept(project, name, args):
    def approver(req):
        write(project / "app.py", "print('hi')  # my own change\n")
        return "yes"

    outcome = tools.execute(make_ctx(project, approver), name, args)
    assert outcome.status == "error" and "Nothing was written" in outcome.output
    assert (project / "app.py").read_text() == "print('hi')  # my own change\n"


@posix_only
@pytest.mark.parametrize(("name", "args"), CHANGES)
def test_a_link_placed_during_the_question_is_not_followed(project, name, args):
    outside = write(project.parent / "outside.txt", "print('hi')\n")

    def approver(req):
        (project / "app.py").unlink()
        (project / "app.py").symlink_to(outside)
        return "yes"

    assert tools.execute(make_ctx(project, approver), name, args).status == "error"
    assert outside.read_text() == "print('hi')\n"


@posix_only
def test_a_folder_swapped_for_a_link_is_not_followed(project):
    outside = project.parent / "outside"
    outside.mkdir()

    def approver(req):
        (project / "new").symlink_to(outside)
        return "yes"

    args = {"path": "new/x.txt", "content": "x"}
    assert tools.execute(make_ctx(project, approver), "write_file", args).status == "error"
    assert list(outside.iterdir()) == []


def test_a_new_file_that_appeared_during_the_question_is_kept(project):
    def approver(req):
        write(project / "new.txt", "mine")
        return "yes"

    args = {"path": "new.txt", "content": "x"}
    assert tools.execute(make_ctx(project, approver), "write_file", args).status == "error"
    assert (project / "new.txt").read_text() == "mine"


@posix_only
def test_the_last_moment_is_protected_too(project, monkeypatch):
    """A link placed after the final check, just before the file is opened."""
    outside = write(project.parent / "outside.txt", "old")
    ctx = make_ctx(project)
    (project / "link").symlink_to(outside)
    monkeypatch.setattr(ctx.policy, "resolve", lambda path: project / "link")
    for before in (None, b"old"):
        monkeypatch.setattr(tools, "_current", lambda ctx, target, before=before: before)
        with pytest.raises(OSError):
            tools._save(ctx, "link", project / "link", before, "x")
    assert outside.read_text() == "old"


def test_a_new_file_never_replaces_one_from_the_last_moment(project, monkeypatch):
    ctx = make_ctx(project)
    monkeypatch.setattr(tools, "_current", lambda ctx, target: None)
    with pytest.raises(FileExistsError):
        tools._save(ctx, "app.py", (project / "app.py").resolve(), None, "x")
    assert (project / "app.py").read_text() == "print('hi')\n"


@posix_only
def test_saving_keeps_the_file_mode(project):
    (project / "app.py").chmod(0o755)
    tools.execute(make_ctx(project), *CHANGES[1])
    assert (project / "app.py").stat().st_mode & 0o777 == 0o755


# ---- V17: line endings stay as they were ----------------------------------------


def edit(project: Path, before: bytes, old: str, new: str) -> tuple[bytes, str]:
    asked: list = []
    target = project / "win.txt"
    target.write_bytes(before)
    ctx = make_ctx(project, lambda req: asked.append(req) or "yes")
    args = {"path": "win.txt", "old_text": old, "new_text": new}
    assert tools.execute(ctx, "edit_file", args).status == "ok"
    return target.read_bytes(), asked[0].detail


@pytest.mark.parametrize(
    ("before", "old", "new", "after"),
    [
        (b"one\r\ntwo\r\nthree\r\n", "two", "2", b"one\r\n2\r\nthree\r\n"),
        (b"one\r\ntwo\r\nthree\r\n", "one\ntwo", "1\n1b\n2", b"1\r\n1b\r\n2\r\nthree\r\n"),
        (b"one\r\ntwo\r\nthree\r\n", "one\r\ntwo\r\n", "1\r\n", b"1\r\nthree\r\n"),
        (b"one\r\ntwo\r\n", "\ntwo\n", "\n", b"one\r\n"),
        (b"one\ntwo\n", "two", "2\n3", b"one\n2\n3\n"),
        (b"a\r\nb\nc\r\nd\n", "b\nc", "B\nC", b"a\r\nB\nC\r\nd\n"),
        (b"a\nb\r\nc\nd\n", "c\nd", "C\nD", b"a\nb\r\nC\nD\n"),
        (b"\xef\xbb\xbfone\r\ntwo", "two", "2", b"\xef\xbb\xbfone\r\n2"),
    ],
)
def test_edit_changes_only_the_text_it_should(project, before, old, new, after):
    assert edit(project, before, old, new)[0] == after


def test_windows_line_endings_do_not_disturb_the_diff(project):
    _, diff = edit(project, b"one\r\ntwo\r\n", "two", "2")
    assert "\r" not in diff and "-two\n" in diff and "+2\n" in diff


def test_a_change_of_line_endings_is_shown(project):
    asked: list = []
    (project / "win.txt").write_bytes(b"one\r\ntwo\n")
    ctx = make_ctx(project, lambda req: asked.append(req) or "yes")
    tools.execute(ctx, "write_file", {"path": "win.txt", "content": "one\ntwo\n"})
    assert "-one\r\n" in asked[0].detail and "+one\n" in asked[0].detail


def test_overwriting_keeps_windows_line_endings(project):
    target = project / "win.txt"
    target.write_bytes(b"one\r\ntwo\r\n")
    ctx = make_ctx(project)
    tools.execute(ctx, "write_file", {"path": "win.txt", "content": "one\n2\n"})
    assert target.read_bytes() == b"one\r\n2\r\n"
    tools.execute(ctx, "write_file", {"path": "new.txt", "content": "one\n2\n"})
    assert (project / "new.txt").read_bytes() == b"one\n2\n"


def test_the_model_reads_plain_line_endings(project):
    (project / "win.txt").write_bytes(b"one\r\ntwo\r\n")
    outcome = tools.execute(make_ctx(project), "read_file", {"path": "win.txt"})
    assert outcome.output == "one\ntwo\n"


def test_text_that_appears_twice_is_still_refused(project):
    (project / "win.txt").write_bytes(b"a\r\nb\r\na\r\nb\r\n")
    args = {"path": "win.txt", "old_text": "a\nb", "new_text": "x"}
    outcome = tools.execute(make_ctx(project), "edit_file", args)
    assert outcome.status == "error" and "found 2 times" in outcome.output


# ---- V18: the published files are built with pinned tools -----------------------


def test_build_tools_are_locked_and_used():
    workflow = ROOT / ".github" / "workflows" / "ci.yml"
    if not workflow.exists():
        pytest.skip("not a repository checkout")
    text = workflow.read_text(encoding="utf-8")
    assert "uv sync --only-group release" in text
    assert re.findall(r"uv build.*", text) == ["uv build --no-build-isolation"]
    assert "uvx" not in text
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    locked = {p["name"]: p for p in lock["package"]}
    for name in ("hatchling", "twine"):
        assert locked[name]["version"]
        assert all(wheel["hash"].startswith("sha256:") for wheel in locked[name]["wheels"])


def test_nothing_runs_between_the_build_and_the_upload():
    workflow = ROOT / ".github" / "workflows" / "ci.yml"
    if not workflow.exists():
        pytest.skip("not a repository checkout")
    text = workflow.read_text(encoding="utf-8")
    between = text[text.index("run: uv build") : text.index("uses: actions/upload-artifact")]
    assert between.count("run:") == 1


# ---- a session that cannot start --------------------------------------------------------


@pytest.fixture
def opened(monkeypatch):
    """Every runner and log that a session opens, with a provider that needs no key."""
    from saicode import ai, sandbox
    from saicode.core import events

    class Runner(LocalRunner):
        closed = False

        def close(self):
            self.closed = True

    found = []

    def keep(item):
        found.append(item)
        return item

    log = events.SessionLog
    monkeypatch.setattr(ai, "create_provider", lambda config: FakeProvider([]))
    monkeypatch.setattr(sandbox, "create_runner", lambda *args: keep(Runner()))
    monkeypatch.setattr(events, "SessionLog", lambda *args: keep(log(*args)))
    return found


def test_a_log_that_cannot_be_written_is_a_clear_error(project, tmp_path, opened, capsys):
    write(tmp_path / "blocked", "a file, not a folder")
    folder = (tmp_path / "blocked" / "logs").as_posix()
    write(Path(os.environ["SAICODE_USER_CONFIG"]), f'[logging]\ndir = "{folder}"\n')
    with pytest.raises(SystemExit) as stopped:
        run_interactive(project, None)
    assert stopped.value.code == 1 and "logging.dir" in capsys.readouterr().out
    assert opened == []


def test_everything_is_closed_if_the_session_does_not_start(project, tmp_path, opened, monkeypatch):
    from saicode.core import agent

    def broken(**kwargs):
        raise RuntimeError("no session")

    folder = (tmp_path / "logs").as_posix()
    write(Path(os.environ["SAICODE_USER_CONFIG"]), f'[logging]\ndir = "{folder}"\n')
    monkeypatch.setattr(agent, "Agent", broken)
    with pytest.raises(RuntimeError):
        run_interactive(project, None)
    log, runner = opened
    assert log._file.closed and runner.closed
