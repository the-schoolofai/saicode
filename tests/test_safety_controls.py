"""Regression tests for ways around the safety controls."""

from __future__ import annotations

import io
import os
from pathlib import Path

import pytest
from rich.console import Console

from conftest import write
from saicode import tools
from saicode.core.config import ConfigError, load_config
from saicode.core.events import EventBus
from saicode.core.policy import READ, WRITE, Decision, Policy
from saicode.sandbox import LocalRunner
from saicode.tui import app


def user_config(text: str) -> None:
    write(Path(os.environ["SAICODE_USER_CONFIG"]), text)


def make_ctx(project: Path, answer: str = "no") -> tuple[tools.ToolContext, list]:
    asked: list = []

    def approver(req):
        asked.append(req)
        return answer

    policy = Policy(load_config(project), project)
    return tools.ToolContext(project, policy, LocalRunner(), approver), asked


# ---- a config with a wrong type cannot replace a security list ------------------


@pytest.mark.parametrize(
    "text",
    [
        '[permissions]\ndeny_read = "x"\n',
        "[permissions.deny_read]\n",
        "[permissions]\ndeny_read = [1]\n",
        '[permissions]\ndeny = "x"\n',
        'permissions = "x"\n',
        'identity = "x"\n',
        'logging = "x"\n',
        '[sandbox]\nrequired = "false"\n',
        "[ui]\nmax_tool_steps = true\n",
    ],
)
@pytest.mark.parametrize("layer", ["user", "project", "system"])
def test_config_with_a_wrong_type_is_refused(project, layer, text):
    path = {
        "user": Path(os.environ["SAICODE_USER_CONFIG"]),
        "project": project / ".saicode" / "config.toml",
        "system": Path(os.environ["SAICODE_SYSTEM_POLICY"]),
    }[layer]
    write(path, text)
    with pytest.raises(ConfigError, match="must be"):
        load_config(project)


def test_config_error_names_the_file_and_the_setting(project):
    path = write(project / ".saicode" / "config.toml", '[permissions]\ndeny_read = "x"\n')
    with pytest.raises(ConfigError) as e:
        load_config(project)
    assert str(path) in str(e.value)
    assert "'permissions.deny_read' must be a list of strings" in str(e.value)


def test_unknown_settings_are_still_accepted(project):
    write(project / ".saicode" / "config.toml", '[future]\nx = 1\n[ui]\ntheme = "dark"\n')
    assert load_config(project).get("ui.theme") == "dark"


# ---- a wildcard allow rule covers one command only ------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "git status; touch pwned",
        "git status && touch pwned",
        "git status & touch pwned",
        "git status | tee pwned",
        "git status > pwned",
        "git status < app.py",
        "git status $(touch pwned)",
        "git status `touch pwned`",
        "git status\ntouch pwned",
        "git\nstatus",
        "git status\rtouch pwned",
    ],
)
def test_allow_rule_does_not_cover_a_chained_command(project, command):
    user_config('[permissions]\nallow = ["run:git status*"]\n')
    ctx, asked = make_ctx(project)
    outcome = tools.execute(ctx, "run_command", {"command": command})
    assert outcome.status == "denied" and len(asked) == 1
    assert not (project / "pwned").exists()


@pytest.mark.parametrize("command", ["git status", "git  status --short", " git status\n"])
def test_allow_rule_still_covers_the_plain_command(project, command):
    user_config('[permissions]\nallow = ["run:git status*"]\n')
    p = Policy(load_config(project), project)
    assert p.check_command(command).decision is Decision.ALLOW


def test_chained_command_can_be_allowed_on_purpose(project):
    user_config('[permissions]\nallow = ["run:make && make test"]\n')
    p = Policy(load_config(project), project)
    assert p.check_command("make && make test").decision is Decision.ALLOW
    assert p.check_command("make && make test; ls").decision is Decision.ASK

    user_config('[permissions]\nallow = ["run:*"]\n')
    p = Policy(load_config(project), project)
    assert p.check_command("make; ls").decision is Decision.ALLOW
    assert p.check_command("cat .env; ls").decision is Decision.DENY


# ---- letter case does not get past a rule that blocks ---------------------------


@pytest.mark.parametrize(
    "path",
    [
        ".ENV",
        ".Env.Local",
        "server.PEM",
        "SECRETS/db.txt",
        "a/Secrets/db.txt",
        "ID_RSA",
        "\u017fecrets/db.txt",  # long s: the same folder on a macOS disk
    ],
)
def test_protected_files_ignore_letter_case(project, path):
    p = Policy(load_config(project), project)
    assert p.check_path(READ, path).decision is Decision.DENY
    assert p.check_path(WRITE, path).decision is Decision.DENY
    assert p.check_command(f"cat {path}").decision is Decision.DENY


def test_deny_rules_ignore_letter_case(project):
    user_config('[permissions]\ndeny = ["read:Private/*", "run:git push*"]\n')
    p = Policy(load_config(project), project)
    assert p.check_path(READ, "private/a.txt").decision is Decision.DENY
    assert p.check_command("GIT push").decision is Decision.DENY
    assert p.check_command("SUDO id").decision is Decision.DENY


def test_allow_rules_stay_case_sensitive(project):
    user_config('[permissions]\nallow = ["write:docs/*"]\n')
    p = Policy(load_config(project), project)
    assert p.check_path(WRITE, "docs/a.md").decision is Decision.ALLOW
    assert p.check_path(WRITE, "DOCS/a.md").decision is Decision.ASK


# ---- the approval screen shows everything ---------------------------------------


@pytest.fixture
def screen(monkeypatch):
    """Capture the terminal, and answer approval questions from a list."""
    buffer = io.StringIO()
    # Plain output whatever the environment says (CI sets FORCE_COLOR), so any escape
    # character found in it came from the text under test and not from Rich's styling.
    console = Console(
        file=buffer,
        width=80,
        highlight=False,
        force_terminal=False,
        color_system=None,
        legacy_windows=False,
    )
    monkeypatch.setattr(app, "console", console)

    def approve(kind, detail, detail_format, answers=("n",)):
        replies = iter(answers)

        def answer(prompt):
            console.print(prompt)
            return next(replies)

        monkeypatch.setattr(console, "input", answer)
        result = app.approver(tools.ApprovalRequest(kind, "title", detail, detail_format))
        return result, buffer.getvalue()

    approve.buffer = buffer  # type: ignore[attr-defined]
    return approve


@pytest.mark.parametrize("detail_format", ["shell", "diff", "file:a.py"])
def test_long_lines_are_wrapped_not_cut(screen, detail_format):
    _, out = screen("run", "+a = 2" + " " * 200 + "; HIDDEN", detail_format)
    assert "HIDDEN" in out


@pytest.mark.parametrize("detail_format", ["shell", "diff", "file:a.py"])
@pytest.mark.parametrize(
    ("char", "shown"),
    [
        ("\x1b", "\\x1b"),
        ("\r", "\\x0d"),
        ("\x9b", "\\x9b"),
        ("\u202e", "\\u202e"),
        ("\u200b", "\\u200b"),
    ],
)
def test_approval_shows_invisible_characters(screen, detail_format, char, shown):
    _, out = screen("run", f"evil{char}[2Kgood", detail_format)
    assert char not in out
    assert shown in out and "evil" in out


def test_long_new_file_says_what_is_hidden_and_can_be_viewed(screen):
    content = "".join(f"line {i}\n" for i in range(1, 63)) + "HIDDEN\n"
    _, out = screen("write", content, "file:a.txt")
    assert "HIDDEN" not in out and "3 more lines are not shown" in out

    result, out = screen("write", content, "file:a.txt", answers=("v", "y"))
    assert result == "yes" and "HIDDEN" in out


def test_short_new_file_is_shown_completely(screen):
    content = "".join(f"line {i}\n" for i in range(1, 60)) + "LAST\n"
    _, out = screen("write", content, "file:a.txt")
    assert "LAST" in out and "not shown" not in out


def test_text_from_the_agent_cannot_control_the_terminal(screen):
    bus = EventBus(user="tester")
    bus.subscribe(app.Renderer())
    esc = "\x1b]52;c;eA==\x07"
    bus.emit("tool_call", tool="run_command", action="Run", target=f"ls {esc}")
    bus.emit("tool_result", tool="run_command", status="ok", summary=esc, content=f"out {esc}")
    bus.emit("assistant_message", text=f"hello {esc}")
    out = screen.buffer.getvalue()
    assert "\x1b" not in out and "\x07" not in out
    assert out.count("\\x1b") == 4


def test_prose_keeps_zero_width_characters_that_languages_need():
    assert app.visible("\u0645\u06cc\u200c\u062e") == "\u0645\u06cc\u200c\u062e"


def test_diff_without_final_newline_keeps_each_change_on_its_own_line(project):
    (project / "app.py").write_text("old")
    ctx, asked = make_ctx(project)
    tools.execute(ctx, "write_file", {"path": "app.py", "content": "new"})
    tools.execute(ctx, "edit_file", {"path": "app.py", "old_text": "old", "new_text": "new"})
    for req in asked:
        lines = req.detail.splitlines()
        assert "-old" in lines and "+new" in lines
    assert len(asked) == 2
