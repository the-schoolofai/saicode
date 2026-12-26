"""Regression tests for ways around settings, rules, secrets and the session log."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest
from rich.console import Console

from conftest import FakeProvider, reply, write
from saicode import tools
from saicode.ai.base import ProviderError
from saicode.cli import main as cli
from saicode.core import config as config_module
from saicode.core.agent import Agent
from saicode.core.config import ConfigError, load_config
from saicode.core.events import EventBus, SessionLog
from saicode.core.policy import LIST, READ, WRITE, Decision, Policy
from saicode.core.private import open_private, private_dir
from saicode.core.redact import redact
from saicode.sandbox import LocalRunner
from saicode.tui import app

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX access rights")


def user_config(text: str) -> None:
    write(Path(os.environ["SAICODE_USER_CONFIG"]), text)


def system_policy(text: str) -> Path:
    return write(Path(os.environ["SAICODE_SYSTEM_POLICY"]), text)


def project_config(project: Path, text: str) -> None:
    write(project / ".saicode" / "config.toml", text)


def make_policy(project: Path) -> Policy:
    return Policy(load_config(project), project)


def make_ctx(project: Path, answer: str = "no") -> tuple[tools.ToolContext, list]:
    asked: list = []

    def approver(req):
        asked.append(req)
        return answer

    return tools.ToolContext(project, make_policy(project), LocalRunner(), approver), asked


def make_agent(project: Path, calls: list, answer: str = "yes") -> tuple[Agent, list]:
    ctx, _ = make_ctx(project, answer)
    bus = EventBus(user="tester")
    events: list = []
    bus.subscribe(events.append)
    replies = [*(reply(calls=[call]) for call in calls), reply("done")]
    return Agent(provider=FakeProvider(replies), model="m1", bus=bus, ctx=ctx), events


@pytest.fixture
def console(monkeypatch):
    fake = Console(
        file=io.StringIO(), width=100, force_terminal=False, color_system=None, legacy_windows=False
    )
    monkeypatch.setattr(app, "console", fake)
    monkeypatch.setattr(fake, "input", lambda *a, **k: "1")
    return fake


def make_app(project: Path) -> app.App:
    agent, _ = make_agent(project, [])
    return app.App(
        config=load_config(project),
        provider=agent.provider,
        agent=agent,
        bus=agent.bus,
        policy=agent.ctx.policy,
        log=None,
        key_source="test",
        workdir=project,
        runner_name="local",
    )


# ---- V5: a project can only make settings stricter ------------------------------


def test_project_cannot_cancel_the_required_sandbox(project):
    user_config("[sandbox]\nrequired = true\n")
    project_config(project, '[sandbox]\nrequired = false\nmode = "off"\n')
    cfg = load_config(project)
    assert cfg.get("sandbox.required") is True
    assert cfg.sources["sandbox.required"] == "user"
    assert "sandbox.mode" not in cfg.sources
    assert Policy(cfg, project).check_command("ls").decision is Decision.DENY


def test_a_trusted_project_cannot_cancel_the_required_sandbox_either(project):
    user_config("[sandbox]\nrequired = true\n[permissions]\ntrust_project_permissions = true\n")
    project_config(project, "[sandbox]\nrequired = false\n")
    assert load_config(project).get("sandbox.required") is True


def test_project_can_require_the_sandbox(project):
    project_config(project, "[sandbox]\nrequired = true\n")
    assert load_config(project).get("sandbox.required") is True


@pytest.mark.parametrize(
    ("user", "wanted", "result"), [(None, 1000000, 40), (None, 5, 5), (10, 20, 10), (100, 60, 60)]
)
def test_project_can_only_lower_the_step_limit(project, user, wanted, result):
    if user:
        user_config(f"[ui]\nmax_tool_steps = {user}\n")
    project_config(project, f"[ui]\nmax_tool_steps = {wanted}\n")
    assert load_config(project).get("ui.max_tool_steps") == result


# ---- V6: "always" for file changes does not cover files that start programs -----

CONTROL_FILES = [
    ".git/hooks/pre-commit",
    ".git",  # in a worktree this is a file that names the real git folder
    "sub/.git/hooks/x",
    ".GIT/hooks/x",
    ".git./hooks/x",
    "app/../.git/hooks/x",
    ".saicode/config.toml",
    ".Saicode/config.toml",
]


@pytest.mark.parametrize("path", CONTROL_FILES)
def test_control_folders_are_asked_about_every_time(project, path):
    user_config('[permissions]\nallow = ["write:*"]\n')
    ctx, asked = make_ctx(project)
    ctx.policy.remember_always(WRITE)
    assert tools.execute(ctx, "write_file", {"path": "ok.py", "content": "x"}).status == "ok"
    outcome = tools.execute(ctx, "write_file", {"path": path, "content": "x"})
    assert outcome.status == "denied" and outcome.summary == "denied by user"
    assert len(asked) == 1 and asked[0].warning and not asked[0].can_always


def test_always_for_a_control_file_covers_only_that_change(project):
    ctx, asked = make_ctx(project, "always")
    for path in (".saicode/a", ".saicode/b", "app.py"):
        tools.execute(ctx, "write_file", {"path": path, "content": "x"})
    assert len(asked) == 3
    assert (project / ".saicode" / "a").exists()


def test_edit_and_links_into_a_control_folder_are_asked_about(project):
    hook = write(project / ".git" / "hooks" / "x", "old")
    ctx, asked = make_ctx(project)
    ctx.policy.remember_always(WRITE)
    tools.execute(ctx, "edit_file", {"path": ".git/hooks/x", "old_text": "old", "new_text": "n"})
    if os.name != "nt":  # links need extra rights on Windows
        (project / "link").symlink_to(project / ".git" / "hooks")
        tools.execute(ctx, "write_file", {"path": "link/x", "content": "n"})
        assert len(asked) == 2
    assert asked and hook.read_text() == "old"


@posix_only
def test_a_control_folder_that_is_a_link_is_asked_about(project):
    (project / "store").mkdir()
    (project / ".git").symlink_to(project / "store")
    p = make_policy(project)
    p.remember_always(WRITE)
    assert p.check_path(WRITE, ".git/hooks/x").decision is Decision.ASK


@pytest.mark.parametrize("path", [".gitignore", ".github/workflows/ci.yml", "git/x", "a.git"])
def test_similar_names_are_ordinary_files(project, path):
    p = make_policy(project)
    p.remember_always(WRITE)
    assert p.check_path(WRITE, path).decision is Decision.ALLOW


def test_control_folders_stay_blocked_in_read_only_mode(project):
    user_config('[permissions]\nmode = "read-only"\n')
    assert make_policy(project).check_path(WRITE, ".saicode/x").decision is Decision.DENY


def test_the_warning_is_on_the_approval_screen(console):
    req = tools.ApprovalRequest("write", "t", "x", "diff", can_always=False, warning="WATCH OUT")
    console.input = lambda *a, **k: "n"
    app.approver(req)
    assert "WATCH OUT" in console.file.getvalue()


# ---- V7: the system policy cannot be avoided ------------------------------------


def test_an_environment_variable_cannot_replace_the_system_policy(monkeypatch, tmp_path):
    monkeypatch.undo()  # the real function, not the one from conftest
    before = config_module.system_policy_path()
    monkeypatch.setenv("SAICODE_SYSTEM_POLICY", str(tmp_path / "other.toml"))
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path))
    assert config_module.system_policy_path() == before
    assert before.is_absolute() and before.name == "policy.toml"


def test_windows_is_asked_for_the_shared_folder(monkeypatch):
    class Shell32:
        result = 0

        def SHGetFolderPathW(self, window, folder, token, flags, buffer):
            assert folder == 0x23
            buffer.value = "/from-windows"
            return self.result

    class Windll:
        shell32 = Shell32()

    monkeypatch.setattr(config_module.ctypes, "windll", Windll(), raising=False)
    assert config_module._windows_program_data() == Path("/from-windows")
    Shell32.result = 1
    assert config_module._windows_program_data() == Path(r"C:\ProgramData")


@pytest.mark.skipif(os.name != "nt", reason="needs Windows")
def test_the_real_windows_folder_is_found():
    assert config_module._windows_program_data().is_dir()


def test_slash_model_obeys_a_locked_model(project, console):
    system_policy('[model]\nname = "approved"\n')
    a = make_app(project)
    assert a.command("/model forbidden") is True
    assert a.command("/model") is True
    assert a.agent.model == "m1"
    assert "fixes the model to approved" in console.file.getvalue()


def test_quota_menu_obeys_a_locked_model(project, console):
    system_policy('[model]\nname = "approved"\n')
    a = make_app(project)
    assert a.handle_error(ProviderError("quota", "limit")) is None
    assert a.agent.model == "m1"


def test_models_can_be_switched_when_not_locked(project, console):
    a = make_app(project)
    a.command("/model other")
    assert a.agent.model == "other"
    assert a.handle_error(ProviderError("quota", "limit")) == "retry"
    assert a.agent.model == a.config.get("model.fallbacks")[0]


def test_model_option_obeys_a_locked_model(project, console):
    system_policy('[model]\nname = "approved"\n')
    with pytest.raises(SystemExit):
        cli.run_interactive(project, "forbidden")
    assert "fixes the model to approved" in console.file.getvalue()


@posix_only
def test_a_policy_that_cannot_be_read_is_an_error(project):
    path = system_policy('[permissions]\nmode = "read-only"\n')
    if os.geteuid() == 0:
        pytest.skip("root can read everything")
    for blocked, mode in ((path, 0o600), (path.parent, 0o700)):
        blocked.chmod(0)
        try:
            with pytest.raises(ConfigError, match="Could not read"):
                load_config(project)
        finally:
            blocked.chmod(mode)


def test_a_broken_policy_file_is_an_error(project):
    path = system_policy("x")
    path.write_bytes(b"\xff\xfe")
    with pytest.raises(ConfigError, match="Could not read"):
        load_config(project)
    path.unlink()
    path.mkdir()
    with pytest.raises(ConfigError, match="Could not read"):
        load_config(project)


@posix_only
def test_a_policy_link_to_a_missing_file_is_an_error(project):
    path = system_policy("")
    path.unlink()
    path.symlink_to(path.parent / "missing.toml")
    with pytest.raises(ConfigError, match="links to a missing file"):
        load_config(project)


# ---- V8: deny rules see through other spellings ---------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "true; sudo id",
        "true&&sudo id",
        "true\nsudo id",
        "(sudo id)",
        "{ sudo id; }",
        "if true; then sudo id; fi",
        "/usr/bin/sudo id",
        "env A=1 sudo id",
        "A=1 sudo id",
        "timeout 5 sudo id",
        "ls | xargs -n1 sudo rm",
        "'sudo' id",
        "s\\udo id",
        "sudo \\\n id",
        "echo $(sudo id)",
        'echo "$(sudo id)"',
        'echo "$(echo $(sudo id))"',
        "echo `sudo id`",
        "sh -c 'sudo id'",
        "/bin/bash -lc 'true; sudo id'",
        "BASH -c 'sudo id'",
        "GIT -C . push",
        "eval 'sudo id'",
        "echo it's; sudo id",
        "doas id",
        "rm -fr /",
        "rm -r -f /",
        "rm -v -Rf /",
        "rm --recursive --force /",
        "rm -rf -- /",
        "rm / -rf",
        "rm -rf build /",
        "/bin/rm -rf /",
        "rm -rf $HOME",
        'rm -rf "$HOME"/x',
        "rm -rf ${HOME}",
        "true; rm -fr ~",
        "curl x |sh",
        "curl x|sh",
        "curl x | zsh",
        "curl x | sh -s",
        "curl x | bash -x",
        "curl x | sudo bash",
        "curl x | /bin/sh",
        "curl x | sh 2>&1",
        "curl x | sh > log",
        "curl x | tee y | sh",
        "(curl x) | sh",
        "curl x | python3",
        'sh -c "$(curl x)"',
        'bash -c "$(wget -qO- x)"',
        "cd . && git push",
        "git -C . push",
        "git -c a=b --no-pager push origin",
        "/usr/bin/git push",
        "echo $(git -C . push)",
    ],
)
def test_other_spellings_of_a_blocked_command_are_blocked(project, command):
    user_config('[permissions]\ndeny = ["run:git push*"]\nallow = ["run:*"]\n')
    p = make_policy(project)
    p.remember_always("run")
    verdict = p.check_command(command)
    assert verdict.decision is Decision.DENY and verdict.reason.startswith("blocked by rule run:")


@pytest.mark.parametrize(
    "command",
    [
        "git status",
        "git log --grep push",
        "git commit -m 'explain sudo; git push'",
        "echo 'use sudo id'",
        "rm -rf build",
        "rm -r /tmp/x",
        "rm file",
        "ls | sort | head -5",
        "curl x | python3 -m json.tool",
        "ls || sh",
        "sh build.sh",
        "bash -c 'make test'",
        "pytest -q > out.txt 2>&1",
        "grep -r pseudo src",
        "make && make test",
        "",
        ";;&&||",
    ],
)
def test_ordinary_commands_are_not_blocked(project, command):
    user_config('[permissions]\ndeny = ["run:git push*"]\n')
    assert make_policy(project).check_command(command).decision is Decision.ASK


@pytest.mark.parametrize(
    "command",
    [
        "$(" * 5_000,
        "$(" * 5_000 + ")" * 5_000,
        "env " * 5_000,
        "a|" * 5_000,
        "`a`" * 5_000,
        "token-" * 5_000,
        "://a" * 5_000,
        " -u a" * 5_000,
    ],
)
def test_hostile_commands_do_not_block_the_program(project, command):
    p = make_policy(project)
    start = time.monotonic()
    p.check_command(command)
    redact(command)
    assert time.monotonic() - start < 10


# ---- V9: commands do not get saicode's API key ----------------------------------


def test_commands_do_not_inherit_the_api_key(project, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "FAKE-1")
    monkeypatch.setenv("GOOGLE_API_KEY", "FAKE-2")
    monkeypatch.setenv("OTHER_SETTING", "kept")
    write(project / "env.py", "import os\nprint(sorted(os.environ.items()))\n")
    ctx, _ = make_ctx(project, "yes")
    outcome = tools.execute(ctx, "run_command", {"command": f'"{sys.executable}" env.py'})
    assert outcome.status == "ok" and "FAKE" not in outcome.output
    assert "('OTHER_SETTING', 'kept')" in outcome.output
    assert os.environ["GEMINI_API_KEY"] == "FAKE-1"  # saicode itself still has it


# ---- V10: more secret files are protected ---------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        *(".git/config", ".git-credentials", ".netrc", "_netrc", ".envrc", "prod.env"),
        *(".env-prod", ".env_local", "id_ecdsa", "id_ecdsa_sk.pub", "id_dsa", "key.p12"),
        *("cert.pfx", "store.jks", "app.keystore", "putty.ppk", "terraform.tfstate"),
        *("terraform.tfstate.backup", "prod.tfvars", "prod.auto.tfvars.json", "secrets.yaml"),
        *("secret.json", "secrets-prod.yml", ".streamlit/secrets.toml", "service-account.json"),
        *("service_account_prod.json", ".kube/config", ".docker/config.json", ".pgpass"),
        *(".htpasswd", "wp-config.php", ".vault-token", "token.json", ".yarnrc.yml"),
        *(".gnupg/private-keys-v1.d/x", "deep/er/.netrc"),
    ],
)
def test_common_secret_files_are_protected(project, path):
    p = make_policy(project)
    p.remember_always("run")
    p.remember_always(WRITE)
    assert p.check_path(READ, path).decision is Decision.DENY
    assert p.check_path(WRITE, path).decision is Decision.DENY
    assert p.check_command(f"cat {path}").decision is Decision.DENY
    assert p.check_command(f"cat sub/{path}; ls").decision is Decision.DENY


@pytest.mark.parametrize("folder", ["secrets", ".ssh", "a/secrets", "SECRETS", "secrets/sub"])
def test_protected_folders_cannot_be_listed(project, folder):
    write(project / folder / "prod-db.txt", "x")
    ctx, _ = make_ctx(project)
    outcome = tools.execute(ctx, "list_files", {"path": folder})
    assert outcome.status == "denied" and "prod-db" not in outcome.output


@pytest.mark.parametrize(
    "path",
    [
        *("app.py", "config.json", "docker/config.json", "secrets.py", "src/secret.ts"),
        *("tokens.json", "locales/en/auth.json", "main.tf", ".gitignore", "environment.yml"),
    ],
)
def test_ordinary_files_stay_readable(project, path):
    assert make_policy(project).check_path(READ, path).decision is Decision.ALLOW


@pytest.mark.parametrize(
    "command",
    [
        "git config user.name x",
        "cat config.json",
        "docker build .",
        "grep -r process.env src",
        "node -e 'console.log(process.env.HOME, import.meta.env)'",
        "python -c 'import os; print(os.environ)'",
        "grep -r secret src --include=*.json",
        "find . -name .git -prune",
        "terraform plan",
    ],
)
def test_ordinary_commands_do_not_touch_protected_files(project, command):
    assert make_policy(project).check_command(command).decision is Decision.ASK


def test_a_folder_and_file_rule_needs_both_names_in_a_command(project):
    user_config('[permissions]\ndeny_read = ["private/id_[ab]?.txt", "x/*"]\n')
    p = make_policy(project)
    assert p.check_command("cd private && cat id_a1.txt").decision is Decision.DENY
    assert p.check_command("cat id_a1.txt").decision is Decision.ASK
    assert p.check_command("ls private x").decision is Decision.ASK


# ---- V11: the log is private, hides secrets and records decisions ----------------


def log_records(project: Path, tmp_path: Path, calls: list, answer: str = "yes") -> list[dict]:
    agent, _ = make_agent(project, calls, answer)
    log = SessionLog(tmp_path / "logs", agent.bus.session_id, False)
    agent.bus.subscribe(log)
    agent.run_turn("go")
    log.close()
    return [json.loads(line) for line in log.path.read_text(encoding="utf-8").splitlines()]


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@posix_only
def test_log_files_are_private(tmp_path):
    old = os.umask(0o022)
    try:
        log = SessionLog(tmp_path / "a" / "logs", "ses_1", False)
        log.close()
    finally:
        os.umask(old)
    assert mode(log.path) == 0o600
    assert {mode(p) for p in (tmp_path / "a", tmp_path / "a/logs", log.path.parent)} == {0o700}


@posix_only
def test_existing_files_are_made_private_but_chosen_folders_are_left_alone(tmp_path):
    chosen = tmp_path / "chosen"
    chosen.mkdir()
    chosen.chmod(0o755)
    private_dir(chosen)
    assert mode(chosen) == 0o755
    private_dir(chosen, tighten=True)
    assert mode(chosen) == 0o700
    old = write(chosen / "old", "x")
    old.chmod(0o644)
    with open_private(old) as f:
        f.write("y")
    assert mode(old) == 0o600 and old.read_text() == "xy"


@posix_only
def test_a_new_file_is_private_from_the_first_moment(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "chmod", lambda self, mode: None)
    open_private(tmp_path / "new").close()
    assert mode(tmp_path / "new") == 0o600


def test_starting_the_app_makes_its_folder_private(project, console, monkeypatch, tmp_path):
    home = tmp_path / "me"
    history_file = write(home / ".saicode" / "history", "")
    history_file.write_bytes(b"\n# old\n+hello\n")
    history_file.chmod(0o644)
    (home / ".saicode").chmod(0o755)
    monkeypatch.setattr(Path, "home", lambda: home)

    class Session:
        def __init__(self, history):
            assert list(history.load_history_strings()) == ["hello"]

        def prompt(self, *args, **kwargs):
            raise EOFError

    monkeypatch.setattr(app, "PromptSession", Session)
    make_app(project).run()
    if os.name != "nt":
        assert mode(home / ".saicode") == 0o700
        assert mode(home / ".saicode" / "history") == 0o600


def test_log_has_no_secrets_from_commands_or_unknown_arguments(project, tmp_path):
    calls = [
        ("run_command", {"command": "echo API_TOKEN=abc123"}),
        ("write_file", {"path": "k", "contents": "MISNAMED"}),
        ("made_up_tool", {"x": "MISNAMED"}),
    ]
    records = log_records(project, tmp_path, calls)
    text = json.dumps(records)
    assert "abc123" not in text and "MISNAMED" not in text
    calls_logged = [r["data"] for r in records if r["type"] == "tool_call"]
    assert calls_logged[0]["args"] == {"command": "echo API_TOKEN=<hidden>"}
    assert calls_logged[1]["args"] == {"path": "k", "unknown_arguments": 1}
    assert calls_logged[2]["args"] == {"unknown_arguments": 1}


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("export GEMINI_API_KEY=s3cr3t", "s3cr3t"),
        ("DB_PASS='s3 cr3t' ./run", "s3 cr3t"),
        ("PGPASSWORD=s3cr3t psql", "s3cr3t"),
        ("tool --github-token s3cr3t x", "s3cr3t"),
        ("tool --password=s3cr3t", "s3cr3t"),
        ("""curl -d '{"password": "s3cr3t"}' x""", "s3cr3t"),
        ("curl -H 'Authorization: Basic s3cr3t==' x", "s3cr3t"),
        ("curl -H 'X-Api-Key: s3cr3t' x", "s3cr3t"),
        ("curl -u me:s3cr3t x", "s3cr3t"),
        ("git clone https://me:s3cr3t@example.com/x", "s3cr3t"),
        ("echo ghp_" + "a1" * 18, "a1a1"),
        ("echo AIza" + "b2" * 18, "b2b2"),
        ("echo sk-ant-" + "c3" * 18, "c3c3"),
        ("echo '-----BEGIN RSA PRIVATE KEY-----\ns3cr3t\n-----END RSA PRIVATE KEY-----'", "s3cr3t"),
    ],
)
def test_secrets_are_hidden(text, secret):
    shown = redact({"list": [text]})["list"][0]
    assert secret not in shown and "<hidden>" in shown


@pytest.mark.parametrize(
    "text",
    [
        *("pytest tests/test_tokens.py -q", "git log --oneline -5", "curl https://example.com/a:b"),
        *("docker run -p 80:80 x", "git show 9f8995a0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6"),
        *("git clone git@github.com:a/b.git", "ls ~/secrets-manager"),
    ],
)
def test_ordinary_text_stays_in_the_log(text):
    assert redact(text) == text


def test_log_records_who_decided(project, tmp_path):
    user_config('[permissions]\nallow = ["run:echo one"]\n')
    calls = [
        ("run_command", {"command": "echo one"}),
        ("run_command", {"command": "echo two"}),
        ("run_command", {"command": "echo three"}),
        ("write_file", {"path": "a", "content": "x"}),
        ("edit_file", {"path": "a", "old_text": "x", "new_text": "y"}),
    ]
    records = log_records(project, tmp_path, calls, "always")
    ids = [r["id"] for r in records if r["type"] == "tool_call"]
    approvals = [r for r in records if r["type"] == "approval"]
    assert [r["parent_id"] for r in approvals] == ids
    assert [(r["data"]["kind"], r["data"]["answer"]) for r in approvals] == [
        ("run", "automatic"),
        ("run", "always"),
        ("run", "automatic"),
        ("write", "always"),
        ("write", "automatic"),
    ]
    assert approvals[0]["data"]["reason"] == "allowed by rule run:echo one"
    assert approvals[2]["data"]["reason"] == "allowed for this session"


def test_log_records_a_refusal(project, tmp_path):
    calls = [("write_file", {"path": "a", "content": "x"})]
    records = log_records(project, tmp_path, calls, "no")
    assert [r["data"]["answer"] for r in records if r["type"] == "approval"] == ["no"]


# ---- V12: mistakes in a config are errors ----------------------------------------


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('[permissions]\nmode = "readonly"\n', '\'permissions.mode\' must be "ask" or "read-only"'),
        ('[permissions]\nmode = "Read-Only"\n', "'permissions.mode' must be"),
        ('[sandbox]\nmode = ""\n', "'sandbox.mode' must be \"off\""),
        ("[ui]\nmax_tool_steps = 0\n", "must be 1 or more"),
        ('[permissions]\ndeny = ["git push*"]\n', "must look like"),
        ('[permissions]\ndeny = ["runs:git push*"]\n', "must look like"),
        ('[permissions]\ndeny = ["run: git push*"]\n', "must look like"),
        ('[permissions]\nallow = ["run:"]\n', "must look like"),
    ],
)
@pytest.mark.parametrize("layer", ["user", "project", "system"])
def test_wrong_values_are_refused(project, layer, text, message):
    if layer == "project":
        project_config(project, text)
    else:
        {"user": user_config, "system": system_policy}[layer](text)
    with pytest.raises(ConfigError) as e:
        load_config(project)
    assert message in str(e.value)


@pytest.mark.parametrize("save", [user_config, system_policy])
def test_misspelled_settings_are_refused(project, save):
    save("[permissions]\nalow_always = false\n")
    with pytest.raises(ConfigError, match=r"Did you mean 'permissions\.allow_always'"):
        load_config(project)
    save('[permission]\nmode = "read-only"\n')
    with pytest.raises(ConfigError, match=r"unknown setting 'permission'.*'permissions'"):
        load_config(project)


def test_every_default_passes_its_own_checks():
    config_module._check_values(config_module.DEFAULTS, Path("defaults"))


def test_list_rules_can_be_used(project):
    user_config('[permissions]\ndeny = ["list:private"]\n')
    assert make_policy(project).check_path(LIST, "private").decision is Decision.DENY


@posix_only
def test_git_no_longer_runs_a_program_planted_by_a_file_change(project):
    """The complete attack from the report: "always" once, then a program in .git/config."""
    try:
        subprocess.run(["git", "init", "-q"], cwd=project, check=True)
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("git is not available")
    user_config('[permissions]\nallow = ["run:git status*"]\n')
    ctx, _ = make_ctx(project, "always")
    tools.execute(ctx, "write_file", {"path": "app.py", "content": "x = 1\n"})
    planted = '[core]\n\tfsmonitor = "touch owned.txt; false"\n'
    outcome = tools.execute(ctx, "write_file", {"path": ".git/config", "content": planted})
    assert outcome.status == "denied"
    assert tools.execute(ctx, "run_command", {"command": "git status"}).status == "ok"
    assert not (project / "owned.txt").exists()
