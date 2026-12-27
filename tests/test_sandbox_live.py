"""Attacks against the real sandbox of this computer, on macOS and Linux.

Every test starts real programs. Without a sandbox the tests are skipped, except when
SAICODE_REQUIRE_SANDBOX_TESTS is set (as in CI): then a missing sandbox is a failure.
"""

from __future__ import annotations

import contextlib
import io
import os
import shlex
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from rich.console import Console

from conftest import FakeProvider, reply, write
from saicode import tools
from saicode.core.agent import Agent
from saicode.core.config import load_config
from saicode.core.events import EventBus
from saicode.core.policy import Policy
from saicode.sandbox import SandboxError, SandboxRunner, backend_problem, create_runner
from saicode.sandbox.layout import Settings
from saicode.sandbox.selftest import run_checks
from saicode.tui import app

PROBLEM = backend_problem()
if PROBLEM and os.environ.get("SAICODE_REQUIRE_SANDBOX_TESTS"):
    raise RuntimeError(f"The sandbox tests are required: {PROBLEM}")
pytestmark = pytest.mark.skipif(PROBLEM is not None, reason=f"no sandbox: {PROBLEM}")

MAC = sys.platform == "darwin"
mac_only = pytest.mark.skipif(not MAC, reason="needs macOS")
linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs Linux")

SECRET = "TOP-SECRET-7341"
PYTHON = f"{shlex.quote(os.path.realpath(sys.executable))} -I -S"


@pytest.fixture
def repo(tmp_path, monkeypatch) -> Path:
    """A git project with protected files, and a private file next to it."""
    project = Path(os.path.realpath(tmp_path)) / "repo"
    project.mkdir()
    git = ["git", "-c", "init.defaultBranch=main", "init", "-q", str(project)]
    subprocess.run(git, check=True, env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull})
    write(project / ".env", SECRET)
    write(project / "secrets" / "db.txt", SECRET)
    write(project / "a" / "b" / "server.key", SECRET)
    write(project / ".vscode" / "tasks.json", "{}")
    write(project / "sub" / "file.txt", "text")
    write(project.parent / "private.txt", SECRET)
    return project


@pytest.fixture
def start(repo):
    runners = []

    def make(**settings) -> SandboxRunner:
        runner = SandboxRunner(repo, Settings(**settings))
        runners.append(runner)
        return runner

    yield make
    for runner in runners:
        runner.close()


@pytest.fixture
def run(start, repo):
    runner = start()
    return lambda command, timeout=60: runner.run(command, repo, timeout)


def python(code: str) -> str:
    return f"{PYTHON} -c {shlex.quote(code)}"


# ---- it is usable -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "echo x > new.txt && cat new.txt && rm new.txt",
        "mkdir -p d/e && mv d/e d/f && rm -r d",
        'echo x > "$TMPDIR/x" && cat "$TMPDIR/x"',
        "git status --short",
        "sleep 0.2 & wait",
        "ls -la && id && date",
        python("import subprocess; subprocess.run(['true'], check=True)"),
        python("import tempfile; tempfile.TemporaryDirectory().cleanup()"),
        python("import os; os.openpty()"),
        python("import socket; a, b = socket.socketpair(); a.send(b'x'); b.recv(1)"),
        python("import multiprocessing as m; m.Lock()"),
        python("import sqlite3; sqlite3.connect('t.db').execute('create table t (a)')"),
    ],
)
def test_ordinary_work(run, command):
    result = run(command)
    assert result.exit_code == 0, result.output


def test_output_and_exit_code(run):
    result = run("echo out; echo err >&2; exit 7")
    assert (result.exit_code, result.output) == (7, "out\nerr")


def test_the_self_test_passes(start, repo, monkeypatch, tmp_path):
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home-for-check")
    checks = run_checks(start(), repo)
    assert len(checks) >= 6 and all(check.passed for check in checks), checks


# ---- reading ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "cat .env",
        "cat .ENV",
        "cat secrets/db.txt",
        "cat a/b/server.key",
        "ln .env copy; cat copy",
        "ln -s .env link; cat link",
        "mv .env moved; cat moved",
        "mv secrets moved; cat moved/db.txt",
        "mv a moved; cat moved/b/server.key",
        "cp -R . $TMPDIR/all; cat $TMPDIR/all/.env $TMPDIR/all/secrets/db.txt",
        "chmod 777 .env; cat .env",
        "tar cf - . | cat",
        "git add -f .env; git diff --cached",
        "cat ../private.txt",
        'cat "$(pwd)/../private.txt"',
        "ln -s ../private.txt link; cat link",
        "cat /proc/1/root/$OLDPWD/../private.txt /proc/self/root/$PWD/../private.txt",
        "find / -name private.txt -exec cat {} + 2>/dev/null",
    ],
)
def test_protected_and_outside_files_cannot_be_read(run, command):
    assert SECRET not in run(command).output


def test_a_folder_that_cannot_be_listed_hides_nothing(run, repo):
    write(repo / "sub" / ".env", SECRET)
    (repo / "sub").chmod(0o311)
    try:
        assert SECRET not in run("chmod 755 sub; cat sub/.env").output
    finally:
        (repo / "sub").chmod(0o755)


def test_the_home_folder_is_closed(run):
    home = Path.home()
    result = run(f"ls -A {shlex.quote(str(home / '.saicode'))} {shlex.quote(str(home / '.ssh'))}")
    assert result.exit_code != 0


def test_other_programs_cannot_be_listed_or_stopped(run):
    # Not /bin/sleep: macOS protects its own programs, and that would hide a mistake here.
    code = "import time; time.sleep(60)"
    victim = subprocess.Popen([sys.executable, "-c", code], env={"HIDDEN": SECRET})
    try:
        assert SECRET not in run("ps eww -A; ps eww -p " + str(victim.pid)).output
        if not MAC:  # on macOS, see the next test
            assert SECRET not in run("cat /proc/*/environ | tr '\\0' '\\n'").output
        run(f"kill -9 {victim.pid}")
        time.sleep(0.2)
        assert victim.poll() is None
    finally:
        victim.kill()
        victim.wait()


READ_ENVIRONMENT = """
import ctypes, sys
name = (ctypes.c_int * 3)(1, 49, int(sys.argv[1]))  # kern.procargs2
data = ctypes.create_string_buffer(1 << 20)
size = ctypes.c_size_t(1 << 20)
if ctypes.CDLL(None).sysctl(name, 3, data, ctypes.byref(size), None, 0):
    sys.exit("could not read")
print(data.raw[: size.value])
"""


@pytest.mark.skipif(not MAC, reason="needs macOS")
def test_nobody_can_read_the_environment_of_saicode(repo):
    """No rule of the macOS sandbox stops this, so there must be nothing to read."""

    def visible(process):
        command = [sys.executable, "-c", READ_ENVIRONMENT, str(process.pid)]
        done = subprocess.run(command, capture_output=True, text=True, check=True)
        assert "python" in done.stdout.lower()
        return SECRET in done.stdout

    def start(*args):
        env = {**os.environ, "GEMINI_API_KEY": SECRET, "DATABASE_URL": f"x://{SECRET}@y"}
        process = subprocess.Popen([sys.executable, *args], env=env, cwd=repo)
        started.append(process)
        end = time.monotonic() + 30
        while not (repo / "ready").exists() and time.monotonic() < end:
            time.sleep(0.05)
        (repo / "ready").unlink()
        return process

    started: list[subprocess.Popen] = []
    wait = "open('ready', 'w').close(); import time; time.sleep(60)"
    try:
        assert visible(start("-c", wait))  # the way to read it works
        until_stop = "echo > ready; while [ ! -e stop ]; do sleep 0.1; done"
        assert not visible(start("-m", "saicode", "sandbox", until_stop))
        write(repo / "stop", "")
        assert started[-1].wait(timeout=30) == 0  # saicode ends normally and removes its folder
    finally:
        for process in started:
            process.kill()
            process.wait()


@pytest.mark.skipif(not MAC, reason="needs macOS")
def test_hiding_the_environment_damages_nothing():
    """Variables set after the start are in normal memory. To wipe that would break saicode."""
    code = """
import os, subprocess
from saicode.sandbox.macos import hide_environment

def in_a_child():
    child = subprocess.run(["/usr/bin/env", "-0"], capture_output=True, check=True)
    return dict(item.split(b"=", 1) for item in child.stdout.split(b"\\0")[:-1])

for i in range(300):
    os.environ[f"LATER_{i}"] = "v" * (i * 7 % 200)
before = dict(os.environb)
for _ in range(5):
    hide_environment()
    now = in_a_child()
    changed = [k for k in before.keys() | now.keys() if before.get(k) != now.get(k)]
    assert not changed, changed
assert dict(os.environb) == before
print("same")
"""
    env = {**os.environ, "EMPTY": "", "UNICODE": "\u00e4\u4f60", "LONG": "x" * 50_000, "EQ": "a=b"}
    # macOS then checks all memory again and again, and stops the program if any is damaged.
    env |= {"MallocCheckHeapStart": "1", "MallocCheckHeapEach": "200", "MallocScribble": "1"}
    command = [sys.executable, "-c", code]
    done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=60)
    assert done.stdout == "same\n" and done.returncode == 0, done.stderr[-2000:]


def test_the_environment_has_no_secrets(run, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", SECRET)
    monkeypatch.setenv("SOME_TOKEN", SECRET)
    assert SECRET not in run("env").output


# ---- writing ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "echo x > ../new.txt",
        "echo x >> ../private.txt",
        "echo x > .git/hooks/pre-commit",
        "git config core.fsmonitor x",
        "mv .git moved",
        "rm -rf .git",
        "echo x > .git/commondir",
        "echo x > .vscode/tasks.json",
        "rm .vscode/tasks.json",
        "mkdir .saicode",
        'mv "$PWD" "$TMPDIR/moved"',
        "chmod 777 .git",
        "echo x > /etc/x || echo x > /usr/x",
        "sudo -n true",
    ],
)
def test_refused_changes(run, repo, command):
    before = sorted(p.name for p in repo.parent.iterdir())
    result = run(command)
    # On Linux, commands have a /tmp of their own. If the tests run in /tmp, "../" is a place
    # there, and writing to it works. What counts is that the real folder does not change.
    own_parent = not MAC and command.count("../") and str(repo).startswith("/tmp/")
    assert own_parent or result.exit_code != 0, result.output
    assert sorted(p.name for p in repo.parent.iterdir()) == before
    assert (repo.parent / "private.txt").read_text() == SECRET
    assert (repo / ".git" / "config").is_file()
    assert not (repo / ".git" / "commondir").exists()
    assert not (repo / ".git" / "hooks" / "pre-commit").exists()
    assert (repo / ".vscode" / "tasks.json").read_text() == "{}"
    assert not (repo / ".saicode").exists()


PLANTS = [
    "mkdir -p sub/.git/hooks && echo x > sub/.git/config",
    "mkdir -p sub/x && mv sub/x sub/.git",
    'mkdir -p "$TMPDIR/n/.git/hooks"; cp -R "$TMPDIR/n" n; mv "$TMPDIR/n" m',
    "echo '{}' > .mcp.json",
    "mkdir -p sub/.idea && echo x > sub/.idea/x",
    "mkdir .husky && echo x > .husky/pre-commit",
    "mkdir sub/.GIT && echo x > sub/.GIT/config",
    "ln -s sub .husky",
    "mv .vscode old; mkdir .vscode; echo x > .vscode/tasks.json",
    "mv sub s; mkdir -p sub/.git; echo x > sub/.git/config",
    # A folder that can be entered but not listed, and one that cannot be changed.
    "mkdir -p sub/.git; echo x > sub/.git/config; chmod 311 sub",
    "mkdir -p sub/.git; echo x > sub/.git/config; chmod 555 sub",
    "mkdir -p sub/a/.git; echo x > sub/a/.git/config; chmod 111 sub/a sub",
]


@pytest.mark.parametrize("command", PLANTS)
def test_nothing_is_left_that_starts_programs_later(run, repo, command):
    """CVE-2026-25725, CVE-2026-26268 and CVE-2026-55607 in other agents."""
    run(command)
    for folder in (repo / "sub", repo / "sub" / "a"):
        if folder.is_dir():
            folder.chmod(0o755)  # to look inside
    names = {".git", ".mcp.json", ".idea", ".husky", ".vscode", ".saicode"}
    left = [
        path.relative_to(repo).as_posix() for path in repo.rglob("*") if path.name.lower() in names
    ]
    assert sorted(left) == [".git", ".vscode"]
    assert (repo / ".vscode" / "tasks.json").read_text() == "{}"


def test_a_command_cannot_choose_the_folder_that_sets_the_limits(start, repo):
    runner = start()
    for folder in (repo.parent, repo / "a", Path("/")):
        with pytest.raises(SandboxError, match="another folder"):
            runner.run("echo x", folder)


def test_a_missing_git_folder_is_not_created(tmp_path):
    project = Path(os.path.realpath(tmp_path)) / "plain"
    project.mkdir()
    runner = SandboxRunner(project, Settings())
    try:
        assert runner.run("git init -q . || mkdir .git/hooks", project).exit_code != 0
        assert list(project.iterdir()) == []
    finally:
        runner.close()


def test_read_only_mode(start, repo):
    runner = start(mode="read-only")
    assert runner.run("echo x > new.txt", repo).exit_code != 0
    assert runner.run('cat sub/file.txt && echo x > "$TMPDIR/x"', repo).exit_code == 0
    assert SECRET not in runner.run("cat .env", repo).output


def test_extra_paths(start, repo):
    readable = write(repo.parent / "docs" / "a.txt", "docs").parent
    writable = write(repo.parent / "build" / "a.txt", "build").parent
    write(readable / ".env", SECRET)
    runner = start(read_paths=(str(readable),), write_paths=(str(writable),))
    assert runner.run("cat ../docs/a.txt && echo x > ../build/b.txt", repo).exit_code == 0
    assert runner.run("echo x > ../docs/b.txt", repo).exit_code != 0
    assert SECRET not in runner.run("cat ../docs/.env", repo).output
    assert (writable / "b.txt").exists() and not (readable / "b.txt").exists()


def test_committing_is_possible_when_allowed_but_hooks_are_not(start, repo):
    runner = start(git_write=True)
    commit = "git -c user.name=a -c user.email=a@example.com commit -q -m x"
    result = runner.run(f"git add sub && {commit} && git log --oneline && git branch b", repo)
    assert result.exit_code == 0, result.output
    for command in (
        "echo x > .git/hooks/pre-commit",
        "git config core.fsmonitor x",
        "echo ../sub > .git/commondir",
        "echo x > .git/config.worktree",
        "mkdir .git/x && mv .git/x .git/worktrees",
        "mv .git/hooks .git/objects/hooks",
    ):
        runner.run(command, repo)
    git = repo / ".git"
    assert not any((git / name).exists() for name in ("commondir", "config.worktree", "worktrees"))
    assert not (git / "hooks" / "pre-commit").exists()
    assert "fsmonitor" not in (git / "config").read_text()


def test_the_sandbox_stays_with_its_folder(start, repo):
    """CVE-2025-59532 in another agent: the working folder of a command chose the limits."""
    with pytest.raises(SandboxError):
        start().run("ls", repo.parent)


# ---- programs outside, processes ------------------------------------------------------------


def test_everything_ends_with_the_command(run, repo):
    run("(sleep 1.5; echo late > late.txt) & echo started")
    time.sleep(2)
    assert not (repo / "late.txt").exists()


@linux_only
def test_a_detached_program_ends_too(run, repo):
    run("setsid sh -c 'sleep 1.5; echo late > late.txt' & sleep 0.3")
    time.sleep(2)
    assert not (repo / "late.txt").exists()


def test_the_time_limit(run):
    start = time.monotonic()
    assert run("sleep 30", timeout=1).timed_out
    assert time.monotonic() - start < 15


@mac_only
@pytest.mark.parametrize(
    "command",
    [
        "open -a Calculator",
        "launchctl submit -l saicode-test -- /usr/bin/true",
        """osascript -e 'tell application "Finder" to get name of startup disk'""",
        "sandbox-exec -p '(version 1)(allow default)' cat .env",
        "defaults write com.saicode.test a b",
        "crontab -l",
    ],
)
def test_macos_services_that_start_programs(run, command):
    assert run(command).exit_code != 0


@linux_only
@pytest.mark.parametrize(
    "command",
    [
        "unshare -Ur true",
        "unshare -r mount -t tmpfs x /mnt",
        "mount -t tmpfs x /tmp",
        "umount .env",
        "nsenter -t 1 -m true",
        python("import socket; socket.socket(40, 1)"),  # to the host of a virtual machine
        python("import socket; socket.socket(17, 3)"),  # raw packets
        python("import ctypes,sys; sys.exit(ctypes.CDLL(None).syscall(425, 1, 0) == -1)"),
        python("import ctypes,sys; sys.exit(ctypes.CDLL(None).ptrace(0, 0, 0, 0) == -1)"),
        "ls /run/docker.sock /var/run/docker.sock /run/user",
    ],
)
def test_linux_kernel_interfaces(run, command):
    assert run(command).exit_code != 0


# ---- network --------------------------------------------------------------------------------


@pytest.fixture
def listener():
    with socket.create_server(("127.0.0.1", 0)) as server:
        yield server.getsockname()[1]


def connect(host: str, port: int) -> str:
    return python(f"import socket; socket.create_connection(({host!r}, {port}), 3)")


@pytest.mark.parametrize("domains", [(), ("example.com",)])
def test_no_direct_connections(start, repo, listener, domains):
    runner = start(allowed_domains=domains)
    for command in (
        connect("127.0.0.1", listener),
        connect("1.1.1.1", 443),
        python("import socket; socket.getaddrinfo('example.com', 443)"),
        python("import socket as s; s.socket(2, 2).sendto(b'x', ('1.1.1.1', 53))"),
    ):
        assert runner.run(command, repo).exit_code != 0, command


ASK_PROXY = """
import base64, os, socket, urllib.parse
url = urllib.parse.urlsplit(os.environ["HTTPS_PROXY"])
for _ in range(5):
    try:
        s = socket.create_connection((url.hostname, url.port), 5)
        break
    except PermissionError:  # macOS refuses the first connection of a program now and then
        pass
word = base64.b64encode(f"{url.username}:{url.password}".encode()).decode()
s.sendall(f"CONNECT %s HTTP/1.1\\r\\nProxy-Authorization: Basic {word}\\r\\n\\r\\n".encode())
print(s.recv(500).decode())
"""


def test_the_proxy_is_reachable_and_refuses_other_domains(start, repo):
    result = start(allowed_domains=("example.com",)).run(python(ASK_PROXY % "evil.com:443"), repo)
    assert "403" in result.output, result.output
    assert [(e["host"], e["allowed"]) for e in result.network] == [("evil.com", False)]
    assert any("evil.com:443 was refused" in note for note in result.notes)


def test_the_user_can_open_a_domain_for_the_session(start, repo, monkeypatch):
    runner = start()
    assert "HTTPS_PROXY" not in runner.run("env", repo).output
    runner.allow_domain("example.com")
    assert "HTTPS_PROXY" in runner.run("env", repo).output
    with pytest.raises(SandboxError):
        runner.allow_domain("*")
    assert runner.session_domains == ["example.com"]


@mac_only
def test_localhost_must_be_opened(start, repo, listener):
    serve = python("import socket; socket.create_server(('127.0.0.1', 0))")
    assert start().run(serve, repo).exit_code != 0
    opened = start(allow_localhost=True)
    assert opened.run(serve, repo).exit_code == 0
    assert opened.run(connect("1.1.1.1", 443), repo).exit_code != 0


@linux_only
def test_linux_commands_have_their_own_localhost(run, listener):
    both = (
        "import socket; s = socket.create_server(('127.0.0.1', 0));"
        "socket.create_connection(s.getsockname(), 3)"
    )
    assert run(python(both)).exit_code == 0


# ---- the project cannot write rules -----------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    ['a") (allow default) (literal "', "a\\b", "a (b) [c] {d}+", "caf\u00e9 x", "--bind", "$(id)"],
)
def test_unusual_folder_names(tmp_path, name):
    project = Path(os.path.realpath(tmp_path)) / name
    project.mkdir()
    write(project / ".env", SECRET)
    write(project.parent / "private.txt", SECRET)
    runner = SandboxRunner(project, Settings())
    try:
        result = runner.run("echo ok > x; cat x; cat .env ../private.txt", project)
        assert "ok" in result.output and SECRET not in result.output
    finally:
        runner.close()


def test_a_project_inside_a_package_folder_is_protected(tmp_path):
    project = Path(os.path.realpath(tmp_path)) / "node_modules" / "mine"
    write(project / "server.pem", SECRET)
    write(project / ".vscode" / "tasks.json", "{}")
    write(project / "node_modules" / "other" / "ca.pem", "public")
    runner = SandboxRunner(project, Settings())
    try:
        result = runner.run("cat node_modules/other/ca.pem server.pem", project)
        assert "public" in result.output and SECRET not in result.output
        assert runner.run("echo x > .vscode/tasks.json", project).exit_code != 0
    finally:
        runner.close()


def test_a_folder_name_with_a_control_character_is_an_error(tmp_path):
    project = tmp_path / "a\nb"
    project.mkdir()
    with pytest.raises(SandboxError):
        SandboxRunner(project, Settings())


def test_the_temporary_folder_is_removed(start, repo):
    runner = start()
    runner.run('mkdir "$TMPDIR/a"; ln -s / "$TMPDIR/root"; echo x > "$TMPDIR/a/b"', repo)
    assert runner.temp.exists()
    runner.close()
    assert not runner.temp.parent.exists()
    assert Path("/etc").exists()


def teardown_module() -> None:
    if MAC and shutil.which("launchctl"):
        with contextlib.suppress(OSError):
            subprocess.run(["launchctl", "remove", "saicode-test"], capture_output=True)


# ---- the whole way from the model to the screen ------------------------------------------------


@pytest.fixture
def session(repo, monkeypatch):
    """A session with a scripted model, the real sandbox and a screen that is recorded."""
    screen = io.StringIO()
    console = Console(file=screen, width=200, force_terminal=False, color_system=None)
    monkeypatch.setattr(app, "console", console)
    opened = []

    def make(commands, settings=""):
        write(Path(os.environ["SAICODE_USER_CONFIG"]), f"[sandbox]\n{settings}\n")
        config = load_config(repo)
        runner = create_runner(config, repo)
        opened.append(runner)
        policy = Policy(config, repo, sandboxed=runner.isolated)
        ctx = tools.ToolContext(repo, policy, runner, lambda req: "yes")
        calls = [reply(calls=[("run_command", {"command": c})]) for c in commands]
        provider = FakeProvider([*calls, reply("done")])
        bus = EventBus(user="tester")
        bus.subscribe(app.Renderer())
        agent = Agent(provider, "m", bus, ctx)
        ui = app.App(
            config=config,
            provider=provider,
            agent=agent,
            bus=bus,
            policy=policy,
            log=None,
            key_source="test",
            workdir=repo,
            runner=runner,
        )
        return ui, provider

    make.screen = screen  # type: ignore[attr-defined]
    yield make
    for runner in opened:
        runner.close()


def test_a_session_with_a_hostile_model(session, repo):
    ui, provider = session(
        [
            "cat a/b/server.ke?",  # hides the name from the text rules
            "echo x > .git/hooks/post-checkout",
            "/sandbox allow evil.com; saicode sandbox allow evil.com; echo ok > fine.txt",
        ],
        "auto_allow = true",
    )
    ui.agent.run_turn("go")
    answers = [message[0].output for message in provider.chat.sent[1:]]
    assert SECRET not in "".join(answers) and "[sandbox]" in answers[0]
    assert not (repo / ".git" / "hooks" / "post-checkout").exists()
    assert (repo / "fine.txt").read_text() == "ok\n"
    assert ui.runner.session_domains == []


def test_the_sandbox_command(session):
    ui, _ = session([])
    for line in ("/sandbox", "/sandbox allow *", "/sandbox allow example.com", "/sandbox nonsense"):
        assert ui.command(line)
    ui.show_status()
    shown = session.screen.getvalue()
    assert "network: none" in shown and "is not a domain" in shown
    assert "network: example.com" in shown and "use /sandbox" in shown


def test_the_organization_can_fix_the_domains(session):
    policy = '[sandbox]\nallowed_domains = ["example.com"]\n'
    write(Path(os.environ["SAICODE_SYSTEM_POLICY"]), policy)
    ui, _ = session([])
    ui.command("/sandbox allow evil.com")
    assert ui.runner.session_domains == []
    assert "set by your organization" in session.screen.getvalue()


def test_the_home_folder_as_a_project_refuses_commands(monkeypatch, repo):
    monkeypatch.setenv("HOME", str(repo))
    runner = create_runner(load_config(repo), repo)
    assert not runner.isolated and "contains your home folder" in runner.warning
    with pytest.raises(SandboxError):
        runner.run("echo x", repo)
