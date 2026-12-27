"""The parts of the sandbox that can be tested on every system, without starting it."""

from __future__ import annotations

import base64
import contextlib
import errno
import itertools
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from conftest import FakeProvider, reply, write
from saicode import sandbox, tools
from saicode.cli.main import cmd_sandbox
from saicode.core.agent import Agent
from saicode.core.config import DEFAULTS, ConfigError, load_config
from saicode.core.events import EventBus
from saicode.core.policy import Decision, Policy
from saicode.sandbox import (
    LocalRunner,
    RefusingRunner,
    SandboxError,
    SandboxRunner,
    create_runner,
    macos,
    patterns,
    proxy,
    seccomp,
    tls,
)
from saicode.sandbox.domains import DomainPolicy, clean_host, parse_rule
from saicode.sandbox.layout import Settings, build_layout, sandbox_environment
from saicode.sandbox.process import RunResult, execute

posix_only = pytest.mark.skipif(os.name == "nt", reason="needs a POSIX system")


def user_config(text: str) -> None:
    write(Path(os.environ["SAICODE_USER_CONFIG"]), text)


def system_policy(text: str) -> None:
    write(Path(os.environ["SAICODE_SYSTEM_POLICY"]), text)


# ---- host names -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "127.0.0.1",
        "2130706433",
        "0x7f.0.0.1",
        "0x7f000001",
        "1.1",
        "[::1]",
        "::1",
        "localhost",
        "a.com\0.evil.com",  # the null byte that got past another sandbox
        "evil.com\0.a.com",
        "a.com\r\nHost: evil.com",
        "a.com ",
        "a..com",
        ".a.com",
        "-a.com",
        "a.com/",
        "user@a.com",
        "\u0430.com",
        "a.com\u3002evil.com",
        "%61.com",
        "",
        ".",
        "a" * 64 + ".com",
        "a." * 130 + "com",
    ],
)
def test_only_plain_host_names_are_accepted(text):
    assert clean_host(text) is None


def test_host_names_have_one_form():
    assert clean_host("PyPI.org.") == "pypi.org"
    assert clean_host("xn--bcher-kva.example") == "xn--bcher-kva.example"


def test_no_domains_means_no_network():
    policy = DomainPolicy.parse([])
    assert not policy.is_open
    assert policy.refusal("example.com", 443)


@pytest.mark.parametrize(
    ("host", "port", "ok"),
    [
        ("example.com", 443, True),
        ("example.com", 80, True),
        ("example.com", 22, False),
        ("www.example.com", 443, False),
        ("notexample.com", 443, False),
        ("a.wild.org", 443, True),
        ("a.b.wild.org", 443, True),
        ("wild.org", 443, False),
        ("evilwild.org", 443, False),
        ("port.net", 8443, True),
        ("port.net", 443, False),
        ("bad.wild.org", 443, False),
    ],
)
def test_domain_rules(host, port, ok):
    policy = DomainPolicy.parse(["example.com", "*.wild.org", "port.net:8443"], ["bad.wild.org"])
    assert (policy.refusal(host, port) is None) is ok


def test_a_denied_domain_is_denied_on_every_port():
    policy = DomainPolicy.parse(["a.com:8443"], ["a.com"])
    assert policy.refusal("a.com", 8443)


@pytest.mark.parametrize(
    "text", ["*", "*.com", "a.*.com", "https://a.com", "a.com:0", "a.com:x", "10.0.0.1"]
)
def test_wrong_domain_rules_are_errors(text):
    with pytest.raises(ValueError):
        parse_rule(text)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "127.9.9.9",
        "0.0.0.0",
        "::1",
        "::",
        "::ffff:127.0.0.1",
        "64:ff9b::7f00:1",
        "2002:7f00:1::",
        "169.254.169.254",
        "fe80::1%en0",
        "10.0.0.1",
        "192.168.1.1",
        "172.16.0.1",
        "100.64.0.1",
        "100.100.100.200",
        "fd00::1",
        "224.0.0.1",
        "168.63.129.16",
    ],
)
def test_an_allowed_name_cannot_lead_to_a_local_address(address):
    policy = DomainPolicy.parse(["a.com"])
    assert policy.address_refusal("a.com", 443, address)


def test_internal_domains_may_be_private_but_never_local():
    policy = DomainPolicy.parse([], internal=["pkg.corp.example"])
    assert policy.address_refusal("pkg.corp.example", 443, "10.1.2.3") is None
    for address in ("127.0.0.1", "169.254.169.254", "::1", "fd00:ec2::254"):
        assert policy.address_refusal("pkg.corp.example", 443, address)
    with pytest.raises(ValueError):
        DomainPolicy.parse([], internal=["*.corp.example"])


# ---- TLS ------------------------------------------------------------------------------


def client_hello(name: str | None) -> bytes:
    """A real first message, made by Python's ssl module."""
    context = ssl.create_default_context()
    context.check_hostname = False
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    connection = context.wrap_bio(incoming, outgoing, server_hostname=name)
    with pytest.raises(ssl.SSLWantReadError):
        connection.do_handshake()
    return outgoing.read()


def test_the_server_name_is_read():
    message = tls.hello_message(client_hello("pypi.org"))
    assert message is not None and tls.server_name(message) == "pypi.org"
    message = tls.hello_message(client_hello(None))
    assert message is not None and tls.server_name(message) is None


def test_a_message_in_many_pieces_and_records():
    whole = client_hello("pypi.org")
    for cut in range(len(whole)):
        assert tls.hello_message(whole[:cut]) is None
    body = whole[5:]
    records = b"".join(
        b"\x16\x03\x01" + len(part).to_bytes(2, "big") + part
        for part in (body[i : i + 7] for i in range(0, len(body), 7))
    )
    message = tls.hello_message(records)
    assert message is not None and tls.server_name(message) == "pypi.org"


def test_broken_tls_is_an_error_and_never_a_crash():
    whole = client_hello("pypi.org")
    for data in (
        b"GET / HTTP/1.1\r\n",
        b"SSH-2.0-x\r\n",
        b"\x16\x03\x01\x00\x00",
        b"\x17\x03\x01\x00\x01x",
    ):
        with pytest.raises(tls.NotTLS):
            tls.hello_message(data)
    for i in range(5, len(whole)):
        damaged = whole[:i] + bytes([whole[i] ^ 0xFF]) + whole[i + 1 :]
        try:
            message = tls.hello_message(damaged)
            if message is not None:
                tls.server_name(message)
        except tls.NotTLS:
            pass


# ---- the proxy ------------------------------------------------------------------------


class Server:
    """A server on this computer that stands in for the internet."""

    def __init__(self) -> None:
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.received: list[bytes] = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                client, _ = self.socket.accept()
            except OSError:
                return
            with client:
                self.received.append(client.recv(65536))
                client.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"
                )


@pytest.fixture
def web(monkeypatch):
    """(server, ask): ask sends bytes through a proxy and returns the answer and the events."""
    server = Server()
    dialed: list[tuple[str, int]] = []

    def dial(address, port):
        dialed.append((address, port))
        return socket.create_connection(server.socket.getsockname(), timeout=5)

    monkeypatch.setattr(proxy, "_dial", dial)
    server.dialed = dialed  # type: ignore[attr-defined]

    def ask(first, then=b"", addresses=("93.184.216.34",), password=True, **rules):
        policy = DomainPolicy.parse(**(rules or {"allowed": ["a.com"]}))
        with proxy.Proxy(policy, resolver=lambda host, port: list(addresses)) as p:
            secret = base64.b64encode(f"saicode:{p.password}".encode()).decode()
            line = f"Proxy-Authorization: Basic {secret}\r\n" if password else ""
            with socket.create_connection(("127.0.0.1", p.port), timeout=10) as s:
                s.sendall(first.replace("@@", line).encode("latin-1"))
                answer = b""
                if then:
                    answer = s.recv(4096)
                    s.sendall(then)
                try:
                    while piece := s.recv(4096):
                        answer += piece
                except ConnectionError:
                    pass
            return answer, p.events

    yield server, ask
    server.socket.close()


CONNECT = "CONNECT a.com:443 HTTP/1.1\r\n@@\r\n"


def test_a_tunnel_to_an_allowed_domain(web):
    server, ask = web
    hello = client_hello("a.com")
    answer, events = ask(CONNECT, hello)
    assert answer.startswith(b"HTTP/1.1 200") and answer.endswith(b"hi")
    assert server.received == [hello]
    assert server.dialed == [("93.184.216.34", 443)]  # the checked address, not the name
    assert events == [{"host": "a.com", "port": 443, "allowed": True}]


@pytest.mark.parametrize("hello", [client_hello("evil.com"), client_hello(None), b"SSH-2.0-x\r\n"])
def test_a_tunnel_must_be_tls_for_the_same_name(web, hello):
    server, ask = web
    _, events = ask(CONNECT, hello)
    assert b"".join(server.received) == b""
    assert events[-1]["allowed"] is False


def test_the_proxy_needs_the_password(web):
    server, ask = web
    for request in (CONNECT, "GET http://a.com/ HTTP/1.1\r\n@@\r\n"):
        answer, _ = ask(request, password=False)
        assert answer.startswith(b"HTTP/1.1 407")
    answer, _ = ask("CONNECT a.com:443 HTTP/1.1\r\nProxy-Authorization: Basic eDp5\r\n\r\n")
    assert answer.startswith(b"HTTP/1.1 407")
    assert not server.dialed


@pytest.mark.parametrize(
    "target",
    [
        "evil.com:443",
        "127.0.0.1:443",
        "[::1]:443",
        "a.com",
        "a.com:99999",
        "a.com:22",
        "a.com%00.b.com:443",
        "x@a.com:443",
    ],
)
def test_other_targets_are_refused(web, target):
    server, ask = web
    answer, _ = ask(f"CONNECT {target} HTTP/1.1\r\n@@\r\n")
    assert answer[:12] in (b"HTTP/1.1 403", b"HTTP/1.1 400")
    assert not server.dialed


@pytest.mark.parametrize("addresses", [("127.0.0.1",), ("93.184.216.34", "10.0.0.1"), ("::1",)])
def test_one_local_address_refuses_the_name(web, addresses):
    server, ask = web
    answer, events = ask(CONNECT, addresses=addresses)
    assert answer.startswith(b"HTTP/1.1 403") and not server.dialed
    assert events[0]["allowed"] is False


def test_plain_http_is_written_again(web):
    server, ask = web
    answer, _ = ask(
        "GET http://a.com/x?y=1 HTTP/1.1\r\nHost: evil.com\r\nUpgrade: h2c\r\nX-A: b\r\n@@\r\n"
    )
    assert answer.endswith(b"hi")
    sent = server.received[0]
    assert sent.startswith(b"GET /x?y=1 HTTP/1.1\r\nHost: a.com\r\n") and b"x-a: b" in sent
    assert b"evil" not in sent and b"roxy" not in sent and b"pgrade" not in sent


@pytest.mark.parametrize(
    "request_text",
    [
        "POST http://a.com/ HTTP/1.1\r\n@@Content-Length: 3\r\n\r\nabc",
        "GET http://a.com/ HTTP/1.1\r\n@@Content-Length: 3\r\n\r\nabc",
        "GET http://a.com/ HTTP/1.1\r\n@@Transfer-Encoding: chunked\r\n\r\n",
        "GET http://a.com/ HTTP/1.1\r\n@@\r\nGET / HTTP/1.1\r\nHost: evil.com\r\n\r\n",
        "GET http://x@a.com/ HTTP/1.1\r\n@@\r\n",
        "GET ftp://a.com/ HTTP/1.1\r\n@@\r\n",
        "GET / HTTP/1.1\r\n@@\r\n",
        "GET http://a.com/ HTTP/1.1\r\n@@ folded: x\r\n\r\n",
        "GET http://a.com/ HTTP/1.1\r\n@@X: a\nHost: evil.com\r\n\r\n",
        "nonsense\r\n\r\n",
    ],
)
def test_plain_http_cannot_send_data_or_hide_a_second_request(web, request_text):
    server, ask = web
    answer, _ = ask(request_text)
    assert answer[:12] in (b"HTTP/1.1 403", b"HTTP/1.1 400")
    assert not server.received


def test_the_proxy_ends_with_the_command():
    with proxy.Proxy(DomainPolicy.parse(["a.com"])) as p:
        waiting = socket.create_connection(("127.0.0.1", p.port), timeout=5)
    with waiting, pytest.raises(OSError):
        assert waiting.recv(1) == b""
        socket.create_connection(("127.0.0.1", p.port), timeout=2)


# ---- the system call filter -----------------------------------------------------------

EPERM, NO_FAMILY, NO_CALL = 0x50000 | errno.EPERM, 0x50000 | 97, 0x50000 | 38
ALLOW, KILL = 0x7FFF0000, 0x80000000


def decide(machine: str, number: int, *args: int, arch: int | None = None) -> int:
    """Run the filter as the kernel does."""
    program = seccomp.program(machine)
    arch = seccomp.MACHINES[machine].audit_arch if arch is None else arch
    full = [*args, *([0] * (6 - len(args)))]
    data = struct.pack("<IIQ6Q", number, arch, 0, *full)
    at = value = 0
    while True:
        code, yes, no, k = struct.unpack_from("<HBBI", program, at * 8)
        at += 1
        if code == 0x20:
            (value,) = struct.unpack_from("<I", data, k)
        elif code == 0x06:
            return k
        else:
            true = {0x15: value == k, 0x35: value >= k, 0x45: bool(value & k)}[code]
            at += yes if true else no


@pytest.mark.parametrize("machine", seccomp.MACHINES)
def test_the_filter(machine):
    m = seccomp.MACHINES[machine]
    for numbers in seccomp._REFUSED.values():
        assert decide(machine, numbers[m.column]) == EPERM
    assert decide(machine, 0) == decide(machine, 1) == ALLOW
    assert decide(machine, m.clone, 0x01200011) == ALLOW  # an ordinary fork
    assert decide(machine, m.clone, 0x003D0F00) == ALLOW  # a thread
    for flag in (0x20000, 0x2000000, 0x4000000, 0x8000000, 0x10000000, 0x20000000, 0x40000000):
        assert decide(machine, m.clone, flag | 17) == EPERM
        assert decide(machine, m.unshare, flag) == EPERM
    assert decide(machine, m.unshare, 0x80) == EPERM
    assert decide(machine, m.unshare, 0x400) == ALLOW
    assert decide(machine, m.clone3) == NO_CALL
    for family in (1, 2, 10):
        assert decide(machine, m.socket, family, 1) == ALLOW
    assert decide(machine, m.socket, 16, 3, 0) == ALLOW
    assert decide(machine, m.socket, 16, 3, 12) == NO_FAMILY  # netfilter
    for family in (3, 17, 38, 40):  # among them raw packets and virtual machines
        assert decide(machine, m.socket, family) == NO_FAMILY
    assert decide(machine, m.socketpair, 1) == ALLOW
    assert decide(machine, m.socketpair, 40) == NO_FAMILY
    assert decide(machine, m.ioctl, 0, 0x5412) == EPERM
    assert decide(machine, m.ioctl, 0, 0x5401) == ALLOW
    # The kernel looks only at the lower half of these arguments.
    assert decide(machine, m.socket, 0xFFFFFFFF00000028) == NO_FAMILY
    assert decide(machine, m.ioctl, 0, 0xFFFFFFFF00005412) == EPERM


def test_the_filter_covers_other_architectures():
    assert decide("x86_64", 1, arch=0x40000003) == KILL  # 32-bit programs
    assert decide("x86_64", 0x40000000 | 41, 40) == EPERM  # x32
    assert decide("x86_64", 521) == EPERM  # x32 on old kernels
    assert decide("aarch64", 1, arch=0x40000028) == KILL


# ---- file rules -----------------------------------------------------------------------


def hidden(path: str, glob: str, is_default: bool = True) -> bool:
    text = f"/p/{path}"
    unless = patterns.exceptions(Path("/p"), glob, is_default)
    return bool(re.search(patterns.under(Path("/p"), glob), text)) and not any(
        re.search(u, text) for u in unless
    )


@posix_only
@pytest.mark.parametrize(
    ("path", "glob"),
    [
        (".env", ".env"),
        ("a/.ENV", "**/.env"),
        ("a/b/server.PEM", "**/*.pem"),
        ("secrets", "**/secrets/**"),
        ("a/Secrets/x/y", "**/secrets/**"),
        ("\u017fecrets/db", "**/secrets/**"),
        ("private/key.txt", "private/key.txt"),
        ("x/credentials.json", "**/credentials*"),
        (".docker/config.json", "**/.docker/config.json"),
        ("caf\u0065\u0301/x", "caf\u00e9/**"),
    ],
)
def test_protected_files_match(path, glob):
    assert hidden(path, glob)


@posix_only
@pytest.mark.parametrize(
    ("path", "glob"),
    [
        ("environment", "**/.env"),
        ("a/private/key.txt", "private/key.txt"),
        ("monkey.txt", "**/*.key"),
        ("src/credentials.py", "**/credentials*"),
        (".venv/lib/python3.13/site-packages/certifi/cacert.pem", "**/*.pem"),
    ],
)
def test_ordinary_files_do_not_match(path, glob):
    assert not hidden(path, glob)


@posix_only
def test_many_rules_in_one_regex_mean_the_same():
    rules = [(glob, True) for glob in DEFAULTS["permissions"]["deny_read"]]
    rules += [("private/key.txt", False), ("**/*.pem", False), ("a*b/**", False), ("[xy]z", False)]
    groups = [
        (re.compile(patterns.under(Path("/p"), *globs)), [re.compile(u) for u in unless])
        for globs, unless in patterns.grouped(Path("/p"), rules)
    ]
    assert len(groups) < 6
    words = ["a", "b", "ab", "x", "xz", "private", "key.txt", "node_modules", "secrets", ".env"]
    words += [
        "secret1",
        "y.json",
        "c.pem",
        ".git",
        "config",
        "credentials.py",
        "credentials",
        "k.key",
    ]
    names = ["/".join(p) for n in (1, 2, 3) for p in itertools.product(words, repeat=n)]
    for name in names[::10]:
        text = f"/p/{name}"
        fast = any(r.search(text) and not any(u.search(text) for u in us) for r, us in groups)
        assert fast == any(hidden(name, glob, default) for glob, default in rules), name


@posix_only
def test_exceptions_are_only_for_the_default_rules():
    assert hidden("node_modules/x/a.pem", "**/*.pem", is_default=False)
    assert hidden("src/credentials.py", "**/credentials*", is_default=False)


@posix_only
def test_the_rules_agree_with_the_policy(project):
    """Every file that the file tools refuse is refused in the sandbox, except on purpose."""
    policy = Policy(load_config(project), project)
    names = [
        ".env",
        "a/.env.local",
        "x.pem",
        "id_rsa.pub",
        ".ssh/known",
        "secrets/a",
        "secret_a.yml",
    ]
    names += [
        ".aws/x",
        "a/.netrc",
        "b/x.tfstate",
        "c/.kube/config",
        "a.txt",
        "src/env.py",
        "key.py",
    ]
    root = project.resolve()
    for name in names:
        by_policy = policy.is_protected(root / name) is not None
        by_sandbox = any(
            re.search(patterns.under(root, glob), str(root / name)) for glob in policy.deny_read
        )
        assert by_policy == by_sandbox, name


@pytest.mark.parametrize(
    "name",
    [
        "config",
        "CONFIG",
        "hooks/x",
        "HOOKS/x",
        "commondir",
        "config.worktree",
        "info/attributes",
        "rebase-merge/x",
        "modules/a/config",
        "worktrees/a/gitdir",
    ],
)
def test_git_control_files_are_never_writable(name):
    assert not re.fullmatch(patterns.GIT_WRITABLE, name)


# ---- layout ---------------------------------------------------------------------------


@pytest.fixture
def home(tmp_path) -> Path:
    folder = tmp_path / "home"
    folder.mkdir()
    return folder.resolve()


def layout(project: Path, home: Path, **settings):
    temp = project.parent / "sandbox-temp"
    temp.mkdir(exist_ok=True)
    return build_layout(project, temp.resolve(), Settings(**settings), home)


@posix_only
def test_the_home_folder_is_never_the_project(home):
    inside = home / "work"
    inside.mkdir()
    for folder in (home, home.parent, Path("/")):
        with pytest.raises(SandboxError, match="contains your home folder"):
            build_layout(folder, home / "t", Settings(), home)
    build_layout(inside, home / "t", Settings(), home)


@posix_only
def test_extra_paths_cannot_open_the_home_folder(project, home):
    (project.parent / "link").symlink_to(home)
    for path in (home, home.parent, project.parent / "link"):
        for key in ("read_paths", "write_paths"):
            with pytest.raises(SandboxError, match="whole home folder"):
                layout(project, home, **{key: (str(path),)})


@posix_only
def test_a_git_file_cannot_open_another_folder(project, home):
    """The repository says ".git is over there"; only the other side can confirm it."""
    other = project.parent / "private-repo" / ".git"
    write(other / "HEAD", "ref: refs/heads/main\n")
    (project / ".git").write_text(f"gitdir: {other}\n")
    assert other.resolve() not in layout(project, home).readable
    assert other.parent.resolve() not in layout(project, home).readable


@posix_only
def test_a_real_worktree_can_read_its_repository(tmp_path, home):
    env = {**os.environ, "HOME": str(home), "GIT_CONFIG_GLOBAL": os.devnull}
    main, tree = tmp_path / "main", tmp_path / "tree"
    main.mkdir()
    identity = ("-c", "user.name=a", "-c", "user.email=a@example.com")
    for args in (
        ["init", "-q"],
        [*identity, "commit", "-q", "--allow-empty", "-m", "x"],
        ["worktree", "add", "-q", str(tree)],
    ):
        subprocess.run(["git", *args], cwd=main, env=env, check=True)
    result = layout(tree, home)
    assert (main / ".git").resolve() in result.readable
    assert result.writable == (tree.resolve(),)


@posix_only
def test_a_hooks_folder_in_the_project_is_read_only(project, home):
    write(project / ".git" / "config", "[core]\n\thooksPath = tools/hooks\n")
    write(project / "tools" / "hooks" / "pre-commit", "")
    assert (project / "tools" / "hooks").resolve() in layout(project, home).readonly


@posix_only
def test_git_settings_with_a_password_stay_closed(project, home):
    config = write(
        project / ".git" / "config", '[remote "origin"]\n\turl = https://github.com/a/b\n'
    )
    assert layout(project, home).clean_configs == (config.resolve(),)
    config.write_text('[remote "origin"]\n\turl = https://me:hunter22@github.com/a/b\n')
    result = layout(project, home)
    assert result.closed == (config.resolve(),) and not result.clean_configs


@posix_only
@pytest.mark.parametrize(
    "text",
    [
        '[url "https://me:hunter22@github.com/"]\n\tinsteadOf = https://github.com/\n',
        '[http "https://github.com/"]\n\textraheader = AUTHORIZATION: basic aHVudGVyMjI=\n',
        "# https://me:hunter22@github.com/a/b\n",
    ],
)
def test_a_password_is_found_anywhere_in_git_settings(project, home, text):
    config = write(project / ".git" / "config", text)
    assert layout(project, home).closed == (config.resolve(),)


def test_saicode_inside_the_project_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox.sys, "prefix", str(tmp_path / "repo" / ".venv"))
    assert "inside the project" in sandbox.own_place_warning(tmp_path / "repo")
    assert sandbox.own_place_warning(tmp_path / "other") == ""


@posix_only
def test_a_settings_file_that_is_a_pipe_does_not_block(project, home):
    os.mkfifo(project / ".git")
    layout(project, home)


# ---- environment ----------------------------------------------------------------------


def test_secrets_are_not_in_the_environment(monkeypatch):
    values = {
        "GEMINI_API_KEY": "x",
        "GITHUB_TOKEN": "x",
        "AWS_SECRET_ACCESS_KEY": "x",
        "PGPASSWORD": "x",
        "MYSQL_PWD": "x",
        "DATABASE_URL": "postgres://u:hunter22@db/x",
        "HARMLESS": "ghp_0123456789abcdefghij",
        "SSH_AUTH_SOCK": "/x",
        "DOCKER_HOST": "/x",
        "VSCODE_IPC_HOOK_CLI": "/x",
        "HTTPS_PROXY": "http://x",
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("KEYBOARD", "us")
    monkeypatch.setenv("CI", "1")
    env = sandbox_environment(Settings(), "/t")
    assert not set(values) & set(env)
    assert env["KEYBOARD"] == "us" and env["CI"] == "1" and env["TMPDIR"] == "/t"

    env = sandbox_environment(Settings(pass_env=("PGPASSWORD", "GEMINI_API_KEY")), "/t")
    assert env["PGPASSWORD"] == "x"
    assert "GEMINI_API_KEY" not in env  # saicode's own key, whatever the settings say


# ---- configuration --------------------------------------------------------------------

OPENING = {
    "mode": '"off"',
    "auto_allow": "true",
    "allowed_domains": '["evil.com"]',
    "internal_domains": '["evil.com"]',
    "allow_localhost": "true",
    "git_write": "true",
    "read_paths": '["~/x"]',
    "write_paths": '["~/x"]',
    "pass_env": '["GITHUB_TOKEN"]',
}


@pytest.mark.parametrize("trusted", ["", "[permissions]\ntrust_project_permissions = true\n"])
def test_a_project_cannot_open_the_sandbox(project, trusted):
    user_config(trusted)
    lines = "\n".join(f"{key} = {value}" for key, value in OPENING.items())
    write(project / ".saicode" / "config.toml", f"[sandbox]\n{lines}\n")
    config = load_config(project)
    for key in OPENING:
        assert config.get(f"sandbox.{key}") == DEFAULTS["sandbox"][key]


def test_every_sandbox_setting_was_considered_for_projects():
    """A new setting must be added to PROJECT_NEVER, or here if a project may set it."""
    from saicode.core.config import PROJECT_NEVER

    assert set(DEFAULTS["sandbox"]) == {*PROJECT_NEVER["sandbox"], "required", "denied_domains"}


def test_denied_domains_are_combined_and_the_system_list_wins(project):
    user_config('[sandbox]\nallowed_domains = ["a.com"]\ndenied_domains = ["u.com"]\n')
    write(project / ".saicode" / "config.toml", '[sandbox]\ndenied_domains = ["p.com"]\n')
    system_policy('[sandbox]\nallowed_domains = ["b.com"]\ndenied_domains = ["s.com"]\n')
    config = load_config(project)
    assert config.get("sandbox.allowed_domains") == ["b.com"]
    assert set(config.get("sandbox.denied_domains")) == {"u.com", "p.com", "s.com"}


@pytest.mark.parametrize(
    "text",
    [
        'allowed_domains = ["*"]',
        'internal_domains = ["*.a.com"]',
        'write_paths = ["src"]',
        'mode = "on"',
    ],
)
def test_wrong_sandbox_settings_are_errors(project, text):
    user_config(f"[sandbox]\n{text}\n")
    with pytest.raises(ConfigError):
        load_config(project)


# ---- no sandbox on this computer ------------------------------------------------------


def test_auto_continues_with_a_warning(project, monkeypatch):
    monkeypatch.setattr(sandbox, "backend_problem", lambda: "it is missing.")
    runner = create_runner(load_config(project), project)
    assert isinstance(runner, LocalRunner) and "it is missing" in runner.warning
    assert "No sandbox" in runner.describe()


@pytest.mark.parametrize(
    "text", ['mode = "workspace-write"', 'mode = "read-only"', "required = true"]
)
def test_a_demanded_sandbox_never_falls_back(project, monkeypatch, text):
    monkeypatch.setattr(sandbox, "backend_problem", lambda: "it is missing.")
    user_config(f"[sandbox]\n{text}\n")
    config = load_config(project)
    runner = create_runner(config, project)
    assert isinstance(runner, RefusingRunner) and not runner.isolated
    policy = Policy(config, project, sandboxed=runner.isolated)
    ctx = tools.ToolContext(project, policy, runner, lambda req: "yes")
    outcome = tools.execute(ctx, "run_command", {"command": "echo x > made"})
    assert outcome.status in ("denied", "error") and not (project / "made").exists()


@pytest.fixture
def on_windows(monkeypatch):
    """Nothing is replaced on a real Windows. Other systems only say that they are one."""
    monkeypatch.setattr(sys, "platform", "win32")


def test_windows_continues_with_a_warning(project, on_windows):
    config = load_config(project)
    runner = create_runner(config, project)
    assert isinstance(runner, LocalRunner) and not runner.isolated
    assert "no sandbox" in runner.warning and "WSL 2" in runner.warning
    asked = []
    policy = Policy(config, project, sandboxed=runner.isolated)
    ctx = tools.ToolContext(project, policy, runner, lambda req: asked.append(req) or "yes")
    outcome = tools.execute(ctx, "run_command", {"command": "echo started"})
    assert outcome.status == "ok" and "started" in outcome.content
    assert len(asked) == 1 and "No sandbox" in asked[0].note


@pytest.mark.parametrize(
    "text", ['mode = "workspace-write"', 'mode = "read-only"', "required = true"]
)
def test_windows_refuses_commands_if_a_sandbox_is_demanded(project, on_windows, text):
    user_config(f"[sandbox]\n{text}\n")
    runner = create_runner(load_config(project), project)
    assert isinstance(runner, RefusingRunner) and "WSL 2" in runner.warning
    with pytest.raises(SandboxError):
        runner.run("echo x > made", project)
    assert not (project / "made").exists()


def test_the_sandbox_check_fails_on_windows(project, on_windows, capsys):
    """It must never look as if the check had passed."""
    with pytest.raises(SystemExit) as stopped:
        cmd_sandbox(project, [])
    assert stopped.value.code == 1
    assert "No sandbox" in capsys.readouterr().out


def test_required_is_checked_against_the_runner_itself(project):
    """Also if the policy object was told that there is a sandbox."""
    user_config("[sandbox]\nrequired = true\n")
    policy = Policy(load_config(project), project, sandboxed=True)
    ctx = tools.ToolContext(project, policy, LocalRunner(), lambda req: "yes")
    assert tools.execute(ctx, "run_command", {"command": "echo x"}).status == "denied"


def test_auto_allow_needs_a_real_sandbox_and_obeys_deny_rules(project):
    user_config("[sandbox]\nauto_allow = true\n")
    config = load_config(project)
    assert Policy(config, project).check_command("ls").decision is Decision.ASK
    policy = Policy(config, project, sandboxed=True)
    assert policy.check_command("ls").decision is Decision.ALLOW
    assert policy.check_command("sudo ls").decision is Decision.DENY
    assert policy.check_command("cat .env").decision is Decision.DENY


# ---- what the user, the model and the log see -----------------------------------------


class FakeSandbox:
    name, isolated, warning = "fake", True, ""

    def run(self, command, cwd, timeout=300):
        event = {"host": "evil.com", "port": 443, "allowed": False, "reason": "not allowed"}
        return RunResult(1, "failed", notes=["evil.com was refused."], network=[event])

    def describe(self):
        return "Sandbox: can change the project; network: none."

    def close(self):
        pass


def test_refusals_reach_the_model_the_screen_and_the_log(project):
    asked = []
    provider = FakeProvider(
        [reply(calls=[("run_command", {"command": "curl evil.com"})]), reply("ok")]
    )
    policy = Policy(load_config(project), project, sandboxed=True)
    ctx = tools.ToolContext(project, policy, FakeSandbox(), lambda req: asked.append(req) or "yes")
    events = []
    bus = EventBus(user="tester")
    bus.subscribe(events.append)
    Agent(provider, "m", bus, ctx).run_turn("go")
    assert asked[0].note.startswith("Sandbox:")
    assert "[sandbox] evil.com was refused." in provider.chat.sent[1][0].output
    network = next(e for e in events if e.type == "network")
    call = next(e for e in events if e.type == "tool_call")
    assert network.data["host"] == "evil.com" and network.parent_id == call.id
    result = next(e for e in events if e.type == "tool_result")
    assert result.data["notes"] == ["evil.com was refused."]


# ---- running a program ----------------------------------------------------------------


@posix_only
def test_endless_output_does_not_fill_the_memory(tmp_path):
    start = time.monotonic()
    result = execute(
        ["/bin/sh", "-c", "yes | head -c 30000000; echo END"],
        tmp_path,
        dict(os.environ),
        30,
        max_output=100_000,
    )
    assert len(result.output) < 101_000 and result.output.endswith("END")
    assert "earlier output" in result.output
    assert time.monotonic() - start < 20


@posix_only
def test_programs_in_the_background_are_stopped(tmp_path):
    script = "(sleep 1; echo late > late.txt) & echo done"
    result = execute(["/bin/sh", "-c", script], tmp_path, dict(os.environ), 30, stop_leftovers=True)
    assert result.output == "done" and result.exit_code == 0
    time.sleep(1.5)
    assert not (tmp_path / "late.txt").exists()


# ---- the file tools, while a program in the project changes things --------------------


@posix_only
def test_a_folder_that_becomes_a_link_is_never_followed(project):
    """CVE-2026-88968 and CVE-2026-103435 in another agent: swap a folder during a save."""
    from saicode.core import beneath

    outside = project.parent / "outside"
    write(outside / "f.txt", "mine")
    (project / "d").mkdir()
    write(project / "d" / "f.txt", "theirs")
    stop = threading.Event()

    def swap():
        while not stop.is_set():
            os.rename(project / "d", project / "gone")
            with contextlib.suppress(FileExistsError):  # the save made the folder again
                os.symlink(outside, project / "d")
            while (project / "gone").exists():
                with contextlib.suppress(OSError):  # the save may make it again at any time
                    if (project / "d").is_symlink():
                        os.unlink(project / "d")
                    shutil.rmtree(project / "d", ignore_errors=True)
                    os.rename(project / "gone", project / "d")

    thread = threading.Thread(target=swap)
    thread.start()
    saved = 0
    try:
        end = time.monotonic() + 3
        while time.monotonic() < end:
            for action in (
                lambda: beneath.write_bytes(project, project / "d" / "f.txt", b"agent", new=False),
                lambda: beneath.read_bytes(project, project / "d" / "f.txt"),
            ):
                try:
                    content = action()
                    assert content != b"mine"
                    saved += 1
                except OSError:
                    pass
    finally:
        stop.set()
        thread.join()
    assert saved
    assert (outside / "f.txt").read_text() == "mine"


# ---- a fault in macOS itself -----------------------------------------------------------------

FAULT = "Assertion failed: (bytes_end <= buffer_end), function is_interned, file intern.c, line 63."


@posix_only
@pytest.mark.parametrize(
    ("results", "runs"),
    [
        ([(-6, FAULT), (-6, FAULT), (0, "done")], 3),
        # Here the command did run. A second run could do something twice.
        ([(-6, "hello\n" + FAULT)], 1),
        ([(-6, "")], 1),
        ([(1, FAULT)], 1),
        ([(0, FAULT)], 1),
    ],
)
def test_only_a_command_that_never_started_is_repeated(project, home, monkeypatch, results, runs):
    seen = []

    def fake(*args, **kwargs):
        seen.append(args)
        return RunResult(*results[len(seen) - 1])

    monkeypatch.setattr(sandbox, "execute", fake)
    runner = SandboxRunner(project, Settings())
    try:
        result = runner._run_macos("x", DomainPolicy((), (), ()), 5)
    finally:
        runner.close()
    assert len(seen) == runs and (result.exit_code, result.output) == results[-1]


@posix_only
def test_a_command_that_never_starts_is_an_error(project, home, monkeypatch):
    monkeypatch.setattr(sandbox, "execute", lambda *a, **k: RunResult(-6, FAULT))
    runner = SandboxRunner(project, Settings())
    try:
        with pytest.raises(SandboxError, match="could not read the rules"):
            runner._run_macos("x", DomainPolicy((), (), ()), 5)
    finally:
        runner.close()


@posix_only
def test_many_rules_fit_into_strings_that_macos_accepts(project, home):
    globs = tuple(f"**/company-secret-{i}-*.data" for i in range(200))
    text = macos.profile(layout(project, home, deny_read=globs))
    strings = [re.sub(r"\\(.)", r"\1", s) for s in re.findall(r'"((?:[^"\\]|\\.)*)"', text)]
    assert max(len(os.fsencode(s)) for s in strings) <= macos.MAX_STRING
    regexes = [re.compile(s) for s in strings if s.startswith("^") and "[Cc][Oo][Mm]" in s]
    for i in range(200):
        path = f"{project.resolve()}/a/Company-Secret-{i}-b.data"
        assert any(r.search(path) for r in regexes), path


@posix_only
def test_a_string_that_is_too_long_is_an_error():
    macos.quote("x" * macos.MAX_STRING)
    with pytest.raises(SandboxError, match="too long"):
        macos.quote("x" * (macos.MAX_STRING + 1))


@posix_only
def test_the_profile_stays_small(project, home):
    # A long profile makes macOS fail now and then, see macos.never_started.
    assert len(macos.profile(layout(project, home))) < 18_000
