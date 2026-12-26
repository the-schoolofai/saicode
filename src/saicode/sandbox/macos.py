"""macOS: the kernel's own sandbox, started with /usr/bin/sandbox-exec.

The profile starts with "deny default". When several rules match, the last one wins, so the
order in profile() matters: first what is open, then what stays closed inside it.

The rules apply to the real file, after links are followed, and to every program the
command starts. They cannot be removed again.
"""

from __future__ import annotations

import contextlib
import ctypes
import os
import re
import signal
import subprocess
from collections.abc import Iterable
from pathlib import Path

from saicode.sandbox import patterns
from saicode.sandbox.layout import Layout, SandboxError

SANDBOX_EXEC = "/usr/bin/sandbox-exec"  # never searched for on PATH
MAX_STRING = 1023  # bytes. macOS refuses a profile with a longer string

# Programs, libraries and settings that are the same for every user. Not "/System" or
# "/Library" as a whole: they lead to other disks, keychains and data of other programs.
SYSTEM_READ = (
    "/usr",
    "/bin",
    "/sbin",
    "/opt",
    "/nix",
    "/System/Library",
    "/System/Cryptexes",
    "/System/Volumes/Preboot/Cryptexes",
    "/Library/Apple",
    "/Library/Developer",
    "/Library/Fonts",
    "/Library/Frameworks",
    "/Library/Java",
    "/Library/Ruby",
    "/private/etc",
    "/private/var/select",
    "/private/var/db/dyld",
    "/private/var/db/timezone",
    "/private/var/db/xcode_select_link",
)
# Homebrew keeps databases here.
SYSTEM_CLOSED = ("/usr/local/var", "/opt/homebrew/var")
_LINKS = ("/etc", "/tmp", "/var", "/private", "/private/var", "/private/tmp")

_DEVICES = ("/dev/null", "/dev/zero", "/dev/random", "/dev/urandom", "/dev/autofs_nowait")

# Not in the list on purpose: SecurityServer and securityd (the keychain, where the API key
# is), trustd (fetches web addresses for the caller), launchservicesd and Apple events
# (start programs outside the sandbox), pasteboard, WindowServer.
_SERVICES = (
    "com.apple.system.opendirectoryd.libinfo",
    "com.apple.system.opendirectoryd.membership",
    "com.apple.system.logger",
    "com.apple.system.notification_center",
    "com.apple.logd",
)

# A gap that no rule closes: kern.procargs2, asked for by number, shows the environment of the
# user's other programs even with "(deny sysctl*)". See hide_environment.
_SYSCTL_PREFIXES = ("hw.", "machdep.cpu.", "kern.proc.pgrp.", "kern.proc.pid.", "vm.loadavg")
_SYSCTL_NAMES = (
    *("kern.argmax", "kern.hostname", "kern.maxfiles", "kern.maxfilesperproc", "kern.maxproc"),
    *("kern.ngroups", "kern.osproductversion", "kern.osrelease", "kern.ostype"),
    *("kern.osvariant_status", "kern.osversion", "kern.secure_kernel", "kern.usrstack64"),
    *(
        "kern.version",
        "kern.sysv.semmns",
        "kern.bootargs",
        "kern.boottime",
        "kern.iossupportversion",
    ),
    *("kern.tcsm_available", "kern.tcsm_enable", "machdep.ptrauth_enabled"),
    *("security.mac.lockdown_mode_state", "sysctl.proc_cputype", "sysctl.proc_translated"),
)


_APPLE_FAULT = re.compile(r"Assertion failed: \(.*\), function is_interned, file intern\.c, .*")


def quote(text: str) -> str:
    """A string for the profile. The path of a project must not be able to add rules."""
    if any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise SandboxError("A path for the sandbox has a control character in it.")
    if len(os.fsencode(text)) > MAX_STRING:
        raise SandboxError(f"A path or a rule is too long for the macOS sandbox: {text[:80]}...")
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _rule(action: str, operations: str, filters: Iterable[str]) -> str:
    lines = list(dict.fromkeys(filters))
    return f"({action} {operations}\n  " + "\n  ".join(lines) + ")" if lines else ""


def _subpath(path: object) -> str:
    return f"(subpath {quote(str(path))})"


def _literal(path: object) -> str:
    return f"(literal {quote(str(path))})"


def _regex(regex: str, unless: Iterable[str] = ()) -> str:
    text = f"(regex {quote(regex)})"
    others = [f"(require-not (regex {quote(other)}))" for other in unless]
    return f"(require-all {text} {' '.join(others)})" if others else text


def _short_enough(root: Path, globs: list[str]) -> list[str]:
    """As few regexes as possible for the globs, each short enough for quote()."""
    regex = patterns.under(root, *globs)
    if len(globs) == 1 or len(os.fsencode(regex)) <= MAX_STRING:
        return [regex]
    middle = len(globs) // 2
    return _short_enough(root, globs[:middle]) + _short_enough(root, globs[middle:])


def _xcode() -> list[Path]:
    return sorted(Path("/Applications").glob("Xcode*.app"))


def _uv_cache(layout: Layout) -> str:
    return f"{patterns.exactly(layout.temp)}/cache/uv/sdists-v[0-9]+"


def profile(layout: Layout, proxy_port: int | None = None) -> str:
    """The complete rules for one command."""
    readable = [*layout.readable, *_xcode()]
    writable = [*layout.writable, layout.temp]
    opened = [*map(Path, SYSTEM_READ), *readable, *writable]
    parents = {parent for path in opened for parent in path.parents}
    names = "\n  ".join(f"(sysctl-name {quote(n)})" for n in _SYSCTL_NAMES)
    prefixes = "\n  ".join(f"(sysctl-name-prefix {quote(n)})" for n in _SYSCTL_PREFIXES)

    rules = [
        "(version 1)",
        "(deny default)",
        "(allow process-exec process-fork)",
        "(allow signal process-info* (target same-sandbox))",
        f"(allow sysctl-read\n  {names}\n  {prefixes})",
        '(allow sysctl-write (sysctl-name "kern.tcsm_enable"))',
        _rule("allow", "mach-lookup", [f"(global-name {quote(n)})" for n in _SERVICES]),
        "(allow ipc-posix-sem)",
        '(allow ipc-posix-shm* (ipc-posix-name-regex #"^/(psm_|__KMP_REGISTERED_LIB_)"))',
        # Devices and new terminals. Existing terminals of the user stay closed.
        _rule("allow", "file-read* file-write-data file-ioctl", map(_literal, _DEVICES)),
        '(allow file-read* (subpath "/dev/fd"))',
        "(allow pseudo-tty)",
        '(allow file-read* file-write* file-ioctl (literal "/dev/ptmx"))',
        '(allow file-read* file-write* file-ioctl (require-all (regex #"^/dev/ttys[0-9]+$")'
        ' (extension "com.apple.sandbox.pty")))',
        # Reading.
        _rule("allow", "file-read*", ['(literal "/")', *map(_subpath, SYSTEM_READ)]),
        _rule("deny", "file-read*", map(_subpath, SYSTEM_CLOSED)),
        # Only that these folders exist, not what is in them.
        _rule("allow", "file-read-metadata", map(_literal, [*_LINKS, *sorted(parents)])),
        _rule("allow", "file-read*", map(_subpath, readable)),
        # Writing.
        _rule("allow", "file-read* file-write*", map(_subpath, writable)),
    ]

    # From here on only "deny", except where a comment says why.
    git_dir = layout.git_dir
    for root in writable:
        if root == layout.temp and layout.git_write:
            continue  # programs that clone into a temporary folder need .git there
        names_kept = patterns.AUTOSTART if root != layout.temp else (".git", ".saicode")
        others = [n for n in names_kept if n not in (".git", ".saicode")]
        strict = _regex(patterns.autostart(root, (".git", ".saicode")))
        rules.append(_rule("deny", "file-write*", [strict]))
        if others:
            # npm packages contain folders such as .vscode, which nobody opens.
            loose = _regex(patterns.autostart(root, others), [patterns.dependency_file(root)])
            rules.append(_rule("deny", "file-write*", [loose]))
    if git_dir is not None:
        # Allowed again on purpose (sandbox.git_write): only what git needs for a commit.
        inside = f"^{patterns.exactly(git_dir)}/({patterns.GIT_WRITABLE})$"
        rules.append(_rule("allow", "file-write*", [_regex(inside)]))
    if not layout.git_write:
        # Allowed again on purpose: uv puts an empty file named .git into its cache. Only at
        # this place, and "fixed" below keeps the folder there: moved into the project, it
        # would be a repository.
        rules.append(_rule("allow", "file-write*", [_regex(f"^{_uv_cache(layout)}/\\.git$")]))
    kept = [p for p in layout.readonly if p != git_dir]
    rules.append(_rule("deny", "file-write*", map(_subpath, kept)))

    # Protected files. The temporary folder is left out: only the command writes there.
    hidden = [_literal(path) for path in layout.closed]
    fixed = []
    globs = [(rule.glob, rule.is_default) for rule in layout.rules]
    for root in layout.scanned:
        for group, unless in patterns.grouped(root, globs):
            hidden += [_regex(regex, unless) for regex in _short_enough(root, group)]
        for rule in layout.rules:
            if layout.writable:
                fixed += [
                    _regex(r, [patterns.dependency_file(root)] if rule.is_default else [])
                    for r in patterns.parents_under(root, rule.glob)
                ]
    # Their names and sizes stay visible, or "ls -l" and "git status" would fail.
    rules.append(_rule("deny", "file-read-data file-read-xattr file-write*", hidden))
    # A folder that is moved away and back would escape the rules for what is in it.
    fixed += [_literal(path) for path in writable]
    if not layout.git_write:
        cache = layout.temp / "cache"
        fixed += [_literal(cache), _literal(cache / "uv"), _regex(f"^{_uv_cache(layout)}$")]
    fixed += [_literal(p) for path in (*writable, *kept) for p in path.parents]
    rules.append(_rule("deny", "file-write-unlink", fixed))
    # Allowed again on purpose: git does not start without its settings, and these files
    # were checked for passwords. The operations are the ones of the "deny" above: a rule for
    # one operation is stronger than a later rule for a group such as file-read*.
    clean = map(_literal, layout.clean_configs)
    rules.append(_rule("allow", "file-read-data file-read-xattr", clean))

    # Network. Without these lines nothing is open, not even name lookups.
    local = _subpath(layout.temp)
    rules.append(
        f"(allow network-bind network-inbound (local unix-socket {local}))\n"
        f"(allow network-outbound (remote unix-socket {local}))"
    )
    if layout.allow_localhost:
        rules.append(
            '(allow network-bind network-inbound (local ip "localhost:*"))\n'
            '(allow network-outbound (remote ip "localhost:*"))'
        )
    if proxy_port is not None:
        rules.append(f'(allow network-outbound (remote ip "localhost:{int(proxy_port)}"))')
    return "\n".join(rule for rule in rules if rule) + "\n"


def command_line(rules: str, command: str) -> list[str]:
    return [SANDBOX_EXEC, "-p", rules, "/bin/sh", "-c", command]


# ARG_MAX, for the arguments and the environment together, and a little that macOS adds.
_MAX_ARGUMENTS = (1 << 20) + (1 << 16)


def hide_environment() -> None:
    """Remove this program's environment, API keys included, from where others can read it.

    macOS shows the memory in which a program received its environment to every program of
    the same user, sandboxed or not. So the variables move to memory of our own, and the
    old place is overwritten. They keep their values for us and the programs we start.
    """
    libc = ctypes.CDLL(None)
    top = ctypes.c_uint64()
    size = ctypes.c_size_t(ctypes.sizeof(top))
    if libc.sysctlbyname(b"kern.usrstack64", ctypes.byref(top), ctypes.byref(size), None, 0):
        return
    get = libc._NSGetEnviron
    get.restype = ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))

    def places() -> list[int]:
        array = get().contents
        found: list[int] = []
        while address := array[len(found)]:
            found.append(address)
        return found

    before = places()
    for name, value in list(os.environb.items()):
        with contextlib.suppress(OSError, ValueError):  # a name that cannot be set again
            os.unsetenv(name)  # without this, the new value could go to the old place
            os.putenv(name, value)
    for address in set(before) - set(places()):
        # Only the place where macOS put them, at the end of the stack. A variable that was
        # set later was in normal memory, which now belongs to something else.
        if top.value - _MAX_ARGUMENTS <= address < top.value:
            ctypes.memset(address, 0, len(ctypes.string_at(address)))


def never_started(exit_code: int, output: str) -> bool:
    """macOS itself failed while it read the rules, before it started the command.

    A fault in Apple's libsandbox: for a few profiles, depending on the length of their
    strings, some runs end like this. Short profiles avoid it; this is for the rest.
    """
    return exit_code == -signal.SIGABRT and _APPLE_FAULT.fullmatch(output) is not None


def problem() -> str | None:
    """Why the sandbox does not work on this computer, or None."""
    test = [SANDBOX_EXEC, "-p", "(version 1)(allow default)", "/usr/bin/true"]
    try:
        result = subprocess.run(test, capture_output=True, timeout=20)
    except (OSError, subprocess.SubprocessError) as e:
        return f"{SANDBOX_EXEC} could not be started ({e})."
    if result.returncode == 0:
        return None
    text = result.stderr.decode("utf-8", errors="replace").strip()
    return (
        f"{SANDBOX_EXEC} does not work here ({text or result.returncode}). A program that is "
        "already in a sandbox cannot start another one."
    )
