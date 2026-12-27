"""Linux: a filter for system calls, written for this sandbox.

Namespaces decide which files and networks a command sees. The filter makes the kernel
itself a smaller target: it refuses calls that a build or a test does not need and that
sandboxes were broken with, above all a new user namespace, which gives a program all
rights inside it.

The result is a classic BPF program, given to bwrap as bytes.
"""

from __future__ import annotations

import errno
import struct
from dataclasses import dataclass

_LOAD, _JUMP_EQ, _JUMP_GE, _JUMP_SET, _RETURN = 0x20, 0x15, 0x35, 0x45, 0x06
_ALLOW = 0x7FFF0000
_KILL = 0x80000000
_NUMBER, _ARCH, _ARGS = 0, 4, 16  # offsets in struct seccomp_data

_AF_UNIX, _AF_INET, _AF_INET6, _AF_NETLINK = 1, 2, 10, 16
# CLONE_NEWNS, NEWCGROUP, NEWUTS, NEWIPC, NEWUSER, NEWPID, NEWNET
_NEW_NAMESPACES = 0x7E020000
_NEW_TIME_NAMESPACE = 0x80
_TERMINAL_INPUT = (0x5412, 0x541C)  # TIOCSTI, TIOCLINUX: type into the user's terminal

# name: (x86_64, aarch64)
_REFUSED = {
    # other processes
    "ptrace": (101, 117),
    "process_vm_readv": (310, 270),
    "process_vm_writev": (311, 271),
    "pidfd_getfd": (438, 438),
    # large and often attacked parts of the kernel
    "bpf": (321, 280),
    "perf_event_open": (298, 241),
    "userfaultfd": (323, 282),
    "io_uring_setup": (425, 425),
    "io_uring_enter": (426, 426),
    "io_uring_register": (427, 427),
    "add_key": (248, 217),
    "request_key": (249, 218),
    "keyctl": (250, 219),
    # the view of the file system
    "mount": (165, 40),
    "umount2": (166, 39),
    "pivot_root": (155, 41),
    "chroot": (161, 51),
    "setns": (308, 268),
    "open_by_handle_at": (304, 265),
    "open_tree": (428, 428),
    "move_mount": (429, 429),
    "fsopen": (430, 430),
    "fsconfig": (431, 431),
    "fsmount": (432, 432),
    "fspick": (433, 433),
    "mount_setattr": (442, 442),
    # the computer
    "init_module": (175, 105),
    "finit_module": (313, 273),
    "delete_module": (176, 106),
    "kexec_load": (246, 104),
    "kexec_file_load": (320, 294),
    "acct": (163, 89),
    "swapon": (167, 224),
    "swapoff": (168, 225),
    "reboot": (169, 142),
    "quotactl": (179, 60),
    "syslog": (103, 116),
}


@dataclass(frozen=True)
class _Machine:
    audit_arch: int
    column: int
    clone: int
    clone3: int
    unshare: int
    socket: int
    socketpair: int
    ioctl: int


MACHINES = {
    "x86_64": _Machine(0xC000003E, 0, 56, 435, 272, 41, 53, 16),
    "aarch64": _Machine(0xC00000B7, 1, 220, 435, 97, 198, 199, 29),
}


def _step(code: int, value: int, if_true: int = 0, if_false: int = 0) -> bytes:
    return struct.pack("=HBBI", code, if_true, if_false, value)


def _refuse(number: int) -> bytes:
    return _step(_RETURN, 0x00050000 | number)


def _argument(index: int) -> bytes:
    """Load the lower half of an argument; both machines store it first."""
    return _step(_LOAD, _ARGS + 8 * index)


def _for_call(number: int, body: bytes) -> bytes:
    """Run body only for this system call. body must end with a return."""
    return _step(_JUMP_EQ, number, 0, len(body) // 8) + body


def program(machine: str) -> bytes:
    """The filter for this kind of computer. KeyError if it is not supported."""
    m = MACHINES[machine]
    denied = _refuse(errno.EPERM)
    no_family = _refuse(97)  # EAFNOSUPPORT
    allow = _step(_RETURN, _ALLOW)

    # Another architecture has other numbers: a 32-bit program could avoid every rule.
    steps = _step(_LOAD, _ARCH)
    steps += _step(_JUMP_EQ, m.audit_arch, 1, 0) + _step(_RETURN, _KILL)
    steps += _step(_LOAD, _NUMBER)
    if machine == "x86_64":
        # The x32 numbers: with a flag, and without it on old kernels.
        steps += _step(_JUMP_GE, 0x40000000, 0, 1) + denied
        steps += _step(_JUMP_GE, 548, 2, 0) + _step(_JUMP_GE, 512, 0, 1) + denied
    for numbers in _REFUSED.values():
        steps += _for_call(numbers[m.column], denied)
    # clone3 hides its flags in memory. "Not implemented" makes programs use clone.
    steps += _for_call(m.clone3, _refuse(38))
    for number, flags in (
        (m.clone, _NEW_NAMESPACES),
        (m.unshare, _NEW_NAMESPACES | _NEW_TIME_NAMESPACE),
    ):
        steps += _for_call(number, _argument(0) + _step(_JUMP_SET, flags, 0, 1) + denied + allow)
    # Unix and internet sockets stay inside the sandbox. Netlink only to list interfaces.
    steps += _for_call(
        m.socket,
        _argument(0)
        + _step(_JUMP_EQ, _AF_UNIX, 6, 0)
        + _step(_JUMP_EQ, _AF_INET, 5, 0)
        + _step(_JUMP_EQ, _AF_INET6, 4, 0)
        + _step(_JUMP_EQ, _AF_NETLINK, 0, 2)
        + _argument(2)
        + _step(_JUMP_EQ, 0, 1, 0)
        + no_family
        + allow,
    )
    steps += _for_call(
        m.socketpair, _argument(0) + _step(_JUMP_EQ, _AF_UNIX, 1, 0) + no_family + allow
    )
    terminal = _argument(1)
    for request in _TERMINAL_INPUT:
        terminal += _step(_JUMP_EQ, request, 0, 1) + denied
    steps += _for_call(m.ioctl, terminal + allow)
    return steps + allow
