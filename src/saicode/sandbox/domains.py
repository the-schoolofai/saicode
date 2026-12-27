"""Which hosts a sandboxed command may talk to.

An empty list means no host at all. (In another sandbox it once meant every host:
CVE-2025-66479.)
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass

DEFAULT_PORTS = (443, 80)

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
# The last label starts with a letter, so no spelling of an IP address is a host name:
# not 127.0.0.1, not 2130706433 and not 0x7f.1.
_HOST = re.compile(rf"(?:{_LABEL}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?")
_RULE = re.compile(r"(\*\.)?([^:*]+)(?::([0-9]{1,5}))?")


def clean_host(text: str) -> str | None:
    """The host name in its one normal form, or None if it is not a plain host name."""
    host = text.lower() if text.isascii() else ""
    host = host.removesuffix(".")
    return host if len(host) <= 253 and _HOST.fullmatch(host) else None


@dataclass(frozen=True)
class DomainRule:
    host: str
    wildcard: bool  # "*.example.com": every name below it, but not example.com itself
    port: int | None

    def matches(self, host: str, port: int, any_port: bool = False) -> bool:
        ports = DEFAULT_PORTS if self.port is None else (self.port,)
        port_ok = port in ports or (any_port and self.port is None)
        name_ok = host.endswith("." + self.host) if self.wildcard else host == self.host
        return port_ok and name_ok


def parse_rule(text: str) -> DomainRule:
    """Read "example.com", "*.example.com" or "example.com:8443"."""
    match = _RULE.fullmatch(text)
    host = clean_host(match.group(2)) if match else None
    port = int(match.group(3)) if match and match.group(3) else None
    if match is None or host is None or (port is not None and not 0 < port < 65536):
        raise ValueError(
            f'"{text}" is not a domain such as "example.com", "*.example.com" or "example.com:8443"'
        )
    if match.group(1) and "." not in host:
        raise ValueError(f'"{text}" is too wide')
    return DomainRule(host, bool(match.group(1)), port)


@dataclass(frozen=True)
class DomainPolicy:
    allowed: tuple[DomainRule, ...] = ()
    denied: tuple[DomainRule, ...] = ()
    internal: tuple[DomainRule, ...] = ()  # may have a private address

    @classmethod
    def parse(
        cls, allowed: Iterable[str], denied: Iterable[str] = (), internal: Iterable[str] = ()
    ) -> DomainPolicy:
        rules = tuple(parse_rule(t) for t in internal)
        if any(rule.wildcard for rule in rules):
            raise ValueError("internal domains must be complete names, without *")
        return cls(tuple(map(parse_rule, allowed)), tuple(map(parse_rule, denied)), rules)

    @property
    def is_open(self) -> bool:
        return bool(self.allowed or self.internal)

    def refusal(self, host: str, port: int) -> str | None:
        """Why this host is refused, or None. host comes from clean_host()."""
        if any(rule.matches(host, port, any_port=True) for rule in self.denied):
            return "blocked by sandbox.denied_domains"
        if not any(rule.matches(host, port) for rule in (*self.allowed, *self.internal)):
            return "not in sandbox.allowed_domains"
        return None

    def address_refusal(self, host: str, port: int, address: str) -> str | None:
        """Why the address behind an allowed name is refused, or None."""
        ip = ipaddress.ip_address(address.partition("%")[0])
        if isinstance(ip, ipaddress.IPv6Address):
            inner = ip.ipv4_mapped or ip.sixtofour
            if ip in _NAT64:
                inner = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            if inner is not None:
                return self.address_refusal(host, port, str(inner))
        # Never, for any name: this computer, and the data service of cloud machines.
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            return f"the name leads to {ip}, an address of this computer or its link"
        if str(ip) in _CLOUD_DATA:
            return f"the name leads to {ip}, a cloud metadata service"
        if ip.is_global:
            return None
        if any(rule.matches(host, port) for rule in self.internal):
            return None
        return f"the name leads to the private address {ip}; see sandbox.internal_domains"


_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_CLOUD_DATA = {"169.254.169.254", "100.100.100.200", "fd00:ec2::254", "168.63.129.16"}
