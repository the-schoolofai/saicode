"""Read the server name from the first message of a TLS connection.

A network with many customers serves all of them from one address. Without this check, a
command could connect to an allowed name and then ask that address for another site.
"""

from __future__ import annotations

HANDSHAKE = 0x16
MAX_HELLO = 32 * 1024


class NotTLS(Exception):
    """The data is not the start of a TLS connection, or it is not well formed."""


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.at = 0

    def take(self, count: int) -> bytes:
        piece = self.data[self.at : self.at + count]
        if len(piece) != count:
            raise NotTLS("cut off")
        self.at += count
        return piece

    def number(self, size: int) -> int:
        return int.from_bytes(self.take(size), "big")

    def block(self, size: int) -> _Reader:
        """Data with its length in front."""
        return _Reader(self.take(self.number(size)))

    @property
    def more(self) -> bool:
        return self.at < len(self.data)


def hello_message(data: bytes) -> bytes | None:
    """The complete ClientHello from one or more TLS records; None if more data is needed."""
    message = b""
    at = 0
    while True:
        if len(data) - at < 5:
            if data[at : at + 1] not in (b"", b"\x16"):
                raise NotTLS("not a TLS handshake")
            return None
        if data[at] != HANDSHAKE or data[at + 1] != 3:
            raise NotTLS("not a TLS handshake")
        size = int.from_bytes(data[at + 3 : at + 5], "big")
        if not 0 < size <= 16384 + 256:
            raise NotTLS("bad record size")
        message += data[at + 5 : at + 5 + size]
        if message and message[0] != 1:
            raise NotTLS("not a ClientHello")
        if len(message) >= 4:
            total = 4 + int.from_bytes(message[1:4], "big")
            if total > MAX_HELLO:
                raise NotTLS("too long")
            if len(message) >= total:
                return message[:total]
        if len(data) - at - 5 < size:
            return None
        at += 5 + size


def server_name(message: bytes) -> str | None:
    """The host in the server_name extension, or None if there is none."""
    hello = _Reader(message)
    hello.take(4 + 2 + 32)  # type and length, version, random
    hello.block(1)  # session id
    hello.block(2)  # ciphers
    hello.block(1)  # compression
    if not hello.more:
        return None
    extensions = hello.block(2)
    found: str | None = None
    while extensions.more:
        kind = extensions.number(2)
        body = extensions.block(2)
        if kind != 0:
            continue
        names = body.block(2)
        while names.more:
            is_host = names.number(1) == 0
            name = names.block(2).data
            if found is not None or not is_host:
                raise NotTLS("more than one server name")
            try:
                found = name.decode("ascii")
            except UnicodeDecodeError as e:
                raise NotTLS("bad server name") from e
    return found
