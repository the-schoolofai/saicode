"""The only way out of the sandbox: a small HTTP proxy that knows the allowed domains.

It runs in saicode, outside the sandbox. The operating system blocks every other
connection, so a program that ignores the proxy settings reaches nothing.

For each connection the proxy
    1. asks for the password of this command (other programs on this computer have none)
    2. checks the host name against the rules
    3. looks up the address itself, checks it, and connects to exactly that address
    4. for HTTPS, checks that the encrypted connection is for the same host name

Kept small on purpose. There is no SOCKS, plain HTTP can only download, and a tunnel must
carry TLS. The content of an HTTPS connection cannot be seen: data can be sent to every
domain that is allowed.
"""

from __future__ import annotations

import base64
import contextlib
import hmac
import re
import secrets
import select
import socket
import threading
import time
from collections.abc import Callable
from urllib.parse import urlsplit

from saicode.sandbox import tls
from saicode.sandbox.domains import DomainPolicy, clean_host

MAX_HEADER = 16 * 1024
MAX_CONNECTIONS = 128
HEADER_SECONDS = 15.0
CONNECT_SECONDS = 15.0
MAX_EVENTS = 200

_REQUEST = re.compile(rb"([A-Z]{1,16}) ([\x21-\x7e]{1,8192}) HTTP/1\.[01]")
_HEADER = re.compile(rb"([A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}):[ \t]*([\x20-\x7e\t\x80-\xff]*)")
_TARGET = re.compile(r"([^:\[\]@/]{1,254}):([0-9]{1,5})")

Resolver = Callable[[str, int], list[str]]


class _Refused(Exception):
    def __init__(self, status: str, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


def resolve(host: str, port: int) -> list[str]:
    found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(item[4][0]) for item in found))


def _dial(address: str, port: int) -> socket.socket:
    return socket.create_connection((address, port), timeout=CONNECT_SECONDS)


class Proxy:
    """Serves the connections of one command. Use it in a "with" block."""

    def __init__(self, policy: DomainPolicy, port: int | None = None, resolver: Resolver = resolve):
        """Listen on this computer, or, with a port, wait for a socket from listen_on()."""
        self.policy = policy
        self.password = secrets.token_urlsafe(24)
        self.events: list[dict[str, object]] = []
        self._resolver = resolver
        self._open: set[socket.socket] = set()
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._closed = threading.Event()
        self._listener: socket.socket | None = None
        if port is None:
            self._listener = socket.create_server(("127.0.0.1", 0), backlog=64)
            port = int(self._listener.getsockname()[1])
        self.port = port

    def __enter__(self) -> Proxy:
        if self._listener is not None:
            self.listen_on(self._listener)
        return self

    def listen_on(self, listener: socket.socket) -> None:
        with self._lock:
            if self._closed.is_set():
                listener.close()
                return
            self._listener = listener
        threading.Thread(target=self._accept, args=(listener,), daemon=True).start()

    def __exit__(self, *_: object) -> None:
        with self._lock:
            self._closed.set()
            connections = [*self._open, *([self._listener] if self._listener else [])]
        for connection in connections:
            with contextlib.suppress(OSError):
                connection.shutdown(socket.SHUT_RDWR)
            connection.close()

    def environment(self) -> dict[str, str]:
        url = f"http://saicode:{self.password}@127.0.0.1:{self.port}"
        local = "localhost,127.0.0.1,::1"
        names = {"HTTP_PROXY": url, "HTTPS_PROXY": url, "ALL_PROXY": url, "NO_PROXY": local}
        return {**names, **{name.lower(): value for name, value in names.items()}}

    # ---- connections ---------------------------------------------------------------

    def _keep(self, connection: socket.socket) -> bool:
        with self._lock:
            if not self._closed.is_set():
                self._open.add(connection)
                return True
        connection.close()
        return False

    def _drop(self, connection: socket.socket) -> None:
        with self._lock:
            self._open.discard(connection)
        connection.close()

    def _accept(self, listener: socket.socket) -> None:
        # select: closing a socket does not wake up accept() on every system.
        while not self._closed.is_set():
            try:
                if not select.select([listener], [], [], 0.5)[0]:
                    continue
                client, _ = listener.accept()
            except (OSError, ValueError):
                if self._closed.is_set():
                    return
                time.sleep(0.05)
                continue
            if not self._slots.acquire(blocking=False):
                client.close()
                continue
            if not self._keep(client):
                self._slots.release()
                return
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()

    def _note(self, host: str, port: int, reason: str | None) -> None:
        event: dict[str, object] = {"host": host, "port": port, "allowed": reason is None}
        if reason:
            event["reason"] = reason
        with self._lock:
            if event not in self.events and len(self.events) < MAX_EVENTS:
                self.events.append(event)

    def _serve(self, client: socket.socket) -> None:
        try:
            client.setblocking(True)
            client.settimeout(HEADER_SECONDS)
            try:
                self._handle(client)
            except _Refused as refused:
                body = f"saicode sandbox: {refused.reason}\n".encode()
                extra = (
                    'Proxy-Authenticate: Basic realm="saicode"\r\n'
                    if refused.status.startswith("407")
                    else ""
                )
                head = (
                    f"HTTP/1.1 {refused.status}\r\nContent-Type: text/plain\r\n{extra}"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                )
                client.sendall(head.encode() + body)
        except (OSError, ValueError):
            pass  # the other side is gone, or was too slow
        finally:
            self._drop(client)
            self._slots.release()

    # ---- one request -----------------------------------------------------------------

    def _read_head(self, client: socket.socket) -> tuple[bytes, bytes]:
        data = b""
        end = time.monotonic() + HEADER_SECONDS
        while b"\r\n\r\n" not in data:
            if len(data) > MAX_HEADER or time.monotonic() > end:
                raise _Refused("431 Request Header Fields Too Large", "the request is too long")
            piece = client.recv(4096)
            if not piece:
                raise OSError("closed")
            data += piece
        head, _, rest = data.partition(b"\r\n\r\n")
        return head, rest

    def _handle(self, client: socket.socket) -> None:
        head, rest = self._read_head(client)
        first, *lines = head.split(b"\r\n")
        request = _REQUEST.fullmatch(first)
        headers = [_HEADER.fullmatch(line) for line in lines]
        if request is None or not all(headers):
            raise _Refused("400 Bad Request", "this is not a valid proxy request")
        pairs = [(m.group(1).decode().lower(), m.group(2).strip()) for m in headers if m]
        self._check_password(pairs)
        method, target = request.group(1).decode(), request.group(2).decode()
        if method == "CONNECT":
            self._tunnel(client, target, rest)
        else:
            self._download(client, method, target, pairs, rest)

    def _check_password(self, pairs: list[tuple[str, bytes]]) -> None:
        given = [value for name, value in pairs if name == "proxy-authorization"]
        wanted = b"Basic " + base64.b64encode(f"saicode:{self.password}".encode())
        if len(given) != 1 or not hmac.compare_digest(given[0], wanted):
            raise _Refused("407 Proxy Authentication Required", "the proxy password is missing")

    def _check_host(self, host_text: str, port: int) -> str:
        host = clean_host(host_text)
        if host is None:
            # Shown in a log and on the screen: keep it short and plain.
            shown = host_text.encode("ascii", "backslashreplace").decode()[:80]
            self._note(shown, port, "not a host name")
            raise _Refused("403 Forbidden", "only plain host names are allowed, no IP addresses")
        reason = self.policy.refusal(host, port)
        if reason:
            self._note(host, port, reason)
            raise _Refused("403 Forbidden", f"{host}:{port} is {reason}")
        return host

    def _connect(self, host: str, port: int) -> socket.socket:
        """Connect to an address that was checked. The name is not looked up again."""
        try:
            addresses = self._resolver(host, port)
        except (OSError, UnicodeError) as e:
            raise _Refused("502 Bad Gateway", f"the address of {host} was not found") from e
        # One bad address is enough to refuse: it is a sign of an attack.
        for address in addresses:
            reason = self.policy.address_refusal(host, port, address)
            if reason:
                self._note(host, port, reason)
                raise _Refused("403 Forbidden", f"{host}: {reason}")
        for address in addresses:
            with contextlib.suppress(OSError):
                server = _dial(address, port)
                if not self._keep(server):
                    raise _Refused("503 Service Unavailable", "the command has ended")
                self._note(host, port, None)
                return server
        raise _Refused("502 Bad Gateway", f"{host}:{port} does not answer")

    def _tunnel(self, client: socket.socket, target: str, data: bytes) -> None:
        match = _TARGET.fullmatch(target)
        if match is None or not 0 < int(match.group(2)) < 65536:
            self._note(target[:80], 0, "not a host name")
            raise _Refused("400 Bad Request", "the target must be a host name and a port")
        port = int(match.group(2))
        host = self._check_host(match.group(1), port)
        server = self._connect(host, port)
        try:
            client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            data = self._read_hello(client, host, port, data)
            server.settimeout(None)  # the connection ends with the command
            server.sendall(data)
            _relay(client, server)
        finally:
            self._drop(server)

    def _read_hello(self, client: socket.socket, host: str, port: int, data: bytes) -> bytes:
        """The start of the TLS connection, if it is for the host that was allowed."""
        end = time.monotonic() + HEADER_SECONDS
        try:
            while (message := tls.hello_message(data)) is None:
                if len(data) > tls.MAX_HELLO + 4096 or time.monotonic() > end:
                    raise tls.NotTLS("too long")
                piece = client.recv(16384)
                if not piece:
                    raise OSError("closed")
                data += piece
            name = tls.server_name(message)
        except tls.NotTLS as e:
            self._note(host, port, "the connection is not TLS")
            raise OSError("not TLS") from e
        if name is None or clean_host(name) != host:
            shown = "no name" if name is None else (clean_host(name) or "an invalid name")
            self._note(host, port, f"the TLS connection asks for {shown} instead")
            raise OSError("another server name")
        return data

    def _download(
        self,
        client: socket.socket,
        method: str,
        target: str,
        pairs: list[tuple[str, bytes]],
        rest: bytes,
    ) -> None:
        """Plain HTTP: one request without a body, written again from its checked parts."""
        try:
            url = urlsplit(target)
            port = url.port or 80
        except ValueError as e:
            raise _Refused("400 Bad Request", "the address is not valid") from e
        if url.scheme != "http" or not url.hostname or "@" in url.netloc:
            raise _Refused("400 Bad Request", "only http:// addresses are possible here")
        host = self._check_host(url.hostname, port)
        names = {name for name, _ in pairs}
        length = [value for name, value in pairs if name == "content-length"]
        if (
            method not in ("GET", "HEAD")
            or rest
            or "transfer-encoding" in names
            or any(value != b"0" for value in length)
        ):
            self._note(host, port, "plain HTTP can only download; use HTTPS")
            raise _Refused("403 Forbidden", "plain HTTP can only download; use HTTPS")
        path = (url.path or "/") + (f"?{url.query}" if url.query else "")
        skipped = {"host", "connection", "keep-alive", "te", "trailer", "upgrade", "content-length"}
        lines = [f"{method} {path} HTTP/1.1".encode()]
        lines.append(b"Host: " + (host if port == 80 else f"{host}:{port}").encode())
        lines += [
            name.encode() + b": " + value
            for name, value in pairs
            if name not in skipped and not name.startswith("proxy-")
        ]
        lines.append(b"Connection: close")
        server = self._connect(host, port)
        try:
            server.settimeout(None)  # the connection ends with the command
            server.sendall(b"\r\n".join(lines) + b"\r\n\r\n")
            client.settimeout(None)
            while piece := server.recv(65536):  # nothing more is read from the command
                client.sendall(piece)
        finally:
            self._drop(server)


def _relay(client: socket.socket, server: socket.socket) -> None:
    """Copy in both directions until both sides are done."""
    client.settimeout(None)

    def copy(source: socket.socket, target: socket.socket) -> None:
        try:
            while piece := source.recv(65536):
                target.sendall(piece)
            target.shutdown(socket.SHUT_WR)
        except OSError:
            for one in (source, target):
                with contextlib.suppress(OSError):
                    one.shutdown(socket.SHUT_RDWR)

    other = threading.Thread(target=copy, args=(server, client), daemon=True)
    other.start()
    copy(client, server)
    other.join()
