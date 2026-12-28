"""Relay that feeds redirected app connections into an ordinary HTTP proxy.

dart:io ignores Android's proxy setting, so the hook agent redirects the app's
connect() calls instead. A redirected connection starts with a raw TLS
ClientHello (or a plain HTTP request), which a normal proxy listener doesn't
accept. The relay reads the hostname from it, opens a CONNECT tunnel through the
proxy, and passes the bytes on unchanged. Burp and mitmproxy work with their
default listener settings; no invisible/transparent mode is needed.

One listener serves one original port, so the destination port is never guessed.
"""

from __future__ import annotations

import socket
import threading
from typing import Callable, Optional

_MAX_HELLO = 64 * 1024
_TIMEOUT = 15


def sni_from_client_hello(data: bytes) -> Optional[str]:
    """Server name from a TLS ClientHello. None if absent.

    Raises IndexError while the hello is still incomplete."""
    # a hello may span several TLS records: join their payloads first
    hello, pos = b"", 0
    while True:
        if data[pos] != 0x16:
            return None
        size = int.from_bytes(data[pos + 3:pos + 5], "big")
        if len(data) < pos + 5 + size:
            raise IndexError("incomplete record")
        hello += data[pos + 5:pos + 5 + size]
        pos += 5 + size
        if len(hello) >= 4 and len(hello) >= 4 + int.from_bytes(hello[1:4], "big"):
            break
    if hello[0] != 1:
        return None
    try:
        p = 4 + 2 + 32                                       # header, version, random
        p += 1 + hello[p]                                    # session id
        p += 2 + int.from_bytes(hello[p:p + 2], "big")       # cipher suites
        p += 1 + hello[p]                                    # compression
        end = p + 2 + int.from_bytes(hello[p:p + 2], "big")
        p += 2
        while p + 4 <= end:
            kind = int.from_bytes(hello[p:p + 2], "big")
            size = int.from_bytes(hello[p + 2:p + 4], "big")
            if kind == 0:                                    # server_name
                n = int.from_bytes(hello[p + 7:p + 9], "big")
                return hello[p + 9:p + 9 + n].decode("ascii")
            p += 4 + size
    except (IndexError, UnicodeDecodeError):
        return None
    return None


def host_from_http(data: bytes) -> Optional[str]:
    """Hostname from an HTTP request's Host header. IndexError while incomplete."""
    if b"\r\n\r\n" not in data:
        raise IndexError("incomplete headers")
    for line in data.split(b"\r\n\r\n", 1)[0].split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"host":
            host = value.strip().decode("ascii", "replace")
            return host if host.startswith("[") else host.rsplit(":", 1)[0]
    return None


def _pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            chunk = src.recv(65536)
            if not chunk:
                break
            dst.sendall(chunk)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class Relay:
    """Listen on 127.0.0.1 and tunnel each connection to `dest_port` via the proxy."""

    def __init__(self, proxy: tuple[str, int], dest_port: int,
                 log: Callable[[str], None] = lambda _msg: None):
        self.proxy = proxy
        self.dest_port = dest_port
        self._log = log
        self._seen: set[str] = set()
        self._server = socket.create_server(("127.0.0.1", 0))
        self.port: int = self._server.getsockname()[1]
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def close(self) -> None:
        # shutdown() wakes the blocked accept(); some platforms refuse it
        try:
            self._server.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._server.close()

    def _accept_loop(self) -> None:
        while True:
            try:
                client, _addr = self._server.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()

    def _note(self, msg: str) -> None:
        if msg not in self._seen:          # one line per host, not per connection
            self._seen.add(msg)
            self._log(msg)

    def _serve(self, client: socket.socket) -> None:
        with client:
            client.settimeout(_TIMEOUT)
            try:
                first, host = self._read_first(client)
            except OSError:
                return
            if not first:
                return
            if host is None:
                self._note(f"port {self.dest_port}: connection without a hostname — "
                           f"cannot route it, closed")
                return
            try:
                upstream, extra = self._open_tunnel(host)
            except OSError as exc:
                self._note(f"{host}: proxy {self.proxy[0]}:{self.proxy[1]} failed: {exc}")
                return
            with upstream:
                self._note(f"{host}:{self.dest_port} → proxy")
                client.settimeout(None)
                upstream.settimeout(None)
                try:
                    upstream.sendall(first)
                    if extra:
                        client.sendall(extra)
                except OSError:
                    return
                back = threading.Thread(target=_pump, args=(upstream, client), daemon=True)
                back.start()
                _pump(client, upstream)
                back.join()

    def _read_first(self, client: socket.socket) -> tuple[bytes, Optional[str]]:
        data = b""
        while len(data) < _MAX_HELLO:
            chunk = client.recv(16384)
            if not chunk:
                break
            data += chunk
            try:
                is_tls = data[0] == 0x16
                return data, (sni_from_client_hello if is_tls else host_from_http)(data)
            except IndexError:
                continue
        return data, None

    def _open_tunnel(self, host: str) -> tuple[socket.socket, bytes]:
        sock = socket.create_connection(self.proxy, timeout=_TIMEOUT)
        try:
            dest = f"{host}:{self.dest_port}"
            sock.sendall(f"CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n\r\n".encode())
            reply = b""
            while b"\r\n\r\n" not in reply:
                chunk = sock.recv(4096)
                if not chunk or len(reply) > _MAX_HELLO:
                    raise OSError("proxy closed the connection")
                reply += chunk
            head, _, extra = reply.partition(b"\r\n\r\n")
            status = head.split(b"\r\n", 1)[0].decode("latin-1")
            if status.split(" ")[1:2] != ["200"]:
                raise OSError(status)
            return sock, extra
        except BaseException:
            sock.close()
            raise


def parse_proxy(value: str) -> tuple[str, int]:
    """'host:port' → (host, port)."""
    host, sep, port = value.rpartition(":")
    if not sep or not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError(f"expected host:port, got {value!r}")
    return host.strip("[]"), int(port)
