"""Local TCP integration tests for ipv6proxy.checker (zero external network)."""

from __future__ import annotations

import base64
from pathlib import Path
import select
import socket
import socketserver
import ssl
import sys
import tempfile
import threading
import time
import unittest

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ipv6proxy.checker import (
    _read_http_response,
    _recv_exact,
    check_http_proxy,
    check_proxies,
    check_single_proxy,
    check_socks5_proxy,
)
from ipv6proxy.models import CheckResult, ProxyEntry

# Static self-signed ECDSA P-256 test certificate (SAN: localhost, echo.test, 127.0.0.1; 2020-2120).
TEST_CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIBUzCB+6ADAgECAhRJGN32N5SNmA4cA+iOBZe65YtPjDAKBggqhkjOPQQDAjAU
MRIwEAYDVQQDDAlsb2NhbGhvc3QwIBcNMjAwMTAxMDAwMDAwWhgPMjEyMDAxMDEw
MDAwMDBaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49
AwEHA0IABMcwJYvBecuo+pIPN/xI8HNnroGMKpGiOpzFEhuPMKnCpIKvpNUZUsLY
Dkh7QBq2Ujc9BoCDPRJtbGso1F8EzC2jKTAnMCUGA1UdEQQeMByCCWxvY2FsaG9z
dIIJZWNoby50ZXN0hwR/AAABMAoGCCqGSM49BAMCA0cAMEQCIFXJj+Rb08M6vhvt
IBCvDXBVNdYgkOVxnggKEI8FQV2wAiAjiNrH+Qjjqdyos+CM2k6q+2HbALP+u4rx
ypqj1Ddwqw==
-----END CERTIFICATE-----
"""

TEST_KEY_PEM = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg3Q/SxhZnmgqOum2L
f9UFeDseVwxMi5aAr17Z1qM6EkKhRANCAATHMCWLwXnLqPqSDzf8SPBzZ66BjCqR
ojqcxRIbjzCpwqSCr6TVGVLC2A5Ie0AatlI3PQaAgz0SbWxrKNRfBMwt
-----END PRIVATE KEY-----
"""


class _ConcurrencyTracker:
    """Thread-safe active worker concurrency tracker for batch tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.current = 0
        self.max_seen = 0

    def enter(self) -> None:
        with self._lock:
            self.current += 1
            if self.current > self.max_seen:
                self.max_seen = self.current

    def exit(self) -> None:
        with self._lock:
            self.current -= 1


class _LocalTCPServer(socketserver.ThreadingTCPServer):
    """Threading TCP server bound to 127.0.0.1 with clean non-daemon shutdown."""

    allow_reuse_address = True
    daemon_threads = False
    block_on_close = True


def _relay_sockets(sock_a: socket.socket, sock_b: socket.socket, stop_event: threading.Event) -> None:
    """Relay TCP bytes bidirectionally until EOF, error, or stop_event."""
    try:
        while not stop_event.is_set():
            readable, _, _ = select.select([sock_a, sock_b], [], [], 0.1)
            if not readable:
                continue
            for src in readable:
                dst = sock_b if src is sock_a else sock_a
                data = src.recv(4096)
                if not data:
                    return
                dst.sendall(data)
    except OSError:
        return


def _read_request_block(conn: socket.socket) -> bytes:
    """Read raw HTTP request headers up to CRLFCRLF."""
    buf = bytearray()
    while len(buf) < 65536:
        chunk = conn.recv(1)
        if not chunk:
            break
        buf.extend(chunk)
        if buf.endswith(b"\r\n\r\n"):
            break
    return bytes(buf)


def _start_server(server: _LocalTCPServer, poll_interval: float = 0.05) -> threading.Thread:
    """Start server.serve_forever in a tracked thread."""
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": poll_interval},
        name="test-local-server",
    )
    thread.start()
    return thread


def _stop_server(server: _LocalTCPServer, thread: threading.Thread, stop_event: threading.Event) -> None:
    """Stop server, join server thread, and close all handler threads cleanly."""
    stop_event.set()
    server.shutdown()
    thread.join(timeout=5.0)
    server.server_close()


class _EchoServerBundle:
    """Local plain HTTP and TLS HTTPS echo target servers on 127.0.0.1:0."""

    def __init__(self, body_text: str = "2001:0db8::0001\n") -> None:
        self.body_bytes = body_text.encode("utf-8")
        self.stop_event = threading.Event()
        self.seen_paths: list[str] = []
        self._lock = threading.Lock()
        self._tmpdir = tempfile.TemporaryDirectory()

        cert_path = Path(self._tmpdir.name) / "cert.pem"
        key_path = Path(self._tmpdir.name) / "key.pem"
        cert_path.write_text(TEST_CERT_PEM, encoding="utf-8")
        key_path.write_text(TEST_KEY_PEM, encoding="utf-8")

        self.server_tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server_tls_context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

        self.client_tls_context = ssl.create_default_context(cadata=TEST_CERT_PEM)

        bundle = self

        class _PlainHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                raw = _read_request_block(self.request)
                if not raw:
                    return
                first_line = raw.decode("iso-8859-1").split("\r\n", 1)[0]
                parts = first_line.split()
                path = parts[1] if len(parts) >= 2 else "/"
                with bundle._lock:
                    bundle.seen_paths.append(path)
                resp = (
                    b"HTTP/1.0 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Connection: close\r\n"
                    b"\r\n"
                    + bundle.body_bytes
                )
                self.request.sendall(resp)

        class _TlsHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                try:
                    tls_conn = bundle.server_tls_context.wrap_socket(self.request, server_side=True)
                except ssl.SSLError:
                    return
                try:
                    raw = _read_request_block(tls_conn)
                    if not raw:
                        return
                    first_line = raw.decode("iso-8859-1").split("\r\n", 1)[0]
                    parts = first_line.split()
                    path = parts[1] if len(parts) >= 2 else "/"
                    with bundle._lock:
                        bundle.seen_paths.append(f"tls:{path}")
                    resp = (
                        b"HTTP/1.0 200 OK\r\n"
                        b"Content-Type: text/plain\r\n"
                        b"Connection: close\r\n"
                        b"\r\n"
                        + bundle.body_bytes
                    )
                    tls_conn.sendall(resp)
                finally:
                    tls_conn.close()

        self.plain_server = _LocalTCPServer(("127.0.0.1", 0), _PlainHandler)
        self.tls_server = _LocalTCPServer(("127.0.0.1", 0), _TlsHandler)
        self.plain_port = self.plain_server.server_address[1]
        self.tls_port = self.tls_server.server_address[1]
        self._plain_thread = _start_server(self.plain_server)
        self._tls_thread = _start_server(self.tls_server)

    def close(self) -> None:
        _stop_server(self.plain_server, self._plain_thread, self.stop_event)
        _stop_server(self.tls_server, self._tls_thread, self.stop_event)
        self._tmpdir.cleanup()


def _make_mock_http_proxy(
    *,
    username: str,
    password: str,
    require_auth: bool = True,
    routes: dict[str, bytes] | None = None,
    host_overrides: dict[str, str] | None = None,
    sleep_on_target: str | None = None,
    tracker: _ConcurrencyTracker | None = None,
    handler_delay: float = 0.0,
) -> tuple[_LocalTCPServer, threading.Thread, threading.Event, list[tuple[str, str]], int]:
    """Create a local mock HTTP proxy supporting GET, 407 auth, no-auth, and CONNECT tunnels."""
    stop_event = threading.Event()
    requests_seen: list[tuple[str, str]] = []
    seen_lock = threading.Lock()
    expected_token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    route_map = routes or {}
    overrides = host_overrides or {}

    class _HttpProxyHandler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            if tracker is not None:
                tracker.enter()
            try:
                if handler_delay > 0:
                    time.sleep(handler_delay)
                raw_req = _read_request_block(self.request)
                if not raw_req:
                    return
                lines = raw_req.decode("iso-8859-1").split("\r\n")
                req_line = lines[0]
                parts = req_line.split()
                if len(parts) < 2:
                    return
                method, target = parts[0].upper(), parts[1]
                with seen_lock:
                    requests_seen.append((method, target))

                headers: dict[str, str] = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        headers[k.strip().lower()] = v.strip()

                auth_hdr = headers.get("proxy-authorization", "")
                if require_auth:
                    if auth_hdr != f"Basic {expected_token}":
                        self.request.sendall(
                            b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                            b'Proxy-Authenticate: Basic realm="mock"\r\n'
                            b"Connection: close\r\n"
                            b"\r\n"
                        )
                        return
                elif "proxy-authorization" in headers:
                    self.request.sendall(
                        b"HTTP/1.1 400 Bad Request\r\n"
                        b"Connection: close\r\n"
                        b"\r\n"
                        b"unexpected proxy-authorization"
                    )
                    return

                if sleep_on_target is not None and target == sleep_on_target:
                    stop_event.wait(timeout=2.0)
                    return

                if method == "CONNECT":
                    host, port_str = target.rsplit(":", 1)
                    connect_host = overrides.get(host, host)
                    upstream = socket.create_connection((connect_host, int(port_str)), timeout=3.0)
                    try:
                        self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        _relay_sockets(self.request, upstream, stop_event)
                    finally:
                        upstream.close()
                    return

                if target in route_map:
                    self.request.sendall(route_map[target])
                    return

                self.request.sendall(
                    b"HTTP/1.0 404 Not Found\r\n"
                    b"Connection: close\r\n"
                    b"\r\n"
                    b"not found"
                )
            finally:
                if tracker is not None:
                    tracker.exit()

    server = _LocalTCPServer(("127.0.0.1", 0), _HttpProxyHandler)
    thread = _start_server(server)
    return server, thread, stop_event, requests_seen, server.server_address[1]


def _make_plain_echo_server(body_text: str) -> tuple[_LocalTCPServer, threading.Thread, threading.Event, int]:
    """Create a lightweight plain HTTP echo server on 127.0.0.1:0."""
    stop_event = threading.Event()
    body_bytes = body_text.encode("utf-8")

    class _Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            raw = _read_request_block(self.request)
            if not raw:
                return
            self.request.sendall(
                b"HTTP/1.0 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                b"Connection: close\r\n"
                b"\r\n"
                + body_bytes
            )

    server = _LocalTCPServer(("127.0.0.1", 0), _Handler)
    thread = _start_server(server)
    return server, thread, stop_event, server.server_address[1]


def _make_mock_socks5_proxy(
    *,
    username: str,
    password: str,
    require_auth: bool = True,
    host_overrides: dict[str, str] | None = None,
    port_override: int | None = None,
    reject_methods: bool = False,
    tracker: _ConcurrencyTracker | None = None,
    handler_delay: float = 0.0,
) -> tuple[_LocalTCPServer, threading.Thread, threading.Event, list[tuple[str, int]], int]:
    """Create a local RFC 1928 + RFC 1929 mock SOCKS5 proxy server."""
    stop_event = threading.Event()
    connects_seen: list[tuple[str, int]] = []
    seen_lock = threading.Lock()
    overrides = host_overrides or {}

    class _Socks5Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            if tracker is not None:
                tracker.enter()
            try:
                if handler_delay > 0:
                    time.sleep(handler_delay)
                ver, nmethods = _recv_exact(self.request, 2)
                if ver != 5:
                    return
                methods = _recv_exact(self.request, nmethods)
                if require_auth:
                    if reject_methods or 0x02 not in methods:
                        self.request.sendall(b"\x05\xff")
                        return
                    self.request.sendall(b"\x05\x02")

                    auth_ver, ulen = _recv_exact(self.request, 2)
                    if auth_ver != 1:
                        return
                    got_user = _recv_exact(self.request, ulen).decode("utf-8", errors="replace")
                    plen = _recv_exact(self.request, 1)[0]
                    got_pass = _recv_exact(self.request, plen).decode("utf-8", errors="replace")
                    if got_user != username or got_pass != password:
                        self.request.sendall(b"\x01\x01")
                        return
                    self.request.sendall(b"\x01\x00")
                else:
                    if reject_methods or methods != b"\x00":
                        self.request.sendall(b"\x05\xff")
                        return
                    self.request.sendall(b"\x05\x00")

                hdr = _recv_exact(self.request, 4)
                req_ver, cmd, _rsv, atyp = hdr[0], hdr[1], hdr[2], hdr[3]
                if req_ver != 5 or cmd != 1:
                    self.request.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                    return

                if atyp == 0x01:
                    dst_host = socket.inet_ntoa(_recv_exact(self.request, 4))
                elif atyp == 0x03:
                    dlen = _recv_exact(self.request, 1)[0]
                    dst_host = _recv_exact(self.request, dlen).decode("ascii")
                elif atyp == 0x04:
                    dst_host = socket.inet_ntop(socket.AF_INET6, _recv_exact(self.request, 16))
                else:
                    self.request.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                    return
                dst_port = int.from_bytes(_recv_exact(self.request, 2), "big")

                with seen_lock:
                    connects_seen.append((dst_host, dst_port))

                connect_host = overrides.get(dst_host, dst_host)
                connect_port = port_override if port_override is not None else dst_port
                upstream = socket.create_connection((connect_host, connect_port), timeout=3.0)
                try:
                    self.request.sendall(
                        b"\x05\x00\x00\x01\x7f\x00\x00\x01" + dst_port.to_bytes(2, "big")
                    )
                    _relay_sockets(self.request, upstream, stop_event)
                finally:
                    upstream.close()
            except (EOFError, OSError):
                return
            finally:
                if tracker is not None:
                    tracker.exit()

    server = _LocalTCPServer(("127.0.0.1", 0), _Socks5Handler)
    thread = _start_server(server)
    return server, thread, stop_event, connects_seen, server.server_address[1]


class TestFramingHelpers(unittest.TestCase):
    def test_recv_exact_and_premature_eof(self) -> None:
        left, right = socket.socketpair()
        try:
            def _send_fragmented() -> None:
                right.sendall(b"ab")
                time.sleep(0.01)
                right.sendall(b"cde")
                right.close()

            sender = threading.Thread(target=_send_fragmented)
            sender.start()
            self.assertEqual(_recv_exact(left, 5), b"abcde")
            with self.assertRaises(EOFError):
                _recv_exact(left, 1)
            sender.join(timeout=2.0)
        finally:
            left.close()

    def test_read_http_response_chunked(self) -> None:
        left, right = socket.socketpair()
        try:
            payload = (
                b"HTTP/1.1 200 OK\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"\r\n"
                b"4\r\n"
                b"2001\r\n"
                b"7\r\n"
                b":db8::1\r\n"
                b"0\r\n"
                b"\r\n"
            )
            right.sendall(payload)
            right.close()
            status, headers, body = _read_http_response(left)
            self.assertEqual(status, 200)
            self.assertEqual(headers["transfer-encoding"], "chunked")
            self.assertEqual(body, b"2001:db8::1")
        finally:
            left.close()


class TestHttpProxyChecker(unittest.TestCase):
    def test_canonical_ipv6_match(self) -> None:
        ep = "http://echo.test/ip"
        server, thread, stop_ev, seen, port = _make_mock_http_proxy(
            username="alice",
            password="secret_password",
            routes={
                ep: (
                    b"HTTP/1.0 200 OK\r\n"
                    b"Connection: close\r\n"
                    b"\r\n"
                    b"2001:0db8::0001\n"
                )
            },
        )
        try:
            proxy = ProxyEntry(
                port=port,
                protocol="http",
                ipv6="2001:db8::1",
                username="alice",
                password="secret_password",
            )
            result = check_single_proxy(proxy, echo_endpoints=[ep])
            self.assertIsInstance(result, CheckResult)
            self.assertTrue(result.ok)
            self.assertEqual(result.observed_ipv6, "2001:db8::1")
            self.assertEqual(result.expected_ipv6, "2001:db8::1")
            self.assertIsNotNone(result.latency_ms)
            self.assertGreater(result.latency_ms or 0.0, 0.0)
            self.assertIsNone(result.error)
            self.assertEqual(seen, [("GET", ep)])
        finally:
            _stop_server(server, thread, stop_ev)

    def test_wrong_ipv6_mismatch(self) -> None:
        ep1 = "http://echo1.test/ip"
        ep2 = "http://echo2.test/ip"
        server, thread, stop_ev, seen, port = _make_mock_http_proxy(
            username="alice",
            password="secret_password",
            routes={
                ep1: b"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\n2001:db8::9999\n",
                ep2: b"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\n2001:db8::1\n",
            },
        )
        try:
            proxy = ProxyEntry(
                port=port,
                protocol="http",
                ipv6="2001:db8::1",
                username="alice",
                password="secret_password",
            )
            result = check_single_proxy(proxy, echo_endpoints=[ep1, ep2])
            self.assertFalse(result.ok)
            self.assertEqual(result.observed_ipv6, "2001:db8::9999")
            self.assertIsNotNone(result.error)
            self.assertIn("mismatch", (result.error or "").lower())
            self.assertEqual(seen, [("GET", ep1)])
        finally:
            _stop_server(server, thread, stop_ev)

    def test_407_auth_failure_stops_without_fallback(self) -> None:
        ep1 = "http://echo1.test/ip"
        ep2 = "http://echo2.test/ip"
        server, thread, stop_ev, seen, port = _make_mock_http_proxy(
            username="alice",
            password="correct_password",
            routes={
                ep1: b"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\n2001:db8::1\n",
                ep2: b"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\n2001:db8::1\n",
            },
        )
        try:
            proxy = ProxyEntry(
                port=port,
                protocol="http",
                ipv6="2001:db8::1",
                username="alice",
                password="wrong_password",
            )
            result = check_single_proxy(proxy, echo_endpoints=[ep1, ep2])
            self.assertFalse(result.ok)
            self.assertIsNone(result.observed_ipv6)
            self.assertIn("407", result.error or "")
            self.assertEqual(seen, [("GET", ep1)])
        finally:
            _stop_server(server, thread, stop_ev)

    def test_503_falls_back_to_second_endpoint_chunked(self) -> None:
        ep1 = "http://echo1.test/ip"
        ep2 = "http://echo2.test/ip"
        server, thread, stop_ev, seen, port = _make_mock_http_proxy(
            username="alice",
            password="secret_password",
            routes={
                ep1: b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\nbusy",
                ep2: (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Transfer-Encoding: chunked\r\n"
                    b"Connection: close\r\n"
                    b"\r\n"
                    b"f\r\n"
                    b"2001:0db8::0001\r\n"
                    b"0\r\n"
                    b"\r\n"
                ),
            },
        )
        try:
            proxy = ProxyEntry(
                port=port,
                protocol="http",
                ipv6="2001:db8::1",
                username="alice",
                password="secret_password",
            )
            result = check_single_proxy(proxy, echo_endpoints=[ep1, ep2])
            self.assertTrue(result.ok)
            self.assertEqual(result.observed_ipv6, "2001:db8::1")
            self.assertEqual(seen, [("GET", ep1), ("GET", ep2)])
        finally:
            _stop_server(server, thread, stop_ev)

    def test_timeout(self) -> None:
        ep = "http://slow.test/ip"
        server, thread, stop_ev, _seen, port = _make_mock_http_proxy(
            username="alice",
            password="secret_password",
            sleep_on_target=ep,
        )
        try:
            proxy = ProxyEntry(
                port=port,
                protocol="http",
                ipv6="2001:db8::1",
                username="alice",
                password="secret_password",
            )
            result = check_single_proxy(proxy, echo_endpoints=[ep], timeout=0.25)
            self.assertFalse(result.ok)
            self.assertIsNone(result.observed_ipv6)
            self.assertIn("timed out", (result.error or "").lower())
        finally:
            _stop_server(server, thread, stop_ev)

    def test_http_connect_tls_tunnel(self) -> None:
        echo = _EchoServerBundle("2001:0db8::0001\n")
        server, thread, stop_ev, seen, port = _make_mock_http_proxy(
            username="alice",
            password="secret_password",
            host_overrides={"echo.test": "127.0.0.1"},
        )
        try:
            proxy = ProxyEntry(
                port=port,
                protocol="http",
                ipv6="2001:db8::1",
                username="alice",
                password="secret_password",
            )
            ep = f"https://echo.test:{echo.tls_port}/ip"
            result = check_single_proxy(
                proxy,
                echo_endpoints=[ep],
                tls_context=echo.client_tls_context,
            )
            self.assertTrue(result.ok)
            self.assertEqual(result.observed_ipv6, "2001:db8::1")
            self.assertEqual(seen, [("CONNECT", f"echo.test:{echo.tls_port}")])
            self.assertEqual(echo.seen_paths, ["tls:/ip"])

            bad_proxy = ProxyEntry(
                port=port,
                protocol="http",
                ipv6="2001:db8::1",
                username="alice",
                password="wrong_password",
            )
            obs, err, is_auth = check_http_proxy(
                "127.0.0.1",
                bad_proxy,
                ep,
                tls_context=echo.client_tls_context,
            )
            self.assertIsNone(obs)
            self.assertTrue(is_auth)
            self.assertIn("407", err or "")
        finally:
            _stop_server(server, thread, stop_ev)
            echo.close()

    def test_no_auth_http_and_https_connect_omit_proxy_authorization(self) -> None:
        echo = _EchoServerBundle("2001:0db8::0005\n")
        http_ep = "http://echo.test/plain"
        https_ep = f"https://echo.test:{echo.tls_port}/tls"
        server, thread, stop_ev, seen, port = _make_mock_http_proxy(
            username="",
            password="",
            require_auth=False,
            routes={
                http_ep: (
                    b"HTTP/1.0 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Connection: close\r\n"
                    b"\r\n"
                    b"2001:0db8::0005\n"
                )
            },
            host_overrides={"echo.test": "127.0.0.1"},
        )
        try:
            proxy = ProxyEntry(
                port=port,
                protocol="http",
                ipv6="2001:db8::5",
                username="",
                password="",
            )
            res_http = check_single_proxy(proxy, echo_endpoints=[http_ep])
            self.assertTrue(res_http.ok)
            self.assertEqual(res_http.observed_ipv6, "2001:db8::5")

            res_https = check_single_proxy(
                proxy,
                echo_endpoints=[https_ep],
                tls_context=echo.client_tls_context,
            )
            self.assertTrue(res_https.ok)
            self.assertEqual(res_https.observed_ipv6, "2001:db8::5")
            self.assertEqual(
                seen,
                [("GET", http_ep), ("CONNECT", f"echo.test:{echo.tls_port}")],
            )
            self.assertEqual(echo.seen_paths, ["tls:/tls"])
        finally:
            _stop_server(server, thread, stop_ev)
            echo.close()


class TestSocks5ProxyChecker(unittest.TestCase):
    def test_valid_auth_connect_domain_and_ipv6_echo(self) -> None:
        echo = _EchoServerBundle("2001:0db8:0000:0000:0000:0000:0000:002a\n")
        server, thread, stop_ev, connects, port = _make_mock_socks5_proxy(
            username="socks_u",
            password="socks_password",
            host_overrides={"echo.test": "127.0.0.1"},
        )
        try:
            proxy = ProxyEntry(
                port=port,
                protocol="socks5",
                ipv6="2001:db8::2a",
                username="socks_u",
                password="socks_password",
            )
            http_ep = f"http://echo.test:{echo.plain_port}/v6"
            https_ep = f"https://echo.test:{echo.tls_port}/v6"

            res_http = check_single_proxy(proxy, echo_endpoints=[http_ep])
            self.assertTrue(res_http.ok)
            self.assertEqual(res_http.observed_ipv6, "2001:db8::2a")
            self.assertGreater(res_http.latency_ms or 0.0, 0.0)

            res_https = check_single_proxy(
                proxy,
                echo_endpoints=[https_ep],
                tls_context=echo.client_tls_context,
            )
            self.assertTrue(res_https.ok)
            self.assertEqual(res_https.observed_ipv6, "2001:db8::2a")
            self.assertEqual(
                connects,
                [("echo.test", echo.plain_port), ("echo.test", echo.tls_port)],
            )
            self.assertEqual(echo.seen_paths, ["/v6", "tls:/v6"])
        finally:
            _stop_server(server, thread, stop_ev)
            echo.close()

    def test_wrong_password_stops_without_endpoint_retry(self) -> None:
        echo = _EchoServerBundle("2001:db8::2a\n")
        server, thread, stop_ev, connects, port = _make_mock_socks5_proxy(
            username="socks_u",
            password="right_password",
            host_overrides={"echo.test": "127.0.0.1"},
        )
        try:
            proxy = ProxyEntry(
                port=port,
                protocol="socks5",
                ipv6="2001:db8::2a",
                username="socks_u",
                password="wrong_password",
            )
            ep1 = f"http://echo.test:{echo.plain_port}/one"
            ep2 = f"http://echo.test:{echo.plain_port}/two"
            result = check_single_proxy(proxy, echo_endpoints=[ep1, ep2])
            self.assertFalse(result.ok)
            self.assertIsNone(result.observed_ipv6)
            self.assertIn("authentication failed", (result.error or "").lower())
            self.assertEqual(connects, [])
            self.assertEqual(echo.seen_paths, [])

            # Verify direct helper also marks auth error
            obs, err, is_auth = check_socks5_proxy("127.0.0.1", proxy, ep1)
            self.assertIsNone(obs)
            self.assertTrue(is_auth)
            self.assertIn("authentication failed", (err or "").lower())
        finally:
            _stop_server(server, thread, stop_ev)
            echo.close()

    def test_greeting_0xff_rejection_is_auth_error(self) -> None:
        server, thread, stop_ev, _connects, port = _make_mock_socks5_proxy(
            username="socks_u",
            password="right_password",
            reject_methods=True,
        )
        try:
            proxy = ProxyEntry(
                port=port,
                protocol="socks5",
                ipv6="2001:db8::2a",
                username="socks_u",
                password="right_password",
            )
            result = check_single_proxy(
                proxy,
                echo_endpoints=["http://echo.test:80/1", "http://echo.test:80/2"],
            )
            self.assertFalse(result.ok)
            self.assertIn("0xff", (result.error or "").lower())
        finally:
            _stop_server(server, thread, stop_ev)

    def test_no_auth_socks5_http_and_https_skip_rfc1929(self) -> None:
        echo = _EchoServerBundle("2001:0db8::002b\n")
        server, thread, stop_ev, connects, port = _make_mock_socks5_proxy(
            username="",
            password="",
            require_auth=False,
            host_overrides={"echo.test": "127.0.0.1"},
        )
        try:
            proxy = ProxyEntry(
                port=port,
                protocol="socks5",
                ipv6="2001:db8::2b",
                username="",
                password="",
            )
            http_ep = f"http://echo.test:{echo.plain_port}/v6"
            https_ep = f"https://echo.test:{echo.tls_port}/v6"

            res_http = check_single_proxy(proxy, echo_endpoints=[http_ep])
            self.assertTrue(res_http.ok)
            self.assertEqual(res_http.observed_ipv6, "2001:db8::2b")

            res_https = check_single_proxy(
                proxy,
                echo_endpoints=[https_ep],
                tls_context=echo.client_tls_context,
            )
            self.assertTrue(res_https.ok)
            self.assertEqual(res_https.observed_ipv6, "2001:db8::2b")
            self.assertEqual(
                connects,
                [("echo.test", echo.plain_port), ("echo.test", echo.tls_port)],
            )
            self.assertEqual(echo.seen_paths, ["/v6", "tls:/v6"])
        finally:
            _stop_server(server, thread, stop_ev)
            echo.close()

    def test_no_auth_socks5_0xff_rejection_is_auth_error(self) -> None:
        server, thread, stop_ev, _connects, port = _make_mock_socks5_proxy(
            username="",
            password="",
            require_auth=False,
            reject_methods=True,
        )
        try:
            proxy = ProxyEntry(
                port=port,
                protocol="socks5",
                ipv6="2001:db8::2b",
                username="",
                password="",
            )
            obs, err, is_auth = check_socks5_proxy(
                "127.0.0.1",
                proxy,
                "http://echo.test:80/1",
            )
            self.assertIsNone(obs)
            self.assertTrue(is_auth)
            self.assertIn("0xff", (err or "").lower())
        finally:
            _stop_server(server, thread, stop_ev)


class TestConcurrentBatchCheck(unittest.TestCase):
    def test_empty_list(self) -> None:
        self.assertEqual(check_proxies([]), [])

    def test_40_mixed_http_and_socks5_order_concurrency_and_cleanup(self) -> None:
        baseline_threads = threading.active_count()
        tracker = _ConcurrencyTracker()
        servers: list[tuple[_LocalTCPServer, threading.Thread, threading.Event]] = []
        proxies: list[ProxyEntry] = []
        ep = "http://echo.test:8080/ip"

        try:
            for idx in range(40):
                ipv6 = f"2001:db8::{idx + 10:x}"
                user = f"user_{idx:02d}"
                pwd = f"pass_{idx:02d}"
                if idx % 2 == 0:
                    srv, th, ev, _seen, port = _make_mock_http_proxy(
                        username=user,
                        password=pwd,
                        routes={
                            ep: (
                                b"HTTP/1.0 200 OK\r\n"
                                b"Connection: close\r\n"
                                b"\r\n"
                                + ipv6.encode("ascii")
                                + b"\n"
                            )
                        },
                        tracker=tracker,
                        handler_delay=0.02,
                    )
                    servers.append((srv, th, ev))
                    proxies.append(
                        ProxyEntry(
                            port=port,
                            protocol="http",
                            ipv6=ipv6,
                            username=user,
                            password=pwd,
                        )
                    )
                else:
                    esrv, eth, eev, eport = _make_plain_echo_server(f"{ipv6}\n")
                    servers.append((esrv, eth, eev))
                    srv, th, ev, _connects, port = _make_mock_socks5_proxy(
                        username=user,
                        password=pwd,
                        host_overrides={"echo.test": "127.0.0.1"},
                        port_override=eport,
                        tracker=tracker,
                        handler_delay=0.02,
                    )
                    servers.append((srv, th, ev))
                    proxies.append(
                        ProxyEntry(
                            port=port,
                            protocol="socks5",
                            ipv6=ipv6,
                            username=user,
                            password=pwd,
                        )
                    )

            results = check_proxies(
                proxies,
                echo_endpoints=[ep],
                max_workers=10,
                timeout=3.0,
            )

            self.assertEqual(len(results), 40)
            self.assertEqual(
                [(r.port, r.protocol, r.expected_ipv6) for r in results],
                [(p.port, p.protocol, p.ipv6) for p in proxies],
            )
            for proxy, result in zip(proxies, results):
                self.assertTrue(result.ok, f"Proxy {proxy.port} ({proxy.protocol}) failed: {result.error}")
                self.assertEqual(result.observed_ipv6, proxy.ipv6)
                self.assertIsNotNone(result.latency_ms)
                self.assertGreater(result.latency_ms or 0.0, 0.0)
                self.assertIsNone(result.error)

            self.assertGreater(tracker.max_seen, 1)
            self.assertLessEqual(tracker.max_seen, 10)
        finally:
            for srv, th, ev in servers:
                _stop_server(srv, th, ev)

        self.assertEqual(threading.active_count(), baseline_threads)
