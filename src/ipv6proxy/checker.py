"""Live HTTP and SOCKS5 exit-IPv6 proxy checker using Python stdlib only."""

from __future__ import annotations

import base64
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import socket
import ssl
import time
import urllib.parse

from ipv6proxy.models import CheckResult, DEFAULT_ECHO_ENDPOINTS, ProxyEntry

_MAX_HEADER_BYTES = 65536
_MAX_BODY_BYTES = 1048576
_MAX_CHUNK_LINE_BYTES = 1024


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes from a connected socket or raise EOFError."""
    if n < 0:
        raise ValueError(f"Expected non-negative byte count, got {n}")
    if n == 0:
        return b""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise EOFError(f"Unexpected EOF after reading {n - remaining} of {n} bytes")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _recv_line(sock: socket.socket, max_bytes: int = _MAX_CHUNK_LINE_BYTES) -> bytes:
    """Read a single CRLF/LF-terminated line without over-reading past it."""
    buf = bytearray()
    while len(buf) < max_bytes:
        byte = sock.recv(1)
        if not byte:
            raise EOFError("Unexpected EOF while reading line")
        buf.extend(byte)
        if byte == b"\n":
            return bytes(buf)
    raise ValueError(f"Line exceeded {max_bytes} bytes")


def _read_http_headers(sock: socket.socket) -> tuple[int, dict[str, str]]:
    """Read HTTP status line and headers byte-by-byte without over-reading body/TLS bytes."""
    buf = bytearray()
    delimiter_len = 0
    while len(buf) < _MAX_HEADER_BYTES:
        byte = sock.recv(1)
        if not byte:
            if not buf:
                raise EOFError("Unexpected EOF before HTTP response headers")
            raise EOFError("Unexpected EOF while reading HTTP response headers")
        buf.extend(byte)
        if buf.endswith(b"\r\n\r\n"):
            delimiter_len = 4
            break
        if buf.endswith(b"\n\n"):
            delimiter_len = 2
            break
    else:
        raise ValueError(f"HTTP response headers exceeded {_MAX_HEADER_BYTES} bytes")

    header_block = bytes(buf[:-delimiter_len]).decode("iso-8859-1")
    lines = header_block.replace("\r\n", "\n").split("\n")
    if not lines or not lines[0].strip():
        raise ValueError("Empty HTTP status line")

    status_parts = lines[0].strip().split(None, 2)
    if len(status_parts) < 2 or not status_parts[0].upper().startswith("HTTP/"):
        raise ValueError(f"Malformed HTTP status line: {lines[0]!r}")
    try:
        status_code = int(status_parts[1])
    except ValueError as exc:
        raise ValueError(f"Invalid HTTP status code in {lines[0]!r}") from exc

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            continue
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        key = name.strip().lower()
        val = value.strip()
        if key in headers:
            headers[key] = f"{headers[key]}, {val}"
        else:
            headers[key] = val

    return status_code, headers


def _read_chunked_body(sock: socket.socket) -> bytes:
    """Decode an HTTP/1.1 Transfer-Encoding: chunked body."""
    chunks: list[bytes] = []
    total = 0
    while True:
        size_line = _recv_line(sock).strip()
        size_token = size_line.split(b";", 1)[0].strip()
        if not size_token:
            raise ValueError("Empty chunk size line")
        try:
            chunk_size = int(size_token, 16)
        except ValueError as exc:
            raise ValueError(f"Invalid chunk size {size_token!r}") from exc
        if chunk_size < 0:
            raise ValueError(f"Negative chunk size {chunk_size}")
        if chunk_size == 0:
            while True:
                trailer = _recv_line(sock)
                if trailer in (b"\r\n", b"\n"):
                    break
            break
        if total + chunk_size > _MAX_BODY_BYTES:
            raise ValueError(f"HTTP body exceeded {_MAX_BODY_BYTES} bytes")
        data = _recv_exact(sock, chunk_size)
        chunks.append(data)
        total += chunk_size
        first_eol = _recv_exact(sock, 1)
        if first_eol == b"\r":
            second_eol = _recv_exact(sock, 1)
            if second_eol != b"\n":
                raise ValueError("Malformed CRLF after HTTP chunk")
        elif first_eol != b"\n":
            raise ValueError("Malformed terminator after HTTP chunk")
    return b"".join(chunks)


def _read_http_response(
    sock: socket.socket,
    *,
    read_body: bool = True,
) -> tuple[int, dict[str, str], bytes]:
    """Read HTTP status code, lowercase headers, and optional body from a socket."""
    status_code, headers = _read_http_headers(sock)
    if not read_body or status_code in (204, 304) or (100 <= status_code < 200):
        return status_code, headers, b""

    transfer_encoding = headers.get("transfer-encoding", "").lower()
    if "chunked" in transfer_encoding:
        return status_code, headers, _read_chunked_body(sock)

    if "content-length" in headers:
        raw_cl = headers["content-length"].split(",", 1)[0].strip()
        try:
            content_length = int(raw_cl)
        except ValueError as exc:
            raise ValueError(f"Invalid Content-Length: {raw_cl!r}") from exc
        if content_length < 0 or content_length > _MAX_BODY_BYTES:
            raise ValueError(f"Invalid Content-Length value: {content_length}")
        return status_code, headers, _recv_exact(sock, content_length)

    body_chunks: list[bytes] = []
    total = 0
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        total += len(chunk)
        if total > _MAX_BODY_BYTES:
            raise ValueError(f"HTTP body exceeded {_MAX_BODY_BYTES} bytes")
        body_chunks.append(chunk)
    return status_code, headers, b"".join(body_chunks)


def _parse_echo_url(echo_url: str) -> tuple[str, str, int, str, str, str]:
    """Parse an HTTP/HTTPS echo URL into (scheme, host, port, path, host_header, connect_target)."""
    parsed = urllib.parse.urlsplit(echo_url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Unsupported or invalid echo URL: {echo_url!r}")
    host = parsed.hostname
    default_port = 443 if scheme == "https" else 80
    port = parsed.port if parsed.port is not None else default_port
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    bracketed_host = f"[{host}]" if ":" in host else host
    host_header = bracketed_host if port == default_port else f"{bracketed_host}:{port}"
    connect_target = f"{bracketed_host}:{port}"
    return scheme, host, port, path, host_header, connect_target


def _send_http_get_and_read(
    sock: socket.socket,
    *,
    target: str,
    host_header: str,
    proxy_auth_token: str | None = None,
) -> tuple[str | None, str | None, bool]:
    """Send an HTTP/1.0 GET request with Connection: close and parse the echo body."""
    lines = [
        f"GET {target} HTTP/1.0",
        f"Host: {host_header}",
    ]
    if proxy_auth_token is not None:
        lines.append(f"Proxy-Authorization: Basic {proxy_auth_token}")
    lines.append("Connection: close")
    request_bytes = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")
    sock.sendall(request_bytes)

    status_code, _headers, body = _read_http_response(sock, read_body=True)
    if status_code == 407:
        return None, "Proxy authentication failed (HTTP 407)", True
    if not (200 <= status_code < 300):
        return None, f"Upstream HTTP {status_code}", False

    observed = body.decode("utf-8", errors="replace").strip()
    if not observed:
        return None, "Empty response body from echo endpoint", False
    return observed, None, False


def _format_socket_error(exc: Exception, timeout: float) -> str:
    """Convert low-level network/protocol exceptions into concise error messages."""
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return f"Timed out after {timeout}s"
    if isinstance(exc, ssl.SSLError):
        return f"TLS error: {exc}"
    if isinstance(exc, EOFError):
        return f"Connection closed unexpectedly: {exc}"
    if isinstance(exc, OSError):
        return f"Network error: {exc}"
    return f"Protocol error: {exc}"


def check_http_proxy(
    proxy_host: str,
    proxy: ProxyEntry,
    echo_url: str,
    timeout: float = 8.0,
    *,
    tls_context: ssl.SSLContext | None = None,
) -> tuple[str | None, str | None, bool]:
    """Probe an HTTP proxy against echo_url and return (observed_ip, error, is_proxy_auth_error)."""
    try:
        scheme, host, _port, path, host_header, connect_target = _parse_echo_url(echo_url)
    except ValueError as exc:
        return None, str(exc), False

    auth_token: str | None = None
    if proxy.has_auth:
        creds = f"{proxy.username}:{proxy.password}".encode("utf-8")
        auth_token = base64.b64encode(creds).decode("ascii")

    raw_sock: socket.socket | None = None
    active_sock: socket.socket | None = None
    try:
        raw_sock = socket.create_connection((proxy_host, proxy.port), timeout=timeout)
        active_sock = raw_sock
        raw_sock.settimeout(timeout)

        if scheme == "http":
            return _send_http_get_and_read(
                raw_sock,
                target=echo_url,
                host_header=host_header,
                proxy_auth_token=auth_token,
            )

        connect_lines = [
            f"CONNECT {connect_target} HTTP/1.1",
            f"Host: {connect_target}",
        ]
        if auth_token is not None:
            connect_lines.append(f"Proxy-Authorization: Basic {auth_token}")
        connect_req = ("\r\n".join(connect_lines) + "\r\n\r\n").encode("ascii")
        raw_sock.sendall(connect_req)

        status_code, _headers, _body = _read_http_response(raw_sock, read_body=False)
        if status_code == 407:
            return None, "Proxy authentication failed (HTTP 407)", True
        if status_code != 200:
            return None, f"Proxy CONNECT failed (HTTP {status_code})", False

        context = tls_context if tls_context is not None else ssl.create_default_context()
        active_sock = context.wrap_socket(raw_sock, server_hostname=host)
        active_sock.settimeout(timeout)

        return _send_http_get_and_read(
            active_sock,
            target=path,
            host_header=host_header,
            proxy_auth_token=None,
        )
    except (TimeoutError, socket.timeout, ssl.SSLError, EOFError, OSError, ValueError) as exc:
        return None, _format_socket_error(exc, timeout), False
    finally:
        if active_sock is not None:
            try:
                active_sock.close()
            except OSError:
                pass
        if raw_sock is not None and raw_sock is not active_sock:
            try:
                raw_sock.close()
            except OSError:
                pass


def check_socks5_proxy(
    proxy_host: str,
    proxy: ProxyEntry,
    echo_url: str,
    timeout: float = 8.0,
    *,
    tls_context: ssl.SSLContext | None = None,
) -> tuple[str | None, str | None, bool]:
    """Probe a SOCKS5 proxy (RFC 1928 + RFC 1929) and return (observed_ip, error, is_proxy_auth_error)."""
    try:
        scheme, host, port, path, host_header, _connect_target = _parse_echo_url(echo_url)
    except ValueError as exc:
        return None, str(exc), False

    try:
        host_bytes = host.encode("idna")
    except UnicodeError as exc:
        return None, f"Invalid echo hostname {host!r}: {exc}", False
    if len(host_bytes) > 255:
        return None, f"Echo hostname too long for SOCKS5: {host!r}", False

    has_auth = proxy.has_auth
    user_bytes = b""
    pass_bytes = b""
    if has_auth:
        user_bytes = proxy.username.encode("utf-8")
        pass_bytes = proxy.password.encode("utf-8")
        if len(user_bytes) > 255 or len(pass_bytes) > 255:
            return None, "SOCKS5 credentials exceed 255 bytes", True

    raw_sock: socket.socket | None = None
    active_sock: socket.socket | None = None
    try:
        raw_sock = socket.create_connection((proxy_host, proxy.port), timeout=timeout)
        active_sock = raw_sock
        raw_sock.settimeout(timeout)

        if has_auth:
            # RFC 1928 greeting: VER=5, NMETHODS=1, METHOD=2 (username/password)
            raw_sock.sendall(b"\x05\x01\x02")
            greeting_reply = _recv_exact(raw_sock, 2)
            ver, method = greeting_reply[0], greeting_reply[1]
            if ver != 5:
                return None, f"Invalid SOCKS5 greeting version: {ver}", False
            if method == 0xFF:
                return None, "SOCKS5 proxy rejected authentication methods (0xFF)", True
            if method != 2:
                return None, f"Unsupported SOCKS5 auth method selected: {method}", False

            # RFC 1929 username/password subnegotiation
            auth_req = (
                bytes([0x01, len(user_bytes)])
                + user_bytes
                + bytes([len(pass_bytes)])
                + pass_bytes
            )
            raw_sock.sendall(auth_req)
            auth_reply = _recv_exact(raw_sock, 2)
            auth_ver, auth_status = auth_reply[0], auth_reply[1]
            if auth_ver != 1:
                return None, f"Invalid SOCKS5 auth reply version: {auth_ver}", False
            if auth_status != 0:
                return None, f"SOCKS5 authentication failed (status {auth_status})", True
        else:
            # RFC 1928 greeting: VER=5, NMETHODS=1, METHOD=0 (no authentication required)
            raw_sock.sendall(b"\x05\x01\x00")
            greeting_reply = _recv_exact(raw_sock, 2)
            ver, method = greeting_reply[0], greeting_reply[1]
            if ver != 5:
                return None, f"Invalid SOCKS5 greeting version: {ver}", False
            if method == 0xFF:
                return None, "SOCKS5 proxy rejected authentication methods (0xFF)", True
            if method != 0:
                return None, f"Unsupported SOCKS5 auth method selected: {method}", False

        # RFC 1928 CONNECT request with ATYP=0x03 (domain name)
        connect_req = (
            b"\x05\x01\x00\x03"
            + bytes([len(host_bytes)])
            + host_bytes
            + port.to_bytes(2, "big")
        )
        raw_sock.sendall(connect_req)
        connect_hdr = _recv_exact(raw_sock, 4)
        rep_ver, rep, _rsv, atyp = connect_hdr[0], connect_hdr[1], connect_hdr[2], connect_hdr[3]
        if rep_ver != 5:
            return None, f"Invalid SOCKS5 connect reply version: {rep_ver}", False

        if atyp == 0x01:
            _recv_exact(raw_sock, 4)
        elif atyp == 0x04:
            _recv_exact(raw_sock, 16)
        elif atyp == 0x03:
            dom_len = _recv_exact(raw_sock, 1)[0]
            _recv_exact(raw_sock, dom_len)
        else:
            return None, f"Unsupported SOCKS5 reply ATYP: {atyp}", False
        _recv_exact(raw_sock, 2)

        if rep != 0:
            return None, f"SOCKS5 CONNECT failed (rep={rep})", False

        if scheme == "https":
            context = tls_context if tls_context is not None else ssl.create_default_context()
            active_sock = context.wrap_socket(raw_sock, server_hostname=host)
            active_sock.settimeout(timeout)

        return _send_http_get_and_read(
            active_sock,
            target=path,
            host_header=host_header,
            proxy_auth_token=None,
        )
    except (TimeoutError, socket.timeout, ssl.SSLError, EOFError, OSError, ValueError) as exc:
        return None, _format_socket_error(exc, timeout), False
    finally:
        if active_sock is not None:
            try:
                active_sock.close()
            except OSError:
                pass
        if raw_sock is not None and raw_sock is not active_sock:
            try:
                raw_sock.close()
            except OSError:
                pass


def check_single_proxy(
    proxy: ProxyEntry,
    *,
    proxy_host: str = "127.0.0.1",
    echo_endpoints: Sequence[str] = DEFAULT_ECHO_ENDPOINTS,
    timeout: float = 8.0,
    tls_context: ssl.SSLContext | None = None,
) -> CheckResult:
    """Probe a single HTTP or SOCKS5 proxy across echo_endpoints and verify exit IPv6."""
    t0 = time.perf_counter()
    if not echo_endpoints:
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return CheckResult(
            port=proxy.port,
            protocol=proxy.protocol,
            expected_ipv6=proxy.ipv6,
            observed_ipv6=None,
            ok=False,
            latency_ms=latency_ms,
            error="No echo endpoints configured",
        )

    probe_fn = check_http_proxy if proxy.protocol == "http" else check_socks5_proxy
    expected_addr = ipaddress.IPv6Address(proxy.ipv6)
    last_error = "All echo endpoints failed"

    for endpoint in echo_endpoints:
        observed_raw, err, is_auth_error = probe_fn(
            proxy_host,
            proxy,
            endpoint,
            timeout,
            tls_context=tls_context,
        )
        if is_auth_error:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return CheckResult(
                port=proxy.port,
                protocol=proxy.protocol,
                expected_ipv6=proxy.ipv6,
                observed_ipv6=None,
                ok=False,
                latency_ms=latency_ms,
                error=err or "Proxy authentication failed",
            )
        if err is not None or observed_raw is None:
            last_error = err or "Echo request failed"
            continue

        try:
            observed_addr = ipaddress.IPv6Address(observed_raw.strip())
        except ValueError:
            last_error = f"Invalid IPv6 response from {endpoint}: {observed_raw.strip()!r}"
            continue

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        matched = observed_addr == expected_addr
        error_msg = (
            None
            if matched
            else f"IPv6 mismatch: expected {expected_addr}, observed {observed_addr}"
        )
        return CheckResult(
            port=proxy.port,
            protocol=proxy.protocol,
            expected_ipv6=proxy.ipv6,
            observed_ipv6=str(observed_addr),
            ok=matched,
            latency_ms=latency_ms,
            error=error_msg,
        )

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return CheckResult(
        port=proxy.port,
        protocol=proxy.protocol,
        expected_ipv6=proxy.ipv6,
        observed_ipv6=None,
        ok=False,
        latency_ms=latency_ms,
        error=last_error,
    )


def check_proxies(
    proxies: Sequence[ProxyEntry],
    *,
    proxy_host: str = "127.0.0.1",
    echo_endpoints: Sequence[str] = DEFAULT_ECHO_ENDPOINTS,
    max_workers: int = 25,
    timeout: float = 8.0,
    tls_context: ssl.SSLContext | None = None,
) -> list[CheckResult]:
    """Probe multiple proxies concurrently with a bounded thread pool, preserving input order."""
    if not proxies:
        return []
    worker_count = min(max(1, max_workers), max(1, len(proxies)))
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = [
            executor.submit(
                check_single_proxy,
                proxy,
                proxy_host=proxy_host,
                echo_endpoints=echo_endpoints,
                timeout=timeout,
                tls_context=tls_context,
            )
            for proxy in proxies
        ]
        return [future.result() for future in futures]
