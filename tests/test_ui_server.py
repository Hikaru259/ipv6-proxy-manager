"""Unit tests for Web UI authentication, signed sessions, rate limiting, and TLS."""

from __future__ import annotations

from http.cookiejar import CookieJar
import json
from pathlib import Path
import re
import socket
import socketserver
import ssl
import sys
import tempfile
import threading
import unittest
from unittest import mock
import urllib.error
import urllib.request

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ipv6proxy.models import AppConfig
from ipv6proxy.network import IP_NONLOCAL_BIND_PROC, IPV6_DISABLE_PROC, NF_CONNTRACK_MAX_PROC
from ipv6proxy.runner import CommandResult, FakeRunner
from ipv6proxy.service import ProxyManager
from ipv6proxy.store import JsonStore
from ipv6proxy.ui_auth import (
    COOKIE_NAME,
    MIN_ADMIN_PASSWORD_LEN,
    PBKDF2_ITERATIONS,
    SESSION_TTL_SECONDS,
    LoginRateLimiter,
    UiAuthManager,
    UiAuthNotConfiguredError,
    build_tls_context,
    ensure_self_signed_cert,
)
from ipv6proxy.ui_server import MAX_BODY_BYTES, ProxyUiServer, create_ui_server


class TestUiAuthManager(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name)
        self.store = JsonStore(
            config_path=self.root / "config.json",
            state_path=self.root / "state.json",
            ui_auth_path=self.root / "ui_auth.json",
        )
        self.auth = UiAuthManager(self.store)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_unconfigured_raises_and_is_configured_false(self) -> None:
        self.assertFalse(self.auth.is_configured())
        with self.assertRaises(UiAuthNotConfiguredError):
            self.auth.get_username()
        with self.assertRaises(UiAuthNotConfiguredError):
            self.auth.verify_credentials("admin", "supersecret123")
        with self.assertRaises(UiAuthNotConfiguredError):
            self.auth.create_session_token("admin")
        self.assertIsNone(self.auth.verify_session_token("admin:9999999999:csrf:sig"))

    def test_short_or_invalid_credentials_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.auth.set_admin_credentials("admin", "short1234")
        with self.assertRaises(ValueError):
            self.auth.set_admin_credentials("bad:user", "validpassword123")
        self.assertFalse(self.auth.is_configured())

    def test_pbkdf2_storage_never_plaintext_and_verify_pass_fail(self) -> None:
        password = "CorrectHorseBattery1"
        self.assertGreaterEqual(len(password), MIN_ADMIN_PASSWORD_LEN)
        self.auth.set_admin_credentials("admin_user", password)
        self.assertTrue(self.auth.is_configured())
        self.assertEqual(self.auth.get_username(), "admin_user")

        raw_text = self.store.ui_auth_path.read_text(encoding="utf-8")
        self.assertNotIn(password, raw_text)
        data = json.loads(raw_text)
        self.assertEqual(data["username"], "admin_user")
        self.assertEqual(data["iterations"], PBKDF2_ITERATIONS)
        self.assertEqual(len(bytes.fromhex(data["salt_hex"])), 16)
        self.assertEqual(len(bytes.fromhex(data["session_secret_hex"])), 32)
        self.assertTrue(bytes.fromhex(data["password_hash_hex"]))

        self.assertTrue(self.auth.verify_credentials("admin_user", password))
        self.assertFalse(self.auth.verify_credentials("admin_user", "WrongPassword123"))
        self.assertFalse(self.auth.verify_credentials("other_user", password))

    def test_corrupt_or_incomplete_auth_file_is_not_configured(self) -> None:
        self.store.ui_auth_path.write_text("{not-json", encoding="utf-8")
        self.assertFalse(self.auth.is_configured())

        self.store.save_raw_json(
            self.store.ui_auth_path,
            {"username": "admin", "salt_hex": "zz", "iterations": 1000},
        )
        self.assertFalse(self.auth.is_configured())

    def test_session_signing_expiry_tampering_and_password_rotation(self) -> None:
        self.auth.set_admin_credentials("admin", "InitialPassword99")
        token, csrf_token = self.auth.create_session_token("admin", now=1000.0)

        verified = self.auth.verify_session_token(token, now=1005.0)
        self.assertIsNotNone(verified)
        assert verified is not None
        self.assertEqual(verified["username"], "admin")
        self.assertEqual(verified["exp"], 1000 + SESSION_TTL_SECONDS)
        self.assertEqual(verified["csrf_token"], csrf_token)

        # Tampered signature or payload must fail.
        parts = token.split(":")
        tampered_sig = f"{parts[0]}:{parts[1]}:{parts[2]}:{'0' * len(parts[3])}"
        tampered_user = f"other:{parts[1]}:{parts[2]}:{parts[3]}"
        self.assertIsNone(self.auth.verify_session_token(tampered_sig, now=1005.0))
        self.assertIsNone(self.auth.verify_session_token(tampered_user, now=1005.0))
        self.assertIsNone(self.auth.verify_session_token("malformed", now=1005.0))

        # Expiry enforced strictly at now >= exp.
        self.assertIsNotNone(
            self.auth.verify_session_token(token, now=float(1000 + SESSION_TTL_SECONDS - 1))
        )
        self.assertIsNone(
            self.auth.verify_session_token(token, now=float(1000 + SESSION_TTL_SECONDS))
        )

        # Changing password rotates session_secret and invalidates prior sessions.
        self.auth.set_admin_credentials("admin", "RotatedPassword99")
        self.assertIsNone(self.auth.verify_session_token(token, now=1005.0))
        new_token, _ = self.auth.create_session_token("admin", now=1006.0)
        self.assertIsNotNone(self.auth.verify_session_token(new_token, now=1007.0))

    def test_csrf_and_cookie_formatting(self) -> None:
        self.auth.set_admin_credentials("admin", "ValidPassword123")
        token, csrf_token = self.auth.create_session_token("admin", now=2000.0)
        session = self.auth.verify_session_token(token, now=2001.0)
        assert session is not None

        self.assertTrue(self.auth.verify_csrf(session, csrf_token))
        self.assertFalse(self.auth.verify_csrf(session, csrf_token + "x"))
        self.assertFalse(self.auth.verify_csrf(session, None))
        self.assertFalse(self.auth.verify_csrf(session, ""))
        self.assertFalse(self.auth.verify_csrf({}, csrf_token))

        secure_cookie = self.auth.format_session_cookie(token, secure=True, max_age=3600)
        self.assertEqual(
            secure_cookie,
            f"{COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=3600; Secure",
        )
        plain_cookie = self.auth.format_session_cookie(token, secure=False, max_age=0)
        self.assertEqual(
            plain_cookie,
            f"{COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
        )


class TestLoginRateLimiter(unittest.TestCase):
    def test_sliding_window_lockout_unlock_and_reset(self) -> None:
        limiter = LoginRateLimiter(
            max_failures=5,
            window_seconds=60,
            lockout_seconds=300,
            max_tracked_ips=128,
        )
        ip = "203.0.113.10"

        for attempt in range(4):
            allowed, retry_after = limiter.check_allowed(ip, now=100.0 + attempt)
            self.assertTrue(allowed)
            self.assertEqual(retry_after, 0)
            locked, lock_retry = limiter.record_failure(ip, now=100.0 + attempt)
            self.assertFalse(locked)
            self.assertEqual(lock_retry, 0)

        # 5th failure triggers 300s lockout.
        locked_5, retry_5 = limiter.record_failure(ip, now=104.0)
        self.assertTrue(locked_5)
        self.assertEqual(retry_5, 300)

        allowed_after_5, retry_check = limiter.check_allowed(ip, now=104.0)
        self.assertFalse(allowed_after_5)
        self.assertGreater(retry_check, 0)

        # 6th failure while locked still reports locked with retry_after > 0.
        locked_6, retry_6 = limiter.record_failure(ip, now=110.0)
        self.assertTrue(locked_6)
        self.assertGreater(retry_6, 0)

        # Still locked before 300s elapses, unlocked at 104 + 300 = 404.
        self.assertEqual(limiter.check_allowed(ip, now=403.0), (False, 1))
        self.assertEqual(limiter.check_allowed(ip, now=404.0), (True, 0))

        # Success clears prior failure count.
        for offset in range(4):
            limiter.record_failure(ip, now=500.0 + offset)
        limiter.record_success(ip)
        locked_after_reset, _ = limiter.record_failure(ip, now=505.0)
        self.assertFalse(locked_after_reset)

    def test_sliding_window_expiration_and_bounded_map_size(self) -> None:
        limiter = LoginRateLimiter(
            max_failures=5,
            window_seconds=60,
            lockout_seconds=300,
            max_tracked_ips=10,
        )
        ip = "198.51.100.2"
        for i in range(4):
            limiter.record_failure(ip, now=10.0 + i)
        # Advance beyond 60s window so earlier 4 failures expire.
        locked, _ = limiter.record_failure(ip, now=80.0)
        self.assertFalse(locked)

        # Recording many distinct IPs stays bounded at max_tracked_ips.
        for idx in range(50):
            limiter.record_failure(f"192.0.2.{idx}", now=100.0 + idx)
        self.assertLessEqual(len(limiter._entries), 10)


class TestTlsHelpers(unittest.TestCase):
    def test_ensure_self_signed_cert_commands_and_san(self) -> None:
        runner = FakeRunner()
        cert_path = "/etc/ipv6proxy/ui.crt"
        key_path = "/etc/ipv6proxy/ui.key"

        ensure_self_signed_cert(
            runner,
            cert_path,
            key_path,
            public_ipv4="203.0.113.55",
        )
        self.assertEqual(len(runner.commands), 2)
        openssl_cmd, stdin_data = runner.commands[0]
        self.assertIsNone(stdin_data)
        self.assertEqual(
            openssl_cmd,
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-sha256",
                "-days",
                "825",
                "-nodes",
                "-keyout",
                key_path,
                "-out",
                cert_path,
                "-subj",
                "/CN=ipv6proxy",
                "-addext",
                "subjectAltName=IP:127.0.0.1,DNS:localhost,IP:203.0.113.55",
            ],
        )
        chmod_cmd, _ = runner.commands[1]
        self.assertEqual(chmod_cmd, ["chmod", "600", key_path])

        # Localhost/empty/invalid public_ipv4 must not duplicate 127.0.0.1 or add bad SAN.
        runner_local = FakeRunner()
        ensure_self_signed_cert(
            runner_local,
            cert_path,
            key_path,
            public_ipv4="127.0.0.1",
        )
        self.assertEqual(
            runner_local.commands[0][0][-1],
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        )

        # Existing cert+key skips generation unless force=True.
        existing_runner = FakeRunner(files={cert_path: "CERT", key_path: "KEY"})
        ensure_self_signed_cert(existing_runner, cert_path, key_path)
        self.assertEqual(existing_runner.commands, [])
        ensure_self_signed_cert(existing_runner, cert_path, key_path, force=True)
        self.assertEqual(len(existing_runner.commands), 2)

    def test_build_tls_context_tls_v1_2_without_wrap_socket(self) -> None:
        fake_ctx = mock.MagicMock(spec=ssl.SSLContext)
        with mock.patch("ipv6proxy.ui_auth.ssl.SSLContext", return_value=fake_ctx) as mock_cls:
            ctx = build_tls_context("/etc/ipv6proxy/ui.crt", "/etc/ipv6proxy/ui.key")

        mock_cls.assert_called_once_with(ssl.PROTOCOL_TLS_SERVER)
        self.assertIs(ctx, fake_ctx)
        self.assertEqual(fake_ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
        fake_ctx.load_cert_chain.assert_called_once_with(
            certfile="/etc/ipv6proxy/ui.crt",
            keyfile="/etc/ipv6proxy/ui.key",
        )
        ui_auth_src = (ROOT_DIR / "src" / "ipv6proxy" / "ui_auth.py").read_text(encoding="utf-8")
        self.assertNotIn("wrap_socket", ui_auth_src)
        self.assertNotIn("utcnow", ui_auth_src)


# Static self-signed ECDSA P-256 test certificate (SAN: localhost, echo.test, 127.0.0.1; 2020-2120).
_TEST_CERT_PEM = """-----BEGIN CERTIFICATE-----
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

_TEST_KEY_PEM = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg3Q/SxhZnmgqOum2L
f9UFeDseVwxMi5aAr17Z1qM6EkKhRANCAATHMCWLwXnLqPqSDzf8SPBzZ66BjCqR
ojqcxRIbjzCpwqSCr6TVGVLC2A5Ie0AatlI3PQaAgz0SbWxrKNRfBMwt
-----END PRIVATE KEY-----
"""


class _MockHttpProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, expected_ipv6: str = "2001:db8:1:2::99") -> None:
        self.expected_ipv6 = expected_ipv6
        super().__init__(("127.0.0.1", 0), _MockHttpProxyHandler)


class _MockHttpProxyHandler(socketserver.BaseRequestHandler):
    server: _MockHttpProxyServer

    def handle(self) -> None:
        buf = bytearray()
        while len(buf) < 65536:
            chunk = self.request.recv(1024)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\r\n\r\n" in buf:
                break
        body = self.server.expected_ipv6.encode("utf-8")
        resp = (
            b"HTTP/1.0 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
            + body
        )
        self.request.sendall(resp)


def _build_ui_test_runner() -> FakeRunner:
    runner = FakeRunner(
        binaries={"ip", "ndppd", "curl", "openssl", "ufw"},
        files={
            IP_NONLOCAL_BIND_PROC: "1\n",
            IPV6_DISABLE_PROC: "0\n",
            NF_CONNTRACK_MAX_PROC: "65536\n",
            "/etc/default/ufw": "IPV6=yes\n",
            "/proc/meminfo": (
                "MemTotal:        2048000 kB\n"
                "MemFree:          512000 kB\n"
                "MemAvailable:    1024000 kB\n"
            ),
        },
    )
    runner.add_response(["systemctl", "is-active", "ssh.socket"], CommandResult(3, "inactive\n", ""))
    runner.add_response(["ss", "-tlnp"], CommandResult(0, "", ""))
    runner.add_response(["sshd", "-T"], CommandResult(0, "port 22\n", ""))
    runner.add_response(["ufw", "status"], CommandResult(0, "Status: active\n", ""))
    runner.add_response(["ufw", "status", "numbered"], CommandResult(0, "Status: active\n", ""))
    runner.add_response(["systemctl", "is-active", "3proxy"], CommandResult(0, "active\n", ""))
    runner.add_response(["systemctl", "is-active", "ndppd"], CommandResult(0, "active\n", ""))
    runner.add_response(["systemctl", "is-active", "ipv6proxy-ui"], CommandResult(0, "active\n", ""))
    runner.add_response(["systemctl", "is-active", "ipv6proxy-net"], CommandResult(0, "active\n", ""))
    runner.add_response(
        ["systemctl", "show", "-p", "MemoryCurrent", "--value", "3proxy"],
        CommandResult(0, str(24 * 1024 * 1024) + "\n", ""),
    )
    runner.add_response(
        ["systemctl", "show", "-p", "MemoryCurrent", "--value", "ndppd"],
        CommandResult(0, str(3 * 1024 * 1024) + "\n", ""),
    )
    runner.add_response(
        ["systemctl", "show", "-p", "MemoryCurrent", "--value", "ipv6proxy-ui"],
        CommandResult(0, str(18 * 1024 * 1024) + "\n", ""),
    )
    runner.add_response(
        ["systemctl", "show", "-p", "MemoryCurrent", "--value", "ipv6proxy-net"],
        CommandResult(0, "[not set]\n", ""),
    )
    return runner


class TestProxyUiServerIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name)
        self.store = JsonStore(
            config_path=self.root / "config.json",
            state_path=self.root / "state.json",
            ui_auth_path=self.root / "ui_auth.json",
        )
        self.runner = _build_ui_test_runner()
        self.auth = UiAuthManager(self.store)
        self.manager = ProxyManager(
            self.runner,
            self.store,
            self.auth,
            cert_path=self.root / "ui.crt",
            key_path=self.root / "ui.key",
            cfg_path=str(self.root / "3proxy.cfg"),
        )
        self._servers: list[tuple[socketserver.BaseServer, threading.Thread]] = []

    def tearDown(self) -> None:
        for server, thread in reversed(self._servers):
            server.shutdown()
            server.server_close()
            thread.join(timeout=5.0)
        self._tmpdir.cleanup()

    def _start_bg(self, server: socketserver.BaseServer) -> threading.Thread:
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        thread.start()
        self._servers.append((server, thread))
        return thread

    def _configure_auth_and_network(self, echo_port: int = 9999) -> None:
        self.auth.set_admin_credentials("admin", "AdminSecret123")
        config = AppConfig(
            interface="ens3",
            bind_ipv4="127.0.0.1",
            public_ipv4="198.51.100.77",
            primary_ipv6="2001:db8:1:2::10",
            subnet_cidr="2001:db8:1:2::/64",
            gateway_ipv6="fe80::1",
            routing_mode="local-route-ndppd",
            echo_endpoints=[f"http://127.0.0.1:{echo_port}/ip"],
            ui_enabled=True,
            ui_bind="127.0.0.1",
            ui_port=8443,
            ui_tls=False,
        )
        self.store.save_config(config)

    @staticmethod
    def _request(
        opener: urllib.request.OpenerDirector,
        url: str,
        *,
        method: str = "GET",
        json_body: dict | None = None,
        raw_body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        req_headers = dict(headers or {})
        data: bytes | None = raw_body
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        try:
            with opener.open(req, timeout=5.0) as resp:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, resp_headers, resp.read()
        except urllib.error.HTTPError as err:
            resp_headers = {k.lower(): v for k, v in err.headers.items()}
            body = err.read()
            err.close()
            return err.code, resp_headers, body

    def test_refuses_to_start_without_configured_auth(self) -> None:
        self.assertFalse(self.auth.is_configured())
        with self.assertRaises(UiAuthNotConfiguredError):
            create_ui_server(self.manager, host="127.0.0.1", port=0, tls=False)
        with self.assertRaises(UiAuthNotConfiguredError):
            ProxyUiServer(("127.0.0.1", 0), self.manager)

    def test_html_self_contained_security_headers_and_unauth_api_rejected(self) -> None:
        self._configure_auth_and_network()
        server = create_ui_server(self.manager, host="127.0.0.1", port=0, tls=False)
        self._start_bg(server)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        opener = urllib.request.build_opener()

        status, headers, body = self._request(opener, f"{base}/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers.get("content-type", ""))
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(
            headers.get("content-security-policy"),
            "default-src 'self' 'unsafe-inline'",
        )
        self.assertEqual(headers.get("referrer-policy"), "no-referrer")

        html = body.decode("utf-8")
        self.assertNotIn("http://", html.lower())
        self.assertNotIn("https://", html.lower())
        self.assertIsNone(re.search(r"<(script|link)\b[^>]+src=|href=", html, re.IGNORECASE))

        api_status, api_headers, _ = self._request(opener, f"{base}/api/proxies")
        self.assertEqual(api_status, 401)
        self.assertEqual(api_headers.get("cache-control"), "no-store")

    def test_full_authenticated_lifecycle_csrf_and_live_check(self) -> None:
        mock_proxy = _MockHttpProxyServer()
        self._start_bg(mock_proxy)
        mock_proxy_port = mock_proxy.server_address[1]

        self._configure_auth_and_network(echo_port=mock_proxy_port)
        server = create_ui_server(self.manager, host="127.0.0.1", port=0, tls=False)
        self._start_bg(server)
        base = f"http://127.0.0.1:{server.server_address[1]}"

        jar = CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

        # 1. Login
        st, login_hdrs, login_raw = self._request(
            opener,
            f"{base}/api/login",
            method="POST",
            json_body={"username": "admin", "password": "AdminSecret123"},
        )
        self.assertEqual(st, 200)
        login_data = json.loads(login_raw.decode("utf-8"))
        self.assertTrue(login_data["ok"])
        self.assertEqual(login_data["username"], "admin")
        csrf_token = login_data["csrf_token"]
        self.assertTrue(csrf_token)
        self.assertIn("HttpOnly", login_hdrs.get("set-cookie", ""))
        self.assertIn("SameSite=Strict", login_hdrs.get("set-cookie", ""))

        # 2. Status preserves csrf_token for page reloads
        st, status_hdrs, status_raw = self._request(opener, f"{base}/api/status")
        self.assertEqual(st, 200)
        self.assertEqual(status_hdrs.get("cache-control"), "no-store")
        status_data = json.loads(status_raw.decode("utf-8"))
        self.assertTrue(status_data["authenticated"])
        self.assertEqual(status_data["username"], "admin")
        self.assertEqual(status_data["csrf_token"], csrf_token)

        # 3. Create 1 HTTP proxy bound to mock_proxy_port
        st, _, create_raw = self._request(
            opener,
            f"{base}/api/proxies/create",
            method="POST",
            json_body={
                "count": 1,
                "start_port": mock_proxy_port,
                "protocol": "http",
                "auth_mode": "shared",
                "shared_user": "userone",
                "shared_pass": "PassSecret99",
            },
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st, 200)
        create_data = json.loads(create_raw.decode("utf-8"))
        self.assertEqual(create_data["total"], 1)
        created_proxy = create_data["created"][0]
        self.assertEqual(created_proxy["port"], mock_proxy_port)
        assigned_ipv6 = created_proxy["ipv6"]
        mock_proxy.expected_ipv6 = assigned_ipv6

        # 4. List proxies (masked vs ?reveal=1)
        st, _, masked_raw = self._request(opener, f"{base}/api/proxies")
        self.assertEqual(st, 200)
        masked_data = json.loads(masked_raw.decode("utf-8"))
        self.assertEqual(masked_data["public_ipv4"], "198.51.100.77")
        self.assertEqual(masked_data["proxies"][0]["password"], "********")

        st, _, revealed_raw = self._request(opener, f"{base}/api/proxies?reveal=1")
        self.assertEqual(st, 200)
        revealed_data = json.loads(revealed_raw.decode("utf-8"))
        self.assertEqual(revealed_data["proxies"][0]["password"], "PassSecret99")

        # 5. Export text/plain
        st, exp_hdrs, exp_raw = self._request(opener, f"{base}/api/proxies/export")
        self.assertEqual(st, 200)
        self.assertIn("text/plain", exp_hdrs.get("content-type", ""))
        self.assertIn('filename="ipv6-proxies.txt"', exp_hdrs.get("content-disposition", ""))
        self.assertEqual(
            exp_raw.decode("utf-8").strip(),
            f"198.51.100.77:{mock_proxy_port}:userone:PassSecret99",
        )

        # 6. Check proxy against local mock HTTP proxy
        st, _, check_raw = self._request(
            opener,
            f"{base}/api/proxies/check",
            method="POST",
            json_body={"ports": [mock_proxy_port], "timeout": 3.0},
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st, 200)
        check_data = json.loads(check_raw.decode("utf-8"))
        self.assertEqual(check_data["total"], 1)
        self.assertGreaterEqual(check_data["passed"], 1)
        self.assertEqual(check_data["failed"], 0)
        self.assertTrue(check_data["results"][0]["ok"])
        self.assertEqual(check_data["results"][0]["observed_ipv6"], assigned_ipv6)

        # 7. Rotate IPv6
        st, _, rot_raw = self._request(
            opener,
            f"{base}/api/proxies/rotate",
            method="POST",
            json_body={"ports": [mock_proxy_port]},
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st, 200)
        rot_data = json.loads(rot_raw.decode("utf-8"))
        self.assertNotEqual(rot_data["rotated"][0]["ipv6"], assigned_ipv6)

        # 8. Update credentials
        st, _, pwd_raw = self._request(
            opener,
            f"{base}/api/proxies/passwd",
            method="POST",
            json_body={
                "ports": [mock_proxy_port],
                "username": "usertwo",
                "password": "NewPassword77",
            },
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st, 200)
        pwd_data = json.loads(pwd_raw.decode("utf-8"))
        self.assertEqual(pwd_data["updated"][0]["username"], "usertwo")
        self.assertEqual(pwd_data["updated"][0]["password"], "NewPassword77")

        # 9. Missing or mismatched CSRF token -> 403
        st_missing, _, _ = self._request(
            opener,
            f"{base}/api/proxies/delete",
            method="POST",
            json_body={"ports": [mock_proxy_port]},
        )
        self.assertEqual(st_missing, 403)

        st_bad, _, _ = self._request(
            opener,
            f"{base}/api/proxies/delete",
            method="POST",
            json_body={"ports": [mock_proxy_port]},
            headers={"X-CSRF-Token": csrf_token + "tamper"},
        )
        self.assertEqual(st_bad, 403)

        # 10. Delete with valid CSRF -> 200
        st, _, del_raw = self._request(
            opener,
            f"{base}/api/proxies/delete",
            method="POST",
            json_body={"ports": [mock_proxy_port]},
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st, 200)
        del_data = json.loads(del_raw.decode("utf-8"))
        self.assertEqual(del_data["remaining"], 0)

        # 11. Logout clears session
        st, logout_hdrs, _ = self._request(
            opener,
            f"{base}/api/logout",
            method="POST",
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st, 200)
        self.assertIn("Max-Age=0", logout_hdrs.get("set-cookie", ""))
        st_after, _, _ = self._request(opener, f"{base}/api/status")
        self.assertEqual(st_after, 401)

    def test_rate_limit_lockout_and_oversized_body_413(self) -> None:
        self._configure_auth_and_network()
        limiter = LoginRateLimiter(max_failures=3, window_seconds=60.0, lockout_seconds=120.0)
        server = create_ui_server(
            self.manager,
            host="127.0.0.1",
            port=0,
            tls=False,
            rate_limiter=limiter,
        )
        self._start_bg(server)
        base = f"http://127.0.0.1:{server.server_address[1]}"

        jar = CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

        # Login first to get a valid session for the 413 test (before locking out IP).
        st, _, login_raw = self._request(
            opener,
            f"{base}/api/login",
            method="POST",
            json_body={"username": "admin", "password": "AdminSecret123"},
        )
        self.assertEqual(st, 200)
        csrf_token = json.loads(login_raw.decode("utf-8"))["csrf_token"]

        oversized_payload = b'{"username": "' + (b"a" * (MAX_BODY_BYTES + 100)) + b'"}'
        st_413, _, _ = self._request(
            opener,
            f"{base}/api/proxies/create",
            method="POST",
            raw_body=oversized_payload,
            headers={
                "Content-Type": "application/json",
                "X-CSRF-Token": csrf_token,
            },
        )
        self.assertEqual(st_413, 413)

        # Rapid bad logins trigger 429 with Retry-After header.
        anon = urllib.request.build_opener()
        for _ in range(2):
            st_bad, _, _ = self._request(
                anon,
                f"{base}/api/login",
                method="POST",
                json_body={"username": "admin", "password": "WrongPassword1"},
            )
            self.assertEqual(st_bad, 401)

        st_lock, hdrs_lock, _ = self._request(
            anon,
            f"{base}/api/login",
            method="POST",
            json_body={"username": "admin", "password": "WrongPassword1"},
        )
        self.assertEqual(st_lock, 429)
        self.assertGreater(int(hdrs_lock.get("retry-after", "0")), 0)

        st_blocked, hdrs_blocked, _ = self._request(
            anon,
            f"{base}/api/login",
            method="POST",
            json_body={"username": "admin", "password": "AdminSecret123"},
        )
        self.assertEqual(st_blocked, 429)
        self.assertGreater(int(hdrs_blocked.get("retry-after", "0")), 0)

    def test_tls_server_survives_non_tls_probe_and_no_deprecated_wrap_socket(self) -> None:
        ui_server_src = (ROOT_DIR / "src" / "ipv6proxy" / "ui_server.py").read_text(encoding="utf-8")
        self.assertNotIn("ssl.wrap_socket", ui_server_src)

        self._configure_auth_and_network()
        cert_file = self.root / "ui.crt"
        key_file = self.root / "ui.key"
        cert_file.write_text(_TEST_CERT_PEM, encoding="utf-8")
        key_file.write_text(_TEST_KEY_PEM, encoding="utf-8")

        server = create_ui_server(
            self.manager,
            host="127.0.0.1",
            port=0,
            tls=True,
            cert_path=cert_file,
            key_path=key_file,
        )
        self._start_bg(server)
        port = server.server_address[1]

        # Send a malformed plain-text HTTP probe to the TLS port.
        with socket.create_connection(("127.0.0.1", port), timeout=3.0) as raw:
            raw.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            try:
                raw.recv(1024)
            except OSError:
                pass

        # Subsequent valid HTTPS request must succeed immediately without stalling accept().
        client_ctx = ssl.create_default_context()
        client_ctx.check_hostname = False
        client_ctx.verify_mode = ssl.CERT_NONE
        https_opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=client_ctx))
        st, _, body = self._request(https_opener, f"https://127.0.0.1:{port}/")
        self.assertEqual(st, 200)
        self.assertIn(b"IPv6 Proxy Manager", body)

    def test_no_auth_lifecycle_masking_passwd_and_ipv6_exports(self) -> None:
        self._configure_auth_and_network()
        server = create_ui_server(self.manager, host="127.0.0.1", port=0, tls=False)
        self._start_bg(server)
        base = f"http://127.0.0.1:{server.server_address[1]}"

        jar = CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

        st, _, login_raw = self._request(
            opener,
            f"{base}/api/login",
            method="POST",
            json_body={"username": "admin", "password": "AdminSecret123"},
        )
        self.assertEqual(st, 200)
        csrf_token = json.loads(login_raw.decode("utf-8"))["csrf_token"]

        # Create 2 no-auth proxies (1 http, 1 socks5) even if UI passes empty or stale shared_user/pass.
        st, _, create_raw = self._request(
            opener,
            f"{base}/api/proxies/create",
            method="POST",
            json_body={
                "count": 2,
                "start_port": 12000,
                "protocol": "both",
                "auth_mode": "none",
                "shared_user": "ignored_user",
                "shared_pass": "",
            },
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st, 200)
        created = json.loads(create_raw.decode("utf-8"))["created"]
        self.assertEqual(len(created), 2)
        for item in created:
            self.assertEqual(item["username"], "")
            self.assertEqual(item["password"], "")

        # GET /api/proxies must include has_auth=False and keep empty password unmasked.
        for path in ("/api/proxies", "/api/proxies?reveal=1"):
            st, _, list_raw = self._request(opener, f"{base}{path}")
            self.assertEqual(st, 200)
            rows = json.loads(list_raw.decode("utf-8"))["proxies"]
            self.assertEqual(len(rows), 2)
            for row in rows:
                self.assertFalse(row["has_auth"])
                self.assertEqual(row["username"], "")
                self.assertEqual(row["password"], "")

        # Export formats for no-auth proxies.
        ipv6_0, ipv6_1 = created[0]["ipv6"], created[1]["ipv6"]
        st, _, exp_ipv6 = self._request(opener, f"{base}/api/proxies/export?fmt=ipv6")
        self.assertEqual(st, 200)
        self.assertEqual(exp_ipv6.decode("utf-8").splitlines(), [ipv6_0, ipv6_1])

        st, _, exp_v6_full = self._request(
            opener, f"{base}/api/proxies/export?fmt=ipv6:port:user:pass"
        )
        self.assertEqual(st, 200)
        self.assertEqual(
            exp_v6_full.decode("utf-8").splitlines(),
            [f"[{ipv6_0}]:12000", f"[{ipv6_1}]:12001"],
        )

        st, _, exp_v4 = self._request(
            opener, f"{base}/api/proxies/export?fmt=ip:port:user:pass"
        )
        self.assertEqual(st, 200)
        self.assertEqual(
            exp_v4.decode("utf-8").splitlines(),
            ["198.51.100.77:12000", "198.51.100.77:12001"],
        )

        st, _, exp_url = self._request(opener, f"{base}/api/proxies/export?fmt=url")
        self.assertEqual(st, 200)
        self.assertEqual(
            exp_url.decode("utf-8").splitlines(),
            ["http://198.51.100.77:12000", "socks5://198.51.100.77:12001"],
        )

        # Switch to shared auth via POST /api/proxies/passwd.
        st, _, pwd_shared_raw = self._request(
            opener,
            f"{base}/api/proxies/passwd",
            method="POST",
            json_body={
                "auth_mode": "shared",
                "username": "shared_u1",
                "password": "SharedPass99",
            },
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st, 200)
        self.assertEqual(len(json.loads(pwd_shared_raw.decode("utf-8"))["updated"]), 2)

        st, _, masked_raw = self._request(opener, f"{base}/api/proxies")
        self.assertEqual(st, 200)
        for row in json.loads(masked_raw.decode("utf-8"))["proxies"]:
            self.assertTrue(row["has_auth"])
            self.assertEqual(row["username"], "shared_u1")
            self.assertEqual(row["password"], "********")

        st, _, revealed_raw = self._request(opener, f"{base}/api/proxies?reveal=1")
        self.assertEqual(st, 200)
        for row in json.loads(revealed_raw.decode("utf-8"))["proxies"]:
            self.assertTrue(row["has_auth"])
            self.assertEqual(row["password"], "SharedPass99")

        st, _, exp_v6_auth = self._request(
            opener, f"{base}/api/proxies/export?fmt=ipv6:port:user:pass"
        )
        self.assertEqual(st, 200)
        self.assertEqual(
            exp_v6_auth.decode("utf-8").splitlines(),
            [
                f"[{ipv6_0}]:12000:shared_u1:SharedPass99",
                f"[{ipv6_1}]:12001:shared_u1:SharedPass99",
            ],
        )

        # Switch to random auth via POST /api/proxies/passwd.
        st, _, pwd_rand_raw = self._request(
            opener,
            f"{base}/api/proxies/passwd",
            method="POST",
            json_body={"auth_mode": "random"},
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st, 200)
        rand_updated = json.loads(pwd_rand_raw.decode("utf-8"))["updated"]
        self.assertNotEqual(rand_updated[0]["username"], rand_updated[1]["username"])

        # Switch back to no-auth via POST /api/proxies/passwd.
        st, _, pwd_none_raw = self._request(
            opener,
            f"{base}/api/proxies/passwd",
            method="POST",
            json_body={"auth_mode": "none"},
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st, 200)
        for item in json.loads(pwd_none_raw.decode("utf-8"))["updated"]:
            self.assertEqual(item["username"], "")
            self.assertEqual(item["password"], "")

        # Invalid auth_mode rejected with 400.
        st_bad, _, _ = self._request(
            opener,
            f"{base}/api/proxies/passwd",
            method="POST",
            json_body={"auth_mode": "invalid_mode"},
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st_bad, 400)

    def test_account_password_change_rotates_sessions(self) -> None:
        self._configure_auth_and_network()
        server = create_ui_server(self.manager, host="127.0.0.1", port=0, tls=False)
        self._start_bg(server)
        base = f"http://127.0.0.1:{server.server_address[1]}"

        jar_old = CookieJar()
        opener_old = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar_old))
        st, _, login_raw = self._request(
            opener_old,
            f"{base}/api/login",
            method="POST",
            json_body={"username": "admin", "password": "AdminSecret123"},
        )
        self.assertEqual(st, 200)
        csrf_old = json.loads(login_raw.decode("utf-8"))["csrf_token"]
        old_cookie_value = next(c.value for c in jar_old if c.name == COOKIE_NAME)

        # Wrong current password rejected with 400.
        st_wrong, _, _ = self._request(
            opener_old,
            f"{base}/api/account/password",
            method="POST",
            json_body={
                "current_password": "WrongCurrent123",
                "new_password": "NewAdminSecret99",
            },
            headers={"X-CSRF-Token": csrf_old},
        )
        self.assertEqual(st_wrong, 400)

        # Short new password rejected with 400.
        st_short, _, _ = self._request(
            opener_old,
            f"{base}/api/account/password",
            method="POST",
            json_body={
                "current_password": "AdminSecret123",
                "new_password": "short",
            },
            headers={"X-CSRF-Token": csrf_old},
        )
        self.assertEqual(st_short, 400)

        # Valid change rotates session secret, updates username, and returns new cookie & CSRF.
        st_ok, pwd_hdrs, pwd_raw = self._request(
            opener_old,
            f"{base}/api/account/password",
            method="POST",
            json_body={
                "current_password": "AdminSecret123",
                "new_password": "RotatedAdminPass99",
                "new_username": "superadmin",
            },
            headers={"X-CSRF-Token": csrf_old},
        )
        self.assertEqual(st_ok, 200)
        pwd_data = json.loads(pwd_raw.decode("utf-8"))
        self.assertTrue(pwd_data["ok"])
        self.assertEqual(pwd_data["username"], "superadmin")
        new_csrf = pwd_data["csrf_token"]
        self.assertNotEqual(new_csrf, csrf_old)
        self.assertIn("HttpOnly", pwd_hdrs.get("set-cookie", ""))

        # Old session cookie is rejected with 401.
        anon = urllib.request.build_opener()
        st_stale, _, _ = self._request(
            anon,
            f"{base}/api/status",
            headers={"Cookie": f"{COOKIE_NAME}={old_cookie_value}"},
        )
        self.assertEqual(st_stale, 401)

        # New cookie and CSRF work immediately on authenticated endpoints.
        st_status, _, status_raw = self._request(opener_old, f"{base}/api/status")
        self.assertEqual(st_status, 200)
        status_data = json.loads(status_raw.decode("utf-8"))
        self.assertEqual(status_data["username"], "superadmin")
        self.assertEqual(status_data["csrf_token"], new_csrf)

        # New credentials work for fresh login.
        jar_fresh = CookieJar()
        opener_fresh = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar_fresh))
        st_login, _, _ = self._request(
            opener_fresh,
            f"{base}/api/login",
            method="POST",
            json_body={"username": "superadmin", "password": "RotatedAdminPass99"},
        )
        self.assertEqual(st_login, 200)

    def test_network_setup_endpoint(self) -> None:
        self._configure_auth_and_network()
        self.runner.add_response(
            ["ip", "-6", "route", "show", "default"],
            CommandResult(
                0,
                "default via fe80::1 dev ens3 proto ra metric 1024 pref medium\n",
                "",
            ),
        )
        self.runner.add_response(
            ["ip", "-4", "-o", "addr", "show", "dev", "ens3", "scope", "global"],
            CommandResult(
                0,
                "2: ens3    inet 10.0.0.15/24 brd 10.0.0.255 scope global ens3\\ valid_lft forever\n",
                "",
            ),
        )
        self.runner.add_response(
            ["ip", "-6", "-o", "addr", "show", "dev", "ens3", "scope", "global"],
            CommandResult(
                0,
                "2: ens3    inet6 2001:db8:1:2::10/64 scope global \\ valid_lft forever\n",
                "",
            ),
        )
        self.runner.add_response(["curl", "-4"], CommandResult(0, "198.51.100.77\n", ""))

        server = create_ui_server(self.manager, host="127.0.0.1", port=0, tls=False)
        self._start_bg(server)
        base = f"http://127.0.0.1:{server.server_address[1]}"

        # Unauthenticated request rejected with 401.
        anon = urllib.request.build_opener()
        st_unauth, _, _ = self._request(
            anon,
            f"{base}/api/network/setup",
            method="POST",
            json_body={
                "primary_ipv6": "2604:6280:105:6c:218::1",
                "netmask": 80,
                "gateway_ipv6": "2604:6280:105:6c::1",
            },
        )
        self.assertEqual(st_unauth, 401)

        jar = CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        st_login, _, login_raw = self._request(
            opener,
            f"{base}/api/login",
            method="POST",
            json_body={"username": "admin", "password": "AdminSecret123"},
        )
        self.assertEqual(st_login, 200)
        csrf_token = json.loads(login_raw.decode("utf-8"))["csrf_token"]

        # Missing CSRF token rejected with 403.
        st_csrf, _, _ = self._request(
            opener,
            f"{base}/api/network/setup",
            method="POST",
            json_body={
                "primary_ipv6": "2604:6280:105:6c:218::1",
                "netmask": 80,
                "gateway_ipv6": "2604:6280:105:6c::1",
            },
        )
        self.assertEqual(st_csrf, 403)

        # Invalid payloads rejected with 400.
        invalid_payloads = [
            {"netmask": 80, "gateway_ipv6": "2604:6280:105:6c::1"},
            {"primary_ipv6": "", "netmask": 80, "gateway_ipv6": "2604:6280:105:6c::1"},
            {"primary_ipv6": "not-an-ipv6", "netmask": 80, "gateway_ipv6": "2604:6280:105:6c::1"},
            {"primary_ipv6": "2604:6280:105:6c:218::1", "gateway_ipv6": "2604:6280:105:6c::1"},
            {"primary_ipv6": "2604:6280:105:6c:218::1", "netmask": 128, "gateway_ipv6": "2604:6280:105:6c::1"},
            {"primary_ipv6": "2604:6280:105:6c:218::1", "netmask": 0, "gateway_ipv6": "2604:6280:105:6c::1"},
            {"primary_ipv6": "2604:6280:105:6c:218::1", "netmask": "abc", "gateway_ipv6": "2604:6280:105:6c::1"},
            {"primary_ipv6": "2604:6280:105:6c:218::1", "netmask": True, "gateway_ipv6": "2604:6280:105:6c::1"},
            {"primary_ipv6": "2604:6280:105:6c:218::1", "netmask": 80},
            {"primary_ipv6": "2604:6280:105:6c:218::1", "netmask": 80, "gateway_ipv6": "bad-gw"},
        ]
        for payload in invalid_payloads:
            st_bad, _, _ = self._request(
                opener,
                f"{base}/api/network/setup",
                method="POST",
                json_body=payload,
                headers={"X-CSRF-Token": csrf_token},
            )
            self.assertEqual(st_bad, 400, f"Expected 400 for payload {payload!r}")

        # Valid request computes subnet_cidr and delegates to manager.setup_network.
        with mock.patch.object(
            self.manager,
            "setup_network",
            wraps=self.manager.setup_network,
        ) as setup_spy:
            st_ok, _, ok_raw = self._request(
                opener,
                f"{base}/api/network/setup",
                method="POST",
                json_body={
                    "primary_ipv6": "2604:6280:105:6c:218::1",
                    "netmask": 80,
                    "gateway_ipv6": "2604:6280:105:6c::1",
                    "interface": "",
                },
                headers={"X-CSRF-Token": csrf_token},
            )
        self.assertEqual(st_ok, 200)
        ok_data = json.loads(ok_raw.decode("utf-8"))
        self.assertTrue(ok_data["ok"])
        self.assertEqual(
            ok_data["config"],
            {
                "interface": "ens3",
                "routing_mode": "local-route-ndppd",
                "bind_ipv4": "10.0.0.15",
                "public_ipv4": "198.51.100.77",
                "primary_ipv6": "2604:6280:105:6c:218::1",
                "gateway_ipv6": "2604:6280:105:6c::1",
                "subnet_cidr": "2604:6280:105:6c:218::/80",
            },
        )
        setup_spy.assert_called_once_with(
            subnet_cidr="2604:6280:105:6c:218::/80",
            gateway_ipv6="2604:6280:105:6c::1",
            interface=None,
            routing_mode=None,
            public_ipv4=None,
            bind_ipv4=None,
            primary_ipv6="2604:6280:105:6c:218::1",
            enable_ipv6_flag=True,
            probe_public_ipv4=True,
        )

        # Also supports /prefix embedded in primary_ipv6 and optional advanced overrides.
        with mock.patch.object(
            self.manager,
            "setup_network",
            wraps=self.manager.setup_network,
        ) as setup_spy_prefix:
            st_pref, _, pref_raw = self._request(
                opener,
                f"{base}/api/network/setup",
                method="POST",
                json_body={
                    "primary_ipv6": "2604:6280:105:6c:218:0:0:1/80",
                    "gateway_ipv6": "2604:6280:105:6c:0:0:0:1",
                    "interface": "eth0",
                    "routing_mode": "local-route",
                    "public_ipv4": "203.0.113.10",
                    "bind_ipv4": "10.0.0.20",
                },
                headers={"X-CSRF-Token": csrf_token},
            )
        self.assertEqual(st_pref, 200)
        pref_data = json.loads(pref_raw.decode("utf-8"))
        self.assertEqual(
            pref_data["config"],
            {
                "interface": "eth0",
                "routing_mode": "local-route",
                "bind_ipv4": "10.0.0.20",
                "public_ipv4": "203.0.113.10",
                "primary_ipv6": "2604:6280:105:6c:218::1",
                "gateway_ipv6": "2604:6280:105:6c::1",
                "subnet_cidr": "2604:6280:105:6c:218::/80",
            },
        )
        setup_spy_prefix.assert_called_once_with(
            subnet_cidr="2604:6280:105:6c:218::/80",
            gateway_ipv6="2604:6280:105:6c::1",
            interface="eth0",
            routing_mode="local-route",
            public_ipv4="203.0.113.10",
            bind_ipv4="10.0.0.20",
            primary_ipv6="2604:6280:105:6c:218::1",
            enable_ipv6_flag=True,
            probe_public_ipv4=True,
        )


if __name__ == "__main__":
    unittest.main()
