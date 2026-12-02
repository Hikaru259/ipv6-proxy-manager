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
    RESET_CODE_MAX_ATTEMPTS,
    RESET_CODE_TTL_SECONDS,
    SESSION_TTL_SECONDS,
    LoginRateLimiter,
    UiAuthManager,
    UiAuthNotConfiguredError,
    build_tls_context,
    ensure_self_signed_cert,
    send_smtp_email,
    validate_recovery_config,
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

    def test_recovery_config_validation_and_persistence(self) -> None:
        self.auth.set_admin_credentials("admin", "ValidPassword123")
        self.assertFalse(self.auth.is_recovery_configured())
        self.assertIsNone(self.auth.get_recovery_config())
        self.assertEqual(self.auth.get_username(), "admin")

        # Reject CRLF injection, invalid email, bad port, bad security mode.
        with self.assertRaises(ValueError):
            validate_recovery_config(
                {
                    "recovery_email": "admin@example.com\r\nBcc: evil@example.com",
                    "smtp_host": "smtp.example.com",
                    "smtp_port": 587,
                    "smtp_security": "starttls",
                }
            )
        with self.assertRaises(ValueError):
            validate_recovery_config(
                {
                    "recovery_email": "not-an-email",
                    "smtp_host": "smtp.example.com",
                    "smtp_port": 587,
                    "smtp_security": "starttls",
                }
            )
        with self.assertRaises(ValueError):
            validate_recovery_config(
                {
                    "recovery_email": "admin@example.com",
                    "smtp_host": "smtp.example.com",
                    "smtp_port": 70000,
                    "smtp_security": "starttls",
                }
            )
        with self.assertRaises(ValueError):
            validate_recovery_config(
                {
                    "recovery_email": "admin@example.com",
                    "smtp_host": "smtp.example.com",
                    "smtp_port": 587,
                    "smtp_security": "tls_magic",
                }
            )

        # Save recovery config; from_email defaults to smtp_username if valid email.
        saved = self.auth.set_recovery_config(
            {
                "recovery_email": "owner@example.com",
                "smtp_host": "smtp.example.com",
                "smtp_port": 587,
                "smtp_security": "starttls",
                "smtp_username": "mailer@example.com",
                "smtp_password": "smtp-secret-password",
            }
        )
        assert saved is not None
        self.assertTrue(self.auth.is_recovery_configured())
        self.assertNotIn("smtp_password", saved)
        self.assertTrue(saved["has_smtp_password"])
        self.assertEqual(saved["from_email"], "mailer@example.com")

        # Updating without smtp_password preserves existing secret; non-email username falls back to recovery_email.
        updated = self.auth.set_recovery_config(
            {
                "recovery_email": "owner@example.com",
                "smtp_host": "smtp.sendgrid.net",
                "smtp_port": 465,
                "smtp_security": "ssl",
                "smtp_username": "apikey",
                "smtp_password": "",
            }
        )
        assert updated is not None
        self.assertTrue(updated["has_smtp_password"])
        self.assertEqual(updated["from_email"], "owner@example.com")
        with_secret = self.auth.get_recovery_config(include_secret=True)
        assert with_secret is not None
        self.assertEqual(with_secret["smtp_password"], "smtp-secret-password")

        # Rotating admin credentials preserves recovery config and clears stale reset_token.
        code, ttl = self.auth.create_reset_code(now=1000.0)
        self.assertEqual(ttl, RESET_CODE_TTL_SECONDS)
        self.assertRegex(code, r"^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$")
        self.auth.set_admin_credentials("admin2", "BrandNewPass123")
        self.assertTrue(self.auth.is_recovery_configured())
        self.assertFalse(self.auth.verify_and_consume_reset_code(code, now=1010.0))

        # Clearing recovery removes both recovery and reset_token.
        self.auth.create_reset_code(now=2000.0)
        self.assertIsNone(self.auth.set_recovery_config(None))
        self.assertFalse(self.auth.is_recovery_configured())
        raw_record = json.loads(self.store.ui_auth_path.read_text(encoding="utf-8"))
        self.assertNotIn("recovery", raw_record)
        self.assertNotIn("reset_token", raw_record)

    def test_reset_code_normalization_expiry_and_attempt_lockout(self) -> None:
        self.auth.set_admin_credentials("admin", "ValidPassword123")
        code, ttl = self.auth.create_reset_code(now=5000.0)
        self.assertEqual(ttl, RESET_CODE_TTL_SECONDS)

        raw_record = json.loads(self.store.ui_auth_path.read_text(encoding="utf-8"))
        self.assertNotIn(code.replace("-", ""), json.dumps(raw_record))
        self.assertEqual(raw_record["reset_token"]["attempts"], 0)

        # Normalization accepts lowercase, spaces, no dash; single-use consumes token.
        lowercase_spaced = f" {code[:4].lower()} {code[5:].lower()} "
        self.assertTrue(self.auth.verify_and_consume_reset_code(lowercase_spaced, now=5100.0))
        self.assertFalse(self.auth.verify_and_consume_reset_code(code, now=5101.0))

        # Expiry rejects at now >= expires_at.
        expired_code, _ = self.auth.create_reset_code(now=6000.0)
        self.assertFalse(
            self.auth.verify_and_consume_reset_code(
                expired_code,
                now=float(6000 + RESET_CODE_TTL_SECONDS),
            )
        )

        # Wrong attempts up to RESET_CODE_MAX_ATTEMPTS deletes reset_token.
        locked_code, _ = self.auth.create_reset_code(now=7000.0)
        for _ in range(RESET_CODE_MAX_ATTEMPTS):
            self.assertFalse(self.auth.verify_and_consume_reset_code("WRNG-CODE", now=7010.0))
        self.assertFalse(self.auth.verify_and_consume_reset_code(locked_code, now=7015.0))

    def test_send_smtp_email_modes_and_header_injection_guard(self) -> None:
        base_cfg = {
            "recovery_email": "owner@example.com",
            "smtp_host": "smtp.example.com",
            "smtp_port": 587,
            "smtp_security": "starttls",
            "smtp_username": "bot@example.com",
            "smtp_password": "secret",
            "from_email": "bot@example.com",
        }
        with self.assertRaises(ValueError):
            send_smtp_email(
                base_cfg,
                to_email="owner@example.com",
                subject="Bad\nSubject",
                body_text="hello",
            )

        fake_smtp = mock.MagicMock()
        fake_smtp.__enter__.return_value = fake_smtp
        with mock.patch("ipv6proxy.ui_auth.smtplib.SMTP", return_value=fake_smtp) as mock_smtp:
            send_smtp_email(
                base_cfg,
                to_email="owner@example.com",
                subject="Reset Code",
                body_text="Code: ABCD-EFGH",
            )
        mock_smtp.assert_called_once_with("smtp.example.com", 587, timeout=15.0)
        fake_smtp.starttls.assert_called_once()
        fake_smtp.login.assert_called_once_with("bot@example.com", "secret")
        fake_smtp.send_message.assert_called_once()

        ssl_cfg = dict(base_cfg, smtp_port=465, smtp_security="ssl", smtp_username="", smtp_password="")
        fake_ssl = mock.MagicMock()
        fake_ssl.__enter__.return_value = fake_ssl
        with mock.patch("ipv6proxy.ui_auth.smtplib.SMTP_SSL", return_value=fake_ssl) as mock_ssl:
            send_smtp_email(
                ssl_cfg,
                to_email="owner@example.com",
                subject="SSL Test",
                body_text="hello",
            )
        mock_ssl.assert_called_once()
        fake_ssl.login.assert_not_called()
        fake_ssl.send_message.assert_called_once()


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

    def test_account_password_change_rotates_sessions_and_preserves_recovery(self) -> None:
        self._configure_auth_and_network()
        self.auth.set_recovery_config(
            {
                "recovery_email": "admin@example.com",
                "smtp_host": "smtp.example.com",
                "smtp_port": 587,
                "smtp_security": "starttls",
                "smtp_username": "mailer@example.com",
                "smtp_password": "MailPassword99",
            }
        )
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

        # Valid change rotates session secret, updates username, returns new cookie & CSRF, and preserves recovery.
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

        st_rec, _, rec_raw = self._request(opener_old, f"{base}/api/account/recovery")
        self.assertEqual(st_rec, 200)
        rec_data = json.loads(rec_raw.decode("utf-8"))
        self.assertTrue(rec_data["configured"])
        self.assertEqual(rec_data["recovery"]["recovery_email"], "admin@example.com")
        self.assertTrue(rec_data["recovery"]["has_smtp_password"])
        self.assertNotIn("smtp_password", rec_data["recovery"])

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

    def test_account_recovery_crud_and_test_email_endpoint(self) -> None:
        self._configure_auth_and_network()
        sent_emails: list[dict[str, object]] = []
        should_fail = {"flag": False}

        def fake_sender(cfg: dict, *, to_email: str, subject: str, body_text: str) -> None:
            if should_fail["flag"]:
                raise OSError("SMTP connection refused")
            sent_emails.append(
                {
                    "cfg": dict(cfg),
                    "to_email": to_email,
                    "subject": subject,
                    "body_text": body_text,
                }
            )

        server = create_ui_server(
            self.manager,
            host="127.0.0.1",
            port=0,
            tls=False,
            email_sender=fake_sender,
        )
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

        # Initially unconfigured.
        st_get0, _, get0_raw = self._request(opener, f"{base}/api/account/recovery")
        self.assertEqual(st_get0, 200)
        self.assertEqual(json.loads(get0_raw.decode("utf-8")), {"configured": False, "recovery": None})

        st_test0, _, _ = self._request(
            opener,
            f"{base}/api/account/recovery/test",
            method="POST",
            json_body={"lang": "en"},
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st_test0, 400)

        # Save recovery config; response never leaks smtp_password.
        st_save, _, save_raw = self._request(
            opener,
            f"{base}/api/account/recovery",
            method="POST",
            json_body={
                "recovery_email": "ops@example.com",
                "smtp_host": "smtp.example.com",
                "smtp_port": 587,
                "smtp_security": "starttls",
                "smtp_username": "noreply@example.com",
                "smtp_password": "SmtpSecretPassword",
            },
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st_save, 200)
        save_data = json.loads(save_raw.decode("utf-8"))
        self.assertTrue(save_data["configured"])
        self.assertTrue(save_data["recovery"]["has_smtp_password"])
        self.assertNotIn("smtp_password", save_data["recovery"])

        # Update without smtp_password preserves existing secret.
        st_upd, _, upd_raw = self._request(
            opener,
            f"{base}/api/account/recovery",
            method="POST",
            json_body={
                "recovery_email": "ops@example.com",
                "smtp_host": "mail.example.com",
                "smtp_port": 465,
                "smtp_security": "ssl",
                "smtp_username": "noreply@example.com",
                "smtp_password": "",
            },
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st_upd, 200)
        self.assertTrue(json.loads(upd_raw.decode("utf-8"))["recovery"]["has_smtp_password"])

        # Test email endpoint succeeds via injected sender and passes preserved password.
        st_test_ok, _, test_ok_raw = self._request(
            opener,
            f"{base}/api/account/recovery/test",
            method="POST",
            json_body={"lang": "en"},
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st_test_ok, 200)
        self.assertEqual(json.loads(test_ok_raw.decode("utf-8"))["to"], "ops@example.com")
        self.assertEqual(len(sent_emails), 1)
        self.assertEqual(sent_emails[0]["cfg"]["smtp_password"], "SmtpSecretPassword")
        self.assertIn("198.51.100.77", str(sent_emails[0]["body_text"]))

        # Test email endpoint returns 502 on SMTP failure.
        should_fail["flag"] = True
        st_test_fail, _, test_fail_raw = self._request(
            opener,
            f"{base}/api/account/recovery/test",
            method="POST",
            json_body={"lang": "vi"},
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st_test_fail, 502)
        self.assertIn("SMTP test failed", json.loads(test_fail_raw.decode("utf-8"))["error"])

        # Clear removes recovery config.
        st_clr, _, clr_raw = self._request(
            opener,
            f"{base}/api/account/recovery",
            method="POST",
            json_body={"clear": True},
            headers={"X-CSRF-Token": csrf_token},
        )
        self.assertEqual(st_clr, 200)
        self.assertEqual(
            json.loads(clr_raw.decode("utf-8")),
            {"ok": True, "configured": False, "recovery": None},
        )

    def test_forgot_and_reset_password_full_flow_anti_enumeration_and_lockout(self) -> None:
        self._configure_auth_and_network()
        sent_emails: list[dict[str, object]] = []
        fail_send = {"flag": False}

        def fake_sender(cfg: dict, *, to_email: str, subject: str, body_text: str) -> None:
            if fail_send["flag"]:
                raise RuntimeError("SMTP relay unavailable")
            sent_emails.append(
                {
                    "to_email": to_email,
                    "subject": subject,
                    "body_text": body_text,
                }
            )

        server = create_ui_server(
            self.manager,
            host="127.0.0.1",
            port=0,
            tls=False,
            email_sender=fake_sender,
        )
        self._start_bg(server)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        anon = urllib.request.build_opener()

        # 1. Unconfigured recovery status & forgot-password.
        st_rs0, _, rs0_raw = self._request(anon, f"{base}/api/auth/recovery-status")
        self.assertEqual(st_rs0, 200)
        self.assertEqual(json.loads(rs0_raw.decode("utf-8")), {"recovery_configured": False})

        st_fg0, _, fg0_raw = self._request(
            anon,
            f"{base}/api/auth/forgot-password",
            method="POST",
            json_body={"email": "owner@example.com"},
        )
        self.assertEqual(st_fg0, 400)
        self.assertFalse(json.loads(fg0_raw.decode("utf-8"))["recovery_configured"])

        # Configure recovery and keep an old logged-in session to verify invalidation after reset.
        self.auth.set_recovery_config(
            {
                "recovery_email": "Owner@Example.com",
                "smtp_host": "smtp.example.com",
                "smtp_port": 587,
                "smtp_security": "starttls",
                "smtp_username": "noreply@example.com",
                "smtp_password": "SmtpSecretPassword",
            }
        )
        old_jar = CookieJar()
        old_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(old_jar))
        st_old_login, _, _ = self._request(
            old_opener,
            f"{base}/api/login",
            method="POST",
            json_body={"username": "admin", "password": "AdminSecret123"},
        )
        self.assertEqual(st_old_login, 200)

        # 2. Configured status does not expose email or SMTP fields.
        st_rs1, _, rs1_raw = self._request(anon, f"{base}/api/auth/recovery-status")
        self.assertEqual(st_rs1, 200)
        self.assertEqual(json.loads(rs1_raw.decode("utf-8")), {"recovery_configured": True})

        # 3. Mismatched email returns generic 200 without sending email (anti-enumeration).
        st_mis, _, mis_raw = self._request(
            anon,
            f"{base}/api/auth/forgot-password",
            method="POST",
            json_body={"email": "attacker@example.com", "lang": "en"},
        )
        self.assertEqual(st_mis, 200)
        self.assertEqual(
            json.loads(mis_raw.decode("utf-8")),
            {"ok": True, "expires_in": RESET_CODE_TTL_SECONDS},
        )
        self.assertEqual(len(sent_emails), 0)

        # 4. SMTP failure on matching email returns 502 and clears reset_token.
        fail_send["flag"] = True
        st_smtp_err, _, _ = self._request(
            anon,
            f"{base}/api/auth/forgot-password",
            method="POST",
            json_body={"email": "owner@example.com", "lang": "en"},
        )
        self.assertEqual(st_smtp_err, 502)
        raw_after_fail = json.loads(self.store.ui_auth_path.read_text(encoding="utf-8"))
        self.assertNotIn("reset_token", raw_after_fail)

        # 5. Matching email sends OTP via injected sender (3rd request within window succeeds, 4th locks 429).
        fail_send["flag"] = False
        st_fg_ok, _, fg_ok_raw = self._request(
            anon,
            f"{base}/api/auth/forgot-password",
            method="POST",
            json_body={"email": "owner@example.com", "lang": "en"},
        )
        self.assertEqual(st_fg_ok, 200)
        self.assertEqual(
            json.loads(fg_ok_raw.decode("utf-8")),
            {"ok": True, "expires_in": RESET_CODE_TTL_SECONDS},
        )
        self.assertEqual(len(sent_emails), 1)
        body_text = str(sent_emails[0]["body_text"])
        self.assertIn("admin", body_text)
        self.assertIn("198.51.100.77", body_text)
        self.assertIn("15 minutes", body_text)
        code_match = re.search(r"([A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4})", body_text)
        self.assertIsNotNone(code_match)
        assert code_match is not None
        otp_code = code_match.group(1)

        # 4th forgot-password request hits forgot_rate_limiter (max_failures=3).
        st_fg_429, fg_429_hdrs, fg_429_raw = self._request(
            anon,
            f"{base}/api/auth/forgot-password",
            method="POST",
            json_body={"email": "owner@example.com"},
        )
        self.assertEqual(st_fg_429, 429)
        self.assertGreater(json.loads(fg_429_raw.decode("utf-8"))["retry_after"], 0)
        self.assertGreater(int(fg_429_hdrs.get("retry-after", "0")), 0)

        # 6. Short new_password fails validation WITHOUT burning the valid code.
        st_short, _, _ = self._request(
            anon,
            f"{base}/api/auth/reset-password",
            method="POST",
            json_body={"code": otp_code, "new_password": "short"},
        )
        self.assertEqual(st_short, 400)

        # 7. Valid OTP resets password, invalidates old session, consumes code, and allows login.
        st_reset, _, reset_raw = self._request(
            anon,
            f"{base}/api/auth/reset-password",
            method="POST",
            json_body={"code": otp_code.lower(), "new_password": "RecoveredSecret99"},
        )
        self.assertEqual(st_reset, 200)
        self.assertEqual(
            json.loads(reset_raw.decode("utf-8")),
            {"ok": True, "username": "admin"},
        )

        # Old session is invalidated.
        st_old_status, _, _ = self._request(old_opener, f"{base}/api/status")
        self.assertEqual(st_old_status, 401)

        # Replaying the same OTP code fails.
        st_replay, _, _ = self._request(
            anon,
            f"{base}/api/auth/reset-password",
            method="POST",
            json_body={"code": otp_code, "new_password": "AnotherSecret99"},
        )
        self.assertEqual(st_replay, 400)

        # Login with the new password succeeds.
        new_jar = CookieJar()
        new_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(new_jar))
        st_new_login, _, _ = self._request(
            new_opener,
            f"{base}/api/login",
            method="POST",
            json_body={"username": "admin", "password": "RecoveredSecret99"},
        )
        self.assertEqual(st_new_login, 200)

        # 8. Five wrong reset attempts lock out reset endpoint (429) and burn the active code.
        server.forgot_rate_limiter.record_success("127.0.0.1")
        server.reset_rate_limiter.record_success("127.0.0.1")
        st_fg2, _, _ = self._request(
            anon,
            f"{base}/api/auth/forgot-password",
            method="POST",
            json_body={"email": "owner@example.com"},
        )
        self.assertEqual(st_fg2, 200)
        code2_match = re.search(
            r"([A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4})",
            str(sent_emails[1]["body_text"]),
        )
        assert code2_match is not None
        otp_code2 = code2_match.group(1)

        for idx in range(4):
            st_bad_code, _, _ = self._request(
                anon,
                f"{base}/api/auth/reset-password",
                method="POST",
                json_body={"code": "AAAA-BBBB", "new_password": "RecoveredSecret99"},
            )
            self.assertEqual(st_bad_code, 400, msg=f"attempt {idx + 1}")

        st_lock, lock_hdrs, lock_raw = self._request(
            anon,
            f"{base}/api/auth/reset-password",
            method="POST",
            json_body={"code": "AAAA-BBBB", "new_password": "RecoveredSecret99"},
        )
        self.assertEqual(st_lock, 429)
        self.assertGreater(json.loads(lock_raw.decode("utf-8"))["retry_after"], 0)
        self.assertGreater(int(lock_hdrs.get("retry-after", "0")), 0)

        # Even if rate limiter is cleared, the reset_token itself was deleted after 5 attempts.
        server.reset_rate_limiter.record_success("127.0.0.1")
        st_dead, _, _ = self._request(
            anon,
            f"{base}/api/auth/reset-password",
            method="POST",
            json_body={"code": otp_code2, "new_password": "RecoveredSecret99"},
        )
        self.assertEqual(st_dead, 400)


if __name__ == "__main__":
    unittest.main()
