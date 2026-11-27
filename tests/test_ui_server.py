"""Unit tests for Web UI authentication, signed sessions, rate limiting, and TLS."""

from __future__ import annotations

import json
from pathlib import Path
import ssl
import sys
import tempfile
import unittest
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ipv6proxy.runner import FakeRunner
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


if __name__ == "__main__":
    unittest.main()
