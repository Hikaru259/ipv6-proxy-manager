"""Authentication, signed sessions, rate limiting, and TLS helpers for the Web UI."""

from __future__ import annotations

from collections import OrderedDict, deque
from collections.abc import Mapping
from dataclasses import dataclass, field
import hashlib
import hmac
import ipaddress
import math
import os
from pathlib import Path
import re
import secrets
import ssl
import threading
import time
from typing import Any

from .models import utc_now_iso, validate_credential
from .runner import CommandRunner, SubprocessRunner
from .store import JsonStore, StoreError

PBKDF2_ITERATIONS = 260_000
SESSION_TTL_SECONDS = 12 * 3600
MIN_ADMIN_PASSWORD_LEN = 10
COOKIE_NAME = "ipv6proxy_session"

_HEX_RE = re.compile(r"^[0-9a-fA-F]+\Z", re.ASCII)


class UiAuthError(RuntimeError):
    """Base exception for Web UI authentication and TLS errors."""


class UiAuthNotConfiguredError(UiAuthError):
    """Raised when Web UI admin credentials have not been configured."""


def _is_valid_hex(value: Any, *, min_bytes: int = 1) -> bool:
    if not isinstance(value, str):
        return False
    if len(value) < min_bytes * 2 or len(value) % 2 != 0:
        return False
    return bool(_HEX_RE.match(value))


@dataclass
class _IpRateState:
    failures: deque[float] = field(default_factory=deque)
    locked_until: float = 0.0


class LoginRateLimiter:
    """Bounded sliding-window per-IP login rate limiter with temporary lockout."""

    def __init__(
        self,
        *,
        max_failures: int = 5,
        window_seconds: float = 60.0,
        lockout_seconds: float = 300.0,
        max_tracked_ips: int = 4096,
    ) -> None:
        if max_failures < 1:
            raise ValueError("max_failures must be >= 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        if lockout_seconds <= 0:
            raise ValueError("lockout_seconds must be > 0")
        if max_tracked_ips < 1:
            raise ValueError("max_tracked_ips must be >= 1")
        self.max_failures = max_failures
        self.window_seconds = float(window_seconds)
        self.lockout_seconds = float(lockout_seconds)
        self.max_tracked_ips = max_tracked_ips
        self._entries: OrderedDict[str, _IpRateState] = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def _normalize_ip(client_ip: str) -> str:
        ip_key = str(client_ip).strip()
        return ip_key if ip_key else "unknown"

    def _prune_entry_failures(self, entry: _IpRateState, current_time: float) -> None:
        cutoff = current_time - self.window_seconds
        while entry.failures and entry.failures[0] <= cutoff:
            entry.failures.popleft()

    def _evict_if_needed(self, current_time: float) -> None:
        if len(self._entries) < self.max_tracked_ips:
            return
        cutoff = current_time - self.window_seconds
        expired_keys: list[str] = []
        for ip_key, state in self._entries.items():
            if state.locked_until > 0.0:
                if current_time >= state.locked_until:
                    expired_keys.append(ip_key)
            elif not state.failures or state.failures[-1] <= cutoff:
                expired_keys.append(ip_key)
        for ip_key in expired_keys:
            self._entries.pop(ip_key, None)
        while len(self._entries) >= self.max_tracked_ips:
            self._entries.popitem(last=False)

    def check_allowed(
        self,
        client_ip: str,
        *,
        now: float | None = None,
    ) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds) for client_ip."""
        current_time = time.monotonic() if now is None else float(now)
        ip_key = self._normalize_ip(client_ip)
        with self._lock:
            entry = self._entries.get(ip_key)
            if entry is None:
                return True, 0
            if entry.locked_until > current_time:
                self._entries.move_to_end(ip_key)
                retry_after = max(1, math.ceil(entry.locked_until - current_time))
                return False, retry_after
            if entry.locked_until > 0.0:
                self._entries.pop(ip_key, None)
                return True, 0
            self._prune_entry_failures(entry, current_time)
            if not entry.failures:
                self._entries.pop(ip_key, None)
            return True, 0

    def record_failure(
        self,
        client_ip: str,
        *,
        now: float | None = None,
    ) -> tuple[bool, int]:
        """Record a failed login attempt and return (locked_now, retry_after_seconds)."""
        current_time = time.monotonic() if now is None else float(now)
        ip_key = self._normalize_ip(client_ip)
        with self._lock:
            entry = self._entries.get(ip_key)
            if entry is not None:
                if entry.locked_until > current_time:
                    self._entries.move_to_end(ip_key)
                    retry_after = max(1, math.ceil(entry.locked_until - current_time))
                    return True, retry_after
                if entry.locked_until > 0.0:
                    entry.locked_until = 0.0
                    entry.failures.clear()
            else:
                self._evict_if_needed(current_time)
                entry = _IpRateState()
                self._entries[ip_key] = entry

            self._prune_entry_failures(entry, current_time)
            entry.failures.append(current_time)
            self._entries.move_to_end(ip_key)
            if len(entry.failures) >= self.max_failures:
                entry.locked_until = current_time + self.lockout_seconds
                entry.failures.clear()
                return True, max(1, math.ceil(self.lockout_seconds))
            return False, 0

    def record_success(self, client_ip: str) -> None:
        """Clear tracked login failures for client_ip."""
        ip_key = self._normalize_ip(client_ip)
        with self._lock:
            self._entries.pop(ip_key, None)


class UiAuthManager:
    """Manages PBKDF2 admin credentials, HMAC-signed session cookies, and CSRF tokens."""

    def __init__(self, store: JsonStore) -> None:
        self.store = store

    def _load_valid_record(self) -> dict[str, Any] | None:
        try:
            data = self.store.load_raw_json(self.store.ui_auth_path)
        except StoreError:
            return None
        if not isinstance(data, dict):
            return None

        username = data.get("username")
        salt_hex = data.get("salt_hex")
        password_hash_hex = data.get("password_hash_hex")
        iterations = data.get("iterations")
        session_secret_hex = data.get("session_secret_hex")

        try:
            validate_credential(username, "username")
        except ValueError:
            return None

        if not _is_valid_hex(salt_hex, min_bytes=1):
            return None
        if not _is_valid_hex(password_hash_hex, min_bytes=1):
            return None
        if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 1:
            return None
        if not _is_valid_hex(session_secret_hex, min_bytes=1):
            return None

        return data

    def _require_valid_record(self) -> dict[str, Any]:
        record = self._load_valid_record()
        if record is None:
            raise UiAuthNotConfiguredError(
                f"Web UI authentication is not configured at {self.store.ui_auth_path}"
            )
        return record

    def is_configured(self) -> bool:
        """Return True only when valid admin credentials and session secret are stored."""
        return self._load_valid_record() is not None

    def set_admin_credentials(self, username: str, password: str) -> None:
        """Set or rotate admin credentials using PBKDF2-HMAC-SHA256 and a fresh session secret."""
        clean_username = validate_credential(username, "username")
        if not isinstance(password, str) or len(password) < MIN_ADMIN_PASSWORD_LEN:
            raise ValueError(
                f"Admin password must be at least {MIN_ADMIN_PASSWORD_LEN} characters"
            )

        salt = secrets.token_bytes(16)
        derived = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS,
        )
        # Rotate session secret on every credential update so prior sessions become invalid.
        session_secret = secrets.token_bytes(32)

        payload: dict[str, Any] = {
            "schema_version": 1,
            "username": clean_username,
            "salt_hex": salt.hex(),
            "password_hash_hex": derived.hex(),
            "iterations": PBKDF2_ITERATIONS,
            "session_secret_hex": session_secret.hex(),
            "updated_at": utc_now_iso(),
        }
        self.store.save_raw_json(self.store.ui_auth_path, payload, mode=0o600)

    def get_username(self) -> str:
        """Return the stored admin username."""
        return str(self._require_valid_record()["username"])

    def verify_credentials(self, username: str, password: str) -> bool:
        """Verify username and password in constant time against stored PBKDF2 hash."""
        record = self._require_valid_record()
        stored_username = record["username"]
        salt = bytes.fromhex(record["salt_hex"])
        expected_hash = bytes.fromhex(record["password_hash_hex"])
        iterations = record["iterations"]

        if not isinstance(username, str) or not isinstance(password, str):
            return False

        derived = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            iterations,
        )
        username_ok = hmac.compare_digest(
            username.encode("utf-8"),
            stored_username.encode("utf-8"),
        )
        password_ok = hmac.compare_digest(derived, expected_hash)
        return bool(username_ok and password_ok)

    def create_session_token(
        self,
        username: str,
        *,
        now: float | None = None,
    ) -> tuple[str, str]:
        """Create an HMAC-SHA256 signed session cookie value and CSRF token."""
        record = self._require_valid_record()
        if (
            not isinstance(username, str)
            or not username
            or ":" in username
            or any(ch.isspace() for ch in username)
        ):
            raise ValueError("Invalid session username")

        current_time = time.time() if now is None else float(now)
        exp_int = int(current_time) + SESSION_TTL_SECONDS
        csrf_token = secrets.token_urlsafe(24)
        payload = f"{username}:{exp_int}:{csrf_token}"
        session_secret = bytes.fromhex(record["session_secret_hex"])
        sig_hex = hmac.new(
            session_secret,
            payload.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return f"{payload}:{sig_hex}", csrf_token

    def verify_session_token(
        self,
        token: str,
        *,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """Verify HMAC signature and expiry of a session token."""
        record = self._load_valid_record()
        if record is None:
            return None
        if not isinstance(token, str) or not token:
            return None

        parts = token.split(":")
        if len(parts) != 4:
            return None
        username, exp_str, csrf_token, sig_hex = parts
        if not username or not exp_str.isdigit() or not csrf_token or not sig_hex:
            return None

        payload = f"{username}:{exp_str}:{csrf_token}"
        session_secret = bytes.fromhex(record["session_secret_hex"])
        expected_sig = hmac.new(
            session_secret,
            payload.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(sig_hex.encode("ascii"), expected_sig.encode("ascii")):
            return None

        exp_int = int(exp_str)
        current_time = time.time() if now is None else float(now)
        if not (current_time < exp_int):
            return None

        return {
            "username": username,
            "exp": exp_int,
            "csrf_token": csrf_token,
        }

    def verify_csrf(self, session: Mapping[str, Any], header_token: str | None) -> bool:
        """Verify a request CSRF header token against the session token in constant time."""
        if not isinstance(session, Mapping):
            return False
        expected = session.get("csrf_token")
        if not isinstance(expected, str) or not expected:
            return False
        if not isinstance(header_token, str) or not header_token:
            return False
        return hmac.compare_digest(
            expected.encode("utf-8"),
            header_token.encode("utf-8"),
        )

    def format_session_cookie(
        self,
        token: str,
        *,
        secure: bool = True,
        max_age: int = SESSION_TTL_SECONDS,
    ) -> str:
        """Format a strict Set-Cookie header value for the session cookie."""
        if not isinstance(token, str) or any(ch in token for ch in ";\r\n"):
            raise ValueError("Invalid session cookie token")
        cookie = (
            f"{COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; "
            f"Path=/; Max-Age={int(max_age)}"
        )
        if secure:
            cookie += "; Secure"
        return cookie


def ensure_self_signed_cert(
    runner: CommandRunner,
    cert_path: str | Path,
    key_path: str | Path,
    *,
    public_ipv4: str = "",
    force: bool = False,
) -> None:
    """Generate a self-signed TLS certificate and key with SANs via openssl."""
    if not force and runner.path_exists(cert_path) and runner.path_exists(key_path):
        return

    san_entries = ["IP:127.0.0.1", "DNS:localhost"]
    candidate_ipv4 = public_ipv4.strip() if isinstance(public_ipv4, str) else ""
    if candidate_ipv4:
        try:
            parsed_ipv4 = ipaddress.IPv4Address(candidate_ipv4)
        except ValueError:
            parsed_ipv4 = None
        if parsed_ipv4 is not None and str(parsed_ipv4) != "127.0.0.1":
            san_entries.append(f"IP:{parsed_ipv4}")

    cert_p = Path(cert_path)
    key_p = Path(key_path)
    if isinstance(runner, SubprocessRunner):
        cert_p.parent.mkdir(parents=True, exist_ok=True)
        key_p.parent.mkdir(parents=True, exist_ok=True)

    cmd = [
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
        str(key_path),
        "-out",
        str(cert_path),
        "-subj",
        "/CN=ipv6proxy",
        "-addext",
        f"subjectAltName={','.join(san_entries)}",
    ]
    runner.run(cmd, check=True)

    if os.name == "posix" or not isinstance(runner, SubprocessRunner):
        runner.run(["chmod", "600", str(key_path)], check=True)
    if os.name == "posix" and key_p.exists():
        os.chmod(key_p, 0o600)


def build_tls_context(cert_path: str | Path, key_path: str | Path) -> ssl.SSLContext:
    """Build a TLS >= 1.2 server SSLContext using the provided certificate and key."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx
