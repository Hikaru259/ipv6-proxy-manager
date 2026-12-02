"""Authentication, signed sessions, rate limiting, and TLS helpers for the Web UI."""

from __future__ import annotations

from collections import OrderedDict, deque
from collections.abc import Mapping
from dataclasses import dataclass, field
from email.message import EmailMessage
import hashlib
import hmac
import ipaddress
import math
import os
from pathlib import Path
import re
import secrets
import smtplib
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
RESET_CODE_TTL_SECONDS = 900
RESET_CODE_MAX_ATTEMPTS = 5
VALID_SMTP_SECURITY: frozenset[str] = frozenset({"starttls", "ssl", "none"})

_HEX_RE = re.compile(r"^[0-9a-fA-F]+\Z", re.ASCII)
_RESET_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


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


def _reject_crlf(value: str, field_name: str) -> None:
    if "\r" in value or "\n" in value:
        raise ValueError(f"Field '{field_name}' must not contain CR or LF characters")


def _validate_email(value: Any, field_name: str) -> str:
    """Validate an email address (non-empty, <=254 chars, no whitespace/CRLF, single @, valid domain)."""
    if not isinstance(value, str):
        raise ValueError(f"Field '{field_name}' must be a string")
    if not value or len(value) > 254:
        raise ValueError(f"Field '{field_name}' must be 1-254 characters")
    _reject_crlf(value, field_name)
    if any(ch.isspace() for ch in value):
        raise ValueError(f"Field '{field_name}' must not contain whitespace")
    if value.count("@") != 1:
        raise ValueError(f"Field '{field_name}' must be a valid email address")
    local, domain = value.split("@", 1)
    if (
        not local
        or not domain
        or "." not in domain
        or domain.startswith(".")
        or domain.endswith(".")
        or ".." in domain
    ):
        raise ValueError(f"Field '{field_name}' must contain a valid domain")
    return value


def validate_recovery_config(
    data: Mapping[str, Any],
    *,
    existing_password: str | None = None,
) -> dict[str, Any]:
    """Validate and normalize SMTP/recovery configuration dictionary."""
    if not isinstance(data, Mapping):
        raise ValueError("Recovery configuration must be a JSON object")

    raw_recovery_email = data.get("recovery_email")
    if not isinstance(raw_recovery_email, str):
        raise ValueError("Field 'recovery_email' must be a string")
    _reject_crlf(raw_recovery_email, "recovery_email")
    recovery_email = _validate_email(raw_recovery_email.strip(), "recovery_email")

    raw_smtp_host = data.get("smtp_host")
    if not isinstance(raw_smtp_host, str):
        raise ValueError("Field 'smtp_host' must be a string")
    _reject_crlf(raw_smtp_host, "smtp_host")
    smtp_host = raw_smtp_host.strip()
    if not smtp_host or len(smtp_host) > 253 or any(ch.isspace() for ch in smtp_host):
        raise ValueError(
            "Field 'smtp_host' must be a non-empty hostname or IP without whitespace"
        )

    smtp_port = data.get("smtp_port")
    if (
        isinstance(smtp_port, bool)
        or not isinstance(smtp_port, int)
        or not (1 <= smtp_port <= 65535)
    ):
        raise ValueError("Field 'smtp_port' must be an integer between 1 and 65535")

    raw_security = data.get("smtp_security")
    if not isinstance(raw_security, str):
        raise ValueError("Field 'smtp_security' must be a string")
    _reject_crlf(raw_security, "smtp_security")
    smtp_security = raw_security.strip().lower()
    if smtp_security not in VALID_SMTP_SECURITY:
        allowed = ", ".join(sorted(VALID_SMTP_SECURITY))
        raise ValueError(f"Field 'smtp_security' must be one of: {allowed}")

    raw_username = data.get("smtp_username")
    if raw_username is None:
        smtp_username = ""
    else:
        if not isinstance(raw_username, str):
            raise ValueError("Field 'smtp_username' must be a string")
        _reject_crlf(raw_username, "smtp_username")
        smtp_username = raw_username.strip()

    raw_password = data.get("smtp_password")
    if raw_password is None or raw_password == "":
        if isinstance(existing_password, str) and existing_password != "":
            _reject_crlf(existing_password, "smtp_password")
            smtp_password = existing_password
        else:
            smtp_password = ""
    else:
        if not isinstance(raw_password, str):
            raise ValueError("Field 'smtp_password' must be a string")
        _reject_crlf(raw_password, "smtp_password")
        smtp_password = raw_password

    raw_from = data.get("from_email")
    if raw_from is None:
        trimmed_from = ""
    else:
        if not isinstance(raw_from, str):
            raise ValueError("Field 'from_email' must be a string")
        _reject_crlf(raw_from, "from_email")
        trimmed_from = raw_from.strip()

    if trimmed_from:
        from_email = _validate_email(trimmed_from, "from_email")
    else:
        try:
            from_email = _validate_email(smtp_username, "from_email")
        except ValueError:
            from_email = recovery_email

    return {
        "recovery_email": recovery_email,
        "smtp_host": smtp_host,
        "smtp_port": smtp_port,
        "smtp_security": smtp_security,
        "smtp_username": smtp_username,
        "smtp_password": smtp_password,
        "from_email": from_email,
    }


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

        existing_recovery: dict[str, Any] | None = None
        try:
            existing_data = self.store.load_raw_json(self.store.ui_auth_path)
        except StoreError:
            existing_data = None
        if isinstance(existing_data, dict) and isinstance(existing_data.get("recovery"), Mapping):
            try:
                existing_recovery = validate_recovery_config(existing_data["recovery"])
            except ValueError:
                existing_recovery = None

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
        if existing_recovery is not None:
            payload["recovery"] = existing_recovery
        self.store.save_raw_json(self.store.ui_auth_path, payload, mode=0o600)

    def get_username(self) -> str:
        """Return the stored admin username."""
        return str(self._require_valid_record()["username"])

    def get_recovery_config(self, *, include_secret: bool = False) -> dict[str, Any] | None:
        """Return validated SMTP/recovery configuration, or None if not configured."""
        record = self._load_valid_record()
        if record is None:
            return None
        raw_recovery = record.get("recovery")
        if not isinstance(raw_recovery, Mapping):
            return None
        try:
            validated = validate_recovery_config(raw_recovery)
        except ValueError:
            return None
        if include_secret:
            return validated
        sanitized = dict(validated)
        raw_password = sanitized.pop("smtp_password", "")
        sanitized["has_smtp_password"] = bool(raw_password)
        return sanitized

    def is_recovery_configured(self) -> bool:
        """Return True when valid recovery_email and smtp_host are stored."""
        cfg = self.get_recovery_config(include_secret=False)
        return bool(cfg and cfg.get("recovery_email") and cfg.get("smtp_host"))

    def set_recovery_config(
        self,
        recovery_data: Mapping[str, Any] | None,
    ) -> dict[str, Any] | None:
        """Store or clear SMTP/recovery configuration in ui_auth.json (0o600)."""
        record = dict(self._require_valid_record())
        if recovery_data is None:
            record.pop("recovery", None)
            record.pop("reset_token", None)
            record["updated_at"] = utc_now_iso()
            self.store.save_raw_json(self.store.ui_auth_path, record, mode=0o600)
            return None

        existing_cfg = self.get_recovery_config(include_secret=True)
        existing_password = (
            existing_cfg["smtp_password"] if existing_cfg is not None else None
        )
        validated = validate_recovery_config(
            recovery_data,
            existing_password=existing_password,
        )
        if existing_cfg is None or existing_cfg.get("recovery_email") != validated["recovery_email"]:
            record.pop("reset_token", None)
        record["recovery"] = validated
        record["updated_at"] = utc_now_iso()
        self.store.save_raw_json(self.store.ui_auth_path, record, mode=0o600)

        sanitized = dict(validated)
        raw_password = sanitized.pop("smtp_password", "")
        sanitized["has_smtp_password"] = bool(raw_password)
        return sanitized

    def create_reset_code(self, *, now: float | None = None) -> tuple[str, int]:
        """Generate an 8-char OTP reset code, store only its salted SHA-256 hash, and return (XXXX-XXXX, ttl)."""
        record = dict(self._require_valid_record())
        clean_code = "".join(secrets.choice(_RESET_CODE_ALPHABET) for _ in range(8))
        formatted_code = f"{clean_code[:4]}-{clean_code[4:]}"
        salt = secrets.token_bytes(16)
        code_hash_hex = hashlib.sha256(
            salt + clean_code.encode("ascii")
        ).hexdigest()
        current_time = time.time() if now is None else float(now)
        record["reset_token"] = {
            "salt_hex": salt.hex(),
            "code_hash_hex": code_hash_hex,
            "expires_at": int(current_time + RESET_CODE_TTL_SECONDS),
            "attempts": 0,
        }
        self.store.save_raw_json(self.store.ui_auth_path, record, mode=0o600)
        return formatted_code, RESET_CODE_TTL_SECONDS

    def clear_reset_code(self) -> None:
        """Remove reset_token from ui_auth.json if present."""
        record = self._load_valid_record()
        if record is None or "reset_token" not in record:
            return
        updated = dict(record)
        updated.pop("reset_token", None)
        self.store.save_raw_json(self.store.ui_auth_path, updated, mode=0o600)

    def verify_and_consume_reset_code(
        self,
        code: str,
        *,
        now: float | None = None,
    ) -> bool:
        """Verify an OTP reset code in constant time, tracking attempts and consuming on match."""
        record = self._load_valid_record()
        if record is None:
            return False
        token_data = record.get("reset_token")
        if not isinstance(token_data, dict):
            return False

        salt_hex = token_data.get("salt_hex")
        code_hash_hex = token_data.get("code_hash_hex")
        expires_at = token_data.get("expires_at")
        attempts = token_data.get("attempts")

        if (
            not _is_valid_hex(salt_hex, min_bytes=1)
            or not _is_valid_hex(code_hash_hex, min_bytes=32)
            or isinstance(expires_at, bool)
            or not isinstance(expires_at, int)
            or isinstance(attempts, bool)
            or not isinstance(attempts, int)
            or attempts < 0
        ):
            updated = dict(record)
            updated.pop("reset_token", None)
            self.store.save_raw_json(self.store.ui_auth_path, updated, mode=0o600)
            return False

        current_time = time.time() if now is None else float(now)
        if current_time >= expires_at or attempts >= RESET_CODE_MAX_ATTEMPTS:
            updated = dict(record)
            updated.pop("reset_token", None)
            self.store.save_raw_json(self.store.ui_auth_path, updated, mode=0o600)
            return False

        normalized = (
            code.strip().upper().replace("-", "").replace(" ", "")
            if isinstance(code, str)
            else ""
        )
        salt = bytes.fromhex(salt_hex)
        candidate_hash = hashlib.sha256(
            salt + normalized.encode("utf-8")
        ).hexdigest()
        matched = bool(normalized) and hmac.compare_digest(
            candidate_hash.encode("ascii"),
            code_hash_hex.lower().encode("ascii"),
        )

        updated = dict(record)
        if matched:
            updated.pop("reset_token", None)
            self.store.save_raw_json(self.store.ui_auth_path, updated, mode=0o600)
            return True

        new_attempts = attempts + 1
        if new_attempts >= RESET_CODE_MAX_ATTEMPTS:
            updated.pop("reset_token", None)
        else:
            updated_token = dict(token_data)
            updated_token["attempts"] = new_attempts
            updated["reset_token"] = updated_token
        self.store.save_raw_json(self.store.ui_auth_path, updated, mode=0o600)
        return False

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


def send_smtp_email(
    recovery_cfg: Mapping[str, Any],
    *,
    to_email: str,
    subject: str,
    body_text: str,
    timeout: float = 15.0,
) -> None:
    """Send a UTF-8 plain-text email using stdlib smtplib and SSLContext."""
    if not isinstance(recovery_cfg, Mapping):
        raise ValueError("Recovery configuration must be a mapping")
    cfg_input = dict(recovery_cfg)
    if not cfg_input.get("recovery_email") and isinstance(to_email, str):
        _reject_crlf(to_email, "to_email")
        cfg_input["recovery_email"] = to_email.strip()
    cfg = validate_recovery_config(cfg_input)

    if not isinstance(to_email, str):
        raise ValueError("Field 'to_email' must be a string")
    _reject_crlf(to_email, "to_email")
    clean_to = _validate_email(to_email.strip(), "to_email")
    clean_from = _validate_email(cfg["from_email"], "from_email")

    if not isinstance(subject, str) or not subject.strip():
        raise ValueError("Field 'subject' must be a non-empty string")
    _reject_crlf(subject, "subject")

    if not isinstance(body_text, str):
        raise ValueError("Field 'body_text' must be a string")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = clean_from
    msg["To"] = clean_to
    msg.set_content(body_text, subtype="plain", charset="utf-8")

    host = cfg["smtp_host"]
    port = cfg["smtp_port"]
    security = cfg["smtp_security"]
    username = cfg["smtp_username"]
    password = cfg["smtp_password"]

    if security == "ssl":
        context = ssl.create_default_context()
        with smtplib.SMTP_SSL(host, port, timeout=timeout, context=context) as server:
            if username:
                server.login(username, password)
            server.send_message(msg)
    elif security == "starttls":
        context = ssl.create_default_context()
        with smtplib.SMTP(host, port, timeout=timeout) as server:
            server.ehlo()
            server.starttls(context=context)
            server.ehlo()
            if username:
                server.login(username, password)
            server.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=timeout) as server:
            server.ehlo()
            if username:
                server.login(username, password)
            server.send_message(msg)
