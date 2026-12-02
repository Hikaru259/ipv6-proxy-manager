"""Stdlib HTTPS/HTTP Web UI server and JSON REST API for ipv6proxy."""

from __future__ import annotations

from collections.abc import Callable
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import ssl
import threading
from typing import Any
import urllib.parse

from .firewall import FirewallSafetyError
from .models import VALID_PROXY_PROTOCOLS, validate_port
from .runner import CommandExecutionError
from .service import ProxyManager, ProxyServiceError
from .store import StoreError
from .ui_auth import (
    COOKIE_NAME,
    MIN_ADMIN_PASSWORD_LEN,
    RESET_CODE_TTL_SECONDS,
    LoginRateLimiter,
    UiAuthNotConfiguredError,
    build_tls_context,
    send_smtp_email,
)

MAX_BODY_BYTES = 65536
DEFAULT_REQUEST_TIMEOUT = 15.0
INDEX_HTML_PATH = Path(__file__).resolve().parent / "ui_assets" / "index.html"


def _parse_cookie_value(raw_cookie: str | None, cookie_name: str) -> str | None:
    if not raw_cookie:
        return None
    for chunk in raw_cookie.split(";"):
        if "=" not in chunk:
            continue
        name, value = chunk.split("=", 1)
        if name.strip() == cookie_name:
            token = value.strip()
            if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
                token = token[1:-1]
            return token or None
    return None


def _parse_int_field(
    value: Any,
    field_name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Field '{field_name}' must be an integer")
    if minimum is not None and value < minimum:
        raise ValueError(f"Field '{field_name}' must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ValueError(f"Field '{field_name}' must be <= {maximum}")
    return value


def _parse_bool_field(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"Field '{field_name}' must be a boolean")
    return value


def _parse_float_field(
    value: Any,
    field_name: str,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"Field '{field_name}' must be a number")
    result = float(value)
    if minimum is not None and result < minimum:
        raise ValueError(f"Field '{field_name}' must be >= {minimum}")
    if maximum is not None and result > maximum:
        raise ValueError(f"Field '{field_name}' must be <= {maximum}")
    return result


def _parse_ports_field(raw_ports: Any) -> list[int] | None:
    if raw_ports is None:
        return None
    if not isinstance(raw_ports, list):
        raise ValueError("Field 'ports' must be a list of port integers")
    parsed: list[int] = []
    for item in raw_ports:
        if isinstance(item, bool) or not isinstance(item, int):
            raise ValueError("All entries in 'ports' must be integers")
        parsed.append(validate_port(item))
    return parsed


def _optional_str(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"Field '{field_name}' must be a string")
    return value if value != "" else None


def _resolve_proxy_host(public_ipv4: str, bind_ipv4: str) -> str:
    if public_ipv4.strip():
        return public_ipv4.strip()
    if bind_ipv4.strip() and bind_ipv4.strip() != "0.0.0.0":
        return bind_ipv4.strip()
    return "127.0.0.1"


def _sanitize_header_text(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ").strip()


def _build_reset_email(
    username: str,
    vps_host: str,
    code: str,
    lang: str,
) -> tuple[str, str]:
    safe_host = _sanitize_header_text(vps_host)
    if lang == "en":
        subject = f"[IPv6Proxy] Password Reset Code ({safe_host})"
        body = (
            f"Hello {username},\n\n"
            f"A password reset was requested for the IPv6Proxy Web UI on VPS {safe_host}.\n\n"
            f"Reset code: {code}\n"
            "This code expires in 15 minutes and can only be used once.\n\n"
            "If you did not request this reset, you can safely ignore this email."
        )
    else:
        subject = f"[IPv6Proxy] Ma khoi phuc mat khau ({safe_host})"
        body = (
            f"Xin chao {username},\n\n"
            f"He thong da nhan duoc yeu cau dat lai mat khau Web UI IPv6Proxy tren VPS {safe_host}.\n\n"
            f"Ma xac nhan: {code}\n"
            "Ma nay co hieu luc trong 15 phut va chi su dung duoc mot lan.\n\n"
            "Neu ban khong thuc hien yeu cau nay, vui long bo qua email nay."
        )
    return subject, body


def _build_test_email(username: str, vps_host: str, lang: str) -> tuple[str, str]:
    safe_host = _sanitize_header_text(vps_host)
    if lang == "en":
        subject = f"[IPv6Proxy] Recovery Email Test ({safe_host})"
        body = (
            f"Hello {username},\n\n"
            f"This is a test email from IPv6Proxy Web UI on VPS {safe_host}.\n"
            "Your SMTP recovery configuration is working properly."
        )
    else:
        subject = f"[IPv6Proxy] Kiem tra email khoi phuc ({safe_host})"
        body = (
            f"Xin chao {username},\n\n"
            f"Day la email kiem tra tu Web UI IPv6Proxy tren VPS {safe_host}.\n"
            "Cau hinh SMTP khoi phuc mat khau dang hoat dong binh thuong."
        )
    return subject, body


class _BodyTooLargeError(ValueError):
    """Raised when an HTTP request body exceeds MAX_BODY_BYTES."""


class _ProxyUiRequestHandler(BaseHTTPRequestHandler):
    """HTTP/HTTPS request handler for the Web UI SPA and JSON REST API."""

    server: ProxyUiServer
    protocol_version = "HTTP/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        """Silence stdlib BaseHTTPRequestHandler stderr logging."""
        return

    def _send_security_headers(self, *, is_api: bool) -> None:
        self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if is_api:
            self.send_header("Cache-Control", "no-store")

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        *,
        content_type: str,
        is_api: bool,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers(is_api=is_api)
        if extra_headers:
            for name, value in extra_headers:
                self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(
            status,
            encoded,
            content_type="application/json; charset=utf-8",
            is_api=True,
            extra_headers=extra_headers,
        )

    def _read_json_body(self) -> dict[str, Any]:
        transfer_encoding = self.headers.get("Transfer-Encoding", "").lower()
        if "chunked" in transfer_encoding:
            raise ValueError("Chunked transfer encoding is not supported")

        raw_cl = self.headers.get("Content-Length")
        if raw_cl is None:
            return {}
        try:
            content_length = int(raw_cl.strip())
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if content_length < 0:
            raise ValueError("Negative Content-Length header")
        if content_length > MAX_BODY_BYTES:
            raise _BodyTooLargeError(
                f"Request body exceeds limit of {MAX_BODY_BYTES} bytes"
            )
        if content_length == 0:
            return {}

        raw_bytes = self.rfile.read(content_length)
        if len(raw_bytes) != content_length:
            raise ValueError("Incomplete HTTP request body")

        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Request body must be valid UTF-8 JSON") from exc

        if not isinstance(parsed, dict):
            raise ValueError("JSON request body must be an object")
        return parsed

    def _require_session(self) -> dict[str, Any] | None:
        token = _parse_cookie_value(self.headers.get("Cookie"), COOKIE_NAME)
        session = self.server.ui_auth.verify_session_token(token or "")
        if session is None:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Authentication required"})
            return None
        return session

    def _require_csrf(self, session: dict[str, Any]) -> bool:
        header_token = self.headers.get("X-CSRF-Token")
        if not self.server.ui_auth.verify_csrf(session, header_token):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Invalid or missing CSRF token"},
            )
            return False
        return True

    def _client_ip(self) -> str:
        if isinstance(self.client_address, tuple) and self.client_address:
            return str(self.client_address[0])
        return "unknown"

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if path in ("/", "/index.html"):
            self._send_bytes(
                HTTPStatus.OK,
                self.server.index_html_bytes,
                content_type="text/html; charset=utf-8",
                is_api=False,
                extra_headers=[("Cache-Control", "no-store")],
            )
            return

        if not path.startswith("/api/"):
            self._send_bytes(
                HTTPStatus.NOT_FOUND,
                b"Not Found\n",
                content_type="text/plain; charset=utf-8",
                is_api=False,
            )
            return

        if path == "/api/auth/recovery-status":
            self._send_json(
                HTTPStatus.OK,
                {"recovery_configured": self.server.ui_auth.is_recovery_configured()},
            )
            return

        session = self._require_session()
        if session is None:
            return

        try:
            if path == "/api/status":
                status_payload = self.server.manager.get_status()
                status_payload.update(
                    {
                        "authenticated": True,
                        "username": session["username"],
                        "csrf_token": session["csrf_token"],
                    }
                )
                self._send_json(HTTPStatus.OK, status_payload)
                return

            if path == "/api/account/recovery":
                rec = self.server.ui_auth.get_recovery_config(include_secret=False)
                self._send_json(
                    HTTPStatus.OK,
                    {"configured": rec is not None, "recovery": rec},
                )
                return

            if path == "/api/proxies":
                reveal_raw = query.get("reveal", ["0"])[0].strip().lower()
                reveal = reveal_raw in ("1", "true")
                proto_raw = query.get("protocol", [""])[0].strip()
                protocol_filter = proto_raw if proto_raw else None
                if protocol_filter is not None and protocol_filter not in VALID_PROXY_PROTOCOLS:
                    raise ValueError(f"Invalid protocol filter: {protocol_filter!r}")

                config = self.server.manager.store.load_config()
                entries = self.server.manager.list_proxies(protocol_filter=protocol_filter)
                items: list[dict[str, Any]] = []
                for entry in entries:
                    row = entry.to_dict()
                    row["has_auth"] = entry.has_auth
                    if not entry.has_auth:
                        row["password"] = ""
                    elif not reveal:
                        row["password"] = "********"
                    items.append(row)

                self._send_json(
                    HTTPStatus.OK,
                    {
                        "proxies": items,
                        "total": len(items),
                        "masked": not reveal,
                        "public_ipv4": config.public_ipv4,
                        "host": _resolve_proxy_host(config.public_ipv4, config.bind_ipv4),
                    },
                )
                return

            if path == "/api/proxies/export":
                fmt = query.get("fmt", query.get("format", ["ip:port:user:pass"]))[0]
                proto_raw = query.get("protocol", [""])[0].strip()
                protocol_filter = proto_raw if proto_raw else None
                exported = self.server.manager.export_proxies(
                    fmt=fmt,
                    protocol_filter=protocol_filter,
                )
                self._send_bytes(
                    HTTPStatus.OK,
                    exported.encode("utf-8"),
                    content_type="text/plain; charset=utf-8",
                    is_api=True,
                    extra_headers=[
                        (
                            "Content-Disposition",
                            'attachment; filename="ipv6-proxies.txt"',
                        )
                    ],
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "API endpoint not found"})
        except (ProxyServiceError, ValueError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except (StoreError, FirewallSafetyError, CommandExecutionError) as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
        except Exception:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "Internal server error"},
            )

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path == "/api/login":
            self._handle_login()
            return

        if path == "/api/auth/forgot-password":
            self._handle_forgot_password()
            return

        if path == "/api/auth/reset-password":
            self._handle_reset_password()
            return

        if not path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        session = self._require_session()
        if session is None:
            return
        if not self._require_csrf(session):
            return

        try:
            body = self._read_json_body()
        except _BodyTooLargeError as exc:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": str(exc)})
            return
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        try:
            if path == "/api/logout":
                cleared_cookie = self.server.ui_auth.format_session_cookie(
                    "deleted",
                    secure=self.server.tls_enabled,
                    max_age=0,
                )
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True},
                    extra_headers=[("Set-Cookie", cleared_cookie)],
                )
                return

            if path == "/api/proxies/create":
                count = _parse_int_field(body.get("count"), "count", minimum=1)
                start_port = _parse_int_field(
                    body.get("start_port", 10000),
                    "start_port",
                    minimum=1024,
                    maximum=65535,
                )
                protocol = body.get("protocol", "http")
                if not isinstance(protocol, str):
                    raise ValueError("Field 'protocol' must be a string")
                auth_mode = body.get("auth_mode", "shared")
                if not isinstance(auth_mode, str):
                    raise ValueError("Field 'auth_mode' must be a string")
                shared_user = _optional_str(body.get("shared_user"), "shared_user")
                shared_pass = _optional_str(body.get("shared_pass"), "shared_pass")
                replace_existing = _parse_bool_field(
                    body.get("replace_existing", False),
                    "replace_existing",
                )
                with self.server.mutation_lock:
                    result = self.server.manager.create_proxies(
                        count=count,
                        start_port=start_port,
                        protocol=protocol,
                        auth_mode=auth_mode,
                        shared_user=shared_user,
                        shared_pass=shared_pass,
                        replace_existing=replace_existing,
                    )
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "created": [entry.to_dict() for entry in result["created"]],
                        "total": result["total"],
                        "warnings": result["warnings"],
                    },
                )
                return

            if path == "/api/proxies/rotate":
                ports = _parse_ports_field(body.get("ports"))
                with self.server.mutation_lock:
                    result = self.server.manager.rotate_proxies(ports=ports)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "rotated": [entry.to_dict() for entry in result["rotated"]],
                        "total": result["total"],
                        "warnings": result["warnings"],
                    },
                )
                return

            if path == "/api/proxies/passwd":
                ports = _parse_ports_field(body.get("ports"))
                username = _optional_str(body.get("username"), "username")
                password = _optional_str(body.get("password"), "password")
                auth_mode = _optional_str(body.get("auth_mode"), "auth_mode")
                random_per_proxy = _parse_bool_field(
                    body.get("random_per_proxy", False),
                    "random_per_proxy",
                )
                with self.server.mutation_lock:
                    result = self.server.manager.update_credentials(
                        username=username,
                        password=password,
                        ports=ports,
                        random_per_proxy=random_per_proxy,
                        auth_mode=auth_mode,
                    )
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "updated": [entry.to_dict() for entry in result["updated"]],
                        "total": result["total"],
                        "warnings": result["warnings"],
                    },
                )
                return

            if path == "/api/proxies/delete":
                ports = _parse_ports_field(body.get("ports"))
                with self.server.mutation_lock:
                    result = self.server.manager.delete_proxies(ports=ports)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "deleted": [entry.to_dict() for entry in result["deleted"]],
                        "remaining": result["remaining"],
                        "warnings": result["warnings"],
                    },
                )
                return

            if path == "/api/proxies/check":
                ports = _parse_ports_field(body.get("ports"))
                max_workers = _parse_int_field(
                    body.get("max_workers", 25),
                    "max_workers",
                    minimum=1,
                    maximum=100,
                )
                timeout = _parse_float_field(
                    body.get("timeout", 8.0),
                    "timeout",
                    minimum=0.1,
                    maximum=60.0,
                )
                result = self.server.manager.check_proxies(
                    ports=ports,
                    max_workers=max_workers,
                    timeout=timeout,
                )
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/api/account/password":
                current_password = body.get("current_password")
                new_password = body.get("new_password")
                if not isinstance(current_password, str) or not isinstance(new_password, str):
                    raise ValueError(
                        "Both 'current_password' and 'new_password' strings are required"
                    )
                if not self.server.ui_auth.verify_credentials(
                    session["username"], current_password
                ):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Current password is incorrect"},
                    )
                    return

                raw_new_username = body.get("new_username")
                if raw_new_username is None:
                    target_username = session["username"]
                else:
                    if not isinstance(raw_new_username, str):
                        raise ValueError("Field 'new_username' must be a string")
                    stripped_username = raw_new_username.strip()
                    target_username = (
                        stripped_username if stripped_username else session["username"]
                    )

                with self.server.mutation_lock:
                    self.server.ui_auth.set_admin_credentials(
                        target_username, new_password
                    )
                    new_token, new_csrf = self.server.ui_auth.create_session_token(
                        target_username
                    )
                    cookie = self.server.ui_auth.format_session_cookie(
                        new_token,
                        secure=self.server.tls_enabled,
                    )
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "username": target_username,
                        "csrf_token": new_csrf,
                    },
                    extra_headers=[("Set-Cookie", cookie)],
                )
                return

            if path == "/api/account/recovery":
                clear_flag = body.get("clear", False)
                if not isinstance(clear_flag, bool):
                    raise ValueError("Field 'clear' must be a boolean")
                with self.server.mutation_lock:
                    if clear_flag is True:
                        self.server.ui_auth.set_recovery_config(None)
                        self._send_json(
                            HTTPStatus.OK,
                            {"ok": True, "configured": False, "recovery": None},
                        )
                        return
                    saved = self.server.ui_auth.set_recovery_config(body)
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "configured": True, "recovery": saved},
                )
                return

            if path == "/api/account/recovery/test":
                recovery = self.server.ui_auth.get_recovery_config(include_secret=True)
                if recovery is None:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Recovery email is not configured"},
                    )
                    return
                raw_lang = body.get("lang", "vi")
                lang = raw_lang.strip().lower() if isinstance(raw_lang, str) else "vi"
                config = self.server.manager.store.load_config()
                vps_host = _resolve_proxy_host(config.public_ipv4, config.bind_ipv4)
                username = self.server.ui_auth.get_username()
                subject, body_text = _build_test_email(username, vps_host, lang)
                try:
                    self.server.email_sender(
                        recovery,
                        to_email=recovery["recovery_email"],
                        subject=subject,
                        body_text=body_text,
                    )
                except Exception as exc:
                    self._send_json(
                        HTTPStatus.BAD_GATEWAY,
                        {"error": f"SMTP test failed: {exc}"},
                    )
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "to": recovery["recovery_email"]},
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "API endpoint not found"})
        except (ProxyServiceError, ValueError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except (StoreError, FirewallSafetyError, CommandExecutionError) as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
        except Exception:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "Internal server error"},
            )

    def do_DELETE(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if not path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        session = self._require_session()
        if session is None:
            return
        if not self._require_csrf(session):
            return

        if path not in ("/api/proxies", "/api/proxies/delete"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "API endpoint not found"})
            return

        try:
            body = self._read_json_body()
            ports = _parse_ports_field(body.get("ports"))
            with self.server.mutation_lock:
                result = self.server.manager.delete_proxies(ports=ports)
            self._send_json(
                HTTPStatus.OK,
                {
                    "deleted": [entry.to_dict() for entry in result["deleted"]],
                    "remaining": result["remaining"],
                    "warnings": result["warnings"],
                },
            )
        except _BodyTooLargeError as exc:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": str(exc)})
        except (ProxyServiceError, ValueError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except (StoreError, FirewallSafetyError, CommandExecutionError) as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
        except Exception:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "Internal server error"},
            )

    def _handle_login(self) -> None:
        client_ip = self._client_ip()
        allowed, retry_after = self.server.rate_limiter.check_allowed(client_ip)
        if not allowed:
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {
                    "error": "Too many failed login attempts. Try again later.",
                    "retry_after": retry_after,
                },
                extra_headers=[("Retry-After", str(retry_after))],
            )
            return

        try:
            body = self._read_json_body()
        except _BodyTooLargeError as exc:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": str(exc)})
            return
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        username = body.get("username")
        password = body.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Both 'username' and 'password' strings are required"},
            )
            return

        try:
            verified = self.server.ui_auth.verify_credentials(username, password)
        except UiAuthNotConfiguredError as exc:
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
            return

        if not verified:
            locked, lock_retry = self.server.rate_limiter.record_failure(client_ip)
            if locked:
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {
                        "error": "Too many failed login attempts. Account temporarily locked.",
                        "retry_after": lock_retry,
                    },
                    extra_headers=[("Retry-After", str(lock_retry))],
                )
                return
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Invalid username or password"},
            )
            return

        self.server.rate_limiter.record_success(client_ip)
        token, csrf_token = self.server.ui_auth.create_session_token(username)
        cookie = self.server.ui_auth.format_session_cookie(
            token,
            secure=self.server.tls_enabled,
        )
        self._send_json(
            HTTPStatus.OK,
            {
                "ok": True,
                "username": username,
                "csrf_token": csrf_token,
            },
            extra_headers=[("Set-Cookie", cookie)],
        )

    def _handle_forgot_password(self) -> None:
        client_ip = self._client_ip()
        allowed, retry_after = self.server.forgot_rate_limiter.check_allowed(client_ip)
        if not allowed:
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {
                    "error": "Too many password reset requests. Try again later.",
                    "retry_after": retry_after,
                },
                extra_headers=[("Retry-After", str(retry_after))],
            )
            return

        try:
            body = self._read_json_body()
        except _BodyTooLargeError as exc:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": str(exc)})
            return
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        email = body.get("email")
        if (
            not isinstance(email, str)
            or not email.strip()
            or "@" not in email
            or "\r" in email
            or "\n" in email
        ):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "A valid email address is required"},
            )
            return

        recovery = self.server.ui_auth.get_recovery_config(include_secret=True)
        if recovery is None:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "error": "Recovery email is not configured on this server.",
                    "recovery_configured": False,
                },
            )
            return

        self.server.forgot_rate_limiter.record_failure(client_ip)

        submitted_norm = email.strip().lower().encode("utf-8")
        stored_norm = recovery["recovery_email"].strip().lower().encode("utf-8")
        if not hmac.compare_digest(submitted_norm, stored_norm):
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "expires_in": RESET_CODE_TTL_SECONDS},
            )
            return

        raw_lang = body.get("lang", "vi")
        lang = raw_lang.strip().lower() if isinstance(raw_lang, str) else "vi"
        config = self.server.manager.store.load_config()
        vps_host = _resolve_proxy_host(config.public_ipv4, config.bind_ipv4)

        with self.server.mutation_lock:
            username = self.server.ui_auth.get_username()
            code, ttl = self.server.ui_auth.create_reset_code()
            subject, body_text = _build_reset_email(username, vps_host, code, lang)
            try:
                self.server.email_sender(
                    recovery,
                    to_email=recovery["recovery_email"],
                    subject=subject,
                    body_text=body_text,
                )
            except Exception as exc:
                self.server.ui_auth.clear_reset_code()
                self._send_json(
                    HTTPStatus.BAD_GATEWAY,
                    {"error": f"Failed to send recovery email: {exc}"},
                )
                return

        self._send_json(HTTPStatus.OK, {"ok": True, "expires_in": ttl})

    def _handle_reset_password(self) -> None:
        client_ip = self._client_ip()
        allowed, retry_after = self.server.reset_rate_limiter.check_allowed(client_ip)
        if not allowed:
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {
                    "error": "Too many failed reset attempts. Try again later.",
                    "retry_after": retry_after,
                },
                extra_headers=[("Retry-After", str(retry_after))],
            )
            return

        try:
            body = self._read_json_body()
        except _BodyTooLargeError as exc:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": str(exc)})
            return
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        code = body.get("code")
        new_password = body.get("new_password")
        if not isinstance(code, str) or not code.strip():
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Field 'code' must be a non-empty string"},
            )
            return
        if not isinstance(new_password, str) or len(new_password) < MIN_ADMIN_PASSWORD_LEN:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "error": f"Admin password must be at least {MIN_ADMIN_PASSWORD_LEN} characters"
                },
            )
            return

        with self.server.mutation_lock:
            verified = self.server.ui_auth.verify_and_consume_reset_code(code)
            if not verified:
                locked, lock_retry = self.server.reset_rate_limiter.record_failure(
                    client_ip
                )
                if locked:
                    self._send_json(
                        HTTPStatus.TOO_MANY_REQUESTS,
                        {
                            "error": "Too many failed reset attempts. Try again later.",
                            "retry_after": lock_retry,
                        },
                        extra_headers=[("Retry-After", str(lock_retry))],
                    )
                    return
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Invalid or expired reset code"},
                )
                return

            self.server.reset_rate_limiter.record_success(client_ip)
            username = self.server.ui_auth.get_username()
            self.server.ui_auth.set_admin_credentials(username, new_password)

        self._send_json(HTTPStatus.OK, {"ok": True, "username": username})


class ProxyUiServer(ThreadingHTTPServer):
    """Threaded HTTP/HTTPS server for the IPv6 proxy dashboard and REST API."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        manager: ProxyManager,
        *,
        rate_limiter: LoginRateLimiter | None = None,
        tls_context: ssl.SSLContext | None = None,
        request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
        email_sender: Callable[..., None] | None = None,
    ) -> None:
        if not manager.ui_auth.is_configured():
            raise UiAuthNotConfiguredError(
                "Web UI authentication is not configured; refusing to start unauthenticated UI server"
            )
        self.manager = manager
        self.ui_auth = manager.ui_auth
        self.rate_limiter = (
            rate_limiter if rate_limiter is not None else LoginRateLimiter()
        )
        self.forgot_rate_limiter = LoginRateLimiter(
            max_failures=3,
            window_seconds=900.0,
            lockout_seconds=900.0,
        )
        self.reset_rate_limiter = LoginRateLimiter(
            max_failures=5,
            window_seconds=900.0,
            lockout_seconds=900.0,
        )
        self.email_sender: Callable[..., None] = (
            email_sender if email_sender is not None else send_smtp_email
        )
        self.tls_context = tls_context
        self.tls_enabled = tls_context is not None
        self.request_timeout = float(request_timeout)
        self.mutation_lock = threading.RLock()
        self.index_html_bytes = INDEX_HTML_PATH.read_bytes()
        super().__init__(server_address, _ProxyUiRequestHandler)

    def get_request(self) -> tuple[socket.socket, Any]:
        conn, client_address = super().get_request()
        conn.settimeout(self.request_timeout)
        return conn, client_address

    def finish_request(self, request: socket.socket, client_address: Any) -> None:
        active_sock = request
        if self.tls_context is not None:
            try:
                active_sock = self.tls_context.wrap_socket(request, server_side=True)
                active_sock.settimeout(self.request_timeout)
            except (ssl.SSLError, OSError, TimeoutError):
                try:
                    request.close()
                except OSError:
                    pass
                return

        try:
            self.RequestHandlerClass(active_sock, client_address, self)
        finally:
            if active_sock is not request:
                try:
                    active_sock.close()
                except OSError:
                    pass

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Suppress noisy client-disconnect or invalid-TLS-probe tracebacks."""
        return


def create_ui_server(
    manager: ProxyManager,
    *,
    host: str = "127.0.0.1",
    port: int = 8443,
    tls: bool = True,
    cert_path: str | Path | None = None,
    key_path: str | Path | None = None,
    rate_limiter: LoginRateLimiter | None = None,
    email_sender: Callable[..., None] | None = None,
) -> ProxyUiServer:
    """Create a configured ProxyUiServer bound to host:port with mandatory auth."""
    if not manager.ui_auth.is_configured():
        raise UiAuthNotConfiguredError(
            "Web UI authentication is not configured; run set_ui_password or enable_ui first"
        )

    tls_context: ssl.SSLContext | None = None
    if tls:
        resolved_cert = Path(cert_path) if cert_path is not None else manager.cert_path
        resolved_key = Path(key_path) if key_path is not None else manager.key_path
        tls_context = build_tls_context(resolved_cert, resolved_key)

    return ProxyUiServer(
        (host, port),
        manager,
        rate_limiter=rate_limiter,
        tls_context=tls_context,
        email_sender=email_sender,
    )


def run_ui_server(
    manager: ProxyManager,
    *,
    host: str | None = None,
    port: int | None = None,
    tls: bool | None = None,
    cert_path: str | Path | None = None,
    key_path: str | Path | None = None,
    rate_limiter: LoginRateLimiter | None = None,
) -> None:
    """Start the Web UI server and block until interrupted."""
    config = manager.store.load_config()
    resolved_host = host if host is not None else config.ui_bind
    resolved_port = port if port is not None else config.ui_port
    resolved_tls = tls if tls is not None else config.ui_tls

    server = create_ui_server(
        manager,
        host=resolved_host,
        port=resolved_port,
        tls=resolved_tls,
        cert_path=cert_path,
        key_path=key_path,
        rate_limiter=rate_limiter,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
