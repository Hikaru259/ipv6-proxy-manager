"""Core stdlib dataclasses and strict validators for ipv6proxy."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import re
from typing import Any

VALID_ROUTING_MODES: frozenset[str] = frozenset(
    {"local-route-ndppd", "local-route", "interface-addr"}
)
VALID_PROTOCOL_DEFAULTS: frozenset[str] = frozenset({"http", "socks5", "both"})
VALID_PROXY_PROTOCOLS: frozenset[str] = frozenset({"http", "socks5"})

_CREDENTIAL_RE = re.compile(r"^[A-Za-z0-9_-]{3,64}\Z", re.ASCII)

DEFAULT_DNS_SERVERS: tuple[str, ...] = (
    "8.8.8.8",
    "1.1.1.1",
)
DEFAULT_ECHO_ENDPOINTS: tuple[str, ...] = (
    "https://api6.ipify.org",
    "https://ipv6.icanhazip.com",
    "https://v6.ident.me",
)


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format (+00:00)."""
    return datetime.now(timezone.utc).isoformat()


def validate_credential(value: str, field: str = "credential") -> str:
    """Validate proxy username or password against strict safe ASCII allowlist."""
    if not isinstance(value, str) or not _CREDENTIAL_RE.match(value):
        raise ValueError(
            f"Invalid {field}: must be 3-64 characters matching [A-Za-z0-9_-]"
        )
    return value


def validate_port(port: int) -> int:
    """Validate that port is an unprivileged TCP port integer in 1024..65535."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError(f"Invalid port: expected int, got {type(port).__name__}")
    if port < 1024 or port > 65535:
        raise ValueError(f"Invalid port {port}: must be between 1024 and 65535")
    return port


def canonicalize_ipv6(addr: str) -> str:
    """Parse an IPv6 address string and return its canonical RFC 5952 form."""
    if not isinstance(addr, str):
        raise ValueError(f"Invalid IPv6 address: expected str, got {type(addr).__name__}")
    stripped = addr.strip()
    if not stripped:
        raise ValueError("Invalid IPv6 address: empty string")
    return str(ipaddress.IPv6Address(stripped))


def _require_str(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"Field '{name}' must be a string")
    return value


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"Field '{name}' must be a boolean")
    return value


def _require_int(value: Any, name: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Field '{name}' must be an integer")
    if minimum is not None and value < minimum:
        raise ValueError(f"Field '{name}' must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ValueError(f"Field '{name}' must be <= {maximum}")
    return value


def _require_str_list(value: Any, name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise ValueError(f"Field '{name}' must be a list of non-empty strings")
    return list(value)


@dataclass
class AppConfig:
    """Persistent application configuration stored in config.json."""

    interface: str = ""
    bind_ipv4: str = "0.0.0.0"
    public_ipv4: str = ""
    primary_ipv6: str = ""
    subnet_cidr: str = ""
    gateway_ipv6: str = ""
    routing_mode: str = "local-route-ndppd"
    protocol_default: str = "http"
    allow_ipv4_fallback: bool = False
    maxconn: int = 500
    stacksize: int = 65536
    proxy_soft_limit: int = 1000
    proxy_hard_limit: int = 2000
    dns_servers: list[str] = field(default_factory=lambda: list(DEFAULT_DNS_SERVERS))
    echo_endpoints: list[str] = field(default_factory=lambda: list(DEFAULT_ECHO_ENDPOINTS))
    log_to_file: bool = False
    ui_enabled: bool = False
    ui_bind: str = "127.0.0.1"
    ui_port: int = 8443
    ui_tls: bool = True
    script_base_url: str = ""
    schema_version: int = 1

    def __post_init__(self) -> None:
        self.interface = _require_str(self.interface, "interface")
        self.bind_ipv4 = _require_str(self.bind_ipv4, "bind_ipv4")
        self.public_ipv4 = _require_str(self.public_ipv4, "public_ipv4")
        self.primary_ipv6 = _require_str(self.primary_ipv6, "primary_ipv6")
        self.subnet_cidr = _require_str(self.subnet_cidr, "subnet_cidr")
        self.gateway_ipv6 = _require_str(self.gateway_ipv6, "gateway_ipv6")
        self.routing_mode = _require_str(self.routing_mode, "routing_mode")
        if self.routing_mode not in VALID_ROUTING_MODES:
            raise ValueError(
                f"Invalid routing_mode {self.routing_mode!r}; expected one of {sorted(VALID_ROUTING_MODES)}"
            )
        self.protocol_default = _require_str(self.protocol_default, "protocol_default")
        if self.protocol_default not in VALID_PROTOCOL_DEFAULTS:
            raise ValueError(
                f"Invalid protocol_default {self.protocol_default!r}; expected one of {sorted(VALID_PROTOCOL_DEFAULTS)}"
            )
        self.allow_ipv4_fallback = _require_bool(self.allow_ipv4_fallback, "allow_ipv4_fallback")
        self.maxconn = _require_int(self.maxconn, "maxconn", minimum=1)
        self.stacksize = _require_int(self.stacksize, "stacksize", minimum=1024)
        self.proxy_soft_limit = _require_int(self.proxy_soft_limit, "proxy_soft_limit", minimum=1)
        self.proxy_hard_limit = _require_int(
            self.proxy_hard_limit, "proxy_hard_limit", minimum=self.proxy_soft_limit
        )
        self.dns_servers = _require_str_list(self.dns_servers, "dns_servers")
        self.echo_endpoints = _require_str_list(self.echo_endpoints, "echo_endpoints")
        self.log_to_file = _require_bool(self.log_to_file, "log_to_file")
        self.ui_enabled = _require_bool(self.ui_enabled, "ui_enabled")
        self.ui_bind = _require_str(self.ui_bind, "ui_bind")
        self.ui_port = _require_int(self.ui_port, "ui_port", minimum=1, maximum=65535)
        self.ui_tls = _require_bool(self.ui_tls, "ui_tls")
        self.script_base_url = _require_str(self.script_base_url, "script_base_url")
        self.schema_version = _require_int(self.schema_version, "schema_version")
        if self.schema_version != 1:
            raise ValueError(f"Unsupported AppConfig schema_version: {self.schema_version}")

    def to_dict(self) -> dict[str, Any]:
        """Serialize configuration to a JSON-compatible dictionary."""
        return {
            "interface": self.interface,
            "bind_ipv4": self.bind_ipv4,
            "public_ipv4": self.public_ipv4,
            "primary_ipv6": self.primary_ipv6,
            "subnet_cidr": self.subnet_cidr,
            "gateway_ipv6": self.gateway_ipv6,
            "routing_mode": self.routing_mode,
            "protocol_default": self.protocol_default,
            "allow_ipv4_fallback": self.allow_ipv4_fallback,
            "maxconn": self.maxconn,
            "stacksize": self.stacksize,
            "proxy_soft_limit": self.proxy_soft_limit,
            "proxy_hard_limit": self.proxy_hard_limit,
            "dns_servers": list(self.dns_servers),
            "echo_endpoints": list(self.echo_endpoints),
            "log_to_file": self.log_to_file,
            "ui_enabled": self.ui_enabled,
            "ui_bind": self.ui_bind,
            "ui_port": self.ui_port,
            "ui_tls": self.ui_tls,
            "script_base_url": self.script_base_url,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AppConfig:
        """Construct and validate an AppConfig from a parsed dictionary."""
        if not isinstance(data, Mapping):
            raise ValueError("AppConfig data must be a mapping")
        defaults = cls()
        return cls(
            interface=data.get("interface", defaults.interface),
            bind_ipv4=data.get("bind_ipv4", defaults.bind_ipv4),
            public_ipv4=data.get("public_ipv4", defaults.public_ipv4),
            primary_ipv6=data.get("primary_ipv6", defaults.primary_ipv6),
            subnet_cidr=data.get("subnet_cidr", defaults.subnet_cidr),
            gateway_ipv6=data.get("gateway_ipv6", defaults.gateway_ipv6),
            routing_mode=data.get("routing_mode", defaults.routing_mode),
            protocol_default=data.get("protocol_default", defaults.protocol_default),
            allow_ipv4_fallback=data.get("allow_ipv4_fallback", defaults.allow_ipv4_fallback),
            maxconn=data.get("maxconn", defaults.maxconn),
            stacksize=data.get("stacksize", defaults.stacksize),
            proxy_soft_limit=data.get("proxy_soft_limit", defaults.proxy_soft_limit),
            proxy_hard_limit=data.get("proxy_hard_limit", defaults.proxy_hard_limit),
            dns_servers=data.get("dns_servers", defaults.dns_servers),
            echo_endpoints=data.get("echo_endpoints", defaults.echo_endpoints),
            log_to_file=data.get("log_to_file", defaults.log_to_file),
            ui_enabled=data.get("ui_enabled", defaults.ui_enabled),
            ui_bind=data.get("ui_bind", defaults.ui_bind),
            ui_port=data.get("ui_port", defaults.ui_port),
            ui_tls=data.get("ui_tls", defaults.ui_tls),
            script_base_url=data.get("script_base_url", defaults.script_base_url),
            schema_version=data.get("schema_version", defaults.schema_version),
        )


@dataclass
class ProxyEntry:
    """Single IPv6 proxy instance managed by 3proxy (authenticated or no-auth)."""

    port: int
    protocol: str
    ipv6: str
    username: str
    password: str
    created_at: str = field(default_factory=utc_now_iso)
    rotated_at: str | None = None

    def __post_init__(self) -> None:
        self.port = validate_port(self.port)
        self.protocol = _require_str(self.protocol, "protocol")
        if self.protocol not in VALID_PROXY_PROTOCOLS:
            raise ValueError(
                f"Invalid proxy protocol {self.protocol!r}; expected one of {sorted(VALID_PROXY_PROTOCOLS)}"
            )
        self.ipv6 = canonicalize_ipv6(self.ipv6)
        self.username = _require_str(self.username, "username")
        self.password = _require_str(self.password, "password")
        if self.username == "" and self.password == "":
            pass
        elif self.username == "" or self.password == "":
            raise ValueError(
                "Both username and password must be empty for no-auth, or both must be valid credentials"
            )
        else:
            self.username = validate_credential(self.username, "username")
            self.password = validate_credential(self.password, "password")
        self.created_at = _require_str(self.created_at, "created_at")
        if not self.created_at.strip():
            raise ValueError("Field 'created_at' must not be empty")
        if self.rotated_at is not None:
            self.rotated_at = _require_str(self.rotated_at, "rotated_at")
            if not self.rotated_at.strip():
                raise ValueError("Field 'rotated_at' must not be empty when set")

    @property
    def has_auth(self) -> bool:
        """Return True if this proxy uses username/password authentication."""
        return bool(self.username and self.password)

    def to_dict(self) -> dict[str, Any]:
        """Serialize proxy entry to a JSON-compatible dictionary."""
        return {
            "port": self.port,
            "protocol": self.protocol,
            "ipv6": self.ipv6,
            "username": self.username,
            "password": self.password,
            "created_at": self.created_at,
            "rotated_at": self.rotated_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProxyEntry:
        """Construct and validate a ProxyEntry from a parsed dictionary."""
        if not isinstance(data, Mapping):
            raise ValueError("ProxyEntry data must be a mapping")
        for required_key in ("port", "protocol", "ipv6", "username", "password"):
            if required_key not in data:
                raise ValueError(f"ProxyEntry missing required key: '{required_key}'")
        return cls(
            port=data["port"],
            protocol=data["protocol"],
            ipv6=data["ipv6"],
            username=data["username"],
            password=data["password"],
            created_at=data.get("created_at") if "created_at" in data else utc_now_iso(),
            rotated_at=data.get("rotated_at"),
        )


@dataclass
class ProxyState:
    """Persistent collection of provisioned IPv6 proxies."""

    schema_version: int = 1
    proxies: list[ProxyEntry] = field(default_factory=list)
    updated_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.schema_version = _require_int(self.schema_version, "schema_version")
        if self.schema_version != 1:
            raise ValueError(f"Unsupported ProxyState schema_version: {self.schema_version}")
        if not isinstance(self.proxies, list):
            raise ValueError("Field 'proxies' must be a list")
        seen_ports: set[int] = set()
        validated: list[ProxyEntry] = []
        for entry in self.proxies:
            if not isinstance(entry, ProxyEntry):
                raise ValueError("All items in 'proxies' must be ProxyEntry instances")
            if entry.port in seen_ports:
                raise ValueError(f"Duplicate proxy port in state: {entry.port}")
            seen_ports.add(entry.port)
            validated.append(entry)
        self.proxies = validated
        self.updated_at = _require_str(self.updated_at, "updated_at")
        if not self.updated_at.strip():
            raise ValueError("Field 'updated_at' must not be empty")

    def to_dict(self) -> dict[str, Any]:
        """Serialize proxy state to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "proxies": [entry.to_dict() for entry in self.proxies],
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProxyState:
        """Construct and validate a ProxyState from a parsed dictionary."""
        if not isinstance(data, Mapping):
            raise ValueError("ProxyState data must be a mapping")
        if "schema_version" not in data:
            raise ValueError("ProxyState missing required key: 'schema_version'")
        if "proxies" not in data:
            raise ValueError("ProxyState missing required key: 'proxies'")
        raw_proxies = data["proxies"]
        if not isinstance(raw_proxies, list):
            raise ValueError("Field 'proxies' must be a list")
        proxies = [ProxyEntry.from_dict(item) for item in raw_proxies]
        updated_at = data["updated_at"] if "updated_at" in data else utc_now_iso()
        return cls(
            schema_version=data["schema_version"],
            proxies=proxies,
            updated_at=updated_at,
        )


@dataclass
class CheckResult:
    """Result of a live exit-IPv6 probe for a single proxy."""

    port: int
    protocol: str
    expected_ipv6: str
    observed_ipv6: str | None
    ok: bool
    latency_ms: float | None
    error: str | None

    def __post_init__(self) -> None:
        self.port = validate_port(self.port)
        self.protocol = _require_str(self.protocol, "protocol")
        if self.protocol not in VALID_PROXY_PROTOCOLS:
            raise ValueError(
                f"Invalid check protocol {self.protocol!r}; expected one of {sorted(VALID_PROXY_PROTOCOLS)}"
            )
        self.expected_ipv6 = canonicalize_ipv6(self.expected_ipv6)
        if self.observed_ipv6 is not None:
            self.observed_ipv6 = canonicalize_ipv6(self.observed_ipv6)
        self.ok = _require_bool(self.ok, "ok")
        if self.latency_ms is not None:
            if isinstance(self.latency_ms, bool) or not isinstance(self.latency_ms, (int, float)):
                raise ValueError("Field 'latency_ms' must be a number or None")
            if self.latency_ms < 0:
                raise ValueError("Field 'latency_ms' must be >= 0")
            self.latency_ms = float(self.latency_ms)
        if self.error is not None:
            self.error = _require_str(self.error, "error")

    def to_dict(self) -> dict[str, Any]:
        """Serialize check result to a JSON-compatible dictionary."""
        return {
            "port": self.port,
            "protocol": self.protocol,
            "expected_ipv6": self.expected_ipv6,
            "observed_ipv6": self.observed_ipv6,
            "ok": self.ok,
            "latency_ms": self.latency_ms,
            "error": self.error,
        }
