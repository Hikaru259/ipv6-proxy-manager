"""3proxy configuration renderer and systemd service apply/rollback engine."""

from __future__ import annotations

from collections import defaultdict
import ipaddress
import platform

from . import THREEPROXY_CFG
from .models import (
    VALID_PROXY_PROTOCOLS,
    AppConfig,
    ProxyEntry,
    ProxyState,
    canonicalize_ipv6,
    validate_credential,
    validate_port,
)
from .runner import CommandRunner

THREEPROXY_LOG_PATH = "/var/log/3proxy/3proxy.log"
_ARM64_ARCHES: frozenset[str] = frozenset({"arm64", "aarch64"})
_ARM64_MIN_STACKSIZE = 131072
_DEFAULT_BIND_IPV4 = "0.0.0.0"


class ProxyConfigError(ValueError):
    """Raised when proxy configuration fails validation or exceeds limits."""


class ProxyApplyError(RuntimeError):
    """Raised when applying 3proxy configuration fails."""


def _resolve_stacksize(config: AppConfig, arch: str | None) -> int:
    effective_arch = (arch if arch is not None else platform.machine()).strip().lower()
    if effective_arch in _ARM64_ARCHES:
        return max(config.stacksize, _ARM64_MIN_STACKSIZE)
    return config.stacksize


def _resolve_bind_ipv4(raw_bind: str) -> str:
    candidate = raw_bind.strip() if isinstance(raw_bind, str) else ""
    if not candidate:
        return _DEFAULT_BIND_IPV4
    try:
        return str(ipaddress.IPv4Address(candidate))
    except ValueError as exc:
        raise ProxyConfigError(f"Invalid bind_ipv4 address: {raw_bind!r}") from exc


def _validate_dns_servers(dns_servers: list[str]) -> list[str]:
    if not dns_servers:
        raise ProxyConfigError("At least one DNS server is required")
    cleaned: list[str] = []
    for item in dns_servers:
        if not isinstance(item, str):
            raise ProxyConfigError(f"Invalid DNS server entry: {item!r}")
        server = item.strip()
        if not server or any(ch.isspace() for ch in server):
            raise ProxyConfigError(f"Invalid DNS server entry: {item!r}")
        cleaned.append(server)
    return cleaned


def _validate_proxy_entry(entry: ProxyEntry) -> tuple[int, str, str, str, str]:
    try:
        port = validate_port(entry.port)
        protocol = entry.protocol
        if not isinstance(protocol, str) or protocol not in VALID_PROXY_PROTOCOLS:
            raise ProxyConfigError(
                f"Invalid proxy protocol {protocol!r}; expected one of {sorted(VALID_PROXY_PROTOCOLS)}"
            )
        ipv6 = canonicalize_ipv6(entry.ipv6)
        if not isinstance(entry.username, str) or not isinstance(entry.password, str):
            raise ProxyConfigError("Proxy username and password must be strings")
        if entry.username == "" and entry.password == "":
            username = ""
            password = ""
        elif entry.username == "" or entry.password == "":
            raise ProxyConfigError(
                "Both username and password must be empty for no-auth, or both must be valid credentials"
            )
        else:
            username = validate_credential(entry.username, "username")
            password = validate_credential(entry.password, "password")
    except ProxyConfigError:
        raise
    except (ValueError, TypeError) as exc:
        raise ProxyConfigError(str(exc)) from exc
    return port, protocol, ipv6, username, password


def render_3proxy_config(
    config: AppConfig,
    state: ProxyState,
    *,
    arch: str | None = None,
) -> tuple[str, list[str]]:
    """Render a deterministic 3proxy.cfg and return (rendered_cfg, warnings)."""
    proxy_count = len(state.proxies)
    if proxy_count > config.proxy_hard_limit:
        raise ProxyConfigError(
            f"Proxy count ({proxy_count}) exceeds proxy_hard_limit ({config.proxy_hard_limit})"
        )

    warnings: list[str] = []
    if proxy_count > config.proxy_soft_limit:
        warnings.append(
            f"Proxy count ({proxy_count}) exceeds proxy_soft_limit ({config.proxy_soft_limit}); "
            "memory and file-descriptor usage may be elevated."
        )

    dns_servers = _validate_dns_servers(config.dns_servers)
    bind_ipv4 = _resolve_bind_ipv4(config.bind_ipv4)
    effective_stacksize = _resolve_stacksize(config, arch)

    validated_entries = [_validate_proxy_entry(entry) for entry in state.proxies]
    validated_entries.sort(key=lambda item: item[0])

    seen_ports: set[int] = set()
    groups: dict[tuple[str, str], list[tuple[int, str, str]]] = defaultdict(list)
    for port, protocol, ipv6, username, password in validated_entries:
        if port in seen_ports:
            raise ProxyConfigError(f"Duplicate proxy port in state: {port}")
        seen_ports.add(port)
        groups[(username, password)].append((port, protocol, ipv6))

    lines: list[str] = [f"nserver {dns}" for dns in dns_servers]
    lines.extend(
        [
            "nscache 65536",
            "timeouts 1 5 30 60 180 1800 15 60",
            f"maxconn {config.maxconn}",
            f"stacksize {effective_stacksize}",
            f"log {THREEPROXY_LOG_PATH}" if config.log_to_file else "log /dev/null",
        ]
    )

    ip_flag = "-64" if config.allow_ipv4_fallback else "-6"
    for (username, password), entries in groups.items():
        if username == "" and password == "":
            lines.extend(
                [
                    "",
                    "flush",
                    "auth none",
                ]
            )
            if not config.allow_ipv4_fallback:
                lines.append("deny * * 0.0.0.0/0")
                lines.append("deny * * ::ffff:0:0/96")
            lines.append("allow *")
        else:
            lines.extend(
                [
                    "",
                    "flush",
                    "auth strong",
                    f"users {username}:CL:{password}",
                ]
            )
            if not config.allow_ipv4_fallback:
                lines.append("deny * * 0.0.0.0/0")
                lines.append("deny * * ::ffff:0:0/96")
            lines.append(f"allow {username}")
        for port, protocol, ipv6 in entries:
            if protocol == "http":
                lines.append(f"proxy {ip_flag} -n -a -p{port} -i{bind_ipv4} -e{ipv6}")
            else:
                lines.append(f"socks {ip_flag} -n -p{port} -i{bind_ipv4} -e{ipv6}")

    return "\n".join(lines) + "\n", warnings


def _is_service_active(runner: CommandRunner) -> bool:
    result = runner.run(["systemctl", "is-active", "3proxy"], check=False)
    return result.ok and result.stdout.strip() == "active"


def _rollback_3proxy_config(
    runner: CommandRunner,
    cfg_path: str,
    previous_cfg: str | None,
) -> None:
    try:
        if previous_cfg is not None:
            runner.write_text(cfg_path, previous_cfg, mode=0o640)
        else:
            runner.remove_file(cfg_path)
    finally:
        try:
            runner.run(["systemctl", "restart", "3proxy"], check=False)
        except Exception:
            pass


def apply_3proxy_config(
    runner: CommandRunner,
    config: AppConfig,
    state: ProxyState,
    *,
    cfg_path: str = THREEPROXY_CFG,
    arch: str | None = None,
) -> list[str]:
    """Render, apply, and verify 3proxy configuration with rollback on failure."""
    rendered_cfg, warnings = render_3proxy_config(config, state, arch=arch)

    if not state.proxies:
        runner.run(["systemctl", "stop", "3proxy"], check=False)
        runner.write_text(cfg_path, rendered_cfg, mode=0o640)
        return warnings

    previous_cfg: str | None = (
        runner.read_text(cfg_path) if runner.path_exists(cfg_path) else None
    )
    runner.write_text(cfg_path, rendered_cfg, mode=0o640)

    try:
        enable_res = runner.run(["systemctl", "enable", "3proxy"], check=False)
        if not enable_res.ok:
            detail = (
                enable_res.stderr.strip()
                or enable_res.stdout.strip()
                or f"exit code {enable_res.returncode}"
            )
            raise ProxyApplyError(f"Failed to enable 3proxy service: {detail}")

        reloaded = False
        if _is_service_active(runner):
            reload_res = runner.run(["systemctl", "reload", "3proxy"], check=False)
            reloaded = reload_res.ok

        if not reloaded:
            restart_res = runner.run(["systemctl", "restart", "3proxy"], check=False)
            if not restart_res.ok:
                detail = (
                    restart_res.stderr.strip()
                    or restart_res.stdout.strip()
                    or f"exit code {restart_res.returncode}"
                )
                raise ProxyApplyError(f"Failed to restart 3proxy service: {detail}")

        if not _is_service_active(runner):
            raise ProxyApplyError(
                "3proxy service is not active after applying configuration"
            )
    except ProxyApplyError:
        _rollback_3proxy_config(runner, cfg_path, previous_cfg)
        raise
    except Exception as exc:
        _rollback_3proxy_config(runner, cfg_path, previous_cfg)
        raise ProxyApplyError(
            f"Unexpected error applying 3proxy configuration: {exc}"
        ) from exc

    return warnings


def stop_and_disable_3proxy(runner: CommandRunner) -> None:
    """Stop and disable the 3proxy systemd service."""
    runner.run(["systemctl", "stop", "3proxy"], check=False)
    runner.run(["systemctl", "disable", "3proxy"], check=False)
