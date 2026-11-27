"""Command-line interface and interactive levip6-style menu for ipv6proxy."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import contextlib
import getpass
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, TextIO

from . import __version__
from .engine_3proxy import ProxyApplyError
from .firewall import FirewallSafetyError
from .models import VALID_PROXY_PROTOCOLS, VALID_ROUTING_MODES, validate_port
from .network import NetworkCapabilityError, NetworkRoutingError
from .runner import CommandExecutionError, SubprocessRunner
from .service import ProxyManager, ProxyServiceError
from .store import JsonStore, StoreError
from .ui_auth import UiAuthError, UiAuthManager

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}\Z", re.ASCII)
_MANIFEST_INSTALLER_RE = re.compile(r"^([0-9a-fA-F]{64})  install\.sh$", re.ASCII)
_EXPORT_FORMATS = ("ip:port:user:pass", "user:pass@ip:port", "url", "json", "csv")


class _MenuEOF(Exception):
    """Internal sentinel raised when interactive stdin reaches EOF."""


def _json_default(obj: Any) -> Any:
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        return obj.to_dict()
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def _dump_json(payload: Any) -> str:
    return json.dumps(payload, indent=2, default=_json_default) + "\n"


def _write_line(stream: TextIO, text: str = "") -> None:
    stream.write(f"{text}\n")
    stream.flush()


def _redact_secrets(text: str, secrets_list: Sequence[str]) -> str:
    redacted = text
    unique = sorted({s for s in secrets_list if s}, key=len, reverse=True)
    for secret in unique:
        redacted = redacted.replace(secret, "***")
    return redacted


def _parse_ports_csv(raw: str) -> list[int]:
    if not raw or not raw.strip():
        raise ProxyServiceError("Port list cannot be empty")
    ports: list[int] = []
    seen: set[int] = set()
    for token in raw.split(","):
        cleaned = token.strip()
        if not cleaned:
            raise ProxyServiceError(f"Invalid port list {raw!r}: empty entry")
        if not cleaned.isdigit():
            raise ProxyServiceError(f"Invalid port {cleaned!r}: must be an integer 1024..65535")
        port = validate_port(int(cleaned))
        if port not in seen:
            seen.add(port)
            ports.append(port)
    return ports


def _resolve_env_secret(env_var: str, label: str, secrets_list: list[str]) -> str:
    value = os.environ.get(env_var)
    if value is None or not value:
        raise ProxyServiceError(f"Environment variable {env_var!r} for {label} is unset or empty")
    secrets_list.append(value)
    return value


def _read_ui_password(
    stdin: TextIO | None,
    stdout: TextIO,
    secrets_list: list[str],
    prompt: str = "Web UI admin password (min 10 chars): ",
) -> str:
    if stdin is None:
        secret = getpass.getpass(prompt)
    else:
        stdout.write(prompt)
        stdout.flush()
        line = stdin.readline()
        if line == "":
            raise ProxyServiceError("No password provided on stdin")
        secret = line.rstrip("\r\n")
    if secret:
        secrets_list.append(secret)
    if not secret:
        raise ProxyServiceError("Web UI admin password cannot be empty")
    return secret


def _build_default_manager() -> ProxyManager:
    runner = SubprocessRunner()
    store = JsonStore()
    ui_auth = UiAuthManager(store)
    return ProxyManager(runner, store, ui_auth)


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI argument parser with all non-interactive subcommands."""
    parser = argparse.ArgumentParser(
        prog="ipv6proxy",
        description="Production IPv6 HTTP/SOCKS5 proxy manager powered by 3proxy.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command")

    # status
    p_status = subparsers.add_parser("status", help="Show system, service, subnet, and proxy status.")
    p_status.add_argument("--json", action="store_true", help="Output JSON.")

    # net-setup
    p_net_setup = subparsers.add_parser("net-setup", help="Detect or configure IPv6 network and routing.")
    p_net_setup.add_argument("--subnet", dest="subnet_cidr", default=None, help="IPv6 subnet CIDR (e.g. 2001:db8:1::/64).")
    p_net_setup.add_argument("--gateway", dest="gateway_ipv6", default=None, help="IPv6 default gateway.")
    p_net_setup.add_argument("--iface", dest="interface", default=None, help="Network interface name.")
    p_net_setup.add_argument(
        "--mode",
        dest="routing_mode",
        choices=sorted(VALID_ROUTING_MODES),
        default=None,
        help="IPv6 routing mode.",
    )
    p_net_setup.add_argument("--public-ipv4", dest="public_ipv4", default=None, help="Public IPv4 shown in exports.")
    p_net_setup.add_argument("--bind-ipv4", dest="bind_ipv4", default=None, help="Local IPv4 bind address for 3proxy.")
    p_net_setup.add_argument("--primary-ipv6", dest="primary_ipv6", default=None, help="Primary host IPv6 to protect.")
    p_net_setup.add_argument("--auto", action="store_true", help="Auto-detect missing network settings and probe public IPv4.")
    p_net_setup.add_argument("--json", action="store_true", help="Output JSON.")

    # net-apply / net-clear
    subparsers.add_parser("net-apply", help="Apply saved sysctl tuning and IPv6 routing (systemd).")
    subparsers.add_parser("net-clear", help="Clear managed IPv6 routing (systemd).")

    # create
    p_create = subparsers.add_parser("create", help="Create authenticated IPv6 proxies.")
    p_create.add_argument("--count", type=int, required=True, help="Number of proxies to create.")
    p_create.add_argument("--start-port", type=int, default=10000, help="First candidate TCP port (default: 10000).")
    p_create.add_argument(
        "--protocol",
        choices=("http", "socks5", "both"),
        default="http",
        help="Proxy protocol (default: http).",
    )
    p_create.add_argument(
        "--auth-mode",
        choices=("shared", "random"),
        default="shared",
        help="Credential mode (default: shared).",
    )
    p_create.add_argument("--user", dest="user", default=None, help="Shared proxy username.")
    p_create.add_argument("--pass", dest="password", default=None, help="Shared proxy password.")
    p_create.add_argument("--pass-env", dest="pass_env", default=None, help="Env var holding shared proxy password.")
    p_create.add_argument("--replace", action="store_true", help="Replace existing proxies instead of appending.")
    p_create.add_argument("--force-ssh-port", type=int, default=None, help="Fallback SSH port if SSH detection fails.")
    p_create.add_argument("--json", action="store_true", help="Output JSON.")

    # list
    p_list = subparsers.add_parser("list", help="List configured proxies.")
    p_list.add_argument(
        "--protocol",
        choices=sorted(VALID_PROXY_PROTOCOLS),
        default=None,
        help="Filter by protocol.",
    )
    p_list.add_argument("--json", action="store_true", help="Output JSON.")

    # export
    p_export = subparsers.add_parser("export", help="Export proxy list in client-ready format.")
    p_export.add_argument("--output", default=None, help="Write exported proxies to FILE.")
    p_export.add_argument(
        "--protocol",
        choices=sorted(VALID_PROXY_PROTOCOLS),
        default=None,
        help="Filter by protocol.",
    )
    p_export.add_argument(
        "--format",
        dest="fmt",
        choices=_EXPORT_FORMATS,
        default="ip:port:user:pass",
        help="Export format (default: ip:port:user:pass).",
    )

    # rotate
    p_rotate = subparsers.add_parser("rotate", help="Rotate IPv6 exit addresses for all or selected ports.")
    rot_group = p_rotate.add_mutually_exclusive_group(required=True)
    rot_group.add_argument("--all", action="store_true", help="Rotate all existing proxies.")
    rot_group.add_argument("--ports", default=None, help="Comma-separated proxy ports to rotate.")
    p_rotate.add_argument("--json", action="store_true", help="Output JSON.")

    # passwd
    p_passwd = subparsers.add_parser("passwd", help="Update proxy credentials.")
    p_passwd.add_argument("--random", action="store_true", help="Generate unique random credentials per proxy.")
    p_passwd.add_argument("--user", dest="user", default=None, help="New username.")
    p_passwd.add_argument("--pass", dest="password", default=None, help="New password.")
    p_passwd.add_argument("--pass-env", dest="pass_env", default=None, help="Env var holding new password.")
    p_passwd.add_argument("--ports", default=None, help="Comma-separated proxy ports to update.")
    p_passwd.add_argument("--json", action="store_true", help="Output JSON.")

    # check
    p_check = subparsers.add_parser("check", help="Verify live IPv6 exit connectivity for active proxies.")
    p_check.add_argument("--ports", default=None, help="Comma-separated proxy ports to check.")
    p_check.add_argument("--workers", type=int, default=25, help="Concurrent worker count (default: 25).")
    p_check.add_argument("--timeout", type=float, default=8.0, help="Per-proxy check timeout in seconds (default: 8.0).")
    p_check.add_argument("--allow-partial", action="store_true", help="Exit 0 even if some or all checks fail.")
    p_check.add_argument("--json", action="store_true", help="Output JSON.")

    # delete
    p_delete = subparsers.add_parser("delete", help="Delete all or selected proxies.")
    del_group = p_delete.add_mutually_exclusive_group(required=True)
    del_group.add_argument("--all", action="store_true", help="Delete all proxies.")
    del_group.add_argument("--ports", default=None, help="Comma-separated proxy ports to delete.")
    p_delete.add_argument("--force-ssh-port", type=int, default=None, help="Fallback SSH port if SSH detection fails.")
    p_delete.add_argument("--json", action="store_true", help="Output JSON.")

    # ui
    p_ui = subparsers.add_parser("ui", help="Manage optional Web UI.")
    ui_sub = p_ui.add_subparsers(dest="ui_command")

    p_ui_enable = ui_sub.add_parser("enable", help="Enable Web UI service and configure admin credentials.")
    p_ui_enable.add_argument("--bind", default="127.0.0.1", help="Bind IP (e.g. 127.0.0.1 or 0.0.0.0).")
    p_ui_enable.add_argument("--port", type=int, default=8443, help="TCP port for Web UI (default: 8443).")
    p_ui_enable.add_argument("--user", default="admin", help="Admin username (default: admin).")
    p_ui_enable.add_argument("--pass-env", dest="pass_env", default=None, help="Env var holding admin password.")
    p_ui_enable.add_argument("--no-tls", action="store_true", help="Serve plain HTTP instead of HTTPS.")
    p_ui_enable.add_argument("--force-ssh-port", type=int, default=None, help="Fallback SSH port if SSH detection fails.")
    p_ui_enable.add_argument("--json", action="store_true", help="Output JSON.")

    p_ui_disable = ui_sub.add_parser("disable", help="Disable Web UI service and close public UI firewall rule.")
    p_ui_disable.add_argument("--force-ssh-port", type=int, default=None, help="Fallback SSH port if SSH detection fails.")
    p_ui_disable.add_argument("--json", action="store_true", help="Output JSON.")

    p_ui_passwd = ui_sub.add_parser("passwd", help="Rotate Web UI admin credentials.")
    p_ui_passwd.add_argument("--user", default="admin", help="Admin username (default: admin).")
    p_ui_passwd.add_argument("--pass-env", dest="pass_env", default=None, help="Env var holding admin password.")
    p_ui_passwd.add_argument("--json", action="store_true", help="Output JSON.")

    p_ui_status = ui_sub.add_parser("status", help="Show Web UI configuration and service status.")
    p_ui_status.add_argument("--json", action="store_true", help="Output JSON.")

    p_ui_serve = ui_sub.add_parser("serve", help="Run the Web UI HTTP/HTTPS server.")
    p_ui_serve.add_argument("--host", default=None, help="Override configured bind address.")
    p_ui_serve.add_argument("--port", type=int, default=None, help="Override configured port.")
    p_ui_serve.add_argument("--no-tls", action="store_true", help="Disable TLS regardless of config.")

    # update
    p_update = subparsers.add_parser("update", help="Download, verify, and apply release update.")
    p_update.add_argument("--base-url", default=None, help="Release base URL (overrides saved script_base_url).")
    p_update.add_argument("--token-env", default=None, help="Env var holding optional Bearer download token.")
    p_update.add_argument("--allow-insecure-http", action="store_true", help="Allow plain http:// release URL.")
    p_update.add_argument(
        "--expected-manifest-sha256",
        default=None,
        help="Expected 64-char hex SHA-256 of manifest.sha256.",
    )

    # uninstall
    p_uninstall = subparsers.add_parser("uninstall", help="Stop services, clear routing/firewall, and uninstall.")
    p_uninstall.add_argument("--yes", action="store_true", help="Confirm uninstallation without prompting.")
    p_uninstall.add_argument("--keep-config", action="store_true", help="Preserve /etc/ipv6proxy JSON config/state.")
    p_uninstall.add_argument("--json", action="store_true", help="Output JSON.")

    return parser


def _format_status(status: dict[str, Any]) -> str:
    ram = status.get("ram", {})
    disk = status.get("disk", {})
    subnet = status.get("subnet", {})
    proxies = status.get("proxies", {})
    cfg = status.get("config", {})
    services = status.get("services", {})

    lines = [
        "=== ipv6proxy Status ===",
        f"Interface:    {cfg.get('interface') or '(unconfigured)'}",
        f"Routing mode: {cfg.get('routing_mode', '')}",
        f"Bind IPv4:    {cfg.get('bind_ipv4', '')}",
        f"Public IPv4:  {cfg.get('public_ipv4') or '(none)'}",
        f"Primary IPv6: {cfg.get('primary_ipv6') or '(none)'}",
        f"Gateway IPv6: {cfg.get('gateway_ipv6') or '(none)'}",
        (
            f"Subnet:       {subnet.get('cidr')} "
            f"(usable={subnet.get('total_usable')}, used={subnet.get('used')}, avail={subnet.get('available')})"
            if subnet.get("configured")
            else "Subnet:       (unconfigured)"
        ),
        f"Proxies:      total={proxies.get('total', 0)} (http={proxies.get('http', 0)}, socks5={proxies.get('socks5', 0)})",
        f"RAM (MB):     total={ram.get('total_mb')} avail={ram.get('available_mb')} used={ram.get('used_mb')}",
        f"Disk (MB):    total={disk.get('total_mb')} free={disk.get('free_mb')} used={disk.get('used_mb')}",
        (
            f"Web UI:       enabled={cfg.get('ui_enabled')} "
            f"bind={cfg.get('ui_bind')}:{cfg.get('ui_port')} tls={cfg.get('ui_tls')}"
        ),
        "Services:",
    ]
    for unit, info in services.items():
        rss = f" rss={info['rss_mb']}MB" if info.get("rss_mb") is not None else ""
        lines.append(f"  - {unit}: {info.get('state', 'unknown')}{rss}")
    return "\n".join(lines)


def _format_proxy_table(proxies: list[Any], host: str) -> str:
    if not proxies:
        return "No proxies configured."
    lines = [f"{'PORT':<7} {'PROTO':<7} {'USERNAME':<16} {'IPV6':<40} {'HOST'}"]
    for entry in proxies:
        lines.append(
            f"{entry.port:<7} {entry.protocol:<7} {entry.username:<16} {entry.ipv6:<40} {host}"
        )
    return "\n".join(lines)


def _display_host_from_manager(manager: ProxyManager) -> str:
    cfg = manager.store.load_config()
    if cfg.public_ipv4.strip():
        return cfg.public_ipv4.strip()
    if cfg.bind_ipv4.strip() and cfg.bind_ipv4.strip() != "0.0.0.0":
        return cfg.bind_ipv4.strip()
    return "127.0.0.1"


def _run_update(
    manager: ProxyManager,
    *,
    base_url: str | None,
    token_env: str | None,
    allow_insecure_http: bool,
    expected_manifest_sha256: str | None,
    secrets_list: list[str],
    stdout: TextIO,
    stderr: TextIO,
) -> None:
    config = manager.store.load_config()
    resolved_url = (
        base_url
        if base_url is not None
        else (config.script_base_url or os.environ.get("SCRIPT_BASE_URL", ""))
    ).strip().rstrip("/")

    if not resolved_url or "<OWNER>/<REPO>" in resolved_url:
        raise ProxyServiceError(
            "Release base URL is not configured; pass --base-url or set script_base_url in config.json"
        )
    if any(ch.isspace() for ch in resolved_url):
        raise ProxyServiceError("Invalid release base URL: must not contain whitespace")

    lower_url = resolved_url.lower()
    if lower_url.startswith("http://"):
        if not allow_insecure_http:
            raise ProxyServiceError(
                f"Insecure http:// URL rejected ({resolved_url!r}). Use https:// or pass --allow-insecure-http"
            )
        _write_line(
            stderr,
            "[update][WARN] --allow-insecure-http is active; downloading over unencrypted HTTP.",
        )
    elif not lower_url.startswith("https://"):
        raise ProxyServiceError(
            f"Unsupported URL scheme in {resolved_url!r}; only https:// (or http:// with --allow-insecure-http) is allowed"
        )

    pin_hex = (
        expected_manifest_sha256
        if expected_manifest_sha256 is not None
        else os.environ.get("EXPECTED_MANIFEST_SHA256", "")
    ).strip()
    if pin_hex and not _SHA256_RE.match(pin_hex):
        raise ProxyServiceError("Invalid --expected-manifest-sha256: must be 64 hexadecimal characters")

    token = ""
    if token_env is not None:
        token = _resolve_env_secret(token_env, "update bearer token", secrets_list)
    else:
        env_token = os.environ.get("SCRIPT_AUTH_TOKEN", "")
        if env_token:
            secrets_list.append(env_token)
            token = env_token
    if "\n" in token or "\r" in token:
        raise ProxyServiceError("Invalid bearer token: must not contain newline characters")

    proto_spec = "=https,http" if allow_insecure_http else "=https"

    def _download(url: str, dest: Path) -> None:
        if token:
            escaped = token.replace("\\", "\\\\").replace('"', '\\"')
            curl_cfg = f'header = "Authorization: Bearer {escaped}"\n'
            cmd = [
                "curl",
                "-K",
                "-",
                "--fail",
                "--show-error",
                "--silent",
                "--location",
                "--proto",
                proto_spec,
                "-o",
                str(dest),
                url,
            ]
            manager.runner.run(cmd, input_text=curl_cfg, timeout=60.0, check=True)
        else:
            cmd = [
                "curl",
                "--fail",
                "--show-error",
                "--silent",
                "--location",
                "--proto",
                proto_spec,
                "-o",
                str(dest),
                url,
            ]
            manager.runner.run(cmd, timeout=60.0, check=True)

    with tempfile.TemporaryDirectory(prefix="ipv6proxy-update-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        manifest_path = tmp_path / "manifest.sha256"
        install_sh_path = tmp_path / "install.sh"

        _download(f"{resolved_url}/manifest.sha256", manifest_path)
        _download(f"{resolved_url}/install.sh", install_sh_path)

        if pin_hex:
            manager.runner.run(
                ["sha256sum", "-c", "-"],
                input_text=f"{pin_hex.lower()}  {manifest_path}\n",
                check=True,
            )

        manifest_text = (
            manager.runner.read_text(manifest_path)
            if manager.runner.path_exists(manifest_path)
            else manifest_path.read_text(encoding="utf-8")
        )
        install_sha: str | None = None
        for line in manifest_text.splitlines():
            match = _MANIFEST_INSTALLER_RE.match(line.strip("\r"))
            if match:
                install_sha = match.group(1).lower()
                break
        if install_sha is None:
            raise ProxyServiceError("manifest.sha256 missing a valid SHA-256 entry for install.sh")

        manager.runner.run(
            ["sha256sum", "-c", "-"],
            input_text=f"{install_sha}  {install_sh_path}\n",
            check=True,
        )

        bash_cmd = [
            "bash",
            str(install_sh_path),
            "--update",
            "--base-url",
            resolved_url,
        ]
        if allow_insecure_http:
            bash_cmd.append("--allow-insecure-http")
        if pin_hex:
            bash_cmd.extend(["--expected-manifest-sha256", pin_hex.lower()])

        env = {**os.environ, "SCRIPT_AUTH_TOKEN": token} if token else None
        result = manager.runner.run(bash_cmd, timeout=300.0, check=True, env=env)
        if result.stdout.strip():
            _write_line(stdout, result.stdout.rstrip())
        else:
            _write_line(stdout, f"Update completed from {resolved_url}")


def _handle_status(args: argparse.Namespace, manager: ProxyManager, stdout: TextIO) -> int:
    status = manager.get_status()
    if args.json:
        stdout.write(_dump_json(status))
        stdout.flush()
    else:
        _write_line(stdout, _format_status(status))
    return 0


def _handle_net_setup(args: argparse.Namespace, manager: ProxyManager, stdout: TextIO) -> int:
    cfg = manager.setup_network(
        subnet_cidr=args.subnet_cidr,
        gateway_ipv6=args.gateway_ipv6,
        interface=args.interface,
        routing_mode=args.routing_mode,
        public_ipv4=args.public_ipv4,
        bind_ipv4=args.bind_ipv4,
        primary_ipv6=args.primary_ipv6,
        enable_ipv6_flag=True,
        probe_public_ipv4=bool(args.auto),
    )
    if args.json:
        stdout.write(_dump_json(cfg.to_dict()))
        stdout.flush()
    else:
        _write_line(
            stdout,
            (
                f"Network configured: iface={cfg.interface} mode={cfg.routing_mode} "
                f"subnet={cfg.subnet_cidr} gateway={cfg.gateway_ipv6 or '(none)'} "
                f"public_ipv4={cfg.public_ipv4 or '(none)'} bind_ipv4={cfg.bind_ipv4}"
            ),
        )
    return 0


def _handle_create(
    args: argparse.Namespace,
    manager: ProxyManager,
    secrets_list: list[str],
    stdout: TextIO,
) -> int:
    if args.password is not None and args.pass_env is not None:
        raise ProxyServiceError("Cannot specify both --pass and --pass-env")

    shared_pass: str | None
    if args.pass_env is not None:
        shared_pass = _resolve_env_secret(args.pass_env, "proxy password", secrets_list)
    else:
        shared_pass = args.password
        if shared_pass:
            secrets_list.append(shared_pass)

    if args.auth_mode == "random" and (args.user is not None or shared_pass is not None):
        raise ProxyServiceError("--user, --pass, and --pass-env cannot be used with --auth-mode random")

    res = manager.create_proxies(
        count=args.count,
        start_port=args.start_port,
        protocol=args.protocol,
        auth_mode=args.auth_mode,
        shared_user=args.user,
        shared_pass=shared_pass,
        replace_existing=bool(args.replace),
        force_ssh_port=args.force_ssh_port,
    )
    if args.json:
        stdout.write(_dump_json(res))
        stdout.flush()
    else:
        _write_line(stdout, f"Created {len(res['created'])} proxies (total: {res['total']}).")
        for warn in res.get("warnings", []):
            _write_line(stdout, f"[WARN] {warn}")
    return 0


def _handle_list(args: argparse.Namespace, manager: ProxyManager, stdout: TextIO) -> int:
    proxies = manager.list_proxies(protocol_filter=args.protocol)
    if args.json:
        stdout.write(_dump_json([entry.to_dict() for entry in proxies]))
        stdout.flush()
    else:
        host = _display_host_from_manager(manager)
        _write_line(stdout, _format_proxy_table(proxies, host))
    return 0


def _handle_export(args: argparse.Namespace, manager: ProxyManager, stdout: TextIO) -> int:
    exported = manager.export_proxies(fmt=args.fmt, protocol_filter=args.protocol)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(exported)
        _write_line(stdout, f"Exported proxies to {out_path}")
    else:
        stdout.write(exported)
        stdout.flush()
    return 0


def _handle_rotate(args: argparse.Namespace, manager: ProxyManager, stdout: TextIO) -> int:
    ports = None if args.all else _parse_ports_csv(args.ports)
    res = manager.rotate_proxies(ports=ports)
    if args.json:
        stdout.write(_dump_json(res))
        stdout.flush()
    else:
        _write_line(stdout, f"Rotated {len(res['rotated'])} proxies (total: {res['total']}).")
    return 0


def _handle_passwd(
    args: argparse.Namespace,
    manager: ProxyManager,
    secrets_list: list[str],
    stdout: TextIO,
) -> int:
    if args.random and (args.user is not None or args.password is not None or args.pass_env is not None):
        raise ProxyServiceError("--random cannot be combined with --user, --pass, or --pass-env")
    if args.password is not None and args.pass_env is not None:
        raise ProxyServiceError("Cannot specify both --pass and --pass-env")

    ports = _parse_ports_csv(args.ports) if args.ports is not None else None
    if args.random:
        res = manager.update_credentials(ports=ports, random_per_proxy=True)
    else:
        password: str | None
        if args.pass_env is not None:
            password = _resolve_env_secret(args.pass_env, "proxy password", secrets_list)
        else:
            password = args.password
            if password:
                secrets_list.append(password)
        if args.user is None and password is None:
            raise ProxyServiceError("Provide --random or --user / --pass / --pass-env")
        res = manager.update_credentials(
            username=args.user,
            password=password,
            ports=ports,
            random_per_proxy=False,
        )

    if args.json:
        stdout.write(_dump_json(res))
        stdout.flush()
    else:
        _write_line(stdout, f"Updated credentials for {len(res['updated'])} proxies.")
    return 0


def _handle_check(args: argparse.Namespace, manager: ProxyManager, stdout: TextIO) -> int:
    ports = _parse_ports_csv(args.ports) if args.ports is not None else None
    summary = manager.check_proxies(
        ports=ports,
        max_workers=args.workers,
        timeout=args.timeout,
    )
    if args.json:
        stdout.write(_dump_json(summary))
        stdout.flush()
    else:
        _write_line(
            stdout,
            (
                f"Checked {summary['total']} proxies: "
                f"passed={summary['passed']} failed={summary['failed']} "
                f"avg_latency_ms={summary['avg_latency_ms']}"
            ),
        )
        for item in summary.get("results", []):
            state = "OK" if item.get("ok") else f"FAIL ({item.get('error')})"
            _write_line(
                stdout,
                f"  - port={item.get('port')} proto={item.get('protocol')} "
                f"expected={item.get('expected_ipv6')} observed={item.get('observed_ipv6')} -> {state}",
            )

    if (summary["failed"] > 0 or summary["total"] == 0) and not args.allow_partial:
        return 1
    return 0


def _handle_delete(args: argparse.Namespace, manager: ProxyManager, stdout: TextIO) -> int:
    ports = None if args.all else _parse_ports_csv(args.ports)
    res = manager.delete_proxies(ports=ports, force_ssh_port=args.force_ssh_port)
    if args.json:
        stdout.write(_dump_json(res))
        stdout.flush()
    else:
        _write_line(stdout, f"Deleted {len(res['deleted'])} proxies (remaining: {res['remaining']}).")
    return 0


def _handle_ui(
    args: argparse.Namespace,
    parser: argparse.ArgumentParser,
    manager: ProxyManager,
    secrets_list: list[str],
    stdin: TextIO | None,
    stdout: TextIO,
) -> int:
    ui_cmd = getattr(args, "ui_command", None)
    if not ui_cmd:
        parser.parse_args(["ui", "--help"])
        return 2

    if ui_cmd == "enable":
        if args.pass_env is not None:
            password = _resolve_env_secret(args.pass_env, "Web UI admin password", secrets_list)
        else:
            password = _read_ui_password(stdin, stdout, secrets_list)
        res = manager.enable_ui(
            bind=args.bind,
            port=args.port,
            username=args.user,
            password=password,
            tls=not args.no_tls,
            force_ssh_port=args.force_ssh_port,
        )
        if args.json:
            stdout.write(_dump_json(res))
            stdout.flush()
        else:
            scheme = "https" if res["ui_tls"] else "http"
            _write_line(stdout, f"Web UI enabled on {scheme}://{res['ui_bind']}:{res['ui_port']}")
        return 0

    if ui_cmd == "disable":
        res = manager.disable_ui(force_ssh_port=args.force_ssh_port)
        if args.json:
            stdout.write(_dump_json(res))
            stdout.flush()
        else:
            _write_line(stdout, "Web UI disabled.")
        return 0

    if ui_cmd == "passwd":
        if args.pass_env is not None:
            password = _resolve_env_secret(args.pass_env, "Web UI admin password", secrets_list)
        else:
            password = _read_ui_password(stdin, stdout, secrets_list)
        manager.set_ui_password(args.user, password)
        if args.json:
            stdout.write(_dump_json({"updated": True, "username": args.user}))
            stdout.flush()
        else:
            _write_line(stdout, f"Updated Web UI credentials for {args.user}.")
        return 0

    if ui_cmd == "status":
        status = manager.get_status()
        cfg = status.get("config", {})
        svc = status.get("services", {}).get("ipv6proxy-ui", {})
        payload = {
            "ui_enabled": cfg.get("ui_enabled", False),
            "ui_bind": cfg.get("ui_bind", "127.0.0.1"),
            "ui_port": cfg.get("ui_port", 8443),
            "ui_tls": cfg.get("ui_tls", True),
            "auth_configured": manager.ui_auth.is_configured(),
            "service": svc,
        }
        if args.json:
            stdout.write(_dump_json(payload))
            stdout.flush()
        else:
            _write_line(
                stdout,
                (
                    f"Web UI: enabled={payload['ui_enabled']} bind={payload['ui_bind']}:{payload['ui_port']} "
                    f"tls={payload['ui_tls']} auth_configured={payload['auth_configured']} "
                    f"service={svc.get('state', 'unknown')}"
                ),
            )
        return 0

    if ui_cmd == "serve":
        from .ui_server import run_ui_server

        run_ui_server(
            manager,
            host=args.host,
            port=args.port,
            tls=False if args.no_tls else None,
        )
        return 0

    raise ProxyServiceError(f"Unknown ui subcommand: {ui_cmd}")


def _handle_uninstall(
    args: argparse.Namespace,
    manager: ProxyManager,
    stdin: TextIO | None,
    stdout: TextIO,
) -> int:
    if not args.yes:
        inp = stdin if stdin is not None else sys.stdin
        stdout.write("Confirm complete uninstallation of ipv6proxy? [y/N]: ")
        stdout.flush()
        reply = inp.readline()
        if reply.strip().lower() not in {"y", "yes"}:
            _write_line(stdout, "Uninstall cancelled.")
            return 1

    res = manager.uninstall(purge_config=not args.keep_config)
    if args.json:
        stdout.write(_dump_json(res))
        stdout.flush()
    else:
        _write_line(
            stdout,
            (
                f"Uninstalled ipv6proxy (removed_files={len(res['removed_files'])}, "
                f"removed_ufw_rules={res['removed_ufw_rules']}, purged_config={res['purged_config']})."
            ),
        )
    return 0


def _menu_prompt(inp: TextIO, out: TextIO, label: str, *, default: str | None = None) -> str:
    suffix = f" [{default}]" if default is not None else ""
    out.write(f"{label}{suffix}: ")
    out.flush()
    line = inp.readline()
    if line == "":
        raise _MenuEOF()
    cleaned = line.rstrip("\r\n").strip()
    if not cleaned and default is not None:
        return default
    return cleaned


def _menu_prompt_optional(inp: TextIO, out: TextIO, label: str) -> str | None:
    val = _menu_prompt(inp, out, label)
    return val if val else None


def _menu_prompt_secret(inp: TextIO, out: TextIO, label: str, secrets_list: list[str]) -> str:
    if inp is sys.stdin and getattr(inp, "isatty", lambda: False)():
        secret = getpass.getpass(f"{label}: ")
    else:
        out.write(f"{label}: ")
        out.flush()
        line = inp.readline()
        if line == "":
            raise _MenuEOF()
        secret = line.rstrip("\r\n")
    if secret:
        secrets_list.append(secret)
    return secret


def _menu_render(out: TextIO) -> None:
    menu_lines = [
        "",
        "==========================================",
        "        IPv6 Proxy Manager (ipv6proxy)    ",
        "==========================================",
        " 1. Kiểm tra & Bật IPv6 / Trạng thái hệ thống",
        " 2. Cấu hình IPv6 chính / Subnet / Gateway",
        " 3. Tạo hàng loạt IPv6 Proxy",
        " 4. Xem & Xuất danh sách Proxy",
        " 5. Đổi Username / Password Proxy",
        " 6. Xoay (Rotate) IPv6 mới",
        " 7. Kiểm tra sống/chết & Exit IPv6",
        " 8. Xóa Proxy",
        " 9. Quản lý Web UI tùy chọn",
        "10. Cập nhật công cụ",
        "11. Gỡ cài đặt hoàn toàn",
        " 0. Thoát",
        "------------------------------------------",
    ]
    for line in menu_lines:
        _write_line(out, line)


def run_interactive_menu(
    manager: ProxyManager,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Run the interactive levip6-style numbered menu delegating all logic to ProxyManager."""
    inp = stdin if stdin is not None else sys.stdin
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    secrets_list: list[str] = []

    while True:
        _menu_render(out)
        try:
            choice = _menu_prompt(inp, out, "Chọn chức năng (0-11)")
        except _MenuEOF:
            return 0

        if choice == "0":
            _write_line(out, "Đã thoát.")
            return 0

        try:
            if choice == "1":
                status = manager.get_status()
                _write_line(out, _format_status(status))
            elif choice == "2":
                subnet = _menu_prompt_optional(inp, out, "Subnet CIDR (Enter = tự động)")
                gateway = _menu_prompt_optional(inp, out, "Gateway IPv6 (Enter = tự động)")
                iface = _menu_prompt_optional(inp, out, "Network interface (Enter = tự động)")
                mode = _menu_prompt_optional(
                    inp,
                    out,
                    "Routing mode [local-route-ndppd/local-route/interface-addr] (Enter = mặc định)",
                )
                pub_v4 = _menu_prompt_optional(inp, out, "Public IPv4 (Enter = tự động)")
                bind_v4 = _menu_prompt_optional(inp, out, "Bind IPv4 (Enter = tự động)")
                prim_v6 = _menu_prompt_optional(inp, out, "Primary IPv6 (Enter = tự động)")
                cfg = manager.setup_network(
                    subnet_cidr=subnet,
                    gateway_ipv6=gateway,
                    interface=iface,
                    routing_mode=mode,
                    public_ipv4=pub_v4,
                    bind_ipv4=bind_v4,
                    primary_ipv6=prim_v6,
                    enable_ipv6_flag=True,
                    probe_public_ipv4=True,
                )
                _write_line(
                    out,
                    f"Đã lưu cấu hình mạng: {cfg.interface} | {cfg.subnet_cidr} | mode={cfg.routing_mode}",
                )
            elif choice == "3":
                raw_count = _menu_prompt(inp, out, "Số lượng proxy")
                if not raw_count.isdigit():
                    raise ProxyServiceError(f"Số lượng không hợp lệ: {raw_count!r}")
                count = int(raw_count)
                raw_start = _menu_prompt(inp, out, "Cổng bắt đầu", default="10000")
                if not raw_start.isdigit():
                    raise ProxyServiceError(f"Cổng bắt đầu không hợp lệ: {raw_start!r}")
                start_port = int(raw_start)
                protocol = _menu_prompt(inp, out, "Giao thức [http/socks5/both]", default="http")
                auth_mode = _menu_prompt(inp, out, "Xác thực [shared/random]", default="shared")
                shared_user = None
                shared_pass = None
                if auth_mode == "shared":
                    shared_user = _menu_prompt_optional(inp, out, "Username (Enter = ngẫu nhiên)")
                    raw_pw = _menu_prompt_secret(inp, out, "Password (Enter = ngẫu nhiên)", secrets_list)
                    shared_pass = raw_pw if raw_pw else None
                replace_ans = _menu_prompt(inp, out, "Thay thế proxy hiện có? [y/N]", default="N")
                res = manager.create_proxies(
                    count=count,
                    start_port=start_port,
                    protocol=protocol,
                    auth_mode=auth_mode,
                    shared_user=shared_user,
                    shared_pass=shared_pass,
                    replace_existing=replace_ans.lower() in {"y", "yes"},
                )
                _write_line(out, f"Đã tạo {len(res['created'])} proxy (tổng: {res['total']}).")
            elif choice == "4":
                proxies = manager.list_proxies()
                host = _display_host_from_manager(manager)
                _write_line(out, _format_proxy_table(proxies, host))
                if proxies:
                    _write_line(out, "\n--- Danh sách xuất (ip:port:user:pass) ---")
                    out.write(manager.export_proxies(fmt="ip:port:user:pass"))
                    out.flush()
            elif choice == "5":
                raw_ports = _menu_prompt_optional(inp, out, "Danh sách cổng (vd: 10000,10001 hoặc Enter = tất cả)")
                ports = _parse_ports_csv(raw_ports) if raw_ports is not None else None
                rand_ans = _menu_prompt(inp, out, "Tạo user/pass ngẫu nhiên từng proxy? [y/N]", default="N")
                if rand_ans.lower() in {"y", "yes"}:
                    res = manager.update_credentials(ports=ports, random_per_proxy=True)
                else:
                    new_user = _menu_prompt_optional(inp, out, "Username mới (Enter = giữ nguyên)")
                    raw_pw = _menu_prompt_secret(inp, out, "Password mới (Enter = giữ nguyên)", secrets_list)
                    new_pass = raw_pw if raw_pw else None
                    res = manager.update_credentials(
                        username=new_user,
                        password=new_pass,
                        ports=ports,
                        random_per_proxy=False,
                    )
                _write_line(out, f"Đã cập nhật thông tin đăng nhập cho {len(res['updated'])} proxy.")
            elif choice == "6":
                raw_ports = _menu_prompt_optional(inp, out, "Danh sách cổng xoay IPv6 (Enter = tất cả)")
                ports = _parse_ports_csv(raw_ports) if raw_ports is not None else None
                res = manager.rotate_proxies(ports=ports)
                _write_line(out, f"Đã xoay IPv6 mới cho {len(res['rotated'])} proxy.")
            elif choice == "7":
                raw_ports = _menu_prompt_optional(inp, out, "Danh sách cổng kiểm tra (Enter = tất cả)")
                ports = _parse_ports_csv(raw_ports) if raw_ports is not None else None
                summary = manager.check_proxies(ports=ports)
                _write_line(
                    out,
                    f"Kết quả kiểm tra: {summary['passed']}/{summary['total']} đạt (lỗi: {summary['failed']}).",
                )
            elif choice == "8":
                raw_ports = _menu_prompt(inp, out, "Cổng cần xóa (vd: 10000,10001 hoặc 'all')")
                if raw_ports.lower() == "all":
                    confirm = _menu_prompt(inp, out, "Xác nhận xóa TẤT CẢ proxy? [y/N]", default="N")
                    if confirm.lower() not in {"y", "yes"}:
                        _write_line(out, "Đã hủy thao tác xóa.")
                        continue
                    ports = None
                else:
                    ports = _parse_ports_csv(raw_ports)
                res = manager.delete_proxies(ports=ports)
                _write_line(out, f"Đã xóa {len(res['deleted'])} proxy (còn lại: {res['remaining']}).")
            elif choice == "9":
                _write_line(out, "1. Bật Web UI  |  2. Tắt Web UI  |  3. Đổi mật khẩu Web UI  |  0. Quay lại")
                sub = _menu_prompt(inp, out, "Chọn mục Web UI", default="0")
                if sub == "1":
                    bind = _menu_prompt(inp, out, "Địa chỉ bind (127.0.0.1 hoặc 0.0.0.0)", default="127.0.0.1")
                    raw_port = _menu_prompt(inp, out, "Cổng Web UI", default="8443")
                    if not raw_port.isdigit():
                        raise ProxyServiceError(f"Cổng không hợp lệ: {raw_port!r}")
                    user = _menu_prompt(inp, out, "Tên đăng nhập admin", default="admin")
                    password = _menu_prompt_secret(inp, out, "Mật khẩu admin (>= 10 ký tự)", secrets_list)
                    if not password:
                        raise ProxyServiceError("Mật khẩu Web UI không được để trống")
                    tls_ans = _menu_prompt(inp, out, "Bật HTTPS (TLS)? [Y/n]", default="Y")
                    res = manager.enable_ui(
                        bind=bind,
                        port=int(raw_port),
                        username=user,
                        password=password,
                        tls=tls_ans.lower() not in {"n", "no"},
                    )
                    _write_line(out, f"Đã bật Web UI tại {res['ui_bind']}:{res['ui_port']}.")
                elif sub == "2":
                    manager.disable_ui()
                    _write_line(out, "Đã tắt Web UI.")
                elif sub == "3":
                    user = _menu_prompt(inp, out, "Tên đăng nhập admin", default="admin")
                    password = _menu_prompt_secret(inp, out, "Mật khẩu mới (>= 10 ký tự)", secrets_list)
                    if not password:
                        raise ProxyServiceError("Mật khẩu Web UI không được để trống")
                    manager.set_ui_password(user, password)
                    _write_line(out, f"Đã cập nhật mật khẩu Web UI cho {user}.")
            elif choice == "10":
                url = _menu_prompt_optional(inp, out, "Base URL (Enter = dùng cấu hình hiện tại)")
                pin = _menu_prompt_optional(inp, out, "Expected manifest SHA-256 (Enter = bỏ qua)")
                _run_update(
                    manager,
                    base_url=url,
                    token_env=None,
                    allow_insecure_http=False,
                    expected_manifest_sha256=pin,
                    secrets_list=secrets_list,
                    stdout=out,
                    stderr=err,
                )
            elif choice == "11":
                confirm = _menu_prompt(inp, out, "Gõ 'YES' để xác nhận gỡ cài đặt hoàn toàn")
                if confirm != "YES":
                    _write_line(out, "Đã hủy gỡ cài đặt.")
                    continue
                keep_ans = _menu_prompt(inp, out, "Giữ lại cấu hình /etc/ipv6proxy? [y/N]", default="N")
                res = manager.uninstall(purge_config=keep_ans.lower() not in {"y", "yes"})
                _write_line(out, f"Đã gỡ cài đặt hoàn toàn (removed_files={len(res['removed_files'])}).")
                return 0
            else:
                _write_line(err, f"Lựa chọn không hợp lệ: {choice!r}")
        except _MenuEOF:
            return 0
        except (
            ProxyServiceError,
            ProxyApplyError,
            FirewallSafetyError,
            NetworkCapabilityError,
            NetworkRoutingError,
            CommandExecutionError,
            StoreError,
            UiAuthError,
            ValueError,
            OSError,
        ) as exc:
            _write_line(err, f"[ERROR] {_redact_secrets(str(exc), secrets_list)}")


def main(
    argv: Sequence[str] | None = None,
    *,
    manager: ProxyManager | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """CLI entrypoint returning an integer exit code."""
    argv_list = list(sys.argv[1:] if argv is None else argv)
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    secrets_list: list[str] = []

    if not argv_list:
        mgr = manager if manager is not None else _build_default_manager()
        return run_interactive_menu(mgr, stdin=stdin, stdout=out, stderr=err)

    parser = build_parser()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            args = parser.parse_args(argv_list)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        return code if isinstance(code, int) else 2

    if getattr(args, "password", None):
        secrets_list.append(args.password)

    mgr = manager if manager is not None else _build_default_manager()

    try:
        cmd = args.command
        if cmd == "status":
            return _handle_status(args, mgr, out)
        if cmd == "net-setup":
            return _handle_net_setup(args, mgr, out)
        if cmd == "net-apply":
            mgr.apply_network()
            return 0
        if cmd == "net-clear":
            mgr.clear_network()
            return 0
        if cmd == "create":
            return _handle_create(args, mgr, secrets_list, out)
        if cmd == "list":
            return _handle_list(args, mgr, out)
        if cmd == "export":
            return _handle_export(args, mgr, out)
        if cmd == "rotate":
            return _handle_rotate(args, mgr, out)
        if cmd == "passwd":
            return _handle_passwd(args, mgr, secrets_list, out)
        if cmd == "check":
            return _handle_check(args, mgr, out)
        if cmd == "delete":
            return _handle_delete(args, mgr, out)
        if cmd == "ui":
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    return _handle_ui(args, parser, mgr, secrets_list, stdin, out)
                except SystemExit as exc:
                    code = exc.code
                    return 0 if code is None else (code if isinstance(code, int) else 2)
        if cmd == "update":
            _run_update(
                mgr,
                base_url=args.base_url,
                token_env=args.token_env,
                allow_insecure_http=bool(args.allow_insecure_http),
                expected_manifest_sha256=args.expected_manifest_sha256,
                secrets_list=secrets_list,
                stdout=out,
                stderr=err,
            )
            return 0
        if cmd == "uninstall":
            return _handle_uninstall(args, mgr, stdin, out)
        _write_line(err, f"Unknown command: {cmd!r}")
        return 2
    except (
        ProxyServiceError,
        ProxyApplyError,
        FirewallSafetyError,
        NetworkCapabilityError,
        NetworkRoutingError,
        CommandExecutionError,
        StoreError,
        UiAuthError,
        ValueError,
        OSError,
    ) as exc:
        _write_line(err, f"Error: {_redact_secrets(str(exc), secrets_list)}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
