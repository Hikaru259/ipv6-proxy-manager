"""UFW firewall synchronization, SSH lockout guard, and cleanup helpers."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
import ipaddress
import re
from typing import Any

from .runner import CommandRunner

TAG_SSH_GUARD = "ipv6proxy-ssh-guard"
TAG_PROXY_PORT = "ipv6proxy-port"
TAG_UI_PORT = "ipv6proxy-ui"

DEFAULT_UFW_PATH = "/etc/default/ufw"

_SS_SSHD_RE = re.compile(r"\bsshd\b")
_SSHD_PORT_RE = re.compile(r"^\s*port\s+(\d+)\s*(?:#.*)?\Z", re.IGNORECASE)
_UFW_IPV6_RE = re.compile(r"^\s*IPV6\s*=\s*(.*?)\s*(?:#.*)?\Z")
_UFW_NUMBERED_RE = re.compile(r"^\s*\[\s*(\d+)\s*\]\s*(.+?)\s*\Z")


class FirewallSafetyError(RuntimeError):
    """Raised when firewall configuration cannot safely proceed (e.g. no SSH port)."""


def _validate_tcp_port(port: int, *, name: str = "port") -> int:
    """Validate that port is an integer in 1..65535 (excluding bool)."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError(f"Invalid {name}: expected int, got {type(port).__name__}")
    if port < 1 or port > 65535:
        raise ValueError(f"Invalid {name} {port}: must be between 1 and 65535")
    return port


def _parse_port_from_endpoint(token: str) -> int | None:
    """Extract a TCP port 1..65535 from a socket endpoint token, or None."""
    cleaned = token.strip()
    if not cleaned or cleaned.startswith("/"):
        return None
    if cleaned.isdigit():
        port = int(cleaned)
    elif ":" in cleaned:
        _, port_part = cleaned.rsplit(":", 1)
        if not port_part.isdigit():
            return None
        port = int(port_part)
    else:
        return None
    if 1 <= port <= 65535:
        return port
    return None


def _parse_systemd_listen(output: str) -> set[int]:
    """Parse listening TCP ports from `systemctl show -p Listen --value ssh.socket`."""
    ports: set[int] = set()
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("Listen="):
            line = line[len("Listen=") :].strip()
        for segment in line.split(";"):
            for token in segment.strip().split():
                if token.startswith("(") and token.endswith(")"):
                    continue
                port = _parse_port_from_endpoint(token)
                if port is not None:
                    ports.add(port)
    return ports


def _parse_ss_tlnp(output: str) -> set[int]:
    """Parse listening TCP ports on `sshd` lines from `ss -tlnp`."""
    ports: set[int] = set()
    for line in output.splitlines():
        if not _SS_SSHD_RE.search(line):
            continue
        parts = line.split()
        if len(parts) >= 4 and (
            parts[0].upper() in {"LISTEN", "ESTAB", "UNCONN"}
            or (parts[1].isdigit() and parts[2].isdigit())
        ):
            port = _parse_port_from_endpoint(parts[3])
            if port is not None:
                ports.add(port)
            continue
        for token in parts:
            if token.startswith("users:"):
                break
            if ":" in token:
                port = _parse_port_from_endpoint(token)
                if port is not None:
                    ports.add(port)
                    break
    return ports


def _parse_sshd_t(output: str) -> set[int]:
    """Parse `port <num>` directives from `sshd -T` output."""
    ports: set[int] = set()
    for line in output.splitlines():
        match = _SSHD_PORT_RE.match(line)
        if not match:
            continue
        port = int(match.group(1))
        if 1 <= port <= 65535:
            ports.add(port)
    return ports


def _safe_run(runner: CommandRunner, cmd: Sequence[str]) -> tuple[bool, str]:
    """Run a probe command without raising on missing binary or non-zero exit."""
    try:
        result = runner.run(cmd)
    except OSError:
        return False, ""
    return result.ok, result.stdout


def detect_active_ssh_ports(
    runner: CommandRunner,
    *,
    force_ssh_port: int | None = None,
) -> list[int]:
    """Detect all active SSH listening ports from systemd, ss, and sshd -T.

    Raises FirewallSafetyError if no SSH port is detected and force_ssh_port is None.
    """
    if force_ssh_port is not None:
        _validate_tcp_port(force_ssh_port, name="force_ssh_port")

    ports: set[int] = set()

    # 1. Ubuntu 24.04+ socket activation: ssh.socket may listen on a custom port
    # while ss -tlnp attributes the socket to systemd (pid 1) and sshd -T prints 22.
    try:
        is_active_res = runner.run(["systemctl", "is-active", "ssh.socket"])
        state = is_active_res.stdout.strip().lower()
        socket_active = (
            is_active_res.returncode == 0
            and state not in {"inactive", "failed", "unknown", "dead"}
        ) or state == "active"
    except OSError:
        socket_active = False

    if socket_active:
        ok, listen_stdout = _safe_run(
            runner, ["systemctl", "show", "-p", "Listen", "--value", "ssh.socket"]
        )
        if ok:
            ports.update(_parse_systemd_listen(listen_stdout))

    # 2. Active listening sockets owned by sshd.
    ok_ss, ss_stdout = _safe_run(runner, ["ss", "-tlnp"])
    if ok_ss:
        ports.update(_parse_ss_tlnp(ss_stdout))

    # 3. Effective sshd configuration.
    ok_sshd, sshd_stdout = _safe_run(runner, ["sshd", "-T"])
    if ok_sshd:
        ports.update(_parse_sshd_t(sshd_stdout))

    if force_ssh_port is not None:
        ports.add(force_ssh_port)

    if not ports:
        raise FirewallSafetyError(
            "Unable to detect any active SSH port from ssh.socket, ss -tlnp, or sshd -T; "
            "refusing to modify UFW without --force-ssh-port"
        )

    return sorted(ports)


def coalesce_ports(ports: Iterable[int]) -> list[tuple[int, int]]:
    """Sort unique TCP ports and merge contiguous runs into (start, end) ranges."""
    unique_ports = sorted({_validate_tcp_port(port) for port in ports})
    if not unique_ports:
        return []

    ranges: list[tuple[int, int]] = []
    start = unique_ports[0]
    end = unique_ports[0]
    for port in unique_ports[1:]:
        if port == end + 1:
            end = port
        else:
            ranges.append((start, end))
            start = port
            end = port
    ranges.append((start, end))
    return ranges


def ensure_ufw_ipv6_enabled(
    runner: CommandRunner,
    default_ufw_path: str = DEFAULT_UFW_PATH,
) -> bool:
    """Ensure IPV6=yes is configured in /etc/default/ufw with strict LF endings.

    Returns True if the file was created or modified, False if already compliant.
    """
    if not runner.path_exists(default_ufw_path):
        runner.write_text(default_ufw_path, "IPV6=yes\n")
        return True

    original = runner.read_text(default_ufw_path)
    has_crlf = "\r" in original
    lines = original.replace("\r\n", "\n").replace("\r", "\n").splitlines()

    found_ipv6 = False
    modified = False
    new_lines: list[str] = []

    for line in lines:
        match = _UFW_IPV6_RE.match(line)
        if match:
            found_ipv6 = True
            raw_value = match.group(1).strip().strip("'\"").lower()
            if raw_value == "yes" and line.strip() == "IPV6=yes":
                new_lines.append(line)
            else:
                new_lines.append("IPV6=yes")
                modified = True
        else:
            new_lines.append(line)

    if not found_ipv6:
        new_lines.append("IPV6=yes")
        modified = True

    if not modified and not has_crlf:
        return False

    updated = "\n".join(new_lines) + "\n"
    runner.write_text(default_ufw_path, updated)
    return True


def parse_ufw_numbered_rules(output: str) -> list[tuple[int, str]]:
    """Parse `[ N] ...` numbered rule entries from `ufw status numbered`."""
    rules: list[tuple[int, str]] = []
    for line in output.splitlines():
        match = _UFW_NUMBERED_RE.match(line)
        if match:
            rules.append((int(match.group(1)), match.group(2)))
    return rules


def _is_loopback_bind(bind_addr: str) -> bool:
    """Return True if bind_addr targets loopback/localhost only."""
    cleaned = bind_addr.strip().strip("[]").lower()
    if cleaned in {"127.0.0.1", "::1", "localhost"}:
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _delete_managed_rules(runner: CommandRunner) -> list[int]:
    """Delete ipv6proxy-port and ipv6proxy-ui UFW rules in descending order."""
    numbered_res = runner.run(["ufw", "status", "numbered"], check=True)
    rule_ids = sorted(
        {
            rule_num
            for rule_num, rule_text in parse_ufw_numbered_rules(numbered_res.stdout)
            if TAG_SSH_GUARD not in rule_text
            and (TAG_PROXY_PORT in rule_text or TAG_UI_PORT in rule_text)
        },
        reverse=True,
    )
    for rule_num in rule_ids:
        runner.run(["ufw", "--force", "delete", str(rule_num)], check=True)
    return rule_ids


def sync_firewall(
    runner: CommandRunner,
    *,
    proxy_ports: Sequence[int],
    ui_enabled: bool,
    ui_bind: str,
    ui_port: int,
    force_ssh_port: int | None = None,
) -> dict[str, Any]:
    """Safely synchronize UFW rules for SSH, coalesced proxy ports, and optional Web UI."""
    # 1. Detect SSH ports BEFORE touching UFW in any way.
    ssh_ports = detect_active_ssh_ports(runner, force_ssh_port=force_ssh_port)

    # 2. Ensure IPv6 filtering is enabled in /etc/default/ufw.
    ipv6_updated = ensure_ufw_ipv6_enabled(runner)

    # 3. Allow every detected SSH port FIRST, before enabling UFW.
    for ssh_port in ssh_ports:
        runner.run(
            ["ufw", "allow", f"{ssh_port}/tcp", "comment", TAG_SSH_GUARD],
            check=True,
        )

    # 4. Enable UFW if inactive (only after SSH allow rules succeeded).
    status_res = runner.run(["ufw", "status"])
    ufw_active = status_res.ok and "status: active" in status_res.stdout.lower()
    ufw_enabled_now = False
    if not ufw_active:
        runner.run(["ufw", "--force", "enable"], check=True)
        ufw_enabled_now = True
    elif ipv6_updated:
        runner.run(["ufw", "reload"], check=True)

    # 5. Delete stale managed proxy/UI rules in strictly descending order.
    deleted_ids = _delete_managed_rules(runner)

    # 6. Allow coalesced proxy port ranges.
    port_ranges = coalesce_ports(proxy_ports)
    for start, end in port_ranges:
        spec = f"{start}/tcp" if start == end else f"{start}:{end}/tcp"
        runner.run(
            ["ufw", "allow", spec, "comment", TAG_PROXY_PORT],
            check=True,
        )

    # 7. Allow Web UI port only when enabled and bound to a non-loopback address.
    ui_opened = False
    if ui_enabled and not _is_loopback_bind(ui_bind):
        _validate_tcp_port(ui_port, name="ui_port")
        runner.run(
            ["ufw", "allow", f"{ui_port}/tcp", "comment", TAG_UI_PORT],
            check=True,
        )
        ui_opened = True

    return {
        "ssh_ports": ssh_ports,
        "ipv6_enabled_updated": ipv6_updated,
        "ufw_enabled_now": ufw_enabled_now,
        "deleted_rule_ids": deleted_ids,
        "proxy_port_ranges": port_ranges,
        "ui_port_opened": ui_port if ui_opened else None,
    }


def cleanup_firewall(runner: CommandRunner) -> int:
    """Remove only ipv6proxy-port and ipv6proxy-ui UFW rules in descending order."""
    deleted_ids = _delete_managed_rules(runner)
    return len(deleted_ids)
