"""Linux network detection, kernel sysctl tuning, ndppd config, and IPv6 routing."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import ipaddress
import re

from ipv6proxy import NDPPD_CFG
from ipv6proxy.models import AppConfig, VALID_ROUTING_MODES, canonicalize_ipv6
from ipv6proxy.runner import CommandExecutionError, CommandRunner
from ipv6proxy.subnet import parse_subnet

SYSCTL_CONF_PATH = "/etc/sysctl.d/99-ipv6proxy.conf"
IP_NONLOCAL_BIND_PROC = "/proc/sys/net/ipv6/ip_nonlocal_bind"
IPV6_DISABLE_PROC = "/proc/sys/net/ipv6/conf/all/disable_ipv6"
NF_CONNTRACK_MAX_PROC = "/proc/sys/net/netfilter/nf_conntrack_max"
IPV4_PROBE_ENDPOINTS: tuple[str, ...] = (
    "https://api.ipify.org",
    "https://ipv4.icanhazip.com",
    "https://v4.ident.me",
)

_IFACE_NAME_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,15}\Z", re.ASCII)


class NetworkCapabilityError(RuntimeError):
    """Raised when required OS binaries, procfs knobs, or virtualization caps are missing."""


class NetworkRoutingError(RuntimeError):
    """Raised when network detection or Linux IPv6 route/address application fails."""


@dataclass
class DetectedNetwork:
    """Auto-detected host networking parameters."""

    interface: str
    bind_ipv4: str
    public_ipv4: str
    primary_ipv6: str
    subnet_cidr: str
    gateway_ipv6: str
    ipv6_disabled: bool


def _validate_interface_name(interface: str) -> str:
    if not isinstance(interface, str) or not _IFACE_NAME_RE.match(interface.strip()):
        raise ValueError(f"Invalid network interface name: {interface!r}")
    return interface.strip()


def _strip_zone(addr: str) -> str:
    return addr.split("%", 1)[0].strip()


def _parse_default_route_line(stdout: str) -> tuple[str, str]:
    """Return (interface, gateway) from the first matching default route line."""
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        tokens = line.split()
        if tokens[0] != "default":
            continue
        iface = ""
        gateway = ""
        idx = 1
        while idx < len(tokens):
            token = tokens[idx]
            if token == "dev" and idx + 1 < len(tokens):
                iface = tokens[idx + 1]
                idx += 2
                continue
            if token == "via" and idx + 1 < len(tokens):
                gateway = tokens[idx + 1]
                idx += 2
                continue
            idx += 1
        if iface:
            return iface, gateway
    return "", ""


def _parse_global_ipv4(stdout: str) -> str:
    for raw_line in stdout.splitlines():
        tokens = raw_line.strip().split()
        for idx, token in enumerate(tokens):
            if token == "inet" and idx + 1 < len(tokens):
                cidr = tokens[idx + 1]
                try:
                    iface_addr = ipaddress.IPv4Interface(cidr)
                except ValueError:
                    continue
                if not iface_addr.ip.is_loopback and not iface_addr.ip.is_link_local:
                    return str(iface_addr.ip)
    return ""


def _parse_global_ipv6(stdout: str) -> tuple[str, str]:
    """Select the primary global IPv6 address and canonical subnet CIDR."""
    candidates: list[tuple[tuple[int, int, int], str, str]] = []
    for raw_line in stdout.splitlines():
        line = raw_line.split("\\", 1)[0].strip()
        if not line:
            continue
        tokens = line.split()
        for idx, token in enumerate(tokens):
            if token != "inet6" or idx + 1 >= len(tokens):
                continue
            raw_cidr = tokens[idx + 1]
            try:
                iface_addr = ipaddress.IPv6Interface(raw_cidr)
            except ValueError:
                continue
            ip_obj = iface_addr.ip
            if ip_obj.is_link_local or ip_obj.is_loopback or ip_obj.is_multicast:
                continue
            flags = set(tokens[idx + 2 :])
            is_bad_dad = 1 if ("tentative" in flags or "dadfailed" in flags) else 0
            is_temp_or_depr = 1 if ("temporary" in flags or "deprecated" in flags) else 0
            is_host_128 = 1 if iface_addr.network.prefixlen == 128 else 0
            score = (is_bad_dad, is_temp_or_depr, is_host_128)
            subnet = str(
                ipaddress.IPv6Network(
                    f"{ip_obj}/{iface_addr.network.prefixlen}", strict=False
                )
            )
            candidates.append((score, str(ip_obj), subnet))
            break

    if not candidates:
        return "", ""
    candidates.sort(key=lambda item: item[0])
    _, primary_ipv6, subnet_cidr = candidates[0]
    return primary_ipv6, subnet_cidr


def _probe_public_ipv4(runner: CommandRunner, fallback: str) -> str:
    for endpoint in IPV4_PROBE_ENDPOINTS:
        try:
            result = runner.run(
                ["curl", "-4", "-fsS", "--max-time", "5", endpoint],
                timeout=7.0,
                check=False,
            )
        except OSError:
            return fallback
        if not result.ok:
            continue
        candidate = result.stdout.strip()
        if not candidate:
            continue
        try:
            addr = ipaddress.IPv4Address(candidate)
        except ValueError:
            continue
        return str(addr)
    return fallback


def _is_ipv6_disabled(runner: CommandRunner) -> bool:
    if runner.path_exists(IPV6_DISABLE_PROC):
        try:
            return runner.read_text(IPV6_DISABLE_PROC).strip() == "1"
        except OSError:
            pass
    res = runner.run(
        ["sysctl", "-n", "net.ipv6.conf.all.disable_ipv6"],
        check=False,
    )
    return res.ok and res.stdout.strip() == "1"


def check_virtualization_capabilities(
    runner: CommandRunner,
    routing_mode: str = "local-route-ndppd",
) -> None:
    """Verify kernel sysctl knobs and required networking binaries exist."""
    if routing_mode not in VALID_ROUTING_MODES:
        raise ValueError(
            f"Invalid routing_mode {routing_mode!r}; expected one of {sorted(VALID_ROUTING_MODES)}"
        )

    if not runner.which("ip"):
        raise NetworkCapabilityError(
            "Required binary 'ip' (iproute2) was not found on PATH. "
            "Install iproute2 before configuring IPv6 proxy networking."
        )

    if not runner.path_exists(IP_NONLOCAL_BIND_PROC):
        raise NetworkCapabilityError(
            f"Missing kernel capability '{IP_NONLOCAL_BIND_PROC}'. "
            "Your host appears to run inside an unprivileged container (OpenVZ/LXC) "
            "without IPv6 non-local bind support; KVM or bare-metal virtualization "
            "with Linux kernel >= 4.3 is required."
        )

    if routing_mode == "local-route-ndppd" and not runner.which("ndppd"):
        raise NetworkCapabilityError(
            "Required binary 'ndppd' was not found on PATH for routing_mode='local-route-ndppd'. "
            "Install ndppd or switch routing_mode to 'local-route' or 'interface-addr'."
        )


def detect_network_info(
    runner: CommandRunner,
    *,
    probe_public_ipv4: bool = False,
) -> DetectedNetwork:
    """Detect primary NIC, IPv4/IPv6 addresses, subnet CIDR, gateway, and IPv6 state."""
    v6_route_res = runner.run(["ip", "-6", "route", "show", "default"], check=False)
    iface, raw_gw = _parse_default_route_line(v6_route_res.stdout) if v6_route_res.ok else ("", "")

    if not iface:
        v4_route_res = runner.run(["ip", "-4", "route", "show", "default"], check=False)
        v4_iface, _ = _parse_default_route_line(v4_route_res.stdout) if v4_route_res.ok else ("", "")
        iface = v4_iface

    if not iface:
        raise NetworkRoutingError(
            "Unable to detect primary network interface from IPv6 or IPv4 default route."
        )

    gateway_ipv6 = ""
    if raw_gw:
        cleaned_gw = _strip_zone(raw_gw)
        try:
            gateway_ipv6 = canonicalize_ipv6(cleaned_gw)
        except ValueError:
            gateway_ipv6 = ""

    v4_addr_res = runner.run(
        ["ip", "-4", "-o", "addr", "show", "dev", iface, "scope", "global"],
        check=False,
    )
    bind_ipv4 = _parse_global_ipv4(v4_addr_res.stdout) if v4_addr_res.ok else ""
    public_ipv4 = _probe_public_ipv4(runner, bind_ipv4) if probe_public_ipv4 else bind_ipv4

    v6_addr_res = runner.run(
        ["ip", "-6", "-o", "addr", "show", "dev", iface, "scope", "global"],
        check=False,
    )
    primary_ipv6, subnet_cidr = (
        _parse_global_ipv6(v6_addr_res.stdout) if v6_addr_res.ok else ("", "")
    )

    ipv6_disabled = _is_ipv6_disabled(runner)

    return DetectedNetwork(
        interface=iface,
        bind_ipv4=bind_ipv4,
        public_ipv4=public_ipv4,
        primary_ipv6=primary_ipv6,
        subnet_cidr=subnet_cidr,
        gateway_ipv6=gateway_ipv6,
        ipv6_disabled=ipv6_disabled,
    )


def _upsert_sysctl_keys(existing: str, updates: Sequence[tuple[str, str]]) -> str:
    """Update or append key = value sysctl entries while preserving other lines."""
    update_map = dict(updates)
    seen: set[str] = set()
    output_lines: list[str] = []

    for line in existing.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith(("#", ";")) and "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            if key in update_map:
                if key not in seen:
                    output_lines.append(f"{key} = {update_map[key]}")
                    seen.add(key)
                continue
        output_lines.append(line)

    for key, value in updates:
        if key not in seen:
            output_lines.append(f"{key} = {value}")
            seen.add(key)

    return "\n".join(output_lines) + "\n"


def enable_ipv6(runner: CommandRunner) -> None:
    """Enable IPv6 in sysctl configuration and apply with sysctl --system."""
    updates = (
        ("net.ipv6.conf.all.disable_ipv6", "0"),
        ("net.ipv6.conf.default.disable_ipv6", "0"),
    )
    existing = ""
    if runner.path_exists(SYSCTL_CONF_PATH):
        existing = runner.read_text(SYSCTL_CONF_PATH)
    updated = _upsert_sysctl_keys(existing, updates)
    runner.write_text(SYSCTL_CONF_PATH, updated, mode=0o644)

    if runner.path_exists("/etc/sysctl.conf"):
        sysctl_conf = runner.read_text("/etc/sysctl.conf")
        if re.search(
            r"^\s*net\.ipv6\.conf\.(?:all|default)\.disable_ipv6\s*=\s*1\b",
            sysctl_conf,
            re.MULTILINE,
        ):
            runner.write_text(
                "/etc/sysctl.conf",
                _upsert_sysctl_keys(sysctl_conf, updates),
            )

    try:
        runner.run(["sysctl", "--system"], check=True)
    except CommandExecutionError as exc:
        raise NetworkRoutingError(f"Failed to enable IPv6 via sysctl --system: {exc}") from exc


def render_sysctl_config(config: AppConfig, *, conntrack_available: bool = True) -> str:
    """Render /etc/sysctl.d/99-ipv6proxy.conf without enabling IPv6 forwarding."""
    iface = _validate_interface_name(config.interface)
    lines = [
        "# Managed by ipv6proxy",
        "net.ipv6.conf.all.disable_ipv6 = 0",
        "net.ipv6.conf.default.disable_ipv6 = 0",
        "net.ipv6.ip_nonlocal_bind = 1",
        f"net.ipv6.conf.{iface}.accept_ra = 2",
    ]
    if config.routing_mode == "local-route-ndppd":
        lines.append(f"net.ipv6.conf.{iface}.proxy_ndp = 1")
    if conntrack_available:
        lines.append("net.netfilter.nf_conntrack_max = 65536")
    return "\n".join(lines) + "\n"


def apply_kernel_tuning(runner: CommandRunner, config: AppConfig) -> None:
    """Write sysctl tuning file and apply kernel parameters."""
    conntrack_available = runner.path_exists(NF_CONNTRACK_MAX_PROC)
    content = render_sysctl_config(config, conntrack_available=conntrack_available)
    runner.write_text(SYSCTL_CONF_PATH, content, mode=0o644)
    try:
        runner.run(["sysctl", "--system"], check=True)
    except CommandExecutionError as exc:
        raise NetworkRoutingError(f"Failed to apply kernel sysctl tuning: {exc}") from exc


def render_ndppd_config(interface: str, subnet_cidr: str) -> str:
    """Render /etc/ndppd.conf using static proxy rule for the whole subnet."""
    iface = _validate_interface_name(interface)
    canonical_subnet = str(parse_subnet(subnet_cidr))
    return (
        f"proxy {iface} {{\n"
        f"    ttl 30000\n"
        f"    rule {canonical_subnet} {{\n"
        f"        static\n"
        f"    }}\n"
        f"}}\n"
    )


def gateway_needs_throw_exception(subnet_cidr: str, gateway_ipv6: str) -> bool:
    """Return True when gateway_ipv6 is a global-unicast address inside subnet_cidr."""
    if not isinstance(gateway_ipv6, str) or not gateway_ipv6.strip():
        return False
    try:
        gw = ipaddress.IPv6Address(gateway_ipv6.strip())
    except ValueError:
        return False
    if gw.is_link_local:
        return False
    return gw in parse_subnet(subnet_cidr)


def _interface_has_ipv6(runner: CommandRunner, iface: str, target_ip: str) -> bool:
    res = runner.run(
        ["ip", "-6", "-o", "addr", "show", "dev", iface, "scope", "global"],
        check=False,
    )
    if not res.ok:
        return False
    target = ipaddress.IPv6Address(target_ip)
    for raw_line in res.stdout.splitlines():
        tokens = raw_line.split("\\", 1)[0].strip().split()
        for idx, token in enumerate(tokens):
            if token == "inet6" and idx + 1 < len(tokens):
                try:
                    addr = ipaddress.IPv6Interface(tokens[idx + 1]).ip
                except ValueError:
                    continue
                if addr == target:
                    return True
    return False


def _default_route_has_gateway(runner: CommandRunner, iface: str, gateway_ip: str) -> bool:
    res = runner.run(["ip", "-6", "route", "show", "default", "dev", iface], check=False)
    if not res.ok:
        return False
    target = ipaddress.IPv6Address(gateway_ip)
    for raw_line in res.stdout.splitlines():
        tokens = raw_line.strip().split()
        if not tokens or tokens[0] != "default":
            continue
        for idx, token in enumerate(tokens):
            if token == "via" and idx + 1 < len(tokens):
                try:
                    gw = ipaddress.IPv6Address(_strip_zone(tokens[idx + 1]))
                except ValueError:
                    continue
                if gw == target:
                    return True
    return False


def _ensure_primary_and_gateway(
    runner: CommandRunner,
    config: AppConfig,
    iface: str,
    subnet_obj: ipaddress.IPv6Network | None,
) -> None:
    if config.primary_ipv6.strip():
        primary_ip = canonicalize_ipv6(config.primary_ipv6)
        if not _interface_has_ipv6(runner, iface, primary_ip):
            plen = subnet_obj.prefixlen if subnet_obj is not None else 64
            try:
                runner.run(
                    ["ip", "-6", "addr", "replace", f"{primary_ip}/{plen}", "dev", iface, "nodad"],
                    check=True,
                )
            except CommandExecutionError as exc:
                raise NetworkRoutingError(
                    f"Failed to configure primary IPv6 {primary_ip}/{plen} on {iface}: {exc}"
                ) from exc

    if config.gateway_ipv6.strip():
        gateway_ip = canonicalize_ipv6(_strip_zone(config.gateway_ipv6))
        if not _default_route_has_gateway(runner, iface, gateway_ip):
            gw = ipaddress.IPv6Address(gateway_ip)
            try:
                if not gw.is_link_local and (subnet_obj is None or gw not in subnet_obj):
                    runner.run(
                        ["ip", "-6", "route", "replace", f"{gateway_ip}/128", "dev", iface],
                        check=True,
                    )
                runner.run(
                    ["ip", "-6", "route", "replace", "default", "via", gateway_ip, "dev", iface],
                    check=True,
                )
            except CommandExecutionError as exc:
                raise NetworkRoutingError(
                    f"Failed to configure default IPv6 gateway {gateway_ip} on {iface}: {exc}"
                ) from exc


def _apply_throw_exception_if_needed(
    runner: CommandRunner,
    subnet_cidr: str,
    gateway_ipv6: str,
) -> None:
    if not gateway_needs_throw_exception(subnet_cidr, gateway_ipv6):
        return
    gw = canonicalize_ipv6(gateway_ipv6)
    try:
        runner.run(
            ["ip", "-6", "route", "replace", "throw", f"{gw}/128", "table", "local"],
            check=True,
        )
    except CommandExecutionError as exc:
        raise NetworkRoutingError(
            f"Kernel rejected 'ip -6 route replace throw {gw}/128 table local' "
            f"for in-subnet gateway {gw}; switch routing_mode to 'interface-addr': {exc}"
        ) from exc


def apply_routing(
    runner: CommandRunner,
    config: AppConfig,
    active_ipv6s: Sequence[str] = (),
) -> None:
    """Apply configured IPv6 routing mode (local-route-ndppd, local-route, or interface-addr)."""
    iface = _validate_interface_name(config.interface)
    subnet_obj = parse_subnet(config.subnet_cidr) if config.subnet_cidr.strip() else None
    subnet_cidr = str(subnet_obj) if subnet_obj is not None else ""

    _ensure_primary_and_gateway(runner, config, iface, subnet_obj)

    if config.routing_mode in {"local-route-ndppd", "local-route"}:
        if not subnet_cidr:
            raise NetworkRoutingError(
                f"AppConfig.subnet_cidr is required for routing_mode={config.routing_mode!r}"
            )
        try:
            runner.run(
                ["ip", "-6", "route", "replace", "local", subnet_cidr, "dev", "lo"],
                check=True,
            )
        except CommandExecutionError as exc:
            raise NetworkRoutingError(
                f"Failed to install local AnyIP route for {subnet_cidr}: {exc}"
            ) from exc

        _apply_throw_exception_if_needed(runner, subnet_cidr, config.gateway_ipv6)

        if config.routing_mode == "local-route-ndppd":
            ndppd_conf = render_ndppd_config(iface, subnet_cidr)
            runner.write_text(NDPPD_CFG, ndppd_conf, mode=0o644)
            try:
                runner.run(["systemctl", "enable", "--now", "ndppd"], check=True)
                runner.run(["systemctl", "restart", "ndppd"], check=True)
            except CommandExecutionError as exc:
                raise NetworkRoutingError(f"Failed to start/restart ndppd service: {exc}") from exc
        else:
            runner.run(["systemctl", "disable", "--now", "ndppd"], check=False)
        return

    if config.routing_mode == "interface-addr":
        runner.run(["systemctl", "disable", "--now", "ndppd"], check=False)
        canonical_ips = [canonicalize_ipv6(ip) for ip in active_ipv6s]
        if canonical_ips:
            batch_input = "".join(
                f"addr replace {ip}/128 dev {iface} nodad\n" for ip in canonical_ips
            )
            try:
                runner.run(["ip", "-6", "-batch", "-"], input_text=batch_input, check=True)
            except CommandExecutionError as exc:
                raise NetworkRoutingError(
                    f"Failed to batch-assign /128 IPv6 addresses on {iface}: {exc}"
                ) from exc
        return

    raise ValueError(f"Unsupported routing_mode: {config.routing_mode!r}")


def clear_routing(
    runner: CommandRunner,
    config: AppConfig,
    active_ipv6s: Sequence[str] = (),
) -> None:
    """Remove managed AnyIP routes/ndppd or /128 addresses without touching primary/gateway."""
    iface = config.interface.strip()
    subnet_cidr = str(parse_subnet(config.subnet_cidr)) if config.subnet_cidr.strip() else ""

    if config.routing_mode in {"local-route-ndppd", "local-route"}:
        if subnet_cidr:
            if gateway_needs_throw_exception(subnet_cidr, config.gateway_ipv6):
                gw = canonicalize_ipv6(config.gateway_ipv6)
                runner.run(
                    ["ip", "-6", "route", "del", "throw", f"{gw}/128", "table", "local"],
                    check=False,
                )
            runner.run(
                ["ip", "-6", "route", "del", "local", subnet_cidr, "dev", "lo"],
                check=False,
            )
        if config.routing_mode == "local-route-ndppd":
            runner.run(["systemctl", "disable", "--now", "ndppd"], check=False)
        return

    if config.routing_mode == "interface-addr":
        if iface and active_ipv6s:
            primary_ip = (
                canonicalize_ipv6(config.primary_ipv6) if config.primary_ipv6.strip() else None
            )
            ips_to_delete = [
                canonicalize_ipv6(ip)
                for ip in active_ipv6s
                if canonicalize_ipv6(ip) != primary_ip
            ]
            if ips_to_delete:
                batch_input = "".join(
                    f"addr del {ip}/128 dev {iface}\n" for ip in ips_to_delete
                )
                runner.run(["ip", "-6", "-batch", "-"], input_text=batch_input, check=False)
        return

    raise ValueError(f"Unsupported routing_mode: {config.routing_mode!r}")
