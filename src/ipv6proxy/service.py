"""High-level orchestration service for IPv6 proxy lifecycle, networking, UI, and cleanup."""

from __future__ import annotations

from collections.abc import Sequence
import ipaddress
import json
import math
from pathlib import Path
import secrets
import shutil
import string
from typing import Any

from . import NDPPD_CFG, THREEPROXY_CFG, checker
from .engine_3proxy import apply_3proxy_config, stop_and_disable_3proxy
from .firewall import (
    FirewallSafetyError,
    cleanup_firewall,
    detect_active_ssh_ports,
    sync_firewall,
)
from .models import (
    VALID_PROXY_PROTOCOLS,
    VALID_ROUTING_MODES,
    AppConfig,
    ProxyEntry,
    ProxyState,
    canonicalize_ipv6,
    utc_now_iso,
    validate_credential,
    validate_port,
)
from .network import (
    DetectedNetwork,
    SYSCTL_CONF_PATH,
    _is_ipv6_disabled,
    apply_kernel_tuning,
    apply_routing,
    check_virtualization_capabilities,
    clear_routing,
    detect_network_info,
    enable_ipv6,
)
from .runner import CommandExecutionError, CommandRunner, SubprocessRunner
from .store import JsonStore, StoreError, write_json_atomic
from .subnet import (
    allocate_ports,
    build_exclusion_set,
    generate_unique_ipv6s,
    parse_subnet,
    usable_capacity,
)
from .ui_auth import UiAuthManager, ensure_self_signed_cert

_CRED_ALPHABET = string.ascii_letters + string.digits
_SYSTEMD_UNIT_FILES: tuple[str, ...] = (
    "/etc/systemd/system/ipv6proxy-net.service",
    "/etc/systemd/system/ipv6proxy-ui.service",
    "/etc/systemd/system/3proxy.service.d/override.conf",
)
_STATUS_SERVICES: tuple[str, ...] = (
    "3proxy",
    "ndppd",
    "ipv6proxy-ui",
    "ipv6proxy-net",
)
_VALID_EXPORT_FORMATS: frozenset[str] = frozenset(
    {
        "ip:port:user:pass",
        "user:pass@ip:port",
        "ipv6",
        "ipv6:port:user:pass",
        "url",
        "json",
        "csv",
    }
)


class ProxyServiceError(RuntimeError):
    """Raised when a proxy lifecycle or orchestration precondition fails."""


def _generate_random_credential(length: int) -> str:
    """Return a cryptographically random alphanumeric credential."""
    return "".join(secrets.choice(_CRED_ALPHABET) for _ in range(length))


def _validate_ipv4_or_empty(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        return ""
    try:
        return str(ipaddress.IPv4Address(cleaned))
    except ValueError as exc:
        raise ProxyServiceError(f"Invalid {field_name} IPv4 address: {value!r}") from exc


def _canonicalize_ipv6_or_empty(value: str, field_name: str) -> str:
    cleaned = value.split("%", 1)[0].strip()
    if not cleaned:
        return ""
    try:
        return canonicalize_ipv6(cleaned)
    except ValueError as exc:
        raise ProxyServiceError(f"Invalid {field_name} IPv6 address: {value!r}") from exc


def _validate_ui_bind(bind: str) -> str:
    if not isinstance(bind, str) or not bind.strip():
        raise ProxyServiceError("ui_bind must be a non-empty address")
    cleaned = bind.strip().strip("[]")
    if cleaned.lower() == "localhost":
        return "127.0.0.1"
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise ProxyServiceError(f"Invalid ui_bind address: {bind!r}") from exc


def _validate_tcp_port(port: int, field_name: str = "port") -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ProxyServiceError(f"Invalid {field_name} {port!r}: must be 1..65535")
    return port


def _parse_meminfo(raw: str) -> dict[str, float | None]:
    values_kb: dict[str, int] = {}
    for line in raw.splitlines():
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        tokens = rest.strip().split()
        if not tokens or not tokens[0].isdigit():
            continue
        values_kb[key.strip()] = int(tokens[0])

    total_kb = values_kb.get("MemTotal")
    avail_kb = values_kb.get("MemAvailable", values_kb.get("MemFree"))
    if total_kb is None:
        return {"total_mb": None, "available_mb": None, "used_mb": None}
    total_mb = round(total_kb / 1024.0, 1)
    if avail_kb is None:
        return {"total_mb": total_mb, "available_mb": None, "used_mb": None}
    available_mb = round(avail_kb / 1024.0, 1)
    used_mb = round(max(0, total_kb - avail_kb) / 1024.0, 1)
    return {"total_mb": total_mb, "available_mb": available_mb, "used_mb": used_mb}


def _ensure_systemd_unit_installed(runner: CommandRunner, unit_name: str) -> None:
    target = f"/etc/systemd/system/{unit_name}"
    source = f"/opt/ipv6proxy/systemd/{unit_name}"
    if not runner.path_exists(target) and runner.path_exists(source):
        runner.write_text(target, runner.read_text(source), mode=0o644)
        runner.run(["systemctl", "daemon-reload"], check=False)


class ProxyManager:
    """Coordinates network setup, 3proxy, UFW firewall, checker, and Web UI state."""

    def __init__(
        self,
        runner: CommandRunner,
        store: JsonStore,
        ui_auth: UiAuthManager | None = None,
        *,
        cert_path: str | Path = "/etc/ipv6proxy/ui.crt",
        key_path: str | Path = "/etc/ipv6proxy/ui.key",
        cfg_path: str = THREEPROXY_CFG,
    ) -> None:
        self.runner = runner
        self.store = store
        self.ui_auth = ui_auth if ui_auth is not None else UiAuthManager(store)
        self.cert_path = Path(cert_path)
        self.key_path = Path(key_path)
        self.cfg_path = cfg_path

    def _collect_reserved_ports(
        self,
        config: AppConfig,
        *,
        force_ssh_port: int | None = None,
    ) -> set[int]:
        reserved: set[int] = set()
        if 1 <= config.ui_port <= 65535:
            reserved.add(config.ui_port)
        try:
            ssh_ports = detect_active_ssh_ports(self.runner, force_ssh_port=force_ssh_port)
            reserved.update(ssh_ports)
        except FirewallSafetyError:
            if force_ssh_port is not None:
                reserved.add(force_ssh_port)
        return reserved

    def _rollback_state(self, prior_snapshot: ProxyState, prior_exists: bool) -> None:
        if prior_exists:
            write_json_atomic(
                self.store.state_path,
                prior_snapshot.to_dict(),
                mode=0o600,
                backup=False,
            )
        else:
            try:
                self.store.state_path.unlink(missing_ok=True)
            except OSError:
                pass

    def _apply_state_with_rollback(
        self,
        config: AppConfig,
        new_state: ProxyState,
        prior_snapshot: ProxyState,
        prior_exists: bool,
        *,
        update_routing: bool,
    ) -> list[str]:
        self.store.save_state(new_state)
        try:
            if update_routing and config.routing_mode == "interface-addr":
                apply_routing(
                    self.runner,
                    config,
                    active_ipv6s=[entry.ipv6 for entry in new_state.proxies],
                )
            warnings = apply_3proxy_config(
                self.runner,
                config,
                new_state,
                cfg_path=self.cfg_path,
            )
        except Exception:
            if update_routing and config.routing_mode == "interface-addr":
                prior_ips = {entry.ipv6 for entry in prior_snapshot.proxies}
                added_ips = [
                    entry.ipv6
                    for entry in new_state.proxies
                    if entry.ipv6 not in prior_ips
                ]
                if added_ips:
                    try:
                        clear_routing(self.runner, config, active_ipv6s=added_ips)
                    except Exception:
                        pass
            self._rollback_state(prior_snapshot, prior_exists)
            raise

        if update_routing and config.routing_mode == "interface-addr":
            new_ips = {entry.ipv6 for entry in new_state.proxies}
            stale_ips = [
                entry.ipv6
                for entry in prior_snapshot.proxies
                if entry.ipv6 not in new_ips
            ]
            if stale_ips:
                clear_routing(self.runner, config, active_ipv6s=stale_ips)
        return warnings

    def setup_network(
        self,
        *,
        subnet_cidr: str | None = None,
        gateway_ipv6: str | None = None,
        interface: str | None = None,
        routing_mode: str | None = None,
        public_ipv4: str | None = None,
        bind_ipv4: str | None = None,
        primary_ipv6: str | None = None,
        enable_ipv6_flag: bool = True,
        probe_public_ipv4: bool = False,
    ) -> AppConfig:
        """Detect or apply network parameters, validate capabilities, and persist config."""
        config = self.store.load_config()
        state = self.store.load_state()

        if enable_ipv6_flag and _is_ipv6_disabled(self.runner):
            enable_ipv6(self.runner)

        detected: DetectedNetwork | None = None
        if any(
            item is None
            for item in (
                subnet_cidr,
                gateway_ipv6,
                interface,
                public_ipv4,
                bind_ipv4,
                primary_ipv6,
            )
        ):
            detected = detect_network_info(
                self.runner,
                probe_public_ipv4=probe_public_ipv4,
            )
            if enable_ipv6_flag and detected.ipv6_disabled:
                enable_ipv6(self.runner)

        final_routing_mode = routing_mode if routing_mode is not None else config.routing_mode
        if final_routing_mode not in VALID_ROUTING_MODES:
            raise ProxyServiceError(
                f"Invalid routing_mode {final_routing_mode!r}; expected one of {sorted(VALID_ROUTING_MODES)}"
            )

        check_virtualization_capabilities(self.runner, final_routing_mode)

        final_interface = (
            interface.strip()
            if interface is not None
            else (detected.interface if detected and detected.interface else config.interface)
        )
        if not final_interface:
            raise ProxyServiceError("Network interface could not be determined")

        raw_bind = (
            bind_ipv4
            if bind_ipv4 is not None
            else (
                detected.bind_ipv4
                if detected and detected.bind_ipv4
                else (config.bind_ipv4 or "0.0.0.0")
            )
        )
        final_bind_ipv4 = _validate_ipv4_or_empty(raw_bind, "bind_ipv4") or "0.0.0.0"

        if public_ipv4 is not None:
            raw_public = public_ipv4
        elif detected is not None and detected.public_ipv4 and (
            probe_public_ipv4 or bind_ipv4 is None
        ):
            raw_public = detected.public_ipv4
        elif config.public_ipv4:
            raw_public = config.public_ipv4
        elif final_bind_ipv4 != "0.0.0.0":
            raw_public = final_bind_ipv4
        else:
            raw_public = ""
        final_public_ipv4 = _validate_ipv4_or_empty(raw_public, "public_ipv4")

        raw_primary = (
            primary_ipv6
            if primary_ipv6 is not None
            else (
                detected.primary_ipv6
                if detected and detected.primary_ipv6
                else config.primary_ipv6
            )
        )
        final_primary_ipv6 = _canonicalize_ipv6_or_empty(raw_primary, "primary_ipv6")

        raw_gateway = (
            gateway_ipv6
            if gateway_ipv6 is not None
            else (
                detected.gateway_ipv6
                if detected and detected.gateway_ipv6
                else config.gateway_ipv6
            )
        )
        final_gateway_ipv6 = _canonicalize_ipv6_or_empty(raw_gateway, "gateway_ipv6")

        raw_subnet = (
            subnet_cidr
            if subnet_cidr is not None
            else (
                detected.subnet_cidr
                if detected and detected.subnet_cidr
                else config.subnet_cidr
            )
        )
        if not raw_subnet.strip():
            raise ProxyServiceError(
                "IPv6 subnet CIDR could not be detected; pass subnet_cidr explicitly"
            )
        final_subnet_cidr = str(parse_subnet(raw_subnet))

        updated_config = AppConfig.from_dict(
            {
                **config.to_dict(),
                "interface": final_interface,
                "bind_ipv4": final_bind_ipv4,
                "public_ipv4": final_public_ipv4,
                "primary_ipv6": final_primary_ipv6,
                "subnet_cidr": final_subnet_cidr,
                "gateway_ipv6": final_gateway_ipv6,
                "routing_mode": final_routing_mode,
            }
        )
        self.store.save_config(updated_config)

        apply_kernel_tuning(self.runner, updated_config)
        apply_routing(
            self.runner,
            updated_config,
            active_ipv6s=[entry.ipv6 for entry in state.proxies],
        )
        _ensure_systemd_unit_installed(self.runner, "ipv6proxy-net.service")
        self.runner.run(["systemctl", "enable", "ipv6proxy-net.service"], check=True)
        return updated_config

    def apply_network(self) -> None:
        """Apply sysctl tuning and IPv6 routing from saved config and state."""
        if not self.store.config_path.exists():
            return
        config = self.store.load_config()
        if not config.interface.strip():
            return
        if config.routing_mode in {"local-route-ndppd", "local-route"} and not config.subnet_cidr.strip():
            return
        state = self.store.load_state()
        apply_kernel_tuning(self.runner, config)
        apply_routing(
            self.runner,
            config,
            active_ipv6s=[entry.ipv6 for entry in state.proxies],
        )

    def clear_network(self) -> None:
        """Remove managed IPv6 routes or /128 addresses without touching primary/gateway."""
        if not self.store.config_path.exists():
            return
        config = self.store.load_config()
        if not config.interface.strip():
            return
        state = self.store.load_state()
        clear_routing(
            self.runner,
            config,
            active_ipv6s=[entry.ipv6 for entry in state.proxies],
        )

    def create_proxies(
        self,
        *,
        count: int,
        start_port: int = 10000,
        protocol: str = "http",
        auth_mode: str = "shared",
        shared_user: str | None = None,
        shared_pass: str | None = None,
        replace_existing: bool = False,
        force_ssh_port: int | None = None,
    ) -> dict[str, Any]:
        """Allocate ports and unique IPv6 addresses, persist state, and apply 3proxy + UFW."""
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise ProxyServiceError(f"count must be an integer >= 1, got {count!r}")
        if protocol not in ("http", "socks5", "both"):
            raise ProxyServiceError(
                f"Invalid protocol {protocol!r}; expected 'http', 'socks5', or 'both'"
            )
        if auth_mode not in ("shared", "random", "none"):
            raise ProxyServiceError(
                f"Invalid auth_mode {auth_mode!r}; expected 'shared', 'random', or 'none'"
            )
        start_port = validate_port(start_port)

        config = self.store.load_config()
        if not config.subnet_cidr.strip():
            raise ProxyServiceError(
                "Network subnet_cidr is not configured; run setup_network() first"
            )

        prior_exists = self.store.state_path.exists()
        prior_state = self.store.load_state()
        prior_snapshot = ProxyState.from_dict(prior_state.to_dict())

        kept_proxies = [] if replace_existing else list(prior_state.proxies)
        total_after = len(kept_proxies) + count
        if total_after > config.proxy_hard_limit:
            raise ProxyServiceError(
                f"Total proxy count ({total_after}) exceeds proxy_hard_limit ({config.proxy_hard_limit})"
            )

        network = parse_subnet(config.subnet_cidr)
        host_ipv6s = [config.primary_ipv6] if config.primary_ipv6.strip() else []
        exclusions = build_exclusion_set(
            network,
            gateway_ipv6=config.gateway_ipv6 or None,
            host_ipv6s=host_ipv6s,
            existing_ipv6s=[entry.ipv6 for entry in kept_proxies],
        )
        available = usable_capacity(network, exclusions)
        if count > available:
            raise ProxyServiceError(
                f"Requested {count} proxies, but only {available} usable IPv6 addresses remain in {network}"
            )

        reserved_ports = self._collect_reserved_ports(config, force_ssh_port=force_ssh_port)
        allocated_ports = allocate_ports(
            start_port,
            count,
            existing_ports=[entry.port for entry in kept_proxies],
            reserved_ports=reserved_ports,
        )
        allocated_ipv6s = generate_unique_ipv6s(network, count, exclusions)

        if protocol == "both":
            http_count = math.ceil(count / 2)
            socks_count = math.floor(count / 2)
            protocols = (["http"] * http_count) + (["socks5"] * socks_count)
        else:
            protocols = [protocol] * count

        if auth_mode == "none":
            credentials = [("", "")] * count
        elif auth_mode == "shared":
            resolved_user = (
                validate_credential(shared_user, "username")
                if shared_user is not None
                else _generate_random_credential(12)
            )
            resolved_pass = (
                validate_credential(shared_pass, "password")
                if shared_pass is not None
                else _generate_random_credential(16)
            )
            credentials = [(resolved_user, resolved_pass)] * count
        else:
            used_usernames = {entry.username for entry in kept_proxies if entry.username}
            credentials = []
            for _ in range(count):
                user = _generate_random_credential(12)
                while user in used_usernames:
                    user = _generate_random_credential(12)
                used_usernames.add(user)
                credentials.append((user, _generate_random_credential(16)))

        now_iso = utc_now_iso()
        created_entries = [
            ProxyEntry(
                port=port,
                protocol=proto,
                ipv6=ipv6,
                username=user,
                password=pwd,
                created_at=now_iso,
                rotated_at=None,
            )
            for port, proto, ipv6, (user, pwd) in zip(
                allocated_ports,
                protocols,
                allocated_ipv6s,
                credentials,
            )
        ]

        new_state = ProxyState(
            proxies=sorted(kept_proxies + created_entries, key=lambda item: item.port)
        )
        warnings = self._apply_state_with_rollback(
            config,
            new_state,
            prior_snapshot,
            prior_exists,
            update_routing=True,
        )

        sync_firewall(
            self.runner,
            proxy_ports=[entry.port for entry in new_state.proxies],
            ui_enabled=config.ui_enabled,
            ui_bind=config.ui_bind,
            ui_port=config.ui_port,
            force_ssh_port=force_ssh_port,
        )

        return {
            "created": created_entries,
            "total": len(new_state.proxies),
            "warnings": warnings,
        }

    def rotate_proxies(self, *, ports: Sequence[int] | None = None) -> dict[str, Any]:
        """Assign fresh IPv6 exit addresses to all or selected proxies while preserving ports/creds."""
        config = self.store.load_config()
        if not config.subnet_cidr.strip():
            raise ProxyServiceError(
                "Network subnet_cidr is not configured; run setup_network() first"
            )

        prior_exists = self.store.state_path.exists()
        prior_state = self.store.load_state()
        if not prior_state.proxies:
            raise ProxyServiceError("No proxies exist to rotate")

        prior_snapshot = ProxyState.from_dict(prior_state.to_dict())
        existing_by_port = {entry.port: entry for entry in prior_state.proxies}

        if ports is None:
            target_ports = sorted(existing_by_port)
        else:
            requested = [validate_port(port) for port in ports]
            if not requested:
                raise ProxyServiceError("No ports specified to rotate")
            missing = [port for port in requested if port not in existing_by_port]
            if missing:
                raise ProxyServiceError(f"Requested proxy port(s) not found: {missing}")
            target_ports = sorted(set(requested))

        target_set = set(target_ports)
        network = parse_subnet(config.subnet_cidr)
        host_ipv6s = [config.primary_ipv6] if config.primary_ipv6.strip() else []
        # Exclude kept proxy IPs AND old IPs of rotated proxies so every rotated proxy gets a fresh IP.
        exclusions = build_exclusion_set(
            network,
            gateway_ipv6=config.gateway_ipv6 or None,
            host_ipv6s=host_ipv6s,
            existing_ipv6s=[entry.ipv6 for entry in prior_state.proxies],
        )
        fresh_ipv6s = generate_unique_ipv6s(network, len(target_ports), exclusions)
        fresh_map = dict(zip(target_ports, fresh_ipv6s))

        now_iso = utc_now_iso()
        rotated_entries: list[ProxyEntry] = []
        updated_proxies: list[ProxyEntry] = []
        for entry in sorted(prior_state.proxies, key=lambda item: item.port):
            if entry.port in target_set:
                new_entry = ProxyEntry(
                    port=entry.port,
                    protocol=entry.protocol,
                    ipv6=fresh_map[entry.port],
                    username=entry.username,
                    password=entry.password,
                    created_at=entry.created_at,
                    rotated_at=now_iso,
                )
                rotated_entries.append(new_entry)
                updated_proxies.append(new_entry)
            else:
                updated_proxies.append(entry)

        new_state = ProxyState(proxies=updated_proxies)
        warnings = self._apply_state_with_rollback(
            config,
            new_state,
            prior_snapshot,
            prior_exists,
            update_routing=True,
        )
        return {
            "rotated": rotated_entries,
            "total": len(new_state.proxies),
            "warnings": warnings,
        }

    def update_credentials(
        self,
        *,
        username: str | None = None,
        password: str | None = None,
        ports: Sequence[int] | None = None,
        random_per_proxy: bool = False,
        auth_mode: str | None = None,
    ) -> dict[str, Any]:
        """Update authentication mode or username/password for all or selected proxies and reload 3proxy."""
        if auth_mode is not None and auth_mode not in ("shared", "random", "none"):
            raise ProxyServiceError(
                f"Invalid auth_mode {auth_mode!r}; expected 'shared', 'random', or 'none'"
            )
        if auth_mode == "shared" and random_per_proxy:
            raise ProxyServiceError(
                "Cannot combine auth_mode='shared' with random_per_proxy=True"
            )

        config = self.store.load_config()
        prior_exists = self.store.state_path.exists()
        prior_state = self.store.load_state()
        if not prior_state.proxies:
            raise ProxyServiceError("No proxies exist to update")

        prior_snapshot = ProxyState.from_dict(prior_state.to_dict())
        existing_ports = {entry.port for entry in prior_state.proxies}

        if ports is None:
            target_set = set(existing_ports)
        else:
            requested = [validate_port(port) for port in ports]
            if not requested:
                raise ProxyServiceError("No ports specified to update")
            missing = [port for port in requested if port not in existing_ports]
            if missing:
                raise ProxyServiceError(f"Requested proxy port(s) not found: {missing}")
            target_set = set(requested)

        if auth_mode == "none":
            effective_mode = "none"
        elif auth_mode == "random" or (auth_mode is None and random_per_proxy):
            effective_mode = "random"
        else:
            effective_mode = "shared"

        clean_user: str | None = None
        clean_pass: str | None = None
        if effective_mode == "shared":
            if username is None and password is None:
                raise ProxyServiceError(
                    "Provide username and/or password, or set random_per_proxy=True"
                )
            if username is not None:
                clean_user = validate_credential(username, "username")
            if password is not None:
                clean_pass = validate_credential(password, "password")

        used_usernames = {
            entry.username
            for entry in prior_state.proxies
            if entry.port not in target_set and entry.username
        }
        updated_entries: list[ProxyEntry] = []
        new_proxies: list[ProxyEntry] = []
        for entry in sorted(prior_state.proxies, key=lambda item: item.port):
            if entry.port not in target_set:
                new_proxies.append(entry)
                continue
            if effective_mode == "none":
                new_user = ""
                new_pass = ""
            elif effective_mode == "random":
                new_user = _generate_random_credential(12)
                while new_user in used_usernames:
                    new_user = _generate_random_credential(12)
                used_usernames.add(new_user)
                new_pass = _generate_random_credential(16)
            else:
                new_user = clean_user if clean_user is not None else entry.username
                new_pass = clean_pass if clean_pass is not None else entry.password
                if not new_user or not new_pass:
                    raise ProxyServiceError(
                        "Both username and password are required when enabling authentication on no-auth proxies"
                    )
            new_entry = ProxyEntry(
                port=entry.port,
                protocol=entry.protocol,
                ipv6=entry.ipv6,
                username=new_user,
                password=new_pass,
                created_at=entry.created_at,
                rotated_at=entry.rotated_at,
            )
            updated_entries.append(new_entry)
            new_proxies.append(new_entry)

        new_state = ProxyState(proxies=new_proxies)
        warnings = self._apply_state_with_rollback(
            config,
            new_state,
            prior_snapshot,
            prior_exists,
            update_routing=False,
        )
        return {
            "updated": updated_entries,
            "total": len(new_state.proxies),
            "warnings": warnings,
        }

    def delete_proxies(
        self,
        *,
        ports: Sequence[int] | None = None,
        force_ssh_port: int | None = None,
    ) -> dict[str, Any]:
        """Delete selected or all proxies, update 3proxy/routing, and sync UFW ports."""
        config = self.store.load_config()
        prior_exists = self.store.state_path.exists()
        prior_state = self.store.load_state()
        prior_snapshot = ProxyState.from_dict(prior_state.to_dict())

        if ports is None:
            deleted = list(prior_state.proxies)
            remaining: list[ProxyEntry] = []
        else:
            requested = [validate_port(port) for port in ports]
            if not requested:
                raise ProxyServiceError("No ports specified to delete")
            existing_ports = {entry.port for entry in prior_state.proxies}
            missing = [port for port in requested if port not in existing_ports]
            if missing:
                raise ProxyServiceError(f"Requested proxy port(s) not found: {missing}")
            target_set = set(requested)
            deleted = [entry for entry in prior_state.proxies if entry.port in target_set]
            remaining = [entry for entry in prior_state.proxies if entry.port not in target_set]

        new_state = ProxyState(proxies=sorted(remaining, key=lambda item: item.port))
        warnings = self._apply_state_with_rollback(
            config,
            new_state,
            prior_snapshot,
            prior_exists,
            update_routing=True,
        )

        sync_firewall(
            self.runner,
            proxy_ports=[entry.port for entry in new_state.proxies],
            ui_enabled=config.ui_enabled,
            ui_bind=config.ui_bind,
            ui_port=config.ui_port,
            force_ssh_port=force_ssh_port,
        )
        return {
            "deleted": deleted,
            "remaining": len(new_state.proxies),
            "warnings": warnings,
        }

    def list_proxies(self, *, protocol_filter: str | None = None) -> list[ProxyEntry]:
        """Return persisted proxies sorted by port, optionally filtered by protocol."""
        if protocol_filter is not None and protocol_filter not in VALID_PROXY_PROTOCOLS:
            raise ProxyServiceError(
                f"Invalid protocol_filter {protocol_filter!r}; expected one of {sorted(VALID_PROXY_PROTOCOLS)}"
            )
        state = self.store.load_state()
        proxies = sorted(state.proxies, key=lambda item: item.port)
        if protocol_filter is not None:
            proxies = [entry for entry in proxies if entry.protocol == protocol_filter]
        return proxies

    def export_proxies(
        self,
        *,
        fmt: str = "ip:port:user:pass",
        protocol_filter: str | None = None,
    ) -> str:
        """Export proxies in a client-ready format using public_ipv4 when available."""
        if fmt not in _VALID_EXPORT_FORMATS:
            raise ProxyServiceError(
                f"Unsupported export format {fmt!r}; expected one of {sorted(_VALID_EXPORT_FORMATS)}"
            )

        config = self.store.load_config()
        proxies = self.list_proxies(protocol_filter=protocol_filter)

        if config.public_ipv4.strip():
            host = config.public_ipv4.strip()
        elif config.bind_ipv4.strip() and config.bind_ipv4.strip() != "0.0.0.0":
            host = config.bind_ipv4.strip()
        else:
            host = "127.0.0.1"

        if fmt == "json":
            payload = [{"host": host, **entry.to_dict()} for entry in proxies]
            return json.dumps(payload, indent=2) + "\n"

        if not proxies:
            return ""

        lines: list[str] = []
        if fmt == "csv":
            lines.append("host,port,protocol,username,password,ipv6")
            for entry in proxies:
                lines.append(
                    f"{host},{entry.port},{entry.protocol},{entry.username},{entry.password},{entry.ipv6}"
                )
        elif fmt == "ip:port:user:pass":
            for entry in proxies:
                if entry.has_auth:
                    lines.append(f"{host}:{entry.port}:{entry.username}:{entry.password}")
                else:
                    lines.append(f"{host}:{entry.port}")
        elif fmt == "ipv6":
            for entry in proxies:
                lines.append(entry.ipv6)
        elif fmt == "ipv6:port:user:pass":
            for entry in proxies:
                if entry.has_auth:
                    lines.append(f"[{entry.ipv6}]:{entry.port}:{entry.username}:{entry.password}")
                else:
                    lines.append(f"[{entry.ipv6}]:{entry.port}")
        elif fmt == "user:pass@ip:port":
            for entry in proxies:
                if entry.has_auth:
                    lines.append(f"{entry.username}:{entry.password}@{host}:{entry.port}")
                else:
                    lines.append(f"{host}:{entry.port}")
        else:  # "url"
            for entry in proxies:
                if entry.has_auth:
                    lines.append(
                        f"{entry.protocol}://{entry.username}:{entry.password}@{host}:{entry.port}"
                    )
                else:
                    lines.append(f"{entry.protocol}://{host}:{entry.port}")

        return "\n".join(lines) + "\n"

    def check_proxies(
        self,
        *,
        ports: Sequence[int] | None = None,
        max_workers: int = 25,
        timeout: float = 8.0,
        tls_context: Any = None,
    ) -> dict[str, Any]:
        """Run concurrent live exit-IPv6 checks against active proxies."""
        config = self.store.load_config()
        state = self.store.load_state()
        proxies_by_port = {entry.port: entry for entry in state.proxies}

        if ports is None:
            targets = sorted(state.proxies, key=lambda item: item.port)
        else:
            requested = [validate_port(port) for port in ports]
            missing = [port for port in requested if port not in proxies_by_port]
            if missing:
                raise ProxyServiceError(f"Requested proxy port(s) not found: {missing}")
            targets = [proxies_by_port[port] for port in requested]

        bind_ip = config.bind_ipv4.strip()
        proxy_host = "127.0.0.1" if bind_ip in ("", "0.0.0.0") else bind_ip

        results = checker.check_proxies(
            targets,
            proxy_host=proxy_host,
            echo_endpoints=config.echo_endpoints,
            max_workers=max_workers,
            timeout=timeout,
            tls_context=tls_context,
        )
        total = len(results)
        passed = sum(1 for item in results if item.ok)
        failed = total - passed
        latencies = [item.latency_ms for item in results if item.latency_ms is not None]
        avg_latency_ms = round(sum(latencies) / len(latencies), 2) if latencies else None

        return {
            "total": total,
            "passed": passed,
            "failed": failed,
            "avg_latency_ms": avg_latency_ms,
            "results": [item.to_dict() for item in results],
        }

    def get_status(self) -> dict[str, Any]:
        """Return system resource usage, systemd service states, subnet capacity, and proxy counts."""
        config = self.store.load_config()
        state = self.store.load_state()

        if self.runner.path_exists("/proc/meminfo"):
            ram_info = _parse_meminfo(self.runner.read_text("/proc/meminfo"))
        else:
            ram_info = {"total_mb": None, "available_mb": None, "used_mb": None}

        try:
            usage = shutil.disk_usage("/")
            disk_info: dict[str, float | None] = {
                "total_mb": round(usage.total / (1024 * 1024), 1),
                "used_mb": round(usage.used / (1024 * 1024), 1),
                "free_mb": round(usage.free / (1024 * 1024), 1),
            }
        except OSError:
            disk_info = {"total_mb": None, "used_mb": None, "free_mb": None}

        services: dict[str, dict[str, Any]] = {}
        for unit in _STATUS_SERVICES:
            active_res = self.runner.run(["systemctl", "is-active", unit], check=False)
            state_str = active_res.stdout.strip() or ("active" if active_res.ok else "inactive")
            is_active = active_res.ok and state_str == "active"

            mem_res = self.runner.run(
                ["systemctl", "show", "-p", "MemoryCurrent", "--value", unit],
                check=False,
            )
            mem_raw = mem_res.stdout.strip() if mem_res.ok else ""
            rss_mb: float | None = None
            if mem_raw.isdigit():
                mem_bytes = int(mem_raw)
                if mem_bytes < (1 << 60):
                    rss_mb = round(mem_bytes / (1024 * 1024), 2)

            services[unit] = {
                "active": is_active,
                "state": state_str,
                "rss_mb": rss_mb,
            }

        if config.subnet_cidr.strip():
            network = parse_subnet(config.subnet_cidr)
            host_ipv6s = [config.primary_ipv6] if config.primary_ipv6.strip() else []
            base_exclusions = build_exclusion_set(
                network,
                gateway_ipv6=config.gateway_ipv6 or None,
                host_ipv6s=host_ipv6s,
                existing_ipv6s=(),
            )
            full_exclusions = build_exclusion_set(
                network,
                gateway_ipv6=config.gateway_ipv6 or None,
                host_ipv6s=host_ipv6s,
                existing_ipv6s=[entry.ipv6 for entry in state.proxies],
            )
            subnet_info: dict[str, Any] = {
                "configured": True,
                "cidr": str(network),
                "prefixlen": network.prefixlen,
                "total_usable": usable_capacity(network, base_exclusions),
                "used": len(state.proxies),
                "available": usable_capacity(network, full_exclusions),
            }
        else:
            subnet_info = {
                "configured": False,
                "cidr": "",
                "prefixlen": None,
                "total_usable": 0,
                "used": len(state.proxies),
                "available": 0,
            }

        http_count = sum(1 for entry in state.proxies if entry.protocol == "http")
        socks5_count = sum(1 for entry in state.proxies if entry.protocol == "socks5")

        return {
            "ram": ram_info,
            "disk": disk_info,
            "services": services,
            "subnet": subnet_info,
            "proxies": {
                "total": len(state.proxies),
                "http": http_count,
                "socks5": socks5_count,
            },
            "config": {
                "interface": config.interface,
                "routing_mode": config.routing_mode,
                "bind_ipv4": config.bind_ipv4,
                "public_ipv4": config.public_ipv4,
                "primary_ipv6": config.primary_ipv6,
                "gateway_ipv6": config.gateway_ipv6,
                "ui_enabled": config.ui_enabled,
                "ui_bind": config.ui_bind,
                "ui_port": config.ui_port,
                "ui_tls": config.ui_tls,
            },
        }

    def set_ui_password(self, username: str, password: str) -> None:
        """Set or rotate Web UI admin credentials."""
        self.ui_auth.set_admin_credentials(username, password)

    def enable_ui(
        self,
        *,
        bind: str = "127.0.0.1",
        port: int = 8443,
        username: str = "admin",
        password: str,
        tls: bool = True,
        force_ssh_port: int | None = None,
    ) -> dict[str, Any]:
        """Configure credentials, optional TLS cert, UFW rule, and enable ipv6proxy-ui."""
        clean_bind = _validate_ui_bind(bind)
        clean_port = _validate_tcp_port(port, "ui_port")
        self.ui_auth.set_admin_credentials(username, password)

        config = self.store.load_config()
        state = self.store.load_state()

        if tls:
            ensure_self_signed_cert(
                self.runner,
                self.cert_path,
                self.key_path,
                public_ipv4=config.public_ipv4,
            )

        updated_config = AppConfig.from_dict(
            {
                **config.to_dict(),
                "ui_enabled": True,
                "ui_bind": clean_bind,
                "ui_port": clean_port,
                "ui_tls": bool(tls),
            }
        )
        self.store.save_config(updated_config)

        fw_summary = sync_firewall(
            self.runner,
            proxy_ports=[entry.port for entry in state.proxies],
            ui_enabled=True,
            ui_bind=updated_config.ui_bind,
            ui_port=updated_config.ui_port,
            force_ssh_port=force_ssh_port,
        )
        _ensure_systemd_unit_installed(self.runner, "ipv6proxy-ui.service")
        self.runner.run(["systemctl", "enable", "--now", "ipv6proxy-ui.service"], check=True)
        self.runner.run(["systemctl", "restart", "ipv6proxy-ui.service"], check=True)

        return {
            "ui_enabled": True,
            "ui_bind": updated_config.ui_bind,
            "ui_port": updated_config.ui_port,
            "ui_tls": updated_config.ui_tls,
            "firewall": fw_summary,
        }

    def disable_ui(self, *, force_ssh_port: int | None = None) -> dict[str, Any]:
        """Disable ipv6proxy-ui service and close any public UI firewall rule."""
        config = self.store.load_config()
        state = self.store.load_state()

        updated_config = AppConfig.from_dict(
            {
                **config.to_dict(),
                "ui_enabled": False,
            }
        )
        self.store.save_config(updated_config)

        self.runner.run(["systemctl", "disable", "--now", "ipv6proxy-ui.service"], check=False)
        fw_summary = sync_firewall(
            self.runner,
            proxy_ports=[entry.port for entry in state.proxies],
            ui_enabled=False,
            ui_bind=updated_config.ui_bind,
            ui_port=updated_config.ui_port,
            force_ssh_port=force_ssh_port,
        )
        return {
            "ui_enabled": False,
            "firewall": fw_summary,
        }

    def uninstall(self, *, purge_config: bool = True) -> dict[str, Any]:
        """Stop services, clear managed routing and UFW rules, and remove generated files."""
        try:
            config = self.store.load_config()
        except StoreError:
            config = AppConfig()
        try:
            state = self.store.load_state()
        except StoreError:
            state = ProxyState()

        self.runner.run(["systemctl", "disable", "--now", "ipv6proxy-ui.service"], check=False)
        stop_and_disable_3proxy(self.runner)
        self.runner.run(["systemctl", "disable", "--now", "ndppd"], check=False)
        self.runner.run(["systemctl", "disable", "--now", "ipv6proxy-net.service"], check=False)

        if config.interface.strip():
            clear_routing(
                self.runner,
                config,
                active_ipv6s=[entry.ipv6 for entry in state.proxies],
            )

        removed_ufw_rules = 0
        try:
            removed_ufw_rules = cleanup_firewall(self.runner)
        except (CommandExecutionError, OSError):
            removed_ufw_rules = 0

        removed_files: list[str] = []
        system_paths = (
            self.cfg_path,
            SYSCTL_CONF_PATH,
            NDPPD_CFG,
            *_SYSTEMD_UNIT_FILES,
        )
        for path_str in system_paths:
            if self.runner.remove_file(path_str):
                removed_files.append(path_str)

        self.runner.run(["systemctl", "daemon-reload"], check=False)

        if purge_config:
            store_paths = (
                self.store.config_path,
                self.store.config_path.with_name(f"{self.store.config_path.name}.bak"),
                self.store.state_path,
                self.store.state_path.with_name(f"{self.store.state_path.name}.bak"),
                self.store.ui_auth_path,
                self.store.ui_auth_path.with_name(f"{self.store.ui_auth_path.name}.bak"),
            )
            for path_obj in store_paths:
                removed = False
                try:
                    if path_obj.exists():
                        path_obj.unlink()
                        removed = True
                except OSError:
                    pass
                if self.runner.remove_file(path_obj):
                    removed = True
                if removed:
                    removed_files.append(str(path_obj))

            for cert_file in (self.cert_path, self.key_path):
                removed = self.runner.remove_file(cert_file)
                if not isinstance(self.runner, SubprocessRunner) or not removed:
                    try:
                        if cert_file.exists():
                            cert_file.unlink()
                            removed = True
                    except OSError:
                        pass
                if removed:
                    removed_files.append(str(cert_file))

        return {
            "removed_files": removed_files,
            "removed_ufw_rules": removed_ufw_rules,
            "purged_config": purge_config,
        }
