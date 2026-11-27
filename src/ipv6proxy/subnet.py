"""IPv6 subnet validation, exclusion tracking, address generation, and port allocation."""

from __future__ import annotations

from collections.abc import Iterable
import ipaddress
import secrets

from ipv6proxy.models import validate_port


class SubnetCapacityError(ValueError):
    """Raised when an IPv6 subnet is too small or exhausted for a request."""


class PortAllocationError(ValueError):
    """Raised when insufficient free TCP ports remain up to 65535."""


def _parse_optional_ipv6(raw: str) -> ipaddress.IPv6Address | None:
    """Parse an IPv6 string (stripping any %zone suffix) or return None if invalid."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        return ipaddress.IPv6Address(cleaned)
    except ValueError:
        return None


def parse_subnet(cidr: str) -> ipaddress.IPv6Network:
    """Parse an IPv6 CIDR string (strict=False) and reject prefixes >= /127."""
    if not isinstance(cidr, str):
        raise ValueError(f"Invalid IPv6 CIDR: expected str, got {type(cidr).__name__}")
    cleaned = cidr.strip()
    if not cleaned:
        raise ValueError("Invalid IPv6 CIDR: empty string")
    if "%" in cleaned:
        raise ValueError(f"Invalid IPv6 CIDR {cidr!r}: zone identifiers are not allowed")
    network = ipaddress.IPv6Network(cleaned, strict=False)
    if network.prefixlen >= 127:
        raise SubnetCapacityError(
            f"Subnet {network} (/{network.prefixlen}) has fewer than 2 usable host slots; "
            "prefix length must be <= 126"
        )
    return network


def build_exclusion_set(
    network: ipaddress.IPv6Network,
    *,
    gateway_ipv6: str | None = None,
    host_ipv6s: Iterable[str] = (),
    existing_ipv6s: Iterable[str] = (),
) -> set[ipaddress.IPv6Address]:
    """Build canonical in-subnet exclusion set for network, gateway, host, and proxy IPs."""
    if gateway_ipv6 is not None and not isinstance(gateway_ipv6, str):
        raise ValueError(
            f"Invalid gateway_ipv6: expected str or None, got {type(gateway_ipv6).__name__}"
        )

    exclusions: set[ipaddress.IPv6Address] = {network.network_address}

    if gateway_ipv6 is None or not gateway_ipv6.strip():
        exclusions.add(network.network_address + 1)
    else:
        gw_addr = _parse_optional_ipv6(gateway_ipv6)
        if gw_addr is not None and gw_addr in network:
            exclusions.add(gw_addr)

    for source in (host_ipv6s, existing_ipv6s):
        for raw in source:
            addr = _parse_optional_ipv6(raw)
            if addr is not None and addr in network:
                exclusions.add(addr)

    return exclusions


def usable_capacity(
    network: ipaddress.IPv6Network,
    exclusions: set[ipaddress.IPv6Address],
) -> int:
    """Return usable address count in O(len(exclusions)) without materializing hosts."""
    in_net_count = len({int(addr) for addr in exclusions if addr in network})
    return max(0, network.num_addresses - in_net_count)


def generate_unique_ipv6s(
    network: ipaddress.IPv6Network,
    count: int,
    exclusions: set[ipaddress.IPv6Address],
) -> list[str]:
    """Generate unique canonical IPv6 strings within `network` avoiding `exclusions`."""
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise SubnetCapacityError(f"count must be an integer >= 1, got {count!r}")

    excluded_ints = {int(addr) for addr in exclusions if addr in network}
    capacity = max(0, network.num_addresses - len(excluded_ints))
    if count > capacity:
        raise SubnetCapacityError(
            f"Requested {count} IPv6 addresses from {network}, "
            f"but only {capacity} usable addresses remain"
        )

    base_int = int(network.network_address)
    num_addresses = network.num_addresses

    if network.prefixlen <= 112:
        blocked = set(excluded_ints)
        chosen: list[str] = []
        while len(chosen) < count:
            offset = secrets.randbelow(num_addresses)
            addr_int = base_int + offset
            if addr_int in blocked:
                continue
            blocked.add(addr_int)
            chosen.append(str(ipaddress.IPv6Address(addr_int)))
        return chosen

    available = [
        base_int + offset
        for offset in range(num_addresses)
        if (base_int + offset) not in excluded_ints
    ]
    secrets.SystemRandom().shuffle(available)
    return [str(ipaddress.IPv6Address(addr_int)) for addr_int in available[:count]]


def allocate_ports(
    start_port: int,
    count: int,
    *,
    existing_ports: Iterable[int] = (),
    reserved_ports: Iterable[int] = (),
) -> list[int]:
    """Sequentially allocate `count` free TCP ports from `start_port`..65535."""
    start_port = validate_port(start_port)
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise ValueError(f"count must be an integer >= 1, got {count!r}")

    blocked: set[int] = set(existing_ports) | set(reserved_ports)
    allocated: list[int] = []
    for port in range(start_port, 65536):
        if port in blocked:
            continue
        allocated.append(port)
        if len(allocated) == count:
            return allocated

    raise PortAllocationError(
        f"Requested {count} ports starting at {start_port}, "
        f"but only {len(allocated)} free ports remain up to 65535"
    )
