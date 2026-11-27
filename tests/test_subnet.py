"""Unit tests for ipv6proxy.subnet allocation, capacity, and exclusion logic."""

from __future__ import annotations

import ipaddress
from pathlib import Path
import sys
import time
import unittest

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ipv6proxy.subnet import (
    PortAllocationError,
    SubnetCapacityError,
    allocate_ports,
    build_exclusion_set,
    generate_unique_ipv6s,
    parse_subnet,
    usable_capacity,
)


class TestParseSubnet(unittest.TestCase):
    def test_valid_prefixes_including_strict_false(self) -> None:
        cases = [
            ("2001:db8:abcd::/48", 48, "2001:db8:abcd::/48"),
            ("2001:db8:1:200::/56", 56, "2001:db8:1:200::/56"),
            ("2001:db8:1:2::1/64", 64, "2001:db8:1:2::/64"),
            ("2001:db8:1:2:3::/80", 80, "2001:db8:1:2:3::/80"),
            ("2001:db8::/112", 112, "2001:db8::/112"),
            ("2001:db8::1/124", 124, "2001:db8::/124"),
            ("2001:db8::/126", 126, "2001:db8::/126"),
        ]
        for raw, expected_prefix, expected_str in cases:
            with self.subTest(raw=raw):
                net = parse_subnet(raw)
                self.assertEqual(net.prefixlen, expected_prefix)
                self.assertEqual(str(net), expected_str)

    def test_rejects_127_and_128_with_capacity_error(self) -> None:
        for cidr in ("2001:db8::/128", "2001:db8::1/128", "2001:db8::/127"):
            with self.subTest(cidr=cidr):
                with self.assertRaises(SubnetCapacityError):
                    parse_subnet(cidr)

    def test_rejects_ipv4_and_invalid_cidrs(self) -> None:
        for bad in ("192.0.2.0/24", "10.0.0.1", "", "   ", "not-a-cidr", "2001:db8::/129"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_subnet(bad)


class TestExclusionAndCapacity(unittest.TestCase):
    def test_canonical_exclusion_matching(self) -> None:
        net = parse_subnet("2001:db8::/124")
        exclusions = build_exclusion_set(
            net,
            gateway_ipv6="2001:0db8::0002",
            host_ipv6s=["2001:0DB8:0000:0000:0000:0000:0000:0001"],
            existing_ipv6s=["2001:0db8::0003"],
        )
        self.assertEqual(
            exclusions,
            {
                ipaddress.IPv6Address("2001:db8::"),
                ipaddress.IPv6Address("2001:db8::1"),
                ipaddress.IPv6Address("2001:db8::2"),
                ipaddress.IPv6Address("2001:db8::3"),
            },
        )
        self.assertEqual(usable_capacity(net, exclusions), 12)

    def test_empty_or_none_gateway_excludes_colon_colon_1(self) -> None:
        net = parse_subnet("2001:db8::/124")
        for gw in (None, "", "   "):
            with self.subTest(gateway=gw):
                exclusions = build_exclusion_set(net, gateway_ipv6=gw)
                self.assertIn(ipaddress.IPv6Address("2001:db8::"), exclusions)
                self.assertIn(ipaddress.IPv6Address("2001:db8::1"), exclusions)
                self.assertEqual(usable_capacity(net, exclusions), 14)

    def test_link_local_gateway_and_out_of_subnet_hosts_ignored_safely(self) -> None:
        net = parse_subnet("2001:db8::/124")
        exclusions = build_exclusion_set(
            net,
            gateway_ipv6="fe80::1",
            host_ipv6s=["fe80::1", "fe80::abcd%eth0", "2001:db8:9999::1", ""],
            existing_ipv6s=["2001:0db8::0005"],
        )
        self.assertEqual(
            exclusions,
            {
                ipaddress.IPv6Address("2001:db8::"),
                ipaddress.IPv6Address("2001:db8::5"),
            },
        )
        self.assertEqual(usable_capacity(net, exclusions), 14)

    def test_usable_capacity_large_subnet_is_o_exclusions(self) -> None:
        net = parse_subnet("2001:db8::/48")
        exclusions = build_exclusion_set(net)
        self.assertEqual(usable_capacity(net, exclusions), (1 << 80) - 2)


class TestGenerateUniqueIPv6s(unittest.TestCase):
    def test_near_full_deterministic_allocation_on_124(self) -> None:
        net = parse_subnet("2001:db8::/124")
        exclusions = build_exclusion_set(
            net,
            gateway_ipv6=None,
            host_ipv6s=["2001:0db8::0002"],
            existing_ipv6s=["2001:0db8::0003"],
        )
        # 16 total - {::0, ::1, ::2, ::3} = 12 usable
        self.assertEqual(usable_capacity(net, exclusions), 12)
        generated = generate_unique_ipv6s(net, 12, exclusions)
        self.assertEqual(len(generated), 12)
        self.assertEqual(len(set(generated)), 12)
        generated_addrs = {ipaddress.IPv6Address(item) for item in generated}
        self.assertTrue(generated_addrs.isdisjoint(exclusions))
        for addr in generated_addrs:
            self.assertIn(addr, net)
        # Canonical compressed representation check
        for item in generated:
            self.assertEqual(item, str(ipaddress.IPv6Address(item)))

    def test_various_prefix_lengths_48_56_64_80_112(self) -> None:
        for cidr in (
            "2001:db8:abcd::/48",
            "2001:db8:1:200::/56",
            "2001:db8:1:2::/64",
            "2001:db8:1:2:3::/80",
            "2001:db8::/112",
        ):
            with self.subTest(cidr=cidr):
                net = parse_subnet(cidr)
                exclusions = build_exclusion_set(net)
                ips = generate_unique_ipv6s(net, 25, exclusions)
                self.assertEqual(len(ips), 25)
                self.assertEqual(len(set(ips)), 25)
                addrs = {ipaddress.IPv6Address(ip) for ip in ips}
                self.assertTrue(addrs.isdisjoint(exclusions))
                self.assertTrue(all(addr in net for addr in addrs))

    def test_requesting_20_ips_from_125_raises_capacity_error_immediately(self) -> None:
        net = parse_subnet("2001:db8::/125")  # 8 total addresses
        exclusions = build_exclusion_set(net)
        start = time.monotonic()
        with self.assertRaises(SubnetCapacityError):
            generate_unique_ipv6s(net, 20, exclusions)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 0.5)

    def test_invalid_counts_raise_capacity_error(self) -> None:
        net = parse_subnet("2001:db8::/64")
        exclusions = build_exclusion_set(net)
        for bad_count in (0, -1, True, False):
            with self.subTest(bad_count=bad_count):
                with self.assertRaises(SubnetCapacityError):
                    generate_unique_ipv6s(net, bad_count, exclusions)  # type: ignore[arg-type]

    def test_1000_unique_ips_from_48_and_64_under_1s(self) -> None:
        for cidr in ("2001:db8:abcd::/48", "2001:db8:1:2::/64"):
            with self.subTest(cidr=cidr):
                net = parse_subnet(cidr)
                existing = [str(net.network_address + i) for i in range(10, 30)]
                exclusions = build_exclusion_set(net, existing_ipv6s=existing)
                start = time.monotonic()
                ips = generate_unique_ipv6s(net, 1000, exclusions)
                elapsed = time.monotonic() - start
                self.assertLess(elapsed, 1.0)
                self.assertEqual(len(ips), 1000)
                self.assertEqual(len(set(ips)), 1000)
                addrs = {ipaddress.IPv6Address(ip) for ip in ips}
                self.assertTrue(addrs.isdisjoint(exclusions))
                self.assertTrue(all(addr in net for addr in addrs))


class TestAllocatePorts(unittest.TestCase):
    def test_skips_existing_and_reserved_ports(self) -> None:
        ports = allocate_ports(
            10000,
            5,
            existing_ports=[10000, 10002],
            reserved_ports=[22, 10001, 10004, 8443],
        )
        self.assertEqual(ports, [10003, 10005, 10006, 10007, 10008])

    def test_overflow_65535_raises_port_allocation_error(self) -> None:
        with self.assertRaises(PortAllocationError):
            allocate_ports(65534, 3)

        with self.assertRaises(PortAllocationError):
            allocate_ports(65533, 2, existing_ports=[65533, 65535])

    def test_exact_boundary_at_65535_succeeds(self) -> None:
        self.assertEqual(allocate_ports(65534, 2), [65534, 65535])

    def test_invalid_start_port_or_count(self) -> None:
        for bad_port in (22, 1023, 65536, True):
            with self.subTest(bad_port=bad_port):
                with self.assertRaises(ValueError):
                    allocate_ports(bad_port, 1)  # type: ignore[arg-type]
        for bad_count in (0, -5, True):
            with self.subTest(bad_count=bad_count):
                with self.assertRaises(ValueError):
                    allocate_ports(10000, bad_count)  # type: ignore[arg-type]
