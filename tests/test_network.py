"""Unit tests for ipv6proxy.network detection, sysctl tuning, ndppd, and routing."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ipv6proxy import NDPPD_CFG
from ipv6proxy.models import AppConfig
from ipv6proxy.network import (
    IP_NONLOCAL_BIND_PROC,
    IPV6_DISABLE_PROC,
    NF_CONNTRACK_MAX_PROC,
    SYSCTL_CONF_PATH,
    DetectedNetwork,
    NetworkCapabilityError,
    NetworkRoutingError,
    apply_kernel_tuning,
    apply_routing,
    check_virtualization_capabilities,
    clear_routing,
    detect_network_info,
    enable_ipv6,
    gateway_needs_throw_exception,
    render_ndppd_config,
    render_sysctl_config,
)
from ipv6proxy.runner import CommandResult, FakeRunner


class TestCapabilities(unittest.TestCase):
    def test_capabilities_pass_for_valid_kvm_host(self) -> None:
        runner = FakeRunner(
            binaries={"ip", "ndppd"},
            files={IP_NONLOCAL_BIND_PROC: "0\n"},
        )
        check_virtualization_capabilities(runner, "local-route-ndppd")

    def test_missing_ip_nonlocal_bind_raises_capability_error(self) -> None:
        runner = FakeRunner(binaries={"ip", "ndppd"}, files={})
        with self.assertRaises(NetworkCapabilityError) as ctx:
            check_virtualization_capabilities(runner, "local-route-ndppd")
        msg = str(ctx.exception).lower()
        self.assertIn("ip_nonlocal_bind", msg)
        self.assertIn("kvm", msg)

    def test_missing_ip_binary_raises_capability_error(self) -> None:
        runner = FakeRunner(
            binaries={"ndppd"},
            files={IP_NONLOCAL_BIND_PROC: "0\n"},
        )
        with self.assertRaises(NetworkCapabilityError):
            check_virtualization_capabilities(runner, "local-route")

    def test_ndppd_required_only_for_local_route_ndppd(self) -> None:
        runner = FakeRunner(
            binaries={"ip"},
            files={IP_NONLOCAL_BIND_PROC: "0\n"},
        )
        with self.assertRaises(NetworkCapabilityError):
            check_virtualization_capabilities(runner, "local-route-ndppd")
        check_virtualization_capabilities(runner, "local-route")
        check_virtualization_capabilities(runner, "interface-addr")


class TestDetectNetworkInfo(unittest.TestCase):
    def test_ubuntu_2204_ens3_nated_ipv4_and_ra_gateway(self) -> None:
        runner = FakeRunner(
            binaries={"ip", "curl"},
            files={IPV6_DISABLE_PROC: "0\n"},
        )
        runner.add_response(
            ["ip", "-6", "route", "show", "default"],
            CommandResult(
                0,
                "default via fe80::1 dev ens3 proto ra metric 1024 expires 1798sec hoplimit 64 pref medium\n",
                "",
            ),
        )
        runner.add_response(
            ["ip", "-4", "-o", "addr", "show", "dev", "ens3", "scope", "global"],
            CommandResult(
                0,
                "2: ens3    inet 10.0.0.15/24 metric 100 brd 10.0.0.255 scope global dynamic ens3\\       valid_lft 86399sec preferred_lft 86399sec\n",
                "",
            ),
        )
        runner.add_response(
            ["ip", "-6", "-o", "addr", "show", "dev", "ens3", "scope", "global"],
            CommandResult(
                0,
                "2: ens3    inet6 2001:db8:1:2::10/64 scope global \\       valid_lft forever preferred_lft forever\n",
                "",
            ),
        )
        runner.add_response(
            ["curl", "-4"],
            CommandResult(0, "198.51.100.42\n", ""),
        )

        info = detect_network_info(runner, probe_public_ipv4=True)
        self.assertEqual(
            info,
            DetectedNetwork(
                interface="ens3",
                bind_ipv4="10.0.0.15",
                public_ipv4="198.51.100.42",
                primary_ipv6="2001:db8:1:2::10",
                subnet_cidr="2001:db8:1:2::/64",
                gateway_ipv6="fe80::1",
                ipv6_disabled=False,
            ),
        )

    def test_ubuntu_2404_enp1s0_prefers_stable_non_temporary_prefix(self) -> None:
        runner = FakeRunner(
            binaries={"ip"},
            files={IPV6_DISABLE_PROC: "0\n"},
        )
        runner.add_response(
            ["ip", "-6", "route", "show", "default"],
            CommandResult(
                0,
                "default via 2001:db8:abcd::1 dev enp1s0 proto static metric 100 pref medium\n",
                "",
            ),
        )
        runner.add_response(
            ["ip", "-4", "-o", "addr", "show", "dev", "enp1s0", "scope", "global"],
            CommandResult(
                0,
                "2: enp1s0    inet 203.0.113.10/24 brd 203.0.113.255 scope global enp1s0\\       valid_lft forever preferred_lft forever\n",
                "",
            ),
        )
        runner.add_response(
            ["ip", "-6", "-o", "addr", "show", "dev", "enp1s0", "scope", "global"],
            CommandResult(
                0,
                (
                    "2: enp1s0    inet6 2001:db8:abcd::9999/128 scope global nodad \\       valid_lft forever preferred_lft forever\n"
                    "2: enp1s0    inet6 2001:db8:abcd:0:1111::1/64 scope global temporary dynamic \\       valid_lft 86300sec preferred_lft 14300sec\n"
                    "2: enp1s0    inet6 2001:db8:abcd::2/64 scope global dynamic mngtmpaddr noprefixroute \\       valid_lft 2591999sec preferred_lft 604799sec\n"
                ),
                "",
            ),
        )

        info = detect_network_info(runner, probe_public_ipv4=False)
        self.assertEqual(info.interface, "enp1s0")
        self.assertEqual(info.bind_ipv4, "203.0.113.10")
        self.assertEqual(info.public_ipv4, "203.0.113.10")
        self.assertEqual(info.primary_ipv6, "2001:db8:abcd::2")
        self.assertEqual(info.subnet_cidr, "2001:db8:abcd::/64")
        self.assertEqual(info.gateway_ipv6, "2001:db8:abcd::1")
        self.assertFalse(info.ipv6_disabled)
        self.assertFalse(any(cmd[0] == "curl" for cmd, _ in runner.commands))

    def test_nated_probe_fallback_to_bind_ipv4_and_v4_route_fallback(self) -> None:
        runner = FakeRunner(
            binaries={"ip"},
            files={IPV6_DISABLE_PROC: "1\n"},
        )
        runner.add_response(["ip", "-6", "route", "show", "default"], CommandResult(0, "", ""))
        runner.add_response(
            ["ip", "-4", "route", "show", "default"],
            CommandResult(0, "default via 172.31.0.1 dev ens5 proto dhcp src 172.31.1.10 metric 100\n", ""),
        )
        runner.add_response(
            ["ip", "-4", "-o", "addr", "show", "dev", "ens5", "scope", "global"],
            CommandResult(0, "3: ens5    inet 172.31.1.10/20 scope global dynamic ens5\\ valid_lft 3000sec\n", ""),
        )
        runner.add_response(["ip", "-6", "-o", "addr", "show", "dev", "ens5", "scope", "global"], CommandResult(0, "", ""))
        runner.add_response(["curl"], CommandResult(7, "", "connection failed"))

        info = detect_network_info(runner, probe_public_ipv4=True)
        self.assertEqual(info.interface, "ens5")
        self.assertEqual(info.bind_ipv4, "172.31.1.10")
        self.assertEqual(info.public_ipv4, "172.31.1.10")
        self.assertEqual(info.gateway_ipv6, "")
        self.assertEqual(info.primary_ipv6, "")
        self.assertEqual(info.subnet_cidr, "")
        self.assertTrue(info.ipv6_disabled)

    def test_ipv6_disabled_falls_back_to_sysctl_command(self) -> None:
        runner = FakeRunner(binaries={"ip"})
        runner.add_response(["ip", "-6", "route", "show", "default"], CommandResult(0, "default via fe80::1 dev ens3\n", ""))
        runner.add_response(["sysctl", "-n", "net.ipv6.conf.all.disable_ipv6"], CommandResult(0, "1\n", ""))
        info = detect_network_info(runner)
        self.assertTrue(info.ipv6_disabled)

    def test_missing_default_route_raises_routing_error(self) -> None:
        runner = FakeRunner(binaries={"ip"})
        with self.assertRaises(NetworkRoutingError):
            detect_network_info(runner)


class TestSysctlAndNdppd(unittest.TestCase):
    def test_render_sysctl_accept_ra_2_and_never_forwarding(self) -> None:
        cfg_ndppd = AppConfig(interface="ens3", routing_mode="local-route-ndppd")
        rendered = render_sysctl_config(cfg_ndppd, conntrack_available=True)
        self.assertIn("net.ipv6.conf.all.disable_ipv6 = 0", rendered)
        self.assertIn("net.ipv6.conf.default.disable_ipv6 = 0", rendered)
        self.assertIn("net.ipv6.ip_nonlocal_bind = 1", rendered)
        self.assertIn("net.ipv6.conf.ens3.accept_ra = 2", rendered)
        self.assertIn("net.ipv6.conf.ens3.proxy_ndp = 1", rendered)
        self.assertIn("net.netfilter.nf_conntrack_max = 65536", rendered)
        self.assertNotIn("forwarding", rendered)

        cfg_local = AppConfig(interface="enp1s0", routing_mode="local-route")
        rendered_no_conntrack = render_sysctl_config(cfg_local, conntrack_available=False)
        self.assertIn("net.ipv6.conf.enp1s0.accept_ra = 2", rendered_no_conntrack)
        self.assertNotIn("proxy_ndp", rendered_no_conntrack)
        self.assertNotIn("nf_conntrack_max", rendered_no_conntrack)
        self.assertNotIn("forwarding", rendered_no_conntrack)

    def test_apply_kernel_tuning_detects_conntrack_proc_and_runs_sysctl(self) -> None:
        runner = FakeRunner(files={NF_CONNTRACK_MAX_PROC: "65536\n"})
        cfg = AppConfig(interface="ens3", routing_mode="local-route-ndppd")
        apply_kernel_tuning(runner, cfg)
        self.assertIn(SYSCTL_CONF_PATH, runner.files)
        self.assertEqual(runner.file_modes[SYSCTL_CONF_PATH], 0o644)
        self.assertIn("net.netfilter.nf_conntrack_max = 65536", runner.files[SYSCTL_CONF_PATH])
        self.assertIn((["sysctl", "--system"], None), runner.commands)

        runner_no_ct = FakeRunner(files={})
        apply_kernel_tuning(runner_no_ct, cfg)
        self.assertNotIn("nf_conntrack_max", runner_no_ct.files[SYSCTL_CONF_PATH])

    def test_enable_ipv6_updates_sysctl_and_applies(self) -> None:
        runner = FakeRunner(
            files={
                "/etc/sysctl.conf": "net.ipv6.conf.all.disable_ipv6 = 1\nnet.ipv6.conf.default.disable_ipv6 = 1\n",
            }
        )
        enable_ipv6(runner)
        self.assertIn("net.ipv6.conf.all.disable_ipv6 = 0", runner.files[SYSCTL_CONF_PATH])
        self.assertIn("net.ipv6.conf.default.disable_ipv6 = 0", runner.files[SYSCTL_CONF_PATH])
        self.assertIn("net.ipv6.conf.all.disable_ipv6 = 0", runner.files["/etc/sysctl.conf"])
        self.assertEqual(runner.file_modes[SYSCTL_CONF_PATH], 0o644)
        self.assertIn((["sysctl", "--system"], None), runner.commands)

    def test_render_ndppd_config_exact_format(self) -> None:
        rendered = render_ndppd_config("enp1s0", "2001:db8:1:2::1/64")
        expected = (
            "proxy enp1s0 {\n"
            "    ttl 30000\n"
            "    rule 2001:db8:1:2::/64 {\n"
            "        static\n"
            "    }\n"
            "}\n"
        )
        self.assertEqual(rendered, expected)
        self.assertNotIn("auto", rendered)


class TestGatewayThrowAndRouting(unittest.TestCase):
    def test_gateway_needs_throw_exception(self) -> None:
        self.assertTrue(gateway_needs_throw_exception("2001:db8::/64", "2001:db8::1"))
        self.assertTrue(gateway_needs_throw_exception("2001:db8::/64", "2001:0db8::0001"))
        self.assertFalse(gateway_needs_throw_exception("2001:db8::/64", "fe80::1"))
        self.assertFalse(gateway_needs_throw_exception("2001:db8::/64", "2001:db8:ffff::1"))
        self.assertFalse(gateway_needs_throw_exception("2001:db8::/64", ""))

    def test_local_route_ndppd_with_link_local_gw_does_not_emit_throw(self) -> None:
        runner = FakeRunner()
        runner.add_response(
            ["ip", "-6", "-o", "addr", "show", "dev", "ens3", "scope", "global"],
            CommandResult(0, "2: ens3    inet6 2001:db8::10/64 scope global\n", ""),
        )
        runner.add_response(
            ["ip", "-6", "route", "show", "default", "dev", "ens3"],
            CommandResult(0, "default via fe80::1 dev ens3 proto ra\n", ""),
        )
        cfg = AppConfig(
            interface="ens3",
            primary_ipv6="2001:db8::10",
            subnet_cidr="2001:db8::/64",
            gateway_ipv6="fe80::1",
            routing_mode="local-route-ndppd",
        )
        apply_routing(runner, cfg)

        cmds = [cmd for cmd, _ in runner.commands]
        self.assertIn(["ip", "-6", "route", "replace", "local", "2001:db8::/64", "dev", "lo"], cmds)
        self.assertFalse(any("throw" in cmd for cmd in cmds))
        self.assertIn(["systemctl", "enable", "--now", "ndppd"], cmds)
        self.assertIn(["systemctl", "restart", "ndppd"], cmds)
        self.assertEqual(
            runner.files[NDPPD_CFG],
            "proxy ens3 {\n    ttl 30000\n    rule 2001:db8::/64 {\n        static\n    }\n}\n",
        )

    def test_in_subnet_global_gw_emits_throw_on_apply_and_deletes_on_clear(self) -> None:
        runner = FakeRunner()
        cfg = AppConfig(
            interface="enp1s0",
            primary_ipv6="2001:db8:1::2",
            subnet_cidr="2001:db8:1::/64",
            gateway_ipv6="2001:db8:1::1",
            routing_mode="local-route-ndppd",
        )
        apply_routing(runner, cfg)

        apply_cmds = [cmd for cmd, _ in runner.commands]
        self.assertIn(
            ["ip", "-6", "addr", "replace", "2001:db8:1::2/64", "dev", "enp1s0", "nodad"],
            apply_cmds,
        )
        self.assertIn(
            ["ip", "-6", "route", "replace", "default", "via", "2001:db8:1::1", "dev", "enp1s0"],
            apply_cmds,
        )
        self.assertIn(
            ["ip", "-6", "route", "replace", "local", "2001:db8:1::/64", "dev", "lo"],
            apply_cmds,
        )
        self.assertIn(
            ["ip", "-6", "route", "replace", "throw", "2001:db8:1::1/128", "table", "local"],
            apply_cmds,
        )

        runner.commands.clear()
        clear_routing(runner, cfg)
        clear_cmds = [cmd for cmd, _ in runner.commands]
        self.assertIn(
            ["ip", "-6", "route", "del", "throw", "2001:db8:1::1/128", "table", "local"],
            clear_cmds,
        )
        self.assertIn(
            ["ip", "-6", "route", "del", "local", "2001:db8:1::/64", "dev", "lo"],
            clear_cmds,
        )
        self.assertIn(["systemctl", "disable", "--now", "ndppd"], clear_cmds)
        self.assertFalse(any("addr" in cmd and "del" in cmd for cmd in clear_cmds))
        self.assertFalse(any("default" in cmd for cmd in clear_cmds))

    def test_off_subnet_global_gw_adds_onlink_host_route_before_default(self) -> None:
        runner = FakeRunner()
        cfg = AppConfig(
            interface="ens18",
            primary_ipv6="2001:db8:105:6c:526::1",
            subnet_cidr="2001:db8:105:6c:526::/80",
            gateway_ipv6="2001:db8:105:6c::1",
            routing_mode="local-route-ndppd",
        )
        apply_routing(runner, cfg)

        cmds = [cmd for cmd, _ in runner.commands]
        addr_cmd = ["ip", "-6", "addr", "replace", "2001:db8:105:6c:526::1/80", "dev", "ens18", "nodad"]
        onlink_gw_cmd = ["ip", "-6", "route", "replace", "2001:db8:105:6c::1/128", "dev", "ens18"]
        default_gw_cmd = ["ip", "-6", "route", "replace", "default", "via", "2001:db8:105:6c::1", "dev", "ens18"]
        local_route_cmd = ["ip", "-6", "route", "replace", "local", "2001:db8:105:6c:526::/80", "dev", "lo"]

        self.assertIn(addr_cmd, cmds)
        self.assertIn(onlink_gw_cmd, cmds)
        self.assertIn(default_gw_cmd, cmds)
        self.assertIn(local_route_cmd, cmds)
        self.assertLess(cmds.index(onlink_gw_cmd), cmds.index(default_gw_cmd))
        self.assertFalse(any("throw" in cmd for cmd in cmds))

    def test_kernel_rejecting_throw_raises_network_routing_error(self) -> None:
        runner = FakeRunner()
        runner.add_response(
            ["ip", "-6", "route", "replace", "throw"],
            CommandResult(2, "", "RTNETLINK answers: Operation not supported"),
        )
        cfg = AppConfig(
            interface="ens3",
            primary_ipv6="2001:db8::2",
            subnet_cidr="2001:db8::/64",
            gateway_ipv6="2001:db8::1",
            routing_mode="local-route-ndppd",
        )
        with self.assertRaises(NetworkRoutingError) as ctx:
            apply_routing(runner, cfg)
        self.assertIn("interface-addr", str(ctx.exception))

    def test_local_route_mode_skips_ndppd_config_and_disables_ndppd(self) -> None:
        runner = FakeRunner()
        cfg = AppConfig(
            interface="ens3",
            subnet_cidr="2001:db8:2::/64",
            gateway_ipv6="fe80::1",
            routing_mode="local-route",
        )
        apply_routing(runner, cfg)
        cmds = [cmd for cmd, _ in runner.commands]
        self.assertIn(["ip", "-6", "route", "replace", "local", "2001:db8:2::/64", "dev", "lo"], cmds)
        self.assertIn(["systemctl", "disable", "--now", "ndppd"], cmds)
        self.assertNotIn(NDPPD_CFG, runner.files)
        self.assertFalse(any("enable" in cmd for cmd in cmds))

    def test_interface_addr_mode_uses_single_batch_nodad_and_clear_skips_primary(self) -> None:
        runner = FakeRunner()
        cfg = AppConfig(
            interface="enp1s0",
            primary_ipv6="2001:db8:3::2",
            subnet_cidr="2001:db8:3::/64",
            gateway_ipv6="2001:db8:3::1",
            routing_mode="interface-addr",
        )
        active = ["2001:0db8:3::00aa", "2001:db8:3::bb"]
        apply_routing(runner, cfg, active_ipv6s=active)

        batch_calls = [
            (cmd, stdin)
            for cmd, stdin in runner.commands
            if cmd == ["ip", "-6", "-batch", "-"]
        ]
        self.assertEqual(len(batch_calls), 1)
        self.assertEqual(
            batch_calls[0][1],
            (
                "addr replace 2001:db8:3::aa/128 dev enp1s0 nodad\n"
                "addr replace 2001:db8:3::bb/128 dev enp1s0 nodad\n"
            ),
        )
        self.assertFalse(any("local" in cmd for cmd, _ in runner.commands))
        self.assertIn((["systemctl", "disable", "--now", "ndppd"], None), runner.commands)

        runner.commands.clear()
        clear_routing(runner, cfg, active_ipv6s=["2001:db8:3::2", "2001:db8:3::aa", "2001:db8:3::bb"])
        clear_batch = [
            (cmd, stdin)
            for cmd, stdin in runner.commands
            if cmd == ["ip", "-6", "-batch", "-"]
        ]
        self.assertEqual(len(clear_batch), 1)
        self.assertEqual(
            clear_batch[0][1],
            (
                "addr del 2001:db8:3::aa/128 dev enp1s0\n"
                "addr del 2001:db8:3::bb/128 dev enp1s0\n"
            ),
        )
        self.assertNotIn("2001:db8:3::2/128", clear_batch[0][1] or "")
        self.assertFalse(any("default" in cmd for cmd, _ in runner.commands))


if __name__ == "__main__":
    unittest.main()
