"""Unit tests for ipv6proxy.service (ProxyManager) lifecycle, rollback, and checks."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ipv6proxy import NDPPD_CFG, THREEPROXY_CFG
from ipv6proxy.cli import (
    _format_hyperlink,
    _resolve_ipv6_and_subnet,
    _write_error,
    _write_success,
    _write_warn,
    build_parser,
    main,
)
from ipv6proxy.engine_3proxy import ProxyApplyError
from ipv6proxy.firewall import TAG_PROXY_PORT, TAG_SSH_GUARD, TAG_UI_PORT
from ipv6proxy.models import CheckResult
from ipv6proxy.network import IP_NONLOCAL_BIND_PROC, IPV6_DISABLE_PROC, NF_CONNTRACK_MAX_PROC, SYSCTL_CONF_PATH
from ipv6proxy.runner import CommandResult, FakeRunner
from ipv6proxy.service import ProxyManager, ProxyServiceError
from ipv6proxy.store import JsonStore
from ipv6proxy.ui_auth import UiAuthManager


def _build_configured_runner(
    *,
    ssh_ports: tuple[int, ...] = (22,),
    ipv6_disabled: bool = False,
    public_ipv4: str = "198.51.100.42",
    bind_ipv4: str = "10.0.0.15",
    cert_path: str = "/etc/ipv6proxy/ui.crt",
    key_path: str = "/etc/ipv6proxy/ui.key",
) -> FakeRunner:
    runner = FakeRunner(
        binaries={"ip", "ndppd", "curl", "openssl", "ufw"},
        files={
            IP_NONLOCAL_BIND_PROC: "0\n",
            IPV6_DISABLE_PROC: "1\n" if ipv6_disabled else "0\n",
            NF_CONNTRACK_MAX_PROC: "65536\n",
            "/etc/default/ufw": "IPV6=yes\n",
            "/proc/meminfo": (
                "MemTotal:        4096000 kB\n"
                "MemFree:         1024000 kB\n"
                "MemAvailable:    2048000 kB\n"
            ),
        },
    )
    runner.add_response(
        ["ip", "-6", "route", "show", "default"],
        CommandResult(
            0,
            "default via fe80::1 dev ens3 proto ra metric 1024 pref medium\n",
            "",
        ),
    )
    runner.add_response(
        ["ip", "-4", "-o", "addr", "show", "dev", "ens3", "scope", "global"],
        CommandResult(
            0,
            f"2: ens3    inet {bind_ipv4}/24 brd 10.0.0.255 scope global ens3\\ valid_lft forever\n",
            "",
        ),
    )
    runner.add_response(
        ["ip", "-6", "-o", "addr", "show", "dev", "ens3", "scope", "global"],
        CommandResult(
            0,
            "2: ens3    inet6 2001:db8:1:2::10/64 scope global \\ valid_lft forever\n",
            "",
        ),
    )
    runner.add_response(["curl", "-4"], CommandResult(0, f"{public_ipv4}\n", ""))
    runner.add_response(
        ["systemctl", "is-active", "ssh.socket"],
        CommandResult(3, "inactive\n", ""),
    )
    runner.add_response(["ss", "-tlnp"], CommandResult(0, "", ""))
    runner.add_response(
        ["sshd", "-T"],
        CommandResult(0, "".join(f"port {p}\n" for p in ssh_ports), ""),
    )
    runner.add_response(["ufw", "status"], CommandResult(0, "Status: active\n", ""))
    runner.add_response(["ufw", "status", "numbered"], CommandResult(0, "Status: active\n", ""))
    runner.add_response(["systemctl", "is-active", "3proxy"], CommandResult(0, "active\n", ""))
    runner.add_response(["systemctl", "is-active", "ndppd"], CommandResult(0, "active\n", ""))
    runner.add_response(
        ["systemctl", "is-active", "ipv6proxy-ui"],
        CommandResult(3, "inactive\n", ""),
    )
    runner.add_response(
        ["systemctl", "is-active", "ipv6proxy-net"],
        CommandResult(0, "active\n", ""),
    )
    runner.add_response(
        ["systemctl", "show", "-p", "MemoryCurrent", "--value", "3proxy"],
        CommandResult(0, str(32 * 1024 * 1024) + "\n", ""),
    )
    runner.add_response(
        ["systemctl", "show", "-p", "MemoryCurrent", "--value", "ndppd"],
        CommandResult(0, str(4 * 1024 * 1024) + "\n", ""),
    )
    runner.add_response(
        ["systemctl", "show", "-p", "MemoryCurrent", "--value", "ipv6proxy-ui"],
        CommandResult(0, "[not set]\n", ""),
    )
    runner.add_response(
        ["systemctl", "show", "-p", "MemoryCurrent", "--value", "ipv6proxy-net"],
        CommandResult(0, "[not set]\n", ""),
    )

    def _openssl_cb(_cmd: list[str]) -> CommandResult:
        runner.write_text(cert_path, "FAKE-CERT\n")
        runner.write_text(key_path, "FAKE-KEY\n", mode=0o600)
        return CommandResult(0, "", "")

    runner.add_response(["openssl", "req"], _openssl_cb)
    return runner


class TestProxyManagerLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name)
        self.store = JsonStore(
            config_path=self.root / "config.json",
            state_path=self.root / "state.json",
            ui_auth_path=self.root / "ui_auth.json",
        )
        self.ui_auth = UiAuthManager(self.store)
        self.cert_path = "/etc/ipv6proxy/ui.crt"
        self.key_path = "/etc/ipv6proxy/ui.key"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_net_apply_and_clear_exit_cleanly_when_uninitialized(self) -> None:
        runner = _build_configured_runner()
        mgr = ProxyManager(runner, self.store, self.ui_auth)
        mgr.apply_network()
        mgr.clear_network()
        self.assertEqual(runner.commands, [])

    def test_full_lifecycle_setup_create_export_rotate_creds_delete_ui_status_uninstall(self) -> None:
        runner = _build_configured_runner(ssh_ports=(22, 10004), ipv6_disabled=True)
        # Pre-seed managed unit files to verify uninstall removes them cleanly.
        runner.write_text("/etc/systemd/system/ipv6proxy-net.service", "[Unit]\n")
        runner.write_text("/etc/systemd/system/ipv6proxy-ui.service", "[Unit]\n")
        runner.write_text("/etc/systemd/system/3proxy.service.d/override.conf", "[Service]\n")

        mgr = ProxyManager(
            runner,
            self.store,
            self.ui_auth,
            cert_path=self.cert_path,
            key_path=self.key_path,
        )

        # 1. setup_network (enables IPv6, detects NATed public_ipv4, saves config, applies tuning+routing)
        cfg = mgr.setup_network(probe_public_ipv4=True)
        self.assertEqual(cfg.interface, "ens3")
        self.assertEqual(cfg.bind_ipv4, "10.0.0.15")
        self.assertEqual(cfg.public_ipv4, "198.51.100.42")
        self.assertEqual(cfg.primary_ipv6, "2001:db8:1:2::10")
        self.assertEqual(cfg.subnet_cidr, "2001:db8:1:2::/64")
        self.assertEqual(cfg.gateway_ipv6, "fe80::1")
        self.assertTrue(self.store.config_path.exists())
        self.assertIn(SYSCTL_CONF_PATH, runner.files)
        self.assertIn(NDPPD_CFG, runner.files)
        self.assertIn((["systemctl", "enable", "ipv6proxy-net.service"], None), runner.commands)

        # net-apply / net-clear work once initialized
        mgr.apply_network()
        mgr.clear_network()

        # Re-apply so routing is active again
        mgr.apply_network()

        # 2. create_proxies: 10 proxies with protocol="both", reserved ports 8443 (default ui_port) and 10004 (SSH) skipped
        # Also test skipping ui_port=10002 by setting ui_port in config first:
        cfg.ui_port = 10002
        self.store.save_config(cfg)

        created_res = mgr.create_proxies(
            count=10,
            start_port=10000,
            protocol="both",
            auth_mode="shared",
            shared_user="teamuser",
            shared_pass="TeamPass123",
        )
        created = created_res["created"]
        self.assertEqual(created_res["total"], 10)
        self.assertEqual(created_res["warnings"], [])
        self.assertEqual(len(created), 10)

        http_proxies = [p for p in created if p.protocol == "http"]
        socks_proxies = [p for p in created if p.protocol == "socks5"]
        self.assertEqual(len(http_proxies), 5)
        self.assertEqual(len(socks_proxies), 5)

        ports = [p.port for p in created]
        self.assertNotIn(10002, ports)
        self.assertNotIn(10004, ports)
        self.assertEqual(
            ports,
            [10000, 10001, 10003, 10005, 10006, 10007, 10008, 10009, 10010, 10011],
        )
        self.assertEqual(len({p.ipv6 for p in created}), 10)
        self.assertIn(THREEPROXY_CFG, runner.files)
        self.assertNotIn("\r\n", runner.files[THREEPROXY_CFG])

        # 3. export_proxies uses public_ipv4 (198.51.100.42), NOT private bind_ipv4 (10.0.0.15)
        exported = mgr.export_proxies(fmt="ip:port:user:pass")
        export_lines = exported.splitlines()
        self.assertEqual(len(export_lines), 10)
        self.assertTrue(all(line.startswith("198.51.100.42:") for line in export_lines))
        self.assertEqual(export_lines[0], "198.51.100.42:10000:teamuser:TeamPass123")

        exported_http = mgr.export_proxies(fmt="url", protocol_filter="http").splitlines()
        self.assertEqual(len(exported_http), 5)
        self.assertTrue(all(line.startswith("http://teamuser:TeamPass123@198.51.100.42:") for line in exported_http))

        # 4. rotate_proxies on 3 selected ports produces 3 distinct new IPv6s on identical ports
        target_ports = [10000, 10003, 10007]
        before_by_port = {p.port: p for p in mgr.list_proxies()}
        rot_res = mgr.rotate_proxies(ports=target_ports)
        self.assertEqual(len(rot_res["rotated"]), 3)
        after_by_port = {p.port: p for p in mgr.list_proxies()}

        new_rotated_ips = set()
        for port in before_by_port:
            if port in target_ports:
                self.assertNotEqual(after_by_port[port].ipv6, before_by_port[port].ipv6)
                self.assertEqual(after_by_port[port].protocol, before_by_port[port].protocol)
                self.assertEqual(after_by_port[port].username, before_by_port[port].username)
                self.assertEqual(after_by_port[port].password, before_by_port[port].password)
                self.assertIsNotNone(after_by_port[port].rotated_at)
                new_rotated_ips.add(after_by_port[port].ipv6)
            else:
                self.assertEqual(after_by_port[port].ipv6, before_by_port[port].ipv6)
                self.assertIsNone(after_by_port[port].rotated_at)
        self.assertEqual(len(new_rotated_ips), 3)
        self.assertEqual(len({p.ipv6 for p in after_by_port.values()}), 10)

        # 5. update_credentials (random per proxy for 2 ports, then shared for all)
        upd_rand = mgr.update_credentials(ports=[10000, 10001], random_per_proxy=True)
        self.assertEqual(len(upd_rand["updated"]), 2)
        self.assertNotEqual(upd_rand["updated"][0].username, upd_rand["updated"][1].username)
        self.assertNotEqual(upd_rand["updated"][0].username, "teamuser")

        mgr.update_credentials(username="rotated_user", password="RotatedUserPass99")
        for entry in mgr.list_proxies():
            self.assertEqual(entry.username, "rotated_user")
            self.assertEqual(entry.password, "RotatedUserPass99")

        # 6. delete_proxies removes 2 ports and syncs firewall
        runner.commands.clear()
        del_res = mgr.delete_proxies(ports=[10010, 10011])
        self.assertEqual(len(del_res["deleted"]), 2)
        self.assertEqual(del_res["remaining"], 8)
        remaining_ports = [p.port for p in mgr.list_proxies()]
        self.assertNotIn(10010, remaining_ports)
        self.assertNotIn(10011, remaining_ports)
        self.assertIn(["ufw", "allow", "10000:10001/tcp", "comment", TAG_PROXY_PORT], [c for c, _ in runner.commands])

        # 7. enable_ui on 127.0.0.1 -> UI port NOT opened in UFW
        runner.commands.clear()
        ui_local = mgr.enable_ui(
            bind="127.0.0.1",
            port=8443,
            username="admin",
            password="AdminStrongPassword1",
            tls=True,
        )
        self.assertTrue(ui_local["ui_enabled"])
        self.assertIsNone(ui_local["firewall"]["ui_port_opened"])
        self.assertTrue(self.ui_auth.is_configured())
        self.assertTrue(self.ui_auth.verify_credentials("admin", "AdminStrongPassword1"))
        self.assertTrue(runner.path_exists(self.cert_path))
        self.assertTrue(runner.path_exists(self.key_path))
        self.assertIn(["systemctl", "enable", "--now", "ipv6proxy-ui.service"], [c for c, _ in runner.commands])
        self.assertIn(["systemctl", "restart", "ipv6proxy-ui.service"], [c for c, _ in runner.commands])
        self.assertFalse(
            any(TAG_UI_PORT in cmd for cmd, _ in runner.commands if cmd[:2] == ["ufw", "allow"])
        )

        # enable_ui on 0.0.0.0 -> UFW opens UI port
        runner.commands.clear()
        ui_public = mgr.enable_ui(
            bind="0.0.0.0",
            port=8443,
            username="admin",
            password="AdminStrongPassword2",
            tls=True,
        )
        self.assertEqual(ui_public["firewall"]["ui_port_opened"], 8443)
        self.assertIn(
            ["ufw", "allow", "8443/tcp", "comment", TAG_UI_PORT],
            [c for c, _ in runner.commands],
        )

        # disable_ui stops/disables unit and closes UI port in UFW
        runner.commands.clear()
        ui_off = mgr.disable_ui()
        self.assertFalse(ui_off["ui_enabled"])
        self.assertIsNone(ui_off["firewall"]["ui_port_opened"])
        self.assertIn(
            ["systemctl", "disable", "--now", "ipv6proxy-ui.service"],
            [c for c, _ in runner.commands],
        )

        # 8. get_status returns RAM, disk, services, subnet capacity, proxy counts
        status = mgr.get_status()
        self.assertEqual(status["ram"]["total_mb"], 4000.0)
        self.assertEqual(status["ram"]["available_mb"], 2000.0)
        self.assertIsNotNone(status["disk"]["total_mb"])
        self.assertTrue(status["services"]["3proxy"]["active"])
        self.assertEqual(status["services"]["3proxy"]["rss_mb"], 32.0)
        self.assertTrue(status["subnet"]["configured"])
        self.assertEqual(status["proxies"], {"total": 8, "http": 5, "socks5": 3})

        # 9. uninstall stops services, cleans ONLY tagged proxy/UI UFW rules, preserves SSH & unrelated rules
        runner.add_response(
            ["ufw", "status", "numbered"],
            CommandResult(
                0,
                (
                    "Status: active\n\n"
                    f"[ 1] 22/tcp                     ALLOW IN    Anywhere                   # {TAG_SSH_GUARD}\n"
                    "[ 2] 80/tcp                     ALLOW IN    Anywhere                   # web-app\n"
                    f"[ 3] 10000:10009/tcp            ALLOW IN    Anywhere                   # {TAG_PROXY_PORT}\n"
                    f"[ 4] 8443/tcp                   ALLOW IN    Anywhere                   # {TAG_UI_PORT}\n"
                ),
                "",
            ),
        )
        runner.commands.clear()
        uninst = mgr.uninstall(purge_config=True)
        self.assertEqual(uninst["removed_ufw_rules"], 2)
        cmds = [c for c, _ in runner.commands]
        self.assertIn(["systemctl", "disable", "--now", "ipv6proxy-ui.service"], cmds)
        self.assertIn(["systemctl", "stop", "3proxy"], cmds)
        self.assertIn(["systemctl", "disable", "3proxy"], cmds)
        self.assertIn(["systemctl", "disable", "--now", "ndppd"], cmds)
        self.assertIn(["systemctl", "disable", "--now", "ipv6proxy-net.service"], cmds)
        self.assertIn(["systemctl", "daemon-reload"], cmds)
        delete_cmds = [c for c in cmds if c[:3] == ["ufw", "--force", "delete"]]
        self.assertEqual(
            delete_cmds,
            [["ufw", "--force", "delete", "4"], ["ufw", "--force", "delete", "3"]],
        )
        self.assertFalse(runner.path_exists(THREEPROXY_CFG))
        self.assertFalse(runner.path_exists(SYSCTL_CONF_PATH))
        self.assertFalse(runner.path_exists("/etc/systemd/system/ipv6proxy-net.service"))
        self.assertFalse(runner.path_exists("/etc/systemd/system/ipv6proxy-ui.service"))
        self.assertFalse(runner.path_exists("/etc/systemd/system/3proxy.service.d/override.conf"))
        self.assertFalse(self.store.config_path.exists())
        self.assertFalse(self.store.state_path.exists())
        self.assertFalse(self.store.ui_auth_path.exists())
        self.assertFalse(runner.path_exists(self.cert_path))
        self.assertFalse(runner.path_exists(self.key_path))

    def test_odd_both_split_and_random_credentials(self) -> None:
        runner = _build_configured_runner()
        mgr = ProxyManager(runner, self.store, self.ui_auth)
        mgr.setup_network(
            subnet_cidr="2001:db8:2::/64",
            gateway_ipv6="fe80::1",
            interface="ens3",
            routing_mode="local-route",
            public_ipv4="203.0.113.5",
            bind_ipv4="0.0.0.0",
            primary_ipv6="2001:db8:2::10",
        )
        res = mgr.create_proxies(count=5, protocol="both", auth_mode="random")
        created = res["created"]
        self.assertEqual(len(created), 5)
        self.assertEqual(sum(1 for p in created if p.protocol == "http"), 3)
        self.assertEqual(sum(1 for p in created if p.protocol == "socks5"), 2)
        self.assertEqual(len({p.username for p in created}), 5)

    def test_rollback_state_on_3proxy_failure(self) -> None:
        runner = _build_configured_runner()
        mgr = ProxyManager(runner, self.store, self.ui_auth)
        mgr.setup_network(
            subnet_cidr="2001:db8:3::/64",
            gateway_ipv6="fe80::1",
            interface="ens3",
            routing_mode="local-route",
            public_ipv4="203.0.113.10",
            bind_ipv4="0.0.0.0",
            primary_ipv6="2001:db8:3::10",
        )
        initial = mgr.create_proxies(count=2, start_port=10000, shared_user="initu", shared_pass="initpass1")
        self.assertEqual(initial["total"], 2)
        prior_raw = self.store.state_path.read_text(encoding="utf-8")

        # Simulate 3proxy failing to reload/restart on subsequent create_proxies
        runner.add_response(
            ["systemctl", "reload", "3proxy"],
            CommandResult(1, "", "reload failed"),
        )
        runner.add_response(
            ["systemctl", "restart", "3proxy"],
            CommandResult(1, "", "restart failed"),
        )

        with self.assertRaises(ProxyApplyError):
            mgr.create_proxies(count=2, start_port=10002, shared_user="newu", shared_pass="newpass1")

        # state.json must be rolled back cleanly to the exact prior 2 proxies
        restored_state = self.store.load_state()
        self.assertEqual(len(restored_state.proxies), 2)
        self.assertEqual([p.port for p in restored_state.proxies], [10000, 10001])
        self.assertEqual(
            json.loads(self.store.state_path.read_text(encoding="utf-8")),
            json.loads(prior_raw),
        )

    def test_check_proxies_uses_loopback_for_wildcard_or_explicit_bind_ipv4(self) -> None:
        runner = _build_configured_runner()
        mgr = ProxyManager(runner, self.store, self.ui_auth)
        mgr.setup_network(
            subnet_cidr="2001:db8:4::/64",
            gateway_ipv6="fe80::1",
            interface="ens3",
            routing_mode="local-route",
            public_ipv4="198.51.100.99",
            bind_ipv4="0.0.0.0",
            primary_ipv6="2001:db8:4::10",
        )
        created = mgr.create_proxies(count=2, start_port=10000, shared_user="chkuser", shared_pass="chkpass1")["created"]

        def _fake_check(proxies, *, proxy_host, echo_endpoints, max_workers, timeout, tls_context):
            return [
                CheckResult(
                    port=p.port,
                    protocol=p.protocol,
                    expected_ipv6=p.ipv6,
                    observed_ipv6=p.ipv6,
                    ok=True,
                    latency_ms=12.5,
                    error=None,
                )
                for p in proxies
            ]

        with mock.patch("ipv6proxy.service.checker.check_proxies", side_effect=_fake_check) as mock_check:
            summary_wildcard = mgr.check_proxies()
            self.assertEqual(mock_check.call_args.kwargs["proxy_host"], "127.0.0.1")
            self.assertEqual(summary_wildcard["total"], 2)
            self.assertEqual(summary_wildcard["passed"], 2)
            self.assertEqual(summary_wildcard["failed"], 0)
            self.assertEqual(summary_wildcard["avg_latency_ms"], 12.5)

            # Now set explicit bind_ipv4="10.0.0.5"
            cfg = self.store.load_config()
            cfg.bind_ipv4 = "10.0.0.5"
            self.store.save_config(cfg)

            mgr.check_proxies(ports=[created[0].port])
            self.assertEqual(mock_check.call_args.kwargs["proxy_host"], "10.0.0.5")
            self.assertEqual(len(mock_check.call_args.args[0]), 1)

    def test_validation_errors(self) -> None:
        runner = _build_configured_runner()
        mgr = ProxyManager(runner, self.store, self.ui_auth)
        with self.assertRaises(ProxyServiceError):
            mgr.create_proxies(count=1)
        with self.assertRaises(ProxyServiceError):
            mgr.rotate_proxies()
        with self.assertRaises(ProxyServiceError):
            mgr.update_credentials(username="abc", password="xyz")

        mgr.setup_network(
            subnet_cidr="2001:db8:5::/64",
            gateway_ipv6="fe80::1",
            interface="ens3",
            routing_mode="local-route",
            public_ipv4="198.51.100.5",
            bind_ipv4="0.0.0.0",
            primary_ipv6="2001:db8:5::10",
        )
        with self.assertRaises(ProxyServiceError):
            mgr.create_proxies(count=1, protocol="ftp")
        with self.assertRaises(ProxyServiceError):
            mgr.create_proxies(count=1, auth_mode="invalid")
        with self.assertRaises(ProxyServiceError):
            mgr.create_proxies(count=2001)

    def test_systemd_unit_self_healing_from_opt_template(self) -> None:
        runner = _build_configured_runner()
        net_unit_body = "[Unit]\nDescription=ipv6proxy net\n"
        ui_unit_body = "[Unit]\nDescription=ipv6proxy ui\n"
        runner.write_text("/opt/ipv6proxy/systemd/ipv6proxy-net.service", net_unit_body)
        runner.write_text("/opt/ipv6proxy/systemd/ipv6proxy-ui.service", ui_unit_body)
        mgr = ProxyManager(
            runner,
            self.store,
            self.ui_auth,
            cert_path=self.cert_path,
            key_path=self.key_path,
        )

        mgr.setup_network(
            subnet_cidr="2001:db8:6::/64",
            gateway_ipv6="fe80::1",
            interface="ens3",
            routing_mode="local-route",
            public_ipv4="198.51.100.6",
            bind_ipv4="0.0.0.0",
            primary_ipv6="2001:db8:6::10",
        )
        self.assertEqual(runner.read_text("/etc/systemd/system/ipv6proxy-net.service"), net_unit_body)
        self.assertEqual(runner.file_modes["/etc/systemd/system/ipv6proxy-net.service"], 0o644)
        cmds_after_net = [c for c, _ in runner.commands]
        reload_idx = cmds_after_net.index(["systemctl", "daemon-reload"])
        enable_idx = cmds_after_net.index(["systemctl", "enable", "ipv6proxy-net.service"])
        self.assertLess(reload_idx, enable_idx)

        runner.commands.clear()
        mgr.enable_ui(
            bind="0.0.0.0",
            port=8443,
            username="admin",
            password="AdminStrongPassword9",
            tls=True,
        )
        self.assertEqual(runner.read_text("/etc/systemd/system/ipv6proxy-ui.service"), ui_unit_body)
        self.assertEqual(runner.file_modes["/etc/systemd/system/ipv6proxy-ui.service"], 0o644)
        cmds_after_ui = [c for c, _ in runner.commands]
        ui_reload_idx = cmds_after_ui.index(["systemctl", "daemon-reload"])
        ui_enable_idx = cmds_after_ui.index(["systemctl", "enable", "--now", "ipv6proxy-ui.service"])
        self.assertLess(ui_reload_idx, ui_enable_idx)


class TestCliSubcommandsAndMenu(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name)
        self.store = JsonStore(
            config_path=self.root / "config.json",
            state_path=self.root / "state.json",
            ui_auth_path=self.root / "ui_auth.json",
        )
        self.ui_auth = UiAuthManager(self.store)
        self.runner = _build_configured_runner()
        self.mgr = ProxyManager(
            self.runner,
            self.store,
            self.ui_auth,
            cert_path="/etc/ipv6proxy/ui.crt",
            key_path="/etc/ipv6proxy/ui.key",
        )

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_build_parser_parses_all_key_subcommands(self) -> None:
        parser = build_parser()

        ns_create = parser.parse_args(["create", "--count", "10", "--protocol", "both"])
        self.assertEqual(ns_create.command, "create")
        self.assertEqual(ns_create.count, 10)
        self.assertEqual(ns_create.protocol, "both")
        self.assertEqual(ns_create.start_port, 10000)

        ns_ui = parser.parse_args(
            ["ui", "enable", "--bind", "0.0.0.0", "--port", "9443", "--user", "ops", "--pass-env", "UI_PW", "--no-tls"]
        )
        self.assertEqual(ns_ui.command, "ui")
        self.assertEqual(ns_ui.ui_command, "enable")
        self.assertEqual(ns_ui.bind, "0.0.0.0")
        self.assertEqual(ns_ui.port, 9443)
        self.assertEqual(ns_ui.user, "ops")
        self.assertEqual(ns_ui.pass_env, "UI_PW")
        self.assertTrue(ns_ui.no_tls)

        ns_rot = parser.parse_args(["rotate", "--ports", "10000,10001", "--json"])
        self.assertEqual(ns_rot.command, "rotate")
        self.assertEqual(ns_rot.ports, "10000,10001")
        self.assertTrue(ns_rot.json)

        ns_chk = parser.parse_args(["check", "--workers", "10", "--timeout", "4.5", "--allow-partial"])
        self.assertEqual(ns_chk.command, "check")
        self.assertEqual(ns_chk.workers, 10)
        self.assertEqual(ns_chk.timeout, 4.5)
        self.assertTrue(ns_chk.allow_partial)

        ns_exp = parser.parse_args(["export", "--output", "out.txt", "--protocol", "socks5"])
        self.assertEqual(ns_exp.command, "export")
        self.assertEqual(ns_exp.output, "out.txt")
        self.assertEqual(ns_exp.protocol, "socks5")

        ns_upd = parser.parse_args(
            [
                "update",
                "--base-url",
                "https://example.com/dist",
                "--token-env",
                "REL_TOK",
                "--expected-manifest-sha256",
                "a" * 64,
            ]
        )
        self.assertEqual(ns_upd.command, "update")
        self.assertEqual(ns_upd.base_url, "https://example.com/dist")
        self.assertEqual(ns_upd.token_env, "REL_TOK")

        ns_uninst = parser.parse_args(["uninstall", "--yes", "--keep-config"])
        self.assertEqual(ns_uninst.command, "uninstall")
        self.assertTrue(ns_uninst.yes)
        self.assertTrue(ns_uninst.keep_config)

    def test_end_to_end_subcommands_dispatch(self) -> None:
        # net-setup
        out, err = io.StringIO(), io.StringIO()
        rc = main(
            [
                "net-setup",
                "--subnet",
                "2001:db8:10::/64",
                "--gateway",
                "fe80::1",
                "--iface",
                "ens3",
                "--mode",
                "local-route",
                "--public-ipv4",
                "198.51.100.77",
                "--bind-ipv4",
                "0.0.0.0",
                "--primary-ipv6",
                "2001:db8:10::10",
            ],
            manager=self.mgr,
            stdout=out,
            stderr=err,
        )
        self.assertEqual(rc, 0, err.getvalue())
        self.assertIn("Network configured", out.getvalue())

        # net-apply & net-clear
        self.assertEqual(main(["net-apply"], manager=self.mgr, stdout=io.StringIO(), stderr=io.StringIO()), 0)
        self.assertEqual(main(["net-clear"], manager=self.mgr, stdout=io.StringIO(), stderr=io.StringIO()), 0)
        self.assertEqual(main(["net-apply"], manager=self.mgr, stdout=io.StringIO(), stderr=io.StringIO()), 0)

        # status --json
        out, err = io.StringIO(), io.StringIO()
        rc = main(["status", "--json"], manager=self.mgr, stdout=out, stderr=err)
        self.assertEqual(rc, 0, err.getvalue())
        status_payload = json.loads(out.getvalue())
        self.assertTrue(status_payload["subnet"]["configured"])
        self.assertEqual(status_payload["proxies"]["total"], 0)

        # create --count 4 --protocol both --json
        out, err = io.StringIO(), io.StringIO()
        rc = main(
            [
                "create",
                "--count",
                "4",
                "--start-port",
                "10000",
                "--protocol",
                "both",
                "--user",
                "cliuser",
                "--pass",
                "CliPass123",
                "--json",
            ],
            manager=self.mgr,
            stdout=out,
            stderr=err,
        )
        self.assertEqual(rc, 0, err.getvalue())
        created_payload = json.loads(out.getvalue())
        self.assertEqual(created_payload["total"], 4)
        self.assertEqual(len(created_payload["created"]), 4)

        # list --json
        out, err = io.StringIO(), io.StringIO()
        rc = main(["list", "--json"], manager=self.mgr, stdout=out, stderr=err)
        self.assertEqual(rc, 0, err.getvalue())
        listed = json.loads(out.getvalue())
        self.assertEqual([item["port"] for item in listed], [10000, 10001, 10002, 10003])

        # export stdout and --output file
        out, err = io.StringIO(), io.StringIO()
        rc = main(["export"], manager=self.mgr, stdout=out, stderr=err)
        self.assertEqual(rc, 0, err.getvalue())
        lines = out.getvalue().strip().splitlines()
        self.assertEqual(len(lines), 4)
        self.assertEqual(lines[0], "198.51.100.77:10000:cliuser:CliPass123")

        export_file = self.root / "proxies.txt"
        out, err = io.StringIO(), io.StringIO()
        rc = main(
            ["export", "--output", str(export_file), "--protocol", "http"],
            manager=self.mgr,
            stdout=out,
            stderr=err,
        )
        self.assertEqual(rc, 0, err.getvalue())
        self.assertEqual(len(export_file.read_text(encoding="utf-8").splitlines()), 2)

        # rotate --all --json
        before_ips = {p.port: p.ipv6 for p in self.mgr.list_proxies()}
        out, err = io.StringIO(), io.StringIO()
        rc = main(["rotate", "--all", "--json"], manager=self.mgr, stdout=out, stderr=err)
        self.assertEqual(rc, 0, err.getvalue())
        rot_payload = json.loads(out.getvalue())
        self.assertEqual(len(rot_payload["rotated"]), 4)
        for item in rot_payload["rotated"]:
            self.assertNotEqual(item["ipv6"], before_ips[item["port"]])

        # passwd --random --json
        out, err = io.StringIO(), io.StringIO()
        rc = main(["passwd", "--random", "--json"], manager=self.mgr, stdout=out, stderr=err)
        self.assertEqual(rc, 0, err.getvalue())
        pwd_payload = json.loads(out.getvalue())
        self.assertEqual(len(pwd_payload["updated"]), 4)
        self.assertEqual(len({item["username"] for item in pwd_payload["updated"]}), 4)

        # check --json (passing -> 0, failing -> 1, --allow-partial -> 0)
        def _passing_check(proxies, *, proxy_host, echo_endpoints, max_workers, timeout, tls_context):
            return [
                CheckResult(
                    port=p.port,
                    protocol=p.protocol,
                    expected_ipv6=p.ipv6,
                    observed_ipv6=p.ipv6,
                    ok=True,
                    latency_ms=10.0,
                    error=None,
                )
                for p in proxies
            ]

        def _failing_check(proxies, *, proxy_host, echo_endpoints, max_workers, timeout, tls_context):
            return [
                CheckResult(
                    port=p.port,
                    protocol=p.protocol,
                    expected_ipv6=p.ipv6,
                    observed_ipv6=None,
                    ok=(idx == 0),
                    latency_ms=10.0 if idx == 0 else None,
                    error=None if idx == 0 else "timeout",
                )
                for idx, p in enumerate(proxies)
            ]

        with mock.patch("ipv6proxy.service.checker.check_proxies", side_effect=_passing_check):
            out, err = io.StringIO(), io.StringIO()
            rc = main(["check", "--json"], manager=self.mgr, stdout=out, stderr=err)
            self.assertEqual(rc, 0, err.getvalue())
            self.assertEqual(json.loads(out.getvalue())["failed"], 0)

        with mock.patch("ipv6proxy.service.checker.check_proxies", side_effect=_failing_check):
            out, err = io.StringIO(), io.StringIO()
            rc = main(["check", "--json"], manager=self.mgr, stdout=out, stderr=err)
            self.assertNotEqual(rc, 0)
            self.assertEqual(json.loads(out.getvalue())["failed"], 3)

            out, err = io.StringIO(), io.StringIO()
            rc = main(["check", "--json", "--allow-partial"], manager=self.mgr, stdout=out, stderr=err)
            self.assertEqual(rc, 0)

        # ui enable --pass-env, ui status --json, ui disable
        with mock.patch.dict(os.environ, {"TEST_UI_PASS": "StrongAdminPass99"}):
            out, err = io.StringIO(), io.StringIO()
            rc = main(
                ["ui", "enable", "--bind", "127.0.0.1", "--port", "8443", "--user", "admin", "--pass-env", "TEST_UI_PASS"],
                manager=self.mgr,
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 0, err.getvalue())
            self.assertIn("Đã bật Web UI thành công! (tài khoản: admin)", out.getvalue())
            self.assertIn("https://127.0.0.1:8443", out.getvalue())

        out, err = io.StringIO(), io.StringIO()
        rc = main(["ui", "status", "--json"], manager=self.mgr, stdout=out, stderr=err)
        self.assertEqual(rc, 0, err.getvalue())
        ui_stat = json.loads(out.getvalue())
        self.assertTrue(ui_stat["ui_enabled"])
        self.assertTrue(ui_stat["auth_configured"])

        out, err = io.StringIO(), io.StringIO()
        rc = main(["ui", "disable"], manager=self.mgr, stdout=out, stderr=err)
        self.assertEqual(rc, 0, err.getvalue())
        self.assertFalse(self.store.load_config().ui_enabled)

        # delete --all
        out, err = io.StringIO(), io.StringIO()
        rc = main(["delete", "--all", "--json"], manager=self.mgr, stdout=out, stderr=err)
        self.assertEqual(rc, 0, err.getvalue())
        self.assertEqual(json.loads(out.getvalue())["remaining"], 0)

        # uninstall --yes
        out, err = io.StringIO(), io.StringIO()
        rc = main(["uninstall", "--yes", "--json"], manager=self.mgr, stdout=out, stderr=err)
        self.assertEqual(rc, 0, err.getvalue())
        self.assertTrue(json.loads(out.getvalue())["purged_config"])

    def test_ui_enable_prompts_password_and_never_leaves_unconfigured(self) -> None:
        with mock.patch("ipv6proxy.cli.getpass.getpass", return_value="short"):
            out, err = io.StringIO(), io.StringIO()
            rc = main(["ui", "enable"], manager=self.mgr, stdout=out, stderr=err)
            self.assertNotEqual(rc, 0)
            self.assertFalse(self.ui_auth.is_configured())
            self.assertNotIn("short", err.getvalue())

        with mock.patch("ipv6proxy.cli.getpass.getpass", return_value="ValidLongPassword123"):
            out, err = io.StringIO(), io.StringIO()
            rc = main(["ui", "enable", "--no-tls"], manager=self.mgr, stdout=out, stderr=err)
            self.assertEqual(rc, 0, err.getvalue())
            self.assertTrue(self.ui_auth.is_configured())

    def test_ui_serve_lazy_imports_and_calls_run_ui_server(self) -> None:
        with mock.patch("ipv6proxy.ui_server.run_ui_server") as mock_serve:
            out, err = io.StringIO(), io.StringIO()
            rc = main(
                ["ui", "serve", "--host", "127.0.0.1", "--port", "9443", "--no-tls"],
                manager=self.mgr,
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 0, err.getvalue())
            mock_serve.assert_called_once_with(
                self.mgr,
                host="127.0.0.1",
                port=9443,
                tls=False,
            )

    def test_update_downloads_verifies_and_invokes_install_sh(self) -> None:
        install_bytes = b"#!/usr/bin/env bash\necho updated\n"
        install_sha = hashlib.sha256(install_bytes).hexdigest()
        manifest_text = f"{install_sha}  install.sh\n"
        manifest_sha = hashlib.sha256(manifest_text.encode("utf-8")).hexdigest()

        def _curl_cb(cmd: list[str], input_text: str | None) -> CommandResult:
            dest = cmd[cmd.index("-o") + 1]
            url = cmd[-1]
            if url.endswith("/manifest.sha256"):
                self.runner.write_text(dest, manifest_text)
            elif url.endswith("/install.sh"):
                self.runner.write_text(dest, install_bytes.decode("utf-8"))
            return CommandResult(0, "", "")

        self.runner.add_response(["curl"], _curl_cb)
        self.runner.add_response(["sha256sum", "-c", "-"], CommandResult(0, "OK\n", ""))
        self.runner.add_response(["bash"], CommandResult(0, "updated\n", ""))

        with mock.patch.dict(os.environ, {"REL_TOKEN": "tok-secret-99"}):
            out, err = io.StringIO(), io.StringIO()
            rc = main(
                [
                    "update",
                    "--base-url",
                    "https://releases.example.com/dist",
                    "--token-env",
                    "REL_TOKEN",
                    "--expected-manifest-sha256",
                    manifest_sha,
                ],
                manager=self.mgr,
                stdout=out,
                stderr=err,
            )
        self.assertEqual(rc, 0, err.getvalue())
        self.assertIn("updated", out.getvalue())

        curl_cmds = [(c, inp) for c, inp in self.runner.commands if c[0] == "curl"]
        self.assertEqual(len(curl_cmds), 2)
        for cmd, inp in curl_cmds:
            self.assertIn("-K", cmd)
            self.assertIn('Authorization: Bearer tok-secret-99', inp or "")

        sha_cmds = [(c, inp) for c, inp in self.runner.commands if c[0] == "sha256sum"]
        self.assertEqual(len(sha_cmds), 2)
        self.assertIn(manifest_sha, sha_cmds[0][1] or "")
        self.assertIn(install_sha, sha_cmds[1][1] or "")

        bash_cmds = [c for c, _ in self.runner.commands if c[0] == "bash"]
        self.assertEqual(len(bash_cmds), 1)
        self.assertEqual(bash_cmds[0][2:], ["--update", "--base-url", "https://releases.example.com/dist", "--expected-manifest-sha256", manifest_sha])

        # Reject plain http:// without --allow-insecure-http
        out, err = io.StringIO(), io.StringIO()
        rc = main(
            ["update", "--base-url", "http://releases.example.com/dist"],
            manager=self.mgr,
            stdout=out,
            stderr=err,
        )
        self.assertNotEqual(rc, 0)
        self.assertIn("http://", err.getvalue())

    def test_invalid_args_and_password_redaction(self) -> None:
        self.mgr.setup_network(
            subnet_cidr="2001:db8:11::/64",
            gateway_ipv6="fe80::1",
            interface="ens3",
            routing_mode="local-route",
            public_ipv4="198.51.100.88",
            bind_ipv4="0.0.0.0",
            primary_ipv6="2001:db8:11::10",
        )

        # create --count 0
        out, err = io.StringIO(), io.StringIO()
        rc = main(["create", "--count", "0"], manager=self.mgr, stdout=out, stderr=err)
        self.assertNotEqual(rc, 0)

        # invalid protocol ftp
        out, err = io.StringIO(), io.StringIO()
        rc = main(["create", "--count", "1", "--protocol", "ftp"], manager=self.mgr, stdout=out, stderr=err)
        self.assertNotEqual(rc, 0)

        # missing --all/--ports on rotate
        out, err = io.StringIO(), io.StringIO()
        rc = main(["rotate"], manager=self.mgr, stdout=out, stderr=err)
        self.assertNotEqual(rc, 0)

        # password redaction if service raises an error containing the secret
        with mock.patch.object(self.mgr, "create_proxies", side_effect=ProxyServiceError("failed with SuperSecretPass")):
            out, err = io.StringIO(), io.StringIO()
            rc = main(
                ["create", "--count", "1", "--user", "u1", "--pass", "SuperSecretPass"],
                manager=self.mgr,
                stdout=out,
                stderr=err,
            )
            self.assertNotEqual(rc, 0)
            self.assertNotIn("SuperSecretPass", err.getvalue())
            self.assertIn("***", err.getvalue())

    def test_interactive_menu_dispatch(self) -> None:
        self.mgr.setup_network(
            subnet_cidr="2001:db8:12::/64",
            gateway_ipv6="fe80::1",
            interface="ens3",
            routing_mode="local-route",
            public_ipv4="198.51.100.90",
            bind_ipv4="0.0.0.0",
            primary_ipv6="2001:db8:12::10",
        )
        self.mgr.create_proxies(count=2, start_port=10000, shared_user="menuuser", shared_pass="MenuPass123")

        stdin = io.StringIO("1\n5\n0\n")
        stdout = io.StringIO()
        stderr = io.StringIO()
        rc = main([], manager=self.mgr, stdin=stdin, stdout=stdout, stderr=stderr)
        self.assertEqual(rc, 0, stderr.getvalue())
        output = stdout.getvalue()
        self.assertIn(" 2. Quản lý Web UI (khuyên dùng: bật Web UI để khai báo IPv6 & tạo Proxy dễ dàng)", output)
        self.assertIn(" 3. Cấu hình IPv6 chính / Netmask / Gateway (dòng lệnh)", output)
        self.assertIn(" 4. Tạo hàng loạt IPv6 Proxy", output)
        self.assertIn(" 5. Xem & Xuất danh sách Proxy", output)
        self.assertIn(" 9. Xóa Proxy", output)
        self.assertIn("11. Gỡ cài đặt hoàn toàn", output)
        self.assertIn("=== ipv6proxy Status ===", output)
        self.assertIn("198.51.100.90:10000:menuuser:MenuPass123", output)
        self.assertIn("Đã thoát.", output)

    def test_bilingual_lang_cli_and_interactive_menu_switch(self) -> None:
        self.mgr.setup_network(
            subnet_cidr="2001:db8:13::/64",
            gateway_ipv6="fe80::1",
            interface="ens3",
            routing_mode="local-route",
            public_ipv4="198.51.100.91",
            bind_ipv4="0.0.0.0",
            primary_ipv6="2001:db8:13::10",
        )

        # Default (unset IPV6PROXY_LANG) -> Vietnamese
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("IPV6PROXY_LANG", None)
            out, err = io.StringIO(), io.StringIO()
            rc = main(["status"], manager=self.mgr, stdout=out, stderr=err)
            self.assertEqual(rc, 0, err.getvalue())
            self.assertIn("Giao diện:", out.getvalue())

        # Invalid IPV6PROXY_LANG falls back to Vietnamese
        with mock.patch.dict(os.environ, {"IPV6PROXY_LANG": "fr"}):
            out, err = io.StringIO(), io.StringIO()
            rc = main(["list"], manager=self.mgr, stdout=out, stderr=err)
            self.assertEqual(rc, 0, err.getvalue())
            self.assertIn("Chưa có proxy", out.getvalue())

        # IPV6PROXY_LANG=en -> English
        with mock.patch.dict(os.environ, {"IPV6PROXY_LANG": "en"}):
            out, err = io.StringIO(), io.StringIO()
            rc = main(["status"], manager=self.mgr, stdout=out, stderr=err)
            self.assertEqual(rc, 0, err.getvalue())
            self.assertIn("Interface:", out.getvalue())
            self.assertIn("Services:", out.getvalue())

        # --lang en overrides env (both before and after subcommand)
        with mock.patch.dict(os.environ, {"IPV6PROXY_LANG": "vi"}):
            out, err = io.StringIO(), io.StringIO()
            rc = main(["--lang", "en", "list"], manager=self.mgr, stdout=out, stderr=err)
            self.assertEqual(rc, 0, err.getvalue())
            self.assertIn("No proxies configured.", out.getvalue())

            out, err = io.StringIO(), io.StringIO()
            rc = main(["status", "--lang", "en"], manager=self.mgr, stdout=out, stderr=err)
            self.assertEqual(rc, 0, err.getvalue())
            self.assertIn("Routing mode:", out.getvalue())

        # Interactive menu live language switch (VI -> EN -> VI) via option 12
        stdin = io.StringIO("12\n12\n0\n")
        stdout = io.StringIO()
        stderr = io.StringIO()
        rc = main(["menu"], manager=self.mgr, stdin=stdin, stdout=stdout, stderr=stderr)
        self.assertEqual(rc, 0, stderr.getvalue())
        menu_out = stdout.getvalue()
        self.assertIn("12. Chuyển ngôn ngữ -> English (EN)", menu_out)
        self.assertIn("Language switched to English (EN).", menu_out)
        self.assertIn(" 2. Manage Web UI (recommended: configure IPv6 & create proxies via browser)", menu_out)
        self.assertIn(" 3. Configure Primary IPv6 / Netmask / Gateway (CLI)", menu_out)
        self.assertIn("11. Uninstall Completely", menu_out)
        self.assertIn("12. Switch language -> Tiếng Việt (VI)", menu_out)
        self.assertIn("Đã chuyển ngôn ngữ sang Tiếng Việt (VI).", menu_out)
        self.assertIn("Đã thoát.", menu_out)

    def test_create_and_passwd_auth_mode_none_and_export_ipv6_formats(self) -> None:
        parser = build_parser()
        ns_create = parser.parse_args(["create", "--count", "2", "--auth-mode", "none"])
        self.assertEqual(ns_create.auth_mode, "none")

        ns_passwd_mode = parser.parse_args(["passwd", "--auth-mode", "none"])
        self.assertEqual(ns_passwd_mode.auth_mode, "none")

        ns_passwd_flag = parser.parse_args(["passwd", "--no-auth", "--ports", "10000"])
        self.assertTrue(ns_passwd_flag.no_auth)

        ns_exp_v6 = parser.parse_args(["export", "--format", "ipv6"])
        self.assertEqual(ns_exp_v6.fmt, "ipv6")

        ns_exp_v6_full = parser.parse_args(["export", "--format", "ipv6:port:user:pass"])
        self.assertEqual(ns_exp_v6_full.fmt, "ipv6:port:user:pass")

        self.mgr.setup_network(
            subnet_cidr="2001:db8:14::/64",
            gateway_ipv6="fe80::1",
            interface="ens3",
            routing_mode="local-route",
            public_ipv4="198.51.100.92",
            bind_ipv4="0.0.0.0",
            primary_ipv6="2001:db8:14::10",
        )

        # Reject --user with --auth-mode none or --no-auth
        out, err = io.StringIO(), io.StringIO()
        rc = main(["create", "--count", "1", "--auth-mode", "none", "--user", "baduser"], manager=self.mgr, stdout=out, stderr=err)
        self.assertNotEqual(rc, 0)

        out, err = io.StringIO(), io.StringIO()
        rc = main(["passwd", "--no-auth", "--user", "baduser"], manager=self.mgr, stdout=out, stderr=err)
        self.assertNotEqual(rc, 0)

        # Create proxies with --auth-mode none
        out, err = io.StringIO(), io.StringIO()
        rc = main(
            ["create", "--count", "2", "--start-port", "10000", "--auth-mode", "none", "--json"],
            manager=self.mgr,
            stdout=out,
            stderr=err,
        )
        self.assertEqual(rc, 0, err.getvalue())
        created = json.loads(out.getvalue())["created"]
        self.assertEqual(len(created), 2)
        self.assertEqual(created[0]["username"], "")
        self.assertEqual(created[0]["password"], "")

        # export --format ipv6
        out, err = io.StringIO(), io.StringIO()
        rc = main(["export", "--format", "ipv6"], manager=self.mgr, stdout=out, stderr=err)
        self.assertEqual(rc, 0, err.getvalue())
        v6_lines = out.getvalue().strip().splitlines()
        self.assertEqual(v6_lines, [created[0]["ipv6"], created[1]["ipv6"]])

        # Switch to shared credentials via passwd --auth-mode shared, then export ipv6:port:user:pass
        out, err = io.StringIO(), io.StringIO()
        rc = main(
            ["passwd", "--auth-mode", "shared", "--user", "shared1", "--pass", "SharedPass99", "--json"],
            manager=self.mgr,
            stdout=out,
            stderr=err,
        )
        self.assertEqual(rc, 0, err.getvalue())

        out, err = io.StringIO(), io.StringIO()
        rc = main(["export", "--format", "ipv6:port:user:pass"], manager=self.mgr, stdout=out, stderr=err)
        self.assertEqual(rc, 0, err.getvalue())
        v6_full_lines = out.getvalue().strip().splitlines()
        self.assertEqual(v6_full_lines[0], f"[{created[0]['ipv6']}]:10000:shared1:SharedPass99")

        # Switch port 10000 back to no-auth via passwd --auth-mode none
        out, err = io.StringIO(), io.StringIO()
        rc = main(
            ["passwd", "--auth-mode", "none", "--ports", "10000", "--json"],
            manager=self.mgr,
            stdout=out,
            stderr=err,
        )
        self.assertEqual(rc, 0, err.getvalue())
        updated = json.loads(out.getvalue())["updated"]
        self.assertEqual(len(updated), 1)
        self.assertEqual(updated[0]["username"], "")
        self.assertEqual(updated[0]["password"], "")

    def test_resolve_ipv6_and_subnet_helper(self) -> None:
        self.assertEqual(_resolve_ipv6_and_subnet("  ", "", None), (None, None))
        self.assertEqual(
            _resolve_ipv6_and_subnet("2604:6280:105:6c:218::1", "80", None),
            ("2604:6280:105:6c:218::1", "2604:6280:105:6c:218::/80"),
        )
        self.assertEqual(
            _resolve_ipv6_and_subnet("2604:6280:105:6c:218::1", "/80", None),
            ("2604:6280:105:6c:218::1", "2604:6280:105:6c:218::/80"),
        )
        self.assertEqual(
            _resolve_ipv6_and_subnet("2604:6280:105:6c:218::1/80", None, None),
            ("2604:6280:105:6c:218::1", "2604:6280:105:6c:218::/80"),
        )
        self.assertEqual(
            _resolve_ipv6_and_subnet("2604:6280:105:6c:218::/80", None, None),
            (None, "2604:6280:105:6c:218::/80"),
        )
        self.assertEqual(
            _resolve_ipv6_and_subnet("2604:6280:105:6c:218::1", "80", "2604:6280:105:6c:218::/64"),
            ("2604:6280:105:6c:218::1", "2604:6280:105:6c:218::/64"),
        )
        self.assertEqual(
            _resolve_ipv6_and_subnet(None, "80", "2604:6280:105:6c:218::"),
            (None, "2604:6280:105:6c:218::/80"),
        )
        for bad_mask in ("0", "127", "128", "abc", "/"):
            with self.assertRaises(ProxyServiceError):
                _resolve_ipv6_and_subnet("2604:6280:105:6c:218::1", bad_mask, None)

    def test_net_setup_with_primary_ipv6_and_netmask(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        rc = main(
            [
                "net-setup",
                "--primary-ipv6",
                "2604:6280:105:6c:218::1",
                "--netmask",
                "80",
                "--gateway",
                "2604:6280:105:6c::1",
                "--json",
            ],
            manager=self.mgr,
            stdout=out,
            stderr=err,
        )
        self.assertEqual(rc, 0, err.getvalue())
        cfg = json.loads(out.getvalue())
        self.assertEqual(cfg["subnet_cidr"], "2604:6280:105:6c:218::/80")
        self.assertEqual(cfg["primary_ipv6"], "2604:6280:105:6c:218::1")
        self.assertEqual(cfg["gateway_ipv6"], "2604:6280:105:6c::1")

    def test_interactive_menu_net_setup_three_fields_and_cidr_shortcut(self) -> None:
        # Flow 1: enter primary IPv6, netmask 80, gateway, N for advanced
        stdin = io.StringIO("3\n2604:6280:105:6c:218::1\n80\n2604:6280:105:6c::1\nN\n0\n")
        stdout, stderr = io.StringIO(), io.StringIO()
        rc = main(["menu", "--lang", "en"], manager=self.mgr, stdin=stdin, stdout=stdout, stderr=stderr)
        self.assertEqual(rc, 0, stderr.getvalue())
        out_text = stdout.getvalue()
        self.assertIn("Enter the 3 IPv6 fields below (required — obtain from your IP / VPS provider):", out_text)
        self.assertIn("IPv6 Netmask / Prefix (e.g. 80 or 64 — from your IP provider)", out_text)
        self.assertNotIn("Enter = auto", out_text)
        self.assertIn("Computed Subnet CIDR: 2604:6280:105:6c:218::/80", out_text)
        cfg = self.store.load_config()
        self.assertEqual(cfg.subnet_cidr, "2604:6280:105:6c:218::/80")
        self.assertEqual(cfg.primary_ipv6, "2604:6280:105:6c:218::1")
        self.assertEqual(cfg.gateway_ipv6, "2604:6280:105:6c::1")

        # Flow 2: enter primary IPv6 with /80 CIDR directly -> skips netmask prompt
        stdin = io.StringIO("3\n2604:6280:105:6c:218::1/80\n2604:6280:105:6c::1\nN\n0\n")
        stdout, stderr = io.StringIO(), io.StringIO()
        rc = main(["menu", "--lang", "en"], manager=self.mgr, stdin=stdin, stdout=stdout, stderr=stderr)
        self.assertEqual(rc, 0, stderr.getvalue())
        out_text = stdout.getvalue()
        self.assertNotIn("IPv6 Netmask / Prefix", out_text)
        self.assertIn("Computed Subnet CIDR: 2604:6280:105:6c:218::/80", out_text)
        cfg = self.store.load_config()
        self.assertEqual(cfg.subnet_cidr, "2604:6280:105:6c:218::/80")
        self.assertEqual(cfg.primary_ipv6, "2604:6280:105:6c:218::1")
        self.assertEqual(cfg.gateway_ipv6, "2604:6280:105:6c::1")

    def test_interactive_menu_net_setup_requires_primary_netmask_and_gateway(self) -> None:
        with mock.patch.object(self.mgr, "setup_network") as mock_setup:
            # 1. Blank Primary IPv6 (EN)
            stdin = io.StringIO("3\n\n0\n")
            stdout, stderr = io.StringIO(), io.StringIO()
            rc = main(["menu", "--lang", "en"], manager=self.mgr, stdin=stdin, stdout=stdout, stderr=stderr)
            self.assertEqual(rc, 0)
            self.assertIn("[ERROR] Primary IPv6 is required (obtain from your IP provider).", stderr.getvalue())
            mock_setup.assert_not_called()

            # 2. Blank Netmask / Prefix (EN)
            stdin = io.StringIO("3\n2604:6280:105:6c:218::1\n\n0\n")
            stdout, stderr = io.StringIO(), io.StringIO()
            rc = main(["menu", "--lang", "en"], manager=self.mgr, stdin=stdin, stdout=stdout, stderr=stderr)
            self.assertEqual(rc, 0)
            self.assertIn("[ERROR] IPv6 Netmask / Prefix is required (e.g. 80 or 64 — from your IP provider).", stderr.getvalue())
            mock_setup.assert_not_called()

            # 3. Blank Gateway (EN)
            stdin = io.StringIO("3\n2604:6280:105:6c:218::1\n80\n\n0\n")
            stdout, stderr = io.StringIO(), io.StringIO()
            rc = main(["menu", "--lang", "en"], manager=self.mgr, stdin=stdin, stdout=stdout, stderr=stderr)
            self.assertEqual(rc, 0)
            self.assertIn("[ERROR] IPv6 Gateway is required (obtain from your IP provider).", stderr.getvalue())
            mock_setup.assert_not_called()

            # 4. Vietnamese prompts & required errors
            stdin = io.StringIO("3\n\n0\n")
            stdout, stderr = io.StringIO(), io.StringIO()
            rc = main(["menu", "--lang", "vi"], manager=self.mgr, stdin=stdin, stdout=stdout, stderr=stderr)
            self.assertEqual(rc, 0)
            self.assertIn("Nhập 3 thông tin IPv6 bên dưới (bắt buộc — lấy thông tin từ nhà cung cấp IP / VPS):", stdout.getvalue())
            self.assertIn("lấy thông tin từ nhà cung cấp IP", stdout.getvalue())
            self.assertNotIn("Enter = tự động", stdout.getvalue())
            self.assertIn("[ERROR] Vui lòng nhập IPv6 chính (lấy thông tin từ nhà cung cấp IP).", stderr.getvalue())
            mock_setup.assert_not_called()

    def test_ansi_error_and_warning_formatting_respects_tty_and_no_color(self) -> None:
        class _FakeTtyStream(io.StringIO):
            def isatty(self) -> bool:
                return True

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NO_COLOR", None)
            os.environ.pop("TERM", None)

            tty_err = _FakeTtyStream()
            _write_error(tty_err, "[ERROR] failed")
            self.assertEqual(tty_err.getvalue(), "\033[1;31m[ERROR] failed\033[0m\n")

            tty_warn = _FakeTtyStream()
            _write_warn(tty_warn, "[WARN] open proxy")
            self.assertEqual(tty_warn.getvalue(), "\033[1;33m[WARN] open proxy\033[0m\n")

            plain_err = io.StringIO()
            _write_error(plain_err, "[ERROR] failed")
            self.assertEqual(plain_err.getvalue(), "[ERROR] failed\n")

            plain_warn = io.StringIO()
            _write_warn(plain_warn, "[WARN] open proxy")
            self.assertEqual(plain_warn.getvalue(), "[WARN] open proxy\n")

            # Interactive menu error on TTY stderr uses bold red
            stdin = io.StringIO("3\n\n0\n")
            tty_menu_out, tty_menu_err = io.StringIO(), _FakeTtyStream()
            rc = main(["menu", "--lang", "en"], manager=self.mgr, stdin=stdin, stdout=tty_menu_out, stderr=tty_menu_err)
            self.assertEqual(rc, 0)
            self.assertIn("\033[1;31m[ERROR] Primary IPv6 is required", tty_menu_err.getvalue())

        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}):
            tty_no_color_err = _FakeTtyStream()
            _write_error(tty_no_color_err, "[ERROR] failed")
            self.assertEqual(tty_no_color_err.getvalue(), "[ERROR] failed\n")

            tty_no_color_warn = _FakeTtyStream()
            _write_warn(tty_no_color_warn, "[WARN] open proxy")
            self.assertEqual(tty_no_color_warn.getvalue(), "[WARN] open proxy\n")

        with mock.patch.dict(os.environ, {"TERM": "dumb"}):
            tty_dumb_err = _FakeTtyStream()
            _write_error(tty_dumb_err, "[ERROR] failed")
            self.assertEqual(tty_dumb_err.getvalue(), "[ERROR] failed\n")

    def test_interactive_menu_ui_enable_defaults_to_vps_ipv4_and_confirms_password(self) -> None:
        # Configure network with bind_ipv4="0.0.0.0" and public_ipv4="198.51.100.42"
        # -> _default_ui_bind_from_manager falls back to public_ipv4 ("198.51.100.42")
        self.mgr.setup_network(
            subnet_cidr="2001:db8:15::/64",
            gateway_ipv6="fe80::1",
            interface="ens3",
            routing_mode="local-route",
            public_ipv4="198.51.100.42",
            bind_ipv4="0.0.0.0",
            primary_ipv6="2001:db8:15::10",
        )

        # First: mismatched confirmation password -> rejected cleanly without enabling UI
        stdin_bad = io.StringIO("2\n1\n\n8443\nadmin\nStrongUiPass123\nWrongConfirm123\n0\n")
        out_bad, err_bad = io.StringIO(), io.StringIO()
        rc_bad = main(["menu", "--lang", "en"], manager=self.mgr, stdin=stdin_bad, stdout=out_bad, stderr=err_bad)
        self.assertEqual(rc_bad, 0)
        self.assertIn("Confirmation password does not match", err_bad.getvalue())
        self.assertFalse(self.store.load_config().ui_enabled)
        self.assertFalse(self.ui_auth.is_configured())

        # Second: matching confirmation password, accept default bind/port/user/TLS
        self.runner.commands.clear()
        stdin_ok = io.StringIO("2\n1\n\n\n\nStrongUiPass123\nStrongUiPass123\n\n0\n")
        out_ok, err_ok = io.StringIO(), io.StringIO()
        rc_ok = main(["menu", "--lang", "en"], manager=self.mgr, stdin=stdin_ok, stdout=out_ok, stderr=err_ok)
        self.assertEqual(rc_ok, 0, err_ok.getvalue())
        out_text = out_ok.getvalue()
        self.assertIn("1. Enable Web UI", out_text)
        self.assertIn(
            "Select Web UI action (1 = Enable Web UI | 2 = Disable | 3 = Change password | 0 = Back — enter 1 to enable) (Enter = default: 0):",
            out_text,
        )
        self.assertIn("VPS IPv4 (198.51.100.42) or 0.0.0.0", out_text)
        self.assertIn("Web UI bind address (Enter = default: 198.51.100.42):", out_text)
        self.assertIn("Web UI enabled successfully! (account: admin)", out_text)
        self.assertIn("  -> Open URL: https://198.51.100.42:8443  (Hold Ctrl + Click to open in browser)", out_text)

        cfg = self.store.load_config()
        self.assertTrue(cfg.ui_enabled)
        self.assertEqual(cfg.ui_bind, "198.51.100.42")
        self.assertEqual(cfg.ui_port, 8443)
        self.assertTrue(cfg.ui_tls)
        self.assertTrue(self.ui_auth.verify_credentials("admin", "StrongUiPass123"))

        cmds = [c for c, _ in self.runner.commands]
        enable_idx = cmds.index(["systemctl", "enable", "--now", "ipv6proxy-ui.service"])
        restart_idx = cmds.index(["systemctl", "restart", "ipv6proxy-ui.service"])
        self.assertGreater(restart_idx, enable_idx)

        # Also verify explicit non-wildcard bind_ipv4 takes precedence over public_ipv4
        cfg.bind_ipv4 = "10.0.0.15"
        self.store.save_config(cfg)
        stdin_bind = io.StringIO("2\n1\n\n9443\nops\nAnotherStrongPass1\nAnotherStrongPass1\nn\n0\n")
        out_bind, err_bind = io.StringIO(), io.StringIO()
        rc_bind = main(["menu", "--lang", "en"], manager=self.mgr, stdin=stdin_bind, stdout=out_bind, stderr=err_bind)
        self.assertEqual(rc_bind, 0, err_bind.getvalue())
        self.assertIn("Web UI bind address (Enter = default: 10.0.0.15):", out_bind.getvalue())
        self.assertIn("Web UI enabled successfully! (account: ops)", out_bind.getvalue())
        self.assertIn("  -> Open URL: http://10.0.0.15:9443  (Hold Ctrl + Click to open in browser)", out_bind.getvalue())

    def test_interactive_menu_ui_change_password_confirms_match(self) -> None:
        self.mgr.setup_network(
            subnet_cidr="2001:db8:16::/64",
            gateway_ipv6="fe80::1",
            interface="ens3",
            routing_mode="local-route",
            public_ipv4="198.51.100.43",
            bind_ipv4="10.0.0.16",
            primary_ipv6="2001:db8:16::10",
        )
        self.mgr.enable_ui(
            bind="10.0.0.16",
            port=8443,
            username="admin",
            password="InitialStrongPass1",
            tls=True,
        )

        # Mismatch rejects without rotating password
        stdin_bad = io.StringIO("2\n3\nadmin\nRotatedPass123\nMismatchPass123\n0\n")
        out_bad, err_bad = io.StringIO(), io.StringIO()
        rc_bad = main(["menu", "--lang", "en"], manager=self.mgr, stdin=stdin_bad, stdout=out_bad, stderr=err_bad)
        self.assertEqual(rc_bad, 0)
        self.assertIn("Confirmation password does not match", err_bad.getvalue())
        self.assertTrue(self.ui_auth.verify_credentials("admin", "InitialStrongPass1"))
        self.assertFalse(self.ui_auth.verify_credentials("admin", "RotatedPass123"))

        # Matching confirmation updates password
        stdin_ok = io.StringIO("2\n3\nadmin\nRotatedPass123\nRotatedPass123\n0\n")
        out_ok, err_ok = io.StringIO(), io.StringIO()
        rc_ok = main(["menu", "--lang", "en"], manager=self.mgr, stdin=stdin_ok, stdout=out_ok, stderr=err_ok)
        self.assertEqual(rc_ok, 0, err_ok.getvalue())
        self.assertIn("Updated Web UI password for admin.", out_ok.getvalue())
        self.assertTrue(self.ui_auth.verify_credentials("admin", "RotatedPass123"))

    def test_interactive_menu_create_explanations_and_defaults_bilingual(self) -> None:
        self.mgr.setup_network(
            subnet_cidr="2001:db8:17::/64",
            gateway_ipv6="fe80::1",
            interface="ens3",
            routing_mode="local-route",
            public_ipv4="198.51.100.44",
            bind_ipv4="0.0.0.0",
            primary_ipv6="2001:db8:17::10",
        )

        # Vietnamese: choice 4 -> count=2, enter default port/protocol/auth/user/pass/replace, then 0
        stdin_vi = io.StringIO("4\n2\n\n\n\n\n\n\n0\n")
        out_vi, err_vi = io.StringIO(), io.StringIO()
        rc_vi = main(["menu", "--lang", "vi"], manager=self.mgr, stdin=stdin_vi, stdout=out_vi, stderr=err_vi)
        self.assertEqual(rc_vi, 0, err_vi.getvalue())
        vi_text = out_vi.getvalue()
        self.assertIn("Ghi chú giao thức: http =", vi_text)
        self.assertIn("Ghi chú xác thực: shared =", vi_text)
        self.assertIn("Cổng bắt đầu (TCP port 1024-65535) (Enter = mặc định: 10000):", vi_text)
        self.assertIn("Giao thức (http/socks5/both) (Enter = mặc định: http):", vi_text)
        self.assertIn("Xác thực (shared/random/none) (Enter = mặc định: shared):", vi_text)
        self.assertIn("Thay thế proxy hiện có? (y/N) (Enter = mặc định: N):", vi_text)
        self.assertIn("Username (Enter = tự sinh ngẫu nhiên):", vi_text)
        self.assertIn("Mật khẩu dùng chung (mật khẩu khi gõ mặc định ẩn để bảo mật, Enter = tự sinh ngẫu nhiên):", vi_text)

        # English: choice 4 -> count=2, enter default port/protocol/auth/user/pass/replace, then 0
        stdin_en = io.StringIO("4\n2\n\n\n\n\n\n\n0\n")
        out_en, err_en = io.StringIO(), io.StringIO()
        rc_en = main(["menu", "--lang", "en"], manager=self.mgr, stdin=stdin_en, stdout=out_en, stderr=err_en)
        self.assertEqual(rc_en, 0, err_en.getvalue())
        en_text = out_en.getvalue()
        self.assertIn("Protocol guide: http =", en_text)
        self.assertIn("Auth guide: shared =", en_text)
        self.assertIn("Starting TCP port (1024-65535) (Enter = default: 10000):", en_text)
        self.assertIn("Protocol (http/socks5/both) (Enter = default: http):", en_text)
        self.assertIn("Auth mode (shared/random/none) (Enter = default: shared):", en_text)
        self.assertIn("Replace existing proxies? (y/N) (Enter = default: N):", en_text)
        self.assertIn("Username (Enter = auto-generate random):", en_text)
        self.assertIn("Password (input hidden, Enter = auto-generate random):", en_text)

    def test_interactive_menu_ui_submenu_choice_prompt_and_enter_back_bilingual(self) -> None:
        # Vietnamese: choose 2 (Web UI), press Enter (default 0 -> back without enabling), then 0 to exit
        stdin_vi = io.StringIO("2\n\n0\n")
        out_vi, err_vi = io.StringIO(), io.StringIO()
        rc_vi = main(["menu", "--lang", "vi"], manager=self.mgr, stdin=stdin_vi, stdout=out_vi, stderr=err_vi)
        self.assertEqual(rc_vi, 0, err_vi.getvalue())
        self.assertIn(
            "Chọn mục Web UI (1 = Bật Web UI | 2 = Tắt | 3 = Đổi mật khẩu | 0 = Quay lại — nhập 1 để bật) (Enter = mặc định: 0):",
            out_vi.getvalue(),
        )
        self.assertFalse(self.store.load_config().ui_enabled)

        # English: choose 2 (Web UI), press Enter (default 0 -> back without enabling), then 0 to exit
        stdin_en = io.StringIO("2\n\n0\n")
        out_en, err_en = io.StringIO(), io.StringIO()
        rc_en = main(["menu", "--lang", "en"], manager=self.mgr, stdin=stdin_en, stdout=out_en, stderr=err_en)
        self.assertEqual(rc_en, 0, err_en.getvalue())
        self.assertIn(
            "Select Web UI action (1 = Enable Web UI | 2 = Disable | 3 = Change password | 0 = Back — enter 1 to enable) (Enter = default: 0):",
            out_en.getvalue(),
        )
        self.assertFalse(self.store.load_config().ui_enabled)

    def test_interactive_menu_create_requires_ipv6_subnet_before_prompting(self) -> None:
        self.assertEqual((self.store.load_config().subnet_cidr or "").strip(), "")

        # Vietnamese: choice 4 immediately blocks without prompting for count/port
        stdin_vi = io.StringIO("4\n0\n")
        out_vi, err_vi = io.StringIO(), io.StringIO()
        rc_vi = main(["menu", "--lang", "vi"], manager=self.mgr, stdin=stdin_vi, stdout=out_vi, stderr=err_vi)
        self.assertEqual(rc_vi, 0)
        self.assertIn(
            "Chưa cấu hình mạng IPv6. Vui lòng chọn mục 3 (Cấu hình IPv6) hoặc bật Web UI (mục 2) để khai báo IPv6 trước khi tạo proxy.",
            err_vi.getvalue(),
        )
        self.assertNotIn("Số lượng proxy cần tạo", out_vi.getvalue())
        self.assertNotIn("Cổng bắt đầu", out_vi.getvalue())

        # English: choice 4 immediately blocks without prompting for count/port
        stdin_en = io.StringIO("4\n0\n")
        out_en, err_en = io.StringIO(), io.StringIO()
        rc_en = main(["menu", "--lang", "en"], manager=self.mgr, stdin=stdin_en, stdout=out_en, stderr=err_en)
        self.assertEqual(rc_en, 0)
        self.assertIn(
            "IPv6 network is not configured yet. Please select option 3 (Configure IPv6) or enable Web UI (option 2) before creating proxies.",
            err_en.getvalue(),
        )
        self.assertNotIn("Number of proxies to create", out_en.getvalue())
        self.assertNotIn("Starting TCP port", out_en.getvalue())

    def test_ansi_success_and_osc8_hyperlink_formatting(self) -> None:
        class _FakeTtyStream(io.StringIO):
            def isatty(self) -> bool:
                return True

        url = "https://198.51.100.42:8443"
        expected_osc8 = f"\033]8;;{url}\033\\\033[1;4;36m{url}\033[0m\033]8;;\033\\"

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NO_COLOR", None)
            os.environ.pop("TERM", None)

            tty_out = _FakeTtyStream()
            _write_success(tty_out, "Operation succeeded")
            self.assertEqual(tty_out.getvalue(), "\033[1;32mOperation succeeded\033[0m\n")
            self.assertEqual(_format_hyperlink(tty_out, url), expected_osc8)

            plain_out = io.StringIO()
            _write_success(plain_out, "Operation succeeded")
            self.assertEqual(plain_out.getvalue(), "Operation succeeded\n")
            self.assertEqual(_format_hyperlink(plain_out, url), url)

            # CLI ui enable with bind=0.0.0.0 resolves public_ipv4 and prints green + OSC 8 link on TTY
            self.mgr.setup_network(
                subnet_cidr="2001:db8:18::/64",
                gateway_ipv6="fe80::1",
                interface="ens3",
                routing_mode="local-route",
                public_ipv4="198.51.100.42",
                bind_ipv4="0.0.0.0",
                primary_ipv6="2001:db8:18::10",
            )
            with mock.patch.dict(os.environ, {"TEST_UI_PASS": "StrongAdminPass99"}):
                tty_cli_out, tty_cli_err = _FakeTtyStream(), io.StringIO()
                rc = main(
                    [
                        "--lang",
                        "en",
                        "ui",
                        "enable",
                        "--bind",
                        "0.0.0.0",
                        "--port",
                        "8443",
                        "--user",
                        "admin",
                        "--pass-env",
                        "TEST_UI_PASS",
                    ],
                    manager=self.mgr,
                    stdout=tty_cli_out,
                    stderr=tty_cli_err,
                )
                self.assertEqual(rc, 0, tty_cli_err.getvalue())
                cli_text = tty_cli_out.getvalue()
                self.assertIn("\033[1;32mWeb UI enabled successfully! (account: admin)\033[0m", cli_text)
                self.assertIn(f"\033[1;32m  -> Open URL: \033[0m{expected_osc8}", cli_text)

        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}):
            tty_no_color = _FakeTtyStream()
            _write_success(tty_no_color, "Operation succeeded")
            self.assertEqual(tty_no_color.getvalue(), "Operation succeeded\n")
            self.assertEqual(_format_hyperlink(tty_no_color, url), url)


if __name__ == "__main__":
    unittest.main()
