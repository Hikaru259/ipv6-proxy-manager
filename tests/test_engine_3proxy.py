"""Unit tests for ipv6proxy.engine_3proxy rendering, validation, and apply/rollback."""

from __future__ import annotations

import ipaddress
from pathlib import Path
import sys
import unittest

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ipv6proxy import THREEPROXY_CFG
from ipv6proxy.engine_3proxy import (
    ProxyApplyError,
    ProxyConfigError,
    apply_3proxy_config,
    render_3proxy_config,
    stop_and_disable_3proxy,
)
from ipv6proxy.models import AppConfig, ProxyEntry, ProxyState
from ipv6proxy.runner import CommandResult, FakeRunner


def _make_proxies(
    count: int,
    *,
    protocol_mode: str = "http",
    shared_creds: bool = True,
    start_port: int = 10000,
) -> list[ProxyEntry]:
    entries: list[ProxyEntry] = []
    base = int(ipaddress.IPv6Address("2001:db8:1::1000"))
    for idx in range(count):
        if protocol_mode == "mixed":
            proto = "http" if idx % 2 == 0 else "socks5"
        else:
            proto = protocol_mode
        if shared_creds:
            user, pwd = "shared_user", "shared_pass"
        else:
            user, pwd = f"user_{idx:04d}", f"pass_{idx:04d}"
        entries.append(
            ProxyEntry(
                port=start_port + idx,
                protocol=proto,
                ipv6=str(ipaddress.IPv6Address(base + idx)),
                username=user,
                password=pwd,
            )
        )
    return entries


class TestRender3proxyConfig(unittest.TestCase):
    def test_http_only_rendering_and_header_defaults(self) -> None:
        config = AppConfig(bind_ipv4="198.51.100.2", maxconn=750)
        state = ProxyState(proxies=_make_proxies(2, protocol_mode="http"))

        cfg, warnings = render_3proxy_config(config, state, arch="amd64")
        self.assertEqual(warnings, [])
        self.assertNotIn("\r\n", cfg)

        lines = cfg.splitlines()
        self.assertFalse(any(line.split()[0] == "daemon" for line in lines if line.strip()))
        self.assertNotIn("auth none", cfg)
        self.assertIn("nserver 8.8.8.8", lines)
        self.assertIn("nserver 1.1.1.1", lines)
        self.assertIn("nscache 65536", lines)
        self.assertIn("timeouts 1 5 30 60 180 1800 15 60", lines)
        self.assertIn("maxconn 750", lines)
        self.assertIn("stacksize 65536", lines)
        self.assertIn("log /dev/null", lines)
        self.assertIn("proxy -6 -n -a -p10000 -i198.51.100.2 -e2001:db8:1::1000", lines)
        self.assertIn("proxy -6 -n -a -p10001 -i198.51.100.2 -e2001:db8:1::1001", lines)
        self.assertFalse(any(line.startswith("socks ") for line in lines))

    def test_custom_dns_servers_rendering_ipv6_and_ipv4(self) -> None:
        config = AppConfig(
            dns_servers=["2001:4860:4860::8888", "2606:4700:4700::1111", "9.9.9.9"]
        )
        state = ProxyState(proxies=_make_proxies(1, protocol_mode="http"))

        cfg, warnings = render_3proxy_config(config, state, arch="amd64")
        self.assertEqual(warnings, [])
        self.assertNotIn("\r\n", cfg)
        lines = cfg.splitlines()
        self.assertEqual(
            lines[:3],
            [
                "nserver 2001:4860:4860::8888",
                "nserver 2606:4700:4700::1111",
                "nserver 9.9.9.9",
            ],
        )

    def test_socks5_only_rendering_and_empty_bind_ipv4_fallback(self) -> None:
        config = AppConfig(bind_ipv4="")
        state = ProxyState(proxies=_make_proxies(2, protocol_mode="socks5"))

        cfg, warnings = render_3proxy_config(config, state, arch="amd64")
        self.assertEqual(warnings, [])
        lines = cfg.splitlines()
        self.assertIn("socks -6 -n -p10000 -i0.0.0.0 -e2001:db8:1::1000", lines)
        self.assertIn("socks -6 -n -p10001 -i0.0.0.0 -e2001:db8:1::1001", lines)
        self.assertFalse(any(line.startswith("proxy ") for line in lines))

    def test_mixed_500_proxies_deterministic_port_order(self) -> None:
        entries = _make_proxies(500, protocol_mode="mixed", shared_creds=True)
        reversed_state = ProxyState(proxies=list(reversed(entries)))
        config = AppConfig()

        cfg, warnings = render_3proxy_config(config, reversed_state, arch="amd64")
        self.assertEqual(warnings, [])
        lines = cfg.splitlines()
        listener_lines = [line for line in lines if line.startswith(("proxy ", "socks "))]
        self.assertEqual(len(listener_lines), 500)
        self.assertEqual(
            listener_lines[0],
            "proxy -6 -n -a -p10000 -i0.0.0.0 -e2001:db8:1::1000",
        )
        self.assertEqual(
            listener_lines[1],
            "socks -6 -n -p10001 -i0.0.0.0 -e2001:db8:1::1001",
        )
        self.assertEqual(
            listener_lines[-1],
            "socks -6 -n -p10499 -i0.0.0.0 -e2001:db8:1::11f3",
        )

    def test_shared_vs_per_proxy_credential_grouping(self) -> None:
        config = AppConfig()
        shared_state = ProxyState(proxies=_make_proxies(4, shared_creds=True))
        shared_cfg, _ = render_3proxy_config(config, shared_state, arch="amd64")
        shared_lines = shared_cfg.splitlines()
        self.assertEqual(shared_lines.count("flush"), 1)
        self.assertEqual(shared_lines.count("auth strong"), 1)
        self.assertEqual(shared_lines.count("users shared_user:CL:shared_pass"), 1)

        per_proxy_state = ProxyState(proxies=_make_proxies(3, shared_creds=False))
        per_proxy_cfg, _ = render_3proxy_config(config, per_proxy_state, arch="amd64")
        per_proxy_lines = per_proxy_cfg.splitlines()
        self.assertEqual(per_proxy_lines.count("flush"), 3)
        self.assertEqual(per_proxy_lines.count("auth strong"), 3)
        for idx in range(3):
            user = f"user_{idx:04d}"
            pwd = f"pass_{idx:04d}"
            flush_idx = per_proxy_lines.index(f"users {user}:CL:{pwd}")
            self.assertEqual(per_proxy_lines[flush_idx - 2], "flush")
            self.assertEqual(per_proxy_lines[flush_idx - 1], "auth strong")
            self.assertIn(f"allow {user}", per_proxy_lines)

    def test_acl_ordering_ipv6_only_vs_ipv4_fallback(self) -> None:
        entries = _make_proxies(2, protocol_mode="mixed", shared_creds=True)
        state = ProxyState(proxies=entries)

        strict_cfg, _ = render_3proxy_config(
            AppConfig(allow_ipv4_fallback=False), state, arch="amd64"
        )
        strict_lines = strict_cfg.splitlines()
        deny_v4_idx = strict_lines.index("deny * * 0.0.0.0/0")
        deny_v4_mapped_idx = strict_lines.index("deny * * ::ffff:0:0/96")
        allow_idx = strict_lines.index("allow shared_user")
        self.assertLess(deny_v4_idx, allow_idx)
        self.assertLess(deny_v4_mapped_idx, allow_idx)
        self.assertIn("proxy -6 -n -a -p10000 -i0.0.0.0 -e2001:db8:1::1000", strict_lines)
        self.assertIn("socks -6 -n -p10001 -i0.0.0.0 -e2001:db8:1::1001", strict_lines)

        fallback_cfg, _ = render_3proxy_config(
            AppConfig(allow_ipv4_fallback=True), state, arch="amd64"
        )
        fallback_lines = fallback_cfg.splitlines()
        self.assertNotIn("deny * * 0.0.0.0/0", fallback_lines)
        self.assertNotIn("deny * * ::ffff:0:0/96", fallback_lines)
        self.assertIn("allow shared_user", fallback_lines)
        self.assertIn("proxy -64 -n -a -p10000 -i0.0.0.0 -e2001:db8:1::1000", fallback_lines)
        self.assertIn("socks -64 -n -p10001 -i0.0.0.0 -e2001:db8:1::1001", fallback_lines)

    def test_stacksize_by_arch_and_log_to_file_without_daily_suffix(self) -> None:
        state = ProxyState(proxies=_make_proxies(1))
        cfg_amd64, _ = render_3proxy_config(AppConfig(), state, arch="amd64")
        self.assertIn("stacksize 65536", cfg_amd64.splitlines())
        self.assertIn("log /dev/null", cfg_amd64.splitlines())

        for arm_arch in ("arm64", "aarch64"):
            with self.subTest(arch=arm_arch):
                cfg_arm, _ = render_3proxy_config(
                    AppConfig(log_to_file=True), state, arch=arm_arch
                )
                arm_lines = cfg_arm.splitlines()
                self.assertIn("stacksize 131072", arm_lines)
                self.assertIn("log /var/log/3proxy/3proxy.log", arm_lines)
                self.assertNotIn("log /var/log/3proxy/3proxy.log D", arm_lines)
                self.assertNotIn("log /dev/null", arm_lines)

    def test_rejects_invalid_credentials_and_never_emits_auth_none(self) -> None:
        entry = ProxyEntry(
            port=10000,
            protocol="http",
            ipv6="2001:db8::1",
            username="valid_user",
            password="valid_password",
        )
        state = ProxyState(proxies=[entry])

        for bad_field, bad_value in (
            ("username", ""),
            ("password", ""),
            ("username", "bad user"),
            ("password", "bad:pass"),
        ):
            with self.subTest(field=bad_field, value=bad_value):
                mutated = ProxyEntry(
                    port=10000,
                    protocol="http",
                    ipv6="2001:db8::1",
                    username="valid_user",
                    password="valid_password",
                )
                setattr(mutated, bad_field, bad_value)
                bad_state = ProxyState(proxies=[mutated])
                with self.assertRaises(ProxyConfigError):
                    render_3proxy_config(AppConfig(), bad_state, arch="amd64")

        rendered, _ = render_3proxy_config(AppConfig(), state, arch="amd64")
        self.assertNotIn("auth none", rendered)

    def test_no_auth_rendering_and_mixed_auth_blocks(self) -> None:
        no_auth_entries = [
            ProxyEntry(
                port=10000,
                protocol="http",
                ipv6="2001:db8:1::10",
                username="",
                password="",
            ),
            ProxyEntry(
                port=10001,
                protocol="socks5",
                ipv6="2001:db8:1::11",
                username="",
                password="",
            ),
        ]
        strict_cfg, _ = render_3proxy_config(
            AppConfig(allow_ipv4_fallback=False),
            ProxyState(proxies=no_auth_entries),
            arch="amd64",
        )
        strict_lines = strict_cfg.splitlines()
        self.assertEqual(strict_lines.count("flush"), 1)
        self.assertEqual(strict_lines.count("auth none"), 1)
        self.assertNotIn("auth strong", strict_lines)
        self.assertFalse(any(line.startswith("users ") for line in strict_lines))
        auth_idx = strict_lines.index("auth none")
        self.assertEqual(strict_lines[auth_idx - 1], "flush")
        self.assertEqual(strict_lines[auth_idx + 1], "deny * * 0.0.0.0/0")
        self.assertEqual(strict_lines[auth_idx + 2], "deny * * ::ffff:0:0/96")
        self.assertEqual(strict_lines[auth_idx + 3], "allow *")
        self.assertEqual(
            strict_lines[auth_idx + 4],
            "proxy -6 -n -a -p10000 -i0.0.0.0 -e2001:db8:1::10",
        )
        self.assertEqual(
            strict_lines[auth_idx + 5],
            "socks -6 -n -p10001 -i0.0.0.0 -e2001:db8:1::11",
        )

        fallback_cfg, _ = render_3proxy_config(
            AppConfig(allow_ipv4_fallback=True),
            ProxyState(proxies=no_auth_entries),
            arch="amd64",
        )
        fallback_lines = fallback_cfg.splitlines()
        self.assertNotIn("deny * * 0.0.0.0/0", fallback_lines)
        self.assertNotIn("deny * * ::ffff:0:0/96", fallback_lines)
        self.assertIn("allow *", fallback_lines)
        self.assertIn("proxy -64 -n -a -p10000 -i0.0.0.0 -e2001:db8:1::10", fallback_lines)

        mixed_entries = [
            ProxyEntry(
                port=10000,
                protocol="http",
                ipv6="2001:db8:1::10",
                username="",
                password="",
            ),
            ProxyEntry(
                port=10001,
                protocol="socks5",
                ipv6="2001:db8:1::11",
                username="alice_user",
                password="alice_password",
            ),
            ProxyEntry(
                port=10002,
                protocol="http",
                ipv6="2001:db8:1::12",
                username="",
                password="",
            ),
        ]
        mixed_cfg, _ = render_3proxy_config(
            AppConfig(allow_ipv4_fallback=False),
            ProxyState(proxies=mixed_entries),
            arch="amd64",
        )
        mixed_lines = mixed_cfg.splitlines()
        self.assertEqual(mixed_lines.count("flush"), 2)
        self.assertEqual(mixed_lines.count("auth none"), 1)
        self.assertEqual(mixed_lines.count("auth strong"), 1)
        self.assertEqual(mixed_lines.count("allow *"), 1)
        self.assertEqual(mixed_lines.count("allow alice_user"), 1)
        self.assertIn("users alice_user:CL:alice_password", mixed_lines)
        none_idx = mixed_lines.index("auth none")
        strong_idx = mixed_lines.index("auth strong")
        self.assertLess(none_idx, strong_idx)
        self.assertEqual(mixed_lines[strong_idx - 1], "flush")
        self.assertEqual(mixed_lines[strong_idx - 2], "")

    def test_proxy_soft_and_hard_limits(self) -> None:
        config = AppConfig()

        cfg_1000, warnings_1000 = render_3proxy_config(
            config, ProxyState(proxies=_make_proxies(1000)), arch="amd64"
        )
        self.assertTrue(cfg_1000.endswith("\n"))
        self.assertEqual(warnings_1000, [])

        _, warnings_1001 = render_3proxy_config(
            config, ProxyState(proxies=_make_proxies(1001)), arch="amd64"
        )
        self.assertEqual(len(warnings_1001), 1)
        self.assertIn("1001", warnings_1001[0])

        _, warnings_2000 = render_3proxy_config(
            config, ProxyState(proxies=_make_proxies(2000)), arch="amd64"
        )
        self.assertEqual(len(warnings_2000), 1)

        with self.assertRaises(ProxyConfigError):
            render_3proxy_config(
                config, ProxyState(proxies=_make_proxies(2001)), arch="amd64"
            )


class TestApply3proxyConfig(unittest.TestCase):
    def test_empty_proxies_stops_service_and_writes_minimal_config(self) -> None:
        runner = FakeRunner()
        warnings = apply_3proxy_config(
            runner, AppConfig(), ProxyState(proxies=[]), arch="amd64"
        )
        self.assertEqual(warnings, [])
        self.assertIn(THREEPROXY_CFG, runner.files)
        self.assertEqual(runner.file_modes[THREEPROXY_CFG], 0o640)
        self.assertNotIn("flush", runner.files[THREEPROXY_CFG])
        self.assertEqual(
            [cmd for cmd, _ in runner.commands],
            [["systemctl", "stop", "3proxy"]],
        )

    def test_active_service_uses_reload_without_restart(self) -> None:
        runner = FakeRunner(files={THREEPROXY_CFG: "old config\n"})
        runner.add_response(
            ["systemctl", "is-active", "3proxy"],
            CommandResult(returncode=0, stdout="active\n", stderr=""),
        )
        runner.add_response(
            ["systemctl", "reload", "3proxy"],
            CommandResult(returncode=0, stdout="", stderr=""),
        )

        state = ProxyState(proxies=_make_proxies(2))
        warnings = apply_3proxy_config(runner, AppConfig(), state, arch="amd64")

        self.assertEqual(warnings, [])
        self.assertEqual(runner.file_modes[THREEPROXY_CFG], 0o640)
        self.assertIn("proxy -6 -n -a -p10000", runner.files[THREEPROXY_CFG])
        cmds = [cmd for cmd, _ in runner.commands]
        self.assertIn(["systemctl", "enable", "3proxy"], cmds)
        self.assertIn(["systemctl", "reload", "3proxy"], cmds)
        self.assertNotIn(["systemctl", "restart", "3proxy"], cmds)

    def test_reload_failure_falls_back_to_restart(self) -> None:
        runner = FakeRunner(files={THREEPROXY_CFG: "old config\n"})
        runner.add_response(
            ["systemctl", "is-active", "3proxy"],
            CommandResult(returncode=0, stdout="active\n", stderr=""),
        )
        runner.add_response(
            ["systemctl", "reload", "3proxy"],
            CommandResult(returncode=1, stdout="", stderr="reload failed"),
        )
        runner.add_response(
            ["systemctl", "restart", "3proxy"],
            CommandResult(returncode=0, stdout="", stderr=""),
        )

        state = ProxyState(proxies=_make_proxies(1))
        apply_3proxy_config(runner, AppConfig(), state, arch="amd64")

        cmds = [cmd for cmd, _ in runner.commands]
        self.assertEqual(
            cmds,
            [
                ["systemctl", "enable", "3proxy"],
                ["systemctl", "is-active", "3proxy"],
                ["systemctl", "reload", "3proxy"],
                ["systemctl", "restart", "3proxy"],
                ["systemctl", "is-active", "3proxy"],
            ],
        )

    def test_inactive_service_uses_restart_directly(self) -> None:
        runner = FakeRunner()
        is_active_results = iter(
            [
                CommandResult(returncode=3, stdout="inactive\n", stderr=""),
                CommandResult(returncode=0, stdout="active\n", stderr=""),
            ]
        )
        runner.add_response(
            ["systemctl", "is-active", "3proxy"],
            lambda: next(is_active_results),
        )
        runner.add_response(
            ["systemctl", "restart", "3proxy"],
            CommandResult(returncode=0, stdout="", stderr=""),
        )

        state = ProxyState(proxies=_make_proxies(1))
        apply_3proxy_config(runner, AppConfig(), state, arch="amd64")

        cmds = [cmd for cmd, _ in runner.commands]
        self.assertNotIn(["systemctl", "reload", "3proxy"], cmds)
        self.assertIn(["systemctl", "restart", "3proxy"], cmds)

    def test_rollback_when_restart_fails(self) -> None:
        previous = "# previous valid 3proxy config\n"
        runner = FakeRunner(files={THREEPROXY_CFG: previous})
        runner.add_response(
            ["systemctl", "is-active", "3proxy"],
            CommandResult(returncode=3, stdout="inactive\n", stderr=""),
        )
        runner.add_response(
            ["systemctl", "restart", "3proxy"],
            CommandResult(returncode=1, stdout="", stderr="invalid config syntax"),
        )

        state = ProxyState(proxies=_make_proxies(2))
        with self.assertRaises(ProxyApplyError):
            apply_3proxy_config(runner, AppConfig(), state, arch="amd64")

        self.assertEqual(runner.files[THREEPROXY_CFG], previous)
        self.assertEqual(runner.file_modes[THREEPROXY_CFG], 0o640)
        cmds = [cmd for cmd, _ in runner.commands]
        self.assertEqual(cmds.count(["systemctl", "restart", "3proxy"]), 2)

    def test_rollback_when_post_apply_is_active_fails(self) -> None:
        previous = "# previous valid 3proxy config\n"
        runner = FakeRunner(files={THREEPROXY_CFG: previous})
        is_active_results = iter(
            [
                CommandResult(returncode=0, stdout="active\n", stderr=""),
                CommandResult(returncode=3, stdout="failed\n", stderr=""),
            ]
        )
        runner.add_response(
            ["systemctl", "is-active", "3proxy"],
            lambda: next(is_active_results),
        )
        runner.add_response(
            ["systemctl", "reload", "3proxy"],
            CommandResult(returncode=0, stdout="", stderr=""),
        )

        state = ProxyState(proxies=_make_proxies(2))
        with self.assertRaises(ProxyApplyError):
            apply_3proxy_config(runner, AppConfig(), state, arch="amd64")

        self.assertEqual(runner.files[THREEPROXY_CFG], previous)
        cmds = [cmd for cmd, _ in runner.commands]
        self.assertEqual(cmds[-1], ["systemctl", "restart", "3proxy"])

    def test_rollback_removes_new_cfg_when_none_existed_before(self) -> None:
        runner = FakeRunner()
        runner.add_response(
            ["systemctl", "is-active", "3proxy"],
            CommandResult(returncode=3, stdout="inactive\n", stderr=""),
        )
        runner.add_response(
            ["systemctl", "restart", "3proxy"],
            CommandResult(returncode=1, stdout="", stderr="failed"),
        )

        with self.assertRaises(ProxyApplyError):
            apply_3proxy_config(
                runner, AppConfig(), ProxyState(proxies=_make_proxies(1)), arch="amd64"
            )

        self.assertNotIn(THREEPROXY_CFG, runner.files)

    def test_stop_and_disable_3proxy(self) -> None:
        runner = FakeRunner(
            default_result=CommandResult(returncode=1, stdout="", stderr="not loaded")
        )
        stop_and_disable_3proxy(runner)
        self.assertEqual(
            [cmd for cmd, _ in runner.commands],
            [
                ["systemctl", "stop", "3proxy"],
                ["systemctl", "disable", "3proxy"],
            ],
        )


if __name__ == "__main__":
    unittest.main()
