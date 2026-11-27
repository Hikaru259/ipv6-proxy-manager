"""Unit tests for ipv6proxy.firewall SSH guard, coalescing, and UFW sync."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ipv6proxy.firewall import (
    FirewallSafetyError,
    TAG_PROXY_PORT,
    TAG_SSH_GUARD,
    TAG_UI_PORT,
    cleanup_firewall,
    coalesce_ports,
    detect_active_ssh_ports,
    ensure_ufw_ipv6_enabled,
    parse_ufw_numbered_rules,
    sync_firewall,
)
from ipv6proxy.runner import CommandResult, FakeRunner


class TestSshPortDetection(unittest.TestCase):
    def test_ubuntu_2404_ssh_socket_custom_port_and_sshd_t_both_protected(self) -> None:
        runner = FakeRunner(
            files={"/etc/default/ufw": "IPV6=yes\n"},
        )
        runner.add_response(
            ["systemctl", "is-active", "ssh.socket"],
            CommandResult(returncode=0, stdout="active\n", stderr=""),
        )
        runner.add_response(
            ["systemctl", "show", "-p", "Listen", "--value", "ssh.socket"],
            CommandResult(
                returncode=0,
                stdout="[::]:2222 (Stream)\n0.0.0.0:2222 (Stream)\n",
                stderr="",
            ),
        )
        runner.add_response(
            ["ss", "-tlnp"],
            CommandResult(
                returncode=0,
                stdout=(
                    "State   Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
                    'LISTEN  0      4096   0.0.0.0:2222       0.0.0.0:*         users:(("systemd",pid=1,fd=87))\n'
                    'LISTEN  0      4096   [::]:2222          [::]:*            users:(("systemd",pid=1,fd=88))\n'
                ),
                stderr="",
            ),
        )
        runner.add_response(
            ["sshd", "-T"],
            CommandResult(returncode=0, stdout="port 22\npermitrootlogin no\n", stderr=""),
        )
        runner.add_response(
            ["ufw", "status", "numbered"],
            CommandResult(returncode=0, stdout="Status: active\n", stderr=""),
        )

        ports = detect_active_ssh_ports(runner)
        self.assertEqual(ports, [22, 2222])

        runner.commands.clear()
        summary = sync_firewall(
            runner,
            proxy_ports=[10000],
            ui_enabled=False,
            ui_bind="127.0.0.1",
            ui_port=8443,
        )
        self.assertEqual(summary["ssh_ports"], [22, 2222])

        cmds = [cmd for cmd, _ in runner.commands]
        allow_22_idx = cmds.index(["ufw", "allow", "22/tcp", "comment", TAG_SSH_GUARD])
        allow_2222_idx = cmds.index(["ufw", "allow", "2222/tcp", "comment", TAG_SSH_GUARD])
        enable_idx = cmds.index(["ufw", "--force", "enable"])
        self.assertLess(allow_22_idx, enable_idx)
        self.assertLess(allow_2222_idx, enable_idx)

    def test_ss_tlnp_parses_ipv4_ipv6_and_wildcard_sshd_sockets(self) -> None:
        runner = FakeRunner()
        runner.add_response(
            ["systemctl", "is-active", "ssh.socket"],
            CommandResult(returncode=3, stdout="inactive\n", stderr=""),
        )
        runner.add_response(
            ["ss", "-tlnp"],
            CommandResult(
                returncode=0,
                stdout=(
                    "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
                    'LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:(("sshd",pid=500,fd=3))\n'
                    'LISTEN 0      128    *:22022            *:*               users:(("sshd",pid=500,fd=4))\n'
                    'LISTEN 0      128    [::]:2222          [::]:*            users:(("sshd",pid=500,fd=5))\n'
                    'LISTEN 0      128    :::2223            :::*              users:(("sshd",pid=500,fd=6))\n'
                    'LISTEN 0      128    0.0.0.0:80         0.0.0.0:*         users:(("nginx",pid=700,fd=7))\n'
                ),
                stderr="",
            ),
        )
        runner.add_response(
            ["sshd", "-T"],
            CommandResult(returncode=1, stdout="", stderr="Permission denied"),
        )

        self.assertEqual(detect_active_ssh_ports(runner), [22, 2222, 2223, 22022])

    def test_empty_ssh_detection_raises_and_never_enables_ufw(self) -> None:
        runner = FakeRunner(files={"/etc/default/ufw": "IPV6=no\n"})
        runner.add_response(
            ["systemctl", "is-active", "ssh.socket"],
            CommandResult(returncode=3, stdout="inactive\n", stderr=""),
        )
        runner.add_response(
            ["ss", "-tlnp"],
            CommandResult(returncode=0, stdout="", stderr=""),
        )
        runner.add_response(
            ["sshd", "-T"],
            CommandResult(returncode=1, stdout="", stderr=""),
        )

        with self.assertRaises(FirewallSafetyError):
            detect_active_ssh_ports(runner)

        runner.commands.clear()
        with self.assertRaises(FirewallSafetyError):
            sync_firewall(
                runner,
                proxy_ports=[10000, 10001],
                ui_enabled=True,
                ui_bind="0.0.0.0",
                ui_port=8443,
            )

        cmds = [cmd for cmd, _ in runner.commands]
        self.assertNotIn(["ufw", "--force", "enable"], cmds)
        self.assertFalse(any(cmd[0] == "ufw" for cmd in cmds))
        # /etc/default/ufw must not even be modified on safety abort.
        self.assertEqual(runner.files["/etc/default/ufw"], "IPV6=no\n")

    def test_force_ssh_port_allows_sync_when_probes_empty(self) -> None:
        runner = FakeRunner(files={"/etc/default/ufw": "IPV6=yes\n"})
        runner.add_response(
            ["systemctl", "is-active", "ssh.socket"],
            CommandResult(returncode=3, stdout="inactive\n", stderr=""),
        )
        runner.add_response(
            ["ss", "-tlnp"],
            CommandResult(returncode=0, stdout="", stderr=""),
        )
        runner.add_response(
            ["sshd", "-T"],
            CommandResult(returncode=1, stdout="", stderr=""),
        )

        ports = detect_active_ssh_ports(runner, force_ssh_port=2200)
        self.assertEqual(ports, [2200])

        for bad_port in (0, -1, 65536, True):
            with self.subTest(bad_port=bad_port):
                with self.assertRaises(ValueError):
                    detect_active_ssh_ports(runner, force_ssh_port=bad_port)  # type: ignore[arg-type]


class TestUfwIpv6AndCoalescing(unittest.TestCase):
    def test_ensure_ufw_ipv6_enabled_updates_no_to_yes_and_preserves_lf(self) -> None:
        runner = FakeRunner(
            files={
                "/etc/default/ufw": (
                    "# /etc/default/ufw\r\n"
                    "IPV6=no\r\n"
                    "DEFAULT_INPUT_POLICY=\"DROP\"\r\n"
                )
            }
        )
        changed = ensure_ufw_ipv6_enabled(runner)
        self.assertTrue(changed)
        content = runner.files["/etc/default/ufw"]
        self.assertNotIn("\r\n", content)
        self.assertEqual(
            content,
            '# /etc/default/ufw\nIPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\n',
        )
        # Second call should be a no-op returning False.
        self.assertFalse(ensure_ufw_ipv6_enabled(runner))

    def test_ensure_ufw_ipv6_enabled_appends_when_missing(self) -> None:
        runner = FakeRunner(files={"/etc/default/ufw": 'DEFAULT_INPUT_POLICY="DROP"\n'})
        self.assertTrue(ensure_ufw_ipv6_enabled(runner))
        self.assertEqual(
            runner.files["/etc/default/ufw"],
            'DEFAULT_INPUT_POLICY="DROP"\nIPV6=yes\n',
        )

    def test_coalesce_ports(self) -> None:
        self.assertEqual(coalesce_ports([]), [])
        self.assertEqual(coalesce_ports([10000]), [(10000, 10000)])
        self.assertEqual(
            coalesce_ports([10005, 10000, 10001, 10000]),
            [(10000, 10001), (10005, 10005)],
        )
        self.assertEqual(
            coalesce_ports(range(10000, 10500)),
            [(10000, 10499)],
        )

    def test_sync_firewall_coalesces_500_ports_and_gapped_ports(self) -> None:
        runner = FakeRunner(files={"/etc/default/ufw": "IPV6=yes\n"})
        runner.add_response(
            ["sshd", "-T"],
            CommandResult(returncode=0, stdout="port 22\n", stderr=""),
        )
        sync_firewall(
            runner,
            proxy_ports=list(range(10000, 10500)),
            ui_enabled=False,
            ui_bind="127.0.0.1",
            ui_port=8443,
        )
        cmds = [cmd for cmd, _ in runner.commands]
        proxy_cmds = [c for c in cmds if len(c) >= 5 and c[4] == TAG_PROXY_PORT]
        self.assertEqual(
            proxy_cmds,
            [["ufw", "allow", "10000:10499/tcp", "comment", TAG_PROXY_PORT]],
        )

        runner.commands.clear()
        sync_firewall(
            runner,
            proxy_ports=[10000],
            ui_enabled=False,
            ui_bind="127.0.0.1",
            ui_port=8443,
        )
        proxy_cmds = [
            c for c, _ in runner.commands if len(c) >= 5 and c[4] == TAG_PROXY_PORT
        ]
        self.assertEqual(
            proxy_cmds,
            [["ufw", "allow", "10000/tcp", "comment", TAG_PROXY_PORT]],
        )

        runner.commands.clear()
        sync_firewall(
            runner,
            proxy_ports=[10000, 10001, 10005],
            ui_enabled=False,
            ui_bind="127.0.0.1",
            ui_port=8443,
        )
        proxy_cmds = [
            c for c, _ in runner.commands if len(c) >= 5 and c[4] == TAG_PROXY_PORT
        ]
        self.assertEqual(
            proxy_cmds,
            [
                ["ufw", "allow", "10000:10001/tcp", "comment", TAG_PROXY_PORT],
                ["ufw", "allow", "10005/tcp", "comment", TAG_PROXY_PORT],
            ],
        )


class TestRuleDeletionAndUiPort(unittest.TestCase):
    SAMPLE_UFW_NUMBERED = (
        "Status: active\n\n"
        "     To                         Action      From\n"
        "     --                         ------      ----\n"
        "[ 1] 22/tcp                     ALLOW IN    Anywhere                   # ipv6proxy-ssh-guard\n"
        "[ 2] 80/tcp                     ALLOW IN    Anywhere\n"
        "[ 3] 10000:10499/tcp            ALLOW IN    Anywhere                   # ipv6proxy-port\n"
        "[ 4] 443/tcp                    ALLOW IN    Anywhere\n"
        "[ 5] 8443/tcp                   ALLOW IN    Anywhere                   # ipv6proxy-ui\n"
        "[ 6] 22/tcp (v6)                ALLOW IN    Anywhere (v6)              # ipv6proxy-ssh-guard\n"
        "[ 7] 80/tcp (v6)                ALLOW IN    Anywhere (v6)\n"
        "[ 8] 10000:10499/tcp (v6)       ALLOW IN    Anywhere (v6)              # ipv6proxy-port\n"
        "[ 9] 443/tcp (v6)               ALLOW IN    Anywhere (v6)\n"
        "[10] 8443/tcp (v6)              ALLOW IN    Anywhere (v6)              # ipv6proxy-ui\n"
    )

    def test_parse_ufw_numbered_rules(self) -> None:
        parsed = parse_ufw_numbered_rules(self.SAMPLE_UFW_NUMBERED)
        self.assertEqual(len(parsed), 10)
        self.assertEqual(parsed[0][0], 1)
        self.assertIn(TAG_SSH_GUARD, parsed[0][1])
        self.assertEqual(parsed[9][0], 10)
        self.assertIn("(v6)", parsed[9][1])
        self.assertIn(TAG_UI_PORT, parsed[9][1])

    def test_reverse_order_deletion_preserves_ssh_and_user_rules(self) -> None:
        runner = FakeRunner(files={"/etc/default/ufw": "IPV6=yes\n"})
        runner.add_response(
            ["sshd", "-T"],
            CommandResult(returncode=0, stdout="port 22\n", stderr=""),
        )
        runner.add_response(
            ["ufw", "status", "numbered"],
            CommandResult(returncode=0, stdout=self.SAMPLE_UFW_NUMBERED, stderr=""),
        )

        summary = sync_firewall(
            runner,
            proxy_ports=[10010],
            ui_enabled=False,
            ui_bind="127.0.0.1",
            ui_port=8443,
        )
        self.assertEqual(summary["deleted_rule_ids"], [10, 8, 5, 3])

        delete_cmds = [
            cmd for cmd, _ in runner.commands if cmd[:3] == ["ufw", "--force", "delete"]
        ]
        self.assertEqual(
            delete_cmds,
            [
                ["ufw", "--force", "delete", "10"],
                ["ufw", "--force", "delete", "8"],
                ["ufw", "--force", "delete", "5"],
                ["ufw", "--force", "delete", "3"],
            ],
        )

        # Cleanup also deletes only proxy/ui rules in reverse order, never ufw reset.
        runner.commands.clear()
        deleted_count = cleanup_firewall(runner)
        self.assertEqual(deleted_count, 4)
        cleanup_cmds = [cmd for cmd, _ in runner.commands]
        self.assertEqual(
            cleanup_cmds,
            [
                ["ufw", "status", "numbered"],
                ["ufw", "--force", "delete", "10"],
                ["ufw", "--force", "delete", "8"],
                ["ufw", "--force", "delete", "5"],
                ["ufw", "--force", "delete", "3"],
            ],
        )
        self.assertNotIn(["ufw", "reset"], cleanup_cmds)
        self.assertNotIn(["ufw", "--force", "reset"], cleanup_cmds)

    def test_web_ui_port_gated_by_enabled_and_non_loopback_bind(self) -> None:
        cases = [
            (False, "0.0.0.0", False),
            (True, "127.0.0.1", False),
            (True, "::1", False),
            (True, "localhost", False),
            (True, "0.0.0.0", True),
            (True, "::", True),
        ]
        for ui_enabled, ui_bind, expected_opened in cases:
            with self.subTest(ui_enabled=ui_enabled, ui_bind=ui_bind):
                runner = FakeRunner(files={"/etc/default/ufw": "IPV6=yes\n"})
                runner.add_response(
                    ["sshd", "-T"],
                    CommandResult(returncode=0, stdout="port 22\n", stderr=""),
                )
                summary = sync_firewall(
                    runner,
                    proxy_ports=[10000],
                    ui_enabled=ui_enabled,
                    ui_bind=ui_bind,
                    ui_port=8443,
                )
                ui_cmds = [
                    cmd
                    for cmd, _ in runner.commands
                    if len(cmd) >= 5 and cmd[4] == TAG_UI_PORT
                ]
                if expected_opened:
                    self.assertEqual(summary["ui_port_opened"], 8443)
                    self.assertEqual(
                        ui_cmds,
                        [["ufw", "allow", "8443/tcp", "comment", TAG_UI_PORT]],
                    )
                else:
                    self.assertIsNone(summary["ui_port_opened"])
                    self.assertEqual(ui_cmds, [])
