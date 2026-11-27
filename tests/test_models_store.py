"""Unit tests for ipv6proxy core dataclasses and validators."""

from __future__ import annotations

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

from ipv6proxy import (
    CONFIG_PATH,
    ETC_DIR,
    INSTALL_DIR,
    NDPPD_CFG,
    STATE_PATH,
    THREEPROXY_CFG,
    UI_AUTH_PATH,
    __version__,
)
from ipv6proxy.models import (
    AppConfig,
    CheckResult,
    ProxyEntry,
    ProxyState,
    canonicalize_ipv6,
    utc_now_iso,
    validate_credential,
    validate_port,
)
from ipv6proxy.runner import (
    CommandExecutionError,
    CommandResult,
    FakeRunner,
    SubprocessRunner,
)
from ipv6proxy.store import (
    JsonStore,
    StoreError,
    read_json,
    write_json_atomic,
)


class TestPackageConstants(unittest.TestCase):
    def test_constants(self) -> None:
        self.assertEqual(__version__, "1.0.0")
        self.assertEqual(INSTALL_DIR, "/opt/ipv6proxy")
        self.assertEqual(ETC_DIR, "/etc/ipv6proxy")
        self.assertEqual(CONFIG_PATH, "/etc/ipv6proxy/config.json")
        self.assertEqual(STATE_PATH, "/etc/ipv6proxy/state.json")
        self.assertEqual(UI_AUTH_PATH, "/etc/ipv6proxy/ui_auth.json")
        self.assertEqual(THREEPROXY_CFG, "/etc/3proxy/3proxy.cfg")
        self.assertEqual(NDPPD_CFG, "/etc/ndppd.conf")


class TestValidators(unittest.TestCase):
    def test_utc_now_iso(self) -> None:
        stamp = utc_now_iso()
        self.assertTrue(stamp.endswith("+00:00"))

    def test_canonicalize_ipv6(self) -> None:
        self.assertEqual(canonicalize_ipv6("2001:0db8::0001"), "2001:db8::1")
        self.assertEqual(canonicalize_ipv6("  2001:0DB8:0000:0000:0000:0000:0000:0001 "), "2001:db8::1")

    def test_canonicalize_ipv6_rejects_invalid_and_ipv4(self) -> None:
        for bad in ("192.0.2.1", "", "   ", "2001:db8::1/64", "not-an-ip"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    canonicalize_ipv6(bad)
        with self.assertRaises(ValueError):
            canonicalize_ipv6(123)  # type: ignore[arg-type]

    def test_validate_credential_valid(self) -> None:
        self.assertEqual(validate_credential("user_01-ABC"), "user_01-ABC")
        self.assertEqual(validate_credential("abc"), "abc")
        self.assertEqual(validate_credential("a" * 64), "a" * 64)

    def test_validate_credential_rejects_bad_values(self) -> None:
        for bad in (
            "bad:pass",
            "has space",
            "has#hash",
            'has"quote',
            "has'quote",
            "ab",
            "a" * 65,
            "",
            "abc\n",
            "user@host",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_credential(bad)
        with self.assertRaises(ValueError):
            validate_credential(None)  # type: ignore[arg-type]

    def test_validate_port(self) -> None:
        self.assertEqual(validate_port(1024), 1024)
        self.assertEqual(validate_port(65535), 65535)
        self.assertEqual(validate_port(3128), 3128)
        for bad in (80, 1023, 65536, 70000, -1, 0, True, False, "8080"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_port(bad)  # type: ignore[arg-type]


class TestModels(unittest.TestCase):
    def test_app_config_roundtrip(self) -> None:
        cfg = AppConfig(
            interface="eth0",
            bind_ipv4="10.0.0.2",
            public_ipv4="203.0.113.10",
            primary_ipv6="2001:db8::2",
            subnet_cidr="2001:db8::/64",
            gateway_ipv6="2001:db8::1",
            routing_mode="local-route",
            protocol_default="both",
            allow_ipv4_fallback=False,
            maxconn=300,
            stacksize=65536,
            proxy_soft_limit=500,
            proxy_hard_limit=1500,
            log_to_file=True,
            ui_enabled=True,
            ui_bind="0.0.0.0",
            ui_port=9443,
            ui_tls=True,
            script_base_url="https://example.com/ipv6proxy",
        )
        restored = AppConfig.from_dict(cfg.to_dict())
        self.assertEqual(restored, cfg)

    def test_app_config_defaults_and_validation(self) -> None:
        cfg = AppConfig()
        self.assertEqual(cfg.routing_mode, "local-route-ndppd")
        self.assertEqual(cfg.protocol_default, "http")
        self.assertFalse(cfg.allow_ipv4_fallback)
        self.assertFalse(cfg.ui_enabled)
        self.assertEqual(cfg.ui_bind, "127.0.0.1")
        self.assertEqual(cfg.ui_port, 8443)
        self.assertEqual(cfg.dns_servers, ["8.8.8.8", "1.1.1.1"])
        self.assertEqual(cfg.schema_version, 1)

        with self.assertRaises(ValueError):
            AppConfig(routing_mode="invalid-mode")
        with self.assertRaises(ValueError):
            AppConfig(protocol_default="ftp")
        with self.assertRaises(ValueError):
            AppConfig.from_dict({"schema_version": 2})
        with self.assertRaises(ValueError):
            AppConfig.from_dict(["not", "a", "dict"])  # type: ignore[arg-type]

    def test_proxy_entry_roundtrip_and_validation(self) -> None:
        entry = ProxyEntry(
            port=10001,
            protocol="socks5",
            ipv6="2001:0db8::0001",
            username="proxy_user",
            password="proxy_pass_1",
        )
        self.assertEqual(entry.ipv6, "2001:db8::1")
        self.assertTrue(entry.has_auth)
        self.assertTrue(entry.created_at.endswith("+00:00"))
        self.assertIsNone(entry.rotated_at)

        restored = ProxyEntry.from_dict(entry.to_dict())
        self.assertEqual(restored, entry)

        with self.assertRaises(ValueError):
            ProxyEntry(
                port=10002,
                protocol="ftp",
                ipv6="2001:db8::2",
                username="proxy_user",
                password="proxy_pass_1",
            )
        with self.assertRaises(ValueError):
            ProxyEntry(
                port=80,
                protocol="http",
                ipv6="2001:db8::2",
                username="proxy_user",
                password="proxy_pass_1",
            )
        with self.assertRaises(ValueError):
            ProxyEntry.from_dict({"port": 10001})

    def test_proxy_entry_no_auth_and_half_empty_validation(self) -> None:
        no_auth = ProxyEntry(
            port=10003,
            protocol="http",
            ipv6="2001:0db8::0003",
            username="",
            password="",
        )
        self.assertFalse(no_auth.has_auth)
        self.assertEqual(no_auth.username, "")
        self.assertEqual(no_auth.password, "")
        restored = ProxyEntry.from_dict(no_auth.to_dict())
        self.assertEqual(restored, no_auth)
        self.assertFalse(restored.has_auth)

        state = ProxyState(proxies=[no_auth])
        self.assertEqual(ProxyState.from_dict(state.to_dict()), state)

        for bad_user, bad_pass in (
            ("only_user", ""),
            ("", "only_pass"),
            ("   ", ""),
            ("", "   "),
            ("ab", "valid_pass"),
            ("valid_user", "bad:pass"),
            (None, ""),
            ("", 123),
        ):
            with self.subTest(username=bad_user, password=bad_pass):
                with self.assertRaises(ValueError):
                    ProxyEntry(
                        port=10004,
                        protocol="http",
                        ipv6="2001:db8::4",
                        username=bad_user,  # type: ignore[arg-type]
                        password=bad_pass,  # type: ignore[arg-type]
                    )

    def test_proxy_state_roundtrip_and_duplicate_ports(self) -> None:
        p1 = ProxyEntry(
            port=20001,
            protocol="http",
            ipv6="2001:0db8::000a",
            username="user_a",
            password="pass_a123",
        )
        p2 = ProxyEntry(
            port=20002,
            protocol="socks5",
            ipv6="2001:0db8::000b",
            username="user_b",
            password="pass_b123",
            rotated_at=utc_now_iso(),
        )
        state = ProxyState(proxies=[p1, p2])
        self.assertTrue(state.updated_at.endswith("+00:00"))
        restored = ProxyState.from_dict(state.to_dict())
        self.assertEqual(restored, state)

        dup = ProxyEntry(
            port=20001,
            protocol="http",
            ipv6="2001:db8::c",
            username="user_c",
            password="pass_c123",
        )
        with self.assertRaises(ValueError):
            ProxyState(proxies=[p1, dup])

        with self.assertRaises(ValueError):
            ProxyState.from_dict({"schema_version": 99, "proxies": []})
        with self.assertRaises(ValueError):
            ProxyState.from_dict({"proxies": []})

    def test_check_result_to_dict(self) -> None:
        res = CheckResult(
            port=20001,
            protocol="http",
            expected_ipv6="2001:0db8::0001",
            observed_ipv6="2001:db8::1",
            ok=True,
            latency_ms=42.5,
            error=None,
        )
        self.assertEqual(
            res.to_dict(),
            {
                "port": 20001,
                "protocol": "http",
                "expected_ipv6": "2001:db8::1",
                "observed_ipv6": "2001:db8::1",
                "ok": True,
                "latency_ms": 42.5,
                "error": None,
            },
        )


class TestJsonStore(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.config_path = self.root / "etc" / "config.json"
        self.state_path = self.root / "etc" / "state.json"
        self.ui_auth_path = self.root / "etc" / "ui_auth.json"
        self.store = JsonStore(
            config_path=self.config_path,
            state_path=self.state_path,
            ui_auth_path=self.ui_auth_path,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_missing_config_and_state_return_defaults(self) -> None:
        cfg = self.store.load_config()
        state = self.store.load_state()
        self.assertEqual(cfg, AppConfig())
        self.assertEqual(state.schema_version, 1)
        self.assertEqual(state.proxies, [])
        self.assertIsNone(self.store.load_raw_json())

    def test_save_and_load_config_roundtrip_and_backup(self) -> None:
        cfg1 = AppConfig(interface="eth0", public_ipv4="203.0.113.10", routing_mode="local-route")
        self.store.save_config(cfg1)
        self.assertTrue(self.config_path.exists())
        raw_bytes = self.config_path.read_bytes()
        self.assertTrue(raw_bytes.endswith(b"\n"))
        self.assertNotIn(b"\r\n", raw_bytes)
        self.assertFalse(self.config_path.with_name("config.json.bak").exists())

        loaded1 = self.store.load_config()
        self.assertEqual(loaded1, cfg1)

        cfg2 = AppConfig(interface="ens3", public_ipv4="203.0.113.20", routing_mode="interface-addr")
        self.store.save_config(cfg2)
        bak_path = self.config_path.with_name("config.json.bak")
        self.assertTrue(bak_path.exists())
        self.assertEqual(AppConfig.from_dict(json.loads(bak_path.read_text(encoding="utf-8"))), cfg1)
        self.assertEqual(self.store.load_config(), cfg2)

    def test_save_and_load_state_updates_timestamp_and_creates_backup(self) -> None:
        entry = ProxyEntry(
            port=15000,
            protocol="http",
            ipv6="2001:db8::10",
            username="u_test1",
            password="p_test1",
        )
        state = ProxyState(proxies=[entry], updated_at="2020-01-01T00:00:00+00:00")
        self.store.save_state(state)
        self.assertNotEqual(state.updated_at, "2020-01-01T00:00:00+00:00")
        loaded = self.store.load_state()
        self.assertEqual(loaded, state)

        entry2 = ProxyEntry(
            port=15001,
            protocol="socks5",
            ipv6="2001:db8::11",
            username="u_test2",
            password="p_test2",
        )
        state2 = ProxyState(proxies=[entry, entry2])
        self.store.save_state(state2)
        bak_path = self.state_path.with_name("state.json.bak")
        self.assertTrue(bak_path.exists())
        self.assertEqual(len(ProxyState.from_dict(json.loads(bak_path.read_text(encoding="utf-8"))).proxies), 1)
        self.assertEqual(self.store.load_state(), state2)

    def test_corrupted_json_raises_store_error_without_modifying_file(self) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_bytes(b"{bad")
        with self.assertRaises(StoreError):
            self.store.load_config()
        self.assertTrue(self.config_path.exists())
        self.assertEqual(self.config_path.read_bytes(), b"{bad")

        self.state_path.write_bytes(b"[1, 2, 3]")
        with self.assertRaises(StoreError):
            self.store.load_state()
        self.assertEqual(self.state_path.read_bytes(), b"[1, 2, 3]")

        with self.assertRaises(StoreError):
            read_json(self.config_path)

    def test_schema_mismatch_raises_store_error_without_modifying_file(self) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        bad_cfg = b'{"schema_version": 99}\n'
        self.config_path.write_bytes(bad_cfg)
        with self.assertRaises(StoreError):
            self.store.load_config()
        self.assertEqual(self.config_path.read_bytes(), bad_cfg)

        bad_state = b'{"schema_version": 1}\n'
        self.state_path.write_bytes(bad_state)
        with self.assertRaises(StoreError):
            self.store.load_state()
        self.assertEqual(self.state_path.read_bytes(), bad_state)

    def test_raw_json_and_atomic_cleanup_on_failure(self) -> None:
        payload = {"username": "admin", "password_hash": "scrypt$abc"}
        self.store.save_raw_json(self.ui_auth_path, payload)
        self.assertEqual(self.store.load_raw_json(self.ui_auth_path), payload)
        self.assertEqual(self.store.load_raw_json(), payload)

        no_bak = self.root / "etc" / "nobak.json"
        write_json_atomic(no_bak, {"a": 1}, backup=False)
        write_json_atomic(no_bak, {"a": 2}, backup=False)
        self.assertFalse(no_bak.with_name("nobak.json.bak").exists())

        with mock.patch("ipv6proxy.store.os.replace", side_effect=OSError("disk full")):
            with self.assertRaises(StoreError):
                write_json_atomic(no_bak, {"a": 3})
        leftover_tmps = list(no_bak.parent.glob("*.tmp"))
        self.assertEqual(leftover_tmps, [])
        self.assertEqual(read_json(no_bak), {"a": 2})


class TestRunner(unittest.TestCase):
    def test_command_result_ok_property(self) -> None:
        self.assertTrue(CommandResult(0, "ok", "").ok)
        self.assertFalse(CommandResult(1, "", "err").ok)

    def test_fake_runner_commands_files_binaries_and_responses(self) -> None:
        runner = FakeRunner(
            binaries={"ip", "3proxy"},
            files={"/etc/ipv6proxy/preset.txt": "hello\n"},
        )
        self.assertEqual(runner.which("ip"), "/usr/bin/ip")
        self.assertIsNone(runner.which("ndppd"))
        self.assertTrue(runner.path_exists("/etc/ipv6proxy/preset.txt"))
        self.assertTrue(runner.path_exists("/etc/ipv6proxy"))
        self.assertEqual(runner.read_text("/etc/ipv6proxy/preset.txt"), "hello\n")

        runner.write_text("/etc/3proxy/3proxy.cfg", "daemon\n", mode=0o600)
        self.assertEqual(runner.read_text(Path("/etc/3proxy/3proxy.cfg")), "daemon\n")
        self.assertEqual(runner.file_modes["/etc/3proxy/3proxy.cfg"], 0o600)
        self.assertTrue(runner.remove_file("/etc/3proxy/3proxy.cfg"))
        self.assertFalse(runner.remove_file("/etc/3proxy/3proxy.cfg"))
        with self.assertRaises(FileNotFoundError):
            runner.read_text("/etc/3proxy/3proxy.cfg")

        runner.queue_result(CommandResult(0, "queued-out", ""))
        runner.add_response(["ip", "-6"], CommandResult(0, "addr-list", ""))
        runner.add_response(["fail"], CommandResult(2, "", "boom"))

        r1 = runner.run(["echo", "hi"], input_text="stdin-data")
        r2 = runner.run(["ip", "-6", "addr", "show"])
        self.assertEqual(r1.stdout, "queued-out")
        self.assertEqual(r2.stdout, "addr-list")
        self.assertEqual(
            runner.commands,
            [
                (["echo", "hi"], "stdin-data"),
                (["ip", "-6", "addr", "show"], None),
            ],
        )

        with self.assertRaises(CommandExecutionError) as ctx:
            runner.run(["fail", "now"], check=True)
        self.assertEqual(ctx.exception.result.returncode, 2)
        self.assertEqual(ctx.exception.cmd, ["fail", "now"])

        cb_runner = FakeRunner(
            handler=lambda cmd, stdin: CommandResult(0, f"{cmd[0]}:{stdin or ''}", "")
        )
        cb_res = cb_runner.run(["cat"], input_text="abc")
        self.assertEqual(cb_res.stdout, "cat:abc")

    def test_subprocess_runner_execution_and_files(self) -> None:
        runner = SubprocessRunner()
        res = runner.run([sys.executable, "-c", "print('hi')"], check=True)
        self.assertTrue(res.ok)
        self.assertEqual(res.stdout.strip(), "hi")
        self.assertIsNotNone(runner.which(Path(sys.executable).name) or runner.which("python"))

        fail_res = runner.run([sys.executable, "-c", "import sys; sys.exit(3)"])
        self.assertFalse(fail_res.ok)
        self.assertEqual(fail_res.returncode, 3)

        with self.assertRaises(CommandExecutionError) as ctx:
            runner.run([sys.executable, "-c", "import sys; sys.exit(4)"], check=True)
        self.assertEqual(ctx.exception.result.returncode, 4)

        with tempfile.TemporaryDirectory() as tmpdir:
            file_path = Path(tmpdir) / "nested" / "sample.txt"
            runner.write_text(file_path, "line1\nline2\n", mode=0o600)
            self.assertTrue(runner.path_exists(file_path))
            self.assertEqual(runner.read_text(file_path), "line1\nline2\n")
            self.assertNotIn(b"\r\n", file_path.read_bytes())
            self.assertTrue(runner.remove_file(file_path))
            self.assertFalse(runner.path_exists(file_path))
            self.assertFalse(runner.remove_file(file_path))


if __name__ == "__main__":
    unittest.main()
