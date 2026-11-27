"""Packaging, line-ending, AST dependency, shell syntax, and secret hygiene tests."""

from __future__ import annotations

import ast
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

SKIP_DIRS = {".git", ".omo", "__pycache__", "dist", ".venv"}
CRLF_EXTENSIONS = {".sh", ".py", ".service", ".conf", ".cfg", ".example", ".md"}
CRLF_EXACT_NAMES = {".gitattributes", ".gitignore"}
CRLF_EXACT_RELPATHS = {"bin/ipv6proxy"}

SHELL_SCRIPTS = (
    "install.sh",
    "bin/ipv6proxy",
    "scripts/install-3proxy.sh",
    "scripts/build-release.sh",
    "scripts/vps-smoke-test.sh",
)

SECRET_EXTENSIONS = {
    ".sh",
    ".py",
    ".service",
    ".conf",
    ".cfg",
    ".example",
    ".md",
    ".html",
    ".txt",
    ".json",
    ".yml",
    ".yaml",
}
SECRET_EXACT_RELPATHS = {"bin/ipv6proxy", ".gitattributes", ".gitignore"}

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile("BEGIN" + r"[^\n\r]{0,40}PRIVATE" + " KEY")),
    ("github_classic_pat", re.compile(r"\b" + "ghp_" + r"[A-Za-z0-9]{20,}\b")),
    ("github_fine_grained_pat", re.compile(r"\b" + "github_pat_" + r"[A-Za-z0-9_]{20,}\b")),
    ("aws_access_key", re.compile(r"\b" + "AKIA" + r"[0-9A-Z]{16}\b")),
)

# Intentional throwaway localhost TLS fixtures in unit tests (not real keys).
ALLOWED_TEST_KEY_FIXTURE_FILES: dict[str, str] = {
    "tests/test_checker.py": 'TEST_KEY_PEM = """',
    "tests/test_ui_server.py": '_TEST_KEY_PEM = """',
}


def _iter_workspace_files(root_dir: Path) -> list[Path]:
    found: list[Path] = []
    for current_root, dirs, files in os.walk(root_dir):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for filename in sorted(files):
            found.append(Path(current_root) / filename)
    return found


def find_crlf_files(root_dir: Path) -> list[str]:
    """Return relative POSIX paths of matching files containing CRLF (\\r\\n)."""
    offenders: list[str] = []
    for file_path in _iter_workspace_files(root_dir):
        rel = file_path.relative_to(root_dir).as_posix()
        if (
            file_path.suffix in CRLF_EXTENSIONS
            or file_path.name in CRLF_EXACT_NAMES
            or rel in CRLF_EXACT_RELPATHS
        ):
            if b"\r\n" in file_path.read_bytes():
                offenders.append(rel)
    return offenders


def scan_python_ast(source: str, filename: str = "<memory>") -> list[str]:
    """Scan Python source AST for non-stdlib imports and Python 3.12-unsafe calls."""
    violations: list[str] = []
    tree = ast.parse(source, filename=filename)

    ssl_aliases: set[str] = set()
    ssl_wrap_names: set[str] = set()
    datetime_mod_aliases: set[str] = set()
    datetime_cls_aliases: set[str] = set()
    utcnow_names: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top not in sys.stdlib_module_names and top != "ipv6proxy":
                    violations.append(f"{filename}:{node.lineno}: non-stdlib import '{alias.name}'")
                bound = alias.asname or top
                if alias.name == "ssl":
                    ssl_aliases.add(bound)
                elif alias.name == "datetime":
                    datetime_mod_aliases.add(bound)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                top = node.module.split(".")[0]
                if top not in sys.stdlib_module_names and top != "ipv6proxy":
                    violations.append(
                        f"{filename}:{node.lineno}: non-stdlib from-import '{node.module}'"
                    )
                for alias in node.names:
                    bound = alias.asname or alias.name
                    if node.module == "ssl" and alias.name == "wrap_socket":
                        ssl_wrap_names.add(bound)
                    elif node.module == "datetime":
                        if alias.name == "datetime":
                            datetime_cls_aliases.add(bound)
                        elif alias.name == "utcnow":
                            utcnow_names.add(bound)

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            if (
                node.attr == "wrap_socket"
                and isinstance(node.value, ast.Name)
                and node.value.id in ssl_aliases
            ):
                violations.append(
                    f"{filename}:{node.lineno}: forbidden ssl.wrap_socket usage"
                )
            elif node.attr == "utcnow":
                if isinstance(node.value, ast.Name) and node.value.id in datetime_cls_aliases:
                    violations.append(
                        f"{filename}:{node.lineno}: forbidden datetime.utcnow usage"
                    )
                elif (
                    isinstance(node.value, ast.Attribute)
                    and node.value.attr == "datetime"
                    and isinstance(node.value.value, ast.Name)
                    and node.value.value.id in datetime_mod_aliases
                ):
                    violations.append(
                        f"{filename}:{node.lineno}: forbidden datetime.datetime.utcnow usage"
                    )
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in ssl_wrap_names:
                violations.append(
                    f"{filename}:{node.lineno}: forbidden imported ssl.wrap_socket call"
                )
            elif node.func.id in utcnow_names:
                violations.append(
                    f"{filename}:{node.lineno}: forbidden imported datetime.utcnow call"
                )

    return violations


def find_working_bash() -> str | None:
    """Return a working bash binary path or None (handles Windows sandbox failures)."""
    bash_path = shutil.which("bash")
    if not bash_path:
        return None
    try:
        probe = subprocess.run(
            [bash_path, "-c", "exit 0"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return bash_path if probe.returncode == 0 else None


def _strip_shell_quotes_and_comments(line: str) -> str:
    """Strip single/double-quoted payloads and unquoted # comments for keyword scanning."""
    out: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if escaped:
            escaped = False
            if not in_single and not in_double:
                out.append(" ")
            i += 1
            continue
        if ch == "\\" and not in_single:
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            out.append(" ")
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            out.append(" ")
            i += 1
            continue
        if ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1].isspace() or line[i - 1] in ";()|&":
                break
        if in_single or in_double:
            out.append(" ")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def validate_shell_hygiene(script_text: str, name: str = "<script>") -> list[str]:
    """Static shell validator checking shebang, strict mode, and balanced blocks."""
    errors: list[str] = []
    lines = script_text.splitlines()
    if not lines or lines[0] not in ("#!/usr/bin/env bash", "#!/bin/bash"):
        errors.append(f"{name}: missing bash shebang on line 1")

    if not any(line.strip() == "set -euo pipefail" for line in lines[:20]):
        errors.append(f"{name}: missing 'set -euo pipefail' near top of script")

    block_stack: list[tuple[str, int]] = []
    heredoc_delim: str | None = None
    heredoc_strip_tabs = False
    in_case_arms = False

    heredoc_re = re.compile(r"(?<!<)<<(-)?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")

    for lineno, raw_line in enumerate(lines, start=1):
        if heredoc_delim is not None:
            candidate = raw_line.lstrip("\t") if heredoc_strip_tabs else raw_line
            if candidate == heredoc_delim:
                heredoc_delim = None
                heredoc_strip_tabs = False
            continue

        cleaned = _strip_shell_quotes_and_comments(raw_line)

        # Detect heredocs started on this line (including inside "$( ... <<'PY' )"),
        # while ignoring comment lines and <<< here-strings.
        stripped_raw = raw_line.lstrip()
        if not stripped_raw.startswith("#"):
            hd_match = heredoc_re.search(raw_line)
            if hd_match:
                heredoc_strip_tabs = bool(hd_match.group(1))
                heredoc_delim = hd_match.group(3)

        # Normalize separators for token inspection.
        normalized = re.sub(r"[;&|()]", " ", cleaned)
        tokens = normalized.split()
        for idx, tok in enumerate(tokens):
            if tok == "if":
                block_stack.append(("if", lineno))
            elif tok == "fi":
                if not block_stack or block_stack[-1][0] != "if":
                    errors.append(f"{name}:{lineno}: unexpected 'fi'")
                else:
                    block_stack.pop()
            elif tok == "case":
                block_stack.append(("case", lineno))
                in_case_arms = True
            elif tok == "esac":
                if not block_stack or block_stack[-1][0] != "case":
                    errors.append(f"{name}:{lineno}: unexpected 'esac'")
                else:
                    block_stack.pop()
                    in_case_arms = any(kind == "case" for kind, _ in block_stack)
            elif tok in ("for", "while", "until"):
                # Ignore C-style or variable names; in shell statements they appear at command start.
                if idx == 0 or tokens[idx - 1] in ("then", "do", "else"):
                    block_stack.append(("loop", lineno))
            elif tok == "do":
                if block_stack and block_stack[-1][0] == "loop":
                    block_stack[-1] = ("do", block_stack[-1][1])
                else:
                    block_stack.append(("do", lineno))
            elif tok == "done":
                if not block_stack or block_stack[-1][0] != "do":
                    errors.append(f"{name}:{lineno}: unexpected 'done'")
                else:
                    block_stack.pop()
            elif in_case_arms and tok == "in":
                pass

    for kind, start_line in block_stack:
        errors.append(f"{name}:{start_line}: unclosed '{kind}' block")
    if heredoc_delim is not None:
        errors.append(f"{name}: unterminated heredoc '{heredoc_delim}'")

    return errors


def scan_text_for_secrets(text: str, rel_path: str) -> list[str]:
    """Scan text content for private key headers or hardcoded token prefixes."""
    findings: list[str] = []
    allowed_prefix = ALLOWED_TEST_KEY_FIXTURE_FILES.get(rel_path)
    for label, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            if label == "private_key" and allowed_prefix is not None:
                line_start = text.rfind("\n", 0, match.start()) + 1
                line_text = text[line_start : text.find("\n", match.start())]
                if line_text.startswith(allowed_prefix):
                    continue
            findings.append(f"{rel_path}: matched secret pattern '{label}'")
            break
    return findings


def scan_workspace_secrets(root_dir: Path) -> list[str]:
    """Scan workspace source and documentation files for leaked secrets or .env files."""
    findings: list[str] = []
    for file_path in _iter_workspace_files(root_dir):
        rel = file_path.relative_to(root_dir).as_posix()
        if file_path.name == ".env" or (
            file_path.name.startswith(".env.") and not file_path.name.endswith(".example")
        ):
            findings.append(f"{rel}: accidental .env file committed/present")
            continue
        if file_path.suffix in SECRET_EXTENSIONS or rel in SECRET_EXACT_RELPATHS:
            text = file_path.read_text(encoding="utf-8", errors="replace")
            findings.extend(scan_text_for_secrets(text, rel))
    return findings


class PackagingHygieneTests(unittest.TestCase):
    def test_zero_crlf_in_repository_and_negative_detection(self) -> None:
        offenders = find_crlf_files(ROOT_DIR)
        self.assertEqual(
            offenders,
            [],
            f"Found CRLF (\\r\\n) line endings in repository files: {offenders}",
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            bad_sh = tmp_path / "bad.sh"
            bad_sh.write_bytes(b"#!/usr/bin/env bash\r\necho crlf\r\n")
            good_py = tmp_path / "good.py"
            good_py.write_bytes(b"print('lf')\n")

            detected = find_crlf_files(tmp_path)
            self.assertEqual(detected, ["bad.sh"])

    def test_ast_zero_external_deps_and_py312_compat(self) -> None:
        py_files = sorted((ROOT_DIR / "src" / "ipv6proxy").rglob("*.py"))
        self.assertGreater(len(py_files), 0)

        all_violations: list[str] = []
        for py_file in py_files:
            rel = py_file.relative_to(ROOT_DIR).as_posix()
            all_violations.extend(scan_python_ast(py_file.read_text(encoding="utf-8"), rel))
        self.assertEqual(all_violations, [], f"AST gate violations: {all_violations}")

        # Negative tests: datetime.utcnow, ssl.wrap_socket, and external dependency.
        utcnow_snippet = (
            "import datetime\n"
            "from datetime import datetime as dt\n"
            "a = datetime.datetime.utcnow()\n"
            "b = dt.utcnow()\n"
        )
        utcnow_hits = scan_python_ast(utcnow_snippet, "synthetic_utcnow.py")
        self.assertEqual(len(utcnow_hits), 2)

        wrap_snippet = "import ssl\nsock = ssl.wrap_socket(None)\n"
        wrap_hits = scan_python_ast(wrap_snippet, "synthetic_ssl.py")
        self.assertEqual(len(wrap_hits), 1)

        ext_snippet = "import requests\nfrom yaml import safe_load\n"
        ext_hits = scan_python_ast(ext_snippet, "synthetic_ext.py")
        self.assertEqual(len(ext_hits), 2)

    def test_shell_syntax_or_static_hygiene_gate(self) -> None:
        working_bash = find_working_bash()
        for rel_path in SHELL_SCRIPTS:
            script_path = ROOT_DIR / rel_path
            self.assertTrue(script_path.is_file(), f"Missing shell script: {rel_path}")
            if working_bash is not None:
                res = subprocess.run(
                    [working_bash, "-n", str(script_path)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(
                    res.returncode,
                    0,
                    f"bash -n failed for {rel_path}: {res.stderr}",
                )
            else:
                issues = validate_shell_hygiene(
                    script_path.read_text(encoding="utf-8"),
                    rel_path,
                )
                self.assertEqual(issues, [], f"Shell hygiene issues in {rel_path}: {issues}")

        # Negative test for static shell hygiene validator.
        broken_shell = "#!/usr/bin/env bash\nif [[ -n foo ]]; then\n  echo hi\n"
        broken_issues = validate_shell_hygiene(broken_shell, "broken.sh")
        self.assertGreaterEqual(len(broken_issues), 2)

    def test_release_bundle_manifest_modes_and_tamper_detection(self) -> None:
        build_script = ROOT_DIR / "scripts" / "build_release.py"
        self.assertTrue(build_script.is_file())

        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir) / "release-out"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(build_script),
                    "--root",
                    str(ROOT_DIR),
                    "--out",
                    str(out_dir),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"build_release.py failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}",
            )

            bundle_path = out_dir / "ipv6proxy-bundle.tar.gz"
            installer_path = out_dir / "install.sh"
            manifest_path = out_dir / "manifest.sha256"
            self.assertTrue(bundle_path.is_file())
            self.assertTrue(installer_path.is_file())
            self.assertTrue(manifest_path.is_file())

            manifest_lines = [
                line.strip()
                for line in manifest_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            manifest_map: dict[str, str] = {}
            for line in manifest_lines:
                digest, fname = line.split("  ", 1)
                manifest_map[fname] = digest

            self.assertEqual(set(manifest_map), {"ipv6proxy-bundle.tar.gz", "install.sh"})

            actual_bundle_sha = hashlib.sha256(bundle_path.read_bytes()).hexdigest()
            actual_installer_sha = hashlib.sha256(installer_path.read_bytes()).hexdigest()
            self.assertEqual(manifest_map["ipv6proxy-bundle.tar.gz"], actual_bundle_sha)
            self.assertEqual(manifest_map["install.sh"], actual_installer_sha)

            with tarfile.open(bundle_path, "r:gz") as tf:
                members = {m.name: m for m in tf.getmembers()}

            for exe_name in (
                "bin/ipv6proxy",
                "scripts/install-3proxy.sh",
                "scripts/vps-smoke-test.sh",
            ):
                self.assertIn(exe_name, members)
                self.assertEqual(members[exe_name].mode & 0o777, 0o755, exe_name)

            self.assertIn("src/ipv6proxy/cli.py", members)
            self.assertIn("src/ipv6proxy/ui_assets/index.html", members)

            for name, member in members.items():
                self.assertEqual(member.uid, 0, name)
                self.assertEqual(member.gid, 0, name)
                self.assertEqual(member.mtime, 0, name)
                if name.endswith((".py", ".service", ".conf", ".html")):
                    self.assertEqual(member.mode & 0o777, 0o644, name)

            # 1-byte tamper breaks SHA-256 verification.
            tampered = bytearray(bundle_path.read_bytes())
            tampered[0] ^= 0xFF
            tampered_sha = hashlib.sha256(bytes(tampered)).hexdigest()
            self.assertNotEqual(tampered_sha, manifest_map["ipv6proxy-bundle.tar.gz"])

    def test_secret_hygiene_scan_and_negative_detection(self) -> None:
        findings = scan_workspace_secrets(ROOT_DIR)
        self.assertEqual(findings, [], f"Secret hygiene violations: {findings}")

        synthetic_priv_key = "-----BEGIN OPENSSH PRIVATE" + " KEY-----\nabc\n"
        key_hits = scan_text_for_secrets(synthetic_priv_key, "synthetic_key.txt")
        self.assertEqual(len(key_hits), 1)

        synthetic_pat = "token = 'ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3'\n"
        pat_hits = scan_text_for_secrets(synthetic_pat, "synthetic_pat.txt")
        self.assertEqual(len(pat_hits), 1)


if __name__ == "__main__":
    unittest.main()
