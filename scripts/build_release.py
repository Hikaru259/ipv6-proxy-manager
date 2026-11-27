#!/usr/bin/env python3
"""Cross-platform deterministic release bundler for ipv6proxy."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import os
from pathlib import Path
import shutil
import sys
import tarfile

BUNDLE_FILENAME = "ipv6proxy-bundle.tar.gz"
INSTALLER_FILENAME = "install.sh"
MANIFEST_FILENAME = "manifest.sha256"

OPTIONAL_SCRIPTS: tuple[str, ...] = ("scripts/vps-smoke-test.sh",)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _assert_lf_only(paths: list[Path], repo_root: Path) -> None:
    offenders: list[str] = []
    for file_path in paths:
        data = file_path.read_bytes()
        if b"\r\n" in data:
            offenders.append(file_path.relative_to(repo_root).as_posix())
    if offenders:
        joined = ", ".join(offenders)
        raise ValueError(f"CRLF (\\r\\n) line endings detected in: {joined}")


def _collect_bundle_files(repo_root: Path) -> list[tuple[Path, str, int]]:
    items: list[tuple[Path, str, int]] = []

    bin_file = repo_root / "bin" / "ipv6proxy"
    if not bin_file.is_file():
        raise FileNotFoundError(f"Required file missing: {bin_file}")
    items.append((bin_file, "bin/ipv6proxy", 0o755))

    src_pkg_dir = repo_root / "src" / "ipv6proxy"
    if not src_pkg_dir.is_dir():
        raise FileNotFoundError(f"Required directory missing: {src_pkg_dir}")
    src_files: list[Path] = []
    for root, dirs, files in os.walk(src_pkg_dir):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for filename in sorted(files):
            if filename.endswith((".pyc", ".pyo")):
                continue
            src_files.append(Path(root) / filename)
    if not src_files:
        raise FileNotFoundError(f"No source files found under {src_pkg_dir}")
    for src_file in src_files:
        rel = src_file.relative_to(repo_root).as_posix()
        mode = 0o755 if rel.endswith(".sh") else 0o644
        items.append((src_file, rel, mode))

    install_3proxy = repo_root / "scripts" / "install-3proxy.sh"
    if not install_3proxy.is_file():
        raise FileNotFoundError(f"Required file missing: {install_3proxy}")
    items.append((install_3proxy, "scripts/install-3proxy.sh", 0o755))

    for opt_rel in OPTIONAL_SCRIPTS:
        opt_path = repo_root / opt_rel
        if opt_path.is_file():
            items.append((opt_path, opt_rel, 0o755))
        else:
            print(
                f"[build_release] WARN: optional file '{opt_rel}' not found; skipping.",
                file=sys.stderr,
            )

    systemd_dir = repo_root / "systemd"
    if not systemd_dir.is_dir():
        raise FileNotFoundError(f"Required directory missing: {systemd_dir}")
    systemd_files = sorted(p for p in systemd_dir.iterdir() if p.is_file())
    if not systemd_files:
        raise FileNotFoundError(f"No files found in {systemd_dir}")
    for unit_file in systemd_files:
        rel = unit_file.relative_to(repo_root).as_posix()
        items.append((unit_file, rel, 0o644))

    items.sort(key=lambda entry: entry[1])
    return items


def build_release(repo_root: Path, out_dir: Path) -> tuple[Path, Path, Path]:
    repo_root = repo_root.resolve()
    out_dir = out_dir.resolve()

    installer_src = repo_root / INSTALLER_FILENAME
    if not installer_src.is_file():
        raise FileNotFoundError(f"Required file missing: {installer_src}")

    bundle_items = _collect_bundle_files(repo_root)

    all_checked_files = [item[0] for item in bundle_items] + [installer_src]
    _assert_lf_only(all_checked_files, repo_root)

    out_dir.mkdir(parents=True, exist_ok=True)
    bundle_path = out_dir / BUNDLE_FILENAME
    installer_out = out_dir / INSTALLER_FILENAME
    manifest_path = out_dir / MANIFEST_FILENAME

    with bundle_path.open("wb") as raw_fh:
        with gzip.GzipFile(
            filename="", mode="wb", fileobj=raw_fh, mtime=0
        ) as gz_fh:
            with tarfile.open(
                fileobj=gz_fh, mode="w", format=tarfile.PAX_FORMAT
            ) as tf:
                for src_path, arcname, mode in bundle_items:
                    payload = src_path.read_bytes()
                    info = tarfile.TarInfo(name=arcname)
                    info.size = len(payload)
                    info.mode = mode
                    info.uid = 0
                    info.gid = 0
                    info.uname = "root"
                    info.gname = "root"
                    info.mtime = 0
                    tf.addfile(info, io.BytesIO(payload))

    shutil.copyfile(installer_src, installer_out)
    try:
        os.chmod(installer_out, 0o755)
    except OSError:
        pass

    bundle_sha = _sha256_file(bundle_path)
    installer_sha = _sha256_file(installer_out)
    manifest_text = (
        f"{bundle_sha}  {BUNDLE_FILENAME}\n"
        f"{installer_sha}  {INSTALLER_FILENAME}\n"
    )
    manifest_path.write_bytes(manifest_text.encode("utf-8"))

    return bundle_path, installer_out, manifest_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    default_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(
        description="Build deterministic ipv6proxy release bundle and SHA-256 manifest."
    )
    parser.add_argument(
        "--out",
        default="dist",
        help="Output directory for release artifacts (default: dist)",
    )
    parser.add_argument(
        "--root",
        default=str(default_root),
        help="Repository root directory (default: parent of scripts/)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        bundle_path, installer_out, manifest_path = build_release(
            repo_root=Path(args.root),
            out_dir=Path(args.out),
        )
    except Exception as exc:
        print(f"[build_release][ERROR] {exc}", file=sys.stderr)
        return 1

    print(f"[build_release] Bundle:    {bundle_path}")
    print(f"[build_release] Installer: {installer_out}")
    print(f"[build_release] Manifest:  {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
