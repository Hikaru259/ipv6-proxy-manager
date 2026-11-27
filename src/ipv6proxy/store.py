"""Atomic JSON persistence for configuration, proxy state, and UI auth."""

from __future__ import annotations

from collections.abc import Mapping
import json
import os
from pathlib import Path
import tempfile
from typing import Any

from . import CONFIG_PATH, STATE_PATH, UI_AUTH_PATH
from .models import AppConfig, ProxyState, utc_now_iso


class StoreError(Exception):
    """Raised on corrupt JSON, invalid schema, or atomic persistence failure."""


def write_json_atomic(
    path: str | Path,
    payload: Mapping[str, Any],
    *,
    mode: int = 0o600,
    backup: bool = True,
) -> None:
    """Atomically write a JSON mapping with optional .bak backup and POSIX mode."""
    if not isinstance(payload, Mapping):
        raise StoreError("JSON payload must be a mapping")

    target = Path(path)
    try:
        serialized = json.dumps(dict(payload), indent=2) + "\n"
    except (TypeError, ValueError) as exc:
        raise StoreError(f"Failed to serialize JSON for {target}: {exc}") from exc

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(target.parent, 0o700)

        if backup and target.exists():
            backup_path = target.with_name(f"{target.name}.bak")
            backup_path.write_bytes(target.read_bytes())
            if os.name == "posix":
                os.chmod(backup_path, 0o600)
    except OSError as exc:
        raise StoreError(f"Failed to prepare target directory or backup for {target}: {exc}") from exc

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
            mode="w",
            encoding="utf-8",
            newline="\n",
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "posix":
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
    except Exception as exc:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        if isinstance(exc, StoreError):
            raise
        raise StoreError(f"Failed to atomically write JSON file {target}: {exc}") from exc


def read_json(path: str | Path) -> dict[str, Any]:
    """Read and parse a JSON object file; raise StoreError on corruption or non-dict."""
    target = Path(path)
    try:
        raw = target.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise StoreError(f"Failed to read JSON file {target}: {exc}") from exc

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise StoreError(f"Malformed JSON in {target}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise StoreError(
            f"Expected JSON object in {target}, got {type(parsed).__name__}"
        )
    return parsed


def load_raw_json(path: str | Path) -> dict[str, Any] | None:
    """Read a JSON object file if it exists, or return None when absent."""
    target = Path(path)
    if not target.exists():
        return None
    return read_json(target)


def save_raw_json(
    path: str | Path,
    data: Mapping[str, Any],
    *,
    mode: int = 0o600,
) -> None:
    """Atomically save a raw JSON mapping with backup enabled."""
    write_json_atomic(Path(path), data, mode=mode, backup=True)


class JsonStore:
    """High-level JSON persistence manager for AppConfig, ProxyState, and raw files."""

    def __init__(
        self,
        config_path: str | Path = CONFIG_PATH,
        state_path: str | Path = STATE_PATH,
        ui_auth_path: str | Path = UI_AUTH_PATH,
    ) -> None:
        self.config_path = Path(config_path)
        self.state_path = Path(state_path)
        self.ui_auth_path = Path(ui_auth_path)

    def read_json(self, path: str | Path) -> dict[str, Any]:
        """Read and validate a JSON object file."""
        return read_json(path)

    def load_config(self) -> AppConfig:
        """Load AppConfig from config_path, or return defaults if file does not exist."""
        if not self.config_path.exists():
            return AppConfig()
        data = read_json(self.config_path)
        try:
            return AppConfig.from_dict(data)
        except (ValueError, TypeError) as exc:
            raise StoreError(f"Invalid config schema in {self.config_path}: {exc}") from exc

    def save_config(self, config: AppConfig) -> None:
        """Atomically persist AppConfig to config_path."""
        write_json_atomic(self.config_path, config.to_dict(), mode=0o600, backup=True)

    def load_state(self) -> ProxyState:
        """Load ProxyState from state_path, or return empty state if absent."""
        if not self.state_path.exists():
            return ProxyState()
        data = read_json(self.state_path)
        try:
            return ProxyState.from_dict(data)
        except (ValueError, TypeError) as exc:
            raise StoreError(f"Invalid state schema in {self.state_path}: {exc}") from exc

    def save_state(self, state: ProxyState) -> None:
        """Update timestamp and atomically persist ProxyState to state_path."""
        state.updated_at = utc_now_iso()
        write_json_atomic(self.state_path, state.to_dict(), mode=0o600, backup=True)

    def load_raw_json(self, path: str | Path | None = None) -> dict[str, Any] | None:
        """Load a raw JSON mapping (defaults to ui_auth_path), or None if absent."""
        target = self.ui_auth_path if path is None else Path(path)
        return load_raw_json(target)

    def save_raw_json(
        self,
        path: str | Path,
        data: Mapping[str, Any],
        *,
        mode: int = 0o600,
    ) -> None:
        """Atomically save a raw JSON mapping."""
        save_raw_json(path, data, mode=mode)
