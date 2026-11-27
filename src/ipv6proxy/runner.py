"""Command execution and filesystem abstraction for ipv6proxy."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
import inspect
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any


@dataclass(frozen=True)
class CommandResult:
    """Result returned by executing a system command."""

    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        """Return True if the command exited with code 0."""
        return self.returncode == 0


class CommandExecutionError(RuntimeError):
    """Raised when a command exits non-zero and check=True was requested."""

    def __init__(self, cmd: Sequence[str], result: CommandResult) -> None:
        self.cmd = [str(part) for part in cmd]
        self.result = result
        detail = result.stderr.strip() or result.stdout.strip() or f"exit code {result.returncode}"
        super().__init__(f"Command {self.cmd!r} failed ({result.returncode}): {detail}")


class CommandRunner(ABC):
    """Abstract interface for running system commands and touching OS files."""

    @abstractmethod
    def run(
        self,
        cmd: Sequence[str],
        *,
        input_text: str | None = None,
        timeout: float = 30.0,
        check: bool = False,
        env: Mapping[str, str] | None = None,
    ) -> CommandResult:
        """Execute a command and return its captured CommandResult."""

    @abstractmethod
    def which(self, binary: str) -> str | None:
        """Locate an executable on PATH, or return None if unavailable."""

    @abstractmethod
    def read_text(self, path: str | Path) -> str:
        """Read a UTF-8 text file."""

    @abstractmethod
    def write_text(self, path: str | Path, content: str, *, mode: int | None = None) -> None:
        """Write a UTF-8 text file with LF line endings and optional POSIX mode."""

    @abstractmethod
    def path_exists(self, path: str | Path) -> bool:
        """Return True if the given file or directory exists."""

    @abstractmethod
    def remove_file(self, path: str | Path) -> bool:
        """Remove a file if present; return True if removed, False if absent."""


class SubprocessRunner(CommandRunner):
    """Real OS implementation backed by subprocess, shutil, and pathlib."""

    def run(
        self,
        cmd: Sequence[str],
        *,
        input_text: str | None = None,
        timeout: float = 30.0,
        check: bool = False,
        env: Mapping[str, str] | None = None,
    ) -> CommandResult:
        cmd_list = [str(part) for part in cmd]
        completed = subprocess.run(
            cmd_list,
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            input=input_text,
            timeout=timeout,
            env=dict(env) if env is not None else None,
        )
        result = CommandResult(
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
        )
        if check and not result.ok:
            raise CommandExecutionError(cmd_list, result)
        return result

    def which(self, binary: str) -> str | None:
        return shutil.which(binary)

    def read_text(self, path: str | Path) -> str:
        return Path(path).read_text(encoding="utf-8")

    def write_text(self, path: str | Path, content: str, *, mode: int | None = None) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        if mode is not None and os.name == "posix":
            os.chmod(target, mode)

    def path_exists(self, path: str | Path) -> bool:
        return Path(path).exists()

    def remove_file(self, path: str | Path) -> bool:
        target = Path(path)
        try:
            target.unlink()
            return True
        except FileNotFoundError:
            return False


class FakeRunner(CommandRunner):
    """Deterministic in-memory CommandRunner for cross-platform unit tests."""

    def __init__(
        self,
        *,
        binaries: Iterable[str] = (),
        files: Mapping[str, str] | None = None,
        handler: Callable[..., CommandResult] | None = None,
        default_result: CommandResult | None = None,
    ) -> None:
        self.commands: list[tuple[list[str], str | None]] = []
        self.files: dict[str, str] = {
            self._norm(path): content for path, content in (files or {}).items()
        }
        self.file_modes: dict[str, int] = {}
        self.binaries: set[str] = set(binaries)
        self.handler = handler
        self.default_result = default_result or CommandResult(
            returncode=0, stdout="", stderr=""
        )
        self._queued: deque[CommandResult | Exception] = deque()
        self._patterns: list[
            tuple[tuple[str, ...], CommandResult | Callable[..., CommandResult]]
        ] = []

    @staticmethod
    def _norm(path: str | Path) -> str:
        return Path(path).as_posix()

    @staticmethod
    def _invoke_callback(
        callback: Callable[..., CommandResult],
        cmd_list: list[str],
        input_text: str | None,
        env: Mapping[str, str] | None,
    ) -> CommandResult:
        sig = inspect.signature(callback)
        params = [
            p
            for p in sig.parameters.values()
            if p.kind
            in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        has_varargs = any(
            p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values()
        )
        if has_varargs or len(params) >= 3:
            return callback(cmd_list, input_text, env)
        if len(params) == 2:
            return callback(cmd_list, input_text)
        if len(params) == 1:
            return callback(cmd_list)
        return callback()

    def queue_result(self, result: CommandResult | Exception) -> None:
        """Append a single queued result or exception to return on next run()."""
        self._queued.append(result)

    def queue_results(self, *results: CommandResult | Exception) -> None:
        """Append multiple queued results or exceptions in FIFO order."""
        self._queued.extend(results)

    def add_response(
        self,
        prefix: Sequence[str],
        response: CommandResult | Callable[..., CommandResult],
    ) -> None:
        """Register a deterministic response for commands starting with prefix."""
        self._patterns.append((tuple(str(part) for part in prefix), response))

    def run(
        self,
        cmd: Sequence[str],
        *,
        input_text: str | None = None,
        timeout: float = 30.0,
        check: bool = False,
        env: Mapping[str, str] | None = None,
    ) -> CommandResult:
        del timeout  # Unused in deterministic in-memory execution.
        cmd_list = [str(part) for part in cmd]
        self.commands.append((cmd_list, input_text))

        result: CommandResult | None = None
        if self._queued:
            queued_item = self._queued.popleft()
            if isinstance(queued_item, Exception):
                raise queued_item
            result = queued_item
        else:
            matched: tuple[int, Any] | None = None
            for prefix, response in self._patterns:
                if len(cmd_list) >= len(prefix) and tuple(cmd_list[: len(prefix)]) == prefix:
                    if matched is None or len(prefix) >= matched[0]:
                        matched = (len(prefix), response)
            if matched is not None:
                response_obj = matched[1]
                result = (
                    self._invoke_callback(response_obj, cmd_list, input_text, env)
                    if callable(response_obj)
                    else response_obj
                )
            elif self.handler is not None:
                result = self._invoke_callback(self.handler, cmd_list, input_text, env)
            else:
                result = self.default_result

        if check and not result.ok:
            raise CommandExecutionError(cmd_list, result)
        return result

    def which(self, binary: str) -> str | None:
        if binary in self.binaries:
            return binary if "/" in binary else f"/usr/bin/{binary}"
        return None

    def read_text(self, path: str | Path) -> str:
        key = self._norm(path)
        if key not in self.files:
            raise FileNotFoundError(key)
        return self.files[key]

    def write_text(self, path: str | Path, content: str, *, mode: int | None = None) -> None:
        key = self._norm(path)
        self.files[key] = content
        if mode is not None:
            self.file_modes[key] = mode

    def path_exists(self, path: str | Path) -> bool:
        key = self._norm(path)
        if key in self.files:
            return True
        prefix = key.rstrip("/") + "/"
        return any(existing.startswith(prefix) for existing in self.files)

    def remove_file(self, path: str | Path) -> bool:
        key = self._norm(path)
        if key in self.files:
            del self.files[key]
            self.file_modes.pop(key, None)
            return True
        return False
