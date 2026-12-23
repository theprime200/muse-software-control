"""Hot-reloading JSON configuration loader for policy.json and adapters.json."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

PLUGIN_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = PLUGIN_ROOT / "config"
STATE_DIR = PLUGIN_ROOT / "state"
LOGS_DIR = PLUGIN_ROOT / "logs"
SECRETS_DIR = PLUGIN_ROOT / "secrets"
ARTIFACTS_DIR = STATE_DIR / "artifacts"

DEFAULT_POLICY_PATH = CONFIG_DIR / "policy.json"
EXAMPLE_POLICY_PATH = CONFIG_DIR / "policy.example.json"
DEFAULT_ADAPTERS_PATH = CONFIG_DIR / "adapters.json"
EXAMPLE_ADAPTERS_PATH = CONFIG_DIR / "adapters.example.json"
DEFAULT_APPROVALS_PATH = STATE_DIR / "approvals.json"
DEFAULT_RUNNING_ADAPTERS_PATH = STATE_DIR / "running_adapters.json"
DEFAULT_AUDIT_LOG_PATH = LOGS_DIR / "software-control-audit.jsonl"
DEFAULT_KEY_FILE = SECRETS_DIR / "apps.key"


class JsonConfigStore:
    """Thread-safe mtime-cached JSON config loader with example fallback and last-known-good cache."""

    def __init__(self, path: Path, fallback_path: Path | None = None, default_data: dict[str, Any] | None = None) -> None:
        self.path = Path(path)
        self.fallback_path = Path(fallback_path) if fallback_path else None
        self._lock = threading.RLock()
        self._active_path: Path | None = None
        self._mtime_ns: int | None = None
        self._data: dict[str, Any] = dict(default_data or {})
        self.last_error: str | None = None
        self.reload(force=True)

    def _resolve_target(self) -> Path | None:
        if self.path.exists():
            return self.path
        if self.fallback_path and self.fallback_path.exists():
            return self.fallback_path
        return None

    def reload(self, *, force: bool = False) -> dict[str, Any]:
        with self._lock:
            target = self._resolve_target()
            if target is None:
                self.last_error = f"Config file not found: {self.path}"
                return self._data
            try:
                st = target.stat()
            except FileNotFoundError:
                self.last_error = f"Config file not found: {target}"
                return self._data
            if not force and self._active_path == target and self._mtime_ns == st.st_mtime_ns:
                return self._data
            try:
                raw = target.read_text(encoding="utf-8-sig")
                parsed = json.loads(raw)
                if not isinstance(parsed, dict):
                    raise ValueError("Top-level JSON value must be an object.")
                self._data = parsed
                self._active_path = target
                self._mtime_ns = st.st_mtime_ns
                self.last_error = None
            except Exception as exc:
                self.last_error = f"Failed to parse {target}: {exc}"
            return self._data

    def get(self) -> dict[str, Any]:
        return self.reload(force=False)


class PluginConfig:
    """Aggregates policy and adapter configs."""

    def __init__(
        self,
        policy_path: Path | None = None,
        adapters_path: Path | None = None,
        approvals_path: Path | None = None,
        running_adapters_path: Path | None = None,
    ) -> None:
        explicit_policy = policy_path or os.getenv("MUSE_APPS_POLICY_FILE")
        explicit_adapters = adapters_path or os.getenv("MUSE_APPS_ADAPTERS_FILE")
        self.policy_path = Path(explicit_policy or DEFAULT_POLICY_PATH)
        self.adapters_path = Path(explicit_adapters or DEFAULT_ADAPTERS_PATH)
        self.approvals_path = Path(
            approvals_path or os.getenv("MUSE_APPS_APPROVALS_FILE") or DEFAULT_APPROVALS_PATH
        )
        self.running_adapters_path = Path(
            running_adapters_path
            or os.getenv("MUSE_APPS_RUNNING_ADAPTERS_FILE")
            or DEFAULT_RUNNING_ADAPTERS_PATH
        )
        self._policy_store = JsonConfigStore(
            self.policy_path,
            fallback_path=None if explicit_policy else EXAMPLE_POLICY_PATH,
        )
        self._adapters_store = JsonConfigStore(
            self.adapters_path,
            fallback_path=None if explicit_adapters else EXAMPLE_ADAPTERS_PATH,
        )

    @property
    def policy(self) -> dict[str, Any]:
        return self._policy_store.get()

    @property
    def adapters_root(self) -> dict[str, Any]:
        return self._adapters_store.get()

    @property
    def adapters(self) -> dict[str, Any]:
        data = self._adapters_store.get()
        return data.get("adapters", {}) if isinstance(data.get("adapters"), dict) else {}

    @property
    def policy_error(self) -> str | None:
        return self._policy_store.last_error

    @property
    def adapters_error(self) -> str | None:
        return self._adapters_store.last_error

    def allowed_hosts(self) -> list[str]:
        hosts = self.policy.get("allowed_hosts") or [
            "127.0.0.1:18002",
            "localhost:18002",
            "127.0.0.1",
            "localhost",
        ]
        return [str(h) for h in hosts if h]

    def resolve_app_entry(self, exe_or_alias: str) -> tuple[str | None, dict[str, Any] | None]:
        """Match either an alias key (e.g. 'matlab') or executable basename ('matlab.exe')."""
        needle = Path(exe_or_alias).name.strip().lower() if exe_or_alias else ""
        if not needle:
            return None, None
        allowed = self.policy.get("allowed_apps") or {}
        if needle in allowed:
            return needle, allowed[needle]
        for alias, entry in allowed.items():
            if alias.lower() == needle:
                return alias, entry
            exes = [str(e).strip().lower() for e in (entry.get("executables") or [])]
            if needle in exes:
                return alias, entry
        return None, None
