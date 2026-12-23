"""Structured JSONL audit logger with secret redaction, rotation, and recent query."""

from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|secret|token|api[-_]?key|authorization|cookie|credential)",
    re.IGNORECASE,
)


def new_request_id() -> str:
    return f"req_{uuid.uuid4().hex[:12]}"


def redact_value(value: Any, *, max_chars: int = 400, depth: int = 0) -> Any:
    """Recursively redact sensitive fields and truncate overly long strings/blobs."""
    if depth > 6:
        return "<nested>"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            ks = str(k)
            if _SENSITIVE_KEY_RE.search(ks):
                out[ks] = "***REDACTED***"
            else:
                out[ks] = redact_value(v, max_chars=max_chars, depth=depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        if len(value) > 40:
            head = [redact_value(i, max_chars=max_chars, depth=depth + 1) for i in value[:40]]
            head.append(f"...(+{len(value) - 40} items)")
            return head
        return [redact_value(i, max_chars=max_chars, depth=depth + 1) for i in value]
    if isinstance(value, bytes):
        return f"<bytes len={len(value)}>"
    if isinstance(value, str):
        # Also catch inline Bearer tokens.
        cleaned = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._\-+/=]{8,}", r"\1***REDACTED***", value)
        if len(cleaned) > max_chars:
            return cleaned[:max_chars] + f"...(len={len(cleaned)})"
        return cleaned
    return value


class AuditLogger:
    """Thread-safe JSONL audit log with size-based rotation."""

    def __init__(
        self,
        log_path: str | Path,
        *,
        max_bytes: int = 10 * 1024 * 1024,
        backup_count: int = 5,
        max_arg_preview_chars: int = 400,
    ) -> None:
        self.log_path = Path(log_path)
        self.max_bytes = max(65536, int(max_bytes))
        self.backup_count = max(1, int(backup_count))
        self.max_arg_preview_chars = max(80, int(max_arg_preview_chars))
        self._lock = threading.RLock()

    def _rotate_if_needed(self) -> None:
        try:
            if not self.log_path.exists() or self.log_path.stat().st_size < self.max_bytes:
                return
        except OSError:
            return
        for idx in range(self.backup_count - 1, 0, -1):
            src = self.log_path.with_name(f"{self.log_path.name}.{idx}")
            dst = self.log_path.with_name(f"{self.log_path.name}.{idx + 1}")
            if src.exists():
                try:
                    os.replace(src, dst)
                except OSError:
                    pass
        first = self.log_path.with_name(f"{self.log_path.name}.1")
        try:
            os.replace(self.log_path, first)
        except OSError:
            pass

    def record(
        self,
        *,
        module: str,
        tool: str,
        decision: str,
        ok: bool,
        target_app: str | None = None,
        risk_reason: str | None = None,
        args: Any = None,
        duration_ms: float | None = None,
        error: str | None = None,
        request_id: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "request_id": request_id or new_request_id(),
            "module": module,
            "tool": tool,
            "target_app": target_app,
            "decision": decision,
            "risk_reason": risk_reason,
            "args_preview": redact_value(args, max_chars=self.max_arg_preview_chars),
            "duration_ms": round(duration_ms, 2) if duration_ms is not None else None,
            "ok": bool(ok),
            "error": redact_value(error, max_chars=600) if error else None,
        }
        if extra:
            entry["extra"] = redact_value(extra, max_chars=self.max_arg_preview_chars)
        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            self._rotate_if_needed()
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
        return entry

    def read_recent(
        self,
        *,
        limit: int = 20,
        module: str | None = None,
        decision: str | None = None,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        with self._lock:
            if not self.log_path.exists():
                return []
            try:
                lines = self.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                return []
        results: list[dict[str, Any]] = []
        for raw in reversed(lines):
            if not raw.strip():
                continue
            try:
                item = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if module and item.get("module") != module:
                continue
            if decision and item.get("decision") != decision:
                continue
            results.append(item)
            if len(results) >= limit:
                break
        return results


class Timer:
    """Simple monotonic elapsed timer in milliseconds."""

    def __init__(self) -> None:
        self._start = time.perf_counter()

    def elapsed_ms(self) -> float:
        return (time.perf_counter() - self._start) * 1000.0
