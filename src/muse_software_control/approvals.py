"""Disk-backed single-use pending approval store with TTL and atomic writes."""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ApprovalError(ValueError):
    """Raised when an approval token is invalid, expired, or already used."""


class ApprovalStore:
    """Atomic JSON store for two-step confirmation of high-risk actions."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def _load_unlocked(self) -> dict[str, dict[str, Any]]:
        if not self.path.exists():
            return {}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return raw
        except (OSError, json.JSONDecodeError):
            pass
        return {}

    def _save_unlocked(self, records: dict[str, dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f"{self.path.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(records, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def _prune_unlocked(self, records: dict[str, dict[str, Any]], now: float) -> bool:
        expired = [k for k, v in records.items() if float(v.get("expires_at_epoch", 0)) <= now]
        for key in expired:
            records.pop(key, None)
        return bool(expired)

    def create(
        self,
        *,
        module: str,
        tool: str,
        action_summary: str,
        risk_reason: str,
        target_app: str | None,
        payload: dict[str, Any],
        ttl_sec: int = 180,
    ) -> dict[str, Any]:
        ttl_sec = max(15, min(int(ttl_sec), 3600))
        now = time.time()
        expires = now + ttl_sec
        approval_id = f"apr_{uuid.uuid4().hex[:16]}"
        record = {
            "approval_id": approval_id,
            "module": module,
            "tool": tool,
            "action_summary": action_summary,
            "risk_reason": risk_reason,
            "target_app": target_app,
            "payload": payload,
            "created_at": datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="seconds"),
            "expires_at": datetime.fromtimestamp(expires, timezone.utc).isoformat(timespec="seconds"),
            "expires_at_epoch": expires,
        }
        with self._lock:
            records = self._load_unlocked()
            self._prune_unlocked(records, now)
            records[approval_id] = record
            self._save_unlocked(records)
        return {
            "status": "confirmation_required",
            "approval_id": approval_id,
            "module": module,
            "tool": tool,
            "target_app": target_app,
            "action_summary": action_summary,
            "risk_reason": risk_reason,
            "expires_at": record["expires_at"],
            "ttl_seconds": ttl_sec,
            "instruction": (
                "This action requires explicit user approval. Show action_summary and risk_reason "
                "to the user, and ONLY after they approve, call confirm_pending_action(approval_id=...). "
                "To abort, call cancel_pending_action(approval_id=...)."
            ),
        }

    def consume(self, approval_id: str) -> dict[str, Any]:
        if not approval_id or not approval_id.startswith("apr_"):
            raise ApprovalError(f"Invalid approval_id format: {approval_id!r}")
        now = time.time()
        with self._lock:
            records = self._load_unlocked()
            pruned = self._prune_unlocked(records, now)
            record = records.pop(approval_id, None)
            if record is None:
                if pruned:
                    self._save_unlocked(records)
                raise ApprovalError(
                    f"Approval {approval_id!r} not found, already consumed, or expired."
                )
            self._save_unlocked(records)
            return record

    def cancel(self, approval_id: str) -> bool:
        now = time.time()
        with self._lock:
            records = self._load_unlocked()
            self._prune_unlocked(records, now)
            removed = records.pop(approval_id, None) is not None
            self._save_unlocked(records)
            return removed

    def list_pending(self) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock:
            records = self._load_unlocked()
            if self._prune_unlocked(records, now):
                self._save_unlocked(records)
            return [
                {
                    "approval_id": v["approval_id"],
                    "module": v["module"],
                    "tool": v["tool"],
                    "target_app": v.get("target_app"),
                    "action_summary": v["action_summary"],
                    "risk_reason": v["risk_reason"],
                    "expires_at": v["expires_at"],
                }
                for v in records.values()
            ]
