import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

from .models import ActionRequest, OversightVerdict, canonical_arguments_sha256

GENESIS_HASH = "0" * 64


class AuditLogger:
    def __init__(
        self, log_path: str = "audit_trail.jsonl", audit_sink: Any = None
    ) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._audit_sink = audit_sink
        self._lock = threading.Lock()
        self._last_hash = self._load_last_hash()

    def _load_last_hash(self) -> str:
        if not self.log_path.exists() or self.log_path.stat().st_size == 0:
            return GENESIS_HASH
        try:
            with open(self.log_path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                read_size = min(size, 65536)
                f.seek(size - read_size)
                lines = f.read().decode("utf-8", errors="ignore").splitlines()
            for raw_line in reversed(lines):
                raw_line = raw_line.strip()
                if not raw_line:
                    continue
                record = json.loads(raw_line)
                if isinstance(record, dict) and isinstance(
                    record.get("record_sha256"), str
                ):
                    return record["record_sha256"]
                return hashlib.sha256(raw_line.encode("utf-8")).hexdigest()
        except (OSError, ValueError):
            return GENESIS_HASH
        return GENESIS_HASH

    def check_health(self) -> None:
        """Raise if the audit log directory or file cannot be written."""
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.log_path, "a", encoding="utf-8"):
                pass

    def _append_record(self, base_record: Dict[str, Any]) -> dict:
        with self._lock:
            record = dict(base_record)
            record["prev_sha256"] = self._last_hash
            canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
            record_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            record["record_sha256"] = record_hash

            line = json.dumps(record, sort_keys=True) + "\n"
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
            self._last_hash = record_hash
        if self._audit_sink is not None:
            self._audit_sink.emit(record)
        return record

    def read_recent(
        self, scopes: Sequence[str], limit: int = 50
    ) -> List[Dict[str, Any]]:
        """Return newest-first audit records restricted to authorized scopes."""
        if not scopes:
            return []
        allowed_scopes = set(scopes)
        bounded = max(1, min(limit, 200))
        with self._lock:
            if not self.log_path.exists() or self.log_path.stat().st_size == 0:
                return []
            with open(self.log_path, "r", encoding="utf-8") as f:
                lines = f.read().splitlines()
        results: List[Dict[str, Any]] = []
        for raw in reversed(lines):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if not isinstance(record, dict):
                continue
            if record.get("scope_id") in allowed_scopes:
                results.append(record)
                if len(results) >= bounded:
                    break
        return results

    def log(self, action: ActionRequest, verdict: OversightVerdict) -> dict:
        record = {
            "event_type": "decision",
            "timestamp": verdict.timestamp,
            "action_id": action.action_id,
            "scope_id": action.scope_id,
            "session_id": action.session_id,
            "agent_id": action.agent_id,
            "tool_name": action.tool_name,
            "action_type": action.action_type,
            "arguments_sha256": canonical_arguments_sha256(action.arguments),
            "decision": verdict.decision.value,
            "risk_level": verdict.risk_level.value,
            "evaluated_by": verdict.evaluated_by,
            "reason": verdict.reason,
            "matched_rules": verdict.matched_rules,
            "tainted_inputs": verdict.tainted_inputs,
        }
        if verdict.approval_id:
            record["approval_id"] = verdict.approval_id
        return self._append_record(record)

    def log_event(self, event_type: str, details: Dict[str, Any]) -> dict:
        record = {
            "event_type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **details,
        }
        return self._append_record(record)

    def log_approval_event(
        self,
        event_type: str,
        approval_id: str,
        action_id: str,
        scope_id: str,
        actor_id: str,
        status: str,
        tool_name: str,
        note: str = "",
    ) -> dict:
        return self.log_event(
            event_type,
            {
                "approval_id": approval_id,
                "action_id": action_id,
                "scope_id": scope_id,
                "actor_id": actor_id,
                "status": status,
                "tool_name": tool_name,
                "note": note,
            },
        )

    def log_execution_outcome(
        self,
        scope_id: str,
        action_id: str,
        session_id: str,
        agent_id: str,
        tool_name: str,
        status: str,
        error_summary: str = "",
        duration_ms: Any = None,
    ) -> dict:
        record: Dict[str, Any] = {
            "scope_id": scope_id,
            "action_id": action_id,
            "session_id": session_id,
            "agent_id": agent_id,
            "tool_name": tool_name,
            "status": status,
            "error_summary": error_summary,
        }
        if duration_ms is not None:
            record["duration_ms"] = duration_ms
        return self.log_event("execution_outcome", record)


def verify_audit_chain(log_path: str) -> Tuple[bool, int]:
    """Verify hash-chain integrity of an audit JSONL file.

    Returns (is_valid, record_count).
    """
    path = Path(log_path)
    if not path.exists():
        return True, 0
    expected_prev = GENESIS_HASH
    count = 0
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError:
                return False, count
            if not isinstance(record, dict):
                return False, count
            recorded_hash = record.pop("record_sha256", None)
            if not isinstance(recorded_hash, str):
                return False, count
            if record.get("prev_sha256") != expected_prev:
                return False, count
            canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
            computed_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if computed_hash != recorded_hash:
                return False, count
            expected_prev = recorded_hash
            count += 1
    return True, count
