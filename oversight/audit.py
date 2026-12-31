import hashlib
import json
import os
import threading
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Sequence, Set, Tuple

from .models import ActionRequest, OversightVerdict, canonical_arguments_sha256

GENESIS_HASH = "0" * 64
MAX_RECENT_READ_BYTES = 524288  # 512 KiB tail read cap to prevent OOM DoS.
MAX_ISSUED_CACHE_SIZE = 10000
MAX_OUTBOX_DRAIN_PER_CALL = 25


class AuditLogger:
    def __init__(
        self, log_path: str = "audit_trail.jsonl", audit_sink: Any = None
    ) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.outbox_path = self.log_path.with_suffix(self.log_path.suffix + ".outbox.jsonl")
        self._audit_sink = audit_sink
        self._lock = threading.Lock()
        self._outbox_lock = threading.Lock()
        self._last_hash = self._load_last_hash()

        # Bounded in-memory cache of issued (scope_id, action_id) pairs so
        # /v1/outcomes cannot spoof arbitrary action IDs.
        self._issued_order: Deque[Tuple[str, str]] = deque()
        self._issued_set: Set[Tuple[str, str]] = set()

        # Cached integrity verification keyed on (file_size, mtime_ns) so
        # dashboard auto-refresh does not re-hash huge logs on every poll.
        self._verify_cache_key: Optional[Tuple[int, int]] = None
        self._verify_cache_valid: bool = True
        self._verify_cache_total: int = 0
        self._verify_cache_by_scope: Dict[str, int] = {}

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

    def _remember_issued(self, scope_id: str, action_id: str) -> None:
        if not scope_id or not action_id:
            return
        pair = (scope_id, action_id)
        if pair in self._issued_set:
            return
        self._issued_set.add(pair)
        self._issued_order.append(pair)
        while len(self._issued_order) > MAX_ISSUED_CACHE_SIZE:
            oldest = self._issued_order.popleft()
            self._issued_set.discard(oldest)

    def has_issued_action(self, scope_id: str, action_id: str) -> bool:
        """Return True if action_id was previously recorded as a decision in scope_id."""
        if not scope_id or not action_id:
            return False
        with self._lock:
            if (scope_id, action_id) in self._issued_set:
                return True
        # Fallback to bounded tail scan across restarts.
        for record in self.read_recent([scope_id], limit=200, max_scan_bytes=MAX_RECENT_READ_BYTES):
            if (
                record.get("event_type") == "decision"
                and record.get("scope_id") == scope_id
                and record.get("action_id") == action_id
            ):
                with self._lock:
                    self._remember_issued(scope_id, action_id)
                return True
        return False

    def check_health(self) -> None:
        """Raise if the audit log directory or file cannot be written."""
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.log_path, "a", encoding="utf-8"):
                pass

    def _enqueue_outbox(self, record: Dict[str, Any]) -> None:
        with self._outbox_lock:
            with open(self.outbox_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")
                f.flush()

    def flush_outbox(self, max_items: int = MAX_OUTBOX_DRAIN_PER_CALL) -> int:
        """Attempt to deliver queued webhook audit records. Returns count delivered."""
        if self._audit_sink is None or not self.outbox_path.exists():
            return 0
        delivered = 0
        with self._outbox_lock:
            if not self.outbox_path.exists() or self.outbox_path.stat().st_size == 0:
                return 0
            with open(self.outbox_path, "r", encoding="utf-8") as f:
                lines = [ln.strip() for ln in f if ln.strip()]
            remaining: List[str] = []
            failed = False
            for idx, raw in enumerate(lines):
                if failed or delivered >= max_items:
                    remaining.append(raw)
                    continue
                try:
                    record = json.loads(raw)
                    self._audit_sink.emit(record)
                    delivered += 1
                except Exception:
                    remaining.extend(lines[idx:])
                    failed = True
                    break
            if remaining:
                tmp_path = self.outbox_path.with_suffix(".tmp")
                with open(tmp_path, "w", encoding="utf-8") as f:
                    for item in remaining:
                        f.write(item + "\n")
                    f.flush()
                os.replace(tmp_path, self.outbox_path)
            else:
                try:
                    self.outbox_path.unlink()
                except OSError:
                    pass
        return delivered

    def outbox_pending_count(self) -> int:
        if not self.outbox_path.exists():
            return 0
        with self._outbox_lock:
            try:
                with open(self.outbox_path, "r", encoding="utf-8") as f:
                    return sum(1 for ln in f if ln.strip())
            except OSError:
                return 0

    def read_recent(
        self,
        scopes: Sequence[str],
        limit: int = 50,
        max_scan_bytes: int = MAX_RECENT_READ_BYTES,
    ) -> List[Dict[str, Any]]:
        """Return newest-first audit records restricted to authorized scopes,
        using a bounded tail read so large logs cannot exhaust memory.
        """
        if not scopes:
            return []
        allowed_scopes = set(scopes)
        bounded = max(1, min(limit, 200))
        with self._lock:
            if not self.log_path.exists() or self.log_path.stat().st_size == 0:
                return []
            with open(self.log_path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                offset = max(0, size - max_scan_bytes)
                f.seek(offset)
                raw_bytes = f.read()
        lines = raw_bytes.decode("utf-8", errors="ignore").splitlines()
        # Drop the potentially truncated first line if we started mid-file.
        if offset > 0 and lines:
            lines = lines[1:]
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

    def cached_chain_status(
        self, scopes: Optional[Sequence[str]] = None
    ) -> Tuple[bool, int]:
        """Return (chain_valid, scoped_record_count) with (size, mtime_ns) caching.

        When `scopes` is provided, the returned count includes ONLY records
        belonging to those scopes (no cross-tenant activity-volume leak).
        """
        with self._lock:
            if not self.log_path.exists() or self.log_path.stat().st_size == 0:
                self._verify_cache_key = (0, 0)
                self._verify_cache_valid = True
                self._verify_cache_total = 0
                self._verify_cache_by_scope = {}
                return True, 0
            st = self.log_path.stat()
            cache_key = (st.st_size, st.st_mtime_ns)
            if self._verify_cache_key != cache_key:
                valid, total, by_scope = _verify_audit_chain_detailed(str(self.log_path))
                self._verify_cache_key = cache_key
                self._verify_cache_valid = valid
                self._verify_cache_total = total
                self._verify_cache_by_scope = by_scope
            if scopes is None:
                return self._verify_cache_valid, self._verify_cache_total
            scoped_count = sum(
                self._verify_cache_by_scope.get(scope, 0) for scope in set(scopes)
            )
            return self._verify_cache_valid, scoped_count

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
            if record.get("event_type") == "decision":
                self._remember_issued(
                    str(record.get("scope_id", "")),
                    str(record.get("action_id", "")),
                )
            # Invalidate integrity cache when file advances; next status call re-checks.
            self._verify_cache_key = None

        if self._audit_sink is not None:
            # Opportunistically drain any previously failed webhook deliveries first.
            if self.outbox_path.exists():
                self.flush_outbox()
            try:
                self._audit_sink.emit(record)
            except Exception:
                # Durably enqueue for retry and keep failing closed.
                self._enqueue_outbox(record)
                raise
        return record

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


def _verify_audit_chain_detailed(log_path: str) -> Tuple[bool, int, Dict[str, int]]:
    path = Path(log_path)
    if not path.exists():
        return True, 0, {}
    expected_prev = GENESIS_HASH
    count = 0
    by_scope: Dict[str, int] = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError:
                return False, count, by_scope
            if not isinstance(record, dict):
                return False, count, by_scope
            recorded_hash = record.pop("record_sha256", None)
            if not isinstance(recorded_hash, str):
                return False, count, by_scope
            if record.get("prev_sha256") != expected_prev:
                return False, count, by_scope
            canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
            computed_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if computed_hash != recorded_hash:
                return False, count, by_scope
            expected_prev = recorded_hash
            count += 1
            scope = record.get("scope_id")
            if isinstance(scope, str) and scope:
                by_scope[scope] = by_scope.get(scope, 0) + 1
    return True, count, by_scope


def verify_audit_chain(log_path: str) -> Tuple[bool, int]:
    """Verify hash-chain integrity of an audit JSONL file.

    Returns (is_valid, record_count).
    """
    valid, count, _ = _verify_audit_chain_detailed(log_path)
    return valid, count
