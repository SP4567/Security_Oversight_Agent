import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence
from uuid import uuid4

from .models import ActionRequest, OversightVerdict, canonical_arguments_sha256

DEFAULT_APPROVAL_TTL_SECONDS = 900  # 15 minutes


class ApprovalError(Exception):
    """Base error for approval workflow failures."""


class ApprovalNotFoundError(ApprovalError):
    """Raised when an approval record does not exist in the caller's scope."""


class ApprovalConflictError(ApprovalError):
    """Raised when an approval state transition is invalid or expired."""


class InvalidApprovalTokenError(ApprovalError):
    """Raised when an approval token is invalid, expired, mismatched, or replayed."""


def _utc_iso(epoch_seconds: float) -> str:
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).isoformat()


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def _resolve_signing_key(signing_secret: Optional[str]) -> bytes:
    raw = signing_secret
    if raw is None:
        raw = os.getenv("SECURITY_OVERSIGHT_APPROVAL_SECRET", "")
    if raw:
        if len(raw) < 32:
            raise ValueError(
                "SECURITY_OVERSIGHT_APPROVAL_SECRET must be at least 32 characters."
            )
        return hashlib.sha256(raw.encode("utf-8")).digest()
    # Ephemeral per-process CSPRNG key: restarts safely invalidate unconsumed tokens.
    return secrets.token_bytes(32)


class ApprovalStore:
    """Persists HITL approval requests and issues single-use signed approval tokens."""

    def __init__(
        self,
        database_path: str = "oversight_state.sqlite3",
        signing_secret: Optional[str] = None,
        default_ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
        redactor: Optional[Callable[[Any], Any]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self.database_path = Path(database_path)
        if str(self.database_path) == ":memory:":
            raise ValueError("Use a file-backed database so approvals persist.")
        if default_ttl_seconds < 1:
            raise ValueError("default_ttl_seconds must be a positive integer.")
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._signing_key = _resolve_signing_key(signing_secret)
        self.default_ttl_seconds = default_ttl_seconds
        self._redactor = redactor or (lambda v: v)
        self._clock = clock or time.time
        self._initialize()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(str(self.database_path), timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connection() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA busy_timeout=10000")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS approval_requests (
                    approval_id TEXT PRIMARY KEY,
                    action_id TEXT NOT NULL,
                    scope_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    arguments_sha256 TEXT NOT NULL,
                    redacted_arguments_json TEXT NOT NULL,
                    redacted_user_goal TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    matched_rules_json TEXT NOT NULL,
                    tainted_inputs_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    decided_at REAL,
                    reviewer_id TEXT,
                    reviewer_note TEXT,
                    claimed_at REAL,
                    approval_token_sha256 TEXT,
                    consumed_at REAL
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_approvals_scope_status
                ON approval_requests (scope_id, status, expires_at)
                """
            )

    def check_health(self) -> None:
        with self._connection() as connection:
            connection.execute("SELECT 1 FROM approval_requests LIMIT 1").fetchall()

    def _row_to_public_dict(self, row: sqlite3.Row, now: float) -> Dict[str, Any]:
        status = row["status"]
        if status in ("pending", "approved", "claimed") and row["expires_at"] <= now:
            status = "expired"
        return {
            "approval_id": row["approval_id"],
            "action_id": row["action_id"],
            "scope_id": row["scope_id"],
            "session_id": row["session_id"],
            "agent_id": row["agent_id"],
            "tool_name": row["tool_name"],
            "action_type": row["action_type"],
            "arguments_sha256": row["arguments_sha256"],
            "arguments": json.loads(row["redacted_arguments_json"]),
            "user_goal": row["redacted_user_goal"],
            "reason": row["reason"],
            "risk_level": row["risk_level"],
            "matched_rules": json.loads(row["matched_rules_json"]),
            "tainted_inputs": json.loads(row["tainted_inputs_json"]),
            "status": status,
            "created_at": _utc_iso(row["created_at"]),
            "expires_at": _utc_iso(row["expires_at"]),
            "decided_at": _utc_iso(row["decided_at"]) if row["decided_at"] else None,
            "reviewer_id": row["reviewer_id"],
            "reviewer_note": row["reviewer_note"],
            "claimed_at": _utc_iso(row["claimed_at"]) if row["claimed_at"] else None,
            "consumed_at": _utc_iso(row["consumed_at"]) if row["consumed_at"] else None,
        }

    def create_request(
        self,
        action: ActionRequest,
        verdict: OversightVerdict,
        ttl_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        now = self._clock()
        ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl_seconds
        if ttl < 1:
            raise ValueError("ttl_seconds must be a positive integer.")
        approval_id = str(uuid4())
        expires_at = now + ttl
        args_hash = canonical_arguments_sha256(action.arguments)
        redacted_args = self._redactor(action.arguments)
        redacted_goal = str(self._redactor(action.user_goal))
        redacted_tainted = self._redactor(verdict.tainted_inputs)

        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO approval_requests (
                    approval_id, action_id, scope_id, session_id, agent_id,
                    tool_name, action_type, arguments_sha256,
                    redacted_arguments_json, redacted_user_goal,
                    reason, risk_level, matched_rules_json, tainted_inputs_json,
                    status, created_at, expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (
                    approval_id,
                    action.action_id,
                    action.scope_id,
                    action.session_id,
                    action.agent_id,
                    action.tool_name,
                    action.action_type,
                    args_hash,
                    json.dumps(redacted_args, sort_keys=True, default=str),
                    redacted_goal,
                    verdict.reason,
                    verdict.risk_level.value,
                    json.dumps(verdict.matched_rules),
                    json.dumps(redacted_tainted),
                    now,
                    expires_at,
                ),
            )
        return {
            "approval_id": approval_id,
            "action_id": action.action_id,
            "expires_at": _utc_iso(expires_at),
            "status": "pending",
        }

    def list_requests(
        self,
        scopes: Sequence[str],
        status: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        if not scopes:
            return []
        bounded_limit = max(1, min(limit, 100))
        now = self._clock()
        placeholders = ",".join("?" for _ in scopes)
        params: List[Any] = list(scopes)
        query = f"""
            SELECT * FROM approval_requests
            WHERE scope_id IN ({placeholders})
        """
        if status == "expired":
            query += " AND status IN ('pending', 'approved', 'claimed') AND expires_at <= ?"
            params.append(now)
        elif status in ("pending", "approved", "claimed"):
            query += " AND status = ? AND expires_at > ?"
            params.extend([status, now])
        elif status in ("denied", "consumed"):
            query += " AND status = ?"
            params.append(status)
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(bounded_limit)

        with self._connection() as connection:
            rows = connection.execute(query, params).fetchall()
        return [self._row_to_public_dict(row, now) for row in rows]

    def get_request(self, approval_id: str, scopes: Sequence[str]) -> Dict[str, Any]:
        if not scopes:
            raise ApprovalNotFoundError("Approval request not found.")
        now = self._clock()
        placeholders = ",".join("?" for _ in scopes)
        with self._connection() as connection:
            row = connection.execute(
                f"""
                SELECT * FROM approval_requests
                WHERE approval_id = ? AND scope_id IN ({placeholders})
                """,
                (approval_id, *scopes),
            ).fetchone()
        if row is None:
            raise ApprovalNotFoundError("Approval request not found.")
        return self._row_to_public_dict(row, now)

    def decide_request(
        self,
        approval_id: str,
        scopes: Sequence[str],
        reviewer_id: str,
        decision: str,
        note: str = "",
    ) -> Dict[str, Any]:
        if decision not in ("approve", "deny"):
            raise ValueError("decision must be 'approve' or 'deny'.")
        if not scopes:
            raise ApprovalNotFoundError("Approval request not found.")
        new_status = "approved" if decision == "approve" else "denied"
        redacted_note = str(self._redactor(note))[:1024]
        now = self._clock()
        placeholders = ",".join("?" for _ in scopes)

        with self._connection() as connection:
            row = connection.execute(
                f"""
                SELECT * FROM approval_requests
                WHERE approval_id = ? AND scope_id IN ({placeholders})
                """,
                (approval_id, *scopes),
            ).fetchone()
            if row is None:
                raise ApprovalNotFoundError("Approval request not found.")
            if row["status"] != "pending":
                raise ApprovalConflictError(
                    f"Approval request is already '{row['status']}'."
                )
            if row["expires_at"] <= now:
                raise ApprovalConflictError("Approval request has expired.")

            cursor = connection.execute(
                """
                UPDATE approval_requests
                SET status = ?, decided_at = ?, reviewer_id = ?, reviewer_note = ?
                WHERE approval_id = ? AND status = 'pending' AND expires_at > ?
                """,
                (new_status, now, reviewer_id, redacted_note, approval_id, now),
            )
            if cursor.rowcount != 1:
                raise ApprovalConflictError(
                    "Approval request could not be updated concurrently."
                )
            updated = connection.execute(
                "SELECT * FROM approval_requests WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        return self._row_to_public_dict(updated, now)

    def _sign_token(self, payload: Dict[str, Any]) -> str:
        canonical = json.dumps(
            payload, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        sig = hmac.new(self._signing_key, canonical, hashlib.sha256).hexdigest()
        return f"{_b64u_encode(canonical)}.{sig}"

    def _verify_token_signature(self, token: str) -> Dict[str, Any]:
        parts = token.split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise InvalidApprovalTokenError("Malformed approval token.")
        try:
            canonical = _b64u_decode(parts[0])
            expected_sig = hmac.new(
                self._signing_key, canonical, hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(parts[1], expected_sig):
                raise InvalidApprovalTokenError("Invalid approval token signature.")
            payload = json.loads(canonical.decode("utf-8"))
        except InvalidApprovalTokenError:
            raise
        except (ValueError, UnicodeDecodeError) as exc:
            raise InvalidApprovalTokenError("Malformed approval token.") from exc
        if not isinstance(payload, dict) or payload.get("v") != 1:
            raise InvalidApprovalTokenError("Unsupported approval token version.")
        return payload

    def claim_token(self, approval_id: str, scope_id: str) -> Dict[str, Any]:
        """Atomically transition an approved request to claimed and return its
        single-use signed approval token exactly once.
        """
        now = self._clock()
        nonce = secrets.token_urlsafe(24)

        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT * FROM approval_requests
                WHERE approval_id = ? AND scope_id = ?
                """,
                (approval_id, scope_id),
            ).fetchone()
            if row is None:
                raise ApprovalNotFoundError("Approval request not found.")
            if row["status"] != "approved":
                raise ApprovalConflictError(
                    f"Approval request cannot be claimed in status '{row['status']}'."
                )
            if row["expires_at"] <= now:
                raise ApprovalConflictError("Approval request has expired.")

            payload = {
                "v": 1,
                "approval_id": row["approval_id"],
                "action_id": row["action_id"],
                "scope_id": row["scope_id"],
                "tool_name": row["tool_name"],
                "action_type": row["action_type"],
                "arguments_sha256": row["arguments_sha256"],
                "nonce": nonce,
                "exp": float(row["expires_at"]),
            }
            token = self._sign_token(payload)
            token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()

            cursor = connection.execute(
                """
                UPDATE approval_requests
                SET status = 'claimed', claimed_at = ?, approval_token_sha256 = ?
                WHERE approval_id = ? AND scope_id = ? AND status = 'approved'
                    AND expires_at > ?
                """,
                (now, token_hash, approval_id, scope_id, now),
            )
            if cursor.rowcount != 1:
                raise ApprovalConflictError(
                    "Approval token was already claimed or expired."
                )

        return {
            "approval_id": row["approval_id"],
            "action_id": row["action_id"],
            "approval_token": token,
            "expires_at": _utc_iso(row["expires_at"]),
        }

    def verify_and_consume_token(
        self, token: str, action: ActionRequest
    ) -> Dict[str, Any]:
        """Verify signature, expiry, scope, exact action binding, and atomically
        consume the single-use token.
        """
        payload = self._verify_token_signature(token)
        now = self._clock()
        exp = payload.get("exp")
        if not isinstance(exp, (int, float)) or exp <= now:
            raise InvalidApprovalTokenError("Approval token has expired.")

        args_hash = canonical_arguments_sha256(action.arguments)
        if (
            payload.get("scope_id") != action.scope_id
            or payload.get("tool_name") != action.tool_name
            or payload.get("action_type") != action.action_type
            or payload.get("arguments_sha256") != args_hash
        ):
            raise InvalidApprovalTokenError(
                "Approval token does not match the exact approved action and arguments."
            )

        approval_id = payload.get("approval_id")
        if not isinstance(approval_id, str) or not approval_id:
            raise InvalidApprovalTokenError("Approval token missing approval_id.")
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()

        with self._connection() as connection:
            cursor = connection.execute(
                """
                UPDATE approval_requests
                SET status = 'consumed', consumed_at = ?
                WHERE approval_id = ?
                    AND scope_id = ?
                    AND tool_name = ?
                    AND action_type = ?
                    AND arguments_sha256 = ?
                    AND status = 'claimed'
                    AND approval_token_sha256 = ?
                    AND consumed_at IS NULL
                    AND expires_at > ?
                """,
                (
                    now,
                    approval_id,
                    action.scope_id,
                    action.tool_name,
                    action.action_type,
                    args_hash,
                    token_hash,
                    now,
                ),
            )
            if cursor.rowcount != 1:
                raise InvalidApprovalTokenError(
                    "Approval token is invalid, expired, or already consumed."
                )
            row = connection.execute(
                "SELECT * FROM approval_requests WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        return self._row_to_public_dict(row, now)
