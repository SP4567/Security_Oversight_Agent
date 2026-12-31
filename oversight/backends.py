import hashlib
import hmac
import json
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Protocol, Sequence
from urllib.parse import urlparse
from uuid import uuid4

import httpx

from .approvals import (
    ApprovalConflictError,
    ApprovalNotFoundError,
    DEFAULT_APPROVAL_TTL_SECONDS,
    InvalidApprovalTokenError,
    _b64u_decode,
    _b64u_encode,
    _resolve_signing_key,
    _utc_iso,
)
from .models import ActionRequest, OversightVerdict, TrustLevel, canonical_arguments_sha256

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

REDIS_RATE_LIMIT_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
local current = redis.call('ZCARD', key)
if current >= limit then
    return 0
end
redis.call('ZADD', key, now, member)
redis.call('EXPIRE', key, math.ceil(window) + 1)
return 1
"""


class RateLimiterBackend(Protocol):
    def allow(self, key: str, limit: int, window_seconds: float = 60.0) -> bool: ...


class AuditSink(Protocol):
    def emit(self, record: Dict[str, Any]) -> None: ...


class RedisRateLimiter:
    """Distributed sliding-window rate limiter using Redis sorted sets.

    Fails closed (returns False) if Redis is unreachable so multi-replica
    deployments never silently bypass quotas during an outage.
    """

    def __init__(
        self,
        redis_url: Optional[str] = None,
        client: Any = None,
        key_prefix: str = "oversight:rl:",
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        if client is not None:
            self._client = client
        elif redis_url:
            try:
                import redis  # type: ignore
            except ImportError as exc:
                raise RuntimeError(
                    "Install optional extra 'security-oversight-agent[redis]' "
                    "to use RedisRateLimiter."
                ) from exc
            self._client = redis.Redis.from_url(redis_url, socket_timeout=2.0)
        else:
            raise ValueError("Provide either redis_url or client.")
        self.key_prefix = key_prefix
        self._clock = clock or time.time

    def allow(self, key: str, limit: int, window_seconds: float = 60.0) -> bool:
        if limit < 1:
            return False
        now = self._clock()
        member = f"{now}:{secrets.token_hex(6)}"
        full_key = f"{self.key_prefix}{key}"
        try:
            allowed = self._client.eval(
                REDIS_RATE_LIMIT_LUA,
                1,
                full_key,
                now,
                window_seconds,
                limit,
                member,
            )
            return int(allowed) == 1
        except Exception:
            # Fail closed on Redis errors or timeouts.
            return False

    def check_health(self) -> None:
        if not self._client.ping():
            raise RuntimeError("Redis ping failed.")


class WebhookAuditSink:
    """Ships hash-chained audit records to an immutable remote SIEM/webhook endpoint.

    Enforces HTTPS for non-loopback endpoints and attaches an HMAC-SHA256
    signature header (`X-Oversight-Signature: sha256=<hex>`) when a signing
    secret is configured.
    """

    def __init__(
        self,
        url: str,
        signing_secret: Optional[str] = None,
        timeout: float = 5.0,
        allow_insecure_http: bool = False,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme.lower() != "https":
            if not (
                parsed.scheme.lower() == "http"
                and (allow_insecure_http or host in LOOPBACK_HOSTS)
            ):
                raise ValueError(
                    "Audit webhook URL must use HTTPS for non-loopback hosts."
                )
        if signing_secret is not None and signing_secret != "" and len(signing_secret) < 32:
            raise ValueError("Audit webhook signing_secret must be at least 32 characters.")
        self.url = url
        self._signing_secret = signing_secret.encode("utf-8") if signing_secret else None
        self._client = httpx.Client(timeout=timeout, transport=transport)

    def close(self) -> None:
        self._client.close()

    def emit(self, record: Dict[str, Any]) -> None:
        body = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self._signing_secret:
            sig = hmac.new(self._signing_secret, body, hashlib.sha256).hexdigest()
            headers["X-Oversight-Signature"] = f"sha256={sig}"
        response = self._client.post(self.url, content=body, headers=headers)
        response.raise_for_status()


def _open_psycopg_conn(database_url: str, connector: Optional[Callable[[], Any]]):
    if connector is not None:
        return connector()
    try:
        import psycopg  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "Install optional extra 'security-oversight-agent[postgres]' "
            "to use PostgreSQL storage backends."
        ) from exc
    return psycopg.connect(database_url)


class PostgresProvenanceStore:
    """Multi-instance PostgreSQL backend matching ProvenanceTracker's contract."""

    def __init__(
        self,
        database_url: str = "",
        connector: Optional[Callable[[], Any]] = None,
    ) -> None:
        if not database_url and connector is None:
            raise ValueError("Provide database_url or connector.")
        self.database_url = database_url
        self._connector = connector
        self._initialize()

    def _connect(self):
        return _open_psycopg_conn(self.database_url, self._connector)

    def _initialize(self) -> None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS artifact_provenance (
                        scope_id TEXT NOT NULL,
                        artifact_id TEXT NOT NULL,
                        trust_level TEXT NOT NULL,
                        contains_sensitive_data BOOLEAN NOT NULL DEFAULT FALSE,
                        PRIMARY KEY (scope_id, artifact_id)
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS session_activity (
                        scope_id TEXT NOT NULL,
                        session_id TEXT NOT NULL,
                        read_sensitive_data BOOLEAN NOT NULL DEFAULT FALSE,
                        processed_untrusted_content BOOLEAN NOT NULL DEFAULT FALSE,
                        PRIMARY KEY (scope_id, session_id)
                    )
                    """
                )
            conn.commit()

    def check_health(self) -> None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()

    def record_artifact(
        self,
        scope_id: str,
        artifact_id: str,
        trust_level: TrustLevel,
        contains_sensitive_data: bool = False,
        session_id: str = "",
    ) -> None:
        normalized_scope = scope_id.strip()
        normalized_artifact = artifact_id.strip()
        if not normalized_scope or not normalized_artifact:
            raise ValueError("scope_id and artifact_id must be non-empty.")

        trust_rank = {
            TrustLevel.TRUSTED: 0,
            TrustLevel.USER: 1,
            TrustLevel.UNTRUSTED: 2,
        }
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT trust_level, contains_sensitive_data
                    FROM artifact_provenance
                    WHERE scope_id = %s AND artifact_id = %s
                    FOR UPDATE
                    """,
                    (normalized_scope, normalized_artifact),
                )
                existing = cur.fetchone()
                effective_trust = trust_level
                effective_sensitive = contains_sensitive_data
                if existing is not None:
                    prev_trust, prev_sensitive = existing[0], bool(existing[1])
                    if trust_rank[TrustLevel(prev_trust)] > trust_rank[trust_level]:
                        effective_trust = TrustLevel(prev_trust)
                    effective_sensitive = effective_sensitive or prev_sensitive

                cur.execute(
                    """
                    INSERT INTO artifact_provenance
                        (scope_id, artifact_id, trust_level, contains_sensitive_data)
                    VALUES (%s, %s, %s, %s)
                    ON CONFLICT (scope_id, artifact_id) DO UPDATE SET
                        trust_level = EXCLUDED.trust_level,
                        contains_sensitive_data = EXCLUDED.contains_sensitive_data
                    """,
                    (
                        normalized_scope,
                        normalized_artifact,
                        effective_trust.value,
                        effective_sensitive,
                    ),
                )
                if session_id and (
                    effective_trust == TrustLevel.UNTRUSTED or effective_sensitive
                ):
                    cur.execute(
                        """
                        INSERT INTO session_activity
                            (scope_id, session_id, read_sensitive_data, processed_untrusted_content)
                        VALUES (%s, %s, %s, %s)
                        ON CONFLICT (scope_id, session_id) DO UPDATE SET
                            read_sensitive_data =
                                session_activity.read_sensitive_data OR EXCLUDED.read_sensitive_data,
                            processed_untrusted_content =
                                session_activity.processed_untrusted_content OR EXCLUDED.processed_untrusted_content
                        """,
                        (
                            normalized_scope,
                            session_id.strip(),
                            effective_sensitive,
                            effective_trust == TrustLevel.UNTRUSTED,
                        ),
                    )
            conn.commit()

    def get_tainted_references(
        self, scope_id: str, referenced_artifacts: List[str]
    ) -> List[str]:
        normalized_refs = [r.strip() for r in referenced_artifacts if r.strip()]
        if not normalized_refs:
            return []
        placeholders = ",".join("%s" for _ in normalized_refs)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT artifact_id
                    FROM artifact_provenance
                    WHERE scope_id = %s AND trust_level = %s
                        AND artifact_id IN ({placeholders})
                    """,
                    (scope_id.strip(), TrustLevel.UNTRUSTED.value, *normalized_refs),
                )
                tainted = {row[0] for row in cur.fetchall()}
        return [ref for ref in normalized_refs if ref in tainted]

    def has_lethal_trifecta_risk(
        self,
        scope_id: str,
        session_id: str,
        is_outbound_action: bool,
        referenced_artifacts: List[str],
        tainted_references: Optional[List[str]] = None,
    ) -> bool:
        if not is_outbound_action:
            return False
        normalized_scope = scope_id.strip()
        normalized_session = session_id.strip()
        normalized_refs = [r.strip() for r in referenced_artifacts if r.strip()]

        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT read_sensitive_data, processed_untrusted_content
                    FROM session_activity
                    WHERE scope_id = %s AND session_id = %s
                    """,
                    (normalized_scope, normalized_session),
                )
                state = cur.fetchone()
                sensitive_ref = None
                if normalized_refs:
                    placeholders = ",".join("%s" for _ in normalized_refs)
                    cur.execute(
                        f"""
                        SELECT 1
                        FROM artifact_provenance
                        WHERE scope_id = %s AND contains_sensitive_data = TRUE
                            AND artifact_id IN ({placeholders})
                        LIMIT 1
                        """,
                        (normalized_scope, *normalized_refs),
                    )
                    sensitive_ref = cur.fetchone()

        has_sensitive = bool(state and state[0]) or bool(sensitive_ref)
        if not has_sensitive:
            return False
        if state and state[1]:
            return True
        tainted = (
            tainted_references
            if tainted_references is not None
            else self.get_tainted_references(normalized_scope, normalized_refs)
        )
        return bool(tainted)


class PostgresApprovalStore:
    """Multi-instance PostgreSQL HITL approval store matching ApprovalStore's contract."""

    def __init__(
        self,
        database_url: str = "",
        connector: Optional[Callable[[], Any]] = None,
        signing_secret: Optional[str] = None,
        default_ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
        redactor: Optional[Callable[[Any], Any]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        if not database_url and connector is None:
            raise ValueError("Provide database_url or connector.")
        self.database_url = database_url
        self._connector = connector
        self._signing_key = _resolve_signing_key(signing_secret)
        self.default_ttl_seconds = default_ttl_seconds
        self._redactor = redactor or (lambda v: v)
        self._clock = clock or time.time
        self._initialize()

    def _connect(self):
        return _open_psycopg_conn(self.database_url, self._connector)

    def _initialize(self) -> None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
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
                        created_at DOUBLE PRECISION NOT NULL,
                        expires_at DOUBLE PRECISION NOT NULL,
                        decided_at DOUBLE PRECISION,
                        reviewer_id TEXT,
                        reviewer_note TEXT,
                        claimed_at DOUBLE PRECISION,
                        approval_token_sha256 TEXT,
                        consumed_at DOUBLE PRECISION
                    )
                    """
                )
            conn.commit()

    def check_health(self) -> None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 FROM approval_requests LIMIT 1")
                cur.fetchall()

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

    def _row_to_dict(self, columns: Sequence[str], row: Sequence[Any], now: float) -> Dict[str, Any]:
        d = dict(zip(columns, row))
        status = d["status"]
        if status in ("pending", "approved", "claimed") and d["expires_at"] <= now:
            status = "expired"
        return {
            "approval_id": d["approval_id"],
            "action_id": d["action_id"],
            "scope_id": d["scope_id"],
            "session_id": d["session_id"],
            "agent_id": d["agent_id"],
            "tool_name": d["tool_name"],
            "action_type": d["action_type"],
            "arguments_sha256": d["arguments_sha256"],
            "arguments": json.loads(d["redacted_arguments_json"]),
            "user_goal": d["redacted_user_goal"],
            "reason": d["reason"],
            "risk_level": d["risk_level"],
            "matched_rules": json.loads(d["matched_rules_json"]),
            "tainted_inputs": json.loads(d["tainted_inputs_json"]),
            "status": status,
            "created_at": _utc_iso(d["created_at"]),
            "expires_at": _utc_iso(d["expires_at"]),
            "decided_at": _utc_iso(d["decided_at"]) if d["decided_at"] else None,
            "reviewer_id": d["reviewer_id"],
            "reviewer_note": d["reviewer_note"],
            "claimed_at": _utc_iso(d["claimed_at"]) if d["claimed_at"] else None,
            "consumed_at": _utc_iso(d["consumed_at"]) if d["consumed_at"] else None,
        }

    def create_request(
        self,
        action: ActionRequest,
        verdict: OversightVerdict,
        ttl_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        now = self._clock()
        ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl_seconds
        approval_id = str(uuid4())
        expires_at = now + ttl
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO approval_requests (
                        approval_id, action_id, scope_id, session_id, agent_id,
                        tool_name, action_type, arguments_sha256,
                        redacted_arguments_json, redacted_user_goal,
                        reason, risk_level, matched_rules_json, tainted_inputs_json,
                        status, created_at, expires_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'pending', %s, %s)
                    """,
                    (
                        approval_id,
                        action.action_id,
                        action.scope_id,
                        action.session_id,
                        action.agent_id,
                        action.tool_name,
                        action.action_type,
                        canonical_arguments_sha256(action.arguments),
                        json.dumps(self._redactor(action.arguments), sort_keys=True, default=str),
                        str(self._redactor(action.user_goal)),
                        verdict.reason,
                        verdict.risk_level.value,
                        json.dumps(verdict.matched_rules),
                        json.dumps(self._redactor(verdict.tainted_inputs)),
                        now,
                        expires_at,
                    ),
                )
            conn.commit()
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
        now = self._clock()
        bounded = max(1, min(limit, 100))
        placeholders = ",".join("%s" for _ in scopes)
        params: List[Any] = list(scopes)
        sql = f"SELECT * FROM approval_requests WHERE scope_id IN ({placeholders})"
        if status == "expired":
            sql += " AND status IN ('pending', 'approved', 'claimed') AND expires_at <= %s"
            params.append(now)
        elif status in ("pending", "approved", "claimed"):
            sql += " AND status = %s AND expires_at > %s"
            params.extend([status, now])
        elif status in ("denied", "consumed"):
            sql += " AND status = %s"
            params.append(status)
        sql += " ORDER BY created_at DESC LIMIT %s"
        params.append(bounded)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                cols = [desc[0] for desc in cur.description]
                return [self._row_to_dict(cols, row, now) for row in cur.fetchall()]

    def get_request(self, approval_id: str, scopes: Sequence[str]) -> Dict[str, Any]:
        if not scopes:
            raise ApprovalNotFoundError("Approval request not found.")
        now = self._clock()
        placeholders = ",".join("%s" for _ in scopes)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT * FROM approval_requests WHERE approval_id = %s AND scope_id IN ({placeholders})",
                    (approval_id, *scopes),
                )
                row = cur.fetchone()
                if row is None:
                    raise ApprovalNotFoundError("Approval request not found.")
                cols = [desc[0] for desc in cur.description]
                return self._row_to_dict(cols, row, now)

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
        now = self._clock()
        new_status = "approved" if decision == "approve" else "denied"
        redacted_note = str(self._redactor(note))[:1024]
        placeholders = ",".join("%s" for _ in scopes)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    UPDATE approval_requests
                    SET status = %s, decided_at = %s, reviewer_id = %s, reviewer_note = %s
                    WHERE approval_id = %s AND scope_id IN ({placeholders})
                        AND status = 'pending' AND expires_at > %s
                    RETURNING *
                    """,
                    (new_status, now, reviewer_id, redacted_note, approval_id, *scopes, now),
                )
                row = cur.fetchone()
                if row is None:
                    cur.execute(
                        f"SELECT status FROM approval_requests WHERE approval_id = %s AND scope_id IN ({placeholders})",
                        (approval_id, *scopes),
                    )
                    existing = cur.fetchone()
                    if existing is None:
                        raise ApprovalNotFoundError("Approval request not found.")
                    raise ApprovalConflictError("Approval request is already decided or expired.")
                cols = [desc[0] for desc in cur.description]
            conn.commit()
        return self._row_to_dict(cols, row, now)

    def claim_token(self, approval_id: str, scope_id: str) -> Dict[str, Any]:
        now = self._clock()
        nonce = secrets.token_urlsafe(24)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT approval_id, action_id, scope_id, tool_name, action_type,
                           arguments_sha256, status, expires_at
                    FROM approval_requests
                    WHERE approval_id = %s AND scope_id = %s
                    FOR UPDATE
                    """,
                    (approval_id, scope_id),
                )
                row = cur.fetchone()
                if row is None:
                    raise ApprovalNotFoundError("Approval request not found.")
                if row[6] != "approved" or row[7] <= now:
                    raise ApprovalConflictError("Approval request cannot be claimed.")
                payload = {
                    "v": 1,
                    "approval_id": row[0],
                    "action_id": row[1],
                    "scope_id": row[2],
                    "tool_name": row[3],
                    "action_type": row[4],
                    "arguments_sha256": row[5],
                    "nonce": nonce,
                    "exp": float(row[7]),
                }
                token = self._sign_token(payload)
                token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
                cur.execute(
                    """
                    UPDATE approval_requests
                    SET status = 'claimed', claimed_at = %s, approval_token_sha256 = %s
                    WHERE approval_id = %s AND scope_id = %s AND status = 'approved'
                    """,
                    (now, token_hash, approval_id, scope_id),
                )
            conn.commit()
        return {
            "approval_id": row[0],
            "action_id": row[1],
            "approval_token": token,
            "expires_at": _utc_iso(row[7]),
        }

    def verify_and_consume_token(
        self, token: str, action: ActionRequest
    ) -> Dict[str, Any]:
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
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE approval_requests
                    SET status = 'consumed', consumed_at = %s
                    WHERE approval_id = %s AND scope_id = %s AND tool_name = %s
                        AND action_type = %s AND arguments_sha256 = %s
                        AND status = 'claimed' AND approval_token_sha256 = %s
                        AND consumed_at IS NULL AND expires_at > %s
                    RETURNING *
                    """,
                    (
                        now,
                        payload.get("approval_id"),
                        action.scope_id,
                        action.tool_name,
                        action.action_type,
                        args_hash,
                        token_hash,
                        now,
                    ),
                )
                row = cur.fetchone()
                if row is None:
                    raise InvalidApprovalTokenError(
                        "Approval token is invalid, expired, or already consumed."
                    )
                cols = [desc[0] for desc in cur.description]
            conn.commit()
        return self._row_to_dict(cols, row, now)
