import hashlib
import hmac
import json
import logging
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Literal, Optional, Tuple
from uuid import uuid4

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from .agent import SecurityOversightAgent
from .approvals import (
    ApprovalConflictError,
    ApprovalNotFoundError,
    InvalidApprovalTokenError,
)
from .auth import AuthenticatedClaims, JWTAuthenticator, JWTAuthError
from .backends import (
    PostgresApprovalStore,
    PostgresProvenanceStore,
    RedisRateLimiter,
    WebhookAuditSink,
)
from .console import build_console_html
from .models import (
    ActionRequest,
    ApprovalDecisionRequest,
    ExecutionOutcomeRequest,
    TrustLevel,
)
from .telemetry import MetricsRegistry, emit_access_log, sanitize_request_id

MAX_REQUEST_BODY_BYTES = 131072  # 128 KiB hard ceiling before JSON parsing.
SECURITY_HEADERS = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"cache-control", b"no-store"),
    (b"referrer-policy", b"no-referrer"),
)
KNOWN_ROUTES = (
    "/healthz",
    "/readyz",
    "/metrics",
    "/console",
    "/v1/evaluate",
    "/v1/artifacts",
    "/v1/approvals",
    "/v1/audit",
    "/v1/policy/summary",
    "/v1/overview",
    "/v1/outcomes",
)
access_logger = logging.getLogger("oversight.access")


def _normalized_route(path: str) -> str:
    if path in KNOWN_ROUTES:
        return path
    if path.startswith("/v1/approvals/") and path.endswith("/decide"):
        return "/v1/approvals/{id}/decide"
    if path.startswith("/v1/approvals/") and path.endswith("/claim"):
        return "/v1/approvals/{id}/claim"
    if path.startswith("/v1/approvals/"):
        return "/v1/approvals/{id}"
    return "other"


@dataclass(frozen=True)
class ReviewerPrincipal:
    reviewer_id: str
    scopes: Tuple[str, ...]


class ArtifactObservation(BaseModel):
    artifact_id: str = Field(min_length=1, max_length=512)
    session_id: str = Field(min_length=1, max_length=256)
    trust_level: Literal["user", "untrusted"] = "untrusted"
    contains_sensitive_data: bool = False


class BodyLimitAndSecurityHeadersMiddleware:
    """Enforces raw HTTP body limits, security headers, request IDs, and access logs."""

    def __init__(
        self,
        app,
        max_bytes: int = MAX_REQUEST_BODY_BYTES,
        metrics: Optional[MetricsRegistry] = None,
    ) -> None:
        self.app = app
        self.max_bytes = max_bytes
        self.metrics = metrics

    async def _send_error(
        self, send, status_code: int, detail: str, request_id: str
    ) -> None:
        body = json.dumps({"detail": detail}).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"x-request-id", request_id.encode("ascii")),
            *SECURITY_HEADERS,
        ]
        await send(
            {"type": "http.response.start", "status": status_code, "headers": headers}
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        started = time.monotonic()
        raw_req_id: Optional[str] = None
        content_length_value: Optional[bytes] = None
        for header_name, header_value in scope.get("headers", []):
            lower_name = header_name.lower()
            if lower_name == b"x-request-id":
                try:
                    raw_req_id = header_value.decode("ascii")
                except UnicodeDecodeError:
                    raw_req_id = None
            elif lower_name == b"content-length":
                content_length_value = header_value

        request_id = sanitize_request_id(raw_req_id, str(uuid4()))
        route = _normalized_route(scope.get("path", ""))
        method = scope.get("method", "GET")

        if content_length_value is not None:
            try:
                content_length = int(content_length_value.decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                await self._send_error(
                    send, 400, "Invalid Content-Length header.", request_id
                )
                return
            if content_length < 0:
                await self._send_error(
                    send, 400, "Invalid Content-Length header.", request_id
                )
                return
            if content_length > self.max_bytes:
                if self.metrics:
                    self.metrics.record_http_request(route, 413)
                await self._send_error(
                    send, 413, "Request body exceeds maximum allowed size.", request_id
                )
                return

        chunks: List[bytes] = []
        total_bytes = 0
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            total_bytes += len(chunk)
            if total_bytes > self.max_bytes:
                if self.metrics:
                    self.metrics.record_http_request(route, 413)
                await self._send_error(
                    send, 413, "Request body exceeds maximum allowed size.", request_id
                )
                return
            chunks.append(chunk)
            more_body = message.get("more_body", False)

        cached_body = b"".join(chunks)
        body_sent = False
        response_status = 500

        async def replay_receive():
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": cached_body, "more_body": False}
            return {"type": "http.disconnect"}

        async def secure_send(message):
            nonlocal response_status
            if message["type"] == "http.response.start":
                response_status = int(message.get("status", 500))
                headers = list(message.get("headers", []))
                existing = {name.lower() for name, _ in headers}
                for sec_name, sec_value in SECURITY_HEADERS:
                    if sec_name not in existing:
                        headers.append((sec_name, sec_value))
                if b"x-request-id" not in existing:
                    headers.append((b"x-request-id", request_id.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, replay_receive, secure_send)
        finally:
            duration_ms = (time.monotonic() - started) * 1000.0
            if self.metrics:
                self.metrics.record_http_request(route, response_status)
            emit_access_log(
                access_logger, request_id, method, route, response_status, duration_ms
            )


def _configured_tokens() -> Dict[str, str]:
    raw_tokens = os.getenv("SECURITY_OVERSIGHT_API_TOKENS", "")
    if not raw_tokens:
        raise RuntimeError(
            "Set SECURITY_OVERSIGHT_API_TOKENS to a JSON object mapping "
            "long bearer tokens to authorized scope IDs."
        )
    try:
        tokens = json.loads(raw_tokens)
    except json.JSONDecodeError as exc:
        raise RuntimeError("SECURITY_OVERSIGHT_API_TOKENS must be valid JSON.") from exc
    if not isinstance(tokens, dict) or not tokens:
        raise RuntimeError("SECURITY_OVERSIGHT_API_TOKENS must be a non-empty object.")
    if any(
        not isinstance(token, str)
        or len(token) < 32
        or not isinstance(scope_id, str)
        or not scope_id
        for token, scope_id in tokens.items()
    ):
        raise RuntimeError(
            "Each API token must be at least 32 characters and map to a non-empty scope."
        )
    return tokens


def _configured_reviewer_tokens() -> Dict[str, dict]:
    raw_tokens = os.getenv("SECURITY_OVERSIGHT_REVIEWER_TOKENS", "").strip()
    if not raw_tokens:
        return {}
    try:
        tokens = json.loads(raw_tokens)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            "SECURITY_OVERSIGHT_REVIEWER_TOKENS must be valid JSON."
        ) from exc
    if not isinstance(tokens, dict):
        raise RuntimeError(
            "SECURITY_OVERSIGHT_REVIEWER_TOKENS must be a JSON object."
        )
    return tokens


def _validate_reviewer_tokens(
    reviewer_tokens: Dict[str, dict], provider_tokens: Dict[str, str]
) -> List[Tuple[bytes, ReviewerPrincipal]]:
    digests: List[Tuple[bytes, ReviewerPrincipal]] = []
    provider_digests = {_digest_token(t) for t in provider_tokens}
    for token, info in reviewer_tokens.items():
        if not isinstance(token, str) or len(token) < 32:
            raise ValueError("Each reviewer token must be at least 32 characters.")
        digest = _digest_token(token)
        if any(hmac.compare_digest(digest, pd) for pd in provider_digests):
            raise ValueError(
                "Reviewer tokens must be distinct from provider API tokens."
            )
        if not isinstance(info, dict):
            raise ValueError("Each reviewer token entry must be a JSON object.")
        reviewer_id = info.get("reviewer_id")
        scopes = info.get("scopes")
        if not isinstance(reviewer_id, str) or not reviewer_id.strip():
            raise ValueError("Each reviewer entry requires a non-empty reviewer_id.")
        if (
            not isinstance(scopes, list)
            or not scopes
            or not all(isinstance(s, str) and s.strip() for s in scopes)
        ):
            raise ValueError(
                "Each reviewer entry requires a non-empty list of scope IDs."
            )
        digests.append(
            (
                digest,
                ReviewerPrincipal(
                    reviewer_id=reviewer_id.strip(),
                    scopes=tuple(s.strip() for s in scopes),
                ),
            )
        )
    return digests


def _digest_token(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()


def _build_oversight_from_env(
    policy_path: str, state_path: str, audit_path: str
) -> SecurityOversightAgent:
    database_url = os.getenv("SECURITY_OVERSIGHT_DATABASE_URL", "").strip()
    redis_url = os.getenv("SECURITY_OVERSIGHT_REDIS_URL", "").strip()
    webhook_url = os.getenv("SECURITY_OVERSIGHT_AUDIT_WEBHOOK_URL", "").strip()
    webhook_secret = os.getenv("SECURITY_OVERSIGHT_AUDIT_WEBHOOK_SECRET", "").strip() or None

    rate_limiter = RedisRateLimiter(redis_url=redis_url) if redis_url else None
    audit_sink = (
        WebhookAuditSink(url=webhook_url, signing_secret=webhook_secret)
        if webhook_url
        else None
    )
    provenance_store = (
        PostgresProvenanceStore(database_url=database_url) if database_url else None
    )
    approval_store = (
        PostgresApprovalStore(database_url=database_url) if database_url else None
    )
    return SecurityOversightAgent(
        policy_path=policy_path,
        audit_log_path=audit_path,
        state_database_path=state_path,
        provenance_store=provenance_store,
        approval_store=approval_store,
        rate_limiter=rate_limiter,
        audit_sink=audit_sink,
    )


def create_app(
    oversight: Optional[SecurityOversightAgent] = None,
    token_scopes: Optional[Dict[str, str]] = None,
    reviewer_tokens: Optional[Dict[str, dict]] = None,
    max_body_bytes: int = MAX_REQUEST_BODY_BYTES,
    metrics_token: Optional[str] = None,
    jwt_auth: Optional[JWTAuthenticator] = None,
    enable_console: Optional[bool] = None,
) -> FastAPI:
    if oversight is None:
        load_dotenv(override=False)
    active_jwt = jwt_auth if jwt_auth is not None else JWTAuthenticator.from_env()
    if token_scopes is not None:
        scopes = token_scopes
    elif os.getenv("SECURITY_OVERSIGHT_API_TOKENS", "").strip():
        scopes = _configured_tokens()
    elif active_jwt is not None:
        scopes = {}
    else:
        scopes = _configured_tokens()

    if scopes and any(
        len(token) < 32 or not scope for token, scope in scopes.items()
    ):
        raise ValueError("Provide 32-character API tokens mapped to non-empty scopes.")
    if not scopes and active_jwt is None:
        raise ValueError("Configure static API tokens or JWT/OIDC authentication.")

    raw_reviewers = (
        reviewer_tokens
        if reviewer_tokens is not None
        else _configured_reviewer_tokens()
    )
    reviewer_digests = _validate_reviewer_tokens(raw_reviewers, scopes)
    console_enabled = (
        enable_console
        if enable_console is not None
        else os.getenv("SECURITY_OVERSIGHT_ENABLE_CONSOLE", "").lower() == "true"
    )

    raw_metrics_token = (
        metrics_token
        if metrics_token is not None
        else os.getenv("SECURITY_OVERSIGHT_METRICS_TOKEN", "").strip()
    )
    metrics_digest: Optional[bytes] = None
    if raw_metrics_token:
        if len(raw_metrics_token) < 32:
            raise ValueError(
                "SECURITY_OVERSIGHT_METRICS_TOKEN must be at least 32 characters."
            )
        metrics_digest = _digest_token(raw_metrics_token)

    # Store only SHA-256 digests of configured tokens in memory.
    token_digests: List[Tuple[bytes, str]] = [
        (_digest_token(token), scope_id) for token, scope_id in scopes.items()
    ]

    project_root = Path(__file__).resolve().parent.parent
    policy_path = os.getenv(
        "SECURITY_OVERSIGHT_POLICY",
        str(project_root / "policies" / "security_policy.yaml"),
    )
    state_path = os.getenv("SECURITY_OVERSIGHT_STATE_DB", "oversight_state.sqlite3")
    audit_path = os.getenv("SECURITY_OVERSIGHT_AUDIT_LOG", "audit_trail.jsonl")
    if oversight is None:
        oversight = _build_oversight_from_env(policy_path, state_path, audit_path)

    metrics = MetricsRegistry()

    app = FastAPI(
        title="Security Oversight Sidecar",
        version="2.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.add_middleware(
        BodyLimitAndSecurityHeadersMiddleware,
        max_bytes=max_body_bytes,
        metrics=metrics,
    )

    def _match_provider(authorization: Optional[str]) -> Optional[str]:
        if not authorization or not authorization.startswith("Bearer "):
            return None
        presented_digest = _digest_token(authorization[7:])
        matched_scope: Optional[str] = None
        for configured_digest, scope_id in token_digests:
            if hmac.compare_digest(presented_digest, configured_digest):
                matched_scope = scope_id
        return matched_scope

    def _match_reviewer(authorization: Optional[str]) -> Optional[ReviewerPrincipal]:
        if not authorization or not authorization.startswith("Bearer "):
            return None
        presented_digest = _digest_token(authorization[7:])
        matched: Optional[ReviewerPrincipal] = None
        for configured_digest, principal in reviewer_digests:
            if hmac.compare_digest(presented_digest, configured_digest):
                matched = principal
        return matched

    def _match_jwt(authorization: Optional[str]) -> Optional[AuthenticatedClaims]:
        if active_jwt is None or not authorization or not authorization.startswith("Bearer "):
            return None
        raw = authorization[7:]
        if raw.count(".") != 2:
            return None
        try:
            return active_jwt.verify(raw)
        except JWTAuthError:
            return None

    def authorize_scope(authorization: Optional[str] = Header(default=None)) -> str:
        if not authorization or not authorization.startswith("Bearer "):
            metrics.record_auth_failure("missing_token")
            raise HTTPException(status_code=401, detail="Bearer token required.")
        matched_scope = _match_provider(authorization)
        if matched_scope is not None:
            return matched_scope
        claims = _match_jwt(authorization)
        if claims is not None and claims.role == "provider" and claims.scope_id:
            return claims.scope_id
        metrics.record_auth_failure("invalid_provider_token")
        raise HTTPException(status_code=401, detail="Invalid bearer token.")

    def authorize_reviewer(
        authorization: Optional[str] = Header(default=None),
    ) -> ReviewerPrincipal:
        if not authorization or not authorization.startswith("Bearer "):
            metrics.record_auth_failure("missing_token")
            raise HTTPException(status_code=401, detail="Bearer token required.")
        if _match_provider(authorization) is not None:
            metrics.record_auth_failure("provider_on_reviewer_route")
            raise HTTPException(
                status_code=403,
                detail="Provider tokens cannot perform reviewer actions.",
            )
        principal = _match_reviewer(authorization)
        if principal is not None:
            return principal
        claims = _match_jwt(authorization)
        if claims is not None:
            if claims.role == "provider":
                metrics.record_auth_failure("provider_on_reviewer_route")
                raise HTTPException(
                    status_code=403,
                    detail="Provider tokens cannot perform reviewer actions.",
                )
            if claims.role == "reviewer" and claims.reviewer_id:
                return ReviewerPrincipal(
                    reviewer_id=claims.reviewer_id, scopes=claims.scopes
                )
        metrics.record_auth_failure("invalid_reviewer_token")
        raise HTTPException(status_code=401, detail="Invalid reviewer token.")

    def authorize_scope_or_reviewer(
        authorization: Optional[str] = Header(default=None),
    ) -> Tuple[str, ...]:
        if not authorization or not authorization.startswith("Bearer "):
            metrics.record_auth_failure("missing_token")
            raise HTTPException(status_code=401, detail="Bearer token required.")
        provider_scope = _match_provider(authorization)
        if provider_scope is not None:
            return (provider_scope,)
        principal = _match_reviewer(authorization)
        if principal is not None:
            return principal.scopes
        claims = _match_jwt(authorization)
        if claims is not None:
            if claims.role == "provider" and claims.scope_id:
                return (claims.scope_id,)
            if claims.role == "reviewer":
                return claims.scopes
        metrics.record_auth_failure("invalid_token")
        raise HTTPException(status_code=401, detail="Invalid bearer token.")

    def authorize_metrics(authorization: Optional[str] = Header(default=None)) -> None:
        if not authorization or not authorization.startswith("Bearer "):
            metrics.record_auth_failure("missing_token")
            raise HTTPException(status_code=401, detail="Bearer token required.")
        if _match_provider(authorization) is not None:
            metrics.record_auth_failure("provider_on_metrics_route")
            raise HTTPException(
                status_code=403,
                detail="Provider tokens cannot access metrics.",
            )
        presented_digest = _digest_token(authorization[7:])
        if metrics_digest is not None and hmac.compare_digest(
            presented_digest, metrics_digest
        ):
            return
        if _match_reviewer(authorization) is not None:
            return
        claims = _match_jwt(authorization)
        if claims is not None:
            if claims.role == "provider":
                metrics.record_auth_failure("provider_on_metrics_route")
                raise HTTPException(
                    status_code=403,
                    detail="Provider tokens cannot access metrics.",
                )
            if claims.role in ("reviewer", "metrics"):
                return
        metrics.record_auth_failure("invalid_metrics_token")
        raise HTTPException(status_code=401, detail="Invalid metrics token.")

    @app.get("/healthz")
    def health_check() -> dict:
        return {"status": "ok"}

    @app.get("/readyz")
    def readiness_check():
        try:
            oversight.provenance.check_health()
            oversight.approvals.check_health()
            oversight.audit.check_health()
        except Exception:
            return JSONResponse(status_code=503, content={"status": "not_ready"})
        return {"status": "ready"}

    @app.get("/metrics", response_class=PlainTextResponse)
    def prometheus_metrics(_: None = Depends(authorize_metrics)) -> PlainTextResponse:
        return PlainTextResponse(
            content=metrics.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    if console_enabled:

        @app.get("/console", response_class=HTMLResponse)
        def reviewer_console() -> HTMLResponse:
            html, csp = build_console_html()
            return HTMLResponse(
                content=html,
                headers={"Content-Security-Policy": csp},
            )

    @app.post("/v1/evaluate")
    def evaluate_action(
        action: ActionRequest,
        authorized_scope: str = Depends(authorize_scope),
        approval_token: Optional[str] = Header(
            default=None, alias="X-Oversight-Approval-Token"
        ),
    ):
        # Identity scope comes from the authenticated token and action_id is
        # always generated server-side to prevent caller spoofing or replay.
        scoped_action = action.model_copy(
            update={"scope_id": authorized_scope, "action_id": str(uuid4())}
        )
        started = time.monotonic()
        try:
            verdict = oversight.inspect_action(
                scoped_action, approval_token=approval_token
            )
        except InvalidApprovalTokenError as exc:
            metrics.record_approval_event("invalid_token")
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        duration = time.monotonic() - started
        metrics.record_decision(
            verdict.decision.value, verdict.evaluated_by, duration
        )
        if verdict.matched_rules == ["rate_limit_exceeded"]:
            metrics.record_rate_limited()
        if verdict.approval_id and verdict.decision.value == "ask":
            metrics.record_approval_event("created")
        elif verdict.evaluated_by == "human_approval":
            metrics.record_approval_event("consumed")
        return verdict

    @app.post("/v1/artifacts")
    def record_artifact(
        observation: ArtifactObservation,
        authorized_scope: str = Depends(authorize_scope),
    ) -> dict:
        if not oversight.rules.check_artifact_rate_limit(authorized_scope):
            metrics.record_rate_limited()
            raise HTTPException(
                status_code=429,
                detail="Artifact ingestion rate limit exceeded.",
            )
        try:
            oversight.provenance.record_artifact(
                authorized_scope,
                observation.artifact_id,
                TrustLevel(observation.trust_level),
                observation.contains_sensitive_data,
                observation.session_id,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"status": "recorded"}

    @app.get("/v1/approvals")
    def list_approvals(
        status: Optional[
            Literal["pending", "approved", "denied", "claimed", "consumed", "expired"]
        ] = Query(default=None),
        limit: int = Query(default=50, ge=1, le=100),
        reviewer: ReviewerPrincipal = Depends(authorize_reviewer),
    ) -> dict:
        approvals = oversight.approvals.list_requests(
            scopes=reviewer.scopes, status=status, limit=limit
        )
        return {"approvals": approvals}

    @app.get("/v1/approvals/{approval_id}")
    def get_approval(
        approval_id: str,
        allowed_scopes: Tuple[str, ...] = Depends(authorize_scope_or_reviewer),
    ) -> dict:
        try:
            return oversight.approvals.get_request(approval_id, allowed_scopes)
        except ApprovalNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/v1/approvals/{approval_id}/decide")
    def decide_approval(
        approval_id: str,
        body: ApprovalDecisionRequest,
        reviewer: ReviewerPrincipal = Depends(authorize_reviewer),
    ) -> dict:
        try:
            updated = oversight.approvals.decide_request(
                approval_id=approval_id,
                scopes=reviewer.scopes,
                reviewer_id=reviewer.reviewer_id,
                decision=body.decision,
                note=body.note,
            )
        except ApprovalNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ApprovalConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        metrics.record_approval_event(updated["status"])
        oversight.audit.log_approval_event(
            event_type="approval_decision",
            approval_id=updated["approval_id"],
            action_id=updated["action_id"],
            scope_id=updated["scope_id"],
            actor_id=reviewer.reviewer_id,
            status=updated["status"],
            tool_name=updated["tool_name"],
            note=updated["reviewer_note"] or "",
        )
        return updated

    @app.post("/v1/approvals/{approval_id}/claim")
    def claim_approval_token(
        approval_id: str,
        authorized_scope: str = Depends(authorize_scope),
    ) -> dict:
        try:
            claimed = oversight.approvals.claim_token(approval_id, authorized_scope)
        except ApprovalNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ApprovalConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        metrics.record_approval_event("claimed")
        oversight.audit.log_approval_event(
            event_type="approval_claimed",
            approval_id=claimed["approval_id"],
            action_id=claimed["action_id"],
            scope_id=authorized_scope,
            actor_id=f"scope:{authorized_scope}",
            status="claimed",
            tool_name="",
        )
        return claimed

    @app.get("/v1/audit")
    def list_audit_events(
        limit: int = Query(default=50, ge=1, le=200),
        reviewer: ReviewerPrincipal = Depends(authorize_reviewer),
    ) -> dict:
        chain_valid, scoped_count = oversight.audit.cached_chain_status(
            scopes=reviewer.scopes
        )
        raw_events = oversight.audit.read_recent(reviewer.scopes, limit=limit)
        hidden_fields = ("record_sha256", "prev_sha256", "arguments_sha256")
        events = [
            {k: v for k, v in ev.items() if k not in hidden_fields}
            for ev in raw_events
        ]
        return {
            "chain_valid": chain_valid,
            "verified_count": scoped_count,
            "events": events,
        }

    @app.get("/v1/policy/summary")
    def policy_summary(
        reviewer: ReviewerPrincipal = Depends(authorize_reviewer),
    ) -> dict:
        rules_engine = oversight.rules
        return {
            "version": rules_engine.policy.get("version", "unspecified"),
            "blocked_tools": sorted(rules_engine.blocked_tools),
            "allowed_tools": sorted(rules_engine.allowed_tools),
            "high_risk_tools": sorted(rules_engine.high_risk_tools),
            "high_risk_action_types": sorted(rules_engine.high_risk_action_types),
            "outbound_tools": sorted(rules_engine.outbound_tools),
            "outbound_action_types": sorted(rules_engine.outbound_action_types),
            "allowed_domains": sorted(rules_engine.allowed_domains),
            "allowed_email_domains": sorted(rules_engine.allowed_email_domains),
            "blocked_command_pattern_count": len(rules_engine.blocked_cmd_regexes),
            "secret_pattern_count": len(rules_engine.secret_regexes),
            "max_actions_per_minute": rules_engine.max_rpm,
            "max_artifacts_per_minute": rules_engine.max_artifacts_rpm,
            "rules": [
                {
                    "name": r["name"],
                    "tool_name": r.get("tool_name"),
                    "action_type": r.get("action_type"),
                    "decision": r["decision"],
                    "reason": r.get("reason", ""),
                }
                for r in rules_engine.rules
            ],
            "ai_judge": oversight.judge.status(),
            "authorized_scopes": list(reviewer.scopes),
            "reviewer_id": reviewer.reviewer_id,
        }

    @app.get("/v1/overview")
    def reviewer_overview(
        reviewer: ReviewerPrincipal = Depends(authorize_reviewer),
    ) -> dict:
        chain_valid, scoped_count = oversight.audit.cached_chain_status(
            scopes=reviewer.scopes
        )
        status_counts: Dict[str, int] = {}
        for status_key in (
            "pending",
            "approved",
            "denied",
            "claimed",
            "consumed",
            "expired",
        ):
            status_counts[status_key] = len(
                oversight.approvals.list_requests(
                    scopes=reviewer.scopes, status=status_key, limit=100
                )
            )
        return {
            "reviewer_id": reviewer.reviewer_id,
            "scopes": list(reviewer.scopes),
            "approvals": status_counts,
            "audit": {
                "chain_valid": chain_valid,
                "verified_count": scoped_count,
            },
            "ai_judge": oversight.judge.status(),
            "metrics": metrics.snapshot(),
        }

    @app.post("/v1/outcomes")
    def record_outcome(
        outcome: ExecutionOutcomeRequest,
        authorized_scope: str = Depends(authorize_scope),
    ) -> dict:
        if not oversight.audit.has_issued_action(authorized_scope, outcome.action_id):
            raise HTTPException(
                status_code=404,
                detail="Unknown action_id for the authenticated scope.",
            )
        redacted_error = str(oversight.rules.redact_secrets(outcome.error_summary))[
            :1024
        ]
        oversight.audit.log_execution_outcome(
            scope_id=authorized_scope,
            action_id=outcome.action_id,
            session_id=outcome.session_id,
            agent_id=outcome.agent_id,
            tool_name=outcome.tool_name,
            status=outcome.status,
            error_summary=redacted_error,
            duration_ms=outcome.duration_ms,
        )
        return {"status": "recorded"}

    return app
