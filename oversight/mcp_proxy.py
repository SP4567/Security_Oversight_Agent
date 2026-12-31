import hashlib
import time
from typing import Any, Callable, Dict, List, Optional

from .client import OversightClient, OversightClientError
from .models import Decision, TrustLevel

JSONRPC_ERR_BLOCKED = -32003
JSONRPC_ERR_APPROVAL_REQUIRED = -32004
JSONRPC_ERR_OVERSIGHT_UNAVAILABLE = -32005
JSONRPC_ERR_INVALID_REQUEST = -32600


def _jsonrpc_error(
    request_id: Any, code: int, message: str, data: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    error: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


class MCPSecurityProxy:
    """Fail-closed Model Context Protocol (MCP) JSON-RPC 2.0 security gateway.

    Intercepts `tools/call` requests, enforces pre-execution oversight verdicts,
    never forwards `block` or `ask` calls downstream, supports single-use
    approval retry via `params._meta.oversight_approval_token`, automatically
    records returned tool outputs as `untrusted` artifacts, and reports
    post-execution outcomes.
    """

    def __init__(
        self,
        client: OversightClient,
        upstream_handler: Callable[[Dict[str, Any]], Dict[str, Any]],
        action_type_map: Optional[Dict[str, str]] = None,
        sensitive_detector: Optional[Callable[[Any], bool]] = None,
        default_agent_id: str = "mcp-client",
        strict_provenance: bool = True,
    ) -> None:
        self.client = client
        self.upstream_handler = upstream_handler
        self.action_type_map = dict(action_type_map or {})
        self.sensitive_detector = sensitive_detector or (lambda _v: False)
        self.default_agent_id = default_agent_id
        self.strict_provenance = strict_provenance

    def handle_message(self, message: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _jsonrpc_error(
                message.get("id") if isinstance(message, dict) else None,
                JSONRPC_ERR_INVALID_REQUEST,
                "Invalid JSON-RPC 2.0 request.",
            )

        request_id = message.get("id")
        method = message.get("method")

        if method == "tools/list":
            return self.upstream_handler(message)

        if method != "tools/call":
            # Fail closed on unknown mutating methods; allow only explicit tools/call
            # through oversight enforcement or safe read-only discovery methods.
            if method in {"initialize", "ping", "prompts/list", "resources/list"}:
                return self.upstream_handler(message)
            return _jsonrpc_error(
                request_id,
                JSONRPC_ERR_BLOCKED,
                f"MCP method '{method}' is not allowlisted by the security gateway.",
            )

        params = message.get("params")
        if not isinstance(params, dict):
            return _jsonrpc_error(
                request_id, JSONRPC_ERR_INVALID_REQUEST, "tools/call requires params object."
            )

        tool_name = params.get("name")
        arguments = params.get("arguments", {})
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        if not isinstance(tool_name, str) or not tool_name:
            return _jsonrpc_error(
                request_id, JSONRPC_ERR_INVALID_REQUEST, "tools/call requires non-empty name."
            )
        if not isinstance(arguments, dict):
            return _jsonrpc_error(
                request_id, JSONRPC_ERR_INVALID_REQUEST, "tools/call arguments must be an object."
            )

        session_id = str(meta.get("session_id") or "mcp-default-session")
        agent_id = str(meta.get("agent_id") or self.default_agent_id)
        user_goal = str(meta.get("user_goal") or f"MCP tool call: {tool_name}")
        referenced_artifacts: List[str] = (
            [str(a) for a in meta.get("referenced_artifacts", [])]
            if isinstance(meta.get("referenced_artifacts"), list)
            else []
        )
        approval_token = meta.get("oversight_approval_token")
        if approval_token is not None and not isinstance(approval_token, str):
            approval_token = ""
        action_type = self.action_type_map.get(tool_name, "unknown")

        try:
            verdict = self.client.evaluate(
                session_id=session_id,
                agent_id=agent_id,
                tool_name=tool_name,
                arguments=arguments,
                user_goal=user_goal,
                action_type=action_type,
                referenced_artifacts=referenced_artifacts,
                approval_token=approval_token,
            )
        except OversightClientError as exc:
            return _jsonrpc_error(
                request_id,
                JSONRPC_ERR_OVERSIGHT_UNAVAILABLE,
                "Blocked fail-closed: oversight decision unavailable.",
                {"detail": str(exc)},
            )

        if verdict.decision == Decision.BLOCK:
            return _jsonrpc_error(
                request_id,
                JSONRPC_ERR_BLOCKED,
                verdict.reason,
                {
                    "action_id": verdict.action_id,
                    "risk_level": verdict.risk_level.value,
                    "matched_rules": verdict.matched_rules,
                },
            )

        if verdict.decision == Decision.ASK:
            return _jsonrpc_error(
                request_id,
                JSONRPC_ERR_APPROVAL_REQUIRED,
                verdict.reason,
                {
                    "action_id": verdict.action_id,
                    "approval_id": verdict.approval_id,
                    "approval_expires_at": verdict.approval_expires_at,
                    "risk_level": verdict.risk_level.value,
                },
            )

        # Strip oversight control token before forwarding downstream.
        clean_params = dict(params)
        if "_meta" in clean_params and isinstance(clean_params["_meta"], dict):
            clean_meta = dict(clean_params["_meta"])
            clean_meta.pop("oversight_approval_token", None)
            clean_params["_meta"] = clean_meta
        forwarded = {**message, "params": clean_params}

        started = time.monotonic()
        try:
            upstream_response = self.upstream_handler(forwarded)
        except Exception as exc:
            duration_ms = int((time.monotonic() - started) * 1000)
            self._safe_report_outcome(
                verdict.action_id, session_id, agent_id, tool_name, "failed", type(exc).__name__, duration_ms
            )
            raise
        duration_ms = int((time.monotonic() - started) * 1000)

        # Record untrusted tool output provenance so downstream outbound calls
        # are guarded against indirect prompt injection / Lethal Trifecta.
        output_hash = hashlib.sha256(repr(upstream_response).encode("utf-8")).hexdigest()[:16]
        artifact_id = f"mcp:{tool_name}:{output_hash}"
        try:
            contains_sensitive = bool(self.sensitive_detector(upstream_response))
            self.client.report_artifact(
                artifact_id=artifact_id,
                session_id=session_id,
                trust_level=TrustLevel.UNTRUSTED,
                contains_sensitive_data=contains_sensitive,
            )
        except OversightClientError as exc:
            if self.strict_provenance:
                self._safe_report_outcome(
                    verdict.action_id,
                    session_id,
                    agent_id,
                    tool_name,
                    "failed",
                    "provenance_recording_failed",
                    duration_ms,
                )
                return _jsonrpc_error(
                    request_id,
                    JSONRPC_ERR_OVERSIGHT_UNAVAILABLE,
                    "Blocked fail-closed: failed to record untrusted output provenance.",
                    {"detail": str(exc)},
                )

        self._safe_report_outcome(
            verdict.action_id, session_id, agent_id, tool_name, "succeeded", "", duration_ms
        )
        return upstream_response

    def _safe_report_outcome(
        self,
        action_id: str,
        session_id: str,
        agent_id: str,
        tool_name: str,
        status: str,
        error_summary: str,
        duration_ms: int,
    ) -> None:
        try:
            self.client.report_outcome(
                action_id=action_id,
                session_id=session_id,
                agent_id=agent_id,
                tool_name=tool_name,
                status=status,
                error_summary=error_summary,
                duration_ms=duration_ms,
            )
        except OversightClientError:
            pass
