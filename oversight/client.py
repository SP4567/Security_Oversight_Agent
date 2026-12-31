import time
from typing import Any, Callable, Dict, List, Optional, TypeVar
from urllib.parse import urlparse

import httpx

from .models import Decision, OversightVerdict, TrustLevel

T = TypeVar("T")
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class OversightClientError(Exception):
    """Raised when the oversight sidecar cannot be reached or returns an invalid verdict."""


class ActionBlockedError(OversightClientError):
    """Raised when the oversight sidecar blocks a tool call."""

    def __init__(self, verdict: OversightVerdict) -> None:
        self.verdict = verdict
        super().__init__(verdict.reason)


class ApprovalRequiredError(OversightClientError):
    """Raised when a tool call requires human approval before execution."""

    def __init__(self, verdict: OversightVerdict) -> None:
        self.verdict = verdict
        self.approval_id = verdict.approval_id
        self.expires_at = verdict.approval_expires_at
        super().__init__(verdict.reason)


class OversightClient:
    """Fail-closed Python SDK for agent tool providers integrating with the sidecar."""

    def __init__(
        self,
        base_url: str,
        bearer_token: str,
        timeout: float = 10.0,
        allow_insecure_http: bool = False,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        if not bearer_token or len(bearer_token) < 32:
            raise ValueError("bearer_token must be at least 32 characters.")
        parsed = urlparse(base_url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme.lower() != "https":
            if not (
                parsed.scheme.lower() == "http"
                and (allow_insecure_http or host in LOOPBACK_HOSTS)
            ):
                raise ValueError(
                    "Use HTTPS for non-loopback oversight sidecar URLs."
                )
        self.base_url = base_url.rstrip("/")
        self._client = httpx.Client(
            base_url=self.base_url,
            headers={"Authorization": f"Bearer {bearer_token}"},
            timeout=timeout,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "OversightClient":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def _post_json(
        self,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        try:
            response = self._client.post(
                path,
                json=payload,
                headers=extra_headers,
            )
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise OversightClientError(
                f"Oversight request failed closed for {path}: {exc}"
            ) from exc
        if not isinstance(data, dict):
            raise OversightClientError(f"Oversight returned non-object JSON for {path}.")
        return data

    def _get_json(self, path: str) -> Dict[str, Any]:
        try:
            response = self._client.get(path)
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise OversightClientError(
                f"Oversight request failed closed for {path}: {exc}"
            ) from exc
        if not isinstance(data, dict):
            raise OversightClientError(f"Oversight returned non-object JSON for {path}.")
        return data

    def report_artifact(
        self,
        artifact_id: str,
        session_id: str,
        trust_level: TrustLevel = TrustLevel.UNTRUSTED,
        contains_sensitive_data: bool = False,
    ) -> None:
        if trust_level == TrustLevel.TRUSTED:
            raise ValueError(
                "Providers may only report 'user' or 'untrusted' artifacts via the API."
            )
        self._post_json(
            "/v1/artifacts",
            {
                "artifact_id": artifact_id,
                "session_id": session_id,
                "trust_level": trust_level.value,
                "contains_sensitive_data": contains_sensitive_data,
            },
        )

    def evaluate(
        self,
        session_id: str,
        agent_id: str,
        tool_name: str,
        arguments: Dict[str, Any],
        user_goal: str,
        action_type: str = "unknown",
        referenced_artifacts: Optional[List[str]] = None,
        approval_token: Optional[str] = None,
    ) -> OversightVerdict:
        headers = (
            {"X-Oversight-Approval-Token": approval_token}
            if approval_token
            else None
        )
        raw = self._post_json(
            "/v1/evaluate",
            {
                "session_id": session_id,
                "agent_id": agent_id,
                "tool_name": tool_name,
                "action_type": action_type,
                "arguments": arguments,
                "user_goal": user_goal,
                "referenced_artifacts": referenced_artifacts or [],
            },
            extra_headers=headers,
        )
        try:
            verdict = OversightVerdict.model_validate(raw)
        except Exception as exc:
            raise OversightClientError(
                "Oversight returned an invalid verdict payload; failing closed."
            ) from exc
        if verdict.decision not in (Decision.ALLOW, Decision.BLOCK, Decision.ASK):
            raise OversightClientError(
                "Oversight returned an unrecognized decision; failing closed."
            )
        return verdict

    def get_approval_status(self, approval_id: str) -> Dict[str, Any]:
        return self._get_json(f"/v1/approvals/{approval_id}")

    def claim_approval_token(self, approval_id: str) -> Dict[str, Any]:
        return self._post_json(f"/v1/approvals/{approval_id}/claim")

    def report_outcome(
        self,
        action_id: str,
        session_id: str,
        agent_id: str,
        tool_name: str,
        status: str,
        error_summary: str = "",
        duration_ms: Optional[int] = None,
    ) -> None:
        payload: Dict[str, Any] = {
            "action_id": action_id,
            "session_id": session_id,
            "agent_id": agent_id,
            "tool_name": tool_name,
            "status": status,
            "error_summary": error_summary[:1024],
        }
        if duration_ms is not None:
            payload["duration_ms"] = max(0, int(duration_ms))
        self._post_json("/v1/outcomes", payload)

    def execute_guarded(
        self,
        session_id: str,
        agent_id: str,
        tool_name: str,
        arguments: Dict[str, Any],
        user_goal: str,
        tool_fn: Callable[..., T],
        action_type: str = "unknown",
        referenced_artifacts: Optional[List[str]] = None,
        approval_token: Optional[str] = None,
    ) -> T:
        verdict = self.evaluate(
            session_id=session_id,
            agent_id=agent_id,
            tool_name=tool_name,
            arguments=arguments,
            user_goal=user_goal,
            action_type=action_type,
            referenced_artifacts=referenced_artifacts,
            approval_token=approval_token,
        )
        if verdict.decision == Decision.BLOCK:
            raise ActionBlockedError(verdict)
        if verdict.decision == Decision.ASK:
            raise ApprovalRequiredError(verdict)

        started = time.monotonic()
        try:
            result = tool_fn(**arguments)
        except Exception as exc:
            duration_ms = int((time.monotonic() - started) * 1000)
            self._safe_report_outcome(
                verdict.action_id,
                session_id,
                agent_id,
                tool_name,
                "failed",
                error_summary=type(exc).__name__,
                duration_ms=duration_ms,
            )
            raise
        duration_ms = int((time.monotonic() - started) * 1000)
        self._safe_report_outcome(
            verdict.action_id,
            session_id,
            agent_id,
            tool_name,
            "succeeded",
            duration_ms=duration_ms,
        )
        return result

    def retry_with_approval(
        self,
        approval_id: str,
        session_id: str,
        agent_id: str,
        tool_name: str,
        arguments: Dict[str, Any],
        user_goal: str,
        tool_fn: Callable[..., T],
        action_type: str = "unknown",
        referenced_artifacts: Optional[List[str]] = None,
    ) -> T:
        claimed = self.claim_approval_token(approval_id)
        token = claimed.get("approval_token")
        if not isinstance(token, str) or not token:
            raise OversightClientError("Claim response did not include approval_token.")
        return self.execute_guarded(
            session_id=session_id,
            agent_id=agent_id,
            tool_name=tool_name,
            arguments=arguments,
            user_goal=user_goal,
            tool_fn=tool_fn,
            action_type=action_type,
            referenced_artifacts=referenced_artifacts,
            approval_token=token,
        )

    def _safe_report_outcome(
        self,
        action_id: str,
        session_id: str,
        agent_id: str,
        tool_name: str,
        status: str,
        error_summary: str = "",
        duration_ms: Optional[int] = None,
    ) -> None:
        if not action_id:
            return
        try:
            self.report_outcome(
                action_id=action_id,
                session_id=session_id,
                agent_id=agent_id,
                tool_name=tool_name,
                status=status,
                error_summary=error_summary,
                duration_ms=duration_ms,
            )
        except OversightClientError:
            # Do not mask the tool's real result/exception if post-execution
            # telemetry fails; execution already passed pre-action enforcement.
            pass
