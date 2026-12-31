import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from oversight import ActionRequest, Decision, SecurityOversightAgent
from oversight.ai_judge import (
    DEFAULT_NVIDIA_BASE_URL,
    DEFAULT_NVIDIA_MODEL,
    DEFAULT_OPENROUTER_MODEL,
    SelectiveAIJudge,
)
from oversight.api import create_app

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / "policies" / "security_policy.yaml"

PROV_A = "a" * 40
PROV_B = "b" * 40
REV_A = "r" * 40
SIGNING_SECRET = "s" * 48


def _action(**overrides):
    data = {
        "session_id": "s1",
        "agent_id": "bot",
        "tool_name": "run_shell",
        "action_type": "process_execution",
        "arguments": {"command": "echo hello"},
        "user_goal": "print hello",
    }
    data.update(overrides)
    return ActionRequest(**data)


def test_nemotron_nvidia_nim_default_and_think_block_parsing(monkeypatch):
    captured = {}

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "choices": [
                    {
                        "message": {
                            "content": (
                                "<think>Checking for exfiltration risk.</think>\n"
                                '```json\n{"decision": "BLOCK", "risk_level": "critical", "reason": "Suspicious"}\n```'
                            )
                        }
                    }
                ]
            }

    class FakeClient:
        def __init__(self, timeout):
            captured["timeout"] = timeout

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def post(self, url, headers=None, json=None):
            captured["url"] = url
            captured["headers"] = headers
            captured["json"] = json
            return FakeResponse()

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.delenv("SECURITY_OVERSIGHT_JUDGE_PROVIDER", raising=False)
    monkeypatch.delenv("SECURITY_OVERSIGHT_JUDGE_BASE_URL", raising=False)
    monkeypatch.delenv("SECURITY_OVERSIGHT_JUDGE_MODEL", raising=False)
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-test-secret-key")
    monkeypatch.setenv("SECURITY_OVERSIGHT_ENABLE_REMOTE_JUDGE", "true")
    monkeypatch.setattr("oversight.ai_judge.httpx.Client", FakeClient)

    judge = SelectiveAIJudge()
    assert judge.provider == "nvidia"
    assert judge.model == DEFAULT_NVIDIA_MODEL
    assert judge.base_url == DEFAULT_NVIDIA_BASE_URL

    # Status must never leak API key.
    status = judge.status()
    assert status["enabled"] is True
    assert status["can_auto_allow"] is False
    assert "nvapi-test-secret-key" not in json.dumps(status)

    verdict = judge.evaluate(_action(user_goal="Use ghp_" + "X" * 24), [])
    assert verdict.decision == Decision.BLOCK
    assert captured["url"] == f"{DEFAULT_NVIDIA_BASE_URL}/chat/completions"
    assert captured["json"]["model"] == DEFAULT_NVIDIA_MODEL
    assert captured["json"]["temperature"] == 0.0
    assert "ghp_" + "X" * 24 not in captured["json"]["messages"][1]["content"]
    assert "[REDACTED_SECRET]" in captured["json"]["messages"][1]["content"]


def test_nemotron_never_auto_allows_and_supports_openrouter_and_https_only(monkeypatch):
    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("SECURITY_OVERSIGHT_JUDGE_PROVIDER", raising=False)
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test-key")
    monkeypatch.setenv("SECURITY_OVERSIGHT_ENABLE_REMOTE_JUDGE", "true")

    def fake_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert body["model"] == DEFAULT_OPENROUTER_MODEL
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": '<think>looks okay</think>{"decision":"ALLOW"}'
                        }
                    }
                ]
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(fake_handler))
    judge = SelectiveAIJudge(http_client=client)
    try:
        verdict = judge.evaluate(_action(), [])
        assert verdict.decision == Decision.ASK
    finally:
        client.close()

    with pytest.raises(ValueError, match="HTTPS"):
        SelectiveAIJudge(base_url="http://remote-nim.example.com/v1")


def test_reviewer_overview_audit_and_policy_endpoints_scoped_and_protected(
    tmp_path, monkeypatch
):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
    monkeypatch.delenv("SECURITY_OVERSIGHT_JUDGE_PROVIDER", raising=False)
    monkeypatch.delenv("SECURITY_OVERSIGHT_JUDGE_MODEL", raising=False)
    oversight = SecurityOversightAgent(
        policy_path=str(POLICY_PATH),
        audit_log_path=str(tmp_path / "audit.jsonl"),
        state_database_path=str(tmp_path / "state.sqlite3"),
        approval_signing_secret=SIGNING_SECRET,
    )
    app = create_app(
        oversight=oversight,
        token_scopes={PROV_A: "team-a", PROV_B: "team-b"},
        reviewer_tokens={
            REV_A: {"reviewer_id": "alice@corp.test", "scopes": ["team-a"]}
        },
        enable_console=True,
    )
    client = TestClient(app)

    # Generate events in team-a and team-b.
    client.post(
        "/v1/evaluate",
        headers={"Authorization": f"Bearer {PROV_A}"},
        json={
            "session_id": "sa",
            "agent_id": "agent-a",
            "tool_name": "delete_file",
            "action_type": "file_write",
            "arguments": {"path": "a.tmp"},
            "user_goal": "delete a",
        },
    )
    client.post(
        "/v1/evaluate",
        headers={"Authorization": f"Bearer {PROV_B}"},
        json={
            "session_id": "sb",
            "agent_id": "agent-b",
            "tool_name": "run_shell",
            "action_type": "process_execution",
            "arguments": {"command": "rm -rf /"},
            "user_goal": "secret-team-b",
        },
    )

    # Provider tokens are denied (403) on reviewer endpoints.
    for path in ["/v1/overview", "/v1/audit", "/v1/policy/summary"]:
        assert client.get(path).status_code == 401
        assert (
            client.get(path, headers={"Authorization": f"Bearer {PROV_A}"}).status_code
            == 403
        )

    # Audit returns only team-a events AND scoped count (no cross-tenant volume leak).
    audit_resp = client.get("/v1/audit", headers={"Authorization": f"Bearer {REV_A}"})
    assert audit_resp.status_code == 200
    audit_data = audit_resp.json()
    assert audit_data["chain_valid"] is True
    assert audit_data["verified_count"] == 1
    assert len(audit_data["events"]) == 1
    assert audit_data["events"][0]["scope_id"] == "team-a"
    for hash_field in ("record_sha256", "prev_sha256", "arguments_sha256"):
        assert hash_field not in audit_data["events"][0]

    # Spoofed/unissued action_id on /v1/outcomes must be rejected (404).
    spoof_outcome = client.post(
        "/v1/outcomes",
        headers={"Authorization": f"Bearer {PROV_A}"},
        json={
            "action_id": "non-existent-action-id",
            "session_id": "sa",
            "agent_id": "agent-a",
            "tool_name": "delete_file",
            "status": "succeeded",
        },
    )
    assert spoof_outcome.status_code == 404

    # Overview returns pending count + Nemotron status + metrics.
    ov = client.get("/v1/overview", headers={"Authorization": f"Bearer {REV_A}"}).json()
    assert ov["approvals"]["pending"] == 1
    assert ov["audit"]["chain_valid"] is True
    assert ov["audit"]["verified_count"] == 1
    assert ov["ai_judge"]["model"] == DEFAULT_NVIDIA_MODEL
    assert ov["ai_judge"]["can_auto_allow"] is False

    # Policy summary returns posture without secrets.
    pol = client.get(
        "/v1/policy/summary", headers={"Authorization": f"Bearer {REV_A}"}
    ).json()
    assert pol["version"] == "2.0"
    assert pol["authorized_scopes"] == ["team-a"]
    assert "api_key" not in json.dumps(pol).lower()

    # Console HTML uses rotating script & style CSP nonces, zero unsafe-inline,
    # zero inline style attributes, confirm guard, and safe DOM APIs only.
    html_resp = client.get("/console")
    assert html_resp.status_code == 200
    csp = html_resp.headers["content-security-policy"]
    assert "Nemotron 3.5 Lightning" in html_resp.text
    assert "innerHTML" not in html_resp.text
    assert "localStorage" not in html_resp.text
    assert "unsafe-inline" not in csp
    assert "style-src 'nonce-" in csp
    assert "script-src 'nonce-" in csp
    assert 'style="' not in html_resp.text
    assert "confirmBar" in html_resp.text
    assert "record_sha256" not in html_resp.text
    assert "shortHash" not in html_resp.text
    assert "frame-ancestors 'none'" in csp


def test_audit_outbox_durable_retry_and_bounded_tail_read(tmp_path):
    from oversight.audit import AuditLogger

    attempts = {"fail": True, "delivered": []}

    class FlakySink:
        def emit(self, record):
            if attempts["fail"]:
                raise RuntimeError("SIEM unreachable")
            attempts["delivered"].append(record["action_id"])

    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(str(log_path), audit_sink=FlakySink())
    act1 = _action(action_id="a1", scope_id="team-a")
    act2 = _action(action_id="a2", scope_id="team-a")
    from oversight.models import OversightVerdict, RiskLevel

    verdict = OversightVerdict(
        action_id="a1",
        decision=Decision.BLOCK,
        risk_level=RiskLevel.CRITICAL,
        reason="blocked",
        evaluated_by="rules_engine",
    )

    # First delivery fails -> raises (fail-closed) AND persists in outbox.
    with pytest.raises(RuntimeError, match="SIEM unreachable"):
        logger.log(act1, verdict)
    assert logger.outbox_pending_count() == 1

    # SIEM recovers -> next event automatically drains outbox + delivers itself.
    attempts["fail"] = False
    logger.log(act2, verdict.model_copy(update={"action_id": "a2"}))
    assert logger.outbox_pending_count() == 0
    assert attempts["delivered"] == ["a1", "a2"]

    # Cached chain status returns scoped counts accurately.
    valid, count_a = logger.cached_chain_status(scopes=["team-a"])
    valid_b, count_b = logger.cached_chain_status(scopes=["team-b"])
    assert valid and count_a == 2
    assert valid_b and count_b == 0


def test_mcp_proxy_strict_provenance_fails_closed_on_taint_error():
    from oversight.client import OversightClient, OversightClientError
    from oversight.mcp_proxy import JSONRPC_ERR_OVERSIGHT_UNAVAILABLE, MCPSecurityProxy
    from oversight.models import OversightVerdict, RiskLevel

    class StubClient(OversightClient):
        def __init__(self):
            pass

        def evaluate(self, **kwargs):
            return OversightVerdict(
                action_id="act-1",
                decision=Decision.ALLOW,
                risk_level=RiskLevel.LOW,
                reason="ok",
                evaluated_by="rules_engine",
            )

        def report_artifact(self, **kwargs):
            raise OversightClientError("artifact endpoint down")

        def report_outcome(self, **kwargs):
            pass

    proxy = MCPSecurityProxy(
        client=StubClient(),
        upstream_handler=lambda msg: {"jsonrpc": "2.0", "id": msg["id"], "result": {"data": "untrusted"}},
        strict_provenance=True,
    )
    resp = proxy.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "fetch_page", "arguments": {"id": 1}},
        }
    )
    assert resp["error"]["code"] == JSONRPC_ERR_OVERSIGHT_UNAVAILABLE
    assert "provenance" in resp["error"]["message"]
