import json
import threading
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from oversight import (
    ActionBlockedError,
    ActionRequest,
    ApprovalConflictError,
    ApprovalRequiredError,
    ApprovalStore,
    Decision,
    OversightClient,
    OversightClientError,
    SecurityOversightAgent,
    TrustLevel,
)
from oversight.api import create_app
from oversight.audit import verify_audit_chain


ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / "policies" / "security_policy.yaml"

PROVIDER_A = "a" * 40
PROVIDER_B = "b" * 40
REVIEWER_A = "r" * 40
REVIEWER_B = "q" * 40
SIGNING_SECRET = "s" * 48


def make_env(tmp_path, clock=None, ttl_seconds=900):
    audit_path = tmp_path / "audit.jsonl"
    state_path = tmp_path / "state.sqlite3"
    oversight = SecurityOversightAgent(
        policy_path=str(POLICY_PATH),
        audit_log_path=str(audit_path),
        state_database_path=str(state_path),
        approval_signing_secret=SIGNING_SECRET,
        approval_ttl_seconds=ttl_seconds,
    )
    if clock is not None:
        oversight.approvals._clock = clock
    app = create_app(
        oversight=oversight,
        token_scopes={PROVIDER_A: "team-a", PROVIDER_B: "team-b"},
        reviewer_tokens={
            REVIEWER_A: {"reviewer_id": "alice@corp.test", "scopes": ["team-a"]},
            REVIEWER_B: {"reviewer_id": "bob@corp.test", "scopes": ["team-b"]},
        },
    )
    return oversight, app, TestClient(app), audit_path


def test_full_end_to_end_approval_flow_and_hash_chain(tmp_path):
    _, _, client, audit_path = make_env(tmp_path)
    prov_a = {"Authorization": f"Bearer {PROVIDER_A}"}
    rev_a = {"Authorization": f"Bearer {REVIEWER_A}"}

    # Secret inside a non-outbound ASK action's arguments/user_goal must be
    # redacted before showing to reviewer. (Outbound secrets are hard-blocked.)
    secret_value = "ghp_" + "X" * 24
    action_body = {
        "session_id": "sess-1",
        "agent_id": "ops-bot",
        "tool_name": "delete_file",
        "action_type": "file_write",
        "arguments": {"path": "tmp/invoice.bak", "note": secret_value},
        "user_goal": f"Clean invoice backup using {secret_value}",
    }

    # 1. Initial evaluation -> ASK with approval_id
    eval_resp = client.post("/v1/evaluate", headers=prov_a, json=action_body)
    assert eval_resp.status_code == 200
    verdict = eval_resp.json()
    assert verdict["decision"] == Decision.ASK.value
    approval_id = verdict["approval_id"]
    action_id = verdict["action_id"]
    assert approval_id and action_id

    # 2. Reviewer lists pending approvals; secrets are redacted.
    listed = client.get("/v1/approvals?status=pending", headers=rev_a)
    assert listed.status_code == 200
    approvals = listed.json()["approvals"]
    assert len(approvals) == 1
    assert approvals[0]["approval_id"] == approval_id
    serialized_view = json.dumps(approvals[0])
    assert secret_value not in serialized_view
    assert "[REDACTED_SECRET]" in serialized_view

    # 3. Reviewer approves.
    decided = client.post(
        f"/v1/approvals/{approval_id}/decide",
        headers=rev_a,
        json={"decision": "approve", "note": "Verified invoice #42"},
    )
    assert decided.status_code == 200
    assert decided.json()["status"] == "approved"
    assert decided.json()["reviewer_id"] == "alice@corp.test"
    assert "approval_token" not in decided.json()

    # GET does not leak token either.
    status_view = client.get(f"/v1/approvals/{approval_id}", headers=prov_a)
    assert status_view.status_code == 200
    assert status_view.json()["status"] == "approved"
    assert "approval_token" not in status_view.json()

    # 4. Provider claims single-use token exactly once.
    claimed = client.post(f"/v1/approvals/{approval_id}/claim", headers=prov_a)
    assert claimed.status_code == 200
    token = claimed.json()["approval_token"]
    assert token

    second_claim = client.post(f"/v1/approvals/{approval_id}/claim", headers=prov_a)
    assert second_claim.status_code == 409

    # 5. Provider retries with exact action + approval token -> ALLOW.
    retry_headers = {**prov_a, "X-Oversight-Approval-Token": token}
    retry_resp = client.post("/v1/evaluate", headers=retry_headers, json=action_body)
    assert retry_resp.status_code == 200
    retry_verdict = retry_resp.json()
    assert retry_verdict["decision"] == Decision.ALLOW.value
    assert retry_verdict["evaluated_by"] == "human_approval"
    assert retry_verdict["action_id"] == action_id

    # 6. Replay of consumed token MUST fail closed (403).
    replay = client.post("/v1/evaluate", headers=retry_headers, json=action_body)
    assert replay.status_code == 403

    # 7. Provider records execution outcome (secrets redacted).
    outcome = client.post(
        "/v1/outcomes",
        headers=prov_a,
        json={
            "action_id": action_id,
            "session_id": "sess-1",
            "agent_id": "ops-bot",
            "tool_name": "delete_file",
            "status": "succeeded",
            "error_summary": "",
            "duration_ms": 42,
        },
    )
    assert outcome.status_code == 200

    # Raw approval token must NEVER appear in the audit log.
    raw_audit = audit_path.read_text(encoding="utf-8")
    assert token not in raw_audit
    assert secret_value not in raw_audit

    # Entire lifecycle chain verifies intact.
    is_valid, count = verify_audit_chain(str(audit_path))
    assert is_valid
    assert count == 6  # ask + approval_decision + approval_claimed + allow + replay_fail + outcome


def test_separation_of_duties_and_cross_tenant_isolation(tmp_path):
    _, _, client, _ = make_env(tmp_path)
    prov_a = {"Authorization": f"Bearer {PROVIDER_A}"}
    prov_b = {"Authorization": f"Bearer {PROVIDER_B}"}
    rev_a = {"Authorization": f"Bearer {REVIEWER_A}"}
    rev_b = {"Authorization": f"Bearer {REVIEWER_B}"}

    # Reusing a provider token as reviewer must fail startup.
    with pytest.raises(ValueError, match="distinct from provider"):
        create_app(
            token_scopes={PROVIDER_A: "team-a"},
            reviewer_tokens={
                PROVIDER_A: {"reviewer_id": "self", "scopes": ["team-a"]}
            },
        )

    # Provider creates an approval request in team-a.
    resp = client.post(
        "/v1/evaluate",
        headers=prov_a,
        json={
            "session_id": "s1",
            "agent_id": "bot",
            "tool_name": "delete_file",
            "action_type": "file_write",
            "arguments": {"path": "tmp/cache"},
            "user_goal": "Clean cache",
        },
    )
    approval_id = resp.json()["approval_id"]

    # Provider cannot list or decide approvals.
    assert client.get("/v1/approvals", headers=prov_a).status_code == 403
    assert (
        client.post(
            f"/v1/approvals/{approval_id}/decide",
            headers=prov_a,
            json={"decision": "approve"},
        ).status_code
        == 403
    )

    # Reviewer cannot evaluate, report artifacts, claim tokens, or post outcomes.
    assert (
        client.post(
            "/v1/evaluate",
            headers=rev_a,
            json={
                "session_id": "s1",
                "agent_id": "bot",
                "tool_name": "read_file",
                "arguments": {},
                "user_goal": "x",
            },
        ).status_code
        == 401
    )
    assert (
        client.post(f"/v1/approvals/{approval_id}/claim", headers=rev_a).status_code
        == 401
    )

    # team-b reviewer & provider cannot see, decide, or claim team-a approval.
    assert client.get("/v1/approvals", headers=rev_b).json()["approvals"] == []
    assert client.get(f"/v1/approvals/{approval_id}", headers=rev_b).status_code == 404
    assert client.get(f"/v1/approvals/{approval_id}", headers=prov_b).status_code == 404
    assert (
        client.post(
            f"/v1/approvals/{approval_id}/decide",
            headers=rev_b,
            json={"decision": "approve"},
        ).status_code
        == 404
    )
    client.post(
        f"/v1/approvals/{approval_id}/decide",
        headers=rev_a,
        json={"decision": "approve"},
    )
    assert (
        client.post(f"/v1/approvals/{approval_id}/claim", headers=prov_b).status_code
        == 404
    )


def test_argument_tampering_and_concurrent_token_consumption(tmp_path):
    oversight, _, client, _ = make_env(tmp_path)
    prov_a = {"Authorization": f"Bearer {PROVIDER_A}"}
    rev_a = {"Authorization": f"Bearer {REVIEWER_A}"}

    action_body = {
        "session_id": "s1",
        "agent_id": "bot",
        "tool_name": "transfer_funds",
        "action_type": "financial_transaction",
        "arguments": {"amount": 50, "destination": "acct-1"},
        "user_goal": "Send $50",
    }
    approval_id = client.post("/v1/evaluate", headers=prov_a, json=action_body).json()[
        "approval_id"
    ]
    client.post(
        f"/v1/approvals/{approval_id}/decide",
        headers=rev_a,
        json={"decision": "approve"},
    )
    token = client.post(f"/v1/approvals/{approval_id}/claim", headers=prov_a).json()[
        "approval_token"
    ]

    # Tampered argument (amount 50 -> 50000) MUST be rejected and token stays unconsumed.
    tampered = {**action_body, "arguments": {"amount": 50000, "destination": "acct-1"}}
    assert (
        client.post(
            "/v1/evaluate",
            headers={**prov_a, "X-Oversight-Approval-Token": token},
            json=tampered,
        ).status_code
        == 403
    )

    # Concurrent retries with the exact valid token: exactly ONE succeeds.
    successes = 0
    failures = 0
    lock = threading.Lock()

    def retry():
        nonlocal successes, failures
        req = ActionRequest(
            scope_id="team-a",
            session_id="s1",
            agent_id="bot",
            tool_name="transfer_funds",
            action_type="financial_transaction",
            arguments={"amount": 50, "destination": "acct-1"},
            user_goal="Send $50",
        )
        try:
            verdict = oversight.inspect_action(req, approval_token=token)
            assert verdict.decision == Decision.ALLOW
            with lock:
                successes += 1
        except Exception:
            with lock:
                failures += 1

    threads = [threading.Thread(target=retry) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert successes == 1
    assert failures == 4


def test_human_approval_cannot_override_hard_block_or_lethal_trifecta(tmp_path):
    oversight, _, client, _ = make_env(tmp_path)
    prov_a = {"Authorization": f"Bearer {PROVIDER_A}"}
    rev_a = {"Authorization": f"Bearer {REVIEWER_A}"}

    action_body = {
        "session_id": "s-trifecta",
        "agent_id": "bot",
        "tool_name": "send_email",
        "action_type": "email_send",
        "arguments": {"to": "external@example.test", "body": "summary"},
        "user_goal": "Send summary",
        "referenced_artifacts": ["notes.txt"],
    }
    approval_id = client.post("/v1/evaluate", headers=prov_a, json=action_body).json()[
        "approval_id"
    ]
    client.post(
        f"/v1/approvals/{approval_id}/decide",
        headers=rev_a,
        json={"decision": "approve"},
    )
    token = client.post(f"/v1/approvals/{approval_id}/claim", headers=prov_a).json()[
        "approval_token"
    ]

    # After approval is granted, the session reads sensitive + untrusted data.
    oversight.provenance.record_artifact(
        "team-a", "evil.txt", TrustLevel.UNTRUSTED, session_id="s-trifecta"
    )
    oversight.provenance.record_artifact(
        "team-a",
        "pii.csv",
        TrustLevel.TRUSTED,
        contains_sensitive_data=True,
        session_id="s-trifecta",
    )

    resp = client.post(
        "/v1/evaluate",
        headers={**prov_a, "X-Oversight-Approval-Token": token},
        json=action_body,
    )
    assert resp.status_code == 200
    assert resp.json()["decision"] == Decision.BLOCK.value
    assert resp.json()["matched_rules"] == ["lethal_trifecta_blocked"]


def test_expired_and_denied_approvals_cannot_be_claimed(tmp_path):
    current_time = [1000.0]
    store = ApprovalStore(
        database_path=str(tmp_path / "exp.sqlite3"),
        signing_secret=SIGNING_SECRET,
        default_ttl_seconds=60,
        clock=lambda: current_time[0],
    )
    oversight, _, client, _ = make_env(tmp_path, clock=lambda: current_time[0], ttl_seconds=60)
    prov_a = {"Authorization": f"Bearer {PROVIDER_A}"}
    rev_a = {"Authorization": f"Bearer {REVIEWER_A}"}

    # Denied approval cannot be claimed.
    r1 = client.post(
        "/v1/evaluate",
        headers=prov_a,
        json={
            "session_id": "s1",
            "agent_id": "bot",
            "tool_name": "delete_file",
            "action_type": "file_write",
            "arguments": {"path": "a"},
            "user_goal": "delete a",
        },
    )
    id1 = r1.json()["approval_id"]
    deny_resp = client.post(
        f"/v1/approvals/{id1}/decide",
        headers=rev_a,
        json={"decision": "deny", "note": "not authorized"},
    )
    assert deny_resp.json()["status"] == "denied"
    assert client.post(f"/v1/approvals/{id1}/claim", headers=prov_a).status_code == 409

    # Expired approval cannot be decided.
    r2 = client.post(
        "/v1/evaluate",
        headers=prov_a,
        json={
            "session_id": "s1",
            "agent_id": "bot",
            "tool_name": "delete_file",
            "action_type": "file_write",
            "arguments": {"path": "b"},
            "user_goal": "delete b",
        },
    )
    id2 = r2.json()["approval_id"]
    current_time[0] += 61.0
    assert (
        client.post(
            f"/v1/approvals/{id2}/decide",
            headers=rev_a,
            json={"decision": "approve"},
        ).status_code
        == 409
    )
    assert client.get(f"/v1/approvals/{id2}", headers=prov_a).json()["status"] == "expired"
    assert store is not None


def test_oversight_client_sdk_fail_closed_and_e2e_retry(tmp_path):
    _, app, rev_client, audit_path = make_env(tmp_path)
    rev_a = {"Authorization": f"Bearer {REVIEWER_A}"}

    # Plaintext HTTP to remote host must be refused by SDK.
    with pytest.raises(ValueError, match="Use HTTPS"):
        OversightClient("http://oversight.example.com", PROVIDER_A)

    executed = []

    def real_delete(path: str) -> str:
        executed.append(path)
        return f"deleted:{path}"

    def bridge_to_testclient(request: httpx.Request) -> httpx.Response:
        resp = rev_client.request(
            request.method,
            request.url.path + (f"?{request.url.query.decode()}" if request.url.query else ""),
            headers=dict(request.headers),
            content=request.content,
        )
        return httpx.Response(
            status_code=resp.status_code,
            headers=dict(resp.headers),
            content=resp.content,
        )

    transport = httpx.MockTransport(bridge_to_testclient)
    with OversightClient(
        "https://oversight.test",
        PROVIDER_A,
        transport=transport,
    ) as sdk:
        # 1. Blocked action raises ActionBlockedError and does NOT run tool.
        with pytest.raises(ActionBlockedError):
            sdk.execute_guarded(
                session_id="s1",
                agent_id="sdk-agent",
                tool_name="run_shell",
                action_type="process_execution",
                arguments={"command": "rm -rf /"},
                user_goal="wipe",
                tool_fn=lambda command: executed.append(command),
            )
        assert executed == []

        # 2. ASK action raises ApprovalRequiredError and does NOT run tool.
        with pytest.raises(ApprovalRequiredError) as exc_info:
            sdk.execute_guarded(
                session_id="s1",
                agent_id="sdk-agent",
                tool_name="delete_file",
                action_type="file_write",
                arguments={"path": "cache.tmp"},
                user_goal="cleanup",
                tool_fn=real_delete,
            )
        assert executed == []
        approval_id = exc_info.value.approval_id
        assert approval_id

        # 3. Reviewer approves; SDK retries with single-use token and executes.
        rev_client.post(
            f"/v1/approvals/{approval_id}/decide",
            headers=rev_a,
            json={"decision": "approve", "note": "ok"},
        )
        result = sdk.retry_with_approval(
            approval_id=approval_id,
            session_id="s1",
            agent_id="sdk-agent",
            tool_name="delete_file",
            action_type="file_write",
            arguments={"path": "cache.tmp"},
            user_goal="cleanup",
            tool_fn=real_delete,
        )
        assert result == "deleted:cache.tmp"
        assert executed == ["cache.tmp"]

    # Sidecar unreachable -> fail closed with OversightClientError.
    def failing_handler(request):
        raise httpx.ConnectError("sidecar down")

    with OversightClient(
        "https://oversight.test",
        PROVIDER_A,
        transport=httpx.MockTransport(failing_handler),
    ) as down_sdk:
        with pytest.raises(OversightClientError):
            down_sdk.execute_guarded(
                session_id="s1",
                agent_id="sdk-agent",
                tool_name="read_file",
                arguments={"path": "README.md"},
                user_goal="read",
                tool_fn=lambda path: executed.append(path),
            )
    assert executed == ["cache.tmp"]

    is_valid, count = verify_audit_chain(str(audit_path))
    assert is_valid
    assert count >= 6
