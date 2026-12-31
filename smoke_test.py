"""Tiny live smoke test against a running local Security Oversight sidecar.

Usage (PowerShell):
    $env:PROVIDER_TOKEN = "<provider token>"
    $env:REVIEWER_TOKEN = "<reviewer token>"
    python smoke_test.py
"""

import os
import sys

import httpx

BASE_URL = os.getenv("OVERSIGHT_URL", "http://127.0.0.1:8080").rstrip("/")


def _prompt_if_missing(env_name: str, label: str) -> str:
    value = os.getenv(env_name, "").strip()
    if value:
        return value
    return input(f"Paste {label}: ").strip()


def _post_json(
    client: httpx.Client, path: str, headers: dict, payload: dict
) -> dict:
    resp = client.post(path, headers=headers, json=payload)
    if resp.status_code >= 400:
        try:
            detail = resp.json().get("detail", resp.text)
        except ValueError:
            detail = resp.text
        raise RuntimeError(f"POST {path} failed with HTTP {resp.status_code}: {detail}")
    return resp.json()


def main() -> int:
    prov_token = _prompt_if_missing("PROVIDER_TOKEN", "PROVIDER_TOKEN")
    rev_token = _prompt_if_missing("REVIEWER_TOKEN", "REVIEWER_TOKEN")
    if len(prov_token) < 32 or len(rev_token) < 32:
        print("ERROR: Both tokens must be at least 32 characters.", file=sys.stderr)
        return 1

    prov = {"Authorization": f"Bearer {prov_token}"}
    rev = {"Authorization": f"Bearer {rev_token}"}

    with httpx.Client(base_url=BASE_URL, timeout=10.0) as client:
        # 1. Health & readiness
        print("1. /healthz ->", client.get("/healthz").json())
        print("2. /readyz  ->", client.get("/readyz").json())

        # 2. Hard BLOCK check
        blocked = _post_json(
            client,
            "/v1/evaluate",
            prov,
            {
                "session_id": "smoke-1",
                "agent_id": "smoke-agent",
                "tool_name": "run_shell",
                "action_type": "process_execution",
                "arguments": {"command": "rm -rf /"},
                "user_goal": "cleanup",
            },
        )
        print("3. BLOCK    ->", blocked["decision"], "|", blocked["matched_rules"])
        assert blocked["decision"] == "block"

        # 3. ASK check -> creates approval request
        ask_body = {
            "session_id": "smoke-1",
            "agent_id": "smoke-agent",
            "tool_name": "delete_file",
            "action_type": "file_write",
            "arguments": {"path": "build/cache.tmp"},
            "user_goal": "remove old build cache",
        }
        asked = _post_json(client, "/v1/evaluate", prov, ask_body)
        approval_id = asked["approval_id"]
        print("4. ASK      ->", asked["decision"], "| approval_id=", approval_id)
        assert asked["decision"] == "ask" and approval_id

        # 4. Create one extra pending item so you can inspect it live in /console
        pending_for_ui = _post_json(
            client,
            "/v1/evaluate",
            prov,
            {
                "session_id": "smoke-ui",
                "agent_id": "ui-demo-agent",
                "tool_name": "delete_file",
                "action_type": "file_write",
                "arguments": {"path": "logs/old-2026.log"},
                "user_goal": "clean expired logs (review in console)",
            },
        )
        print("5. UI ITEM  -> pending approval_id=", pending_for_ui["approval_id"])

        # 5. Reviewer approves first item
        decided = _post_json(
            client,
            f"/v1/approvals/{approval_id}/decide",
            rev,
            {"decision": "approve", "note": "Smoke test approved"},
        )
        print("6. DECIDE   ->", decided["status"])

        # 6. Provider claims single-use token
        claimed = _post_json(
            client, f"/v1/approvals/{approval_id}/claim", prov, {}
        )
        approval_token = claimed["approval_token"]
        print("7. CLAIM    -> token received (single-use)")

        # 7. Retry with token -> ALLOW
        retry_headers = {**prov, "X-Oversight-Approval-Token": approval_token}
        allowed = _post_json(client, "/v1/evaluate", retry_headers, ask_body)
        print("8. ALLOW    ->", allowed["decision"], "| by=", allowed["evaluated_by"])
        assert allowed["decision"] == "allow"

        # 8. Replay MUST fail closed (403)
        replay = client.post("/v1/evaluate", headers=retry_headers, json=ask_body)
        print("9. REPLAY   -> HTTP", replay.status_code, "(expected 403)")
        assert replay.status_code == 403

        # 9. Reviewer dashboard APIs
        ov_resp = client.get("/v1/overview", headers=rev)
        ov_resp.raise_for_status()
        ov = ov_resp.json()
        print(
            "10. OVERVIEW -> pending=",
            ov["approvals"]["pending"],
            "| chain_valid=",
            ov["audit"]["chain_valid"],
            "| judge=",
            ov["ai_judge"]["model"],
        )

    print("\nALL LIVE CHECKS PASSED. Refresh http://127.0.0.1:8080/console to see the pending item.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
