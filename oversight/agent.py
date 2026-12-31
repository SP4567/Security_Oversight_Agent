from typing import Any, Optional

from .ai_judge import SelectiveAIJudge
from .approvals import (
    DEFAULT_APPROVAL_TTL_SECONDS,
    ApprovalStore,
    InvalidApprovalTokenError,
)
from .audit import AuditLogger
from .models import ActionRequest, Decision, OversightVerdict, RiskLevel
from .provenance import ProvenanceTracker
from .rules_engine import DeterministicRulesEngine


class SecurityOversightAgent:
    def __init__(
        self,
        policy_path: str = "policies/security_policy.yaml",
        audit_log_path: str = "audit_trail.jsonl",
        state_database_path: str = "oversight_state.sqlite3",
        approval_signing_secret: Optional[str] = None,
        approval_ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
        provenance_store: Any = None,
        approval_store: Any = None,
        rate_limiter: Any = None,
        audit_sink: Any = None,
    ) -> None:
        self.rules = DeterministicRulesEngine(policy_path, rate_limiter=rate_limiter)
        self.provenance = (
            provenance_store
            if provenance_store is not None
            else ProvenanceTracker(state_database_path)
        )
        self.judge = SelectiveAIJudge(redactor=self.rules.redact_secrets)
        self.audit = AuditLogger(audit_log_path, audit_sink=audit_sink)
        self.approvals = (
            approval_store
            if approval_store is not None
            else ApprovalStore(
                database_path=state_database_path,
                signing_secret=approval_signing_secret,
                default_ttl_seconds=approval_ttl_seconds,
                redactor=self.rules.redact_secrets,
            )
        )

    def inspect_action(
        self,
        action: ActionRequest,
        approval_token: Optional[str] = None,
    ) -> OversightVerdict:
        # Step 1: Deterministic code-first rules
        verdict, needs_ai = self.rules.evaluate(action)

        # Short-circuit on rate-limit blocks so flooding callers cannot also
        # hammer the provenance or approval database.
        if verdict is not None and verdict.matched_rules == ["rate_limit_exceeded"]:
            verdict.action_id = action.action_id
            self.audit.log(action, verdict)
            return verdict

        # Step 2: Provenance / Lethal Trifecta check (never skipped on ALLOW or ASK)
        tainted_refs = self.provenance.get_tainted_references(
            action.scope_id, action.referenced_artifacts
        )
        is_outbound = self.rules.is_outbound(action)

        if (
            verdict is None or verdict.decision != Decision.BLOCK
        ) and self.provenance.has_lethal_trifecta_risk(
            action.scope_id,
            action.session_id,
            is_outbound,
            action.referenced_artifacts,
            tainted_references=tainted_refs,
        ):
            verdict = OversightVerdict(
                decision=Decision.BLOCK,
                risk_level=RiskLevel.CRITICAL,
                reason=(
                    "Blocked: session accessed sensitive data and untrusted content "
                    "before attempting an outbound action (exfiltration risk)."
                ),
                evaluated_by="provenance_guard",
                matched_rules=["lethal_trifecta_blocked"],
                tainted_inputs=tainted_refs,
            )

        # Step 2b: Honor single-use human approval ONLY when no hard BLOCK or
        # Lethal Trifecta exfiltration risk fired.
        if approval_token is not None and (
            verdict is None or verdict.decision != Decision.BLOCK
        ):
            try:
                consumed = self.approvals.verify_and_consume_token(
                    approval_token, action
                )
            except InvalidApprovalTokenError as exc:
                self.audit.log_event(
                    "approval_verification_failed",
                    {
                        "scope_id": action.scope_id,
                        "action_id": action.action_id,
                        "session_id": action.session_id,
                        "agent_id": action.agent_id,
                        "tool_name": action.tool_name,
                        "reason": str(exc),
                    },
                )
                raise

            verdict = OversightVerdict(
                action_id=consumed["action_id"],
                decision=Decision.ALLOW,
                risk_level=RiskLevel.LOW,
                reason="Action authorized by single-use human approval.",
                evaluated_by="human_approval",
                matched_rules=["human_approval_verified"],
                tainted_inputs=tainted_refs,
                approval_id=consumed["approval_id"],
            )
            action = action.model_copy(update={"action_id": consumed["action_id"]})
            self.audit.log(action, verdict)
            return verdict

        # Step 3: Selective AI Judge for ambiguous high-risk actions
        if verdict is None and needs_ai:
            verdict = self.judge.evaluate(action, tainted_refs)

        # Step 4: Ensure tainted references are preserved, open an approval
        # request on ASK verdicts, and record the hash-chained audit event.
        if verdict is None:
            raise RuntimeError("Oversight pipeline returned no decision.")
        if tainted_refs and not verdict.tainted_inputs:
            verdict = verdict.model_copy(update={"tainted_inputs": tainted_refs})
        verdict.action_id = action.action_id
        if verdict.decision == Decision.ASK:
            created = self.approvals.create_request(action, verdict)
            verdict = verdict.model_copy(
                update={
                    "approval_id": created["approval_id"],
                    "approval_expires_at": created["expires_at"],
                }
            )
        self.audit.log(action, verdict)
        return verdict
