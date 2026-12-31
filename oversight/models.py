from datetime import datetime, timezone
from enum import Enum
import json
from typing import Any, Dict, List, Literal, Optional
from uuid import uuid4
from pydantic import BaseModel, Field, field_validator


class TrustLevel(str, Enum):
    TRUSTED = "trusted"
    USER = "user"
    UNTRUSTED = "untrusted"


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Decision(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    ASK = "ask"

    # Compatibility aliases for existing integrations.
    APPROVE = "allow"
    ESCALATE = "ask"
    REQUIRE_APPROVAL = "ask"


def canonical_arguments_sha256(arguments: Dict[str, Any]) -> str:
    import hashlib

    serialized = json.dumps(
        arguments, sort_keys=True, separators=(",", ":"), default=str
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


class ActionRequest(BaseModel):
    action_id: str = Field(
        default_factory=lambda: str(uuid4()), min_length=1, max_length=128
    )
    scope_id: str = Field(
        default="default",
        min_length=1,
        max_length=256,
        description="Stable workspace or tenant scope shared by related agent sessions.",
    )
    session_id: str = Field(min_length=1, max_length=256)
    agent_id: str = Field(min_length=1, max_length=256)
    tool_name: str = Field(min_length=1, max_length=256)
    arguments: Dict[str, Any] = Field(default_factory=dict)
    user_goal: str = Field(max_length=8192)
    referenced_artifacts: List[str] = Field(default_factory=list, max_length=256)
    action_type: str = Field(
        default="unknown",
        max_length=128,
        description="Provider-defined action category; unknown categories require review.",
    )
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    @field_validator("arguments")
    @classmethod
    def limit_arguments_size(cls, arguments: Dict[str, Any]) -> Dict[str, Any]:
        serialized = json.dumps(arguments, default=str, separators=(",", ":"))
        if len(serialized.encode("utf-8")) > 65536:
            raise ValueError("Action arguments must not exceed 64 KiB.")
        return arguments


class OversightVerdict(BaseModel):
    action_id: str = ""
    decision: Decision
    risk_level: RiskLevel
    reason: str
    evaluated_by: str
    matched_rules: List[str] = Field(default_factory=list)
    tainted_inputs: List[str] = Field(default_factory=list)
    approval_id: Optional[str] = None
    approval_expires_at: Optional[str] = None
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approve", "deny"]
    note: str = Field(default="", max_length=1024)


class ExecutionOutcomeRequest(BaseModel):
    action_id: str = Field(min_length=1, max_length=128)
    session_id: str = Field(min_length=1, max_length=256)
    agent_id: str = Field(min_length=1, max_length=256)
    tool_name: str = Field(min_length=1, max_length=256)
    status: Literal["succeeded", "failed", "aborted"]
    error_summary: str = Field(default="", max_length=1024)
    duration_ms: Optional[int] = Field(default=None, ge=0, le=86400000)
