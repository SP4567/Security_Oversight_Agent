from typing import Any, Callable, Dict, List
from oversight import ActionRequest, Decision, SecurityOversightAgent


class SecurityBlockedError(Exception):
    """Raised when the Security Oversight Agent blocks a tool call."""


class GuardedToolExecutor:
    def __init__(
        self,
        oversight: SecurityOversightAgent,
        human_approver: Callable[[ActionRequest, str], bool],
    ) -> None:
        self.oversight = oversight
        self.human_approver = human_approver
        self._tools: Dict[str, Callable[..., str]] = {
            "read_file": lambda path: f"[OK] Read contents of {path}",
            "run_shell": lambda command: f"[OK] Executed shell: {command}",
            "http_post": lambda url, body: f"[OK] POSTed to {url}",
            "send_email": lambda to, body: f"[OK] Sent email to {to}",
            "delete_file": lambda path: f"[OK] Deleted {path}",
        }

    def register_tool(self, name: str, tool: Callable[..., str]) -> None:
        if not name or name in self._tools:
            raise ValueError(f"Tool name is empty or already registered: {name!r}")
        self._tools[name] = tool

    def execute(
        self,
        session_id: str,
        agent_id: str,
        user_goal: str,
        tool_name: str,
        arguments: Dict[str, Any],
        referenced_artifacts: List[str] | None = None,
        scope_id: str = "default",
        action_type: str = "unknown",
    ) -> str:
        action = ActionRequest(
            scope_id=scope_id,
            session_id=session_id,
            agent_id=agent_id,
            tool_name=tool_name,
            arguments=arguments,
            user_goal=user_goal,
            referenced_artifacts=referenced_artifacts or [],
            action_type=action_type,
        )

        verdict = self.oversight.inspect_action(action)
        print(
            f"  -> Oversight [{verdict.evaluated_by}] | "
            f"Decision: {verdict.decision.value} ({verdict.risk_level.value}) | "
            f"Reason: {verdict.reason}"
        )

        if verdict.decision == Decision.BLOCK:
            raise SecurityBlockedError(verdict.reason)

        if verdict.decision == Decision.ASK:
            approved = self.human_approver(action, verdict.reason)
            if not approved:
                raise SecurityBlockedError("Human reviewer denied the action.")

        tool_fn = self._tools.get(tool_name)
        if not tool_fn:
            raise ValueError(f"Unknown tool: {tool_name}")

        return tool_fn(**arguments)