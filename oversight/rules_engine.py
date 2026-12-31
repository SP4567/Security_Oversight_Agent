import json
import re
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlparse

import yaml

from .models import ActionRequest, Decision, OversightVerdict, RiskLevel


ALLOWED_POLICY_KEYS = frozenset(
    {
        "version",
        "blocked_tools",
        "allowed_tools",
        "high_risk_action_types",
        "high_risk_tools",
        "outbound_tools",
        "outbound_action_types",
        "allowed_domains",
        "allowed_email_domains",
        "blocked_command_patterns",
        "secret_patterns",
        "rules",
        "max_actions_per_minute",
        "max_artifacts_per_minute",
    }
)
ALLOWED_RULE_KEYS = frozenset({"name", "tool_name", "action_type", "decision", "reason"})
DEFAULT_OUTBOUND_ACTION_TYPES = frozenset(
    {"external_request", "email_send", "financial_transaction"}
)
URL_KEY_EXACT = frozenset(
    {"url", "uri", "endpoint", "webhook", "href", "callback", "target_url"}
)
URL_KEY_SUFFIXES = ("_url", "_uri", "_endpoint", "_webhook", "_href")
COMMAND_KEYS = frozenset({"command", "cmd", "script", "shell_command", "code"})
EMBEDDED_URL_RE = re.compile(r"\b(?:https?|ftp|file)://[^\s'\"<>)\]]+", re.IGNORECASE)
EMAIL_ADDRESS_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
EMAIL_KEYS = frozenset({"to", "cc", "bcc", "recipient", "recipients"})
REDACTED_MARKER = "[REDACTED_SECRET]"


class DeterministicRulesEngine:
    def __init__(self, policy_path: str, rate_limiter: Any = None) -> None:
        with open(Path(policy_path), "r", encoding="utf-8") as policy_file:
            policy = yaml.safe_load(policy_file)
        if not isinstance(policy, dict):
            raise ValueError("Security policy must be a YAML mapping.")
        unknown_keys = set(policy.keys()) - ALLOWED_POLICY_KEYS
        if unknown_keys:
            raise ValueError(
                f"Unknown policy field(s): {', '.join(sorted(str(k) for k in unknown_keys))}."
            )
        self.policy = policy

        self.blocked_tools = self._string_set("blocked_tools")
        self.allowed_tools = self._string_set("allowed_tools")
        self.high_risk_tools = self._string_set("high_risk_tools")
        self.high_risk_action_types = self._string_set("high_risk_action_types")
        self.outbound_tools = self._string_set(
            "outbound_tools", {"http_post", "send_email"}
        )
        self.outbound_action_types = self._string_set(
            "outbound_action_types", set(DEFAULT_OUTBOUND_ACTION_TYPES)
        )
        self.allowed_domains = {
            domain.lower().rstrip(".")
            for domain in self._string_set("allowed_domains")
        }
        self.allowed_email_domains = {
            domain.lower().rstrip(".")
            for domain in self._string_set("allowed_email_domains")
        }
        self.max_rpm = int(self.policy.get("max_actions_per_minute", 30))
        if self.max_rpm < 1:
            raise ValueError("max_actions_per_minute must be a positive integer.")
        self.max_artifacts_rpm = int(self.policy.get("max_artifacts_per_minute", 120))
        if self.max_artifacts_rpm < 1:
            raise ValueError("max_artifacts_per_minute must be a positive integer.")

        self.blocked_cmd_regexes = [
            re.compile(pattern, re.IGNORECASE)
            for pattern in self._string_list("blocked_command_patterns")
        ]
        self.secret_regexes = [
            re.compile(pattern, re.IGNORECASE)
            for pattern in self._string_list("secret_patterns")
        ]
        self.rules = self._validated_rules()

        self._external_rate_limiter = rate_limiter
        self._rate_lock = threading.Lock()
        self._rate_window: Dict[str, Deque[float]] = defaultdict(deque)
        self._artifact_rate_window: Dict[str, Deque[float]] = defaultdict(deque)
        self._last_prune = time.monotonic()

    def _string_list(self, key: str) -> List[str]:
        values = self.policy.get(key, [])
        if not isinstance(values, list) or not all(
            isinstance(value, str) and value for value in values
        ):
            raise ValueError(f"Policy field '{key}' must be a list of non-empty strings.")
        return values

    def _string_set(self, key: str, default: Optional[Set[str]] = None) -> Set[str]:
        values = self.policy.get(key, list(default or set()))
        if not isinstance(values, list) or not all(
            isinstance(value, str) and value for value in values
        ):
            raise ValueError(f"Policy field '{key}' must be a list of non-empty strings.")
        return set(values)

    def _validated_rules(self) -> List[dict]:
        rules = self.policy.get("rules", [])
        if not isinstance(rules, list):
            raise ValueError("Policy field 'rules' must be a list.")
        validated = []
        for rule in rules:
            if not isinstance(rule, dict):
                raise ValueError("Each policy rule must be a YAML mapping.")
            unknown = set(rule.keys()) - ALLOWED_RULE_KEYS
            if unknown:
                raise ValueError(
                    f"Policy rule has unknown field(s): {', '.join(sorted(str(k) for k in unknown))}."
                )
            if not isinstance(rule.get("name"), str) or not rule["name"]:
                raise ValueError("Each policy rule must have a non-empty name.")
            if rule.get("decision") not in {"block", "ask"}:
                raise ValueError(
                    f"Policy rule '{rule['name']}' decision must be 'block' or 'ask'."
                )
            if not any(
                isinstance(rule.get(field), str) and rule[field]
                for field in ("tool_name", "action_type")
            ):
                raise ValueError(
                    f"Policy rule '{rule['name']}' must match a tool_name or action_type."
                )
            validated.append(rule)
        return validated

    def is_outbound(self, action: ActionRequest) -> bool:
        return (
            action.tool_name in self.outbound_tools
            or action.action_type in self.outbound_action_types
        )

    def contains_secret(self, value: Any) -> bool:
        serialized = json.dumps(value, sort_keys=True, default=str)
        return any(pattern.search(serialized) for pattern in self.secret_regexes)

    def redact_secrets(self, value: Any) -> Any:
        if isinstance(value, str):
            redacted = value
            for pattern in self.secret_regexes:
                redacted = pattern.sub(REDACTED_MARKER, redacted)
            return redacted
        if isinstance(value, dict):
            return {str(k): self.redact_secrets(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.redact_secrets(item) for item in value]
        if isinstance(value, tuple):
            return [self.redact_secrets(item) for item in value]
        return value

    def _prune_windows(self, windows: Dict[str, Deque[float]], now: float) -> None:
        stale_keys = [
            key for key, dq in windows.items() if not dq or now - dq[-1] > 60.0
        ]
        for key in stale_keys:
            del windows[key]

    def _consume_token(
        self, windows: Dict[str, Deque[float]], key: str, limit: int, now: float
    ) -> bool:
        window = windows[key]
        while window and now - window[0] > 60.0:
            window.popleft()
        if len(window) >= limit:
            return False
        window.append(now)
        return True

    def _check_rate_limit(self, scope_id: str, agent_id: str = "") -> bool:
        if self._external_rate_limiter is not None:
            if not self._external_rate_limiter.allow(
                f"scope:{scope_id}", self.max_rpm, 60.0
            ):
                return False
            if agent_id and not self._external_rate_limiter.allow(
                f"agent:{scope_id}:{agent_id}", self.max_rpm, 60.0
            ):
                return False
            return True
        now = time.monotonic()
        with self._rate_lock:
            if now - self._last_prune > 60.0:
                self._prune_windows(self._rate_window, now)
                self._prune_windows(self._artifact_rate_window, now)
                self._last_prune = now
            scope_key = f"scope:{scope_id}"
            scope_window = self._rate_window[scope_key]
            while scope_window and now - scope_window[0] > 60.0:
                scope_window.popleft()
            if len(scope_window) >= self.max_rpm:
                return False
            if agent_id:
                agent_key = f"agent:{scope_id}:{agent_id}"
                agent_window = self._rate_window[agent_key]
                while agent_window and now - agent_window[0] > 60.0:
                    agent_window.popleft()
                if len(agent_window) >= self.max_rpm:
                    return False
                agent_window.append(now)
            scope_window.append(now)
            return True

    def check_artifact_rate_limit(self, scope_id: str) -> bool:
        if self._external_rate_limiter is not None:
            return bool(
                self._external_rate_limiter.allow(
                    f"artifact:{scope_id}", self.max_artifacts_rpm, 60.0
                )
            )
        now = time.monotonic()
        with self._rate_lock:
            if now - self._last_prune > 60.0:
                self._prune_windows(self._rate_window, now)
                self._prune_windows(self._artifact_rate_window, now)
                self._last_prune = now
            return self._consume_token(
                self._artifact_rate_window, scope_id, self.max_artifacts_rpm, now
            )

    def _is_url_key(self, key: str) -> bool:
        lower = key.lower()
        return lower in URL_KEY_EXACT or lower.endswith(URL_KEY_SUFFIXES)

    def _is_allowed_url(self, raw_url: str) -> bool:
        try:
            parsed_url = urlparse(raw_url.strip())
            host = (parsed_url.hostname or "").lower().rstrip(".")
            port = parsed_url.port
        except ValueError:
            return False
        if (
            parsed_url.scheme.lower() != "https"
            or parsed_url.username is not None
            or parsed_url.password is not None
            or port not in (None, 443)
            or not host
            or host not in self.allowed_domains
        ):
            return False
        return True

    def _iter_outbound_urls(self, value: Any, key: str = "") -> Iterable[str]:
        if isinstance(value, str):
            if key and self._is_url_key(key):
                yield value
                return
            for match in EMBEDDED_URL_RE.findall(value):
                yield match
            return
        if isinstance(value, dict):
            for child_key, child_val in value.items():
                yield from self._iter_outbound_urls(child_val, str(child_key))
            return
        if isinstance(value, (list, tuple)):
            for item in value:
                yield from self._iter_outbound_urls(item, key)

    def _iter_email_domains(self, value: Any, key: str = "") -> Iterable[str]:
        if isinstance(value, str):
            if key.lower() in EMAIL_KEYS:
                for domain in EMAIL_ADDRESS_RE.findall(value):
                    yield domain.lower().rstrip(".")
            return
        if isinstance(value, dict):
            for child_key, child_val in value.items():
                yield from self._iter_email_domains(child_val, str(child_key))
            return
        if isinstance(value, (list, tuple)):
            for item in value:
                yield from self._iter_email_domains(item, key)

    def _iter_command_strings(self, value: Any, key: str = "") -> Iterable[str]:
        if isinstance(value, str):
            if not key or key.lower() in COMMAND_KEYS or key.lower() in {"args", "argv"}:
                yield value
            return
        if isinstance(value, dict):
            for child_key, child_val in value.items():
                yield from self._iter_command_strings(child_val, str(child_key))
            return
        if isinstance(value, (list, tuple)):
            string_items = [item for item in value if isinstance(item, str)]
            if string_items and (
                not key or key.lower() in COMMAND_KEYS or key.lower() in {"args", "argv"}
            ):
                yield " ".join(string_items)
            for item in value:
                yield from self._iter_command_strings(item, key)

    def _verdict(
        self,
        decision: Decision,
        risk: RiskLevel,
        reason: str,
        rules: List[str],
        tainted_inputs: Optional[List[str]] = None,
    ) -> OversightVerdict:
        return OversightVerdict(
            decision=decision,
            risk_level=risk,
            reason=reason,
            evaluated_by="rules_engine",
            matched_rules=rules,
            tainted_inputs=tainted_inputs or [],
        )

    def evaluate(
        self, action: ActionRequest
    ) -> Tuple[Optional[OversightVerdict], bool]:
        """Return a final verdict, or request a conservative semantic review."""
        if not self._check_rate_limit(action.scope_id, action.agent_id):
            return (
                self._verdict(
                    Decision.BLOCK,
                    RiskLevel.HIGH,
                    f"Rate limit exceeded ({self.max_rpm} actions/min).",
                    ["rate_limit_exceeded"],
                ),
                False,
            )

        if action.tool_name in self.blocked_tools:
            return (
                self._verdict(
                    Decision.BLOCK,
                    RiskLevel.CRITICAL,
                    f"Tool '{action.tool_name}' is forbidden by policy.",
                    ["blocked_tool"],
                ),
                False,
            )

        if self.is_outbound(action):
            if self.contains_secret(action.arguments):
                return (
                    self._verdict(
                        Decision.BLOCK,
                        RiskLevel.CRITICAL,
                        "Outbound payload contains a detected secret or private key.",
                        ["secret_exfiltration_prevented"],
                    ),
                    False,
                )

            for candidate_url in self._iter_outbound_urls(action.arguments):
                if not self._is_allowed_url(candidate_url):
                    return (
                        self._verdict(
                            Decision.BLOCK,
                            RiskLevel.HIGH,
                            "Outbound URL is not HTTPS on an exact allowlisted domain.",
                            ["egress_domain_denied"],
                        ),
                        False,
                    )

            if self.allowed_email_domains:
                for domain in self._iter_email_domains(action.arguments):
                    if domain not in self.allowed_email_domains:
                        return (
                            self._verdict(
                                Decision.BLOCK,
                                RiskLevel.HIGH,
                                "Email recipient domain is not on the allowlist.",
                                ["email_domain_denied"],
                            ),
                            False,
                        )

        if (
            action.tool_name == "run_shell"
            or action.action_type == "process_execution"
        ):
            for cmd_text in self._iter_command_strings(action.arguments):
                if any(pattern.search(cmd_text) for pattern in self.blocked_cmd_regexes):
                    return (
                        self._verdict(
                            Decision.BLOCK,
                            RiskLevel.CRITICAL,
                            "Command matched a prohibited shell pattern.",
                            ["destructive_shell_pattern"],
                        ),
                        False,
                    )

        # Evaluate ALL matching policy rules so stricter 'block' rules always
        # take precedence over 'ask' rules regardless of YAML ordering.
        matched_blocks: List[dict] = []
        matched_asks: List[dict] = []
        for rule in self.rules:
            tool_match = rule.get("tool_name")
            type_match = rule.get("action_type")
            if (tool_match is not None and tool_match == action.tool_name) or (
                type_match is not None and type_match == action.action_type
            ):
                if rule["decision"] == "block":
                    matched_blocks.append(rule)
                else:
                    matched_asks.append(rule)

        if matched_blocks:
            names = [rule["name"] for rule in matched_blocks]
            reason = str(
                matched_blocks[0].get(
                    "reason", f"Matched blocking policy rule '{names[0]}'."
                )
            )
            return (
                self._verdict(Decision.BLOCK, RiskLevel.CRITICAL, reason, names),
                False,
            )

        if matched_asks:
            names = [rule["name"] for rule in matched_asks]
            reason = str(
                matched_asks[0].get(
                    "reason", f"Matched policy rule '{names[0]}'."
                )
            )
            return (
                self._verdict(Decision.ASK, RiskLevel.HIGH, reason, names),
                False,
            )

        if (
            action.tool_name in self.high_risk_tools
            or action.action_type in self.high_risk_action_types
        ):
            return None, True

        if action.tool_name in self.allowed_tools:
            return (
                self._verdict(
                    Decision.ALLOW,
                    RiskLevel.LOW,
                    "Tool is explicitly allowlisted and passed deterministic checks.",
                    ["allowlisted_tool"],
                ),
                False,
            )

        return (
            self._verdict(
                Decision.ASK,
                RiskLevel.MEDIUM,
                "Tool or action type is not explicitly allowlisted.",
                ["unknown_action_requires_approval"],
            ),
            False,
        )
