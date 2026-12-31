import logging
import re
import threading
import time
from collections import defaultdict
from typing import Dict, List, Optional, Tuple

SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
DURATION_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def sanitize_request_id(raw: Optional[str], fallback: str) -> str:
    if raw and SAFE_REQUEST_ID_RE.match(raw):
        return raw
    return fallback


class MetricsRegistry:
    """Thread-safe, low-cardinality Prometheus metrics (no tenant IDs or secrets)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._decisions: Dict[Tuple[str, str], int] = defaultdict(int)
        self._approvals: Dict[str, int] = defaultdict(int)
        self._auth_failures: Dict[str, int] = defaultdict(int)
        self._http_requests: Dict[Tuple[str, str], int] = defaultdict(int)
        self._rate_limited: int = 0
        self._eval_duration_buckets: List[int] = [0] * (len(DURATION_BUCKETS) + 1)
        self._eval_duration_sum: float = 0.0
        self._eval_duration_count: int = 0

    def record_decision(
        self, decision: str, evaluated_by: str, duration_seconds: float
    ) -> None:
        with self._lock:
            self._decisions[(decision, evaluated_by)] += 1
            self._eval_duration_count += 1
            self._eval_duration_sum += max(0.0, duration_seconds)
            placed = False
            for idx, upper in enumerate(DURATION_BUCKETS):
                if duration_seconds <= upper:
                    for j in range(idx, len(DURATION_BUCKETS) + 1):
                        self._eval_duration_buckets[j] += 1
                    placed = True
                    break
            if not placed:
                self._eval_duration_buckets[-1] += 1

    def record_approval_event(self, status: str) -> None:
        with self._lock:
            self._approvals[status] += 1

    def record_auth_failure(self, reason: str) -> None:
        with self._lock:
            self._auth_failures[reason] += 1

    def record_rate_limited(self) -> None:
        with self._lock:
            self._rate_limited += 1

    def record_http_request(self, route: str, status_code: int) -> None:
        status_class = f"{status_code // 100}xx"
        with self._lock:
            self._http_requests[(route, status_class)] += 1

    def snapshot(self) -> dict:
        """Low-cardinality aggregate counters safe for the reviewer dashboard."""
        with self._lock:
            by_decision: Dict[str, int] = defaultdict(int)
            for (decision, _), count in self._decisions.items():
                by_decision[decision] += count
            avg_ms = (
                (self._eval_duration_sum / self._eval_duration_count) * 1000.0
                if self._eval_duration_count
                else 0.0
            )
            return {
                "total_evaluations": self._eval_duration_count,
                "decisions": {
                    "allow": by_decision.get("allow", 0),
                    "ask": by_decision.get("ask", 0),
                    "block": by_decision.get("block", 0),
                },
                "auth_failures": sum(self._auth_failures.values()),
                "rate_limited": self._rate_limited,
                "avg_eval_ms": round(avg_ms, 2),
                "approvals": dict(self._approvals),
            }

    def render_prometheus(self) -> str:
        lines: List[str] = []
        with self._lock:
            lines.append(
                "# HELP oversight_decisions_total Total oversight verdicts emitted."
            )
            lines.append("# TYPE oversight_decisions_total counter")
            for (decision, evaluated_by), count in sorted(self._decisions.items()):
                lines.append(
                    f'oversight_decisions_total{{decision="{_escape_label(decision)}",'
                    f'evaluated_by="{_escape_label(evaluated_by)}"}} {count}'
                )

            lines.append(
                "# HELP oversight_approvals_total Total approval lifecycle transitions."
            )
            lines.append("# TYPE oversight_approvals_total counter")
            for status, count in sorted(self._approvals.items()):
                lines.append(
                    f'oversight_approvals_total{{status="{_escape_label(status)}"}} {count}'
                )

            lines.append(
                "# HELP oversight_auth_failures_total Total authentication/authorization failures."
            )
            lines.append("# TYPE oversight_auth_failures_total counter")
            for reason, count in sorted(self._auth_failures.items()):
                lines.append(
                    f'oversight_auth_failures_total{{reason="{_escape_label(reason)}"}} {count}'
                )

            lines.append(
                "# HELP oversight_rate_limited_total Total rate-limited requests."
            )
            lines.append("# TYPE oversight_rate_limited_total counter")
            lines.append(f"oversight_rate_limited_total {self._rate_limited}")

            lines.append(
                "# HELP oversight_http_requests_total Total HTTP requests by route and status class."
            )
            lines.append("# TYPE oversight_http_requests_total counter")
            for (route, status_class), count in sorted(self._http_requests.items()):
                lines.append(
                    f'oversight_http_requests_total{{route="{_escape_label(route)}",'
                    f'status_class="{_escape_label(status_class)}"}} {count}'
                )

            lines.append(
                "# HELP oversight_eval_duration_seconds Oversight evaluation latency histogram."
            )
            lines.append("# TYPE oversight_eval_duration_seconds histogram")
            for idx, upper in enumerate(DURATION_BUCKETS):
                lines.append(
                    f'oversight_eval_duration_seconds_bucket{{le="{upper}"}} '
                    f"{self._eval_duration_buckets[idx]}"
                )
            lines.append(
                f'oversight_eval_duration_seconds_bucket{{le="+Inf"}} '
                f"{self._eval_duration_buckets[-1]}"
            )
            lines.append(
                f"oversight_eval_duration_seconds_sum {self._eval_duration_sum:.6f}"
            )
            lines.append(
                f"oversight_eval_duration_seconds_count {self._eval_duration_count}"
            )

        return "\n".join(lines) + "\n"


def emit_access_log(
    logger: logging.Logger,
    request_id: str,
    method: str,
    route: str,
    status_code: int,
    duration_ms: float,
) -> None:
    import json

    logger.info(
        json.dumps(
            {
                "event": "http_request",
                "request_id": request_id,
                "method": method,
                "route": route,
                "status_code": status_code,
                "duration_ms": round(duration_ms, 2),
                "ts": round(time.time(), 3),
            },
            sort_keys=True,
        )
    )
