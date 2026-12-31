import argparse
import secrets
import sys
from typing import Optional, Sequence

from .audit import verify_audit_chain
from .rules_engine import DeterministicRulesEngine


def _cmd_validate_policy(path: str) -> int:
    try:
        engine = DeterministicRulesEngine(path)
    except Exception as exc:
        print(f"INVALID policy '{path}': {exc}", file=sys.stderr)
        return 1
    print(
        f"VALID policy '{path}' | version={engine.policy.get('version', 'unspecified')} | "
        f"blocked_tools={len(engine.blocked_tools)} | "
        f"allowed_tools={len(engine.allowed_tools)} | "
        f"rules={len(engine.rules)} | "
        f"allowed_domains={len(engine.allowed_domains)}"
    )
    return 0


def _cmd_verify_audit(path: str) -> int:
    is_valid, count = verify_audit_chain(path)
    if not is_valid:
        print(
            f"TAMPERED audit log '{path}': hash chain broken after {count} valid record(s).",
            file=sys.stderr,
        )
        return 1
    print(f"VALID audit log '{path}': {count} record(s) verified.")
    return 0


def _cmd_generate_token(num_bytes: int) -> int:
    if num_bytes < 32:
        print("num_bytes must be at least 32.", file=sys.stderr)
        return 1
    print(secrets.token_urlsafe(num_bytes))
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="oversight-cli",
        description="Operator utilities for the Security Oversight Agent.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser(
        "validate-policy", help="Validate a YAML security policy file."
    )
    validate_parser.add_argument("policy_path", help="Path to security_policy.yaml")

    verify_parser = subparsers.add_parser(
        "verify-audit", help="Verify SHA-256 hash-chain integrity of an audit log."
    )
    verify_parser.add_argument("audit_log_path", help="Path to audit_trail.jsonl")

    token_parser = subparsers.add_parser(
        "generate-token", help="Generate a CSPRNG bearer or signing token."
    )
    token_parser.add_argument(
        "--bytes", type=int, default=48, dest="num_bytes", help="Random bytes (>= 32)"
    )

    args = parser.parse_args(argv)
    if args.command == "validate-policy":
        return _cmd_validate_policy(args.policy_path)
    if args.command == "verify-audit":
        return _cmd_verify_audit(args.audit_log_path)
    if args.command == "generate-token":
        return _cmd_generate_token(args.num_bytes)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
