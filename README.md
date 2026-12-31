# Security Oversight Agent

The project provides a fail-closed Python policy sidecar for agent tool calls. It
is a policy decision point, not an execution sandbox: every tool provider must
call it before performing a side effect and must stop on errors or `ask`.

## Quick start (local Windows PowerShell, no Docker)

Run the starter script to generate fresh CSPRNG session tokens, enable the reviewer console at `http://127.0.0.1:8080/console`, and optionally enable **Nemotron 3.5 Lightning** (`nvidia/nemotron-3.5-lightning-30b-a3b`) with a hidden key prompt (never echoed or written to disk):

```powershell
pip install -r requirements.txt pytest
.\start_local.ps1
```

In a second PowerShell window, run the end-to-end live smoke test (prompts for the printed `PROVIDER_TOKEN` and `REVIEWER_TOKEN`) or the automated test suite:

```powershell
python smoke_test.py
python -m pytest
```

Alternatively, copy `.env.example` to a local gitignored `.env` file and set `NVIDIA_API_KEY`, `SECURITY_OVERSIGHT_JUDGE_PROVIDER=nvidia`, and `SECURITY_OVERSIGHT_ENABLE_REMOTE_JUDGE=true`—`create_app()` loads `.env` automatically with `override=False` so shell or secret-manager variables always take precedence.

## Run the sidecar (manual / deployment)

Install `requirements.txt`, then configure a long, unique bearer token for each
workspace or tenant. The token-to-scope mapping is JSON; keep it in a secret
manager rather than committing it:

```powershell
$env:SECURITY_OVERSIGHT_API_TOKENS = '{"<long-random-token>":"team-a"}'
$env:SECURITY_OVERSIGHT_STATE_DB = 'C:\ProgramData\security-oversight\state.sqlite3'
$env:SECURITY_OVERSIGHT_AUDIT_LOG = 'C:\ProgramData\security-oversight\audit.jsonl'
python -m uvicorn oversight.api:create_app --factory --host 127.0.0.1 --port 8080
```

Use a private network and TLS-terminating reverse proxy in deployment. Persist
the state database and audit log on protected storage. SQLite supports a
single-instance deployment; use a transactional shared database before
horizontal scaling. Configure backups, retention, access controls, and
monitoring for these files.

## Integration contract

1. A provider identifies its stable action/tool name and trusted action type
   (for example `financial_transaction` or `crm_write`).
2. Before execution, it sends the full proposed action to `POST /v1/evaluate`
   with its bearer token. The token—not a request body field—selects the
   workspace scope.
3. Execute only on `allow`. Stop on `block`, `ask`, timeout, or any error. A
   human approval system must authorize the exact action and arguments before
   the provider retries it.
4. Report artifacts with `POST /v1/artifacts`, including the current `session_id`.
   Providers may mark content `user` or `untrusted` and flag sensitive data;
   they cannot mark content trusted through this endpoint.

The endpoints are:

- `GET /healthz`: non-sensitive liveness response.
- `GET /readyz`: verifies state DB, approval store, and audit log writability.
- `GET /metrics`: Prometheus text-format aggregate metrics (no tenant IDs or secrets). Requires `SECURITY_OVERSIGHT_METRICS_TOKEN` or a reviewer token; provider tokens are denied.
- `POST /v1/evaluate`: return the deterministic/semantic oversight verdict. Accepts optional `X-Oversight-Approval-Token` to honor a single-use human approval (never overrides hard blocks or Lethal Trifecta risk).
- `POST /v1/artifacts`: persist a user/untrusted artifact observation in the authenticated scope.
- `GET /v1/approvals`: list approval requests in the reviewer's authorized scopes (reviewer token only).
- `GET /v1/approvals/{approval_id}`: inspect redacted metadata for a scope-bound approval request (provider or reviewer token; never exposes tokens).
- `POST /v1/approvals/{approval_id}/decide`: approve or deny a pending request (reviewer token only; distinct from provider tokens).
- `POST /v1/approvals/{approval_id}/claim`: claim a single-use HMAC-signed approval token once after reviewer approval (provider token only).
- `POST /v1/outcomes`: record redacted post-execution outcomes (`succeeded`, `failed`, `aborted`) in the hash-chained audit log.

Configure reviewer tokens separately from provider tokens via `SECURITY_OVERSIGHT_REVIEWER_TOKENS` (and optionally `SECURITY_OVERSIGHT_APPROVAL_SECRET` for HMAC signing across restarts). For Python tool providers, use `OversightClient` from `oversight.client` to enforce fail-closed evaluation, single-use approval retry, and outcome reporting.

Operator CLI helpers:

```powershell
python -m oversight.cli validate-policy policies/security_policy.yaml
python -m oversight.cli verify-audit audit_trail.jsonl
python -m oversight.cli generate-token
```

Containerized single-instance deployment files are provided in `Dockerfile` and `docker-compose.yml` (non-root user, read-only root filesystem, dropped capabilities, loopback port binding). CI checks live in `.github/workflows/ci.yml`.

## Enterprise extensions (optional)

Install optional extras with `pip install ".[enterprise]"` (or individually: `postgres`, `redis`, `jwt`):

- **PostgreSQL & Redis backends** (`oversight/backends.py`): set `SECURITY_OVERSIGHT_DATABASE_URL` to store provenance and approvals in PostgreSQL (`PostgresProvenanceStore`, `PostgresApprovalStore`), and `SECURITY_OVERSIGHT_REDIS_URL` for fail-closed distributed sliding-window rate limiting (`RedisRateLimiter`).
- **Remote immutable audit sink** (`WebhookAuditSink`): set `SECURITY_OVERSIGHT_AUDIT_WEBHOOK_URL` (HTTPS enforced) and `SECURITY_OVERSIGHT_AUDIT_WEBHOOK_SECRET` (HMAC-SHA256 `X-Oversight-Signature` header) to stream hash-chained records to a SIEM or immutable archive.
- **JWT / OIDC authentication** (`oversight/auth.py`): set `SECURITY_OVERSIGHT_JWT_ISSUER`, `SECURITY_OVERSIGHT_JWT_AUDIENCE`, and either `SECURITY_OVERSIGHT_JWT_SECRET` (HS256) or `SECURITY_OVERSIGHT_JWKS_URL` (RS256/ES256 over HTTPS). Supports `provider`, `reviewer`, and `metrics` roles with strict algorithm pinning.
- **Reviewer web console** (`oversight/console.py`): opt-in via `SECURITY_OVERSIGHT_ENABLE_CONSOLE=true`, served at `GET /console` with Overview KPIs, master-detail Approvals workspace, hash-chained Audit Trail, and Policy & AI Judge posture tabs (per-response CSP nonce, memory-only token handling, `textContent`-only DOM rendering). Backed by reviewer-only endpoints `GET /v1/overview`, `GET /v1/audit`, and `GET /v1/policy/summary`.
- **Nemotron 3.5 Lightning AI judge** (`oversight/ai_judge.py`): defaults to NVIDIA NIM (`https://integrate.api.nvidia.com/v1/chat/completions`, `nvidia/nemotron-3.5-lightning-30b-a3b`) when `NVIDIA_API_KEY` is set, with OpenRouter (`nvidia/nemotron-3.5-lightning`), OpenAI, and custom HTTPS OpenAI-compatible fallbacks. Always redacts secrets before sending and can only return `block` or `ask` (never `allow`).
- **MCP security gateway proxy** (`oversight/mcp_proxy.py`): `MCPSecurityProxy` intercepts JSON-RPC 2.0 `tools/call` messages, fails closed on `block`/`ask`/errors, supports single-use approval retry via `_meta.oversight_approval_token`, automatically taints returned tool outputs as `untrusted`, and reports outcomes.

The API deliberately does not execute tools or grant approval. A bypassing
provider is not protected; wire each coding and business-agent tool adapter to
this decision point and fail closed if it cannot be reached.

## Policy configuration

`policies/security_policy.yaml` is the policy-as-code source of truth:

- `blocked_tools` are always blocked.
- `allowed_tools` are the only tools eligible for automatic allow.
- `high_risk_tools` and `high_risk_action_types` always require review.
- `rules` use exact `tool_name` or `action_type` matches and may only `block`
  or `ask`; they cannot override hard blocks or approve a tool.
- `allowed_domains` uses exact HTTPS host matches, not wildcard suffixes.
- `blocked_command_patterns` are supplemental deny rules, not a proof that a
  command is safe.

Unknown tools and action types require review. Request bodies and arguments are
size-limited. Shell commands are high-risk;
the monitor does not claim that regexes can safely interpret arbitrary shell,
generated scripts, obfuscation, or chained binaries. Remote LLM review is off
by default. If explicitly enabled with
`SECURITY_OVERSIGHT_ENABLE_REMOTE_JUDGE=true`, action content is sent to the
configured OpenAI endpoint; the judge can block or ask, but cannot allow.

## Security boundary and production limitations

Persisted provenance correlates artifact and sensitive-data observations across
sessions within a token-bound scope. Providers must report observations
accurately; a fresh session cannot infer an artifact's history if no trusted
provider reports it.

This repository does not provide an enterprise identity provider, reviewer
console, approval workflow, remote immutable audit storage, or host-level
tamper resistance. A local operator who controls the agent host can bypass or
replace a local monitor. Production enforcement against that threat requires a
remotely controlled policy service, authenticated provider identities,
centralized approval/audit infrastructure, and platform-level controls.
The in-process rate limiter is not a distributed quota; production deployments
must also enforce limits at the gateway or shared policy store.
