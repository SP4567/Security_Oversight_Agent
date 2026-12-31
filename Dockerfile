# syntax=docker/dockerfile:1.7

# In release pipelines, pin python:3.11-slim to an immutable @sha256:... digest
# and install from a hash-pinned lockfile (pip install --require-hashes).
FROM python:3.11-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=random \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
COPY requirements.txt .
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install -r requirements.txt

FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=random \
    PATH="/opt/venv/bin:$PATH" \
    SECURITY_OVERSIGHT_POLICY=/app/policies/security_policy.yaml \
    SECURITY_OVERSIGHT_STATE_DB=/var/lib/oversight/state.sqlite3 \
    SECURITY_OVERSIGHT_AUDIT_LOG=/var/lib/oversight/audit.jsonl

RUN groupadd --system --gid 10001 appgroup \
    && useradd --system --uid 10001 --gid appgroup --no-create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app /var/lib/oversight \
    && chown -R appuser:appgroup /var/lib/oversight

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY --chown=root:appgroup oversight ./oversight
COPY --chown=root:appgroup policies ./policies

USER 10001:10001
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)"

CMD ["uvicorn", "oversight.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080", "--workers", "1", "--no-server-header"]
