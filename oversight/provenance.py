from contextlib import contextmanager
import json
import sqlite3
from pathlib import Path
from typing import Iterator, List, Optional
from .models import TrustLevel


class ProvenanceTracker:
    """Persists scoped artifact lineage across sessions and process restarts."""

    def __init__(self, database_path: str = "oversight_state.sqlite3") -> None:
        self.database_path = Path(database_path)
        if str(self.database_path) == ":memory:":
            raise ValueError("Use a file-backed database so provenance persists.")
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(str(self.database_path), timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connection() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA busy_timeout=10000")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS artifact_provenance (
                    scope_id TEXT NOT NULL,
                    artifact_id TEXT NOT NULL,
                    trust_level TEXT NOT NULL,
                    contains_sensitive_data INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (scope_id, artifact_id)
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS session_activity (
                    scope_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    read_sensitive_data INTEGER NOT NULL DEFAULT 0,
                    processed_untrusted_content INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (scope_id, session_id)
                )
                """
            )

    def check_health(self) -> None:
        """Raise if the backing SQLite state database is unreachable."""
        with self._connection() as connection:
            connection.execute("SELECT 1").fetchone()

    def record_artifact(
        self,
        scope_id: str,
        artifact_id: str,
        trust_level: TrustLevel,
        contains_sensitive_data: bool = False,
        session_id: str = "",
    ) -> None:
        normalized_scope = scope_id.strip()
        normalized_artifact = artifact_id.strip()
        if not normalized_scope or not normalized_artifact:
            raise ValueError("scope_id and artifact_id must be non-empty.")

        trust_rank = {
            TrustLevel.TRUSTED: 0,
            TrustLevel.USER: 1,
            TrustLevel.UNTRUSTED: 2,
        }
        with self._connection() as connection:
            existing = connection.execute(
                """
                SELECT trust_level, contains_sensitive_data
                FROM artifact_provenance
                WHERE scope_id = ? AND artifact_id = ?
                """,
                (normalized_scope, normalized_artifact),
            ).fetchone()
            effective_trust = trust_level
            if (
                existing
                and trust_rank[TrustLevel(existing["trust_level"])]
                > trust_rank[trust_level]
            ):
                effective_trust = TrustLevel(existing["trust_level"])
            effective_sensitive = contains_sensitive_data or bool(
                existing and existing["contains_sensitive_data"]
            )
            connection.execute(
                """
                INSERT INTO artifact_provenance
                    (scope_id, artifact_id, trust_level, contains_sensitive_data)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(scope_id, artifact_id) DO UPDATE SET
                    trust_level = excluded.trust_level,
                    contains_sensitive_data = excluded.contains_sensitive_data
                """,
                (
                    normalized_scope,
                    normalized_artifact,
                    effective_trust.value,
                    int(effective_sensitive),
                ),
            )
            if session_id and (
                effective_trust == TrustLevel.UNTRUSTED or effective_sensitive
            ):
                connection.execute(
                    """
                    INSERT INTO session_activity
                        (scope_id, session_id, read_sensitive_data, processed_untrusted_content)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(scope_id, session_id) DO UPDATE SET
                        read_sensitive_data = MAX(
                            session_activity.read_sensitive_data,
                            excluded.read_sensitive_data
                        ),
                        processed_untrusted_content = MAX(
                            session_activity.processed_untrusted_content,
                            excluded.processed_untrusted_content
                        )
                    """,
                    (
                        normalized_scope,
                        session_id.strip(),
                        int(effective_sensitive),
                        int(effective_trust == TrustLevel.UNTRUSTED),
                    ),
                )

    def get_tainted_references(
        self, scope_id: str, referenced_artifacts: List[str]
    ) -> List[str]:
        normalized_refs = [ref.strip() for ref in referenced_artifacts if ref.strip()]
        if not normalized_refs:
            return []
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT artifact_id
                FROM artifact_provenance
                WHERE scope_id = ? AND trust_level = ?
                    AND artifact_id IN (SELECT value FROM json_each(?))
                """,
                (
                    scope_id.strip(),
                    TrustLevel.UNTRUSTED.value,
                    json.dumps(normalized_refs),
                ),
            ).fetchall()
        tainted = {row["artifact_id"] for row in rows}
        return [artifact for artifact in normalized_refs if artifact in tainted]

    def has_lethal_trifecta_risk(
        self,
        scope_id: str,
        session_id: str,
        is_outbound_action: bool,
        referenced_artifacts: List[str],
        tainted_references: Optional[List[str]] = None,
    ) -> bool:
        """
        Detects sensitive data access combined with untrusted content (either
        explicitly referenced from any session in this scope, or already
        processed within the current session) before an outbound action.
        """
        if not is_outbound_action:
            return False

        normalized_scope = scope_id.strip()
        normalized_session = session_id.strip()
        normalized_refs = [ref.strip() for ref in referenced_artifacts if ref.strip()]

        with self._connection() as connection:
            state = connection.execute(
                """
                SELECT read_sensitive_data, processed_untrusted_content
                FROM session_activity
                WHERE scope_id = ? AND session_id = ?
                """,
                (normalized_scope, normalized_session),
            ).fetchone()
            sensitive_reference = None
            if normalized_refs:
                sensitive_reference = connection.execute(
                    """
                    SELECT 1
                    FROM artifact_provenance
                    WHERE scope_id = ? AND contains_sensitive_data = 1
                        AND artifact_id IN (SELECT value FROM json_each(?))
                    LIMIT 1
                    """,
                    (normalized_scope, json.dumps(normalized_refs)),
                ).fetchone()

        has_sensitive_data = bool(state and state["read_sensitive_data"]) or bool(
            sensitive_reference
        )
        if not has_sensitive_data:
            return False

        processed_untrusted_in_session = bool(
            state and state["processed_untrusted_content"]
        )
        if processed_untrusted_in_session:
            return True

        tainted = (
            tainted_references
            if tainted_references is not None
            else self.get_tainted_references(normalized_scope, normalized_refs)
        )
        return bool(tainted)
