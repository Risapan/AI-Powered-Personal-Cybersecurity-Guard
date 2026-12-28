"""Finding history (FR-S2)."""

import sqlite3
from datetime import datetime
from uuid import UUID

from pydantic import ValidationError

from ..contracts import Finding, UserFeedback, Verdict
from . import audit
from .db import Database
from .errors import CorruptRecordError, DuplicateError, NotFoundError
from .timestamps import to_db

MAX_PAGE = 500


def parse_row(row: sqlite3.Row) -> Finding:
    """Rows are validated again on the way out. A row edited outside Friday, or
    damaged on disk, is reported rather than shown to the user as if it were real."""
    try:
        finding = Finding.model_validate_json(row["data"])
    except ValidationError as exc:
        raise CorruptRecordError(f"finding {row['id']} is invalid") from exc
    if (
        str(finding.id) != row["id"]
        or finding.verdict.value != row["verdict"]
        or finding.user_feedback.value != row["user_feedback"]
    ):
        raise CorruptRecordError(f"finding {row['id']} doesn't match its index columns")
    return finding


class FindingStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    def save(self, finding: Finding) -> None:
        with self._db.transaction() as conn:
            try:
                conn.execute(
                    "INSERT INTO findings "
                    "(id, created_at, verdict, severity, user_feedback, data) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        str(finding.id),
                        to_db(finding.created_at),
                        finding.verdict.value,
                        finding.severity.value,
                        finding.user_feedback.value,
                        finding.model_dump_json(),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise DuplicateError(f"finding {finding.id} is already stored") from exc

    def get(self, finding_id: UUID) -> Finding:
        rows = self._db.read("SELECT * FROM findings WHERE id = ?", (str(finding_id),))
        if not rows:
            raise NotFoundError(f"no finding {finding_id}")
        return parse_row(rows[0])

    def recent(
        self,
        *,
        limit: int = 50,
        before: datetime | None = None,
        verdict: Verdict | None = None,
    ) -> list[Finding]:
        """Newest first. Pass the last finding's ``created_at`` as ``before`` to page."""
        if not 1 <= limit <= MAX_PAGE:
            raise ValueError(f"limit must be between 1 and {MAX_PAGE}")
        sql = "SELECT * FROM findings WHERE 1 = 1"
        params: list[object] = []
        if before is not None:
            sql += " AND created_at < ?"
            params.append(to_db(before))
        if verdict is not None:
            sql += " AND verdict = ?"
            params.append(verdict.value)
        sql += " ORDER BY created_at DESC, id LIMIT ?"
        params.append(limit)
        return [parse_row(r) for r in self._db.read(sql, tuple(params))]

    def latest_for(self, value_redacted: str, since: datetime) -> Finding | None:
        """The newest finding for the same address since ``since``, if there is one."""
        rows = self._db.read(
            "SELECT * FROM findings WHERE created_at >= ? "
            "AND json_extract(data, '$.subject.value_redacted') = ? "
            "ORDER BY created_at DESC LIMIT 1",
            (to_db(since), value_redacted),
        )
        return parse_row(rows[0]) if rows else None

    def count(self) -> int:
        return int(self._db.read("SELECT count(*) FROM findings")[0][0])

    def set_feedback(self, finding_id: UUID, feedback: UserFeedback) -> Finding:
        """Record the user's "benign" / "incorrect" feedback (FR-U3)."""
        with self._db.transaction() as conn:
            current = self.get(finding_id)
            # Findings are immutable: build a new one through validation.
            updated = Finding.model_validate({**current.model_dump(), "user_feedback": feedback})
            conn.execute(
                "UPDATE findings SET user_feedback = ?, data = ? WHERE id = ?",
                (feedback.value, updated.model_dump_json(), str(finding_id)),
            )
            audit.write(
                conn,
                audit.AuditEvent.FEEDBACK_SET,
                finding_id=finding_id,
                detail={"feedback": feedback.value},
            )
        return updated

    def delete(self, finding_id: UUID) -> None:
        with self._db.transaction() as conn:
            cur = conn.execute("DELETE FROM findings WHERE id = ?", (str(finding_id),))
            if cur.rowcount == 0:
                raise NotFoundError(f"no finding {finding_id}")
            audit.write(conn, audit.AuditEvent.FINDING_DELETED, finding_id=finding_id)
        self._db.checkpoint()
