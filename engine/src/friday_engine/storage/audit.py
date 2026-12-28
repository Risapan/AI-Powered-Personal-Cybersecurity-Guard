"""The audit log: a record of every change made to Friday's data or on the user's behalf.

Entries hold ids, names and counts only. They never contain URLs or evidence, so
the log is safe to keep after the findings it mentions are gone (T19, T20).
"""

import json
import sqlite3
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated
from uuid import UUID

from pydantic import AwareDatetime, Field, StringConstraints, ValidationError

from ..contracts import ActionRequest
from ..contracts.base import Contract
from .db import Database
from .errors import CorruptRecordError
from .timestamps import from_db, to_db


class AuditEvent(StrEnum):
    SETTINGS_CHANGED = "settings_changed"
    FEEDBACK_SET = "feedback_set"
    FINDING_DELETED = "finding_deleted"
    RETENTION_PURGE = "retention_purge"
    ALL_DATA_DELETED = "all_data_deleted"
    ACTION_STATUS = "action_status"
    SUPPRESSION_REMOVED = "suppression_removed"


DetailKey = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,31}$")]
DetailValue = Annotated[str, StringConstraints(max_length=200)] | int | bool


class AuditEntry(Contract):
    seq: int
    at: AwareDatetime
    event: AuditEvent
    finding_id: UUID | None = None
    action_id: UUID | None = None
    detail: dict[DetailKey, DetailValue] = Field(default_factory=dict, max_length=16)


def write(
    conn: sqlite3.Connection,
    event: AuditEvent,
    *,
    finding_id: UUID | None = None,
    action_id: UUID | None = None,
    detail: dict[str, str | int | bool] | None = None,
    at: datetime | None = None,
) -> None:
    """Append one entry. Call it inside the same transaction as the change it records,
    so a change can't be saved without its audit entry, or the other way round."""
    # Validate through the contract first so a bad detail never reaches the table.
    entry = AuditEntry(
        seq=0,
        at=at or datetime.now(UTC),
        event=event,
        finding_id=finding_id,
        action_id=action_id,
        detail=detail or {},
    )
    conn.execute(
        "INSERT INTO audit_log (at, event, finding_id, action_id, detail) VALUES (?, ?, ?, ?, ?)",
        (
            to_db(entry.at),
            entry.event.value,
            str(entry.finding_id) if entry.finding_id else None,
            str(entry.action_id) if entry.action_id else None,
            json.dumps(entry.detail, sort_keys=True),
        ),
    )


class AuditLog:
    def __init__(self, db: Database) -> None:
        self._db = db

    def record_action(self, request: ActionRequest) -> None:
        """Record an action request's current status (FR-P3)."""
        with self._db.transaction() as conn:
            write(
                conn,
                AuditEvent.ACTION_STATUS,
                finding_id=request.finding_id,
                action_id=request.id,
                detail={"action": request.action.value, "status": request.status.value},
                at=request.decided_at or request.created_at,
            )

    def entries(self, limit: int = 100) -> list[AuditEntry]:
        """Newest first."""
        rows = self._db.read("SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?", (limit,))
        out = []
        for row in rows:
            try:
                out.append(
                    AuditEntry.model_validate(
                        {
                            "seq": row["seq"],
                            "at": from_db(row["at"]),
                            "event": AuditEvent(row["event"]),
                            "finding_id": UUID(row["finding_id"]) if row["finding_id"] else None,
                            "action_id": UUID(row["action_id"]) if row["action_id"] else None,
                            "detail": json.loads(row["detail"]),
                        }
                    )
                )
            except (ValueError, ValidationError) as exc:
                raise CorruptRecordError(f"audit entry {row['seq']} is invalid") from exc
        return out
