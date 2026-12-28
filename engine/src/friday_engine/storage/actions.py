"""Action requests waiting for, or past, the user's decision."""

import sqlite3
from uuid import UUID

from pydantic import ValidationError

from ..contracts import ActionRequest
from . import audit
from .db import Database
from .errors import CorruptRecordError, NotFoundError
from .timestamps import to_db


class ActionStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    def add(self, request: ActionRequest) -> None:
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT INTO action_requests (id, created_at, data) VALUES (?, ?, ?)",
                (str(request.id), to_db(request.created_at), request.model_dump_json()),
            )
            _audit(conn, request)

    def get(self, action_id: UUID) -> ActionRequest:
        rows = self._db.read("SELECT data FROM action_requests WHERE id = ?", (str(action_id),))
        if not rows:
            raise NotFoundError(f"no action request {action_id}")
        try:
            return ActionRequest.model_validate_json(rows[0]["data"])
        except ValidationError as exc:
            raise CorruptRecordError(f"action request {action_id} is invalid") from exc

    def move(self, previous: ActionRequest, new: ActionRequest) -> None:
        """Save a status change. Refused if the stored request has changed meanwhile, so
        two approvals of the same request can't both run it (T17)."""
        with self._db.transaction() as conn:
            if self.get(previous.id) != previous:
                raise NotFoundError("the action request has already been decided")
            conn.execute(
                "UPDATE action_requests SET data = ? WHERE id = ?",
                (new.model_dump_json(), str(new.id)),
            )
            _audit(conn, new)


def _audit(conn: sqlite3.Connection, request: ActionRequest) -> None:
    audit.write(
        conn,
        audit.AuditEvent.ACTION_STATUS,
        finding_id=request.finding_id,
        action_id=request.id,
        detail={"action": request.action.value, "status": request.status.value},
    )
