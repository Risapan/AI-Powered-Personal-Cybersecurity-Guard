"""AI explanations, kept next to the finding they describe and deleted with it."""

from uuid import UUID

from pydantic import ValidationError

from ..contracts import Explanation
from .db import Database
from .errors import CorruptRecordError


class ExplanationStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    def save(self, explanation: Explanation) -> None:
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT INTO explanations (finding_id, data) VALUES (?, ?) "
                "ON CONFLICT (finding_id) DO UPDATE SET data = excluded.data",
                (str(explanation.finding_id), explanation.model_dump_json()),
            )

    def get(self, finding_id: UUID) -> Explanation | None:
        rows = self._db.read(
            "SELECT data FROM explanations WHERE finding_id = ?", (str(finding_id),)
        )
        return _parse(rows[0]["data"]) if rows else None

    def all_explanations(self) -> list[Explanation]:
        rows = self._db.read("SELECT data FROM explanations ORDER BY finding_id")
        return [_parse(r["data"]) for r in rows]


def _parse(data: str) -> Explanation:
    try:
        return Explanation.model_validate_json(data)
    except ValidationError as exc:
        raise CorruptRecordError("a stored explanation is invalid") from exc
