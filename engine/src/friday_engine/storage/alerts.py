"""What keeps Friday from warning about the same thing over and over (FR-U5, T24)."""

import json
from dataclasses import dataclass
from datetime import datetime

from . import audit
from .db import Database
from .errors import CorruptRecordError, NotFoundError
from .timestamps import from_db, to_db


@dataclass(frozen=True, slots=True)
class Suppression:
    """A site the user marked as fine, and the exact reasons they accepted."""

    host: str
    created_at: datetime
    reasons: frozenset[str]


class SuppressionStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    def add(self, host: str, reasons: frozenset[str], at: datetime) -> None:
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT INTO suppressions (host, created_at, reasons) VALUES (?, ?, ?) "
                "ON CONFLICT (host) DO UPDATE SET "
                "created_at = excluded.created_at, reasons = excluded.reasons",
                (host, to_db(at), json.dumps(sorted(reasons))),
            )

    def remove(self, host: str) -> None:
        with self._db.transaction() as conn:
            if conn.execute("DELETE FROM suppressions WHERE host = ?", (host,)).rowcount == 0:
                raise NotFoundError("that site isn't on the list")
            audit.write(conn, audit.AuditEvent.SUPPRESSION_REMOVED)

    def entries(self) -> list[Suppression]:
        return [
            _parse(r["host"], r["created_at"], r["reasons"])
            for r in self._db.read("SELECT * FROM suppressions ORDER BY host")
        ]

    def covers(self, host: str, reasons: frozenset[str]) -> bool:
        """True only if the user already accepted every one of these reasons. If something
        new turns up on a site they marked as fine, they hear about it."""
        rows = self._db.read("SELECT * FROM suppressions WHERE host = ?", (host,))
        if not rows:
            return False
        row = rows[0]
        return reasons <= _parse(row["host"], row["created_at"], row["reasons"]).reasons


def _parse(host: str, created_at: str, reasons: str) -> Suppression:
    try:
        parsed = json.loads(reasons)
        if not isinstance(parsed, list) or not all(isinstance(r, str) for r in parsed):
            raise ValueError("reasons must be a list of strings")
        return Suppression(host=host, created_at=from_db(created_at), reasons=frozenset(parsed))
    except ValueError as exc:
        raise CorruptRecordError("a stored suppression is invalid") from exc


class AlertLog:
    def __init__(self, db: Database) -> None:
        self._db = db

    def claim(
        self, host: str, now: datetime, *, host_since: datetime, any_since: datetime, limit: int
    ) -> bool:
        """Record an alert and return True, unless this host was alerted since ``host_since``
        or ``limit`` alerts have gone out since ``any_since``."""
        with self._db.transaction() as conn:
            same = conn.execute(
                "SELECT count(*) FROM alerts WHERE host = ? AND at > ?", (host, to_db(host_since))
            ).fetchone()[0]
            recent = conn.execute(
                "SELECT count(*) FROM alerts WHERE at > ?", (to_db(any_since),)
            ).fetchone()[0]
            if same or recent >= limit:
                return False
            conn.execute("INSERT INTO alerts (at, host) VALUES (?, ?)", (to_db(now), host))
        return True
