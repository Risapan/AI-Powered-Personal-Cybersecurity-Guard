"""Persisted user settings. With nothing saved yet, the defaults apply."""

from collections.abc import Mapping

from pydantic import ValidationError

from ..contracts import Settings
from . import audit
from .db import Database
from .errors import CorruptRecordError


class SettingsStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    def load(self) -> Settings:
        rows = self._db.read("SELECT data FROM settings WHERE id = 1")
        if not rows:
            return Settings()
        try:
            return Settings.model_validate_json(rows[0]["data"])
        except ValidationError as exc:
            # Don't silently fall back to defaults: that could quietly turn a
            # setting the user changed back on, or off, without them knowing.
            raise CorruptRecordError("stored settings are invalid") from exc

    def update(self, changes: Mapping[str, object]) -> Settings:
        """Apply a partial update from the UI. Invalid input raises ValidationError
        and nothing is saved."""
        with self._db.transaction() as conn:
            current = self.load()  # same connection, so this read is inside the transaction
            new = Settings.model_validate({**current.model_dump(), **changes})
            changed = sorted(
                name
                for name in Settings.model_fields
                if getattr(new, name) != getattr(current, name)
            )
            if not changed:
                return current
            conn.execute(
                "INSERT INTO settings (id, data) VALUES (1, ?) "
                "ON CONFLICT (id) DO UPDATE SET data = excluded.data",
                (new.model_dump_json(),),
            )
            audit.write(
                conn, audit.AuditEvent.SETTINGS_CHANGED, detail={"fields": ",".join(changed)}
            )
        return new
