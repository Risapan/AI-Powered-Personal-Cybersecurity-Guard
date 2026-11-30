import pytest
from pydantic import ValidationError

from friday_engine.contracts import Settings
from friday_engine.storage import (
    AuditEvent,
    AuditLog,
    CorruptRecordError,
    Database,
    SettingsStore,
)


def test_defaults_until_something_is_saved(db: Database) -> None:
    assert SettingsStore(db).load() == Settings()


def test_update_persists_and_is_audited(db: Database) -> None:
    store = SettingsStore(db)
    new = store.update({"retention_days": 7, "ai_enabled": True})
    assert new.retention_days == 7
    assert store.load() == new

    [entry] = AuditLog(db).entries()
    assert entry.event is AuditEvent.SETTINGS_CHANGED
    assert entry.detail == {"fields": "ai_enabled,retention_days"}


def test_update_with_no_change_writes_nothing(db: Database) -> None:
    SettingsStore(db).update({"retention_days": 30})
    assert AuditLog(db).entries() == []


@pytest.mark.parametrize(
    "changes",
    [
        {"retention_days": 0},
        {"retention_days": "7"},
        {"llm_endpoint": "http://10.0.0.5:11434"},
        {"telemetry": True},
        {"ai_enabled": "yes"},
    ],
)
def test_invalid_update_saves_nothing(db: Database, changes: dict[str, object]) -> None:
    store = SettingsStore(db)
    store.update({"retention_days": 14})
    with pytest.raises(ValidationError):
        store.update(changes)
    assert store.load().retention_days == 14
    assert len(AuditLog(db).entries()) == 1


def test_corrupt_stored_settings_are_reported_not_reset(db: Database) -> None:
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO settings (id, data) VALUES (1, ?)",
            ('{"retention_days": 9999}',),
        )
    with pytest.raises(CorruptRecordError):
        SettingsStore(db).load()


def test_unparseable_stored_settings_are_reported(db: Database) -> None:
    with db.transaction() as conn:
        conn.execute("INSERT INTO settings (id, data) VALUES (1, 'not json')")
    with pytest.raises(CorruptRecordError):
        SettingsStore(db).load()
