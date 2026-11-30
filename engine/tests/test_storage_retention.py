import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from friday_engine.contracts import (
    ActionKind,
    ActionRequest,
    ActionStatus,
    Finding,
    Settings,
    Subject,
    SubjectKind,
)
from friday_engine.storage import (
    AuditEvent,
    AuditLog,
    CorruptRecordError,
    Database,
    FindingStore,
    SettingsStore,
    delete_all,
    export_all,
    purge_expired,
)

MakeFinding = Callable[..., Finding]
NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)


def test_purge_removes_only_expired(db: Database, make_finding: MakeFinding) -> None:
    store = FindingStore(db)
    old = make_finding(created_at=NOW - timedelta(days=31))
    edge = make_finding(created_at=NOW - timedelta(days=30))  # exactly at the cutoff: kept
    new = make_finding(created_at=NOW - timedelta(days=1))
    for f in (old, edge, new):
        store.save(f)

    assert purge_expired(db, Settings(), now=NOW) == 1
    assert {f.id for f in store.recent()} == {edge.id, new.id}

    [entry] = AuditLog(db).entries()
    assert entry.event is AuditEvent.RETENTION_PURGE
    assert entry.detail == {"findings": 1, "audit_entries": 0, "retention_days": 30}


def test_purge_follows_the_retention_setting(db: Database, make_finding: MakeFinding) -> None:
    store = FindingStore(db)
    store.save(make_finding(created_at=NOW - timedelta(days=3)))
    assert purge_expired(db, Settings(retention_days=7), now=NOW) == 0
    assert purge_expired(db, Settings(retention_days=1), now=NOW) == 1


def test_purge_with_nothing_to_do_writes_nothing(db: Database) -> None:
    assert purge_expired(db, Settings(), now=NOW) == 0
    assert AuditLog(db).entries() == []


def test_delete_all_leaves_one_entry_saying_so(db: Database, make_finding: MakeFinding) -> None:
    store = FindingStore(db)
    for _ in range(3):
        store.save(make_finding())
    SettingsStore(db).update({"retention_days": 5})

    counts = delete_all(db)

    assert counts == {"findings": 3, "audit_entries": 1, "settings": 1}
    assert store.count() == 0
    assert SettingsStore(db).load() == Settings()
    [entry] = AuditLog(db).entries()
    assert entry.event is AuditEvent.ALL_DATA_DELETED


def test_delete_all_removes_url_from_disk(tmp_path: Path, make_finding: MakeFinding) -> None:
    path = tmp_path / "friday.db"
    marker = "deleteme-marker.example"
    with Database.open(path) as db:
        FindingStore(db).save(
            make_finding(subject=Subject(kind=SubjectKind.URL, value_redacted=f"https://{marker}/"))
        )
        delete_all(db)
    leftovers = b"".join(p.read_bytes() for p in tmp_path.iterdir() if p.is_file())
    assert marker.encode() not in leftovers


def test_action_status_changes_are_audited(db: Database) -> None:
    log = AuditLog(db)
    req = ActionRequest(finding_id=uuid4(), action=ActionKind.MARK_BENIGN)
    log.record_action(req)
    log.record_action(req.with_status(ActionStatus.DECLINED))

    entries = log.entries()
    assert [e.detail["status"] for e in entries] == ["declined", "proposed"]
    assert all(e.action_id == req.id for e in entries)


def test_audit_detail_is_restricted() -> None:
    from pydantic import ValidationError

    from friday_engine.storage.audit import AuditEntry

    with pytest.raises(ValidationError):
        AuditEntry(seq=1, at=NOW, event=AuditEvent.FINDING_DELETED, detail={"URL": "x"})
    with pytest.raises(ValidationError):
        AuditEntry(seq=1, at=NOW, event=AuditEvent.FINDING_DELETED, detail={"url": "x" * 300})


def test_export_contains_everything_and_is_json(db: Database, make_finding: MakeFinding) -> None:
    f = make_finding()
    FindingStore(db).save(f)
    SettingsStore(db).update({"notifications_enabled": False})

    doc = export_all(db, now=NOW)
    text = json.dumps(doc)  # must be serialisable as is

    assert doc["format"] == "friday-export"
    assert doc["settings"]["notifications_enabled"] is False
    assert [Finding.model_validate_json(json.dumps(x)) for x in doc["findings"]] == [f]
    assert doc["audit_log"][0]["event"] == "settings_changed"
    assert "192.0.2.10" in text


def test_export_stops_on_corrupt_rows(db: Database, make_finding: MakeFinding) -> None:
    FindingStore(db).save(make_finding())
    with db.transaction() as conn:
        conn.execute("UPDATE findings SET data = '{}'")
    with pytest.raises(CorruptRecordError):
        export_all(db)
