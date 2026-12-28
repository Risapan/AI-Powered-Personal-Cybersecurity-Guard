from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone
from uuid import uuid4

import pytest

from friday_engine.contracts import (
    Confidence,
    Finding,
    Severity,
    Subject,
    SubjectKind,
    UserFeedback,
    Verdict,
)
from friday_engine.storage import (
    AuditEvent,
    AuditLog,
    CorruptRecordError,
    Database,
    DuplicateError,
    FindingStore,
    NotFoundError,
)

MakeFinding = Callable[..., Finding]
T0 = datetime(2026, 11, 20, 12, 0, tzinfo=UTC)


def test_round_trip_is_exact(db: Database, make_finding: MakeFinding) -> None:
    store = FindingStore(db)
    # A non-UTC offset must come back unchanged, not shifted.
    f = make_finding(
        created_at=datetime(2026, 11, 26, 9, 15, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    )
    store.save(f)
    assert store.get(f.id) == f


def test_saving_the_same_finding_twice_is_refused(db: Database, make_finding: MakeFinding) -> None:
    store = FindingStore(db)
    f = make_finding()
    store.save(f)
    with pytest.raises(DuplicateError):
        store.save(f)
    assert store.count() == 1


def test_missing_finding(db: Database) -> None:
    with pytest.raises(NotFoundError):
        FindingStore(db).get(uuid4())


def test_recent_is_newest_first_and_pages(db: Database, make_finding: MakeFinding) -> None:
    store = FindingStore(db)
    saved = [make_finding(created_at=T0 + timedelta(minutes=i)) for i in range(5)]
    for f in saved:
        store.save(f)

    first = store.recent(limit=2)
    assert [f.id for f in first] == [saved[4].id, saved[3].id]
    second = store.recent(limit=2, before=first[-1].created_at)
    assert [f.id for f in second] == [saved[2].id, saved[1].id]


def test_recent_orders_by_real_time_across_offsets(db: Database, make_finding: MakeFinding) -> None:
    store = FindingStore(db)
    ist = timezone(timedelta(hours=5, minutes=30))
    earlier = make_finding(created_at=datetime(2026, 11, 20, 17, 0, tzinfo=ist))  # 11:30 UTC
    later = make_finding(created_at=datetime(2026, 11, 20, 12, 0, tzinfo=UTC))
    store.save(later)
    store.save(earlier)
    assert [f.id for f in store.recent()] == [later.id, earlier.id]


def test_recent_filters_by_verdict(db: Database, make_finding: MakeFinding) -> None:
    store = FindingStore(db)
    bad = make_finding()
    fine = make_finding(
        verdict=Verdict.NOT_DETECTED,
        severity=Severity.NONE,
        confidence=Confidence.MEDIUM,
        signals=(),
    )
    store.save(bad)
    store.save(fine)
    assert [f.id for f in store.recent(verdict=Verdict.NOT_DETECTED)] == [fine.id]


@pytest.mark.parametrize("limit", [0, -1, 501])
def test_recent_limit_is_bounded(db: Database, limit: int) -> None:
    with pytest.raises(ValueError):
        FindingStore(db).recent(limit=limit)


def test_naive_before_is_rejected(db: Database) -> None:
    with pytest.raises(ValueError, match="timezone"):
        FindingStore(db).recent(before=datetime(2026, 1, 1))


def test_feedback_is_saved_and_audited(db: Database, make_finding: MakeFinding) -> None:
    store = FindingStore(db)
    f = make_finding()
    store.save(f)
    updated = store.set_feedback(f.id, UserFeedback.BENIGN)
    assert updated.user_feedback is UserFeedback.BENIGN
    assert store.get(f.id) == updated

    [entry] = AuditLog(db).entries()
    assert entry.event is AuditEvent.FEEDBACK_SET
    assert entry.finding_id == f.id


def test_feedback_on_missing_finding(db: Database) -> None:
    with pytest.raises(NotFoundError):
        FindingStore(db).set_feedback(uuid4(), UserFeedback.BENIGN)
    assert AuditLog(db).entries() == []


def test_delete_keeps_an_audit_entry_without_the_url(
    db: Database, make_finding: MakeFinding
) -> None:
    store = FindingStore(db)
    f = make_finding()
    store.save(f)
    store.delete(f.id)
    assert store.count() == 0
    with pytest.raises(NotFoundError):
        store.delete(f.id)

    [entry] = AuditLog(db).entries()
    assert entry.event is AuditEvent.FINDING_DELETED
    assert entry.finding_id == f.id
    raw = db.read("SELECT * FROM audit_log")[0]
    assert "192.0.2.10" not in str(tuple(raw))


def _tamper(db: Database, sql: str, *params: object) -> None:
    with db.transaction() as conn:
        conn.execute(sql, params)


@pytest.mark.parametrize(
    ("sql", "params"),
    [
        # JSON that's no longer valid as a finding: a suspicious verdict with severity none
        ("UPDATE findings SET data = json_set(data, '$.severity', 'none')", ()),
        # an unknown field smuggled in
        ("UPDATE findings SET data = json_set(data, '$.page_text', 'secret')", ()),
        ("UPDATE findings SET data = 'garbage'", ()),
        # index column disagreeing with the stored finding
        ("UPDATE findings SET verdict = 'not_detected'", ()),
    ],
)
def test_tampered_rows_are_reported(
    db: Database, make_finding: MakeFinding, sql: str, params: tuple[object, ...]
) -> None:
    store = FindingStore(db)
    f = make_finding()
    store.save(f)
    _tamper(db, sql, *params)
    with pytest.raises(CorruptRecordError):
        store.get(f.id)
    with pytest.raises(CorruptRecordError):
        store.recent()


@pytest.mark.parametrize(
    "value",
    [
        "http://a.example/'; DROP TABLE findings; --",
        'http://a.example/" OR 1=1 --',
        "http://a.example/%27%20OR%20%271%27=%271",
        "http://a.example/\\x00?q",
    ],
)
def test_sql_in_urls_is_stored_verbatim(
    db: Database, make_finding: MakeFinding, value: str
) -> None:
    store = FindingStore(db)
    f = make_finding(subject=Subject(kind=SubjectKind.URL, value_redacted=value))
    store.save(f)
    assert store.get(f.id).subject.value_redacted == value
    assert store.count() == 1
