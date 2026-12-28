import time
from datetime import UTC, datetime, timedelta

import pytest

from friday_engine.contracts import (
    ActionKind,
    IntelStatus,
    UserFeedback,
    Verdict,
)
from friday_engine.pipeline import MAX_ALERTS_PER_WINDOW, UNREADABLE, Checker
from friday_engine.policy import Policy
from friday_engine.storage import (
    Database,
    FindingStore,
    SettingsStore,
    SuppressionStore,
    delete_all,
    export_all,
)

BAD = "https://pаypal.com/"  # Cyrillic а
T0 = datetime(2026, 12, 1, 12, tzinfo=UTC)


class FakeProvider:
    name = "fake"

    def __init__(self) -> None:
        self.listed = False
        self.asked: list[str] = []

    def is_listed(self, domain: str) -> bool:
        self.asked.append(domain)
        return self.listed


class World:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.now = T0
        self.provider = FakeProvider()
        self.checker = Checker(db, self.provider, lambda: self.now)


@pytest.fixture
def world(db: Database) -> World:
    return World(db)


def test_a_check_is_stored(world: World) -> None:
    result = world.checker.check("https://example.com/a?token=s3cret#frag")
    assert FindingStore(world.db).get(result.finding.id) == result.finding
    assert result.finding.subject.value_redacted == "https://example.com/a?token"
    assert not result.alert


def test_no_lookup_by_default(world: World) -> None:
    [intel] = world.checker.check("https://example.com/").finding.intel
    assert intel.status is IntelStatus.DISABLED
    assert world.provider.asked == []


def test_unreadable_addresses_are_unknown_and_not_kept(world: World) -> None:
    finding = world.checker.check("http://user:hunter2@[::1/?token=s3cret").finding
    assert finding.verdict is Verdict.UNKNOWN
    assert finding.subject.value_redacted == UNREADABLE
    assert "hunter2" not in finding.model_dump_json()


def test_the_same_page_isnt_stored_twice_in_a_row(world: World) -> None:
    first = world.checker.check("https://example.com/")
    world.now += timedelta(minutes=9)
    assert world.checker.check("https://example.com/").finding.id == first.finding.id
    world.now += timedelta(minutes=9)
    assert world.checker.check("https://example.com/").finding.id != first.finding.id
    assert FindingStore(world.db).count() == 2


def test_a_changed_outcome_is_stored_straight_away(world: World) -> None:
    SettingsStore(world.db).update({"intel_enabled": True})
    world.checker.check("https://example.com/")
    world.provider.listed = True
    with world.db.transaction() as conn:
        conn.execute("DELETE FROM intel_cache")
    result = world.checker.check("https://example.com/")
    assert result.finding.verdict is Verdict.SUSPICIOUS
    assert result.alert


def test_alerts_have_a_cooldown_per_site(world: World) -> None:
    assert world.checker.check(BAD).alert
    assert not world.checker.check(BAD + "other").alert
    world.now += timedelta(minutes=31)
    assert world.checker.check(BAD).alert


def test_alerts_are_limited_overall(world: World) -> None:
    alerts = [world.checker.check(f"http://192.0.2.{i}/").alert for i in range(1, 12)]
    assert sum(alerts) == MAX_ALERTS_PER_WINDOW


def test_alerts_follow_the_setting(world: World) -> None:
    SettingsStore(world.db).update({"notifications_enabled": False})
    assert not world.checker.check(BAD).alert


def _mark_fine(world: World, url: str) -> None:
    policy = Policy(world.db)
    finding = world.checker.check(url).finding
    request = policy.propose(finding.id, ActionKind.MARK_BENIGN)
    policy.decide(request.id, approve=True)
    assert FindingStore(world.db).get(finding.id).user_feedback is UserFeedback.BENIGN


def test_marked_as_fine_stops_alerts_but_not_checks(world: World) -> None:
    _mark_fine(world, BAD)
    world.now += timedelta(hours=2)
    result = world.checker.check(BAD)
    assert result.finding.verdict is Verdict.SUSPICIOUS
    assert not result.alert

    SuppressionStore(world.db).remove("xn--pypal-4ve.com")
    world.now += timedelta(hours=2)
    assert world.checker.check(BAD).alert


def test_something_new_on_a_site_marked_as_fine_still_alerts(world: World) -> None:
    _mark_fine(world, "http://192.0.2.10/")
    world.now += timedelta(hours=2)
    assert not world.checker.check("http://192.0.2.10/page").alert
    assert world.checker.check("http://paypal.com@192.0.2.10/").alert


def test_retention_runs_once_a_day(world: World) -> None:
    SettingsStore(world.db).update({"retention_days": 1})
    world.checker.check("https://old.example/")
    world.now += timedelta(days=2)
    world.checker.check("https://new.example/")
    [left] = FindingStore(world.db).recent()
    assert left.subject.host == "new.example"


def test_delete_all_and_export_cover_the_newer_tables(world: World) -> None:
    SettingsStore(world.db).update({"intel_enabled": True})
    _mark_fine(world, BAD)
    assert export_all(world.db)["sites_marked_fine"] == ["xn--pypal-4ve.com"]
    delete_all(world.db)
    for table in ("findings", "explanations", "action_requests", "intel_cache", "suppressions"):
        assert world.db.read(f"SELECT count(*) FROM {table}")[0][0] == 0  # noqa: S608
    assert world.db.read("SELECT count(*) FROM alerts")[0][0] == 0


def test_no_network_with_the_defaults(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC-1, AC-7: with the real provider in place, no socket is ever opened."""
    import socket

    def refuse(*_: object, **__: object) -> None:
        raise AssertionError("a connection was attempted")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    Checker(world.db).check(BAD)


def test_analysis_is_fast(world: World) -> None:
    """NFR-5: under 50 ms at the 95th percentile, storage included."""
    times = []
    for i in range(200):
        start = time.perf_counter()
        world.checker.check(f"https://site{i}.example.com/some/path?q={i}")
        times.append(time.perf_counter() - start)
    assert sorted(times)[int(len(times) * 0.95)] < 0.05
