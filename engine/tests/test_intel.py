import struct
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest

from friday_engine.contracts import IntelStatus, Settings
from friday_engine.intel import IntelLookup, Quad9, registered_domain
from friday_engine.intel.quad9 import build_query, read_rcode
from friday_engine.storage import Database

ON = Settings(intel_enabled=True)
T0 = datetime(2026, 12, 1, 12, tzinfo=UTC)


class FakeProvider:
    name = "fake"

    def __init__(self, answer: bool | Exception = False) -> None:
        self.answer = answer
        self.asked: list[str] = []

    def is_listed(self, domain: str) -> bool:
        self.asked.append(domain)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


@pytest.mark.parametrize(
    ("host", "domain"),
    [
        ("login.shop.example.co.uk", "example.co.uk"),
        ("example.com", "example.com"),
        ("evil.github.io", "evil.github.io"),  # each user site is its own registration
        ("localhost", None),
        ("nas.home.arpa", None),
        ("printer.lan", None),
        ("wiki.corp", None),
        ("192.0.2.1", None),
        ("2001:db8::1", None),
        ("co.uk", None),
    ],
)
def test_registered_domain(host: str, domain: str | None) -> None:
    assert registered_domain(host) == domain


def test_off_by_default_and_then_nothing_is_asked(db: Database) -> None:
    provider = FakeProvider()
    result = IntelLookup(db, provider).check("example.com", Settings())
    assert result is not None
    assert result.status is IntelStatus.DISABLED
    assert provider.asked == []


def test_only_the_registered_domain_is_sent(db: Database) -> None:
    provider = FakeProvider(True)
    result = IntelLookup(db, provider).check("secret-name.example.com", ON)
    assert provider.asked == ["example.com"]
    assert result is not None
    assert (result.status, result.indicator_sent) == (IntelStatus.HIT, "example.com")


@pytest.mark.parametrize("host", ["192.168.1.1", "nas.lan", "localhost"])
def test_private_names_are_never_sent(db: Database, host: str) -> None:
    provider = FakeProvider()
    assert IntelLookup(db, provider).check(host, ON) is None
    assert provider.asked == []


@pytest.mark.parametrize("failure", [TimeoutError(), OSError("down"), ValueError("bad reply")])
def test_failures_become_errors(db: Database, failure: Exception) -> None:
    result = IntelLookup(db, FakeProvider(failure)).check("example.com", ON)
    assert result is not None
    assert result.status is IntelStatus.ERROR


def test_results_are_cached_until_they_expire(db: Database) -> None:
    provider = FakeProvider()
    now = [T0]
    lookup = IntelLookup(db, provider, lambda: now[0])
    first = lookup.check("a.example.com", ON)
    now[0] += timedelta(hours=23)
    assert lookup.check("b.example.com", ON) == first
    assert len(provider.asked) == 1
    now[0] += timedelta(hours=2)
    lookup.check("example.com", ON)
    assert len(provider.asked) == 2


# ---------- Quad9 ----------

Exchange = Callable[[tuple[str, str], bytes], bytes]


def answering(filtered: int, unfiltered: int, seen: list[bytes] | None = None) -> Exchange:
    def exchange(server: tuple[str, str], query: bytes) -> bytes:
        if seen is not None:
            seen.append(query)
        rcode = filtered if server[1] == "dns.quad9.net" else unfiltered
        return query[:2] + bytes([0x81, 0x80 | rcode]) + query[4:]

    return exchange


@pytest.mark.parametrize(
    ("filtered", "unfiltered", "listed"),
    [(0, 0, False), (3, 0, True), (3, 3, False)],  # both say "no such domain": it doesn't exist
)
def test_quad9_verdicts(filtered: int, unfiltered: int, listed: bool) -> None:
    assert Quad9(answering(filtered, unfiltered)).is_listed("example.com") is listed


def test_quad9_server_failure_is_an_error() -> None:
    with pytest.raises(ValueError, match="error 2"):
        Quad9(answering(2, 0)).is_listed("example.com")


def test_the_query_holds_the_domain_and_nothing_else() -> None:
    seen: list[bytes] = []
    Quad9(answering(0, 0, seen)).is_listed("example.com")
    [query] = seen
    assert query[2:] == struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0) + (
        b"\x07example\x03com\x00\x00\x01\x00\x01"
    )


@pytest.mark.parametrize("domain", ["", "a..b", "x" * 64 + ".com", "é.com"])
def test_bad_names_are_refused(domain: str) -> None:
    with pytest.raises(ValueError):
        build_query(domain, 1)


def test_replies_that_dont_match_are_refused() -> None:
    query = build_query("example.com", 7)
    good = query[:2] + b"\x81\x80" + query[4:]
    assert read_rcode(good, query) == 0
    other = build_query("other.example", 7)
    for bad in (
        b"",
        good[:8],
        b"\x00\x08" + good[2:],
        query,  # an echo of the question, not an answer
        other[:2] + b"\x81\x80" + other[4:],
    ):
        with pytest.raises(ValueError):
            read_rcode(bad, query)
