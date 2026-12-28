from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import pytest

from friday_engine.contracts import (
    Confidence,
    IntelResult,
    IntelStatus,
    Severity,
    Signal,
    Verdict,
)
from friday_engine.detection import check_url
from friday_engine.risk import assess, combined_score

MakeSignal = Callable[..., Signal]


def intel(status: IntelStatus) -> IntelResult:
    if status is IntelStatus.DISABLED:
        return IntelResult(provider="test", status=status)
    return IntelResult(
        provider="test", status=status, indicator_sent="a.example", fetched_at=datetime.now(UTC)
    )


def test_no_signals_is_not_detected_and_never_confident() -> None:
    result = assess(())
    assert result.verdict is Verdict.NOT_DETECTED
    assert result.severity is Severity.NONE
    assert result.confidence is Confidence.LOW


def test_score_combines_and_stays_below_one(make_signal: MakeSignal) -> None:
    half = make_signal(weight=0.5)
    assert combined_score([half, half]) == 0.75
    assert combined_score([half] * 60) <= 1


@pytest.mark.parametrize(
    ("weight", "severity"),
    [
        (0.39, Severity.NONE),
        (0.4, Severity.LOW),
        (0.54, Severity.LOW),
        (0.55, Severity.MEDIUM),
        (0.74, Severity.MEDIUM),
        (0.75, Severity.HIGH),
        (1.0, Severity.HIGH),
    ],
)
def test_severity_thresholds(make_signal: MakeSignal, weight: float, severity: Severity) -> None:
    assert assess([make_signal(weight=weight)]).severity is severity


@pytest.mark.parametrize(
    ("url", "verdict", "severity", "confidence"),
    [
        # one weak sign is mentioned, not warned about (T24)
        ("https://bücher.de/", Verdict.NOT_DETECTED, Severity.NONE, Confidence.LOW),
        ("http://example.com:8080/", Verdict.NOT_DETECTED, Severity.NONE, Confidence.LOW),
        ("http://192.168.1.1/", Verdict.NOT_DETECTED, Severity.NONE, Confidence.LOW),
        ("http://127.0.0.1:8080/", Verdict.NOT_DETECTED, Severity.NONE, Confidence.LOW),
        ("http://192.0.2.10/", Verdict.SUSPICIOUS, Severity.LOW, Confidence.LOW),
        ("https://paypal.com@evil.example/", Verdict.SUSPICIOUS, Severity.MEDIUM, Confidence.LOW),
        ("https://pаypal.com/", Verdict.SUSPICIOUS, Severity.HIGH, Confidence.MEDIUM),
        # three rules fire on one letter trick: that's one kind of evidence, not three
        ("https://аррӏе.com/", Verdict.SUSPICIOUS, Severity.MEDIUM, Confidence.LOW),
        ("https://paypal.com@192.0.2.1/", Verdict.SUSPICIOUS, Severity.HIGH, Confidence.MEDIUM),
    ],
)
def test_real_urls(url: str, verdict: Verdict, severity: Severity, confidence: Confidence) -> None:
    result = assess(check_url(url).signals)
    assert (result.verdict, result.severity, result.confidence) == (verdict, severity, confidence)


def test_intel_hit_is_suspicious_even_without_signals() -> None:
    result = assess((), [intel(IntelStatus.HIT)])
    assert result.verdict is Verdict.SUSPICIOUS
    assert result.severity is Severity.HIGH
    assert result.confidence is Confidence.MEDIUM


def test_high_confidence_needs_a_hit_and_signals(make_signal: MakeSignal) -> None:
    signals = [make_signal(weight=0.7)]
    assert assess(signals, [intel(IntelStatus.HIT)]).confidence is Confidence.HIGH
    assert assess(signals).confidence is not Confidence.HIGH


def test_failed_lookup_is_unknown_not_clean() -> None:
    result = assess((), [intel(IntelStatus.ERROR)])
    assert result.verdict is Verdict.UNKNOWN
    assert any("failed" in text for text in result.limitations)


@pytest.mark.parametrize("status", [IntelStatus.MISS, IntelStatus.ERROR, IntelStatus.DISABLED])
def test_intel_can_never_clear_a_finding(make_signal: MakeSignal, status: IntelStatus) -> None:
    alone = assess([make_signal(weight=0.6)])
    result = assess([make_signal(weight=0.6)], [intel(status)])
    assert (result.verdict, result.severity) == (alone.verdict, alone.severity)


# Well-known sites, including ones with long names, many subdomains and odd paths (T24).
POPULAR = (Path(__file__).parent / "popular_sites.txt").read_text(encoding="utf-8").split()


def test_popular_sites_dont_raise_warnings() -> None:
    warned = [
        host
        for host in POPULAR
        for path in ("/", "/login?next=%2Faccount&utm_source=mail")
        if assess(check_url(f"https://{host}{path}").signals).verdict is not Verdict.NOT_DETECTED
    ]
    assert len(POPULAR) >= 100
    assert warned == []
