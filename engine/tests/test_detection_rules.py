"""Rule fixtures (AC-2): each one says which signals a URL must, and must not, produce."""

import pytest

from friday_engine.contracts import Finding, Subject, SubjectKind
from friday_engine.detection import LIMITATIONS, RULE_VERSION, RULES, check_url

FIXTURES: list[tuple[str, set[str]]] = [
    # Ordinary URLs: nothing fires.
    ("https://example.com/", set()),
    ("https://www.wikipedia.org/wiki/URL?action=history", set()),
    ("http://localhost:80/", set()),
    ("https://mail.google.com/mail/u/0/", set()),
    # IP literal hosts
    ("http://192.0.2.10/login", {"url.ip_literal_host"}),
    ("http://[2001:db8::1]/", {"url.ip_literal_host"}),
    ("http://3232235777/", {"url.ip_literal_host", "url.obfuscated_ip"}),
    ("http://0x7f.1/", {"url.ip_literal_host", "url.obfuscated_ip"}),
    # The @ trick
    ("https://www.paypal.com@evil.example/", {"url.userinfo_present"}),
    ("https://bob:pw@example.com/", {"url.userinfo_present"}),
    # IDN homographs
    ("https://pаypal.com/", {"url.punycode_host", "url.mixed_script_label", "url.lookalike_label"}),
    ("https://аррӏе.com/", {"url.punycode_host", "url.lookalike_label"}),  # all Cyrillic
    (
        "https://xn--80ak6aa92e.com/",
        {"url.punycode_host", "url.lookalike_label"},
    ),  # same, as punycode
    ("https://gοοgle.com/", {"url.punycode_host", "url.mixed_script_label", "url.lookalike_label"}),
    # Legitimate IDNs: flagged as international, nothing more.
    ("https://bücher.de/", {"url.punycode_host"}),
    ("https://例え.テスト/", {"url.punycode_host"}),
    ("https://пример.рф/", {"url.punycode_host"}),  # Russian word with real Cyrillic letters
    # Excessive subdomains
    ("https://login.secure.account.paypal.com.evil.example/", {"url.excessive_subdomains"}),
    ("https://a.b.c.example.co.uk/", {"url.excessive_subdomains"}),
    ("https://a.b.example.co.uk/", set()),
    # Ports
    ("http://example.com:8080/", {"url.unusual_port"}),
    ("https://example.com:4444/", {"url.unusual_port"}),
    # Long URLs
    ("https://example.com/" + "a" * 300, {"url.long_url"}),
]


@pytest.mark.parametrize(("raw", "expected"), FIXTURES)
def test_fixture_produces_expected_signals(raw: str, expected: set[str]) -> None:
    result = check_url(raw)
    assert result.error is None
    assert {s.id for s in result.signals} == expected


def test_every_rule_has_a_fixture() -> None:
    covered = set().union(*(expected for _, expected in FIXTURES))
    fired = {s.id for raw, _ in FIXTURES for s in check_url(raw).signals}
    assert len(fired) == len(RULES)
    assert covered == fired


@pytest.mark.parametrize("raw", ["not a url", "ftp://x/", "http://256.1.1.1/", ""])
def test_malformed_url_is_an_error_not_a_clean_result(raw: str) -> None:
    result = check_url(raw)
    assert result.subject is None
    assert result.signals == ()
    assert result.error


def test_signals_carry_evidence_and_version() -> None:
    [sig] = check_url("http://192.0.2.10/").signals
    assert sig.evidence == {"host": "192.0.2.10", "ip_version": 4}
    assert sig.rule_version == RULE_VERSION
    assert 0 < sig.weight <= 1


def test_lookalike_evidence_shows_the_imitated_name() -> None:
    sig = next(s for s in check_url("https://раураl.com/").signals if s.id == "url.lookalike_label")
    assert sig.evidence["looks_like"] == "paypal"


def test_at_trick_is_weighted_above_plain_credentials() -> None:
    [trick] = check_url("https://paypal.com@evil.example/").signals
    [plain] = check_url("https://bob@example.com/").signals
    assert trick.weight > plain.weight
    assert trick.evidence["real_host"] == "evil.example"


def test_subject_is_redacted_and_fits_the_finding_contract() -> None:
    result = check_url("https://u:p@example.com/a?token=s3cret#frag")
    assert result.subject == Subject(
        kind=SubjectKind.URL, value_redacted="https://example.com/a?token", host="example.com"
    )
    # The output plugs straight into a Finding without any changes.
    Finding.model_validate(
        {
            "subject": result.subject,
            "verdict": "suspicious",
            "severity": "low",
            "confidence": "low",
            "signals": result.signals,
            "limitations": LIMITATIONS,
            "rule_set_version": RULE_VERSION,
        },
        strict=False,
    )


def test_evidence_never_contains_secrets() -> None:
    raw = "https://alice:hunter2@paypal.com@evil.example:4444/?token=s3cret"
    text = "".join(str(s.evidence) for s in check_url(raw).signals)
    for secret in ("alice", "hunter2", "s3cret"):
        assert secret not in text
