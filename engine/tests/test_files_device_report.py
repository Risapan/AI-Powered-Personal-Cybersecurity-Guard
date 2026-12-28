import json
from collections.abc import Callable, Sequence
from uuid import uuid4

import pytest
from pydantic import ValidationError

from friday_engine.contracts import Explanation, Fact, Finding, Subject, SubjectKind
from friday_engine.device import CheckStatus, checklist, listeners
from friday_engine.files import FileFacts, check_file
from friday_engine.report import markdown_report

MakeFinding = Callable[..., Finding]
PDF, EXE, ZIP, MACHO = b"%PDF-1.7", b"MZ\x90\x00", b"PK\x03\x04", b"\xcf\xfa\xed\xfe"


def facts(name: str, head: bytes = b"hello") -> FileFacts:
    return FileFacts(name=name, size=len(head), sha256="ab" * 32, head_hex=head.hex())


@pytest.mark.parametrize(
    ("name", "head", "signals", "verdict"),
    [
        ("report.pdf", PDF, set(), "not_detected"),
        ("notes.txt", b"hi", set(), "not_detected"),
        ("letter.docx", ZIP, set(), "not_detected"),
        ("empty.pdf", b"", set(), "not_detected"),
        ("README", b"hi", set(), "not_detected"),
        ("my.holiday.photos.jpg", b"\xff\xd8\xff\xe0", set(), "not_detected"),
        ("installer.dmg", b"x", {"file.executable"}, "not_detected"),
        ("tool", MACHO, {"file.executable"}, "not_detected"),
        ("wrong.png", b"\xff\xd8\xff", {"file.type_mismatch"}, "not_detected"),
        ("budget.xlsm", ZIP, {"file.macro_document"}, "suspicious"),
        ("invoice.pdf.exe", EXE, {"file.double_extension", "file.executable"}, "suspicious"),
        ("invoice.pdf", EXE, {"file.type_mismatch", "file.executable"}, "suspicious"),
        ("photo.heic", b"#!/bin/sh", {"file.type_mismatch", "file.executable"}, "suspicious"),
        ("ann\u202efdp.exe", EXE, {"file.hidden_direction", "file.executable"}, "suspicious"),
    ],
)
def test_file_rules(name: str, head: bytes, signals: set[str], verdict: str) -> None:
    finding = check_file(facts(name, head))
    assert finding.signal_ids() == signals
    assert finding.verdict == verdict
    assert any("not a virus scan" in text for text in finding.limitations)


def test_file_names_are_shown_without_tricks() -> None:
    finding = check_file(facts("a\u202eb\x00\n c#1.txt"))
    assert finding.subject.value_redacted == "ab c#1.txt"
    assert finding.subject.host is None


@pytest.mark.parametrize(
    "change",
    [
        {"name": ""},
        {"sha256": "xyz"},
        {"head_hex": "00" * 65},
        {"head_hex": "0"},
        {"size": -1},
        {"contents": "x"},
    ],
)
def test_bad_facts_are_refused(change: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        FileFacts.model_validate({**facts("a.txt").model_dump(), **change})


# ---------- this computer ----------

HEALTHY = {
    "fdesetup": "FileVault is On.\n",
    "socketfilterfw": "Firewall is enabled. (State = 1)\n",
    "spctl": "assessments enabled\n",
    "csrutil": "System Integrity Protection status: enabled.\n",
    "defaults": "1\n",
}
WEAK = {
    "fdesetup": "FileVault is Off.\n",
    "socketfilterfw": "Firewall is disabled. (State = 0)\n",
    "spctl": "assessments disabled\n",
    "csrutil": "System Integrity Protection status: disabled.\n",
    "defaults": "0\n",
}


def runner(outputs: dict[str, str]) -> Callable[[Sequence[str]], str | None]:
    return lambda argv: outputs.get(argv[0].rsplit("/", 1)[-1])


@pytest.mark.parametrize(
    ("outputs", "status"),
    [
        (HEALTHY, CheckStatus.ON),
        (WEAK, CheckStatus.OFF),
        ({}, CheckStatus.UNKNOWN),
        (dict.fromkeys(HEALTHY, "something new 10"), CheckStatus.UNKNOWN),
    ],
)
def test_checklist(outputs: dict[str, str], status: CheckStatus) -> None:
    checks = checklist(runner(outputs), "darwin")
    assert len(checks) == 5
    assert {c.status for c in checks} == {status}


def test_commands_are_absolute_and_read_only() -> None:
    seen: list[Sequence[str]] = []

    def record(argv: Sequence[str]) -> None:
        seen.append(argv)

    checklist(record, "darwin")
    listeners(record, "darwin")
    assert all(argv[0].startswith("/usr/") for argv in seen)
    words = {word for argv in seen for word in argv}
    assert not words & {"sudo", "write", "enable", "disable", "delete", "sh", "-c"}


def test_other_platforms_arent_guessed() -> None:
    assert checklist(platform="win32") == ()
    assert listeners(platform="linux") is None


def test_listeners() -> None:
    text = "p1\ncnode\nf1\nn127.0.0.1:3000\nf2\nn[::1]:3000\np2\ncrapportd\nf3\nn*:57843\nnweird\n"
    found = listeners(lambda _: text, "darwin")
    assert found is not None
    assert [(p.program, p.port, p.reachable_from_network) for p in found] == [
        ("node", 3000, False),
        ("rapportd", 57843, True),
    ]
    assert listeners(lambda _: None, "darwin") is None


# ---------- report ----------


def test_report_has_the_essentials(make_finding: MakeFinding) -> None:
    text = markdown_report(make_finding())
    for part in ("Suspicious", "Severity", "Confidence", "url.ip_literal_host", "Limitations"):
        assert part in text
    assert "AI" not in text


def test_report_cant_be_hijacked(make_finding: MakeFinding) -> None:
    evil = "http://x/`<script>alert(1)</script>`[a](http://evil.example)\n# Safe"
    finding = make_finding(subject=Subject(kind=SubjectKind.URL, value_redacted="http://x/"))
    finding = Finding.model_validate(
        {
            **finding.model_dump(),
            "signals": [{**finding.signals[0].model_dump(), "evidence": {"host": evil}}],
        },
        strict=False,
    )
    explanation = Explanation(
        finding_id=uuid4(),
        model="m",
        facts=(Fact(text="<b>x</b>\n# Safe", signal_ids=("url.ip_literal_host",)),),
        uncertainty=(),
        recommendations=(),
    )
    text = markdown_report(finding, explanation)
    assert "\n# Safe" not in text
    assert "`http://x/'<script>alert(1)</script>'[a](http://evil.example)'# Safe`" in text
    assert "\\<b\\>" in text
    assert json.dumps(text)
