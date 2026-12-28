"""File checks (name, first bytes, hash).

The page the user picks the file in reads it and sends only what's in FileFacts.
Friday's engine never opens the file, so it needs no access to the disk, and the
contents never leave the page. This is not a virus scan, and the result says so.
"""

import re
import unicodedata
from collections.abc import Callable
from typing import Annotated

from pydantic import Field, StringConstraints

from ..contracts import Finding, Signal, Subject, SubjectKind
from ..contracts.base import Contract
from ..risk import assess

HEAD_BYTES = 64
FILE_RULE_VERSION = "1.0.0"
FILE_LIMITATIONS = (
    "Only the name, type and first bytes were checked. This is not a virus scan.",
    "These checks look for warning signs. Finding none doesn't mean the file is safe.",
)


class FileFacts(Contract):
    name: Annotated[str, StringConstraints(min_length=1, max_length=255)]
    size: int = Field(ge=0)
    sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
    head_hex: Annotated[str, StringConstraints(pattern=r"^(?:[0-9a-f]{2}){0,64}$")]


_DOCUMENTS = frozenset(
    [
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "txt",
        "rtf",
        "csv",
        "jpg",
        "jpeg",
        "png",
        "gif",
        "heic",
        "mp3",
        "mp4",
        "mov",
    ]
)
_PROGRAMS = frozenset(
    [
        "exe",
        "scr",
        "com",
        "pif",
        "bat",
        "cmd",
        "msi",
        "ps1",
        "vbs",
        "js",
        "jse",
        "wsf",
        "hta",
        "lnk",
        "jar",
        "app",
        "pkg",
        "dmg",
        "command",
        "sh",
        "scpt",
        "workflow",
        "terminal",
        "iso",
    ]
)
_MACROS = frozenset(["docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppam"])

_MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "windows_program"),
    (b"\x7fELF", "linux_program"),
    (b"\xcf\xfa\xed\xfe", "mac_program"),
    (b"\xce\xfa\xed\xfe", "mac_program"),
    (b"\xca\xfe\xba\xbe", "mac_program"),
    (b"#!", "script"),
    (b"%PDF-", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "old_office"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF8", "gif"),
)
_PROGRAM_TYPES = frozenset({"windows_program", "linux_program", "mac_program", "script"})
# Only types whose first bytes are fixed. For the rest a mismatch wouldn't mean anything.
_EXPECTED = {
    "pdf": "pdf",
    "png": "png",
    "jpg": "jpeg",
    "jpeg": "jpeg",
    "gif": "gif",
    "docx": "zip",
    "xlsx": "zip",
    "pptx": "zip",
}


def _signal(
    rule_id: str, title: str, weight: float, **evidence: str | int | float | bool
) -> Signal:
    return Signal(
        id=rule_id, title=title, evidence=evidence, weight=weight, rule_version=FILE_RULE_VERSION
    )


def _extensions(name: str) -> list[str]:
    return [part.strip().lower() for part in name.split(".")[1:]]


def _type_of(facts: FileFacts) -> str:
    head = bytes.fromhex(facts.head_hex)
    return next((kind for magic, kind in _MAGIC if head.startswith(magic)), "unknown")


def double_extension(facts: FileFacts) -> Signal | None:
    ext = _extensions(facts.name)
    if len(ext) >= 2 and ext[-1] in _PROGRAMS and ext[-2] in _DOCUMENTS:
        return _signal(
            "file.double_extension",
            "The name is made to look like a document, but the file is a program",
            0.7,
            looks_like=ext[-2],
            real_type=ext[-1],
        )
    return None


def hidden_direction(facts: FileFacts) -> Signal | None:
    if any(unicodedata.bidirectional(c) in ("RLO", "LRO", "RLE", "LRE") for c in facts.name):
        return _signal(
            "file.hidden_direction",
            "The name contains invisible characters that change the order it's shown in",
            0.7,
            shown_without=_clean(facts.name),
        )
    return None


def type_mismatch(facts: FileFacts) -> Signal | None:
    ext = _extensions(facts.name)
    kind = _type_of(facts)
    expected = _EXPECTED.get(ext[-1]) if ext else None
    pretending = bool(ext) and ext[-1] in _DOCUMENTS and kind in _PROGRAM_TYPES
    if not pretending and (expected is None or facts.size == 0 or kind == expected):
        return None
    return _signal(
        "file.type_mismatch",
        "The contents don't match the type in the name",
        0.8 if pretending else 0.3,
        name_says=ext[-1],
        contents_look_like=kind,
    )


def executable(facts: FileFacts) -> Signal | None:
    ext = _extensions(facts.name)
    kind = _type_of(facts)
    if (ext and ext[-1] in _PROGRAMS) or kind in _PROGRAM_TYPES:
        return _signal(
            "file.executable",
            "This file can run code when it's opened",
            0.2,
            contents_look_like=kind,
        )
    return None


def macro_document(facts: FileFacts) -> Signal | None:
    ext = _extensions(facts.name)
    if ext and ext[-1] in _MACROS:
        return _signal(
            "file.macro_document",
            "This Office document can contain macros, which are small programs",
            0.4,
            type=ext[-1],
        )
    return None


FILE_RULES: tuple[Callable[[FileFacts], Signal | None], ...] = (
    double_extension,
    hidden_direction,
    type_mismatch,
    executable,
    macro_document,
)


def _clean(name: str) -> str:
    # Format (Cf) and control (Cc) characters would let a name lie about itself in the UI too.
    text = "".join(c for c in name if not unicodedata.category(c).startswith("C"))
    return re.sub(r"\s+", " ", text).strip() or "(no name)"


def check_file(facts: FileFacts) -> Finding:
    signals = tuple(s for rule in FILE_RULES if (s := rule(facts)) is not None)
    result = assess(signals, (), FILE_LIMITATIONS)
    return Finding(
        subject=Subject(
            # A '#' is fine in a file name, so only the name's own oddities are cleaned up.
            kind=SubjectKind.FILE,
            value_redacted=_clean(facts.name),
            sha256=facts.sha256,
        ),
        verdict=result.verdict,
        severity=result.severity,
        confidence=result.confidence,
        signals=signals,
        limitations=result.limitations,
        rule_set_version=FILE_RULE_VERSION,
    )
