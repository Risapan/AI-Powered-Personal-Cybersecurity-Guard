"""URL normalization and the baseline rules."""

from dataclasses import dataclass

from ..contracts import Signal, Subject, SubjectKind
from .rules import RULE_VERSION, RULES, run_rules
from .url import HostKind, NormalizedUrl, UrlParseError, normalize_url

LIMITATIONS = (
    "Only the address was checked, not the page content.",
    "These checks look for warning signs. Finding none doesn't mean the site is safe.",
)


@dataclass(frozen=True, slots=True)
class UrlCheck:
    """The result of running the baseline checks on one URL.

    When the URL can't be parsed, ``subject`` is None and ``error`` says why.
    That is reported as "unknown", never as "nothing found".
    """

    subject: Subject | None
    signals: tuple[Signal, ...]
    error: str | None = None


def check_url(raw: str) -> UrlCheck:
    try:
        url = normalize_url(raw)
    except UrlParseError as exc:
        return UrlCheck(subject=None, signals=(), error=str(exc))
    subject = Subject(kind=SubjectKind.URL, value_redacted=url.redacted(), host=url.host)
    return UrlCheck(subject=subject, signals=run_rules(url))


__all__ = [
    "LIMITATIONS",
    "RULES",
    "RULE_VERSION",
    "HostKind",
    "NormalizedUrl",
    "UrlCheck",
    "UrlParseError",
    "check_url",
    "normalize_url",
    "run_rules",
]
