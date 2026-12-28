"""Vendor help pages Friday can open. Nothing outside this table can be opened (T18)."""

from dataclasses import dataclass

from ..contracts import Finding, SubjectKind


@dataclass(frozen=True, slots=True)
class Guide:
    title: str
    url: str


GUIDES: dict[str, Guide] = {
    "apple_phishing": Guide(
        "Apple: Recognise and avoid phishing", "https://support.apple.com/en-us/102568"
    ),
    "chrome_unsafe_sites": Guide(
        "Google: Manage warnings about unsafe sites",
        "https://support.google.com/chrome/answer/99020",
    ),
    "apple_open_apps": Guide(
        "Apple: Safely open apps on your Mac", "https://support.apple.com/en-us/102445"
    ),
    "macos_firewall": Guide(
        "Apple: Block connections with a firewall",
        "https://support.apple.com/guide/mac-help/mh34041/mac",
    ),
}


def guides_for(finding: Finding) -> tuple[str, ...]:
    if finding.subject.kind is SubjectKind.FILE:
        return ("apple_open_apps",)
    return ("apple_phishing", "chrome_unsafe_sites")
