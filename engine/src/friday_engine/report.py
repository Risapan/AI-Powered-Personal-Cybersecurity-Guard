"""A finding as a Markdown report, for sending to someone who can help."""

import re

from . import __version__
from .contracts import Explanation, Finding, IntelStatus, Verdict

VERDICT_TEXT = {
    Verdict.SUSPICIOUS: "Suspicious",
    Verdict.NOT_DETECTED: "Nothing significant found",
    Verdict.UNKNOWN: "Unknown",
}
_INTEL_TEXT = {
    IntelStatus.HIT: "on its list of known-bad domains",
    IntelStatus.MISS: "no record",
    IntelStatus.ERROR: "the lookup failed",
    IntelStatus.DISABLED: "lookups are turned off",
}


def _code(value: object) -> str:
    """Show untrusted text literally. In a code span, Markdown and HTML do nothing."""
    text = re.sub(r"[\x00-\x1f\x7f`]", "'", str(value))
    return f"`{text}`"


def _plain(text: str) -> str:
    return re.sub(r"([\\`*_{}\[\]<>#|!])", r"\\\1", " ".join(text.split()))


def markdown_report(finding: Finding, explanation: Explanation | None = None) -> str:
    lines = [
        "# Friday report",
        "",
        f"- **Checked:** {_code(finding.subject.value_redacted)}",
        f"- **When:** {finding.created_at.isoformat(timespec='seconds')}",
        f"- **Result:** {VERDICT_TEXT[finding.verdict]}",
        f"- **Severity:** {finding.severity.value}",
        f"- **Confidence:** {finding.confidence.value}",
    ]
    if finding.subject.sha256:
        lines.append(f"- **SHA-256:** {_code(finding.subject.sha256)}")
    lines += ["", "## Evidence", ""]
    for s in finding.signals:
        evidence = ", ".join(f"{k} = {_code(v)}" for k, v in s.evidence.items())
        lines.append(f"- {s.title} ({_code(s.id)}, weight {s.weight}): {evidence}")
    if not finding.signals:
        lines.append("No warning signs were found.")
    if finding.intel:
        lines += ["", "## Reputation", ""]
        lines += [f"- {r.provider}: {_INTEL_TEXT[r.status]}" for r in finding.intel]
    if explanation is not None:
        lines += ["", f"## Explanation (written by a local AI model, {_code(explanation.model)})"]
        for title, items in (
            ("What was noticed", [f.text for f in explanation.facts]),
            ("What isn't certain", list(explanation.uncertainty)),
            ("What you can do", list(explanation.recommendations)),
        ):
            if items:
                lines += ["", f"### {title}", "", *(f"- {_plain(i)}" for i in items)]
    lines += ["", "## Limitations", "", *(f"- {text}" for text in finding.limitations)]
    lines += [
        "",
        "---",
        "",
        f"Made by Friday {__version__}, rules {finding.rule_set_version}. "
        "No security tool can guarantee that something is safe.",
        "",
    ]
    return "\n".join(lines)
