"""The risk engine.

It is deliberately simple enough to redo by hand. Weights are combined as
independent chances (``1 - (1-a)(1-b)...``), so extra evidence always raises the
score, never past 1. The score picks the severity, and how many *different kinds*
of evidence there are picks the confidence. See docs/RISK_SCORING.md.
"""

from collections.abc import Sequence
from dataclasses import dataclass

from ..contracts import Confidence, IntelResult, IntelStatus, Severity, Signal, Verdict

# Thresholds, kept together so they're easy to review and tune.
SUSPICIOUS_FROM = 0.4
MEDIUM_FROM = 0.55
HIGH_FROM = 0.75
STRONG_SIGNAL = 0.7

# Rules that react to the same underlying thing count once towards confidence.
# One Cyrillic letter can fire three rules, but it's still one observation.
_FAMILIES = {
    "url.ip_literal_host": "ip",
    "url.obfuscated_ip": "ip",
    "url.punycode_host": "idn",
    "url.mixed_script_label": "idn",
    "url.lookalike_label": "idn",
    "file.executable": "type",
    "file.type_mismatch": "type",
    "file.double_extension": "name",
    "file.hidden_direction": "name",
}

MINOR_SIGNS = "Minor warning signs were noticed, but not enough to call this suspicious."
LOOKUP_FAILED = "The reputation lookup failed, so it couldn't add anything."
LOOKUP_MISS = (
    "The reputation service has no record of this domain. New threats often aren't listed."
)


@dataclass(frozen=True, slots=True)
class Assessment:
    verdict: Verdict
    severity: Severity
    confidence: Confidence
    limitations: tuple[str, ...]


def combined_score(signals: Sequence[Signal]) -> float:
    remaining = 1.0
    for signal in signals:
        remaining *= 1.0 - signal.weight
    # Rounded so that a weight equal to a threshold isn't lost to float noise.
    return round(1.0 - remaining, 6)


def _severity(score: float) -> Severity:
    if score >= HIGH_FROM:
        return Severity.HIGH
    return Severity.MEDIUM if score >= MEDIUM_FROM else Severity.LOW


def assess(
    signals: Sequence[Signal],
    intel: Sequence[IntelResult] = (),
    limitations: tuple[str, ...] = (),
) -> Assessment:
    statuses = {r.status for r in intel}
    hit = IntelStatus.HIT in statuses
    failed = IntelStatus.ERROR in statuses
    if failed:
        limitations += (LOOKUP_FAILED,)
    elif IntelStatus.MISS in statuses:
        limitations += (LOOKUP_MISS,)

    score = combined_score(signals)
    suspicious = score >= SUSPICIOUS_FROM

    if hit:
        # Listed as bad by a reputation service: serious whatever the address looks like.
        return Assessment(
            Verdict.SUSPICIOUS,
            Severity.HIGH,
            Confidence.HIGH if suspicious else Confidence.MEDIUM,
            limitations,
        )

    if suspicious:
        families = {_FAMILIES.get(s.id, s.id) for s in signals}
        strong = any(s.weight >= STRONG_SIGNAL for s in signals)
        confidence = Confidence.MEDIUM if len(families) > 1 or strong else Confidence.LOW
        return Assessment(Verdict.SUSPICIOUS, _severity(score), confidence, limitations)

    if signals:
        limitations += (MINOR_SIGNS,)
    if failed:
        # A lookup the user asked for didn't happen. That's "don't know", not "fine" (T15).
        return Assessment(Verdict.UNKNOWN, Severity.NONE, Confidence.LOW, limitations)
    return Assessment(Verdict.NOT_DETECTED, Severity.NONE, Confidence.LOW, limitations)
