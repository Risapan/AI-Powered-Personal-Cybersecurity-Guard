"""Checking one URL from start to finish: rules, lookup, risk, storage, alert.

The native host, the local API and the command line all go through here, so a URL
gets the same answer wherever it came from.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from .contracts import (
    Finding,
    IntelResult,
    IntelStatus,
    Severity,
    Subject,
    SubjectKind,
    Verdict,
)
from .detection import LIMITATIONS, RULE_VERSION, check_url
from .intel import IntelLookup, Provider, Quad9
from .intel.lookup import NOT_POSSIBLE
from .risk import assess
from .storage import (
    AlertLog,
    Database,
    FindingStore,
    SettingsStore,
    SuppressionStore,
    purge_expired,
)

# Reloading a page or switching back to its tab shouldn't fill the history with copies.
REPEAT_WINDOW = timedelta(minutes=10)
ALERT_COOLDOWN = timedelta(minutes=30)
ALERT_WINDOW = timedelta(hours=1)
MAX_ALERTS_PER_WINDOW = 5
PURGE_EVERY = timedelta(days=1)

# An address that can't be parsed can't be redacted either, so none of it is kept.
UNREADABLE = "(unreadable address)"
UNREADABLE_LIMITATION = "The address could not be read, so no checks ran."


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True, slots=True)
class Result:
    finding: Finding
    alert: bool  # whether the user should be interrupted about it


def reasons(finding: Finding) -> frozenset[str]:
    """What a finding is based on, for comparing it with what the user already accepted."""
    hits = {f"intel.{r.provider}" for r in finding.intel if r.status is IntelStatus.HIT}
    return finding.signal_ids() | hits


class Checker:
    def __init__(
        self,
        db: Database,
        provider: Provider | None = None,
        now: Callable[[], datetime] = _utcnow,
    ) -> None:
        self._db = db
        self._now = now
        self._findings = FindingStore(db)
        self._settings = SettingsStore(db)
        self._intel = IntelLookup(db, provider or Quad9(), now)
        self._last_purge: datetime | None = None

    def tidy(self) -> None:
        """Apply the retention setting, at most once a day."""
        now = self._now()
        if self._last_purge is None or now - self._last_purge >= PURGE_EVERY:
            purge_expired(self._db, self._settings.load(), now)
            self._last_purge = now

    def check(self, raw: str) -> Result:
        self.tidy()
        settings = self._settings.load()
        finding = self._build(raw)
        if finding.subject.value_redacted != UNREADABLE:
            previous = self._findings.latest_for(
                finding.subject.value_redacted, self._now() - REPEAT_WINDOW
            )
            if previous is not None and _same_outcome(previous, finding):
                return Result(previous, alert=False)
        self._findings.save(finding)
        return Result(finding, alert=settings.notifications_enabled and self._should_alert(finding))

    def _build(self, raw: str) -> Finding:
        checked = check_url(raw)
        if checked.subject is None:
            return Finding(
                created_at=self._now(),
                subject=Subject(kind=SubjectKind.URL, value_redacted=UNREADABLE),
                verdict=Verdict.UNKNOWN,
                severity=Severity.NONE,
                confidence=assess(()).confidence,
                limitations=(UNREADABLE_LIMITATION,),
                rule_set_version=RULE_VERSION,
            )
        limitations: tuple[str, ...] = LIMITATIONS
        intel: tuple[IntelResult, ...] = ()
        looked_up = self._intel.check(checked.subject.host or "", self._settings.load())
        if looked_up is None:
            limitations += (NOT_POSSIBLE,)
        else:
            intel = (looked_up,)
        result = assess(checked.signals, intel, limitations)
        return Finding(
            created_at=self._now(),
            subject=checked.subject,
            verdict=result.verdict,
            severity=result.severity,
            confidence=result.confidence,
            signals=checked.signals,
            intel=intel,
            limitations=result.limitations,
            rule_set_version=RULE_VERSION,
        )

    def _should_alert(self, finding: Finding) -> bool:
        host = finding.subject.host
        if finding.verdict is not Verdict.SUSPICIOUS or host is None:
            return False
        if SuppressionStore(self._db).covers(host, reasons(finding)):
            return False
        now = self._now()
        return AlertLog(self._db).claim(
            host,
            now,
            host_since=now - ALERT_COOLDOWN,
            any_since=now - ALERT_WINDOW,
            limit=MAX_ALERTS_PER_WINDOW,
        )


def _same_outcome(a: Finding, b: Finding) -> bool:
    return (
        a.verdict is b.verdict
        and a.signals == b.signals
        and [r.status for r in a.intel] == [r.status for r in b.intel]
        and a.rule_set_version == b.rule_set_version
    )
