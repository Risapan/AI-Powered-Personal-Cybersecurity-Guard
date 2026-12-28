"""Running a lookup: consent, caching, and turning every failure into "unknown"."""

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Protocol

from pydantic import ValidationError

from ..contracts import IntelResult, IntelStatus, Settings
from ..storage import Database
from ..storage.timestamps import to_db
from .domains import registered_domain

_TTL = {
    IntelStatus.HIT: timedelta(hours=6),
    IntelStatus.MISS: timedelta(hours=24),
    IntelStatus.ERROR: timedelta(minutes=5),  # don't hammer a service that's down
}

NOT_POSSIBLE = "Reputation can't be looked up for IP addresses or private network names."


class Provider(Protocol):
    name: str

    def is_listed(self, domain: str) -> bool:
        """True if the service lists the domain as bad. Raises OSError or ValueError on failure."""


class IntelLookup:
    def __init__(
        self,
        db: Database,
        provider: Provider,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._db = db
        self._provider = provider
        self._now = now

    def check(self, host: str, settings: Settings) -> IntelResult | None:
        """Look up a host's registered domain. None means there is nothing that can be sent."""
        name = self._provider.name
        if not settings.intel_enabled:
            return IntelResult(provider=name, status=IntelStatus.DISABLED)
        domain = registered_domain(host)
        if domain is None:
            return None
        cached = self._cached(domain)
        if cached is not None:
            return cached
        try:
            status = IntelStatus.HIT if self._provider.is_listed(domain) else IntelStatus.MISS
        except (OSError, ValueError):
            status = IntelStatus.ERROR
        result = IntelResult(
            provider=name, status=status, indicator_sent=domain, fetched_at=self._now()
        )
        self._remember(domain, result)
        return result

    def _cached(self, domain: str) -> IntelResult | None:
        rows = self._db.read(
            "SELECT data FROM intel_cache WHERE provider = ? AND indicator = ? AND expires_at > ?",
            (self._provider.name, domain, to_db(self._now())),
        )
        if not rows:
            return None
        try:
            return IntelResult.model_validate_json(rows[0]["data"])
        except (ValidationError, json.JSONDecodeError):
            return None  # a damaged cache row is just a cache miss

    def _remember(self, domain: str, result: IntelResult) -> None:
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT INTO intel_cache (provider, indicator, expires_at, data) "
                "VALUES (?, ?, ?, ?) ON CONFLICT (provider, indicator) DO UPDATE SET "
                "expires_at = excluded.expires_at, data = excluded.data",
                (
                    result.provider,
                    domain,
                    to_db(self._now() + _TTL[result.status]),
                    result.model_dump_json(),
                ),
            )
