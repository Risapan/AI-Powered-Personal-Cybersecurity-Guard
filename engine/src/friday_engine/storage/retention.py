"""Retention, export and delete-all (FR-S3, T22)."""

import json
from datetime import UTC, datetime, timedelta
from typing import Any

from ..contracts import Settings
from . import audit
from .alerts import SuppressionStore
from .audit import AuditLog
from .db import Database
from .explanations import ExplanationStore
from .findings import parse_row
from .settings import SettingsStore
from .timestamps import to_db

EXPORT_FORMAT = "friday-export"
EXPORT_VERSION = 1
ALERT_MEMORY = timedelta(days=1)


def purge_expired(db: Database, settings: Settings, now: datetime | None = None) -> int:
    """Delete findings and audit entries older than the retention period.

    Returns how many findings were removed. Runs at startup and once a day.
    """
    now = now or datetime.now(UTC)
    cutoff = to_db(now - timedelta(days=settings.retention_days))
    with db.transaction() as conn:
        findings = conn.execute("DELETE FROM findings WHERE created_at < ?", (cutoff,)).rowcount
        entries = conn.execute("DELETE FROM audit_log WHERE at < ?", (cutoff,)).rowcount
        conn.execute("DELETE FROM action_requests WHERE created_at < ?", (cutoff,))
        conn.execute("DELETE FROM alerts WHERE at < ?", (to_db(now - ALERT_MEMORY),))
        conn.execute("DELETE FROM intel_cache WHERE expires_at < ?", (to_db(now),))
        if findings or entries:
            audit.write(
                conn,
                audit.AuditEvent.RETENTION_PURGE,
                detail={
                    "findings": findings,
                    "audit_entries": entries,
                    "retention_days": settings.retention_days,
                },
                at=now,
            )
    if findings or entries:
        db.checkpoint()
    return findings


def delete_all(db: Database) -> dict[str, int]:
    """Remove every finding, audit entry and cached lookup, and reset settings to the defaults.

    One audit entry is left behind saying that this happened and how much was
    removed, so a wiped history is never mistaken for an empty one.
    """
    with db.transaction() as conn:
        counts = {
            "findings": conn.execute("DELETE FROM findings").rowcount,
            "audit_entries": conn.execute("DELETE FROM audit_log").rowcount,
            "settings": conn.execute("DELETE FROM settings").rowcount,
        }
        # Explanations go with their findings (ON DELETE CASCADE).
        conn.execute("DELETE FROM action_requests")
        conn.execute("DELETE FROM intel_cache")
        conn.execute("DELETE FROM suppressions")
        conn.execute("DELETE FROM alerts")
        audit.write(conn, audit.AuditEvent.ALL_DATA_DELETED, detail=dict(counts))
    db.checkpoint()
    return counts


def export_all(db: Database, now: datetime | None = None) -> dict[str, Any]:
    """Everything Friday has stored, as one JSON-ready document.

    Every row is validated on the way out, so a corrupt row stops the export with
    an error instead of producing a file that can't be imported later.
    """
    findings = [
        json.loads(parse_row(row).model_dump_json())
        for row in db.read("SELECT * FROM findings ORDER BY created_at, id")
    ]
    entries = AuditLog(db).entries(limit=1_000_000)
    return {
        "format": EXPORT_FORMAT,
        "version": EXPORT_VERSION,
        "schema_version": db.schema_version,
        "exported_at": (now or datetime.now(UTC)).isoformat(),
        "settings": json.loads(SettingsStore(db).load().model_dump_json()),
        "findings": findings,
        "explanations": [
            json.loads(e.model_dump_json()) for e in ExplanationStore(db).all_explanations()
        ],
        "sites_marked_fine": [s.host for s in SuppressionStore(db).entries()],
        "audit_log": [json.loads(e.model_dump_json()) for e in reversed(entries)],
    }
