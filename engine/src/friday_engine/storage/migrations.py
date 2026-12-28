"""Versioned schema migrations (FR-S1).

The schema version lives in SQLite's ``user_version``. Migration N takes the
database from version N-1 to N. Migrations are append-only: once one has shipped
it is never edited, a new one is added instead.
"""

import sqlite3

from .errors import MigrationError

# Each migration is a tuple of single statements so they can run inside one
# transaction. executescript() would commit part-way through.
MIGRATIONS: tuple[tuple[str, ...], ...] = (
    # 1: settings, findings, audit log
    (
        """
        CREATE TABLE settings (
            id   INTEGER PRIMARY KEY CHECK (id = 1),
            data TEXT NOT NULL
        ) STRICT
        """,
        # The full finding is kept as validated JSON in `data`. The other columns are
        # copies used for filtering and retention, so they never disagree with it.
        """
        CREATE TABLE findings (
            id            TEXT PRIMARY KEY,
            created_at    TEXT NOT NULL,
            verdict       TEXT NOT NULL,
            severity      TEXT NOT NULL,
            user_feedback TEXT NOT NULL,
            data          TEXT NOT NULL
        ) STRICT
        """,
        "CREATE INDEX findings_created_at ON findings (created_at)",
        # Audit entries have no foreign key to findings: deleting a finding must not
        # erase the record that it was deleted (T19).
        """
        CREATE TABLE audit_log (
            seq        INTEGER PRIMARY KEY AUTOINCREMENT,
            at         TEXT NOT NULL,
            event      TEXT NOT NULL,
            finding_id TEXT,
            action_id  TEXT,
            detail     TEXT NOT NULL
        ) STRICT
        """,
        "CREATE INDEX audit_log_at ON audit_log (at)",
    ),
    # 2: explanations, approvals, lookup cache, and what's needed to avoid repeat alerts
    (
        """
        CREATE TABLE explanations (
            finding_id TEXT PRIMARY KEY REFERENCES findings (id) ON DELETE CASCADE,
            data       TEXT NOT NULL
        ) STRICT
        """,
        """
        CREATE TABLE action_requests (
            id         TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            data       TEXT NOT NULL
        ) STRICT
        """,
        """
        CREATE TABLE intel_cache (
            provider   TEXT NOT NULL,
            indicator  TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            data       TEXT NOT NULL,
            PRIMARY KEY (provider, indicator)
        ) STRICT
        """,
        """
        CREATE TABLE suppressions (
            host       TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            reasons    TEXT NOT NULL
        ) STRICT
        """,
        """
        CREATE TABLE alerts (
            seq  INTEGER PRIMARY KEY AUTOINCREMENT,
            at   TEXT NOT NULL,
            host TEXT NOT NULL
        ) STRICT
        """,
    ),
)

LATEST_VERSION = len(MIGRATIONS)


def current_version(conn: sqlite3.Connection) -> int:
    row = conn.execute("PRAGMA user_version").fetchone()
    return int(row[0])


def migrate(conn: sqlite3.Connection) -> int:
    """Apply any pending migrations and return the resulting version.

    The connection must be in autocommit mode (``isolation_level=None``).
    """
    version = current_version(conn)
    if version > LATEST_VERSION:
        raise MigrationError(
            f"database schema is version {version}, but this Friday only knows up to "
            f"{LATEST_VERSION}. It was probably written by a newer version"
        )
    for target in range(version + 1, LATEST_VERSION + 1):
        try:
            conn.execute("BEGIN IMMEDIATE")
            # Re-check inside the lock in case another process migrated meanwhile.
            if current_version(conn) >= target:
                conn.execute("ROLLBACK")
                continue
            for statement in MIGRATIONS[target - 1]:
                conn.execute(statement)
            conn.execute(f"PRAGMA user_version = {target:d}")
            conn.execute("COMMIT")
        except sqlite3.Error as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise MigrationError(f"migration {target} failed: {exc}") from exc
    return current_version(conn)
