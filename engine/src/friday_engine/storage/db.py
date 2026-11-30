"""Opening the database file and running work in transactions."""

import os
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import TracebackType
from typing import Self

from .errors import StorageError
from .migrations import migrate

_BUSY_TIMEOUT_MS = 5000


def _secure_file(path: Path) -> None:
    """Create the directory and file readable by the current user only (TB6, AC2)."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    os.close(fd)
    # The file may already exist with looser permissions, so tighten it either way.
    if stat.S_IMODE(path.stat().st_mode) != 0o600:
        path.chmod(0o600)


class Database:
    """One SQLite connection with Friday's pragmas set and the schema up to date.

    Use :meth:`open` for a file on disk, or :meth:`in_memory` in tests.
    """

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    @classmethod
    def open(cls, path: Path, *, busy_timeout_ms: int = _BUSY_TIMEOUT_MS) -> Self:
        try:
            _secure_file(path)
        except OSError as exc:
            raise StorageError(f"can't create the database file: {exc}") from exc
        return cls._connect(str(path), wal=True, busy_timeout_ms=busy_timeout_ms)

    @classmethod
    def in_memory(cls) -> Self:
        return cls._connect(":memory:", wal=False, busy_timeout_ms=0)

    @classmethod
    def _connect(cls, target: str, *, wal: bool, busy_timeout_ms: int) -> Self:
        conn: sqlite3.Connection | None = None
        try:
            # isolation_level=None: no implicit transactions. Every write goes
            # through transaction() so it's clear where each one starts and ends.
            conn = sqlite3.connect(target, isolation_level=None, timeout=busy_timeout_ms / 1000)
            conn.execute("PRAGMA foreign_keys = ON")
            # Deleted rows are overwritten with zeros, so "delete" really removes
            # the URL from the file instead of leaving it in free pages (T22).
            conn.execute("PRAGMA secure_delete = ON")
            if wal:
                # WAL lets the local API read while the native host writes.
                mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]
                if mode != "wal":
                    raise StorageError(f"couldn't switch to WAL mode (got '{mode}')")
            migrate(conn)
        except sqlite3.Error as exc:
            # Covers things like "file is not a database".
            if conn is not None:
                conn.close()
            raise StorageError(f"can't open the database: {exc}") from exc
        except StorageError:
            if conn is not None:
                conn.close()
            raise
        return cls(conn)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Run a block of work atomically. Any exception rolls the whole block back."""
        try:
            self._conn.execute("BEGIN IMMEDIATE")
        except sqlite3.Error as exc:
            raise StorageError(f"can't start a transaction: {exc}") from exc
        try:
            yield self._conn
        except sqlite3.Error as exc:
            self._conn.execute("ROLLBACK")
            raise StorageError(str(exc)) from exc
        except BaseException:
            self._conn.execute("ROLLBACK")
            raise
        else:
            try:
                self._conn.execute("COMMIT")
            except sqlite3.Error as exc:
                self._conn.execute("ROLLBACK")
                raise StorageError(f"commit failed: {exc}") from exc

    def read(self, sql: str, params: tuple[object, ...] = ()) -> list[sqlite3.Row]:
        """Run a read-only query and return every row."""
        try:
            cur = self._conn.execute(sql, params)
            cur.row_factory = sqlite3.Row
            return cur.fetchall()
        except sqlite3.Error as exc:
            raise StorageError(str(exc)) from exc

    def checkpoint(self) -> None:
        """Fold the WAL back into the main file and truncate it.

        Called after deletes so removed data doesn't linger in the -wal file.
        """
        try:
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error as exc:
            raise StorageError(f"checkpoint failed: {exc}") from exc

    @property
    def schema_version(self) -> int:
        return int(self.read("PRAGMA user_version")[0][0])

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
