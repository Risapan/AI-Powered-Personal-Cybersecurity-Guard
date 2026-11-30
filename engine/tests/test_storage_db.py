import os
import sqlite3
import stat
from pathlib import Path

import pytest

from friday_engine.storage import LATEST_VERSION, Database, MigrationError, StorageError
from friday_engine.storage.migrations import migrate


def test_new_database_is_migrated_to_latest(tmp_path: Path) -> None:
    with Database.open(tmp_path / "friday.db") as db:
        assert db.schema_version == LATEST_VERSION
        tables = {r["name"] for r in db.read("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"settings", "findings", "audit_log"} <= tables


def test_reopening_doesnt_rerun_migrations(tmp_path: Path) -> None:
    path = tmp_path / "friday.db"
    Database.open(path).close()
    with Database.open(path) as db:
        assert db.schema_version == LATEST_VERSION


def test_migrate_is_idempotent() -> None:
    conn = sqlite3.connect(":memory:", isolation_level=None)
    assert migrate(conn) == LATEST_VERSION
    assert migrate(conn) == LATEST_VERSION


def test_file_and_directory_are_private(tmp_path: Path) -> None:
    path = tmp_path / "data" / "friday.db"
    Database.open(path).close()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_loose_permissions_on_existing_file_are_tightened(tmp_path: Path) -> None:
    path = tmp_path / "friday.db"
    path.touch()
    os.chmod(path, 0o644)
    Database.open(path).close()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_uses_wal_and_secure_delete(tmp_path: Path) -> None:
    with Database.open(tmp_path / "friday.db") as db:
        assert db.read("PRAGMA journal_mode")[0][0] == "wal"
        assert db.read("PRAGMA secure_delete")[0][0] == 1
        assert db.read("PRAGMA foreign_keys")[0][0] == 1


def test_database_from_newer_version_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "friday.db"
    conn = sqlite3.connect(path)
    conn.execute(f"PRAGMA user_version = {LATEST_VERSION + 1}")
    conn.close()
    with pytest.raises(MigrationError, match="newer version"):
        Database.open(path)


def test_file_that_isnt_a_database_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "friday.db"
    path.write_bytes(b"this is not sqlite" * 100)
    with pytest.raises(StorageError, match="can't open"):
        Database.open(path)


def test_unwritable_location_is_reported(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    with pytest.raises(StorageError, match="can't create"):
        Database.open(blocker / "friday.db")


def test_failed_migration_rolls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    import friday_engine.storage.migrations as m

    broken = (*m.MIGRATIONS, ("CREATE TABLE extra (x INTEGER) STRICT", "THIS IS NOT SQL"))
    monkeypatch.setattr(m, "MIGRATIONS", broken)
    monkeypatch.setattr(m, "LATEST_VERSION", len(broken))
    conn = sqlite3.connect(":memory:", isolation_level=None)
    with pytest.raises(MigrationError, match=f"migration {len(broken)} failed"):
        m.migrate(conn)
    # The earlier migrations stuck, the broken one left nothing behind.
    assert m.current_version(conn) == len(broken) - 1
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}
    assert "extra" not in names


def test_transaction_rolls_back_on_error(db: Database) -> None:
    with pytest.raises(RuntimeError), db.transaction() as conn:
        conn.execute("INSERT INTO settings (id, data) VALUES (1, '{}')")
        raise RuntimeError("boom")
    assert db.read("SELECT count(*) FROM settings")[0][0] == 0


def test_sqlite_errors_become_storage_errors(db: Database) -> None:
    with pytest.raises(StorageError), db.transaction() as conn:
        conn.execute("INSERT INTO settings (id, data) VALUES (2, '{}')")  # violates CHECK
    with pytest.raises(StorageError):
        db.read("SELECT * FROM no_such_table")


def test_strict_tables_reject_wrong_types(db: Database) -> None:
    with pytest.raises(StorageError), db.transaction() as conn:
        conn.execute("INSERT INTO settings (id, data) VALUES (1, x'00')")


def test_locked_database_gives_a_clean_error(tmp_path: Path) -> None:
    path = tmp_path / "friday.db"
    with Database.open(path) as writer, Database.open(path, busy_timeout_ms=50) as other:
        with (
            writer.transaction(),
            pytest.raises(StorageError, match="can't start a transaction"),
            other.transaction(),
        ):
            pass
        # Once the lock is released the second connection works normally.
        with other.transaction():
            pass
