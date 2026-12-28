# Friday: Local Storage

Everything Friday remembers lives in one SQLite file on your machine. The code is in [`engine/src/friday_engine/storage/`](../engine/src/friday_engine/storage/).

## What's stored

| Table | What's in it | Notes |
|---|---|---|
| `settings` | One row: your settings as JSON | With no row, the defaults apply |
| `findings` | Each finding as validated JSON, plus a few copied columns for filtering | URLs are already redacted before they get here (no fragment, no query values) |
| `explanations` | AI explanations | Deleted with their finding |
| `action_requests` | What you were asked to approve, and what you chose | Follows the retention setting |
| `intel_cache` | Reputation answers per domain | Expire after 5 minutes (failed), 6 hours (listed) or 24 hours (no record) |
| `suppressions` | Sites you marked as fine, and for which reasons | Kept until you remove them in Settings |
| `alerts` | Which site you were warned about and when | Kept for one day, to avoid repeats |
| `audit_log` | What changed and when: settings, feedback, deletions, purges, action approvals | Ids, names and counts only. Never URLs or evidence |

Passwords, cookies, session tokens, page text and browser data are never stored (FR-S4). The contracts reject unknown fields, so there's nowhere to put them.

## Settings and their defaults

| Setting | Default | Allowed |
|---|---|---|
| `ai_enabled` | `false` | Turn on once a local model is running |
| `llm_endpoint` | `http://127.0.0.1:11434` | `http` to `localhost` or a loopback address, with a port and nothing else |
| `llm_model` | `qwen3:8b` | The name of a model installed in Ollama |
| `intel_enabled` | `false` | Reputation lookups need explicit consent |
| `retention_days` | `30` | 1 to 365 |
| `notifications_enabled` | `true` | |

## How it's protected

- **File permissions.** The database is created `0600` inside a `0700` directory. A file that already exists with looser permissions is tightened when it's opened.
- **Validated both ways.** Rows are checked against the contracts when written and again when read. A row that was edited outside Friday or damaged on disk raises `CorruptRecordError` instead of being shown as if it were real. Corrupt settings are reported too, not quietly reset, so a setting you changed is never flipped back without you knowing.
- **STRICT tables.** SQLite itself refuses values of the wrong type.
- **Deletes are real.** `secure_delete` is on, so deleted rows are overwritten, and the WAL is checkpointed after deletes so removed data doesn't stay in the `-wal` file.
- **Audit entries are written in the same transaction** as the change they describe. Either both are saved or neither is.

## Migrations

The schema version is kept in SQLite's `user_version`. On open, any pending migrations run, each in its own transaction. A failed migration rolls back and leaves the database at the previous version.

Migrations are append-only. Once one has shipped it isn't edited; a new one is added. A database written by a newer Friday (a higher version than this code knows) is refused rather than guessed at.

## Retention, export and delete-all

- **Retention.** `purge_expired` deletes findings and audit entries older than `retention_days`. It runs at startup and once a day, and leaves one audit entry with the counts.
- **Export.** `export_all` returns everything as one JSON document: settings, findings, explanations, sites marked as fine and the audit log. Every row is validated on the way out, so a corrupt row stops the export rather than producing a file that can't be read back.
- **Delete all.** `delete_all` removes every row in every table and resets settings to the defaults. It leaves exactly one audit entry saying it happened and how much was removed.

## Errors

Callers never see a raw `sqlite3` exception. Everything comes out as a `StorageError` or one of its subclasses: `MigrationError`, `CorruptRecordError`, `NotFoundError`, `DuplicateError`. Invalid input (for example a bad settings update) raises Pydantic's `ValidationError`, and nothing is saved.
