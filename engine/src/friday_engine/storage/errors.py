"""Storage errors. Callers never see a raw sqlite3 exception."""


class StorageError(Exception):
    """Something went wrong reading or writing the database."""


class MigrationError(StorageError):
    """The schema couldn't be brought up to date, or the file is from a newer Friday."""


class CorruptRecordError(StorageError):
    """A stored row no longer passes validation. It is reported, never returned half-checked."""


class NotFoundError(StorageError):
    pass


class DuplicateError(StorageError):
    pass
