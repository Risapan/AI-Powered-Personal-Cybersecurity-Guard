from datetime import UTC, datetime


def to_db(at: datetime) -> str:
    """Store every timestamp as UTC in one fixed format, so text order is time order."""
    if at.tzinfo is None or at.utcoffset() is None:
        raise ValueError("timestamps must include a timezone")
    return at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def from_db(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
