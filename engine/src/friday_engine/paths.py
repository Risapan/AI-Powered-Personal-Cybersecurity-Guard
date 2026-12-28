"""Where Friday keeps its files."""

import os
import sys
from pathlib import Path


def data_dir() -> Path:
    override = os.environ.get("FRIDAY_DATA_DIR")
    if override:
        return Path(override)
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Friday Security"
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Friday Security"
    base = os.environ.get("XDG_DATA_HOME")
    return (Path(base) if base else Path.home() / ".local" / "share") / "friday-security"


def database_path() -> Path:
    return data_dir() / "friday.db"


def token_path() -> Path:
    return data_dir() / "api-token"
