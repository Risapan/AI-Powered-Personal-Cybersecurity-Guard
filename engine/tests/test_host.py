import io
import json
import os
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from friday_engine.host import EXTENSION_ID, install, serve, uninstall
from friday_engine.host.install import chrome_dir
from friday_engine.host.main import RATE_LIMIT, RATE_WINDOW_S, RateLimiter
from friday_engine.host.messages import MAX_MESSAGE
from friday_engine.pipeline import Checker
from friday_engine.storage import Database

ROOT = Path(__file__).resolve().parents[2]


def frame(message: object) -> bytes:
    body = message if isinstance(message, bytes) else json.dumps(message).encode()
    return struct.pack("=I", len(body)) + body


def ask(url: str, **extra: Any) -> dict[str, Any]:
    return {"type": "analyze_url", "url": url, "tab_id": 7, "ts": 1, **extra}


def replies(data: bytes) -> list[dict[str, Any]]:
    out = []
    while data:
        (size,) = struct.unpack("=I", data[:4])
        out.append(json.loads(data[4 : 4 + size]))
        data = data[4 + size :]
    return out


def talk(db: Database, *messages: object) -> list[dict[str, Any]]:
    out = io.BytesIO()
    serve(io.BytesIO(b"".join(frame(m) for m in messages)), out, Checker(db))
    return replies(out.getvalue())


def test_a_url_gets_a_result(db: Database) -> None:
    [reply] = talk(db, ask("https://paypal.com@evil.example/"))
    assert reply["type"] == "result"
    assert (reply["tab_id"], reply["verdict"], reply["alert"]) == (7, "suspicious", True)
    assert reply["reasons"]


def test_ping(db: Database) -> None:
    [reply] = talk(db, {"type": "ping"})
    assert reply["type"] == "pong"


@pytest.mark.parametrize(
    "message",
    [
        b"not json",
        b"[]",
        b"\xff\xfe",
        {"type": "run", "command": "ls"},
        ask("https://a.example/", page_text="hello"),  # T3: nothing extra is accepted
        ask("https://a.example/", cookies="x"),
        {"type": "analyze_url", "url": 5, "tab_id": 1, "ts": 1},
        {"type": "analyze_url", "url": "https://a.example/"},
    ],
)
def test_invalid_messages_are_refused_and_the_host_carries_on(
    db: Database, message: object
) -> None:
    first, second = talk(db, message, {"type": "ping"})
    assert first == {"type": "error", "code": "invalid", "tab_id": None}
    assert second["type"] == "pong"


def test_oversized_messages_are_skipped(db: Database) -> None:
    first, second = talk(db, b"x" * (MAX_MESSAGE + 1), {"type": "ping"})
    assert first["code"] == "too_large"
    assert second["type"] == "pong"


@pytest.mark.parametrize("data", [b"", b"\x01", struct.pack("=I", 50) + b"short", b"\xff" * 4])
def test_a_closed_or_broken_pipe_ends_quietly(db: Database, data: bytes) -> None:
    out = io.BytesIO()
    serve(io.BytesIO(data), out, Checker(db))
    assert out.getvalue() == b""


def test_floods_are_dropped(db: Database) -> None:
    got = talk(db, *[{"type": "ping"}] * (RATE_LIMIT + 5))
    assert sum(r["type"] == "pong" for r in got) == RATE_LIMIT
    assert got[-1]["code"] == "rate_limited"


def test_rate_limit_recovers() -> None:
    now = [0.0]
    limiter = RateLimiter(lambda: now[0])
    assert all(limiter.allow() for _ in range(RATE_LIMIT))
    assert not limiter.allow()
    now[0] = RATE_WINDOW_S
    assert limiter.allow()


def test_extension_id_matches_the_manifest_key() -> None:
    import base64
    import hashlib

    manifest = json.loads((ROOT / "extension/public/manifest.json").read_text())
    digest = hashlib.sha256(base64.b64decode(manifest["key"])).hexdigest()[:32]
    assert "".join(chr(ord("a") + int(c, 16)) for c in digest) == EXTENSION_ID


def test_install_allows_only_fridays_extension(tmp_path: Path) -> None:
    path = install(tmp_path, Path("/x/friday-host"))
    content = json.loads(path.read_text())
    assert content["allowed_origins"] == [f"chrome-extension://{EXTENSION_ID}/"]
    assert content["path"] == "/x/friday-host"
    assert uninstall(tmp_path)
    assert not uninstall(tmp_path)


def test_windows_is_refused_rather_than_guessed() -> None:
    with pytest.raises(NotImplementedError):
        chrome_dir("win32")


def test_the_real_program(tmp_path: Path) -> None:
    """Runs friday-host the way Chrome does, in its own process with its own database."""
    program = Path(sys.executable).parent / "friday-host"
    done = subprocess.run(  # noqa: S603
        [program, f"chrome-extension://{EXTENSION_ID}/"],
        input=frame(ask("http://192.0.2.1/")),
        capture_output=True,
        env={**os.environ, "FRIDAY_DATA_DIR": str(tmp_path)},
        timeout=20,
        check=True,
    )
    [reply] = replies(done.stdout)
    assert reply["verdict"] == "suspicious"
    assert (tmp_path / "friday.db").exists()
