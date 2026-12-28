"""Chrome's message format, and the only two messages the extension may send."""

import json
import struct
from typing import Annotated, BinaryIO, Literal

from pydantic import Field, TypeAdapter

from ..contracts import Confidence, Severity, Verdict
from ..contracts.base import Contract

# Room for the longest URL the engine accepts (8,192 characters) plus the wrapper.
MAX_MESSAGE = 16 * 1024
# Chrome never sends more than this. Past it, the length itself is nonsense.
_MAX_SKIP = 64 * 1024 * 1024


class AnalyzeUrl(Contract):
    type: Literal["analyze_url"]
    url: str
    tab_id: int
    ts: int = Field(ge=0)


class Ping(Contract):
    type: Literal["ping"]


Request = TypeAdapter[AnalyzeUrl | Ping](Annotated[AnalyzeUrl | Ping, Field(discriminator="type")])


class ResultReply(Contract):
    type: Literal["result"] = "result"
    tab_id: int
    verdict: Verdict
    severity: Severity
    confidence: Confidence
    reasons: tuple[str, ...]
    alert: bool


class PongReply(Contract):
    type: Literal["pong"] = "pong"
    version: str


class ErrorReply(Contract):
    type: Literal["error"] = "error"
    code: Literal["too_large", "invalid", "rate_limited", "internal"]
    tab_id: int | None = None


Reply = ResultReply | PongReply | ErrorReply


class MessageTooLargeError(ValueError):
    pass


def _read(stream: BinaryIO, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = stream.read(size - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


def read_message(stream: BinaryIO) -> bytes:
    """The next message body. Raises EOFError when Chrome has closed the pipe."""
    (size,) = struct.unpack("=I", _read(stream, 4))
    if size > _MAX_SKIP:
        raise EOFError
    if size > MAX_MESSAGE:
        left = size
        while left:  # skip it without keeping it, so the next message still lines up
            left -= len(_read(stream, min(left, 65536)))
        raise MessageTooLargeError
    return _read(stream, size)


def write_message(stream: BinaryIO, reply: Reply) -> None:
    body = json.dumps(reply.model_dump(mode="json")).encode()
    stream.write(struct.pack("=I", len(body)) + body)
    stream.flush()
