"""The host's main loop. Chrome starts it, talks over stdin/stdout, and stops it."""

import sys
import time
from collections import deque
from collections.abc import Callable
from typing import BinaryIO

from pydantic import ValidationError

from .. import __version__
from ..paths import database_path
from ..pipeline import Checker
from ..storage import Database, StorageError
from .messages import (
    AnalyzeUrl,
    ErrorReply,
    MessageTooLargeError,
    Ping,
    PongReply,
    Reply,
    Request,
    ResultReply,
    read_message,
    write_message,
)

RATE_LIMIT = 40
RATE_WINDOW_S = 10.0


class RateLimiter:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._times: deque[float] = deque()

    def allow(self) -> bool:
        now = self._clock()
        while self._times and now - self._times[0] >= RATE_WINDOW_S:
            self._times.popleft()
        if len(self._times) >= RATE_LIMIT:
            return False
        self._times.append(now)
        return True


def _handle(body: bytes, checker: Checker, limiter: RateLimiter) -> Reply:
    if not limiter.allow():
        return ErrorReply(code="rate_limited")
    try:
        request = Request.validate_json(body)
    except ValidationError:
        return ErrorReply(code="invalid")
    match request:
        case Ping():
            return PongReply(version=__version__)
        case AnalyzeUrl():
            try:
                result = checker.check(request.url)
            except StorageError:
                return ErrorReply(code="internal", tab_id=request.tab_id)
            finding = result.finding
            return ResultReply(
                tab_id=request.tab_id,
                verdict=finding.verdict,
                severity=finding.severity,
                confidence=finding.confidence,
                reasons=tuple(s.title for s in finding.signals),
                alert=result.alert,
            )


def serve(
    stdin: BinaryIO, stdout: BinaryIO, checker: Checker, limiter: RateLimiter | None = None
) -> None:
    limiter = limiter or RateLimiter()
    while True:
        try:
            reply = _handle(read_message(stdin), checker, limiter)
        except EOFError:
            return
        except MessageTooLargeError:
            reply = ErrorReply(code="too_large")
        write_message(stdout, reply)


def main() -> None:
    # stdout belongs to the protocol. Anything printed by accident goes to stderr instead.
    stdout, sys.stdout = sys.stdout.buffer, sys.stderr
    try:
        with Database.open(database_path()) as db:
            serve(sys.stdin.buffer, stdout, Checker(db))
    except BrokenPipeError:
        pass  # the browser closed while a reply was on its way
    except StorageError:
        print("friday-host: can't open the database", file=sys.stderr)
        sys.exit(1)
