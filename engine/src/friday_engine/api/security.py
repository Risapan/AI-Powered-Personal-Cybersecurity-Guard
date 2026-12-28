"""Who may talk to the API. Everything here runs before any route does (T5..T9)."""

import hmac
import os
import re
import secrets
import stat
from pathlib import Path

from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

MAX_BODY = 64 * 1024
_WRITES = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_RESPONSE_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def load_or_create_token(path: Path) -> str:
    """32 random bytes in a file only the user can read, made on first run."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        if stat.S_IMODE(path.stat().st_mode) != 0o600:
            path.chmod(0o600)
        token = path.read_text(encoding="ascii").strip()
        if not re.fullmatch(r"[0-9a-f]{64}", token):
            raise ValueError(f"{path} is damaged. Delete it and start Friday again") from None
        return token
    token = secrets.token_hex(32)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(token)
    return token


class Guard:
    """Checks the Host header, origin, token, content type and size of every request."""

    def __init__(self, app: ASGIApp, *, token: str, port: int) -> None:
        self._app = app
        self._token = token.encode()
        self._hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        self._origins = {f"http://{h}" for h in self._hosts}

    def _refusal(self, scope: Scope) -> tuple[int, str] | None:
        headers = Headers(scope=scope)
        # A page using DNS rebinding reaches this port, but under its own host name (T7).
        if headers.get("host") not in self._hosts:
            return 400, "bad host"
        origin = headers.get("origin")
        if origin is not None and origin not in self._origins:
            return 403, "origin not allowed"
        if not scope["path"].startswith("/api/"):
            return None  # the page itself, which holds no data
        given = headers.get("authorization", "").encode("utf-8", "replace")
        if not hmac.compare_digest(given, b"Bearer " + self._token):
            return 401, "missing or wrong token"
        if scope["method"] in _WRITES:
            # Anything but JSON could be sent by a plain HTML form without a CORS preflight.
            if headers.get("content-type", "").partition(";")[0].strip() != "application/json":
                return 415, "send application/json"
            length = headers.get("content-length", "")
            if not length.isdigit():
                return 411, "a content length is required"
            if int(length) > MAX_BODY:
                return 413, "too large"
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self._app(scope, receive, send)
            return
        if scope["type"] != "http":
            return  # no websockets

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                extra = [(k.lower().encode(), v.encode()) for k, v in _RESPONSE_HEADERS.items()]
                message["headers"] = [*message.get("headers", []), *extra]
            await send(message)

        refused = self._refusal(scope)
        if refused is not None:
            status, reason = refused
            await JSONResponse({"error": reason}, status)(scope, receive, send_with_headers)
            return
        await self._app(scope, receive, send_with_headers)
