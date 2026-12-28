"""Starting the API."""

import errno
import socket
import webbrowser

import uvicorn

from ..paths import database_path, token_path
from .app import create_app
from .security import load_or_create_token

LOOPBACK = "127.0.0.1"
DEFAULT_PORT = 47615


def bind(host: str, port: int) -> socket.socket:
    if host != LOOPBACK:
        raise ValueError(f"Friday only listens on {LOOPBACK}")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((host, port))
    except OSError as exc:
        sock.close()
        if exc.errno == errno.EADDRINUSE:
            raise OSError(f"port {port} is in use. Is Friday already running?") from exc
        raise
    return sock


def serve(port: int = DEFAULT_PORT, *, open_browser: bool = True) -> None:
    token = load_or_create_token(token_path())
    sock = bind(LOOPBACK, port)
    port = sock.getsockname()[1]
    sock.listen()  # so the browser can connect while the app is still starting
    # The token goes in the fragment, which browsers never send to a server or log.
    url = f"http://{LOOPBACK}:{port}/#token={token}"
    print(f"Friday is running on http://{LOOPBACK}:{port}/ (press Ctrl+C to stop)")
    if open_browser:
        webbrowser.open(url)
    # Access logs are off because they would be a second copy of what the user looked at.
    config = uvicorn.Config(
        create_app(database_path(), token, port),
        access_log=False,
        log_level="warning",
        server_header=False,
    )
    uvicorn.Server(config).run(sockets=[sock])
