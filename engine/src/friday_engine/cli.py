"""The ``friday`` command."""

import argparse
import sys
from pathlib import Path

from . import __version__
from .contracts import Verdict
from .host.install import chrome_dir, host_program, install, uninstall
from .paths import database_path
from .pipeline import Checker
from .report import VERDICT_TEXT
from .storage import Database, StorageError


def _check(url: str) -> int:
    with Database.open(database_path()) as db:
        finding = Checker(db).check(url).finding
    print(f"{finding.subject.value_redacted}")
    print(f"  {VERDICT_TEXT[finding.verdict]}", end="")
    if finding.verdict is Verdict.SUSPICIOUS:
        print(f" (severity {finding.severity}, confidence {finding.confidence})", end="")
    print()
    for signal in finding.signals:
        print(f"  - {signal.title}")
    for limitation in finding.limitations:
        print(f"  note: {limitation}")
    return 1 if finding.verdict is Verdict.SUSPICIOUS else 0


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="friday", description="A local security assistant.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    ui = sub.add_parser("ui", help="open the dashboard")
    ui.add_argument("--port", type=int, default=None)
    ui.add_argument("--no-browser", action="store_true", help="don't open a browser window")

    check = sub.add_parser("check", help="check one address (exit code 1 if suspicious)")
    check.add_argument("url")

    for name, text in (
        ("install-host", "let the Chrome extension talk to Friday"),
        ("uninstall-host", "undo install-host"),
    ):
        host = sub.add_parser(name, help=text)
        host.add_argument("--browser-dir", type=Path, help="Chrome's data folder, if not default")

    args = parser.parse_args(argv)
    try:
        match args.command:
            case "check":
                sys.exit(_check(args.url))
            case "ui":
                from .api import DEFAULT_PORT, serve

                port = DEFAULT_PORT if args.port is None else args.port
                serve(port, open_browser=not args.no_browser)
            case "install-host":
                path = install(args.browser_dir or chrome_dir(), host_program())
                print(f"Installed {path}\nRestart Chrome if it's open.")
            case "uninstall-host":
                removed = uninstall(args.browser_dir or chrome_dir())
                print("Removed." if removed else "It wasn't installed.")
    except (StorageError, OSError, ValueError, NotImplementedError) as exc:
        print(f"friday: {exc}", file=sys.stderr)
        sys.exit(2)
