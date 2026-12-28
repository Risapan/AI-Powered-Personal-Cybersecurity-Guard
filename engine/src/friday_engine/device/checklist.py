"""Security checklist and listening programs.

Every command here is a fixed argument list with an absolute path. Nothing from
outside goes into one, there's no shell, none of them need admin rights, and none
of them change anything. If a command fails or says something unexpected, the
answer is "unknown". Results are shown and then forgotten: they are never stored.
"""

import subprocess
import sys
from collections.abc import Callable, Sequence
from enum import StrEnum

from ..contracts.base import Contract

Run = Callable[[Sequence[str]], str | None]


class CheckStatus(StrEnum):
    ON = "on"
    OFF = "off"
    UNKNOWN = "unknown"


class DeviceCheck(Contract):
    id: str
    title: str
    status: CheckStatus
    why: str
    where: str


class Listener(Contract):
    program: str
    port: int
    reachable_from_network: bool


def _run(argv: Sequence[str]) -> str | None:
    try:
        done = subprocess.run(  # noqa: S603  (fixed argument lists only, see above)
            argv, capture_output=True, text=True, timeout=5, check=False, stdin=subprocess.DEVNULL
        )
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None
    return done.stdout


# id, title, command, text meaning on, text meaning off, why, where
_CHECKS = (
    (
        "filevault",
        "Disk encryption (FileVault)",
        ("/usr/bin/fdesetup", "status"),
        "FileVault is On",
        "FileVault is Off",
        "Without it, anyone holding the computer can read the files on its disk.",
        "System Settings > Privacy & Security > FileVault",
    ),
    (
        "firewall",
        "Firewall",
        ("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"),
        "Firewall is enabled",
        "Firewall is disabled",
        "It blocks unexpected connections from other devices on the same network.",
        "System Settings > Network > Firewall",
    ),
    (
        "gatekeeper",
        "App checks (Gatekeeper)",
        ("/usr/sbin/spctl", "--status"),
        "assessments enabled",
        "assessments disabled",
        "It checks that apps come from a known developer before they first run.",
        "System Settings > Privacy & Security > Security",
    ),
    (
        "sip",
        "System Integrity Protection",
        ("/usr/bin/csrutil", "status"),
        "status: enabled.",
        "status: disabled.",
        "It stops software from changing protected parts of macOS.",
        "Turned on from macOS Recovery with: csrutil enable",
    ),
    (
        "security_updates",
        "Automatic security updates",
        (
            "/usr/bin/defaults",
            "read",
            "/Library/Preferences/com.apple.SoftwareUpdate",
            "CriticalUpdateInstall",
        ),
        "1",
        "0",
        "Known holes are closed soon after a fix is out.",
        "System Settings > General > Software Update > Automatic Updates",
    ),
)


def checklist(run: Run = _run, platform: str = sys.platform) -> tuple[DeviceCheck, ...]:
    """Empty on platforms that haven't been tested (NFR-8)."""
    if platform != "darwin":
        return ()
    out = []
    for check_id, title, argv, on, off, why, where in _CHECKS:
        text = (run(argv) or "").strip()
        exact = len(on) == 1  # "1" and "0" have to be the whole answer
        if text == on or (not exact and on in text):
            status = CheckStatus.ON
        elif text == off or (not exact and off in text):
            status = CheckStatus.OFF
        else:
            status = CheckStatus.UNKNOWN
        out.append(DeviceCheck(id=check_id, title=title, status=status, why=why, where=where))
    return tuple(out)


_LSOF = ("/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fcn")


def listeners(run: Run = _run, platform: str = sys.platform) -> tuple[Listener, ...] | None:
    """Programs of the current user that accept network connections. None if unknown."""
    if platform != "darwin":
        return None
    text = run(_LSOF)
    if text is None:
        return None
    found: dict[tuple[str, int], bool] = {}
    program = "unknown"
    for line in text.splitlines():
        if line.startswith("c"):
            program = line[1:100]
        elif line.startswith("n"):
            address, _, port = line[1:].rpartition(":")
            if not port.isdigit():
                continue
            local = address in ("[::1]", "localhost") or address.startswith("127.")
            key = (program, int(port))
            found[key] = found.get(key, False) or not local
    return tuple(
        Listener(program=name, port=port, reachable_from_network=open_)
        for (name, port), open_ in sorted(found.items())
    )
