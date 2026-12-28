"""Registering the native messaging host with Chrome.

Chrome only starts a host that has a manifest in the user's own Chrome folder, and
only for the extension ids listed in it (T1). Only macOS and Linux keep that manifest
as a file. Windows uses the registry, which hasn't been built or tested.
"""

import json
import sys
from pathlib import Path

HOST_NAME = "com.friday.host"
# Fixed by the "key" in extension/public/manifest.json, so it's the same on every machine.
EXTENSION_ID = "imhefkadagmbppnkgongncjfeodpphop"


def chrome_dir(platform: str = sys.platform, home: Path | None = None) -> Path:
    home = home or Path.home()
    if platform == "darwin":
        return home / "Library" / "Application Support" / "Google" / "Chrome"
    if platform.startswith("linux"):
        return home / ".config" / "google-chrome"
    raise NotImplementedError("installing the host is only supported on macOS and Linux")


def host_program() -> Path:
    """The friday-host script installed next to the running Python."""
    path = Path(sys.executable).parent / "friday-host"
    if not path.is_file():
        raise FileNotFoundError(f"{path} is missing. Run 'uv sync' in the engine folder first")
    return path


def install(browser_dir: Path, program: Path) -> Path:
    manifest = browser_dir / "NativeMessagingHosts" / f"{HOST_NAME}.json"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    content = {
        "name": HOST_NAME,
        "description": "Friday: checks addresses on this computer",
        "path": str(program),
        "type": "stdio",
        "allowed_origins": [f"chrome-extension://{EXTENSION_ID}/"],
    }
    manifest.write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")
    return manifest


def uninstall(browser_dir: Path) -> bool:
    manifest = browser_dir / "NativeMessagingHosts" / f"{HOST_NAME}.json"
    if not manifest.exists():
        return False
    manifest.unlink()
    return True
