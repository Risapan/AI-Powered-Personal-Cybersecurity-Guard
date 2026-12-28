from pathlib import Path

import pytest

from friday_engine.cli import main


@pytest.fixture(autouse=True)
def _own_data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FRIDAY_DATA_DIR", str(tmp_path / "data"))


@pytest.mark.parametrize(
    ("url", "code", "text"),
    [
        ("https://example.com/", 0, "Nothing significant found"),
        ("http://192.0.2.1/", 1, "Suspicious (severity low, confidence low)"),
        ("nonsense", 0, "Unknown"),
    ],
)
def test_check(capsys: pytest.CaptureFixture[str], url: str, code: int, text: str) -> None:
    with pytest.raises(SystemExit) as stopped:
        main(["check", url])
    assert stopped.value.code == code
    assert text in capsys.readouterr().out


def test_install_and_uninstall(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    main(["install-host", "--browser-dir", str(tmp_path)])
    assert (tmp_path / "NativeMessagingHosts" / "com.friday.host.json").exists()
    main(["uninstall-host", "--browser-dir", str(tmp_path)])
    assert "Removed." in capsys.readouterr().out


def test_problems_are_reported_without_a_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "friday.db").write_bytes(b"broken" * 1000)
    with pytest.raises(SystemExit) as stopped:
        main(["check", "https://example.com/"])
    assert stopped.value.code == 2
    assert capsys.readouterr().err.startswith("friday: ")
