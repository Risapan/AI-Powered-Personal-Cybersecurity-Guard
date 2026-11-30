import pytest
from pydantic import ValidationError

from friday_engine.contracts import Settings


def test_defaults_keep_everything_local_and_off() -> None:
    s = Settings()
    assert s.ai_enabled is False
    assert s.intel_enabled is False
    assert s.retention_days == 30
    assert s.llm_endpoint == "http://127.0.0.1:11434"


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://127.0.0.1:11434",
        "http://localhost:11434",
        "http://[::1]:11434",
        "http://127.0.0.2:8080/",
    ],
)
def test_loopback_endpoints_are_accepted(endpoint: str) -> None:
    assert Settings(llm_endpoint=endpoint).llm_endpoint == endpoint


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://192.168.1.20:11434",  # another machine on the LAN
        "http://ollama.example.com:11434",
        "https://127.0.0.1:11434",  # only plain http on loopback
        "http://user:pw@127.0.0.1:11434",
        "http://127.0.0.1",  # no port
        "http://127.0.0.1:11434/api/generate",
        "http://127.0.0.1:11434/?x=1",
        "http://127.0.0.1:99999",
        "http://localhost.evil.com:11434",
        "file:///etc/passwd",
        "not a url",
        "",
    ],
)
def test_non_local_or_odd_endpoints_are_rejected(endpoint: str) -> None:
    with pytest.raises(ValidationError):
        Settings(llm_endpoint=endpoint)


@pytest.mark.parametrize("days", [0, -1, 366])
def test_retention_is_bounded(days: int) -> None:
    with pytest.raises(ValidationError):
        Settings(retention_days=days)


def test_unknown_settings_and_coercion_are_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings.model_validate({"telemetry": True})
    with pytest.raises(ValidationError):
        Settings.model_validate({"retention_days": "30"})
