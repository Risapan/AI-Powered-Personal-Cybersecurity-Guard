"""User settings (FR-U4). The defaults are the privacy-preserving choice for each one."""

from ipaddress import ip_address
from typing import Self
from urllib.parse import urlsplit

from pydantic import Field, model_validator

from .base import Contract

_LOOPBACK_NAMES = frozenset({"localhost"})

DEFAULT_RETENTION_DAYS = 30
MAX_RETENTION_DAYS = 365


def _is_loopback(host: str) -> bool:
    if host in _LOOPBACK_NAMES:
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


class Settings(Contract):
    # The AI explanation is optional. Friday works without it, so it starts off and
    # the user turns it on once a local model is running.
    ai_enabled: bool = False
    llm_endpoint: str = Field(default="http://127.0.0.1:11434", max_length=100)
    llm_model: str = Field(
        default="qwen3:8b", max_length=100, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$"
    )
    # Reputation lookups send data off the machine, so they need explicit consent (FR-T1).
    intel_enabled: bool = False
    retention_days: int = Field(default=DEFAULT_RETENTION_DAYS, ge=1, le=MAX_RETENTION_DAYS)
    notifications_enabled: bool = True

    @model_validator(mode="after")
    def _endpoint_is_local(self) -> Self:
        # The model only ever runs on this machine. Pointing the endpoint somewhere else
        # would send finding details off the machine, so it's refused here (T14).
        try:
            parts = urlsplit(self.llm_endpoint)
            port = parts.port
        except ValueError as exc:
            raise ValueError("llm_endpoint is not a valid URL") from exc
        if parts.scheme != "http":
            raise ValueError("llm_endpoint must use http on the loopback interface")
        if parts.username is not None or parts.password is not None:
            raise ValueError("llm_endpoint must not contain credentials")
        if parts.hostname is None or not _is_loopback(parts.hostname):
            raise ValueError("llm_endpoint must point to localhost or a loopback address")
        if port is None:
            raise ValueError("llm_endpoint must include a port")
        if parts.path not in ("", "/") or parts.query or parts.fragment:
            raise ValueError("llm_endpoint must be just scheme, host and port")
        return self
