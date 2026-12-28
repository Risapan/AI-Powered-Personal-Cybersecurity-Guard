"""Talking to Ollama over loopback HTTP."""

import http.client
import json
from enum import StrEnum
from typing import Any, Protocol
from urllib.parse import urlsplit

_MAX_REPLY = 256 * 1024
_STATUS_TIMEOUT_S = 1.0
_ANSWER_TIMEOUT_S = 90.0


class ModelStatus(StrEnum):
    READY = "ready"
    UNREACHABLE = "unreachable"  # Ollama isn't running
    MODEL_MISSING = "model_missing"  # it is, but this model isn't installed


class Model(Protocol):
    def status(self) -> ModelStatus: ...

    def answer(self, system: str, user: str, schema: dict[str, Any]) -> str:
        """The model's raw reply. Raises OSError or ValueError on any failure."""


class Ollama:
    """``endpoint`` comes from Settings, which only accepts loopback addresses.

    http.client is used on purpose: it ignores proxy settings and never follows
    redirects, so a request can't end up anywhere but the address it was given.
    """

    def __init__(self, endpoint: str, model: str) -> None:
        parts = urlsplit(endpoint)
        self._host = parts.hostname or "127.0.0.1"
        self._port = parts.port or 11434
        self._model = model

    def _request(self, method: str, path: str, body: object, timeout: float) -> Any:
        conn = http.client.HTTPConnection(self._host, self._port, timeout=timeout)
        try:
            payload = None if body is None else json.dumps(body)
            conn.request(method, path, payload, {"Content-Type": "application/json"})
            reply = conn.getresponse()
            data = reply.read(_MAX_REPLY + 1)
            if reply.status != 200:
                raise ValueError(f"Ollama answered with status {reply.status}")
            if len(data) > _MAX_REPLY:
                raise ValueError("Ollama's answer is too long")
            return json.loads(data)
        except http.client.HTTPException as exc:
            raise ValueError("Ollama sent an invalid HTTP response") from exc
        finally:
            conn.close()

    def status(self) -> ModelStatus:
        try:
            reply = self._request("GET", "/api/tags", None, _STATUS_TIMEOUT_S)
            names = {m["name"] for m in reply["models"]}
        except (OSError, ValueError, KeyError, TypeError):
            return ModelStatus.UNREACHABLE
        wanted = self._model if ":" in self._model else f"{self._model}:latest"
        return ModelStatus.READY if wanted in names else ModelStatus.MODEL_MISSING

    def answer(self, system: str, user: str, schema: dict[str, Any]) -> str:
        reply = self._request(
            "POST",
            "/api/chat",
            {
                "model": self._model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "format": schema,
                "stream": False,
                "think": False,
                "options": {"temperature": 0, "num_predict": 700},
            },
            _ANSWER_TIMEOUT_S,
        )
        try:
            content = reply["message"]["content"]
        except (KeyError, TypeError) as exc:
            raise ValueError("Ollama's answer has no message") from exc
        if not isinstance(content, str):
            raise ValueError("Ollama's answer isn't text")
        return content
