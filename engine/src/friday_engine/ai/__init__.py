"""Optional explanations from a model running on this machine (FR-L1..L5)."""

from .explain import AiDisabledError, ExplanationError, explain
from .ollama import Model, ModelStatus, Ollama

__all__ = [
    "AiDisabledError",
    "ExplanationError",
    "Model",
    "ModelStatus",
    "Ollama",
    "explain",
]
