"""Turning signals and lookup results into a verdict (FR-R1..R3)."""

from .engine import SUSPICIOUS_FROM, Assessment, assess, combined_score

__all__ = ["SUSPICIOUS_FROM", "Assessment", "assess", "combined_score"]
