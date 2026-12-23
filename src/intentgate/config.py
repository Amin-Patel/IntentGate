"""Configuration settings for IntentGate."""

from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    """Default runtime configuration values for IntentGate."""

    llm_endpoint: str = "http://localhost:11434"
    llm_model: str = "llama3.1:8b"
    max_repair_attempts: int = 3
    rollback_timeout_seconds: int = 60
    runtime_dir: Path = field(default_factory=lambda: Path("runtime"))
    audit_log_filename: str = "provenance.jsonl"
