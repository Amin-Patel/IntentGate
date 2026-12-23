"""Stub hash-chain audit log writer and verifier."""

from pathlib import Path


def append_record(log_path: Path, payload: dict[str, object]) -> str:
    """Append a hash-chained provenance record and return its entry digest."""
    raise NotImplementedError("Provenance hashchain is not implemented yet.")
