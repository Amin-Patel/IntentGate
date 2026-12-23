"""Stub reader for Zeek conn.log records used in pre-apply traffic replay."""

from pathlib import Path


def read_zeek_conn_log(log_path: Path) -> list[dict[str, object]]:
    """Parse a Zeek conn.log file into structured connection records."""
    raise NotImplementedError("Zeek conn.log reader is not implemented yet.")
