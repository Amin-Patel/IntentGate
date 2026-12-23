"""Stub apply and automatic rollback controller."""

from intentgate.rules.model import Ruleset


def apply_with_rollback(
    ruleset: Ruleset,
    confirmed: bool,
    timeout_seconds: int = 60,
) -> None:
    """Apply a verified ruleset with user confirmation and automatic rollback."""
    raise NotImplementedError("Apply and rollback are not implemented yet.")
