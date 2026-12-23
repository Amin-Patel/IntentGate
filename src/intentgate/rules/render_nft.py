"""Stub renderer for converting a Ruleset into nftables configuration text."""

from intentgate.rules.model import Ruleset


def render_ruleset(ruleset: Ruleset) -> str:
    """Render a `Ruleset` model into `nftables` configuration text."""
    raise NotImplementedError("nftables rendering is not implemented yet.")
