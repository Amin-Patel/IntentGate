"""Stub bounded repair loop for counterexample-guided ruleset refinement."""

from intentgate.intent.models import IntentClause
from intentgate.rules.model import Ruleset

MAX_REPAIR_ATTEMPTS = 3


def repair_ruleset(
    intent: list[IntentClause],
    initial_ruleset: Ruleset,
    max_attempts: int = MAX_REPAIR_ATTEMPTS,
) -> Ruleset:
    """Iteratively repair a candidate ruleset using Z3 counterexamples."""
    raise NotImplementedError("Repair loop is not implemented yet.")
