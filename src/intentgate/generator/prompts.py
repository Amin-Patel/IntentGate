"""Prompt template constants for intent parsing, rule generation, and repair."""

INTENT_PARSE_PROMPT = (
    "You are a network security assistant. Extract structured IPv4 firewall "
    "intent clauses from the following requirement:\n\n{requirement_text}"
)

RULE_GENERATION_PROMPT = (
    "Generate a candidate nftables Ruleset matching these confirmed intent "
    "clauses within the supported scope:\n\n{intent_clauses}"
)

RULE_REPAIR_PROMPT = (
    "The candidate ruleset failed formal verification with the following "
    "counterexample:\n\n{counterexample}\n\n"
    "Revise the candidate ruleset to satisfy the confirmed intent:\n\n{intent_clauses}"
)
