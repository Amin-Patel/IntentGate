"""Pydantic models for firewall rules and ordered rulesets."""

from typing import Literal

from pydantic import BaseModel, Field


class Rule(BaseModel):
    """A single firewall rule in the modeled nftables subset."""

    id: str
    chain: Literal["input", "forward"]
    action: Literal["allow", "deny"]
    source: str
    destination: str
    protocol: Literal["tcp", "udp", "icmp"]
    port: int | None = Field(default=None, ge=1, le=65535)
    conn_states: list[Literal["established", "related"]] = Field(default_factory=list)
    description: str = ""


class Ruleset(BaseModel):
    """An ordered list of firewall rules.

    Rule ordering matters: rules are evaluated top-to-bottom and the first match wins.
    """

    name: str
    rules: list[Rule] = Field(default_factory=list)
    default_input_policy: Literal["allow", "deny"] = "deny"
    default_forward_policy: Literal["allow", "deny"] = "deny"
