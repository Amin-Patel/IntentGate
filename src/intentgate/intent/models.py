"""Pydantic models representing structured security intent."""

import ipaddress
from typing import Literal

from pydantic import BaseModel, Field, field_validator


class IntentClause(BaseModel):
    """A single structured network security requirement clause."""

    id: str
    action: Literal["allow", "deny"]
    source: str
    destination: str
    protocol: Literal["tcp", "udp", "icmp"]
    port: int | None = Field(default=None, ge=1, le=65535)
    description: str

    @field_validator("source", "destination")
    @classmethod
    def validate_ipv4_or_cidr(cls, value: str) -> str:
        """Validate that an address field is a valid IPv4 address or CIDR block."""
        try:
            ipaddress.IPv4Network(value, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid IPv4 address or CIDR: {value}") from exc
        return value
