"""Unit tests for IntentClause validation."""

import pytest
from pydantic import ValidationError

from intentgate.intent.models import IntentClause


def test_valid_intent_clause_accepted() -> None:
    """A valid TCP clause with IPv4/CIDR addresses and port 443 is accepted."""
    clause = IntentClause(
        id="allow-https",
        action="allow",
        source="0.0.0.0/0",
        destination="10.0.0.3",
        protocol="tcp",
        port=443,
        description="Allow HTTPS from anywhere to 10.0.0.3",
    )
    assert clause.port == 443
    assert clause.destination == "10.0.0.3"


@pytest.mark.parametrize("bad_port", [0, 70000])
def test_invalid_port_rejected(bad_port: int) -> None:
    """Ports outside 1..65535 are rejected."""
    with pytest.raises(ValidationError):
        IntentClause(
            id="bad-port",
            action="allow",
            source="0.0.0.0/0",
            destination="10.0.0.3",
            protocol="tcp",
            port=bad_port,
            description="Invalid port test",
        )


@pytest.mark.parametrize("bad_ip", ["999.999.999.999", "not-an-ip", "::1"])
def test_invalid_ipv4_rejected(bad_ip: str) -> None:
    """Invalid IPv4 addresses or non-IPv4 addresses are rejected."""
    with pytest.raises(ValidationError):
        IntentClause(
            id="bad-ip",
            action="deny",
            source=bad_ip,
            destination="10.0.0.3",
            protocol="tcp",
            port=443,
            description="Invalid IP test",
        )
