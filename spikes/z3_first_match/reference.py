"""Plain-Python first-match reference evaluator for the Z3 feasibility spike."""

from dataclasses import dataclass, field
import ipaddress
from typing import Literal

Chain = Literal["input", "forward"]
Action = Literal["accept", "drop"]
Proto = Literal["tcp", "udp", "icmp"]

VALID_CHAINS = ("input", "forward")
VALID_ACTIONS = ("accept", "drop")
VALID_PROTOS = ("tcp", "udp", "icmp")
VALID_CONN_STATES = frozenset({"established", "related"})


def parse_ipv4_cidr(cidr: str) -> tuple[int, int]:
    """Parse an IPv4 address or CIDR string into `(network_int, netmask_int)`."""
    if not isinstance(cidr, str):
        raise ValueError(f"CIDR must be a string, got {type(cidr).__name__}")
    net = ipaddress.IPv4Network(cidr, strict=False)
    return int(net.network_address), int(net.netmask)


@dataclass(frozen=True)
class Packet:
    """Concrete IPv4 packet in the modeled subset."""

    src_ip: int
    dst_ip: int
    dst_port: int
    proto: Proto
    ct_established: bool
    ct_related: bool

    def __post_init__(self) -> None:
        if self.proto not in VALID_PROTOS:
            raise ValueError(f"Invalid proto: {self.proto}")
        if not (0 <= self.src_ip <= 0xFFFFFFFF):
            raise ValueError(f"Invalid src_ip: {self.src_ip}")
        if not (0 <= self.dst_ip <= 0xFFFFFFFF):
            raise ValueError(f"Invalid dst_ip: {self.dst_ip}")
        if not (0 <= self.dst_port <= 0xFFFF):
            raise ValueError(f"Invalid dst_port: {self.dst_port}")


@dataclass(frozen=True)
class Rule:
    """Validated firewall rule in the modeled nftables subset."""

    chain: Chain
    action: Action
    src: str | None = None
    dst: str | None = None
    proto: Proto | None = None
    dst_port: int | None = None
    conn_states: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if self.chain not in VALID_CHAINS:
            raise ValueError(f"Invalid chain: {self.chain}")
        if self.action not in VALID_ACTIONS:
            raise ValueError(f"Invalid action: {self.action}")
        if self.proto is not None and self.proto not in VALID_PROTOS:
            raise ValueError(f"Invalid proto: {self.proto}")
        if self.dst_port is not None:
            if self.proto in ("icmp", None):
                raise ValueError("dst_port must be None when proto is 'icmp' or None")
            if isinstance(self.dst_port, bool) or not (1 <= self.dst_port <= 65535):
                raise ValueError(f"dst_port must be 1..65535, got {self.dst_port}")
        if self.src is not None:
            parse_ipv4_cidr(self.src)
        if self.dst is not None:
            parse_ipv4_cidr(self.dst)
        states = frozenset(self.conn_states)
        if not states.issubset(VALID_CONN_STATES):
            raise ValueError(f"Invalid conn_states: {self.conn_states}")
        object.__setattr__(self, "conn_states", states)


def rule_matches(rule: Rule, packet: Packet) -> bool:
    """Return True if `packet` matches all fields specified on `rule`."""
    if rule.src is not None:
        net, mask = parse_ipv4_cidr(rule.src)
        if (packet.src_ip & mask) != net:
            return False
    if rule.dst is not None:
        net, mask = parse_ipv4_cidr(rule.dst)
        if (packet.dst_ip & mask) != net:
            return False
    if rule.proto is not None and packet.proto != rule.proto:
        return False
    if rule.dst_port is not None:
        if packet.proto not in ("tcp", "udp") or packet.dst_port != rule.dst_port:
            return False
    if rule.conn_states:
        matched_state = any(
            (s == "established" and packet.ct_established)
            or (s == "related" and packet.ct_related)
            for s in rule.conn_states
        )
        if not matched_state:
            return False
    return True


def evaluate_ruleset(
    rules: list[Rule],
    chain: Chain,
    packet: Packet,
    default_policy: Action = "accept",
) -> Action:
    """Evaluate `rules` for `chain` in first-match order, falling back to `default_policy`."""
    for rule in rules:
        if rule.chain == chain and rule_matches(rule, packet):
            return rule.action
    return default_policy
