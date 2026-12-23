"""Z3 first-match encoder and verifier interface for the feasibility spike."""

from dataclasses import dataclass, field
from enum import Enum

import z3

from reference import Action, Chain, Packet, Proto, Rule, parse_ipv4_cidr

PROTO_TO_CODE: dict[Proto, int] = {"tcp": 0, "udp": 1, "icmp": 2}
CODE_TO_PROTO: dict[int, Proto] = {0: "tcp", 1: "udp", 2: "icmp"}


class Status(str, Enum):
    """Verification outcome status."""

    PASS = "PASS"
    COUNTEREXAMPLE = "COUNTEREXAMPLE"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class SymbolicPacket:
    """Symbolic Z3 variables representing a single IPv4 packet."""

    src_ip: z3.BitVecRef
    dst_ip: z3.BitVecRef
    dst_port: z3.BitVecRef
    proto: z3.BitVecRef
    ct_established: z3.BoolRef
    ct_related: z3.BoolRef

    @classmethod
    def create(cls, prefix: str = "") -> "SymbolicPacket":
        """Create fresh Z3 symbolic packet variables."""
        return cls(
            src_ip=z3.BitVec(f"{prefix}src_ip", 32),
            dst_ip=z3.BitVec(f"{prefix}dst_ip", 32),
            dst_port=z3.BitVec(f"{prefix}dst_port", 16),
            proto=z3.BitVec(f"{prefix}proto", 2),
            ct_established=z3.Bool(f"{prefix}ct_established"),
            ct_related=z3.Bool(f"{prefix}ct_related"),
        )


@dataclass(frozen=True)
class IntentClause:
    """An intent specification clause with match conditions and expected decision."""

    id: str
    chain: Chain
    expected: Action
    src: str | None = None
    dst: str | None = None
    proto: Proto | None = None
    dst_port: int | None = None
    conn_states: frozenset[str] = field(default_factory=frozenset)
    ct_established: bool | None = None
    ct_related: bool | None = None
    exclude_matches: tuple["IntentClause", ...] = ()


@dataclass(frozen=True)
class Counterexample:
    """Concrete counterexample packet violating an IntentClause."""

    clause_id: str
    packet: Packet
    actual_decision: Action
    expected_decision: Action


@dataclass(frozen=True)
class VerificationResult:
    """Result returned by `verify_ruleset`."""

    status: Status
    counterexample: Counterexample | None = None
    reason: str = ""

    @property
    def passed(self) -> bool:
        """Return True only when status is PASS (never for UNKNOWN or COUNTEREXAMPLE)."""
        return self.status == Status.PASS


def _encode_cidr(addr_var: z3.BitVecRef, cidr: str | None) -> z3.BoolRef:
    if cidr is None:
        return z3.BoolVal(True)
    net, mask = parse_ipv4_cidr(cidr)
    return (addr_var & z3.BitVecVal(mask, 32)) == z3.BitVecVal(net, 32)


def _encode_proto(proto_var: z3.BitVecRef, proto: Proto | None) -> z3.BoolRef:
    if proto is None:
        return z3.BoolVal(True)
    return proto_var == z3.BitVecVal(PROTO_TO_CODE[proto], 2)


def _encode_port(
    proto_var: z3.BitVecRef,
    port_var: z3.BitVecRef,
    dst_port: int | None,
) -> z3.BoolRef:
    if dst_port is None:
        return z3.BoolVal(True)
    is_tcp_or_udp = z3.Or(
        proto_var == z3.BitVecVal(0, 2),
        proto_var == z3.BitVecVal(1, 2),
    )
    return z3.And(is_tcp_or_udp, port_var == z3.BitVecVal(dst_port, 16))


def _encode_conn_states(
    pkt: SymbolicPacket,
    conn_states: frozenset[str],
) -> z3.BoolRef:
    if not conn_states:
        return z3.BoolVal(True)
    parts = []
    if "established" in conn_states:
        parts.append(pkt.ct_established)
    if "related" in conn_states:
        parts.append(pkt.ct_related)
    return z3.Or(*parts)


def encode_rule_match(rule: Rule, pkt: SymbolicPacket) -> z3.BoolRef:
    """Encode a `Rule` match predicate over `pkt`."""
    return z3.And(
        _encode_cidr(pkt.src_ip, rule.src),
        _encode_cidr(pkt.dst_ip, rule.dst),
        _encode_proto(pkt.proto, rule.proto),
        _encode_port(pkt.proto, pkt.dst_port, rule.dst_port),
        _encode_conn_states(pkt, rule.conn_states),
    )


def encode_clause_match(clause: IntentClause, pkt: SymbolicPacket) -> z3.BoolRef:
    """Encode an `IntentClause` match predicate over `pkt`."""
    clauses = [
        _encode_cidr(pkt.src_ip, clause.src),
        _encode_cidr(pkt.dst_ip, clause.dst),
        _encode_proto(pkt.proto, clause.proto),
        _encode_port(pkt.proto, pkt.dst_port, clause.dst_port),
        _encode_conn_states(pkt, clause.conn_states),
    ]
    if clause.ct_established is not None:
        clauses.append(pkt.ct_established == z3.BoolVal(clause.ct_established))
    if clause.ct_related is not None:
        clauses.append(pkt.ct_related == z3.BoolVal(clause.ct_related))
    for excluded in clause.exclude_matches:
        clauses.append(z3.Not(encode_clause_match(excluded, pkt)))
    return z3.And(*clauses)


def encode_chain_decision(
    rules: list[Rule],
    chain: Chain,
    default_policy: Action,
    pkt: SymbolicPacket,
) -> z3.BoolRef:
    """Encode first-match decision for `chain` (`True` = accept, `False` = drop)."""
    expr: z3.BoolRef = z3.BoolVal(default_policy == "accept")
    chain_rules = [r for r in rules if r.chain == chain]
    for rule in reversed(chain_rules):
        expr = z3.If(
            encode_rule_match(rule, pkt),
            z3.BoolVal(rule.action == "accept"),
            expr,
        )
    return expr


def evaluate_encoded_packet(
    expr: z3.BoolRef,
    pkt: SymbolicPacket,
    packet: Packet,
) -> Action:
    """Evaluate a Z3 decision expression on a concrete `Packet` via `z3.substitute`."""
    substituted = z3.substitute(
        expr,
        (pkt.src_ip, z3.BitVecVal(packet.src_ip, 32)),
        (pkt.dst_ip, z3.BitVecVal(packet.dst_ip, 32)),
        (pkt.dst_port, z3.BitVecVal(packet.dst_port, 16)),
        (pkt.proto, z3.BitVecVal(PROTO_TO_CODE[packet.proto], 2)),
        (pkt.ct_established, z3.BoolVal(packet.ct_established)),
        (pkt.ct_related, z3.BoolVal(packet.ct_related)),
    )
    simplified = z3.simplify(substituted)
    if z3.is_true(simplified):
        return "accept"
    if z3.is_false(simplified):
        return "drop"
    raise RuntimeError(f"Expected boolean constant after substitution, got {simplified}")


def _extract_packet(model: z3.ModelRef, pkt: SymbolicPacket) -> Packet:
    proto_code = model.eval(pkt.proto, model_completion=True).as_long()
    return Packet(
        src_ip=model.eval(pkt.src_ip, model_completion=True).as_long(),
        dst_ip=model.eval(pkt.dst_ip, model_completion=True).as_long(),
        dst_port=model.eval(pkt.dst_port, model_completion=True).as_long(),
        proto=CODE_TO_PROTO[proto_code],
        ct_established=z3.is_true(model.eval(pkt.ct_established, model_completion=True)),
        ct_related=z3.is_true(model.eval(pkt.ct_related, model_completion=True)),
    )


def verify_ruleset(
    rules: list[Rule],
    clauses: list[IntentClause],
    timeout_ms: int = 5000,
    default_policy: Action = "accept",
) -> VerificationResult:
    """Verify `rules` against `clauses` using Z3.

    Returns PASS if every clause holds for all valid packets, COUNTEREXAMPLE if a
    valid packet violates a clause, or UNKNOWN on timeout/unknown solver result.
    """
    pkt = SymbolicPacket.create()
    domain_constraint = pkt.proto != z3.BitVecVal(3, 2)
    chain_exprs: dict[Chain, z3.BoolRef] = {}

    for clause in clauses:
        if clause.chain not in chain_exprs:
            chain_exprs[clause.chain] = encode_chain_decision(
                rules, clause.chain, default_policy, pkt
            )
        decision_expr = chain_exprs[clause.chain]

        solver = z3.Solver()
        solver.set("timeout", timeout_ms)
        solver.add(domain_constraint)
        solver.add(encode_clause_match(clause, pkt))
        solver.add(decision_expr != z3.BoolVal(clause.expected == "accept"))

        result = solver.check()
        if result == z3.unknown:
            return VerificationResult(
                status=Status.UNKNOWN,
                reason=solver.reason_unknown(),
            )
        if result == z3.sat:
            model = solver.model()
            concrete_pkt = _extract_packet(model, pkt)
            actual_bool = z3.is_true(model.eval(decision_expr, model_completion=True))
            actual_decision: Action = "accept" if actual_bool else "drop"
            return VerificationResult(
                status=Status.COUNTEREXAMPLE,
                counterexample=Counterexample(
                    clause_id=clause.id,
                    packet=concrete_pkt,
                    actual_decision=actual_decision,
                    expected_decision=clause.expected,
                ),
            )

    return VerificationResult(status=Status.PASS)
