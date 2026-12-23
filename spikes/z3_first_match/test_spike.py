"""Feasibility tests for Z3 first-match nftables encoding."""

import ipaddress
from pathlib import Path
import random
import statistics
import sys
import time

import pytest

SPIKE_DIR = Path(__file__).resolve().parent
if str(SPIKE_DIR) not in sys.path:
    sys.path.insert(0, str(SPIKE_DIR))

from encoder import (  # noqa: E402
    IntentClause,
    Status,
    SymbolicPacket,
    encode_chain_decision,
    evaluate_encoded_packet,
    verify_ruleset,
)
from reference import Packet, Rule, evaluate_ruleset, parse_ipv4_cidr  # noqa: E402

SERVER_IP = "10.0.0.3/32"
SERVER_IP_INT = int(ipaddress.IPv4Address("10.0.0.3"))

CLAUSE_A = IntentClause(
    id="clause-a-allow-https",
    chain="input",
    expected="accept",
    src=None,
    dst=SERVER_IP,
    proto="tcp",
    dst_port=443,
)

CLAUSE_B = IntentClause(
    id="clause-b-deny-other-inbound",
    chain="input",
    expected="drop",
    src=None,
    dst=SERVER_IP,
    proto=None,
    dst_port=None,
    ct_established=False,
    ct_related=False,
    exclude_matches=(CLAUSE_A,),
)


def _packet_matches_clause_a(pkt: Packet) -> bool:
    return pkt.dst_ip == SERVER_IP_INT and pkt.proto == "tcp" and pkt.dst_port == 443


def test_00_rule_validation_rejects_invalid() -> None:
    """Rule dataclass rejects invalid ports, protocols, and CIDRs."""
    with pytest.raises(ValueError):
        Rule(chain="input", action="accept", proto="icmp", dst_port=443)
    with pytest.raises(ValueError):
        Rule(chain="input", action="accept", proto=None, dst_port=80)
    with pytest.raises(ValueError):
        Rule(chain="input", action="accept", src="999.999.999.999")


def test_01_correct_ruleset_passes() -> None:
    """1. Correct ruleset passes both Clause A and Clause B."""
    rules = [
        Rule(chain="input", action="accept", dst=SERVER_IP, proto="tcp", dst_port=443),
        Rule(
            chain="input",
            action="accept",
            conn_states=frozenset({"established", "related"}),
        ),
        Rule(chain="input", action="drop", dst=SERVER_IP),
    ]
    res = verify_ruleset(rules, [CLAUSE_A, CLAUSE_B], default_policy="accept")
    assert res.status == Status.PASS
    assert res.passed is True


def test_02_shadowing_bug_is_caught() -> None:
    """2. Broad drop before tcp/443 accept is caught with a valid counterexample."""
    rules = [
        Rule(chain="input", action="drop", dst=SERVER_IP),
        Rule(chain="input", action="accept", dst=SERVER_IP, proto="tcp", dst_port=443),
        Rule(
            chain="input",
            action="accept",
            conn_states=frozenset({"established", "related"}),
        ),
    ]
    res = verify_ruleset(rules, [CLAUSE_A, CLAUSE_B], default_policy="accept")
    assert res.status == Status.COUNTEREXAMPLE
    assert res.passed is False
    assert res.counterexample is not None
    assert res.counterexample.clause_id == CLAUSE_A.id
    ce_pkt = res.counterexample.packet
    assert _packet_matches_clause_a(ce_pkt)
    assert evaluate_ruleset(rules, "input", ce_pkt, default_policy="accept") == "drop"


def test_03_missing_rule_is_caught() -> None:
    """3. Missing tcp/443 accept rule is caught with a valid counterexample."""
    rules = [
        Rule(
            chain="input",
            action="accept",
            conn_states=frozenset({"established", "related"}),
        ),
        Rule(chain="input", action="drop", dst=SERVER_IP),
    ]
    res = verify_ruleset(rules, [CLAUSE_A, CLAUSE_B], default_policy="accept")
    assert res.status == Status.COUNTEREXAMPLE
    assert res.passed is False
    assert res.counterexample is not None
    assert res.counterexample.clause_id == CLAUSE_A.id
    ce_pkt = res.counterexample.packet
    assert _packet_matches_clause_a(ce_pkt)
    assert evaluate_ruleset(rules, "input", ce_pkt, default_policy="accept") == "drop"


def test_04_conn_state_matters() -> None:
    """4. Ruleset accepting only established traffic fails new-connection tcp/443 clause."""
    rules = [
        Rule(
            chain="input",
            action="accept",
            dst=SERVER_IP,
            conn_states=frozenset({"established"}),
        ),
        Rule(chain="input", action="drop", dst=SERVER_IP),
    ]
    new_https_clause = IntentClause(
        id="clause-new-https",
        chain="input",
        expected="accept",
        dst=SERVER_IP,
        proto="tcp",
        dst_port=443,
        ct_established=False,
        ct_related=False,
    )
    res = verify_ruleset(rules, [new_https_clause], default_policy="accept")
    assert res.status == Status.COUNTEREXAMPLE
    assert res.passed is False
    assert res.counterexample is not None
    assert res.counterexample.packet.ct_established is False


def _random_cidr(rng: random.Random) -> str | None:
    if rng.random() < 0.3:
        return None
    ip_int = rng.randint(0, 0xFFFFFFFF)
    prefix = rng.choice([8, 16, 24, 32])
    net = ipaddress.IPv4Network((ip_int, prefix), strict=False)
    return str(net)


def _random_rule(rng: random.Random) -> Rule:
    chain = rng.choice(["input", "forward"])
    action = rng.choice(["accept", "drop"])
    proto = rng.choice(["tcp", "udp", "icmp", None])
    dst_port = None
    if proto in ("tcp", "udp") and rng.random() < 0.6:
        dst_port = rng.choice([22, 53, 80, 443, 8080, rng.randint(1, 65535)])
    state_choice = rng.choice(
        [
            frozenset(),
            frozenset({"established"}),
            frozenset({"related"}),
            frozenset({"established", "related"}),
        ]
    )
    return Rule(
        chain=chain,
        action=action,
        src=_random_cidr(rng),
        dst=_random_cidr(rng),
        proto=proto,
        dst_port=dst_port,
        conn_states=state_choice,
    )


def _random_packet(rng: random.Random) -> Packet:
    proto = rng.choice(["tcp", "udp", "icmp"])
    return Packet(
        src_ip=rng.randint(0, 0xFFFFFFFF),
        dst_ip=rng.randint(0, 0xFFFFFFFF),
        dst_port=rng.choice([22, 53, 80, 443, 8080, rng.randint(0, 65535)]),
        proto=proto,
        ct_established=rng.choice([True, False]),
        ct_related=rng.choice([True, False]),
    )


def test_05_differential_10000_packets() -> None:
    """5. Differential test: 20 random rulesets x 500 random packets = 10,000 checks."""
    rng = random.Random(12345)
    mismatches = 0
    total_checks = 0
    pkt_sym = SymbolicPacket.create()

    for _ in range(20):
        num_rules = rng.randint(3, 10)
        rules = [_random_rule(rng) for _ in range(num_rules)]
        chain = rng.choice(["input", "forward"])
        default_policy = rng.choice(["accept", "drop"])
        expr = encode_chain_decision(rules, chain, default_policy, pkt_sym)

        for _ in range(500):
            pkt = _random_packet(rng)
            ref_dec = evaluate_ruleset(rules, chain, pkt, default_policy=default_policy)
            z3_dec = evaluate_encoded_packet(expr, pkt_sym, pkt)
            total_checks += 1
            if ref_dec != z3_dec:
                mismatches += 1

    print(f"\n[DIFF] total_checks={total_checks}, mismatches={mismatches}")
    assert total_checks == 10000
    assert mismatches == 0


def test_06_timeout_is_failure() -> None:
    """6. Solver timeout returns UNKNOWN and caller treats it as failure."""
    rng = random.Random(999)
    # Construct a dense overlapping-CIDR ruleset so 1ms timeout triggers UNKNOWN.
    hard_rules = [
        Rule(
            chain="input",
            action="accept" if i % 2 == 0 else "drop",
            src=f"10.{i % 256}.{(i * 7) % 256}.0/24",
            dst=f"10.0.{i % 16}.0/28",
            proto="tcp" if i % 3 else "udp",
            dst_port=(1000 + i) % 65535 or 1,
        )
        for i in range(400)
    ]
    hard_clause = IntentClause(
        id="hard-clause",
        chain="input",
        expected="accept",
        dst="10.0.0.0/16",
        proto="tcp",
    )
    res = verify_ruleset(hard_rules, [hard_clause], timeout_ms=1, default_policy="drop")
    print(f"\n[TIMEOUT] status={res.status}, passed={res.passed}, reason={res.reason}")
    assert res.status == Status.UNKNOWN
    assert res.passed is False


def test_07_scale_check() -> None:
    """7. Scale benchmark for 5, 10, 20, and 40 rules (3 runs each)."""
    sizes = [5, 10, 20, 40]
    timing_rows: list[tuple[int, float, float]] = []

    for size in sizes:
        padding_count = size - 3
        padding = [
            Rule(
                chain="input",
                action="drop",
                src=f"192.168.{i // 250}.{i % 250}/32",
                dst="10.99.99.99/32",
                proto="udp",
                dst_port=5000 + i,
            )
            for i in range(padding_count)
        ]
        rules = padding + [
            Rule(chain="input", action="accept", dst=SERVER_IP, proto="tcp", dst_port=443),
            Rule(
                chain="input",
                action="accept",
                conn_states=frozenset({"established", "related"}),
            ),
            Rule(chain="input", action="drop", dst=SERVER_IP),
        ]
        durations: list[float] = []
        for _ in range(3):
            t0 = time.perf_counter()
            res = verify_ruleset(rules, [CLAUSE_A, CLAUSE_B], timeout_ms=5000, default_policy="accept")
            dt = time.perf_counter() - t0
            assert res.status == Status.PASS
            durations.append(dt)

        med = statistics.median(durations)
        mx = max(durations)
        timing_rows.append((size, med, mx))

    print("\n[SCALE] size | median_s | max_s")
    for size, med, mx in timing_rows:
        print(f"[SCALE] {size:4d} | {med:.6f} | {mx:.6f}")

    # Criterion: 10-rule ruleset verifies in under 2 seconds.
    ten_rule_median = dict((s, m) for s, m, _ in timing_rows)[10]
    assert ten_rule_median < 2.0
