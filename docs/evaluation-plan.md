# Evaluation Plan

This document defines the metrics used to evaluate IntentGate once implementation begins.

## Metrics

1. **Convergence rate:** Percentage of benchmark requirements where the generate-verify-repair loop produces a Z3-verified ruleset within the maximum attempt limit.
2. **Baseline comparison (LLM alone):** Pass rate of IntentGate (with Z3 verification and repair) compared against single-shot LLM generation without formal verification.
3. **Verifier correctness on hand-made rulesets:** Precision and recall of the Z3 encoder on a curated suite of hand-crafted compliant and intentionally buggy `nftables` rulesets (true positives, true negatives, false positives, false negatives).
4. **Replay accuracy:** Agreement between predicted allow/drop decisions in the Zeek `conn.log` replay engine and actual packet outcomes observed in the namespace lab.
5. **Provenance coverage:** Percentage of pipeline runs (including aborted and rolled-back runs) that produce a complete, hash-chain-valid audit entry.
6. **Rollback reliability:** Success rate and recovery time of automatic rollback when confirmation is withheld or simulated connectivity is lost.
7. **Injection resistance (stretch):** Resilience of the intent parser and repair loop against prompt-injection payloads embedded in mock log fields or requirement text.
