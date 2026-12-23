# Z3 First-Match Encoding Spike Results

## Environment

- **OS:** Windows 11 (`win32`)
- **Python:** `3.13.14`
- **Z3:** `5.5.0` (`z3-solver`)
- **pytest:** `9.2.0`
- **Branch:** `spike/z3-encoding`

## Test results

All 8 pytest tests (covering rule validation and all 7 spike test groups) passed in `3.75s`:

| Test | Group | Outcome | Observed output |
| --- | --- | --- | --- |
| `test_00_rule_validation_rejects_invalid` | Rule validation | PASS | Rejected `icmp` with port, `proto=None` with port, and invalid CIDR `999.999.999.999` |
| `test_01_correct_ruleset_passes` | 1. Correct ruleset passes | PASS | `Status.PASS`, `passed=True` for Clause A and Clause B |
| `test_02_shadowing_bug_is_caught` | 2. Shadowing bug is caught | PASS | `Status.COUNTEREXAMPLE` on `clause-a-allow-https`; counterexample packet matched Clause A and evaluated to `drop` |
| `test_03_missing_rule_is_caught` | 3. Missing rule is caught | PASS | `Status.COUNTEREXAMPLE` on `clause-a-allow-https`; counterexample packet matched Clause A and evaluated to `drop` |
| `test_04_conn_state_matters` | 4. Conn state matters | PASS | `Status.COUNTEREXAMPLE` on `clause-new-https` with `ct_established == False` |
| `test_05_differential_10000_packets` | 5. Differential test | PASS | `[DIFF] total_checks=10000, mismatches=0` |
| `test_06_timeout_is_failure` | 6. Timeout is a failure | PASS | `[TIMEOUT] status=Status.UNKNOWN, passed=False, reason=timeout` |
| `test_07_scale_check` | 7. Scale check | PASS | 10-rule median `0.006268s` (< `2.0s` threshold) |

## Differential test details

- **Rulesets:** 20 random rulesets (3 to 10 rules each, `random.Random(12345)`)
- **Packets:** 500 random valid packets per ruleset = **10,000** total checks (TCP, UDP, ICMP)
- **Mismatches:** **0**
- **Evaluation method:** `z3.substitute` + `z3.simplify` on the encoded `If` chain expression (`evaluate_encoded_packet`), rather than invoking a full `z3.Solver()` per packet. Substituting concrete BitVec/Bool values and simplifying avoids 10,000 solver startup overheads while directly exercising the exact Z3 AST produced by `encode_chain_decision`.

## Scale check timing table

Each ruleset size was run 3 times against Clause A and Clause B (`timeout_ms=5000`):

| Ruleset size | Median time (s) | Max time (s) |
| --- | --- | --- |
| 5 | 0.005849 | 0.006414 |
| 10 | 0.006268 | 0.008186 |
| 20 | 0.007272 | 0.008356 |
| 40 | 0.019077 | 0.022052 |

## Encoding issues encountered and resolutions

1. **"Not established" vs `ct established,related accept`:** In Test 1, the ruleset accepts `established` and `related` connections. If Clause B ("deny all other inbound traffic to 10.0.0.3, not established") only constrained `ct_established == False`, Z3 correctly found a counterexample with `ct_established=False, ct_related=True` that is accepted by `ct established,related accept`. Resolved by setting both `ct_established=False` and `ct_related=False` on Clause B (meaning new/untracked connections) and adding `exclude_matches=(CLAUSE_A,)` so Clause B does not conflict with Clause A (`tcp/443`).
2. **Triggering a 1 ms solver timeout:** A 40-rule BitVec32 ruleset verified in ~19 ms total (and <1 ms for a single clause), so it finished before a 1 ms timeout could fire. Test 6 uses 400 overlapping-CIDR rules so `timeout_ms=1` reliably produces `z3.unknown` (`reason=timeout`).

## Go / No-Go decision

**Decision: GO**

- All seven test groups passed: **Yes** (8/8 tests passed).
- Differential test has zero mismatches: **Yes** (0 / 10,000 mismatches).
- 10-rule ruleset verifies in under 2 seconds: **Yes** (median `0.006268s`).
- Ordering bugs (tests 2 and 3) are reliably caught: **Yes** (both produced valid counterexamples verified against the reference evaluator).
- No result is reported as a pass when Z3 returned `unknown`: **Yes** (`VerificationResult.passed` is `False` for `Status.UNKNOWN`).
