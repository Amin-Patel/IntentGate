# Z3 First-Match Encoding Feasibility Spike

Throwaway feasibility spike on branch `spike/z3-encoding` to test whether Z3 can model `nftables` first-match ruleset evaluation for the modeled subset in `docs/scope.md` accurately and fast enough to be useful.

## Files

- `reference.py`: Plain Python first-match evaluator and validated `Rule` / `Packet` dataclasses (differential oracle).
- `encoder.py`: Z3 BitVec/Bool symbolic packet encoding, `IntentClause` model, and `verify_ruleset` verifier interface.
- `test_spike.py`: Seven test groups covering correctness, shadowing, missing rules, connection states, 10,000-packet differential testing, timeout fail-closed behavior, and scaling benchmarks.
- `RESULTS.md`: Recorded test outputs, timing table, encoding issues, and go/no-go decision.

## Running

```bash
pytest spikes/z3_first_match/test_spike.py -v -s
```
