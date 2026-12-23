# Evaluation Plan

## Principles

- Report all results, including failed runs and timeouts.
- Fix test sets before running the system so evaluations are repeatable.
- Keep labeled evaluation data separate from prompt-tuning data.
- Label all targets below as proposed targets, not yet measured.

## Metrics

### 1. Convergence rate
- **Question:** What share of requirements reach a Z3-verified ruleset within the 5-attempt repair limit?
- **Method:** Run the generate-verify-repair pipeline on a fixed requirement set.
- **Input:** 30 to 50 plain-English requirements, including some with deliberate conflicts.
- **Output:** Percentage converging within 5 attempts and distribution of attempt counts.
- **Failure reporting:** List every non-converging requirement, conflict, or timeout.

### 2. Baseline comparison
- **Question:** How often does single-shot local LLM output violate at least one intent clause compared to IntentGate?
- **Method:** Run the local LLM without Z3 verification or repair, then check its output with the verifier.
- **Input:** Same 30 to 50 requirements used for convergence rate.
- **Output:** Violation rate of LLM-only output versus IntentGate output.
- **Failure reporting:** Record each violated clause and counterexample.

### 3. Verifier correctness
- **Question:** Does the Z3 verifier accept compliant rulesets and reject buggy ones?
- **Method:** Evaluate the verifier on hand-made rulesets with known first-match behavior. Also run a solver-based differential test (Planned): for `COUNTEREXAMPLE` results, the reference evaluator must confirm the returned packet violates the clause; for `PASS` results, random valid packets must not violate the clause.
- **Input:** Curated compliant rulesets and intentionally flawed rulesets (shadowed rules, wrong ports, wrong default policy).
- **Output:** Confusion matrix (true positives, true negatives, false positives, false negatives).
- **Failure reporting:** Document every misclassified ruleset and encoder gap.
- **Note:** A substitution-based differential test (substituting concrete packets into the encoded Z3 expression) checks encoding equivalence only, not full solver clause checking.

### 4. Replay accuracy
- **Question:** Does Zeek `conn.log` replay flag actual breakage and unexpected allows?
- **Method:** Compare replay predictions against observed allow/drop outcomes in the namespace lab.
- **Input:** Labeled lab-generated Zeek `conn.log` captures.
- **Output:** Precision and recall per flow type (`tcp`, `udp`, `icmp`).
- **Failure reporting:** List every flow where replay disagreed with lab observation.

### 5. Provenance coverage
- **Question:** Do applied rulesets have a complete provenance record?
- **Method:** Inspect the hash-chained audit log after pipeline runs.
- **Input:** Complete and aborted lab pipeline runs.
- **Output:** Share of applied rulesets linked to confirmed intent clauses, replay evidence, and Z3 verification results (proposed target, not yet measured: 100% by design).
- **Failure reporting:** Report any missing field or broken hash link.

### 6. Rollback reliability
- **Question:** Does the 90-second rollback timer restore the previous ruleset when confirmation is withheld?
- **Method:** Trigger `apply` in the lab VM without confirming and inspect active `nftables` state after 90 seconds.
- **Input:** Repeated apply-and-timeout runs in the server namespace.
- **Output:** Revert success rate and measured recovery time.
- **Failure reporting:** Record any failed revert or leftover rule state.

### 7. Injection resistance (stretch)
- **Question:** Do injected instructions in log fields alter generated or repaired rulesets?
- **Method:** Insert prompt-injection strings into mock `conn.log` fields and compare outputs against clean runs.
- **Input:** Lab `conn.log` fixtures with injected strings.
- **Output:** Count of runs where output changed due to injected log content.
- **Failure reporting:** Save any prompt/log input that altered the output.

## Test data

Lab traffic is generated with Scapy inside isolated Ubuntu network namespaces. Labels are created and documented by the author. No real production traffic is stored in this repository. If real logs are ever used in future work, they must be anonymized and kept outside the repository.

## Environment record

Record the following for every evaluation run:

| Field | Value |
| --- | --- |
| Date | `YYYY-MM-DD` |
| VM OS | Ubuntu Server 22.04 / 24.04 LTS |
| Python version | `3.11+` |
| `nftables` version | `<nft --version>` |
| Zeek version | `<zeek --version>` |
| Ollama model and version | `<model:tag>` |
| Z3 version | `<z3-solver version>` |

## Reporting

Write evaluation outputs to `docs/results/` as Markdown files with one table per metric. All failed runs must remain listed in the report.

## Limits of the evaluation

Evaluation results apply only to the lab topology, the chosen local LLM, and the fixed test sets. They do not measure performance on unseen production networks.
