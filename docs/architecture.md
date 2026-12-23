# Architecture

IntentGate processes a plain-English network security requirement through a staged verification and safety pipeline before any live firewall change is permitted.

## Pipeline stages

1. **Intent parsing:** Parse the plain-English requirement into structured `IntentClause` records and present them for user confirmation.
2. **Generation:** Translate the confirmed intent clauses into a candidate `Ruleset` and render `nftables` configuration text using a local LLM and deterministic templates.
3. **Syntax check (`nft -c`):** Validate the rendered `nftables` ruleset syntax without loading it into the kernel.
4. **Semantic verification (Z3):** Encode both the confirmed intent and the candidate `Ruleset` into Z3 constraints and check equivalence/compliance within the modeled subset.
5. **Repair loop:** If Z3 produces a counterexample, feed the counterexample back to the generator up to a fixed maximum attempt count.
6. **Replay against Zeek `conn.log`:** Evaluate the candidate `Ruleset` against recorded connection logs to surface any unexpected blocks or allows.
7. **User review:** Display the diff, verification result, replay summary, and provenance summary for explicit operator review.
8. **Apply with rollback timer:** Require explicit confirmation and apply the ruleset with an automatic rollback timer that reverts to the previous snapshot if not confirmed.
9. **Provenance record:** Append the signed/hash-chained record of intent, ruleset, verification, replay, and apply/rollback outcome to the local audit log.

## Fail-closed rule

> [!IMPORTANT]
> **Fail-closed:** Any error, timeout, unmodeled construct, verification failure after the maximum repair attempts, or missing confirmation in any stage means **nothing is applied**. The active firewall state remains untouched.
