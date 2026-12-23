# Architecture

## Overview

IntentGate turns plain-English network security requirements into `nftables` rulesets through a nine-stage, fail-closed pipeline. Every candidate ruleset is checked for syntax, verified against confirmed intent clauses with Z3, repaired up to a fixed attempt limit if counterexamples arise, and replayed against recorded traffic before the operator can apply it.

```
[Plain-English Requirement]
           |
           v
  1. Intent Parsing (user confirms each clause)
           |
           v
  2. Generation (local LLM via Ollama, JSON schema) <---+
           |                                             |
           v                                             |
  3. Syntax Check (nft -c -f)                            |
           |                                             |
           v                                             |
  4. Semantic Verification (Z3) ---[counterexample]---> 5. Repair Loop (max 5 attempts)
           |
        [valid]
           v
  6. Replay (Zeek conn.log)
           |
           v
  7. User Review (diff, Z3 result, replay report)
           |
           v
  8. Apply + Rollback Timer (90s default, requires flag)
           |
           v
  9. Provenance Record (hash-chained)
```

## Pipeline stages

### 1. Intent parsing
- **Input:** Plain-English requirement text.
- **Output:** List of confirmed `IntentClause` objects.
- **Module:** `src/intentgate/intent/`
- **Failure behavior:** Rejects unparseable or excluded constructs (such as NAT or IPv6) and exits without generating rules.
- **Status:** Planned (Pydantic models exist in `models.py`).

### 2. Generation
- **Input:** Confirmed `IntentClause` list.
- **Output:** Candidate `Ruleset` produced via a local Ollama LLM constrained to a JSON schema.
- **Module:** `src/intentgate/generator/`
- **Failure behavior:** Stops on Ollama connection error, timeout, or schema validation failure.
- **Status:** Planned (prompt constants exist in `prompts.py`).

### 3. Syntax check
- **Input:** Candidate `Ruleset`.
- **Output:** Rendered `nftables` text validated with `nft -c -f`.
- **Module:** `src/intentgate/rules/render_nft.py` and the apply layer check call.
- **Failure behavior:** Rejects unknown constructs at render time; halts if `nft -c -f` returns non-zero.
- **Status:** Planned.

### 4. Semantic verification
- **Input:** Confirmed `IntentClause` list and candidate `Ruleset`.
- **Output:** One of three statuses: `PASS` (all clauses hold for all valid packets), `COUNTEREXAMPLE` (a concrete packet violating a clause), or `UNKNOWN` (solver timeout or unknown result). `UNKNOWN` is treated as a failure in every caller.
- **Module:** `src/intentgate/verifier/`
- **Failure behavior:** Any solver error, `UNKNOWN` result, or timeout halts or triggers repair; never treated as `PASS`.
- **Status:** Planned.

### 5. Repair loop
- **Input:** Candidate `Ruleset`, confirmed intent, and Z3 counterexample.
- **Output:** Revised `Ruleset` sent back through syntax check and Z3 verification, up to 5 attempts (configurable).
- **Module:** `src/intentgate/repair/`
- **Failure behavior:** If all 5 attempts fail to produce a verified ruleset, the pipeline aborts and applies nothing.
- **Status:** Planned (`MAX_REPAIR_ATTEMPTS` stub exists).

### 6. Replay
- **Input:** Verified `Ruleset` and recorded Zeek `conn.log` file.
- **Output:** Replay report summarizing allowed and dropped historical flows.
- **Module:** `src/intentgate/replay/`
- **Failure behavior:** Aborts on malformed log paths or read errors; logs are treated strictly as data.
- **Status:** Planned.

### 7. User review
- **Input:** Diff against active ruleset, Z3 verification result, and replay report.
- **Output:** Explicit operator approval or abort decision.
- **Module:** `src/intentgate/cli.py`
- **Failure behavior:** Declining or aborting exits cleanly with no firewall changes.
- **Status:** Planned (CLI subcommands are stubs).

### 8. Apply with rollback
- **Input:** Approved `Ruleset` and `--i-understand-this-changes-firewall` flag.
- **Output:** Live ruleset applied with a 90-second default rollback timer that reverts to the prior snapshot unless confirmed.
- **Module:** `src/intentgate/apply/`
- **Failure behavior:** Reverts to the saved snapshot on timeout, missing confirmation, or apply error.
- **Status:** Planned.

### 9. Provenance record
- **Input:** Confirmed intent, ruleset, verification result, replay summary, and apply or rollback outcome.
- **Output:** Appended hash-chained JSONL entry.
- **Module:** `src/intentgate/provenance/`
- **Failure behavior:** Surfaces log write or chain verification errors clearly.
- **Status:** Planned.

## Fail-closed rule

If any stage raises an error, times out, encounters an excluded construct, or returns an unknown result, the pipeline stops immediately. Nothing is applied to the firewall, and the error is recorded.

## Data model

`IntentClause` represents a single user-confirmed requirement. `Rule` and `Ruleset` represent the generated `nftables` policy within the modeled subset. Rule ordering in `Ruleset` matters: rules are evaluated top-to-bottom and the first match wins.

| Model | Key fields | Notes |
| --- | --- | --- |
| `IntentClause` | `id`, `action`, `source`, `destination`, `protocol`, `port`, `description` | IPv4/CIDR validated; `port` 1–65535 (optional for ICMP) |
| `Rule` | `id`, `chain`, `action`, `source`, `destination`, `protocol`, `port`, `conn_states`, `description` | `chain` is `input` or `forward`; `conn_states` uses `established`, `related` |
| `Ruleset` | `name`, `rules`, `default_input_policy`, `default_forward_policy` | First-match evaluation with explicit default chain policies |

## Module map

| Module | Responsibility | Depends on | Must not do |
| --- | --- | --- | --- |
| `intent/` | Parse and validate intent clauses | `pydantic` | Call `nft` or modify firewall state |
| `generator/` | Prompt Ollama and parse JSON schema output | `intent/`, `rules/`, `httpx` | Apply rules or bypass Z3 |
| `rules/` | Hold `Rule`/`Ruleset` models and render `nft` text | `pydantic`, `jinja2` | Execute shell commands |
| `verifier/` | Encode intent and ruleset into Z3 constraints | `intent/`, `rules/`, `z3-solver` | Call the network or read live `nft` state |
| `repair/` | Coordinate counterexample-guided repair loop | `generator/`, `verifier/` | Exceed attempt limit or apply rules |
| `replay/` | Parse Zeek `conn.log` and simulate ruleset decisions | `rules/` | Interpolate raw log fields as prompts or commands |
| `apply/` | Run `nft -c -f`, snapshot, apply, and rollback timer | `rules/` | Generate or modify ruleset logic |
| `provenance/` | Write and verify hash-chained audit logs | Standard library (`hashlib`, `json`) | Silently ignore broken hash links |
| `cli.py` | Orchestrate user review and CLI commands | `typer`, pipeline modules | Apply rules without `--i-understand-this-changes-firewall` |

## Trust boundaries

All LLM output and Zeek `conn.log` contents are untrusted. The Z3 verifier result is trusted only within the modeled subset. See [THREAT_MODEL.md](../THREAT_MODEL.md) for the full trust-boundary diagram and threat analysis.

## Timeouts and limits

| Parameter | Value | Notes |
| --- | --- | --- |
| Repair attempts | 5 | Maximum counterexample repair iterations (configurable) |
| Solver timeout | Placeholder. Spike used 1 ms on a stress case only. Set in Phase 2 from measurements. | Timeout returns `UNKNOWN` and counts as failure |
| Rollback timer | 90 seconds | Default revert window on `apply` |
| LLM request timeout | Placeholder | Set in Phase 2; timeout halts generation |

## Planned extensions

- pfSense and OPNsense configuration import
- IPv6 address family support
- Additional local or self-hosted LLM backends
