# Known Limitations

## Verifier limits

The Z3 verifier checks only the modeled subset defined in [docs/scope.md](scope.md). Any behavior outside that subset is unverified. If the solver times out, IntentGate reports a failure and applies nothing. Bugs in the Z3 encoder could produce wrong results; unit tests against hand-crafted rulesets reduce this risk but do not remove it.

## Replay limits

Replay inspects recorded Zeek `conn.log` files only and covers only the recorded time window. `conn.log` contains connection metadata, not packet payloads. Replay accuracy depends on how representative the captured traffic is; flows that did not occur during the capture are invisible to replay.

## LLM limits

Generated rulesets are only as accurate as the confirmed intent clauses. A local LLM via Ollama can produce plausible but incorrect output, and results vary by model and version. Prompt injection through log content is reduced by treating logs strictly as data in fixed templates, not proven absent.

## Audit log limits

The hash-chained provenance record is tamper-evident, not tamper-proof. It detects post-hoc edits or truncation by an unprivileged process, but a root user on the host can rewrite the entire hash chain. Copying the latest hash off-host reduces this risk but does not remove it.

## Apply limits

The 90-second rollback timer protects against remote admin lockout only if the timer runs and the revert command succeeds. It does not protect against a rule change that breaks a background application while the admin remains connected and confirms the change. Console or out-of-band access is required before any apply.

## Scope and environment limits

IntentGate version 0.0.1 supports IPv4 only, with no NAT, IPv6, or payload inspection. Planned testing uses Ubuntu VMs with Linux network namespaces. It has not been tested on production systems, and other operating systems or `nftables` versions are untested.

## Project maturity limits

IntentGate is pre-alpha (version 0.0.1). CLI commands, Python APIs, and file formats may change without notice. The project currently has a single maintainer and has had no independent security review.

## What IntentGate does not protect against

As detailed in [THREAT_MODEL.md](../THREAT_MODEL.md), IntentGate does not protect against:

- Root compromise of the firewall host
- Payload-based or application-layer attacks
- NAT or IPv6 misconfigurations
- Traffic patterns absent from the recorded replay period
- Malicious model suppliers or poisoned model weights
- Physical, hardware, or denial-of-service attacks
- Compromise of the operator workstation before intent is entered
