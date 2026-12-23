# Security Policy

## Project status

IntentGate version 0.0.1 is pre-alpha and not for production use. There are no supported versions yet.

## Reporting

Report suspected vulnerabilities privately to `[your-email-placeholder]` with the subject `IntentGate security`. Do not open public GitHub issues for vulnerabilities.

Include:
- Affected commit hash
- Steps to reproduce
- Expected and observed impact
- Suggested fix, if known

## What to expect

- Acknowledgment within 7 days
- Status update within 14 days
- Fix or advisory when ready

These timelines are targets, not guarantees.

## Scope of reports

**In scope:** Flaws in IntentGate code, such as generated rules bypassing the verifier, `apply` running without confirmation or `--i-understand-this-changes-firewall`, audit log hash-chain bypasses, or secrets written to logs.

**Out of scope:** Items already listed in [docs/limitations.md](docs/limitations.md), root compromise of the firewall host, and bugs in third-party tools (Z3, `nftables`, Zeek, Ollama) unless IntentGate's usage triggers them.

## Safe testing

Test only inside your own lab VM. Never test against systems you do not own or have written permission to test.

## Disclosure

IntentGate follows coordinated disclosure with an agreed timeline. Reporters will be credited if they wish.

## Secrets

Never include API keys, tokens, credentials, or real network data in reports. Redact all IP addresses except lab addresses (`10.0.0.2`, `10.0.0.3`).
