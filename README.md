# IntentGate

*Firewall changes checked against your intent before they go live.*

Status: pre-alpha. Not for production use.

## Overview

IntentGate is an open-source tool that translates plain-English network security requirements into `nftables` firewall rulesets, checks them with a formal solver (Z3) and replay against recorded traffic, and applies them only with explicit user confirmation and automatic rollback.

> [!WARNING]
> IntentGate is in pre-alpha. It is not complete, not audited, and must not be used in production environments. Always test in an isolated VM or namespace lab with out-of-band console access.

## Core ideas

- **Counterexample-guided verification:** Candidate `nftables` rulesets are syntax-checked (`nft -c`) and semantically checked against the confirmed intent using a Z3 solver, with a bounded repair loop when counterexamples are found.
- **Replay before apply:** Candidate rulesets are evaluated against recorded Zeek `conn.log` traffic so unexpected drops or allows surface before any live change.
- **Rule provenance:** Every generated rule and verification decision is recorded in a tamper-evident local hash-chain audit log.
- **Confirm-or-revert:** Applying a ruleset requires explicit user confirmation and starts an automatic rollback timer that reverts the change if connectivity is not confirmed.

## Scope summary

IntentGate targets a strictly bounded subset of `nftables` (IPv4, TCP/UDP/ICMP, `input` and `forward` chains, basic connection states, local LLM only). See [docs/scope.md](docs/scope.md) for the exact supported and unsupported features.

## Quick start

> [!NOTE]
> Commands below are placeholders for the planned CLI workflow; subcommands currently return `not implemented yet`.

```bash
# Install in a local virtual environment
make install

# Check CLI help
python -m intentgate --help

# Planned workflow (not yet implemented)
intentgate intent examples/requirements/web_server.txt
intentgate generate
intentgate verify
intentgate replay
intentgate apply --i-understand-this-changes-firewall
```

## Limitations

Formal verification only covers the modeled subset, replay only covers recorded traffic, and the local audit log is tamper-evident rather than tamper-proof. See [docs/limitations.md](docs/limitations.md) for details.

## Project status

Pre-alpha. Only the repository skeleton, documentation, data models, and CLI stubs exist at this stage.

## License

MIT License. See [LICENSE](LICENSE).
