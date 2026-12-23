# IntentGate
IntentGate turns plain-English security requirements into nftables firewall rulesets. Every candidate rule is verified against your stated intent with a Z3-based solver, auto-repaired when it fails, and replayed against recorded traffic before it can be applied. Changes go live only with explicit confirmation and automatic rollback
