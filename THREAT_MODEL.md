# Threat Model

## 1. Assets

- **Firewall ruleset integrity:** Ensuring the active `nftables` ruleset reflects the user's confirmed intent and is not silently corrupted or bypassed.
- **Admin access to the host:** Preserving management connectivity so an erroneous change does not permanently lock out the operator.
- **Audit log integrity:** Maintaining a verifiable record of intent, generated rules, verification results, replay outcomes, and apply/rollback events.

## 2. Threats in scope

- **Misread or wrong plain-English requirement:** Ambiguous or misinterpreted natural language leading to overly permissive or overly restrictive rules.
- **LLM-generated rule passing syntax check but violating intent:** A ruleset that is valid `nftables` syntax (`nft -c` passes) yet allows forbidden traffic or blocks required traffic.
- **Apply locking out a remote admin:** Applying a ruleset that drops active SSH or management sessions.
- **Tampered local audit log:** Local modification or deletion of provenance records (detectable via hash-chaining, not prevented).
- **Prompt injection through log content:** Untrusted strings in traffic logs or requirement files attempting to manipulate LLM generation or repair.

## 3. Threats out of scope

- Root compromise of the firewall host.
- Payload-based attacks (application-layer exploits, deep packet inspection).
- NAT (SNAT, DNAT, masquerading).
- IPv6 traffic and rulesets.
- Traffic patterns not present in the recorded replay period.
- A malicious model supplier or compromised local LLM weights.

## 4. Trust boundaries

- **User:** Trusted to confirm parsed intent and authorize live apply, but fallible.
- **LLM output:** Untrusted. Must be parsed, syntax-checked, and formally verified before being trusted.
- **Z3 result:** Trusted only within the modeled subset defined in `docs/scope.md`.
- **Zeek logs:** Untrusted input data. Must be treated as data, never executed or interpolated raw into prompts without sanitization.

## 5. Operating assumptions

- The tool is run in a VM or isolated namespace lab first before touching any real host.
- Local console or out-of-band access exists before any `apply` operation is attempted.
