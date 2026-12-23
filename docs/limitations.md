# Limitations

- **Modeled subset only:** The Z3 verifier checks only the packet fields, protocols, chains, and connection states defined in [scope.md](scope.md). Features outside this subset are not modeled or verified.
- **Recorded traffic window:** Replay against Zeek `conn.log` covers only the traffic observed during the recorded period; it cannot catch legitimate flows that did not occur in that capture.
- **Confirmed intent dependency:** The LLM output and formal checks are only as accurate as the parsed intent confirmed by the user. If the confirmed intent does not match the operator's true goal, verification will enforce the wrong specification.
- **Tamper-evident, not tamper-proof:** The local hash-chained audit log detects post-hoc modification or truncation, but a privileged attacker on the same host can still alter or delete local files.
- **Model dependence:** Rule generation and repair convergence depend on the capability and configuration of the chosen local LLM.
