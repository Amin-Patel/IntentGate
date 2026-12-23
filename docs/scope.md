# Supported Scope

## Purpose

This document defines the modeled subset for IntentGate version 0.0.1. Anything outside this subset is rejected or left unverified, never guessed.

## Included

| Area | Included | Notes |
| --- | --- | --- |
| Address family | IPv4 | Single addresses and CIDR blocks only |
| Protocols | TCP, UDP, ICMP | Other IP protocols are rejected |
| Match fields | Source address, destination address, destination port, protocol, connection state (`established`, `related`) | No interface, MAC, or mark matching |
| Chains | `input` and `forward` | `output` chain is not modeled |
| Actions | `accept` and `drop` | Maps to `allow` and `deny` in each intent clause |
| Intent language | English plain-language intent | Parsed into structured intent clauses for user confirmation |
| LLM | Local LLM via Ollama | No remote or cloud LLM endpoints |
| Ordering | First-match with an explicit default policy per chain | Rules are evaluated top-to-bottom in the ruleset |

## Excluded

| Area | Excluded | Behavior if requested |
| --- | --- | --- |
| NAT | SNAT, DNAT, masquerading | Rejected by the parser with a clear error |
| IPv6 | All IPv6 addresses and rules | Rejected by the parser and models |
| Dynamic sets and maps | nftables sets, maps, meters | Rejected at parse and render time |
| Payload inspection | Deep packet or application-layer matching | Rejected; no rule may depend on payload |
| Firewall imports | pfSense and OPNsense config import | Not supported |
| Host scope | Multi-host management | One host per run only |
| Unattended mode | Automatic apply without confirmation | Not supported; `--i-understand-this-changes-firewall` and interactive confirmation are required |
| Other constructs | Any nftables construct not listed in Included | Rejected at render time, never silently dropped |

## Rejection rule

If a requirement or generated ruleset uses an excluded or unknown construct, the pipeline stops and reports which construct was rejected. It never approximates or ignores an unsupported construct.

## Port and protocol rules

Ports are integers from 1 to 65535. ICMP rules carry no port, and rules with no protocol (`proto` is `None`) must also carry no port (`dst_port` must be `None`). TCP and UDP rules must specify a single destination port. Port ranges are planned and are not in version 0.0.1.

Protocol domain rule: modeled protocol codes are `0` (`tcp`), `1` (`udp`), and `2` (`icmp`). Packets with any other protocol code are not valid inputs.

## Connection-state semantics

An empty `conn_states` set means no conntrack match is applied. A non-empty `conn_states` set matches if any listed state (`established` or `related`) is true.

A "new connection" is defined as `ct_established` false and `ct_related` false. Intent clauses must use this definition whenever they specify "new."

## Ruleset size limit (0.0.1)

To be set in Phase 2.

## Replay scope

Replay uses Zeek `conn.log` fields only. Replay reports findings for the recorded traffic period only.

## Scope change process

Any change to the modeled subset must update this file, [THREAT_MODEL.md](../THREAT_MODEL.md), and [docs/limitations.md](limitations.md) in the same commit.
