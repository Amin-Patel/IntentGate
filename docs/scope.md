# Supported Scope

IntentGate intentionally restricts the supported `nftables` and intent subset so formal verification remains tractable and predictable.

## Included

- **IP version:** IPv4
- **Protocols:** TCP, UDP, ICMP
- **Match fields:** source address, destination address, destination port, protocol, connection state (`established`, `related`)
- **Chains:** `input` and `forward`
- **Intent input:** English plain-language intent
- **LLM runtime:** local LLM only

## Excluded

- NAT (SNAT, DNAT, masquerading)
- IPv6
- Dynamic sets and maps
- Payload inspection
- pfSense and OPNsense import
- Multi-host management
- Unattended apply
