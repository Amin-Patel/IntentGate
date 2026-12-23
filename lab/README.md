# Namespace Lab

This directory holds lab documentation and sample `nftables` rulesets for testing IntentGate in an isolated Linux network-namespace topology.

> [!CAUTION]
> **Manual execution inside a VM only.** Do **not** run `nft`, `ip netns`, or `iptables` commands on your host workstation or in CI. Run all lab commands manually inside a dedicated Linux VM where you have console access.

## Topology

- `client` namespace: `10.0.0.2/24`
- `server` namespace: `10.0.0.3/24` (runs the firewall / target `nftables` ruleset)

## High-level setup (run manually inside a Linux VM)

1. Create the two namespaces (`client` and `server`) and a `veth` pair connecting them.
2. Assign `10.0.0.2/24` to the `client` side and `10.0.0.3/24` to the `server` side, and bring both interfaces up.
3. Verify basic reachability (`ping` from `client` to `10.0.0.3`) before loading any ruleset.
4. Load `test_ruleset.nft` inside the `server` namespace (`ip netns exec server nft -f lab/test_ruleset.nft`) to verify expected allow/drop behavior.
5. See [../docs/architecture.md](../docs/architecture.md) and [../docs/scope.md](../docs/scope.md) for how IntentGate models this subset.
