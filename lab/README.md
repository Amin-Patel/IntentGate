# Namespace Lab Setup Guide

> [!CAUTION]
> Run all commands in this guide **only inside an isolated Ubuntu VM** with no bridge to your real LAN. Never run these commands on your host machine. Take a VM snapshot before starting.

## Requirements

- Ubuntu Server 22.04 or 24.04 LTS (inside a VM)
- 4 GB RAM minimum (8 GB recommended)
- `nftables`
- Python 3.11 or newer
- `tcpdump`
- Zeek (follow the official install instructions at [zeek.org](https://docs.zeek.org/en/master/install.html))

## Network layout

```
+------------------------+           veth-client <-> veth-server           +------------------------+
|  namespace: client     | ----------------------------------------------- |  namespace: server     |
|  10.0.0.2/24           |                                                 |  10.0.0.3/24           |
+------------------------+                                                 +------------------------+
```

## Build steps

All `sudo` commands below run inside the Ubuntu VM only.

1. Create the `client` and `server` network namespaces.
   ```bash
   sudo ip netns add client
   sudo ip netns add server
   ```
2. Create a virtual Ethernet (`veth`) pair linking the two sides.
   ```bash
   sudo ip link add veth-client type veth peer name veth-server
   ```
3. Move each interface into its namespace.
   ```bash
   sudo ip link set veth-client netns client
   sudo ip link set veth-server netns server
   ```
4. Assign IPv4 addresses to each interface.
   ```bash
   sudo ip netns exec client ip addr add 10.0.0.2/24 dev veth-client
   sudo ip netns exec server ip addr add 10.0.0.3/24 dev veth-server
   ```
5. Bring up loopback and the `veth` interfaces in both namespaces.
   ```bash
   sudo ip netns exec client ip link set lo up
   sudo ip netns exec client ip link set veth-client up
   sudo ip netns exec server ip link set lo up
   sudo ip netns exec server ip link set veth-server up
   ```

## Verification checkpoints

1. **Ping test:** Confirm basic IPv4 connectivity from `client` to `server`.
   ```bash
   sudo ip netns exec client ping -c 3 10.0.0.3
   ```
2. **Syntax check:** Validate the sample ruleset without loading it.
   ```bash
   sudo ip netns exec server nft -c -f lab/test_ruleset.nft
   ```
3. **Block test:** Load [test_ruleset.nft](test_ruleset.nft) inside `server` only, then confirm an unallowed port (such as TCP port 80) is dropped while `443` is accepted.
   ```bash
   sudo ip netns exec server nft -f lab/test_ruleset.nft
   sudo ip netns exec client nc -zv -w 2 10.0.0.3 80
   ```

## Teardown

Delete both namespaces (this also removes the `veth` pair) and revert your VM snapshot when finished:

```bash
sudo ip netns del client
sudo ip netns del server
```

## Troubleshooting

| Issue | Fix |
| --- | --- |
| Namespace not found | Re-run `sudo ip netns list` and create missing `client` or `server` namespaces. |
| Interface stays down | Run `ip link set <iface> up` inside that namespace using `sudo ip netns exec`. |
| `nft` permission error | Prefix `nft` commands with `sudo` inside the VM. |
| Zeek not found | Add Zeek's `bin` directory (typically `/opt/zeek/bin`) to `PATH`. |
| Ping blocked by default policy | `lab/test_ruleset.nft` drops ICMP by default on `input`; flush `server` ruleset to re-test raw connectivity. |

## Versions tested

| Component | Version |
| --- | --- |
| Ubuntu VM OS | `<placeholder>` |
| `nftables` | `<placeholder>` |
| Zeek | `<placeholder>` |
| Python | `<placeholder>` |

## Next steps

- Review the modeled subset in [docs/scope.md](../docs/scope.md).
- Review the benchmark plan in [docs/evaluation-plan.md](../docs/evaluation-plan.md).
