# Vendored lwIP Notes

- Upstream tag: `STABLE-2_2_1_RELEASE` (`lwip 2.2.1`)
- Excluded `doc/` and `test/` directories from upstream archive to keep repository lightweight.
- Local `#if XB_LWIP_TUN_MODE` additions (enabled via `crates/xb-tun-lwip/csrc/lwipopts.h`):
  1. `src/core/ipv4/ip4.c` (`ip4_input_accept`): accept packets destined to any unicast IPv4 address on an active TUN `netif`.
  2. `src/core/ipv6/ip6.c` (`ip6_input_accept`): accept packets destined to any unicast IPv6 address on an active TUN `netif`.
  3. `src/core/tcp_in.c` (`tcp_input` / `tcp_listen_input`): allow wildcard `local_port == 0` listener PCB to accept connections for any destination port and assign `npcb->local_port = tcphdr->dest`.
