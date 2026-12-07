#ifndef XB_LWIPOPTS_H
#define XB_LWIPOPTS_H

/* Enable Xiaobao TUN wildcard IP/port acceptance hooks in lwIP. */
#define XB_LWIP_TUN_MODE 1

/* Bare-metal event-loop mode driven by Rust TUN thread (zero OS mutex overhead inside lwIP). */
#define NO_SYS 1
#define SYS_LIGHTWEIGHT_PROT 0
#define LWIP_NETCONN 0
#define LWIP_SOCKET 0
#define LWIP_TIMERS 1

/* Use libc heap allocator so concurrent TCP sockets are not bounded by static pools. */
#define MEM_LIBC_MALLOC 1
#define MEMP_MEM_MALLOC 1
#define MEM_ALIGNMENT 8

/* Dual-stack IPv4 + IPv6 TCP over L3 TUN; UDP goes through Rust Fast-Path. */
#define LWIP_IPV4 1
#define LWIP_IPV6 1
#define LWIP_TCP 1
#define LWIP_UDP 0
#define LWIP_RAW 0
#define LWIP_ICMP 1
#define LWIP_ICMP6 1
#define LWIP_ARP 0
#define LWIP_ETHERNET 0
#define LWIP_IGMP 0
#define LWIP_IPV6_MLD 0
#define LWIP_IPV6_AUTOCONFIG 0
#define LWIP_IPV6_DUP_DETECT_ATTEMPTS 0
#define LWIP_IPV6_SEND_ROUTER_SOLICIT 0
#define LWIP_IPV6_ADDRESS_LIFETIMES 0
/* Required on 64-bit targets (arm64/x86_64): sizeof(ip6_reass_helper) > IP6_FRAG_HLEN (8). */
#define IPV6_FRAG_COPYHEADER 1
#define LWIP_DNS 0
#define LWIP_DHCP 0
#define LWIP_AUTOIP 0
#define LWIP_NETIF_LOOPBACK 0
#define LWIP_SINGLE_NETIF 1

/* High-throughput mobile/desktop TCP tuning (~2MB footprint). */
#define LWIP_CALLBACK_API 1
#define LWIP_WND_SCALE 1
#define TCP_RCV_SCALE 7
#define TCP_MSS 1460
#define TCP_WND (128 * 1024)
#define TCP_SND_BUF (60 * 1024)
#define TCP_SNDLOWAT (4 * TCP_MSS)
#define TCP_SND_QUEUELEN ((8 * (TCP_SND_BUF) + (TCP_MSS - 1)) / (TCP_MSS))
#define TCP_LISTEN_BACKLOG 1
#define LWIP_TCP_KEEPALIVE 1
#define TCP_CALCULATE_EFF_SEND_MSS 1

#define CHECKSUM_CHECK_IP 1
#define CHECKSUM_CHECK_TCP 1
#define CHECKSUM_CHECK_ICMP 1
#define CHECKSUM_CHECK_ICMP6 1
#define CHECKSUM_GEN_IP 1
#define CHECKSUM_GEN_TCP 1
#define CHECKSUM_GEN_ICMP 1
#define CHECKSUM_GEN_ICMP6 1

#define LWIP_STATS 0
#define LWIP_STATS_DISPLAY 0

#endif /* XB_LWIPOPTS_H */
