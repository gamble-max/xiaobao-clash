#include "lwip_shim.h"

#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/ip4_addr.h"
#include "lwip/ip6_addr.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/sys.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"

#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

static int g_lwip_booted = 0;
static int g_netif_added = 0;
static struct netif g_tun_netif;
static struct tcp_pcb *g_listen_pcb = NULL;
static xb_lwip_callbacks_t g_callbacks;

u32_t sys_now(void) {
#ifdef _WIN32
    return (u32_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u32_t)((uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL));
#endif
}

static err_t tun_emit_pbuf(struct netif *netif, struct pbuf *p) {
    LWIP_UNUSED_ARG(netif);
    if (p == NULL || g_callbacks.on_tun_output == NULL) {
        return ERR_OK;
    }
    if (p->next == NULL) {
        g_callbacks.on_tun_output(g_callbacks.user_data, (const uint8_t *)p->payload, p->len);
        return ERR_OK;
    }
    uint8_t stack_buf[4096];
    uint8_t *buf = stack_buf;
    if (p->tot_len > sizeof(stack_buf)) {
        buf = (uint8_t *)malloc(p->tot_len);
        if (buf == NULL) {
            return ERR_MEM;
        }
    }
    u16_t copied = pbuf_copy_partial(p, buf, p->tot_len, 0);
    g_callbacks.on_tun_output(g_callbacks.user_data, buf, copied);
    if (buf != stack_buf) {
        free(buf);
    }
    return ERR_OK;
}

static err_t tun_netif_output_ip4(struct netif *netif, struct pbuf *p, const ip4_addr_t *ipaddr) {
    LWIP_UNUSED_ARG(ipaddr);
    return tun_emit_pbuf(netif, p);
}

static err_t tun_netif_output_ip6(struct netif *netif, struct pbuf *p, const ip6_addr_t *ipaddr) {
    LWIP_UNUSED_ARG(ipaddr);
    return tun_emit_pbuf(netif, p);
}

static err_t tun_netif_init(struct netif *netif) {
    netif->name[0] = 'x';
    netif->name[1] = 'b';
    netif->output = tun_netif_output_ip4;
    netif->output_ip6 = tun_netif_output_ip6;
    netif->flags = NETIF_FLAG_UP | NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

static void extract_ip_bytes(const ip_addr_t *addr, uint8_t *out_bytes, uint8_t *out_ver) {
    if (IP_IS_V6(addr)) {
        *out_ver = 6;
        memcpy(out_bytes, ip_2_ip6(addr)->addr, 16);
    } else {
        *out_ver = 4;
        uint32_t v4 = ip4_addr_get_u32(ip_2_ip4(addr));
        memcpy(out_bytes, &v4, 4);
    }
}

static err_t shim_tcp_recv(void *arg, struct tcp_pcb *tpcb, struct pbuf *p, err_t err) {
    LWIP_UNUSED_ARG(err);
    if (p == NULL) {
        if (g_callbacks.on_tcp_recv != NULL && arg != NULL) {
            g_callbacks.on_tcp_recv(g_callbacks.user_data, arg, NULL, 0);
        }
        return ERR_OK;
    }

    uint16_t tot = p->tot_len;
    if (g_callbacks.on_tcp_recv != NULL && arg != NULL) {
        if (p->next == NULL) {
            g_callbacks.on_tcp_recv(g_callbacks.user_data, arg, (const uint8_t *)p->payload, p->len);
        } else {
            uint8_t *flat = (uint8_t *)malloc(tot);
            if (flat != NULL) {
                pbuf_copy_partial(p, flat, tot, 0);
                g_callbacks.on_tcp_recv(g_callbacks.user_data, arg, flat, tot);
                free(flat);
            }
        }
    }
    tcp_recved(tpcb, tot);
    pbuf_free(p);
    return ERR_OK;
}

static err_t shim_tcp_sent(void *arg, struct tcp_pcb *tpcb, u16_t len) {
    LWIP_UNUSED_ARG(tpcb);
    if (g_callbacks.on_tcp_sent != NULL && arg != NULL) {
        g_callbacks.on_tcp_sent(g_callbacks.user_data, arg, len);
    }
    return ERR_OK;
}

static void shim_tcp_err(void *arg, err_t err) {
    if (g_callbacks.on_tcp_err != NULL && arg != NULL) {
        g_callbacks.on_tcp_err(g_callbacks.user_data, arg, (int8_t)err);
    }
}

static err_t shim_tcp_accept(void *arg, struct tcp_pcb *newpcb, err_t err) {
    LWIP_UNUSED_ARG(arg);
    if (err != ERR_OK || newpcb == NULL || g_callbacks.on_tcp_accept == NULL) {
        if (newpcb != NULL) {
            tcp_abort(newpcb);
        }
        return ERR_ABRT;
    }

    uint8_t src_ip[16] = {0};
    uint8_t dst_ip[16] = {0};
    uint8_t src_ver = 4;
    uint8_t dst_ver = 4;
    extract_ip_bytes(&newpcb->remote_ip, src_ip, &src_ver);
    extract_ip_bytes(&newpcb->local_ip, dst_ip, &dst_ver);

    void *conn_ctx = g_callbacks.on_tcp_accept(
        g_callbacks.user_data,
        (void *)newpcb,
        src_ip,
        src_ver,
        newpcb->remote_port,
        dst_ip,
        dst_ver,
        newpcb->local_port
    );
    if (conn_ctx == NULL) {
        tcp_abort(newpcb);
        return ERR_ABRT;
    }

    tcp_arg(newpcb, conn_ctx);
    tcp_recv(newpcb, shim_tcp_recv);
    tcp_sent(newpcb, shim_tcp_sent);
    tcp_err(newpcb, shim_tcp_err);
    newpcb->so_options |= SOF_KEEPALIVE;
#if LWIP_TCP_KEEPALIVE
    newpcb->keep_idle = 60000;
    newpcb->keep_intvl = 15000;
    newpcb->keep_cnt = 4;
#endif
    return ERR_OK;
}

int xb_lwip_init(const xb_lwip_callbacks_t *callbacks, uint16_t mtu) {
    if (callbacks == NULL || callbacks->on_tun_output == NULL || callbacks->on_tcp_accept == NULL) {
        return -1;
    }
    g_callbacks = *callbacks;

    if (!g_lwip_booted) {
        lwip_init();
        g_lwip_booted = 1;
    }

    if (!g_netif_added) {
        ip4_addr_t ip4, mask4, gw4;
        IP4_ADDR(&ip4, 10, 0, 0, 1);
        IP4_ADDR(&mask4, 255, 255, 255, 255);
        IP4_ADDR(&gw4, 10, 0, 0, 1);

        if (netif_add(&g_tun_netif, &ip4, &mask4, &gw4, NULL, tun_netif_init, ip_input) == NULL) {
            return -2;
        }
        ip6_addr_t ip6;
        IP6_ADDR(&ip6, PP_HTONL(0xfdfe0000UL), PP_HTONL(0x00000000UL), PP_HTONL(0x00000000UL), PP_HTONL(0x00000001UL));
        netif_ip6_addr_set(&g_tun_netif, 0, &ip6);
        netif_ip6_addr_set_state(&g_tun_netif, 0, IP6_ADDR_VALID);
#if LWIP_IPV6_ADDRESS_LIFETIMES
        netif_ip6_addr_set_valid_life(&g_tun_netif, 0, IP6_ADDR_LIFE_STATIC);
        netif_ip6_addr_set_pref_life(&g_tun_netif, 0, IP6_ADDR_LIFE_STATIC);
#endif
        netif_set_default(&g_tun_netif);
        netif_set_up(&g_tun_netif);
        netif_set_link_up(&g_tun_netif);
        g_netif_added = 1;
    }

    g_tun_netif.mtu = mtu > 576 ? mtu : 1500;
    g_tun_netif.mtu6 = g_tun_netif.mtu;

    if (g_listen_pcb == NULL) {
        struct tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_ANY);
        if (pcb == NULL) {
            return -3;
        }
        err_t listen_err = ERR_OK;
        g_listen_pcb = tcp_listen_with_backlog_and_err(pcb, 255, &listen_err);
        if (g_listen_pcb == NULL) {
            tcp_close(pcb);
            return -4;
        }
        tcp_accept(g_listen_pcb, shim_tcp_accept);
    }

    return 0;
}

void xb_lwip_shutdown(void) {
    if (g_listen_pcb != NULL) {
        tcp_close(g_listen_pcb);
        g_listen_pcb = NULL;
    }
    memset(&g_callbacks, 0, sizeof(g_callbacks));
}

int xb_lwip_input(const uint8_t *pkt, size_t len) {
    if (!g_netif_added || pkt == NULL || len == 0 || len > 65535) {
        return -1;
    }
    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_POOL);
    if (p == NULL) {
        return -2;
    }
    if (pbuf_take(p, pkt, (u16_t)len) != ERR_OK) {
        pbuf_free(p);
        return -3;
    }
    err_t err = g_tun_netif.input(p, &g_tun_netif);
    if (err != ERR_OK) {
        pbuf_free(p);
        return -4;
    }
    return 0;
}

void xb_lwip_poll_timeouts(void) {
    if (g_lwip_booted) {
        sys_check_timeouts();
    }
}

int xb_lwip_tcp_write(void *pcb, const uint8_t *data, size_t len) {
    if (pcb == NULL || data == NULL || len == 0 || len > 65535) {
        return -1;
    }
    struct tcp_pcb *tpcb = (struct tcp_pcb *)pcb;
    err_t err = tcp_write(tpcb, data, (u16_t)len, TCP_WRITE_FLAG_COPY);
    if (err != ERR_OK) {
        if (err == ERR_MEM) {
            tcp_output(tpcb);
        }
        return (int)err;
    }
    tcp_output(tpcb);
    return 0;
}

void xb_lwip_tcp_recved(void *pcb, uint16_t len) {
    if (pcb != NULL && len > 0) {
        tcp_recved((struct tcp_pcb *)pcb, len);
    }
}

int xb_lwip_tcp_close(void *pcb) {
    if (pcb == NULL) {
        return -1;
    }
    struct tcp_pcb *tpcb = (struct tcp_pcb *)pcb;
    tcp_arg(tpcb, NULL);
    tcp_recv(tpcb, NULL);
    tcp_sent(tpcb, NULL);
    tcp_err(tpcb, NULL);
    err_t err = tcp_close(tpcb);
    if (err != ERR_OK) {
        tcp_abort(tpcb);
        return (int)err;
    }
    return 0;
}

void xb_lwip_tcp_abort(void *pcb) {
    if (pcb != NULL) {
        struct tcp_pcb *tpcb = (struct tcp_pcb *)pcb;
        tcp_arg(tpcb, NULL);
        tcp_recv(tpcb, NULL);
        tcp_sent(tpcb, NULL);
        tcp_err(tpcb, NULL);
        tcp_abort(tpcb);
    }
}

uint16_t xb_lwip_tcp_sndbuf(void *pcb) {
    if (pcb == NULL) {
        return 0;
    }
    return tcp_sndbuf((struct tcp_pcb *)pcb);
}
