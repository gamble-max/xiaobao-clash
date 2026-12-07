#ifndef XB_LWIP_SHIM_H
#define XB_LWIP_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct xb_lwip_callbacks {
    void *user_data;
    void (*on_tun_output)(void *user_data, const uint8_t *pkt, size_t len);
    void *(*on_tcp_accept)(
        void *user_data,
        void *pcb,
        const uint8_t *src_ip,
        uint8_t src_ver,
        uint16_t src_port,
        const uint8_t *dst_ip,
        uint8_t dst_ver,
        uint16_t dst_port
    );
    void (*on_tcp_recv)(void *user_data, void *conn_ctx, const uint8_t *data, size_t len);
    void (*on_tcp_sent)(void *user_data, void *conn_ctx, uint16_t acked_len);
    void (*on_tcp_err)(void *user_data, void *conn_ctx, int8_t err);
} xb_lwip_callbacks_t;

int xb_lwip_init(const xb_lwip_callbacks_t *callbacks, uint16_t mtu);
void xb_lwip_shutdown(void);
int xb_lwip_input(const uint8_t *pkt, size_t len);
void xb_lwip_poll_timeouts(void);
int xb_lwip_tcp_write(void *pcb, const uint8_t *data, size_t len);
void xb_lwip_tcp_recved(void *pcb, uint16_t len);
int xb_lwip_tcp_close(void *pcb);
void xb_lwip_tcp_abort(void *pcb);
uint16_t xb_lwip_tcp_sndbuf(void *pcb);

#ifdef __cplusplus
}
#endif

#endif /* XB_LWIP_SHIM_H */
