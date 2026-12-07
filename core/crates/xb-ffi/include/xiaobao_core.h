#ifndef XIAOBAO_CORE_H
#define XIAOBAO_CORE_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

const char *xb_core_version(void);
int32_t xb_core_init(const char *ipc_socket_path, const char *config_yaml);
int32_t xb_core_start_vpn(int32_t tun_fd, uint16_t mtu, const char *config_yaml);
int32_t xb_core_stop_vpn(void);
int32_t xb_core_notify_network_change(int32_t network_type, bool has_ipv4, bool has_ipv6);
char *xb_core_get_status_json(void);
void xb_core_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* XIAOBAO_CORE_H */
