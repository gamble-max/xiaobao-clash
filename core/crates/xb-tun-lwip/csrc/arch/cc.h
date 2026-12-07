#ifndef XB_LWIP_ARCH_CC_H
#define XB_LWIP_ARCH_CC_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define LWIP_TIMEVAL_PRIVATE 0
#define LWIP_RAND() ((uint32_t)rand())

#ifndef XB_LWIP_NDEBUG
#define LWIP_PLATFORM_DIAG(x) do { (void)0; } while (0)
#else
#define LWIP_PLATFORM_DIAG(x) do { printf x; } while (0)
#endif

#ifdef __ANDROID__
#include <android/log.h>
#define LWIP_PLATFORM_ASSERT(x)                                                                 \
    do {                                                                                        \
        __android_log_print(ANDROID_LOG_FATAL, "XiaobaoLwIP", "lwIP assert \"%s\" at %s:%d", x, \
                            __FILE__, __LINE__);                                                \
        abort();                                                                                \
    } while (0)
#else
#define LWIP_PLATFORM_ASSERT(x)                                                  \
    do {                                                                         \
        fprintf(stderr, "lwIP assert \"%s\" at %s:%d\n", x, __FILE__, __LINE__); \
        fflush(stderr);                                                          \
        abort();                                                                 \
    } while (0)
#endif

#endif /* XB_LWIP_ARCH_CC_H */
