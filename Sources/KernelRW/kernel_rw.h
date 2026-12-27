#ifndef KERNEL_RW_H
#define KERNEL_RW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __OBJC__
#import <Foundation/Foundation.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct krw_provider {
    const char *name;
    void *ctx;
    int (*init)(void *ctx);
    void (*cleanup)(void *ctx);
    int (*kread)(void *ctx, uint64_t kaddr, void *uaddr, size_t size);
    int (*kwrite)(void *ctx, uint64_t kaddr, const void *uaddr, size_t size);
    int (*physread)(void *ctx, uint64_t paddr, void *uaddr, size_t size);
    int (*physwrite)(void *ctx, uint64_t paddr, const void *uaddr, size_t size);
    uint64_t (*get_kbase)(void *ctx);
    uint64_t (*get_kslide)(void *ctx);
} krw_provider_t;

const char *krw_observer_last_error(void);
void krw_observer_register_provider(const krw_provider_t *provider);
int krw_observer_init(void);
bool krw_observer_is_ready(void);
const char *krw_observer_active_backend_name(void);
bool krw_observer_probe_transport_status(char *status_buf, size_t status_buf_len);
void krw_observer_cleanup(void);

int krw_observer_read(uint64_t kaddr, void *uaddr, size_t size);
int krw_observer_write(uint64_t kaddr, const void *uaddr, size_t size);
int krw_observer_read_phys(uint64_t paddr, void *uaddr, size_t size);
int krw_observer_write_phys(uint64_t paddr, const void *uaddr, size_t size);

uint64_t krw_observer_get_kernel_base(void);
uint64_t krw_observer_get_kernel_slide(void);
uint64_t krw_observer_read64(uint64_t kaddr);
uint32_t krw_observer_read32(uint64_t kaddr);
bool krw_observer_write64(uint64_t kaddr, uint64_t value);
bool krw_observer_write32(uint64_t kaddr, uint32_t value);

#ifdef __OBJC__
NSArray<NSString *> *krw_observer_run_audit_suite(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* KERNEL_RW_H */
