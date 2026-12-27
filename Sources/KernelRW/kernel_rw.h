// kernel_rw_3.h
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

typedef void (*krw_log_callback_t)(const char * _Nullable message);

typedef struct krw_provider {
    const char * _Nullable name;
    void * _Nullable ctx;
    int (* _Nullable init)(void * _Nullable ctx);
    void (* _Nullable cleanup)(void * _Nullable ctx);
    int (* _Nullable kread)(void * _Nullable ctx, uint64_t kaddr, void * _Nonnull uaddr, size_t size);
    int (* _Nullable kwrite)(void * _Nullable ctx, uint64_t kaddr, const void * _Nonnull uaddr, size_t size);
    int (* _Nullable physread)(void * _Nullable ctx, uint64_t paddr, void * _Nonnull uaddr, size_t size);
    int (* _Nullable physwrite)(void * _Nullable ctx, uint64_t paddr, const void * _Nonnull uaddr, size_t size);
    uint64_t (* _Nullable get_kbase)(void * _Nullable ctx);
    uint64_t (* _Nullable get_kslide)(void * _Nullable ctx);
} krw_provider_t;

const char * _Nonnull krw_observer_last_error(void);
void krw_observer_register_provider(const krw_provider_t * _Nullable provider);
int krw_observer_init(void);
bool krw_observer_is_ready(void);
const char * _Nonnull krw_observer_active_backend_name(void);
bool krw_observer_probe_transport_status(char * _Nullable status_buf, size_t status_buf_len);
void krw_observer_cleanup(void);

int krw_observer_read(uint64_t kaddr, void * _Nonnull uaddr, size_t size);
int krw_observer_write(uint64_t kaddr, const void * _Nonnull uaddr, size_t size);
int krw_observer_read_phys(uint64_t paddr, void * _Nonnull uaddr, size_t size);
int krw_observer_write_phys(uint64_t paddr, const void * _Nonnull uaddr, size_t size);

uint64_t krw_observer_get_kernel_base(void);
uint64_t krw_observer_get_kernel_slide(void);
uint64_t krw_observer_read64(uint64_t kaddr);
uint32_t krw_observer_read32(uint64_t kaddr);
bool krw_observer_write64(uint64_t kaddr, uint64_t value);
bool krw_observer_write32(uint64_t kaddr, uint32_t value);

/* CoreEngine & RootCheck uyumluluk katmanı */
void krw_set_log_callback(krw_log_callback_t _Nullable cb);
int krw_init(void);
int krw_deinit(void);
int krw_kreadbuf(uint64_t address, void * _Nonnull output, size_t size);
int krw_kwritebuf(uint64_t address, const void * _Nonnull input, size_t size);
uint64_t krw_get_agx_va(void);
uint64_t krw_get_agx_span(void);
uint64_t krw_get_kernel_base(void);
uint64_t kread64(uint64_t va);
uint32_t kread32(uint64_t va);
int kwrite32(uint64_t va, uint32_t val);
void krw_cleanup(void);

#ifdef __OBJC__
NSArray<NSString *> * _Nonnull krw_observer_run_audit_suite(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* KERNEL_RW_H */
