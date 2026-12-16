#ifndef kernel_rw_h
#define kernel_rw_h

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KRW_SUCCESS                0
#define KRW_ERR_SERVICE_NOT_FOUND -11
#define KRW_ERR_OPEN_FAILED       -12
#define KRW_ERR_SURFACE_CREATE    -13
#define KRW_ERR_F1_SURFACE        -14
#define KRW_ERR_LOOKUP            -15
#define KRW_ERR_BASE_ADDRESS      -16
#define KRW_ERR_METAL             -17
#define KRW_ERR_NO_KVA_LEAK       -18
#define KRW_ERR_AGX_MAP           -20

typedef struct {
    int (*init)(uint64_t *out_kbase, uint64_t *out_kslide);
    uint64_t (*kread64)(uint64_t kaddr);
    bool (*kwrite64)(uint64_t kaddr, uint64_t value);
    void (*cleanup)(void);
} krw_provider_t;

typedef void (*krw_log_callback_t)(const char *message);

void krw_register_provider(const krw_provider_t *provider);
void krw_set_log_callback(krw_log_callback_t cb);

int krw_init(void);
void krw_cleanup(void);

uint64_t krw_get_kernel_base(void);
uint64_t krw_get_kernel_slide(void);
uint64_t krw_get_agx_va(void);
uint64_t krw_get_agx_span(void);

uint64_t kread64(uint64_t kaddr);
bool kwrite64(uint64_t kaddr, uint64_t value);
uint32_t kread32(uint64_t kaddr);
bool kwrite32(uint64_t kaddr, uint32_t value);

#ifdef __cplusplus
}
#endif

#endif /* kernel_rw_h */
