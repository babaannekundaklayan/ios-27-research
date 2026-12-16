#ifndef kernel_rw_h
#define kernel_rw_h

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define KRW_SUCCESS               0
#define KRW_ERR_SERVICE_NOT_FOUND -10
#define KRW_ERR_OPEN_FAILED       -11
#define KRW_ERR_SURFACE_CREATE    -12
#define KRW_ERR_F1_SURFACE        -13
#define KRW_ERR_LOOKUP            -14
#define KRW_ERR_BASE_ADDRESS      -15
#define KRW_ERR_METAL             -16
#define KRW_ERR_AGX_MAP           -17
#define KRW_ERR_NO_KVA_LEAK       -18  // GPUVA eşlendi ama KVA sızıntısı yok
#define KRW_ERR_INVALID_MAGIC     -19  // KVA okundu ama Mach-O 0xfeedfacf doğrulanamadı

typedef struct {
    const char *name;
    int (*init)(uint64_t *out_kva_base, uint64_t *out_kslide);
    uint64_t (*kread64)(uint64_t kaddr);
    bool (*kwrite64)(uint64_t kaddr, uint64_t value);
    void (*cleanup)(void);
} krw_provider_t;

void krw_register_provider(const krw_provider_t *provider);
int krw_init(void);
void krw_cleanup(void);

uint64_t krw_get_agx_va(void);     // Geriye dönük uyumluluk için KVA tabanını döndürür
uint64_t krw_get_kernel_base(void);
uint64_t krw_get_kernel_slide(void);
uint64_t krw_get_agx_span(void);

uint32_t kread32(uint64_t kaddr);
bool kwrite32(uint64_t kaddr, uint32_t value);
uint64_t kread64(uint64_t kaddr);
bool kwrite64(uint64_t kaddr, uint64_t value);

#endif /* kernel_rw_h */
