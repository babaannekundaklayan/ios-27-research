#ifndef kernel_rw_h
#define kernel_rw_h

#include <stdint.h>
#include <stdbool.h>

int krw_init(void);
uint64_t krw_get_agx_va(void);
uint64_t krw_get_agx_span(void);
uint32_t kread32(uint64_t kaddr);
bool kwrite32(uint64_t kaddr, uint32_t value);
uint64_t kread64(uint64_t kaddr);
bool kwrite64(uint64_t kaddr, uint64_t value);
void krw_cleanup(void);

#endif /* kernel_rw_h */