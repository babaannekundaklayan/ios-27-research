#ifndef PerformanceOptimization_h
#define PerformanceOptimization_h

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void po_reset_metrics(void);
void po_begin_timer(const char *name);
double po_end_timer_ms(const char *name);
uint64_t po_get_resident_memory_bytes(void);

#ifdef __cplusplus
}
#endif

#endif /* PerformanceOptimization_h */
