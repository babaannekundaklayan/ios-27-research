#ifndef PerformanceOptimization_h
#define PerformanceOptimization_h

#include <stdint.h>
#include <stdbool.h>

void po_begin_timer(const char *stage_name);
double po_end_timer_ms(const char *stage_name);
uint64_t po_get_resident_memory_bytes(void);
void po_reset_metrics(void);

#endif /* PerformanceOptimization_h */