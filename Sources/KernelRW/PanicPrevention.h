#ifndef panic_prevention_h
#define panic_prevention_h

#include <stdint.h>
#include <stdbool.h>

bool pp_validate_kernel_address(uint64_t kaddr);
bool pp_validate_gpu_offset(int64_t delta);
bool pp_acquire_execution_lock(void);
void pp_release_execution_lock(void);
void pp_safe_cleanup(void);

#endif /* panic_prevention_h */
