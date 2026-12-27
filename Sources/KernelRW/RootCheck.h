#ifndef RootCheck_h
#define RootCheck_h

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

int elevate_to_root(uint64_t proc_addr);
bool verify_root_privileges(void);

#ifdef __cplusplus
}
#endif

#endif /* RootCheck_h */
