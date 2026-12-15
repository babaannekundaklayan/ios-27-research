#ifndef RootCheck_h
#define RootCheck_h

#include <stdint.h>
#include <stdbool.h>

int elevate_to_root(uint64_t proc_addr);
bool verify_root_privileges(void);

#endif /* RootCheck_h */