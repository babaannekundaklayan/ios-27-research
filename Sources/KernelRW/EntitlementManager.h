#ifndef entitlement_manager_h
#define entitlement_manager_h

#include <stdint.h>
#include <stdbool.h>

bool em_inject_entitlements(uint64_t proc_addr, const char *plist_xml);
bool em_expand_sandbox_boundaries(uint64_t proc_addr);
bool em_verify_fs_access(const char *test_path);

#endif /* entitlement_manager_h */