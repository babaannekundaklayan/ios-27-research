#ifndef RootfsManager_h
#define RootfsManager_h

#include <stdbool.h>

bool rf_mount_rootless_env(void);
bool rf_link_jb_root(const char *preboot_target);
bool rf_verify_write_access(const char *target_dir);
void rf_cleanup_mounts(void);

#endif /* RootfsManager_h */