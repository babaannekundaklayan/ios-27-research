#ifndef FileSystemIntegration_h
#define FileSystemIntegration_h

#include <stdbool.h>
#include <sys/types.h>

bool fsi_sync_directories(const char *src, const char *dst);
bool fsi_set_permissions(const char *path, mode_t mode);
bool fsi_verify_system_paths(const char *dst);

#endif /* FileSystemIntegration_h */