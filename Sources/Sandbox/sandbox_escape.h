// sandbox_escape.h
#ifndef sandbox_escape_h
#define sandbox_escape_h

#import <Foundation/Foundation.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

int64_t se_init(const char * _Nonnull target_path);
void se_release(int64_t handle);
bool se_create_symlink(const char * _Nonnull target_path, const char * _Nonnull link_path);
bool se_remove_symlink(const char * _Nonnull link_path);
const char * _Nullable se_get_group(void);
bool se_set_group(const char * _Nonnull group_id);
#ifdef __OBJC__
NSArray<NSString *> * _Nonnull se_find_paths(const char * _Nullable filter, uint64_t max_inode);
#endif

#ifdef __cplusplus
}
#endif

#endif /* sandbox_escape_h */
