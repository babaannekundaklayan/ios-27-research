#ifndef sandbox_escape_h
#define sandbox_escape_h

#import <Foundation/Foundation.h>
#include <stdint.h>
#include <stdbool.h>

int64_t se_init(const char *target_path);
void se_release(int64_t handle);
bool se_create_symlink(const char *target_path, const char *link_path);
bool se_remove_symlink(const char *link_path);
const char *se_get_group(void);
bool se_set_group(const char *group_id);
NSArray<NSString *> *se_find_paths(const char *filter, uint64_t max_inode);

#endif /* sandbox_escape_h */
