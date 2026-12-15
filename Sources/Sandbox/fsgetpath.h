#ifndef fsgetpath_h
#define fsgetpath_h

#import <Foundation/Foundation.h>
#include <stdint.h>
#include <stdbool.h>
#include <sys/mount.h>

NSArray<NSString *> *se_find_paths(const char *filter, uint64_t max_inode);
uint64_t se_get_max_inode(const char *path);
fsid_t se_get_fsid(const char *path);
bool se_path_exists(const char *path, uint64_t max_inode);

#endif /* fsgetpath_h */