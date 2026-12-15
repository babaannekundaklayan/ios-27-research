#import <Foundation/Foundation.h>
#include <sys/mount.h>
#include <limits.h>
#include <string.h>
#include "fsgetpath.h"

extern ssize_t fsgetpath(void *buf, size_t bufsize, fsid_t *fsid, uint64_t objid);

NSArray<NSString *> *se_find_paths(const char *filter, uint64_t max_inode) {
    if (filter == NULL || filter[0] == '\0' || max_inode < 1) return nil;

    NSString *dir = [NSString stringWithUTF8String:filter];
    while (dir.length > 1 && [dir hasSuffix:@"/"]) {
        dir = [dir substringToIndex:dir.length - 1];
    }

    struct statfs sfs;
    if (statfs(dir.fileSystemRepresentation, &sfs) != 0) return nil;
    fsid_t fsid = sfs.f_fsid;

    char prefix[PATH_MAX];
    if (![dir getFileSystemRepresentation:prefix maxLength:sizeof(prefix)]) return nil;
    size_t prefix_length = strlen(prefix);
    if (prefix_length == 1 && prefix[0] == '/') prefix_length = 0;

    NSFileManager *files = [NSFileManager defaultManager];
    NSMutableArray<NSString *> *result = [NSMutableArray array];
    char buffer[PATH_MAX];

    for (uint64_t inode = 1; inode <= max_inode; inode++) {
        ssize_t n = fsgetpath(buffer, sizeof(buffer), &fsid, inode);
        if (n <= 0) continue;

        if (strncmp(buffer, prefix, prefix_length) != 0) continue;
        if (buffer[prefix_length] != '/') continue;
        if (strchr(buffer + prefix_length + 1, '/')) continue;

        NSString *string = [files stringWithFileSystemRepresentation:buffer length:strlen(buffer)];
        if (string.length > 0 && ![result containsObject:string]) {
            [result addObject:string];
        }
    }

    return result.count > 0 ? [result copy] : nil;
}

uint64_t se_get_max_inode(const char *path) {
    struct statfs sfs;
    if (statfs(path, &sfs) == 0 && sfs.f_files > 0) {
        return sfs.f_files;
    }
    return 1024;
}

fsid_t se_get_fsid(const char *path) {
    struct statfs sfs;
    if (statfs(path, &sfs) == 0) {
        return sfs.f_fsid;
    }
    return (fsid_t){{0, 0}};
}

bool se_path_exists(const char *path, uint64_t max_inode) {
    struct statfs sfs;
    if (statfs(path, &sfs) != 0) return false;

    fsid_t fsid = sfs.f_fsid;
    char buffer[PATH_MAX];

    for (uint64_t inode = 1; inode <= max_inode; inode++) {
        ssize_t n = fsgetpath(buffer, sizeof(buffer), &fsid, inode);
        if (n > 0 && strcmp(path, buffer) == 0) return true;
    }

    return false;
}