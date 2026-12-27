#import <Foundation/Foundation.h>
#include <sys/mount.h>
#include <sys/fsgetpath.h>
#include <limits.h>
#include <string.h>
#include "fsgetpath.h"

uint64_t se_get_max_inode(const char *path) {
    struct statfs sfs;
    if (path && statfs(path, &sfs) == 0 && sfs.f_files > 0) {
        return sfs.f_files;
    }
    return 1024;
}

fsid_t se_get_fsid(const char *path) {
    struct statfs sfs;
    if (path && statfs(path, &sfs) == 0) {
        return sfs.f_fsid;
    }
    return (fsid_t){{0, 0}};
}

bool se_path_exists(const char *path, uint64_t max_inode) {
    if (!path) return false;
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
