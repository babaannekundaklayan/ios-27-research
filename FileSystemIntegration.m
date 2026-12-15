#import <Foundation/Foundation.h>
#include <sys/stat.h>
#include <unistd.h>
#include "FileSystemIntegration.h"

bool fsi_sync_directories(const char *src, const char *dst) {
    if (!src || !dst || src[0] == '\0' || dst[0] == '\0') return false;

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *srcPath = [NSString stringWithUTF8String:src];
    NSString *dstPath = [NSString stringWithUTF8String:dst];

    BOOL srcIsDir = NO;
    if (![fm fileExistsAtPath:srcPath isDirectory:&srcIsDir] || !srcIsDir) {
        return false;
    }

    NSError *err = nil;
    if (![fm fileExistsAtPath:dstPath]) {
        if (![fm createDirectoryAtPath:dstPath
           withIntermediateDirectories:YES
                            attributes:@{NSFilePosixPermissions: @0755}
                                 error:&err]) {
            return false;
        }
    }

    NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:srcPath error:&err];
    if (!items) return false;

    for (NSString *item in items) {
        NSString *sItem = [srcPath stringByAppendingPathComponent:item];
        NSString *dItem = [dstPath stringByAppendingPathComponent:item];
        if ([fm fileExistsAtPath:dItem]) {
            [fm removeItemAtPath:dItem error:nil];
        }
        if (![fm copyItemAtPath:sItem toPath:dItem error:&err]) {
            return false;
        }
    }

    return true;
}

bool fsi_set_permissions(const char *path, mode_t mode) {
    if (!path || path[0] == '\0') return false;
    return (chmod(path, mode) == 0);
}

bool fsi_verify_system_paths(const char *dst) {
    NSString *base = (dst && dst[0] != '\0')
        ? [NSString stringWithUTF8String:dst]
        : @"/var/jb";

    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray<NSString *> *required = @[
        @"bin",
        @"usr/lib",
        @"Library/MobileSubstrate/DynamicLibraries"
    ];

    for (NSString *sub in required) {
        NSString *full = [base stringByAppendingPathComponent:sub];
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:full isDirectory:&isDir] || !isDir) {
            return false;
        }
    }

    return true;
}