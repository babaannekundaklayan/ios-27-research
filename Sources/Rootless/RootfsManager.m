#import <Foundation/Foundation.h>
#include <unistd.h>
#include <sys/stat.h>
#include <string.h>
#include "RootfsManager.h"

static NSString *gActivePrebootJbPath = nil;
static NSString *const kJbRootSymlink = @"/var/jb";
static NSString *const kPrebootBase = @"/private/preboot";

static NSString *find_active_preboot_uuid_dir(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *err = nil;
    NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:kPrebootBase error:&err];
    if (!items) return nil;

    for (NSString *entry in items) {
        // Active boot UUID directories in /private/preboot are 36-char UUIDs or 96-char hex hashes
        if (entry.length >= 36) {
            NSString *candidate = [kPrebootBase stringByAppendingPathComponent:entry];
            BOOL isDir = NO;
            if ([fm fileExistsAtPath:candidate isDirectory:&isDir] && isDir) {
                return candidate;
            }
        }
    }
    return nil;
}

bool rf_mount_rootless_env(void) {
    NSString *uuidDir = find_active_preboot_uuid_dir();
    if (!uuidDir) {
        NSLog(@"[RootfsManager] could not locate active preboot UUID directory");
        return false;
    }

    NSString *jbTarget = [uuidDir stringByAppendingPathComponent:@"jb"];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *err = nil;

    if (![fm fileExistsAtPath:jbTarget]) {
        if (![fm createDirectoryAtPath:jbTarget
           withIntermediateDirectories:YES
                            attributes:@{NSFilePosixPermissions: @0755}
                                 error:&err]) {
            NSLog(@"[RootfsManager] failed to create %@: %@", jbTarget, err);
            return false;
        }
    }

    gActivePrebootJbPath = [jbTarget copy];
    return rf_link_jb_root(jbTarget.UTF8String);
}

bool rf_link_jb_root(const char *preboot_target) {
    if (!preboot_target || preboot_target[0] == '\0') return false;

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *targetStr = [NSString stringWithUTF8String:preboot_target];
    NSError *err = nil;

    // Remove existing /var/jb symlink or stale directory if present
    NSDictionary *attrs = [fm attributesOfItemAtPath:kJbRootSymlink error:nil];
    if (attrs) {
        [fm removeItemAtPath:kJbRootSymlink error:nil];
    }

    if (![fm createSymbolicLinkAtPath:kJbRootSymlink
                  withDestinationPath:targetStr
                                error:&err]) {
        NSLog(@"[RootfsManager] failed to link /var/jb -> %@: %@", targetStr, err);
        return false;
    }

    gActivePrebootJbPath = [targetStr copy];
    return rf_verify_write_access(kJbRootSymlink.UTF8String);
}

bool rf_verify_write_access(const char *target_dir) {
    if (!target_dir || target_dir[0] == '\0') return false;
    if (access(target_dir, R_OK | W_OK | X_OK) != 0) return false;

    NSString *dirStr = [NSString stringWithUTF8String:target_dir];
    NSString *probeFile = [dirStr stringByAppendingPathComponent:@".rf_write_probe"];
    NSData *payload = [@"ok" dataUsingEncoding:NSUTF8StringEncoding];

    if (![payload writeToFile:probeFile atomically:YES]) {
        return false;
    }

    [[NSFileManager defaultManager] removeItemAtPath:probeFile error:nil];
    return true;
}

void rf_cleanup_mounts(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSDictionary *attrs = [fm attributesOfItemAtPath:kJbRootSymlink error:nil];
    if ([attrs[NSFileType] isEqualToString:NSFileTypeSymbolicLink]) {
        [fm removeItemAtPath:kJbRootSymlink error:nil];
    }
    gActivePrebootJbPath = nil;
}