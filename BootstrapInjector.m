#import <Foundation/Foundation.h>
#include <spawn.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <unistd.h>
#include "RootfsManager.h"
#include "BootstrapInjector.h"

extern char **environ;
static NSString *const kJbBaseDir = @"/var/jb";

bool bi_prepare_jb_environment(void) {
    if (!rf_mount_rootless_env()) {
        return false;
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray<NSString *> *subdirs = @[
        @"bin",
        @"usr/bin",
        @"usr/lib",
        @"etc",
        @"var/log",
        @"Library/MobileSubstrate/DynamicLibraries"
    ];

    NSDictionary *attrs = @{NSFilePosixPermissions: @0755};
    for (NSString *sub in subdirs) {
        NSString *fullPath = [kJbBaseDir stringByAppendingPathComponent:sub];
        if (![fm fileExistsAtPath:fullPath]) {
            NSError *err = nil;
            if (![fm createDirectoryAtPath:fullPath
               withIntermediateDirectories:YES
                                attributes:attrs
                                     error:&err]) {
                NSLog(@"[BootstrapInjector] failed to create %@: %@", fullPath, err);
                return false;
            }
        }
    }

    return true;
}

bool bi_extract_bootstrap(const char *tar_path, const char *dest_dir) {
    if (!tar_path || tar_path[0] == '\0') return false;
    const char *target = (dest_dir && dest_dir[0] != '\0') ? dest_dir : kJbBaseDir.UTF8String;

    if (access(tar_path, R_OK) != 0) {
        NSLog(@"[BootstrapInjector] bootstrap archive not readable: %s", tar_path);
        return false;
    }

    const char *tarBin = "/usr/bin/tar";
    if (access(tarBin, X_OK) != 0) {
        tarBin = "/var/jb/usr/bin/tar";
    }

    pid_t pid = 0;
    const char *argv[] = {
        "tar",
        "-xf",
        tar_path,
        "-C",
        target,
        "--preserve-permissions",
        NULL
    };

    int rc = posix_spawn(&pid, tarBin, NULL, NULL, (char *const *)argv, environ);
    if (rc != 0) {
        NSLog(@"[BootstrapInjector] posix_spawn failed: %d", rc);
        return false;
    }

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        return false;
    }

    return (WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

bool bi_verify_bootstrap_integrity(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray<NSString *> *required = @[
        @"/var/jb/bin",
        @"/var/jb/usr/lib",
        @"/var/jb/Library/MobileSubstrate/DynamicLibraries"
    ];

    for (NSString *path in required) {
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:path isDirectory:&isDir] || !isDir) {
            return false;
        }
        if (access(path.UTF8String, R_OK | X_OK) != 0) {
            return false;
        }
    }

    return true;
}