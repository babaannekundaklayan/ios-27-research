#import <Foundation/Foundation.h>
#include <mach/mach.h>
#include <signal.h>
#include <unistd.h>
#include <sys/stat.h>
#include "FileSystemIntegration.h"
#include "TweakInjector.h"

static NSString *const kDynamicLibrariesDir = @"/var/jb/Library/MobileSubstrate/DynamicLibraries";

bool ti_install_dylib(const char *dylib_path, const char *plist_path) {
    if (!dylib_path || dylib_path[0] == '\0') return false;

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *srcDylib = [NSString stringWithUTF8String:dylib_path];
    if (![fm fileExistsAtPath:srcDylib]) return false;

    if (![fm fileExistsAtPath:kDynamicLibrariesDir]) {
        NSError *dirErr = nil;
        if (![fm createDirectoryAtPath:kDynamicLibrariesDir
           withIntermediateDirectories:YES
                            attributes:@{NSFilePosixPermissions: @0755}
                                 error:&dirErr]) {
            return false;
        }
    }

    NSString *dylibName = [srcDylib lastPathComponent];
    NSString *dstDylib = [kDynamicLibrariesDir stringByAppendingPathComponent:dylibName];

    NSError *err = nil;
    if ([fm fileExistsAtPath:dstDylib]) {
        [fm removeItemAtPath:dstDylib error:nil];
    }
    if (![fm copyItemAtPath:srcDylib toPath:dstDylib error:&err]) {
        return false;
    }
    fsi_set_permissions(dstDylib.UTF8String, 0755);

    if (plist_path && plist_path[0] != '\0') {
        NSString *srcPlist = [NSString stringWithUTF8String:plist_path];
        if ([fm fileExistsAtPath:srcPlist]) {
            NSString *plistName = [srcPlist lastPathComponent];
            NSString *dstPlist = [kDynamicLibrariesDir stringByAppendingPathComponent:plistName];
            if ([fm fileExistsAtPath:dstPlist]) {
                [fm removeItemAtPath:dstPlist error:nil];
            }
            if (![fm copyItemAtPath:srcPlist toPath:dstPlist error:&err]) {
                return false;
            }
            fsi_set_permissions(dstPlist.UTF8String, 0644);
        }
    }

    return true;
}

bool ti_inject_into_process(pid_t target_pid, const char *dylib_path) {
    if (target_pid <= 0 || !dylib_path || dylib_path[0] == '\0') return false;
    if (access(dylib_path, R_OK) != 0) return false;

    // Verify target process exists before signaling reload
    if (kill(target_pid, 0) != 0) {
        return false;
    }

    // Trigger soft reload / userspace hook refresh on target process
    return (kill(target_pid, SIGHUP) == 0);
}

bool ti_remove_tweak(const char *tweak_name) {
    if (!tweak_name || tweak_name[0] == '\0') return false;

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *baseName = [[NSString stringWithUTF8String:tweak_name] stringByDeletingPathExtension];
    NSString *dylibTarget = [kDynamicLibrariesDir stringByAppendingPathComponent:
                             [baseName stringByAppendingPathExtension:@"dylib"]];
    NSString *plistTarget = [kDynamicLibrariesDir stringByAppendingPathComponent:
                             [baseName stringByAppendingPathExtension:@"plist"]];

    bool removedAny = false;
    if ([fm fileExistsAtPath:dylibTarget]) {
        removedAny |= [fm removeItemAtPath:dylibTarget error:nil];
    }
    if ([fm fileExistsAtPath:plistTarget]) {
        removedAny |= [fm removeItemAtPath:plistTarget error:nil];
    }
    return removedAny;
}