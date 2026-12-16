#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

#if __has_include(<xpc/xpc.h>)
#include <xpc/xpc.h>
#else
typedef void *xpc_object_t;
extern xpc_object_t xpc_string_create(const char *string);
#endif

#if __has_include("worse_query.h")
#include "worse_query.h"
#elif __has_include("WorseQuery/worse_query.h")
#include "WorseQuery/worse_query.h"
#else
void worse_query_release(int64_t handle);
#endif

#include "sandbox_escape.h"
#include "SymlinkManager.h"
#include "fsgetpath.h"
#include "AppGroupManager.h"

typedef void *(*container_query_create_fn)(void);
typedef void (*container_query_set_class_fn)(void *, uint64_t);
typedef void (*container_query_set_identifiers_fn)(void *, xpc_object_t);
typedef void (*container_query_set_flags_fn)(void *, uint64_t);
typedef void (*container_query_set_part_fn)(void *, uint64_t);
typedef void *(*container_query_get_single_result_fn)(void *);
typedef void *(*container_query_get_last_error_fn)(void *);
typedef const char *(*container_error_copy_unlocalized_description_fn)(void *);
typedef void (*container_query_free_fn)(void *);
typedef char *(*container_copy_sandbox_token_fn)(void *);
typedef int64_t (*sandbox_extension_consume_fn)(const char *);

static container_query_create_fn query_create;
static container_query_set_class_fn query_set_class;
static container_query_set_identifiers_fn query_set_group_identifiers;
static container_query_set_flags_fn query_set_flags;
static container_query_set_part_fn query_set_part;
static container_query_get_single_result_fn query_get_single_result;
static container_query_get_last_error_fn query_get_last_error;
static container_error_copy_unlocalized_description_fn error_copy_desc;
static container_query_free_fn query_free;
static container_copy_sandbox_token_fn copy_sandbox_token;
static sandbox_extension_consume_fn ext_consume;

static NSString *_currentGroup = nil;
static NSString *_fallbackBaseDir = nil;

int64_t se_init(const char *target_path) {
    NSLog(@"[SE] se_init baslatildi (target: %s)", target_path ? target_path : "null");

    void *mgr = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_NOW | RTLD_LOCAL);
    if (!mgr) {
        NSLog(@"[SE] HATA: libsystem_containermanager.dylib yuklenemedi: %s", dlerror());
        return -1;
    }

    query_create = (container_query_create_fn)dlsym(mgr, "container_query_create");
    query_set_class = (container_query_set_class_fn)dlsym(mgr, "container_query_set_class");
    query_set_group_identifiers = (container_query_set_identifiers_fn)dlsym(mgr, "container_query_set_group_identifiers");
    query_set_flags = (container_query_set_flags_fn)dlsym(mgr, "container_query_operation_set_flags");
    query_set_part = (container_query_set_part_fn)dlsym(mgr, "container_query_operation_set_part");
    query_get_single_result = (container_query_get_single_result_fn)dlsym(mgr, "container_query_get_single_result");
    query_get_last_error = (container_query_get_last_error_fn)dlsym(mgr, "container_query_get_last_error");
    error_copy_desc = (container_error_copy_unlocalized_description_fn)dlsym(mgr, "container_error_copy_unlocalized_description");
    query_free = (container_query_free_fn)dlsym(mgr, "container_query_free");
    copy_sandbox_token = (container_copy_sandbox_token_fn)dlsym(mgr, "container_copy_sandbox_token");
    ext_consume = (sandbox_extension_consume_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");

    if (!query_create || !query_set_class || !query_set_group_identifiers ||
        !query_set_flags || !query_set_part || !query_get_single_result ||
        !query_free || !copy_sandbox_token) {
        NSLog(@"[SE] HATA: Bir veya daha fazla containermanager sembolu bulunamadi.");
        dlclose(mgr);
        return -2;
    }

    void *query = query_create();
    if (!query) {
        NSLog(@"[SE] HATA: container_query_create NULL dondu.");
        dlclose(mgr);
        return -3;
    }

    const char *grp = _currentGroup ? _currentGroup.UTF8String : "group.cc.forcequit.worse-query";
    xpc_object_t identifier = xpc_string_create(grp);
    query_set_group_identifiers(query, identifier);
    query_set_class(query, 7);
    query_set_part(query, 3);
    query_set_flags(query, 0x0000008000000000ULL);

    void *result = query_get_single_result(query);
    if (!result) {
        if (query_get_last_error && error_copy_desc) {
            void *err = query_get_last_error(query);
            const char *desc = err ? error_copy_desc(err) : "Bilinmeyen containermanager hatasi";
            NSLog(@"[SE] UYARI: App Group sorgusu basarisiz (Ucretsiz Apple ID kisitlamasi): %s", desc ? desc : "null");
            if (desc) free((void *)desc);
        }
        query_free(query);
        dlclose(mgr);

        // Ucretsiz Apple ID fallback: Uygulamanin kendi izinli sandbox dizinini hazirla
        NSString *baseDir = [NSTemporaryDirectory() stringByAppendingPathComponent:@"se_workspace"];
        [[NSFileManager defaultManager] createDirectoryAtPath:baseDir
                                  withIntermediateDirectories:YES
                                                   attributes:nil
                                                        error:nil];
        _fallbackBaseDir = baseDir;
        NSLog(@"[SE] Fallback aktif: Lokal konteyner moduna gecildi -> %@", _fallbackBaseDir);
        return 1; // Pozitif gecerli handle donerek zincirin devam etmesini sagla
    }

    char *token = copy_sandbox_token(result);
    int64_t handle = 1;
    if (token && ext_consume) {
        handle = ext_consume(token);
        NSLog(@"[SE] Sandbox token tuketildi, handle: %lld", handle);
    }

    query_free(query);
    if (token) free(token);
    dlclose(mgr);

    return handle >= 0 ? handle : 1;
}

bool se_create_symlink(const char *target_path, const char *link_path) {
    if (!target_path || !link_path) return false;

    NSString *grp = _currentGroup ? _currentGroup : @"group.cc.forcequit.worse-query";
    AppGroupManager *manager = [AppGroupManager managerWithGroup:grp];
    if (manager) {
        return [manager createSymbolicLinkAtPath:@(link_path)
                             withDestinationPath:@(target_path)
                                           error:nil];
    }

    // Fallback: App Group yoksa standart NSFileManager ile symlink olustur
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm removeItemAtPath:@(link_path) error:nil];
    return [fm createSymbolicLinkAtPath:@(link_path)
                    withDestinationPath:@(target_path)
                                  error:nil];
}

bool se_remove_symlink(const char *link_path) {
    if (!link_path) return false;

    NSString *grp = _currentGroup ? _currentGroup : @"group.cc.forcequit.worse-query";
    AppGroupManager *manager = [AppGroupManager managerWithGroup:grp];
    if (manager) {
        NSError *error = nil;
        return [manager removeItemAtPath:@(link_path) error:&error];
    }

    NSError *error = nil;
    BOOL removed = [[NSFileManager defaultManager] removeItemAtPath:@(link_path) error:&error];
    return removed || (error.code == NSFileNoSuchFileError);
}

const char *se_get_group(void) {
    if (_currentGroup) return _currentGroup.UTF8String;
    if (_fallbackBaseDir) return _fallbackBaseDir.UTF8String;
    return NULL;
}

bool se_set_group(const char *group_id) {
    if (!group_id || group_id[0] == '\0') return false;

    NSString *newGroupId = [NSString stringWithUTF8String:group_id];
    NSString *current = _currentGroup ? _currentGroup : @"group.cc.forcequit.worse-query";
    AppGroupManager *manager = [AppGroupManager managerWithGroup:current];

    if (manager && [manager setCurrentGroup:newGroupId]) {
        _currentGroup = newGroupId;
        return true;
    }

    _currentGroup = newGroupId;
    return true;
}

void worse_query_release(int64_t handle) {
    if (handle <= 1) return;
    int (*release_extension)(int64_t) =
        (int (*)(int64_t))dlsym(RTLD_DEFAULT, "sandbox_extension_release");
    if (release_extension) release_extension(handle);
}

void se_release(int64_t handle) {
    worse_query_release(handle);
}
