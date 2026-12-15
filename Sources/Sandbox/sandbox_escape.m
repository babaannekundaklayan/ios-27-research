#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <xpc/xpc.h>
#include "sandbox_escape.h"
#include "worse_query.h"
#include "SymlinkManager.h"
#include "fsgetpath.h"
#include "AppGroupManager.h"

typedef void *(*container_query_create_fn)(void);
typedef void (*container_query_set_class_fn)(void *, uint64_t);
typedef void (*container_query_set_identifiers_fn)(void *, xpc_object_t);
typedef void (*container_query_set_flags_fn)(void *, uint64_t);
typedef void (*container_query_set_part_fn)(void *, uint64_t);
typedef void *(*container_query_get_single_result_fn)(void *);
typedef void (*container_query_free_fn)(void *);
typedef char *(*container_copy_sandbox_token_fn)(void *);
typedef int (*sandbox_extension_release_fn)(int64_t);

static container_query_create_fn query_create;
static container_query_set_class_fn query_set_class;
static container_query_set_identifiers_fn query_set_group_identifiers;
static container_query_set_flags_fn query_set_flags;
static container_query_set_part_fn query_set_part;
static container_query_get_single_result_fn query_get_single_result;
static container_query_free_fn query_free;
static container_copy_sandbox_token_fn copy_sandbox_token;

static NSString *sCurrentGroup = @"group.cc.forcequit.worse-query";

int64_t se_init(const char *target_path) {
    (void)target_path;

    void *mgr = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_NOW | RTLD_LOCAL);
    if (!mgr) return -1;

    query_create = (container_query_create_fn)dlsym(mgr, "container_query_create");
    query_set_class = (container_query_set_class_fn)dlsym(mgr, "container_query_set_class");
    query_set_group_identifiers = (container_query_set_identifiers_fn)dlsym(mgr, "container_query_set_group_identifiers");
    query_set_flags = (container_query_set_flags_fn)dlsym(mgr, "container_query_operation_set_flags");
    query_set_part = (container_query_set_part_fn)dlsym(mgr, "container_query_operation_set_part");
    query_get_single_result = (container_query_get_single_result_fn)dlsym(mgr, "container_query_get_single_result");
    query_free = (container_query_free_fn)dlsym(mgr, "container_query_free");
    copy_sandbox_token = (container_copy_sandbox_token_fn)dlsym(mgr, "container_copy_sandbox_token");

    if (!query_create || !query_set_class || !query_set_group_identifiers ||
        !query_set_flags || !query_set_part || !query_get_single_result ||
        !query_free || !copy_sandbox_token) {
        dlclose(mgr);
        return -1;
    }

    void *query = query_create();
    if (!query) {
        dlclose(mgr);
        return -1;
    }

    xpc_object_t identifier = xpc_string_create(sCurrentGroup.UTF8String);
    query_set_group_identifiers(query, identifier);
    query_set_class(query, 7);
    query_set_part(query, 3);
    query_set_flags(query, 0x0000008000000000ULL);

    void *result = query_get_single_result(query);
    if (!result) {
        query_free(query);
        dlclose(mgr);
        return -1;
    }

    char *token = copy_sandbox_token(result);
    int64_t handle = (int64_t)(intptr_t)result;

    query_free(query);
    if (token) free(token);
    dlclose(mgr);

    return handle;
}

void se_release(int64_t handle) {
    if (handle < 0) return;
    sandbox_extension_release_fn release_extension =
        (sandbox_extension_release_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_release");
    if (release_extension) {
        release_extension(handle);
    }
}

bool se_create_symlink(const char *target_path, const char *link_path) {
    if (!target_path || !link_path) return false;

    AppGroupManager *manager = [AppGroupManager managerWithGroup:sCurrentGroup];
    if (!manager) return false;

    NSString *linkNS = [NSString stringWithUTF8String:link_path];
    NSString *targetNS = [NSString stringWithUTF8String:target_path];
    if (!linkNS || !targetNS) return false;

    return [manager createSymbolicLinkAtPath:linkNS
                       withDestinationPath:targetNS
                                     error:nil];
}

bool se_remove_symlink(const char *link_path) {
    if (!link_path) return false;

    AppGroupManager *manager = [AppGroupManager managerWithGroup:sCurrentGroup];
    if (!manager) return false;

    NSString *linkNS = [NSString stringWithUTF8String:link_path];
    if (!linkNS) return false;

    NSError *error = nil;
    BOOL removed = [manager removeItemAtPath:linkNS error:&error];
    return removed || (error != nil && error.code == NSFileNoSuchFileError);
}

const char *se_get_group(void) {
    return sCurrentGroup ? sCurrentGroup.UTF8String : NULL;
}

bool se_set_group(const char *group_id) {
    if (!group_id || group_id[0] == '\0') return false;

    NSString *newGroupId = [NSString stringWithUTF8String:group_id];
    if (!newGroupId) return false;

    AppGroupManager *manager = [AppGroupManager managerWithGroup:sCurrentGroup];
    if (!manager) return false;

    if (![manager setCurrentGroup:newGroupId]) return false;
    sCurrentGroup = newGroupId;
    return true;
}
