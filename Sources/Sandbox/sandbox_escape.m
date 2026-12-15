#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <stdlib.h>

#pragma comment(lib, "IOKit")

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

static container_query_create_fn query_create;
static container_query_set_class_fn query_set_class;
static container_query_set_identifiers_fn query_set_group_identifiers;
static container_query_set_flags_fn query_set_flags;
static container_query_set_part_fn query_set_part;
static container_query_get_single_result_fn query_get_single_result;
static container_query_free_fn query_free;
static container_copy_sandbox_token_fn copy_sandbox_token;

static NSString *_currentGroup = nil;

int64_t se_init(void) {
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
    
    xpc_object_t identifier = xpc_string_create("group.cc.forcequit.worse-query");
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
    int64_t handle = (int64_t)(intptr_t)query_get_single_result(query);
    
    query_free(query);
    free(token);
    dlclose(mgr);
    
    return handle;
}

bool se_create_symlink(const char *target_path, const char *link_path) {
    if (!target_path || !link_path) return false;
    
    AppGroupManager *manager = [AppGroupManager managerWithGroup:@"group.cc.forcequit.worse-query"];
    if (!manager) return false;
    
    BOOL success = [[manager class] createSymbolicLinkAtPath:@(link_path)
                                       withDestinationPath:@(target_path)
                                                     error:nil];
    
    return success;
}

bool se_remove_symlink(const char *link_path) {
    if (!link_path) return false;
    
    AppGroupManager *manager = [AppGroupManager managerWithGroup:@"group.cc.forcequit.worse-query"];
    if (!manager) return false;
    
    NSError *error = nil;
    BOOL exists = [[manager class] removeItemAtPath:@(link_path) error:&error];
    
    return !exists || (error.code == NSFileNoSuchFileError);
}

const char *se_get_group(void) {
    if (_currentGroup) return _currentGroup.UTF8String;
    return NULL;
}

bool se_set_group(const char *group_id) {
    if (!group_id || group_id[0] == '\0') return false;
    
    NSString *current = _currentGroup ? _currentGroup : @"group.cc.forcequit.worse-query";
    AppGroupManager *manager = [AppGroupManager managerWithGroup:current];
    if (!manager) return false;
    
    NSString *newGroupId = [NSString stringWithUTF8String:group_id];
    [[manager class] setCurrentGroup:newGroupId];
    _currentGroup = newGroupId;
    
    return true;
}

void worse_query_release(int64_t handle) {
    if (handle < 0) return;
    int (*release_extension)(int64_t) = 
        (int (*)(int64_t))dlsym(RTLD_DEFAULT, "sandbox_extension_release");
    if (release_extension) release_extension(handle);
}

void se_release(int64_t handle) {
    worse_query_release(handle);
}
