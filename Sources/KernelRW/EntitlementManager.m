#import <Foundation/Foundation.h>
#include <sys/stat.h>
#include <dirent.h>
#include <unistd.h>
#include <stdbool.h>
#include <stdint.h>
#include "kernel_rw.h"
#include "RootCheck.h"
#include "EntitlementManager.h"

static inline uint64_t kread64(uint64_t kaddr) {
    return krw_observer_read64(kaddr);
}

static inline bool kwrite64(uint64_t kaddr, uint64_t value) {
    return krw_observer_write64(kaddr, value);
}

#define PROC_UCRED_OFFSET    0x1A8ULL
#define UCRED_CR_LABEL_OFF   0x78ULL
#define MACF_SANDBOX_SLOT    0x08ULL

static uint64_t gActiveProcAddr = 0;

static uint64_t get_ucred_addr(uint64_t proc_addr) {
    if (proc_addr == 0) return 0;
    uint64_t ucred = kread64(proc_addr + PROC_UCRED_OFFSET);
    if (ucred == 0) return 0;
    return (ucred | 0xFFFFFF8000000000ULL);
}

bool em_inject_entitlements(uint64_t proc_addr, const char *plist_xml) {
    if (proc_addr == 0 || !plist_xml || plist_xml[0] == '\0') return false;

    NSData *xmlData = [NSData dataWithBytes:plist_xml length:strlen(plist_xml)];
    NSError *err = nil;
    NSDictionary *dict = [NSPropertyListSerialization propertyListWithData:xmlData
                                                                   options:NSPropertyListImmutable
                                                                    format:NULL
                                                                     error:&err];
    if (![dict isKindOfClass:[NSDictionary class]]) {
        NSLog(@"[EntitlementManager] invalid entitlement XML: %@", err);
        return false;
    }

    if (elevate_to_root(proc_addr) != 0) {
        return false;
    }

    gActiveProcAddr = proc_addr;
    return em_expand_sandbox_boundaries(proc_addr);
}

bool em_expand_sandbox_boundaries(uint64_t proc_addr) {
    uint64_t target_proc = (proc_addr != 0) ? proc_addr : gActiveProcAddr;
    uint64_t ucred = get_ucred_addr(target_proc);
    if (ucred == 0) return false;

    uint64_t cr_label = kread64(ucred + UCRED_CR_LABEL_OFF);
    if (cr_label == 0) return false;
    cr_label |= 0xFFFFFF8000000000ULL;

    // Clear MACF sandbox policy slot (data-only modification, avoids SPTM/TXM code pages)
    uint64_t current_slot = kread64(cr_label + MACF_SANDBOX_SLOT);
    if (current_slot == 0) {
        gActiveProcAddr = target_proc;
        return true;
    }

    if (!kwrite64(cr_label + MACF_SANDBOX_SLOT, 0ULL)) {
        NSLog(@"[EntitlementManager] failed to clear sandbox label slot");
        return false;
    }

    uint64_t verify = kread64(cr_label + MACF_SANDBOX_SLOT);
    if (verify != 0ULL) {
        return false;
    }

    gActiveProcAddr = target_proc;
    return true;
}

bool em_verify_fs_access(const char *test_path) {
    if (!test_path || test_path[0] == '\0') return false;

    struct stat st;
    if (stat(test_path, &st) != 0) return false;
    if (access(test_path, R_OK) != 0) return false;

    if (S_ISDIR(st.st_mode)) {
        DIR *dir = opendir(test_path);
        if (!dir) return false;
        closedir(dir);
    }

    return true;
}
