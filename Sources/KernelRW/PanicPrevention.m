#import <Foundation/Foundation.h>
#include <pthread.h>
#include <errno.h>
#include "kernel_rw.h"
#include "PanicPrevention.h"

static pthread_mutex_t gKrwLock = PTHREAD_MUTEX_INITIALIZER;
static const uint64_t kKernelMinVA = 0xFFFFFF8000000000ULL;
static const uint64_t kMaxAgxDelta = 0x10000000ULL;

bool pp_validate_kernel_address(uint64_t kaddr) {
    if (kaddr < kKernelMinVA) {
        return false;
    }

    // Require 8-byte alignment for 64-bit GPU OOB reads/writes
    if ((kaddr & 0x7ULL) != 0) {
        return false;
    }

    uint64_t agx_va = krw_get_agx_va();
    if (agx_va == 0) {
        return false;
    }

    int64_t delta = (int64_t)(kaddr - agx_va);
    if (delta < 0 || (uint64_t)delta > kMaxAgxDelta) {
        return false;
    }

    return true;
}

bool pp_acquire_execution_lock(void) {
    int rc = pthread_mutex_lock(&gKrwLock);
    return (rc == 0);
}

void pp_release_execution_lock(void) {
    pthread_mutex_unlock(&gKrwLock);
}

void pp_safe_cleanup(void) {
    pthread_mutex_lock(&gKrwLock);
    krw_cleanup();
    pthread_mutex_unlock(&gKrwLock);
}