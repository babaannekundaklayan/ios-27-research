#import <Foundation/Foundation.h>
#include <pthread.h>
#include <errno.h>
#include <stdint.h>
#include "kernel_rw.h"
#include "PanicPrevention.h"

static inline uint64_t krw_get_agx_va(void) {
    return krw_observer_get_kernel_base();
}

static inline void krw_cleanup(void) {
    krw_observer_cleanup();
}

static pthread_mutex_t gKrwLock = PTHREAD_MUTEX_INITIALIZER;
static const uint64_t kKernelMinVA   = 0xFFFFFF8000000000ULL;
static const int64_t  kMaxGpuWindow  = 0x400000LL; // GPUVA taşma tarama sınırı (4 MB)

bool pp_validate_gpu_offset(int64_t delta) {
    if ((delta & 0x7LL) != 0) {
        return false;
    }
    if (delta < 0 || delta > kMaxGpuWindow) {
        return false;
    }
    return true;
}

bool pp_validate_kernel_address(uint64_t kaddr) {
    if (kaddr < kKernelMinVA) {
        return false;
    }

    // 64-bit GPU OOB okuma/yazma için 8-byte hizalama zorunluluğu
    if ((kaddr & 0x7ULL) != 0) {
        return false;
    }

    uint64_t agx_va = krw_get_agx_va();
    if (agx_va == 0) {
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
