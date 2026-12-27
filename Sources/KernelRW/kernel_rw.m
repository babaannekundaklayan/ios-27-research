#import <Foundation/Foundation.h>
#import <mach/mach.h>
#import <mach-o/loader.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <os/lock.h>
#import <stdarg.h>
#import <stdbool.h>
#import <stdint.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/sysctl.h>

#import "kernel_rw.h"

#if __has_include("transport.h")
#import "transport.h"
#endif

#ifndef KRW_WEAK
#define KRW_WEAK __attribute__((weak))
#endif

static krw_provider_t g_active_provider = {0};
static bool g_krw_initialized = false;
static char g_last_krw_error[512] = {0};
static krw_log_callback_t g_krw_log_cb = NULL;
static bool g_krw_mock_provider_enabled = false;
static os_unfair_lock g_observer_lock = OS_UNFAIR_LOCK_INIT;

static void set_krw_error(const char *fmt, ...) {
    char buf[512] = {0};
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    os_unfair_lock_lock(&g_observer_lock);
    memcpy(g_last_krw_error, buf, sizeof(g_last_krw_error));
    g_last_krw_error[sizeof(g_last_krw_error) - 1] = '\0';
    krw_log_callback_t cb = g_krw_log_cb;
    os_unfair_lock_unlock(&g_observer_lock);

    if (cb) {
        cb(buf);
    }
}

static void observer_log(NSMutableArray<NSString *> *logs, NSString *fmt, ...) {
    if (!logs || !fmt) return;
    va_list args;
    va_start(args, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);
    if (msg) {
        [logs addObject:msg];
    }
}

const char *krw_observer_last_error(void) {
    os_unfair_lock_lock(&g_observer_lock);
    const char *res = g_last_krw_error[0] ? g_last_krw_error : "No error recorded";
    os_unfair_lock_unlock(&g_observer_lock);
    return res;
}

void krw_observer_register_provider(const krw_provider_t *provider) {
    if (!provider) {
        os_unfair_lock_lock(&g_observer_lock);
        memset(&g_active_provider, 0, sizeof(g_active_provider));
        g_krw_initialized = false;
        os_unfair_lock_unlock(&g_observer_lock);
        set_krw_error("Null provider passed to krw_observer_register_provider");
        return;
    }

    krw_provider_t localProvider = *provider;
    int rc = 0;
    bool initialized = false;
    if (localProvider.init) {
        rc = localProvider.init(localProvider.ctx);
        initialized = (rc == 0);
    } else {
        initialized = (localProvider.kread != NULL && localProvider.kwrite != NULL);
    }

    os_unfair_lock_lock(&g_observer_lock);
    g_active_provider = localProvider;
    g_krw_initialized = initialized;
    if (initialized) {
        g_last_krw_error[0] = '\0';
    }
    os_unfair_lock_unlock(&g_observer_lock);

    if (!initialized) {
        if (localProvider.init) {
            set_krw_error("Provider '%s' init failed with code %d",
                          localProvider.name ? localProvider.name : "unnamed", rc);
        } else {
            set_krw_error("Provider '%s' missing kread/kwrite callbacks",
                          localProvider.name ? localProvider.name : "unnamed");
        }
    }
}

int krw_observer_init(void) {
    os_unfair_lock_lock(&g_observer_lock);
    bool alreadyReady = g_krw_initialized && g_active_provider.kread && g_active_provider.kwrite;
    krw_provider_t localProvider = g_active_provider;
    os_unfair_lock_unlock(&g_observer_lock);

    if (alreadyReady) {
        return 0;
    }

    if (localProvider.init) {
        int rc = localProvider.init(localProvider.ctx);
        if (rc == 0 && localProvider.kread && localProvider.kwrite) {
            os_unfair_lock_lock(&g_observer_lock);
            g_active_provider = localProvider;
            g_krw_initialized = true;
            g_last_krw_error[0] = '\0';
            os_unfair_lock_unlock(&g_observer_lock);
            return 0;
        }
        set_krw_error("Registered provider init failed (rc=%d)", rc);
        return rc != 0 ? rc : -1;
    }

    set_krw_error("No active kernel read/write provider registered.");
    return -1;
}

bool krw_observer_is_ready(void) {
    os_unfair_lock_lock(&g_observer_lock);
    bool ready = g_krw_initialized && (g_active_provider.kread != NULL) && (g_active_provider.kwrite != NULL);
    os_unfair_lock_unlock(&g_observer_lock);
    return ready;
}

const char *krw_observer_active_backend_name(void) {
    os_unfair_lock_lock(&g_observer_lock);
    bool ready = g_krw_initialized && (g_active_provider.kread != NULL) && (g_active_provider.kwrite != NULL);
    const char *name = ready ? (g_active_provider.name ? g_active_provider.name : "custom_provider") : "uninitialized";
    os_unfair_lock_unlock(&g_observer_lock);
    return name;
}

bool krw_observer_probe_transport_status(char *status_buf, size_t status_buf_len) {
    @autoreleasepool {
        Class transportCls = NSClassFromString(@"KRWTransport");
        if (!transportCls) {
            if (status_buf && status_buf_len > 0) {
                snprintf(status_buf, status_buf_len, "KRWTransport class not linked in binary");
            }
            return false;
        }

        SEL initSel = NSSelectorFromString(@"initWithError:");
        SEL startSel = NSSelectorFromString(@"startWithError:");
        bool hasInit = [transportCls instancesRespondToSelector:initSel];
        bool hasStart = [transportCls instancesRespondToSelector:startSel];

        SEL sharedSel = NSSelectorFromString(@"sharedTransport");
        if ([(id)transportCls respondsToSelector:sharedSel]) {
            id (*msgSendShared)(id, SEL) = (id (*)(id, SEL))objc_msgSend;
            id shared = msgSendShared((id)transportCls, sharedSel);
            if (shared) {
                if (status_buf && status_buf_len > 0) {
                    snprintf(status_buf, status_buf_len,
                             "KRWTransport shared instance active (%s)",
                             object_getClassName(shared));
                }
                return true;
            }
        }

        if (status_buf && status_buf_len > 0) {
            snprintf(status_buf, status_buf_len,
                     "KRWTransport linked (initWithError:%s, startWithError:%s)",
                     hasInit ? "yes" : "no", hasStart ? "yes" : "no");
        }
        return (hasInit && hasStart);
    }
}

void krw_observer_cleanup(void) {
    os_unfair_lock_lock(&g_observer_lock);
    krw_provider_t localProvider = g_active_provider;
    memset(&g_active_provider, 0, sizeof(g_active_provider));
    g_krw_initialized = false;
    g_krw_log_cb = NULL;
    os_unfair_lock_unlock(&g_observer_lock);

    if (localProvider.cleanup) {
        localProvider.cleanup(localProvider.ctx);
    }
}

static bool verify_kernel_va_range(uint64_t kaddr, size_t size) {
    if (size == 0 || kaddr > UINT64_MAX - size) return false;
    uint64_t stripped = kaddr | 0x00ff000000000000ULL;
    bool in_h16_or_arm64e = (stripped >= 0xfffffe0000000000ULL);
    bool in_legacy_kc = (kaddr >= 0xfffffff000000000ULL);
    return in_h16_or_arm64e || in_legacy_kc;
}

int krw_observer_read(uint64_t kaddr, void *uaddr, size_t size) {
    os_unfair_lock_lock(&g_observer_lock);
    bool ready = g_krw_initialized && g_active_provider.kread && g_active_provider.kwrite;
    krw_provider_t localProvider = g_active_provider;
    os_unfair_lock_unlock(&g_observer_lock);

    if (!ready) {
        set_krw_error("krw_observer_read called before provider initialization");
        return -1;
    }
    if (!uaddr || !verify_kernel_va_range(kaddr, size)) {
        set_krw_error("Invalid arguments to krw_observer_read (kaddr=0x%llx, size=%zu)", kaddr, size);
        return -2;
    }
    int rc = localProvider.kread(localProvider.ctx, kaddr, uaddr, size);
    if (rc != 0) {
        set_krw_error("kread failed at 0x%llx (size=%zu, rc=%d)", kaddr, size, rc);
    }
    return rc;
}

int krw_observer_write(uint64_t kaddr, const void *uaddr, size_t size) {
    os_unfair_lock_lock(&g_observer_lock);
    bool ready = g_krw_initialized && g_active_provider.kread && g_active_provider.kwrite;
    krw_provider_t localProvider = g_active_provider;
    os_unfair_lock_unlock(&g_observer_lock);

    if (!ready) {
        set_krw_error("krw_observer_write called before provider initialization");
        return -1;
    }
    if (!uaddr || !verify_kernel_va_range(kaddr, size)) {
        set_krw_error("Invalid arguments to krw_observer_write (kaddr=0x%llx, size=%zu)", kaddr, size);
        return -2;
    }
    int rc = localProvider.kwrite(localProvider.ctx, kaddr, uaddr, size);
    if (rc != 0) {
        set_krw_error("kwrite failed at 0x%llx (size=%zu, rc=%d)", kaddr, size, rc);
    }
    return rc;
}

int krw_observer_read_phys(uint64_t paddr, void *uaddr, size_t size) {
    os_unfair_lock_lock(&g_observer_lock);
    bool ready = g_krw_initialized && g_active_provider.kread && g_active_provider.kwrite;
    krw_provider_t localProvider = g_active_provider;
    os_unfair_lock_unlock(&g_observer_lock);

    if (!ready || !localProvider.physread) {
        set_krw_error("Physical read not supported by active provider");
        return -1;
    }
    if (!uaddr || size == 0 || paddr > UINT64_MAX - size) {
        set_krw_error("Invalid arguments to krw_observer_read_phys");
        return -2;
    }
    return localProvider.physread(localProvider.ctx, paddr, uaddr, size);
}

int krw_observer_write_phys(uint64_t paddr, const void *uaddr, size_t size) {
    os_unfair_lock_lock(&g_observer_lock);
    bool ready = g_krw_initialized && g_active_provider.kread && g_active_provider.kwrite;
    krw_provider_t localProvider = g_active_provider;
    os_unfair_lock_unlock(&g_observer_lock);

    if (!ready || !localProvider.physwrite) {
        set_krw_error("Physical write not supported by active provider");
        return -1;
    }
    if (!uaddr || size == 0 || paddr > UINT64_MAX - size) {
        set_krw_error("Invalid arguments to krw_observer_write_phys");
        return -2;
    }
    return localProvider.physwrite(localProvider.ctx, paddr, uaddr, size);
}

uint64_t krw_observer_get_kernel_base(void) {
    os_unfair_lock_lock(&g_observer_lock);
    krw_provider_t localProvider = g_active_provider;
    os_unfair_lock_unlock(&g_observer_lock);

    if (localProvider.get_kbase) {
        return localProvider.get_kbase(localProvider.ctx);
    }
    return 0;
}

uint64_t krw_observer_get_kernel_slide(void) {
    os_unfair_lock_lock(&g_observer_lock);
    krw_provider_t localProvider = g_active_provider;
    os_unfair_lock_unlock(&g_observer_lock);

    if (localProvider.get_kslide) {
        return localProvider.get_kslide(localProvider.ctx);
    }
    uint64_t kbase = krw_observer_get_kernel_base();
    const uint64_t unslid_kc_base = 0xFFFFFFF007004000ULL;
    if (kbase >= unslid_kc_base && kbase < 0xFFFFFFFE00000000ULL) {
        return kbase - unslid_kc_base;
    }
    return 0;
}

uint64_t krw_observer_read64(uint64_t kaddr) {
    uint64_t val = 0;
    if (krw_observer_read(kaddr, &val, sizeof(val)) != 0) return 0;
    return val;
}

uint32_t krw_observer_read32(uint64_t kaddr) {
    uint32_t val = 0;
    if (krw_observer_read(kaddr, &val, sizeof(val)) != 0) return 0;
    return val;
}

bool krw_observer_write64(uint64_t kaddr, uint64_t value) {
    return krw_observer_write(kaddr, &value, sizeof(value)) == 0;
}

bool krw_observer_write32(uint64_t kaddr, uint32_t value) {
    return krw_observer_write(kaddr, &value, sizeof(value)) == 0;
}

KRW_WEAK void krw_set_log_callback(krw_log_callback_t cb) {
    os_unfair_lock_lock(&g_observer_lock);
    g_krw_log_cb = cb;
    os_unfair_lock_unlock(&g_observer_lock);
}

KRW_WEAK int krw_init(void) {
    return krw_observer_init();
}

KRW_WEAK uint64_t krw_get_agx_va(void) {
    return 0;
}

KRW_WEAK uint64_t krw_get_agx_span(void) {
    return 0;
}

KRW_WEAK uint64_t krw_get_kernel_base(void) {
    return krw_observer_get_kernel_base();
}

KRW_WEAK uint64_t kread64(uint64_t va) {
    return krw_observer_read64(va);
}

KRW_WEAK uint32_t kread32(uint64_t va) {
    return krw_observer_read32(va);
}

KRW_WEAK int kwrite32(uint64_t va, uint32_t val) {
    return krw_observer_write32(va, val) ? 0 : -1;
}

KRW_WEAK void krw_cleanup(void) {
    krw_observer_cleanup();
}

KRW_WEAK void krw_set_mock_provider_enabled(bool enabled) {
    os_unfair_lock_lock(&g_observer_lock);
    g_krw_mock_provider_enabled = enabled;
    os_unfair_lock_unlock(&g_observer_lock);
}

KRW_WEAK bool krw_is_mock_provider_enabled(void) {
    os_unfair_lock_lock(&g_observer_lock);
    bool enabled = g_krw_mock_provider_enabled;
    os_unfair_lock_unlock(&g_observer_lock);
    return enabled;
}

KRW_WEAK
BOOL grab_kernelcache_for(NSString * _Nullable os,
                          NSString * _Nullable build,
                          NSString * _Nullable machine,
                          NSString * _Nullable board,
                          NSString * _Nullable outPath) {
    (void)os;
    (void)build;
    (void)machine;
    (void)board;
    (void)outPath;
    set_krw_error("grab_kernelcache_for stubbed (no downloader linked)");
    return NO;
}

static NSString *read_sysctl_string(const char *name) {
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size == 0) {
        return nil;
    }
    char *buf = (char *)calloc(1, size + 1);
    if (!buf) return nil;
    if (sysctlbyname(name, buf, &size, NULL, 0) != 0) {
        free(buf);
        return nil;
    }
    NSString *res = [NSString stringWithUTF8String:buf];
    free(buf);
    return res;
}

static void run_info_query_and_masking_audit(NSMutableArray<NSString *> *logs) {
    observer_log(logs, @"[Stage 2] Host & kernel surface diagnostics (sysctl / Mach host APIs)");

    NSString *osrelease = read_sysctl_string("kern.osrelease") ?: @"unknown";
    NSString *osversion = read_sysctl_string("kern.osversion") ?: @"unknown";
    NSString *machine   = read_sysctl_string("hw.machine") ?: @"unknown";
    NSString *model     = read_sysctl_string("hw.model") ?: @"unknown";

    observer_log(logs, @"[Stage 2] hw.machine=%@ hw.model=%@ kern.osrelease=%@ kern.osversion=%@",
                 machine, model, osrelease, osversion);

    char transportStatus[256] = {0};
    bool transportOk = krw_observer_probe_transport_status(transportStatus, sizeof(transportStatus));
    observer_log(logs, @"[Stage 2] Transport probe: %s (ok=%d)", transportStatus, transportOk);

    uint64_t kbase = krw_observer_get_kernel_base();
    uint64_t kslide = krw_observer_get_kernel_slide();
    observer_log(logs, @"[Stage 2] Provider backend=%s kbase=0x%llx kslide=0x%llx",
                 krw_observer_active_backend_name(), kbase, kslide);
}

NSArray<NSString *> *krw_observer_run_audit_suite(void) {
    NSMutableArray<NSString *> *logs = [NSMutableArray array];
    observer_log(logs, @"[Stage 1] Starting KRW observer audit suite");
    run_info_query_and_masking_audit(logs);
    observer_log(logs, @"[Stage 3] Audit completed (ready=%d, last_err=%s)",
                 krw_observer_is_ready(), krw_observer_last_error());
    return [logs copy];
}
