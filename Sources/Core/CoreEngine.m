#import "CoreEngine.h"
#include <unistd.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/stat.h>
#include <mach/mach.h>

#import "sandbox_escape.h"
#import "kernel_rw.h"
#import "PanicPrevention.h"
#import "PerformanceOptimization.h"

@interface CoreEngine ()
@property (nonatomic, assign) int64_t sandboxHandle;
@end

@implementation CoreEngine

+ (instancetype)sharedEngine {
    static CoreEngine *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[CoreEngine alloc] init];
        instance.sandboxHandle = -1;
    });
    return instance;
}

+ (instancetype)shared {
    return [self sharedEngine];
}

- (void)emitLog:(CoreLogCallback)cb format:(NSString *)fmt, ... {
    if (!fmt) return;
    va_list args;
    va_start(args, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);

    NSLog(@"[ObserverCore] %@", msg);
    if (cb) {
        dispatch_async(dispatch_get_main_queue(), ^{
            cb(msg);
        });
    }
}

- (NSString *)readSysctlString:(const char *)name {
    size_t len = 0;
    if (sysctlbyname(name, NULL, &len, NULL, 0) != 0 || len == 0) {
        return @"unknown";
    }
    char *buf = calloc(1, len + 1);
    if (!buf) return @"unknown";
    if (sysctlbyname(name, buf, &len, NULL, 0) != 0) {
        free(buf);
        return @"unknown";
    }
    NSString *str = [NSString stringWithUTF8String:buf];
    free(buf);
    return str ? [str stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] : @"unknown";
}

- (void)logSystemTelemetry:(CoreLogCallback)logCallback {
    NSString *machine = [self readSysctlString:"hw.machine"];
    NSString *osBuild = [self readSysctlString:"kern.osversion"];
    NSString *osRelease = [self readSysctlString:"kern.osrelease"];
    uint64_t rssMB = po_get_resident_memory_bytes() / (1024 * 1024);

    [self emitLog:logCallback format:@"[Gözlem/0] Cihaz=%@ | Build=%@ | Darwin=%@ | PID=%d | UID=%d | RSS=%llu MB",
          machine, osBuild, osRelease, getpid(), getuid(), rssMB];
}

- (void)logSandboxProbe:(CoreLogCallback)logCallback {
    const char *probePaths[] = {
        "/var/mobile/Library/CallServices/Greetings/default/StartDisclosureWithTone.m4a",
        "/var/mobile/Media/Downloads",
        "/var/containers/Shared/SystemGroup",
        "/private/preboot"
    };

    for (size_t i = 0; i < sizeof(probePaths) / sizeof(probePaths[0]); i++) {
        const char *p = probePaths[i];
        int accR = access(p, R_OK);
        int accW = access(p, W_OK);
        struct stat st;
        int stRet = stat(p, &st);
        [self emitLog:logCallback format:@"[Gözlem/Sandbox] %s -> R_OK=%d (errno=%d) W_OK=%d (errno=%d) stat=%d (mode=0%o)",
              p, accR, (accR != 0 ? errno : 0), accW, (accW != 0 ? errno : 0),
              stRet, (stRet == 0 ? st.st_mode : 0)];
    }
}

- (BOOL)runFullChainWithBootstrapPath:(NSString *)bootstrapTarPath
                         entitlements:(NSString *)entitlementsXml
                          logCallback:(CoreLogCallback)logCallback {
    (void)bootstrapTarPath;
    (void)entitlementsXml;

    po_reset_metrics();
    po_begin_timer("observer_total");

    [self emitLog:logCallback format:@"[Gözlem] Salt-okunur davranış ve telemetri modu aktif."];
    [self logSystemTelemetry:logCallback];

    // --- Adım 1: Sandbox / Erişim Gözlemi ---
    po_begin_timer("obs_sandbox");
    [self emitLog:logCallback format:@"[1/3] Sandbox katmanı ve erişim sınırları gözlemleniyor..."];
    self.sandboxHandle = se_init("/var/mobile");
    double t1 = po_end_timer_ms("obs_sandbox");
    [self emitLog:logCallback format:@"[Gözlem/SE] se_init handle=%lld (%.2f ms).", self.sandboxHandle, t1];
    [self logSandboxProbe:logCallback];

    // --- Adım 2: IOSurface / AGX / Metal Gözlemi (Salt Okunur) ---
    po_begin_timer("obs_driver");
    [self emitLog:logCallback format:@"[2/3] IOSurface / AGX / Metal yanıtları gözlemleniyor..."];
    int krwRet = krw_init();
    double t2 = po_end_timer_ms("obs_driver");

    uint64_t rawGpuVa = krw_get_agx_va();
    uint64_t span = krw_get_agx_span();
    uint64_t kbase = krw_get_kernel_base();

    [self emitLog:logCallback format:@"[Gözlem/IOKit] krw_init dönüş=%d | GPUVA=0x%llx | Span=0x%llx | KBase=0x%llx (%.2f ms).",
          krwRet, rawGpuVa, span, kbase, t2];

    if (kbase != 0) {
        uint64_t probeVal = kread64(kbase);
        [self emitLog:logCallback format:@"[Gözlem/Read64] kread64(0x%llx) -> 0x%llx", kbase, probeVal];
    } else {
        [self emitLog:logCallback format:@"[Gözlem/Read64] Geçerli KVA tabanı yakalanmadı; yazma veya proc_t taraması atlandı."];
    }

    // --- Adım 3: Özet Telemetri ---
    double tTotal = po_end_timer_ms("observer_total");
    uint64_t memMB = po_get_resident_memory_bytes() / (1024 * 1024);
    [self emitLog:logCallback format:@"[3/3] Gözlem turu tamamlandı (Toplam: %.2f ms | RSS: %llu MB).", tTotal, memMB];

    // Salt-okunur gözlem oturumu güvenli şekilde sonlandırılır
    [self shutdownAndCleanup];
    return YES;
}

- (BOOL)installTweakAtPath:(NSString *)dylibPath
                 plistPath:(NSString *)plistPath
                 targetPid:(pid_t)pid {
    (void)dylibPath;
    (void)plistPath;
    (void)pid;
    NSLog(@"[ObserverCore] Gözlem modunda tweak kurulumu/enjeksiyonu devre dışı.");
    return NO;
}

- (BOOL)removeTweakNamed:(NSString *)tweakName {
    (void)tweakName;
    NSLog(@"[ObserverCore] Gözlem modunda tweak kaldırma devre dışı.");
    return NO;
}

- (void)shutdownAndCleanup {
    krw_cleanup();
    if (self.sandboxHandle >= 0) {
        se_release(self.sandboxHandle);
        self.sandboxHandle = -1;
    }
    pp_safe_cleanup();
}

@end
