#import "CoreEngine.h"
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <sys/sysctl.h>
#include <sys/stat.h>
#include <mach/mach.h>
#import <os/lock.h>

#import "sandbox_escape.h"
#import "kernel_rw.h"
#import "PanicPrevention.h"
#import "PerformanceOptimization.h"

static __weak CoreEngine *gActiveCoreEngine = nil;
static dispatch_queue_t gCoreLogQueue = nil;
static CoreLogCallback _Nullable gActiveKrwLogCallback = nil;

static dispatch_queue_t core_log_queue(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        gCoreLogQueue = dispatch_queue_create("com.research.coreengine.log", DISPATCH_QUEUE_SERIAL);
    });
    return gCoreLogQueue;
}

static void set_active_krw_log_callback(CoreLogCallback _Nullable cb) {
    CoreLogCallback copied = cb ? [cb copy] : nil;
    dispatch_sync(core_log_queue(), ^{
        gActiveKrwLogCallback = copied;
    });
}

static CoreLogCallback _Nullable copy_active_krw_log_callback(void) {
    __block CoreLogCallback copied = nil;
    dispatch_sync(core_log_queue(), ^{
        copied = gActiveKrwLogCallback ? [gActiveKrwLogCallback copy] : nil;
    });
    return copied;
}

static void core_krw_log_bridge(const char * _Nullable message) {
    if (!message || message[0] == '\0') return;
    NSString *msg = [[NSString alloc] initWithUTF8String:message];
    if (!msg) return;

    CoreLogCallback cb = copy_active_krw_log_callback();
    if (!cb) return;

    NSString *safeMsg = [msg copy];
    dispatch_async(dispatch_get_main_queue(), ^{
        cb(safeMsg);
    });
}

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

- (void)emitLog:(CoreLogCallback _Nullable)cb format:(NSString *)fmt, ... {
    if (!fmt) return;
    va_list args;
    va_start(args, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);
    if (!msg) return;

    NSLog(@"[ObserverCore] %@", msg);
    if (!cb) return;

    CoreLogCallback copiedCb = [cb copy];
    NSString *safeMsg = [msg copy];
    dispatch_async(dispatch_get_main_queue(), ^{
        copiedCb(safeMsg);
    });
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

- (NSString *)classifySandboxHandle:(int64_t)handle {
    if (handle < 0) return @"error";
    if (handle == 1) return @"fallback_workspace (free_profile)";
    return @"sandbox_extension_consumed";
}

- (void)logSystemTelemetry:(CoreLogCallback _Nullable)logCallback {
    NSString *machine = [self readSysctlString:"hw.machine"];
    NSString *osBuild = [self readSysctlString:"kern.osversion"];
    NSString *osRelease = [self readSysctlString:"kern.osrelease"];
    uint64_t rssMB = po_get_resident_memory_bytes() / (1024 * 1024);

    [self emitLog:logCallback format:@"[Gözlem/0] Cihaz=%@ | Build=%@ | Darwin=%@ | PID=%d | UID=%d | RSS=%llu MB",
          machine, osBuild, osRelease, getpid(), getuid(), rssMB];

    NSString *bundleId = [NSBundle mainBundle].bundleIdentifier ?: @"?";
    NSOperatingSystemVersion v = [NSProcessInfo processInfo].operatingSystemVersion;
    NSString *osStr = [NSString stringWithFormat:@"%ld.%ld.%ld",
                       (long)v.majorVersion, (long)v.minorVersion, (long)v.patchVersion];

    [self emitLog:logCallback format:@"[Gözlem/Identity] machine=%@ os=%@ build=%@ bundle=%@ pid=%d uid=%d",
          machine, osStr, osBuild, bundleId, getpid(), getuid()];
}

- (void)logWorseQueryProbeWithTarget:(NSString * _Nullable)targetPath logCallback:(CoreLogCallback _Nullable)logCallback {
    const char *grpC = se_get_group();
    NSString *grp = grpC ? [NSString stringWithUTF8String:grpC] : @"group.com.research.iosinterface";
    NSURL *groupURL = [[NSFileManager defaultManager]
        containerURLForSecurityApplicationGroupIdentifier:grp];

    [self emitLog:logCallback format:@"[Gözlem/worse_query/Profile] target=%@ group=%@ appGroupURL=%@",
          targetPath ?: @"/var/mobile",
          grp,
          groupURL ? groupURL.path : @"nil (free-profile expected)"];
}

- (void)logSandboxProbeWithTag:(NSString *)tag logCallback:(CoreLogCallback _Nullable)logCallback {
    NSString *homeDir = NSHomeDirectory() ?: @"";
    NSString *tmpDir = NSTemporaryDirectory() ?: @"";

    NSArray<NSString *> *paths = @[
        homeDir,
        tmpDir,
        @"/var/mobile/Library/CallServices/Greetings/default/StartDisclosureWithTone.m4a",
        @"/var/mobile/Media/Downloads",
        @"/var/containers/Shared/SystemGroup",
        @"/private/preboot"
    ];

    for (NSString *nsPath in paths) {
        if (nsPath.length == 0) continue;
        const char *p = nsPath.UTF8String;
        int accR = access(p, R_OK);
        int errR = (accR != 0) ? errno : 0;

        int accW = access(p, W_OK);
        int errW = (accW != 0) ? errno : 0;

        struct stat st;
        memset(&st, 0, sizeof(st));
        int stRet = stat(p, &st);
        int errSt = (stRet != 0) ? errno : 0;

        struct stat lst;
        memset(&lst, 0, sizeof(lst));
        int lstRet = lstat(p, &lst);
        int errLst = (lstRet != 0) ? errno : 0;

        [self emitLog:logCallback format:@"[Gözlem/Sandbox/%@] %s -> R=%d(e=%d) W=%d(e=%d) stat=%d(e=%d, mode=0%o) lstat=%d(e=%d)",
              tag, p, accR, errR, accW, errW, stRet, errSt, (stRet == 0 ? st.st_mode : 0), lstRet, errLst];
    }
}

- (BOOL)runFullChainWithBootstrapPath:(NSString * _Nullable)bootstrapTarPath
                         entitlements:(NSString * _Nullable)entitlementsXml
                          logCallback:(CoreLogCallback _Nullable)logCallback {
    (void)bootstrapTarPath;
    (void)entitlementsXml;

    po_reset_metrics();
    po_begin_timer("observer_total");

    [self emitLog:logCallback format:@"[Gözlem] Salt-okunur davranış ve telemetri modu aktif (worse_query + ücretsiz profil)."];
    [self logSystemTelemetry:logCallback];

    [self emitLog:logCallback format:@"[1/3] Sandbox öncesi erişim ve worse_query profil durumu ölçülüyor..."];
    [self logSandboxProbeWithTag:@"pre" logCallback:logCallback];
    [self logWorseQueryProbeWithTarget:@"/var/mobile" logCallback:logCallback];

    po_begin_timer("obs_sandbox");
    self.sandboxHandle = se_init("/var/mobile");
    double t1 = po_end_timer_ms("obs_sandbox");
    NSString *handleRole = [self classifySandboxHandle:self.sandboxHandle];
    [self emitLog:logCallback format:@"[Gözlem/SE] se_init handle=%lld (%@) (%.2f ms).",
          self.sandboxHandle, handleRole, t1];

    [self emitLog:logCallback format:@"[1/3] Sandbox sonrası erişim durumu ölçülüyor..."];
    [self logSandboxProbeWithTag:@"post" logCallback:logCallback];

    po_begin_timer("obs_driver");
    [self emitLog:logCallback format:@"[2/3] IOSurface / AGX / Metal yanıtları gözlemleniyor..."];

    gActiveCoreEngine = self;
    set_active_krw_log_callback(logCallback);
    krw_set_log_callback(core_krw_log_bridge);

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

    double tTotal = po_end_timer_ms("observer_total");
    uint64_t memMB = po_get_resident_memory_bytes() / (1024 * 1024);
    [self emitLog:logCallback format:@"[3/3] Gözlem turu tamamlandı (Toplam: %.2f ms | RSS: %llu MB).", tTotal, memMB];

    [self shutdownAndCleanup];
    return YES;
}

- (BOOL)installTweakAtPath:(NSString *)dylibPath
                 plistPath:(NSString * _Nullable)plistPath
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
    krw_set_log_callback(NULL);
    set_active_krw_log_callback(nil);
    krw_cleanup();
    gActiveCoreEngine = nil;

    if (self.sandboxHandle >= 0) {
        se_release(self.sandboxHandle);
        self.sandboxHandle = -1;
    }
    pp_safe_cleanup();
}

@end
