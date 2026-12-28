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

extern NSString *krw_last_error(void);

static os_unfair_lock gCoreStateLock = OS_UNFAIR_LOCK_INIT;
static CoreLogCallback _Nullable gActiveKrwLogCallback = nil;
static uint64_t gActiveKrwRunToken = 0;

static dispatch_queue_t core_state_barrier_queue(void) {
    static dispatch_queue_t q;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        q = dispatch_queue_create("com.research.coreengine.barrier", DISPATCH_QUEUE_SERIAL);
    });
    return q;
}

static uint64_t next_run_token(void) {
    os_unfair_lock_lock(&gCoreStateLock);
    gActiveKrwRunToken += 1;
    uint64_t token = gActiveKrwRunToken;
    os_unfair_lock_unlock(&gCoreStateLock);
    return token;
}

static void set_active_krw_log_callback(CoreLogCallback _Nullable cb, uint64_t token) {
    CoreLogCallback copied = cb ? [cb copy] : nil;

    os_unfair_lock_lock(&gCoreStateLock);
    if (copied != nil) {
        gActiveKrwLogCallback = copied;
        gActiveKrwRunToken = token;
    } else if (token == 0 || gActiveKrwRunToken == token) {
        gActiveKrwLogCallback = nil;
        gActiveKrwRunToken += 1;
    }
    os_unfair_lock_unlock(&gCoreStateLock);
}

static BOOL copy_active_krw_log_callback(CoreLogCallback _Nullable * _Nonnull outCb, uint64_t * _Nonnull outToken) {
    os_unfair_lock_lock(&gCoreStateLock);
    CoreLogCallback cb = gActiveKrwLogCallback ? [gActiveKrwLogCallback copy] : nil;
    uint64_t token = gActiveKrwRunToken;
    os_unfair_lock_unlock(&gCoreStateLock);

    if (outCb) *outCb = cb;
    if (outToken) *outToken = token;
    return (cb != nil);
}

static BOOL is_krw_run_token_valid(uint64_t token) {
    if (token == 0) return NO;
    os_unfair_lock_lock(&gCoreStateLock);
    BOOL valid = (gActiveKrwLogCallback != nil && gActiveKrwRunToken == token);
    os_unfair_lock_unlock(&gCoreStateLock);
    return valid;
}

static void core_krw_log_bridge(const char * _Nullable message) {
    if (!message || message[0] == '\0') return;

    CoreLogCallback cb = nil;
    uint64_t token = 0;
    if (!copy_active_krw_log_callback(&cb, &token) || !cb) {
        return;
    }

    NSString *immutableMsg = [[NSString alloc] initWithUTF8String:message];
    if (!immutableMsg) return;

    CoreLogCallback capturedCb = [cb copy];
    NSString *capturedMsg = [immutableMsg copy];
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!is_krw_run_token_valid(token) || !capturedCb || !capturedMsg) return;
        capturedCb(capturedMsg);
    });
}

@interface CoreEngine ()
@property (nonatomic, assign) int64_t sandboxHandle;
@property (nonatomic, assign) uint64_t currentRunToken;
@end

@implementation CoreEngine

+ (instancetype)sharedEngine {
    static CoreEngine *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[CoreEngine alloc] init];
        instance.sandboxHandle = -1;
        instance.currentRunToken = 0;
    });
    return instance;
}

+ (instancetype)shared {
    return [self sharedEngine];
}

- (BOOL)isRunTokenActive:(uint64_t)token {
    if (token == 0) return NO;
    os_unfair_lock_lock(&gCoreStateLock);
    BOOL active = (self.currentRunToken == token);
    os_unfair_lock_unlock(&gCoreStateLock);
    return active;
}

- (void)emitLog:(CoreLogCallback _Nullable)cb
       runToken:(uint64_t)runToken
         format:(NSString *)fmt, ... {
    if (!fmt) return;
    va_list args;
    va_start(args, fmt);
    NSString *immutableMsg = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);
    if (!immutableMsg) return;

    NSLog(@"[ObserverCore] %@", immutableMsg);
    if (!cb || ![self isRunTokenActive:runToken]) return;

    CoreLogCallback capturedCb = [cb copy];
    NSString *capturedMsg = [immutableMsg copy];
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        __strong typeof(self) strongSelf = weakSelf;
        if (!strongSelf || ![strongSelf isRunTokenActive:runToken] || !capturedCb || !capturedMsg) return;
        capturedCb(capturedMsg);
    });
}

- (void)flushMainQueueLogsBestEffort {
    if ([NSThread isMainThread]) {
        return;
    }
    dispatch_semaphore_t sema = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_main_queue(), ^{
        dispatch_semaphore_signal(sema);
    });
    dispatch_semaphore_wait(sema, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)));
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

- (void)logSystemTelemetry:(CoreLogCallback _Nullable)logCallback runToken:(uint64_t)runToken {
    NSString *machine = [self readSysctlString:"hw.machine"];
    NSString *osBuild = [self readSysctlString:"kern.osversion"];
    NSString *osRelease = [self readSysctlString:"kern.osrelease"];
    uint64_t rssMB = po_get_resident_memory_bytes() / (1024 * 1024);

    [self emitLog:logCallback runToken:runToken format:@"[Gözlem/0] Cihaz=%@ | Build=%@ | Darwin=%@ | PID=%d | UID=%d | RSS=%llu MB",
          machine, osBuild, osRelease, getpid(), getuid(), rssMB];

    NSString *bundleId = [NSBundle mainBundle].bundleIdentifier ?: @"?";
    NSOperatingSystemVersion v = [NSProcessInfo processInfo].operatingSystemVersion;
    NSString *osStr = [NSString stringWithFormat:@"%ld.%ld.%ld",
                       (long)v.majorVersion, (long)v.minorVersion, (long)v.patchVersion];

    [self emitLog:logCallback runToken:runToken format:@"[Gözlem/Identity] machine=%@ os=%@ build=%@ bundle=%@ pid=%d uid=%d",
          machine, osStr, osBuild, bundleId, getpid(), getuid()];
}

- (void)logWorseQueryProbeWithTarget:(NSString * _Nullable)targetPath
                         logCallback:(CoreLogCallback _Nullable)logCallback
                            runToken:(uint64_t)runToken {
    const char *grpC = se_get_group();
    NSString *grp = grpC ? [NSString stringWithUTF8String:grpC] : @"group.com.research.iosinterface";
    NSURL *groupURL = [[NSFileManager defaultManager]
        containerURLForSecurityApplicationGroupIdentifier:grp];

    [self emitLog:logCallback runToken:runToken format:@"[Gözlem/worse_query/Profile] target=%@ group=%@ appGroupURL=%@",
          targetPath ?: @"/var/mobile",
          grp,
          groupURL ? groupURL.path : @"nil (free-profile expected)"];
}

- (void)logSandboxProbeWithTag:(NSString *)tag
                   logCallback:(CoreLogCallback _Nullable)logCallback
                      runToken:(uint64_t)runToken {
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
        if (![self isRunTokenActive:runToken]) return;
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

        [self emitLog:logCallback runToken:runToken format:@"[Gözlem/Sandbox/%@] %s -> R=%d(e=%d) W=%d(e=%d) stat=%d(e=%d, mode=0%o) lstat=%d(e=%d)",
              tag, p, accR, errR, accW, errW, stRet, errSt, (stRet == 0 ? st.st_mode : 0), lstRet, errLst];
    }
}

- (BOOL)runFullChainWithBootstrapPath:(NSString * _Nullable)bootstrapTarPath
                         entitlements:(NSString * _Nullable)entitlementsXml
                          logCallback:(CoreLogCallback _Nullable)logCallback {
    (void)bootstrapTarPath;
    (void)entitlementsXml;

    uint64_t runToken = next_run_token();
    os_unfair_lock_lock(&gCoreStateLock);
    self.currentRunToken = runToken;
    os_unfair_lock_unlock(&gCoreStateLock);

    CoreLogCallback safeCallback = logCallback ? [logCallback copy] : nil;

    po_reset_metrics();
    po_begin_timer("observer_total");

    [self emitLog:safeCallback runToken:runToken format:@"[Gözlem] Salt-okunur davranış ve telemetri modu aktif (worse_query + ücretsiz profil)."];
    [self logSystemTelemetry:safeCallback runToken:runToken];

    [self emitLog:safeCallback runToken:runToken format:@"[1/3] Sandbox öncesi erişim ve worse_query profil durumu ölçülüyor..."];
    [self logSandboxProbeWithTag:@"pre" logCallback:safeCallback runToken:runToken];
    [self logWorseQueryProbeWithTarget:@"/var/mobile" logCallback:safeCallback runToken:runToken];

    po_begin_timer("obs_sandbox");
    self.sandboxHandle = se_init("/var/mobile");
    double t1 = po_end_timer_ms("obs_sandbox");
    NSString *handleRole = [self classifySandboxHandle:self.sandboxHandle];
    [self emitLog:safeCallback runToken:runToken format:@"[Gözlem/SE] se_init handle=%lld (%@) (%.2f ms).",
          self.sandboxHandle, handleRole, t1];

    [self emitLog:safeCallback runToken:runToken format:@"[1/3] Sandbox sonrası erişim durumu ölçülüyor..."];
    [self logSandboxProbeWithTag:@"post" logCallback:safeCallback runToken:runToken];

    po_begin_timer("obs_driver");
    [self emitLog:safeCallback runToken:runToken format:@"[2/3] IOSurface / AGX / Metal yanıtları gözlemleniyor..."];

    set_active_krw_log_callback(safeCallback, runToken);
    krw_set_log_callback(core_krw_log_bridge);

    int krwRet = krw_init();
    double t2 = po_end_timer_ms("obs_driver");

    uint64_t rawGpuVa = krw_get_agx_va();
    uint64_t span = krw_get_agx_span();
    uint64_t kbase = krw_get_kernel_base();

    [self emitLog:safeCallback runToken:runToken format:@"[Gözlem/IOKit] krw_init dönüş=%d | GPUVA=0x%llx | Span=0x%llx | KBase=0x%llx (%.2f ms).",
          krwRet, rawGpuVa, span, kbase, t2];

    [self emitLog:safeCallback runToken:runToken format:@"[Gözlem/KRW] krw_init=%d lastError=%@",
          krwRet, krw_last_error() ?: @""];

    if (krwRet == 0 && kbase != 0) {
        uint64_t probeVal = kread64(kbase);
        [self emitLog:safeCallback runToken:runToken format:@"[Gözlem/Read64] kread64(0x%llx) -> 0x%llx", kbase, probeVal];
    } else if (krwRet != 0) {
        [self emitLog:safeCallback runToken:runToken format:@"[Gözlem/Read64] krw_init başarısız (kod=%d); Read64 atlandı.", krwRet];
    } else {
        [self emitLog:safeCallback runToken:runToken format:@"[Gözlem/Read64] Geçerli KVA tabanı yakalanmadı; yazma veya proc_t taraması atlandı."];
    }

    double tTotal = po_end_timer_ms("observer_total");
    uint64_t memMB = po_get_resident_memory_bytes() / (1024 * 1024);
    [self emitLog:safeCallback runToken:runToken format:@"[3/3] Gözlem turu tamamlandı (Toplam: %.2f ms | RSS: %llu MB).", tTotal, memMB];

    [self flushMainQueueLogsBestEffort];
    [self shutdownAndCleanup];
    return (krwRet == 0);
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
    void (^cleanupBlock)(void) = ^{
        uint64_t tokenToInvalidate = 0;
        os_unfair_lock_lock(&gCoreStateLock);
        tokenToInvalidate = self.currentRunToken;
        self.currentRunToken = 0;
        os_unfair_lock_unlock(&gCoreStateLock);

        krw_set_log_callback(NULL);
        set_active_krw_log_callback(nil, tokenToInvalidate);
        krw_cleanup();

        if (self.sandboxHandle >= 0) {
            se_release(self.sandboxHandle);
            self.sandboxHandle = -1;
        }
        pp_safe_cleanup();
    };

    if (dispatch_get_specific("com.research.coreengine.barrier") != NULL) {
        cleanupBlock();
    } else {
        dispatch_sync(core_state_barrier_queue(), cleanupBlock);
    }
}

@end
