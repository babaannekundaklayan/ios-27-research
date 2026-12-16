#import "CoreEngine.h"
#include <unistd.h>
#include <string.h>
#include <sys/sysctl.h>

#import "sandbox_escape.h"
#import "kernel_rw.h"
#import "IOKitRecon.h"
#import "RootCheck.h"
#import "EntitlementManager.h"
#import "PanicPrevention.h"
#import "RootfsManager.h"
#import "BootstrapInjector.h"
#import "FileSystemIntegration.h"
#import "TweakInjector.h"
#import "PerformanceOptimization.h"

static NSString *const kDefaultEntitlementsPlist =
    @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
    "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
    "<plist version=\"1.0\"><dict>"
    "<key>platform-application</key><true/>"
    "<key>com.apple.private.security.no-sandbox</key><true/>"
    "<key>get-task-allow</key><true/>"
    "</dict></plist>\n";

@interface CoreEngine ()
@property (nonatomic, assign) int64_t sandboxHandle;
@property (nonatomic, assign) uint64_t currentProcAddr;
@end

@implementation CoreEngine

+ (instancetype)sharedEngine {
    static CoreEngine *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[CoreEngine alloc] init];
        instance.sandboxHandle = -1;
        instance.currentProcAddr = 0;
    });
    return instance;
}

- (void)emitLog:(CoreLogCallback)cb format:(NSString *)fmt, ... {
    if (!fmt) return;
    va_list args;
    va_start(args, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);

    NSLog(@"[CoreEngine] %@", msg);
    if (cb) {
        dispatch_async(dispatch_get_main_queue(), ^{
            cb(msg);
        });
    }
}

- (uint64_t)resolveCurrentProcAddress:(CoreLogCallback)logCallback {
    uint64_t kvaBase = krw_get_kernel_base();
    if (kvaBase == 0) {
        kvaBase = krw_get_agx_va();
    }
    if (kvaBase == 0) {
        [self emitLog:logCallback format:@"UYARI: Geçerli KVA tabanı 0 döndü."];
        return 0;
    }

    if ((kvaBase & 0xFFFFFF0000000000ULL) != 0xFFFFFF0000000000ULL) {
        [self emitLog:logCallback format:@"UYARI: Yalnızca GPUVA (0x%llx) eşlendi; KVA sızıntısı yakalanamadı.", kvaBase];
        return 0;
    }

    pid_t myPid = getpid();
    pid_t myPpid = getppid();

    const struct {
        uint64_t pidOff;
        uint64_t ppidOff;
        uint64_t ucredOff;
    } layouts[] = {
        { 0x60ULL, 0x64ULL, 0x1A8ULL },
        { 0x60ULL, 0x64ULL, 0x1B0ULL },
        { 0x68ULL, 0x6CULL, 0x1B8ULL }
    };

    const uint64_t scanWindow = 0x20000ULL;

    for (size_t l = 0; l < sizeof(layouts) / sizeof(layouts[0]); l++) {
        for (uint64_t off = 0; off < scanWindow; off += 0x10ULL) {
            uint64_t candidate = kvaBase + off;
            uint32_t pidVal = kread32(candidate + layouts[l].pidOff);
            if ((pid_t)pidVal != myPid) continue;

            uint32_t ppidVal = kread32(candidate + layouts[l].ppidOff);
            if ((pid_t)ppidVal != myPpid) continue;

            uint64_t ucredPtr = kread64(candidate + layouts[l].ucredOff);
            if ((ucredPtr & 0xFFFF000000000000ULL) != 0 && (ucredPtr | 0xFFFF000000000000ULL) > 0xFFFFFF0000000000ULL) {
                [self emitLog:logCallback format:@"Bilgi: proc_t eşleşti (layout %zu, addr=0x%llx)", l, candidate];
                return candidate;
            }
        }
    }
    return 0;
}

- (BOOL)runFullChainWithBootstrapPath:(NSString *)bootstrapTarPath
                         entitlements:(NSString *)entitlementsXml
                          logCallback:(CoreLogCallback)logCallback {
    po_reset_metrics();
    po_begin_timer("total_chain");

    // --- FAZ 1: Sandbox Escape ---
    po_begin_timer("faz1_sandbox");
    [self emitLog:logCallback format:@"[1/5] Sandbox Escape başlatılıyor..."];
    self.sandboxHandle = se_init("/var/mobile");
    double t1 = po_end_timer_ms("faz1_sandbox");
    if (self.sandboxHandle < 0) {
        [self emitLog:logCallback format:@"HATA: Sandbox Escape başarısız (kod=%lld, %.2f ms).", self.sandboxHandle, t1];
        return NO;
    }
    [self emitLog:logCallback format:@"OK: Sandbox katmanı hazır (handle=%lld, %.2f ms).", self.sandboxHandle, t1];

    // --- FAZ 2.1: Kernel RW ---
    po_begin_timer("faz2_krw");
    [self emitLog:logCallback format:@"[2/5] Kernel R/W başlatılıyor..."];
    int krwRet = krw_init();
    if (krwRet != KRW_SUCCESS) {
        if (krwRet == KRW_ERR_NO_KVA_LEAK) {
            [self emitLog:logCallback format:@"HATA: Yalnızca GPUVA eşlendi, KVA sızıntısı yakalanamadı (kod=%d).", krwRet];
            [IOKitRecon runSurfaceScanWithCallback:^(NSString *line) {
                [self emitLog:logCallback format:@"%@", line];
            }];
        } else {
            [self emitLog:logCallback format:@"HATA: krw_init başarısız (hata kodu=%d).", krwRet];
        }
        [self shutdownAndCleanup];
        return NO;
    }
    double t2 = po_end_timer_ms("faz2_krw");
    uint64_t activeKva = krw_get_kernel_base() ? krw_get_kernel_base() : krw_get_agx_va();
    [self emitLog:logCallback format:@"OK: KRW aktif (KVA Taban=0x%llx, %.2f ms).", activeKva, t2];

    // --- FAZ 2.2: Root Escalation & Entitlements ---
    po_begin_timer("faz2_root");
    [self emitLog:logCallback format:@"[3/5] Süreç (PID %d) bulunuyor ve Root/Entitlements uygulanıyor...", getpid()];
    self.currentProcAddr = [self resolveCurrentProcAddress:logCallback];
    if (self.currentProcAddr == 0) {
        [self emitLog:logCallback format:@"HATA: Çekirdek proc_t adresi bulunamadı."];
        [self shutdownAndCleanup];
        return NO;
    }

    int rootRet = elevate_to_root(self.currentProcAddr);
    if (rootRet != 0 || !verify_root_privileges()) {
        [self emitLog:logCallback format:@"HATA: Root yetkisi (UID 0) doğrulanamadı (ret=%d, uid=%d).", rootRet, getuid()];
        [self shutdownAndCleanup];
        return NO;
    }

    const char *xmlCStr = (entitlementsXml.length > 0)
        ? entitlementsXml.UTF8String
        : kDefaultEntitlementsPlist.UTF8String;

    if (!em_inject_entitlements(self.currentProcAddr, xmlCStr)) {
        [self emitLog:logCallback format:@"HATA: Entitlement / MACF sandbox genişletme başarısız."];
        [self shutdownAndCleanup];
        return NO;
    }
    double t3 = po_end_timer_ms("faz2_root");
    [self emitLog:logCallback format:@"OK: UID=%d, Sandbox etiketi temizlendi (%.2f ms).", getuid(), t3];

    // --- FAZ 3.1: Rootless Mount & Preboot Link ---
    po_begin_timer("faz3_rootfs");
    [self emitLog:logCallback format:@"[4/5] Rootless /var/jb ortamı bağlanıyor..."];
    if (!rf_mount_rootless_env()) {
        [self emitLog:logCallback format:@"HATA: /private/preboot -> /var/jb bağlantısı kurulamadı."];
        [self shutdownAndCleanup];
        return NO;
    }
    double t4 = po_end_timer_ms("faz3_rootfs");
    [self emitLog:logCallback format:@"OK: /var/jb yazma erişimi doğrulandı (%.2f ms).", t4];

    // --- FAZ 3.2 & 3.3: Bootstrap & Directory Structure ---
    po_begin_timer("faz3_bootstrap");
    [self emitLog:logCallback format:@"[5/5] Bootstrap dizin yapısı hazırlanıyor..."];
    if (!bi_prepare_jb_environment()) {
        [self emitLog:logCallback format:@"HATA: /var/jb alt dizinleri oluşturulamadı."];
        [self shutdownAndCleanup];
        return NO;
    }

    if (bootstrapTarPath.length > 0) {
        if (access(bootstrapTarPath.UTF8String, F_OK) == 0) {
            if (!bi_extract_bootstrap(bootstrapTarPath.UTF8String, "/var/jb")) {
                [self emitLog:logCallback format:@"HATA: Bootstrap arşivi açılamadı: %@", bootstrapTarPath];
                [self shutdownAndCleanup];
                return NO;
            }
            [self emitLog:logCallback format:@"OK: Bootstrap arşivi açıldı."];
        } else {
            [self emitLog:logCallback format:@"UYARI: Bootstrap arşivi bulunamadı (%@), çıkarma adımı atlandı.", bootstrapTarPath];
        }
    }

    if (!bi_verify_bootstrap_integrity() || !fsi_verify_system_paths("/var/jb")) {
        [self emitLog:logCallback format:@"HATA: Sistem dizin bütünlüğü doğrulanamadı."];
        [self shutdownAndCleanup];
        return NO;
    }
    double t5 = po_end_timer_ms("faz3_bootstrap");
    double tTotal = po_end_timer_ms("total_chain");
    uint64_t memMB = po_get_resident_memory_bytes() / (1024 * 1024);

    [self emitLog:logCallback format:@"TAMAMLANDI: Tüm zincir başarıyla çalıştı (Bootstrap: %.2f ms | Toplam: %.2f ms | RAM: %llu MB).",
          t5, tTotal, memMB];
    return YES;
}

- (BOOL)installTweakAtPath:(NSString *)dylibPath
                 plistPath:(NSString *)plistPath
                 targetPid:(pid_t)pid {
    if (dylibPath.length == 0) return NO;
    const char *plistCStr = (plistPath.length > 0) ? plistPath.UTF8String : NULL;
    if (!ti_install_dylib(dylibPath.UTF8String, plistCStr)) {
        return NO;
    }
    if (pid > 0) {
        return ti_inject_into_process(pid, dylibPath.UTF8String);
    }
    return YES;
}

- (BOOL)removeTweakNamed:(NSString *)tweakName {
    if (tweakName.length == 0) return NO;
    return ti_remove_tweak(tweakName.UTF8String);
}

- (void)shutdownAndCleanup {
    if (self.sandboxHandle >= 0) {
        se_release(self.sandboxHandle);
        self.sandboxHandle = -1;
    }
    self.currentProcAddr = 0;
    pp_safe_cleanup();
}

@end
