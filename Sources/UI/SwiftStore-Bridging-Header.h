#ifndef SwiftStore_Bridging_Header_h
#define SwiftStore_Bridging_Header_h

#include <stdbool.h>
#import "CoreEngine.h"
#import "PerformanceOptimization.h"
#import "PanicPrevention.h"
#import "kernel_rw.h"
#import "sandbox_escape.h"
#import "RootCheck.h"
#import "EntitlementManager.h"
// Henüz eklenmemiş başlıklar (dosyaları geldiğinde aç):
// #import "RootfsManager.h"
// #import "BootstrapInjector.h"
// #import "FileSystemIntegration.h"
// #import "TweakInjector.h"

#ifdef __cplusplus
extern "C" {
#endif

extern void krw_set_mock_provider_enabled(bool enabled);
extern bool krw_is_mock_provider_enabled(void);

#ifdef __cplusplus
}
#endif

#endif /* SwiftStore_Bridging_Header_h */
