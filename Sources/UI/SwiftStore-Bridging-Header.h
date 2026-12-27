#ifndef SwiftStore_Bridging_Header_h
#define SwiftStore_Bridging_Header_h

#include <stdbool.h>
#include <stdint.h>

/* Core & UI */
#import "CoreEngine.h"
#import "performanceOptimization.h"

/* KernelRW & ANE Transport */
#import "PanicPrevention.h"
#import "RootCheck.h"
#import "EntitlementManager.h"
#import "kernel_rw.h"
#import "transport.h"

/* Sandbox */
#import "AppGroupManager.h"
#import "SymlinkManager.h"
#import "fsgetpath.h"
#import "sandbox_escape.h"
#import "worse_query.h"

/* Rootless */
#import "RootfsManager.h"
#import "BootstrapInjector.h"
#import "FileSystemIntegration.h"
#import "TweakInjector.h"

#ifdef __cplusplus
extern "C" {
#endif

extern void krw_set_mock_provider_enabled(bool enabled);
extern bool krw_is_mock_provider_enabled(void);

#ifdef __cplusplus
}
#endif

#endif /* SwiftStore_Bridging_Header_h */
