#ifndef SwiftStore_Bridging_Header_h
#define SwiftStore_Bridging_Header_h

#include <stdbool.h>
#include <stdint.h>

/* Core & UI */
#import "CoreEngine.h"
#import "PerformanceOptimization.h"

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

#endif /* SwiftStore_Bridging_Header_h */
