#ifndef CoreEngine_h
#define CoreEngine_h

#import <Foundation/Foundation.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

typedef void (^CoreLogCallback)(NSString * _Nullable message);

@interface CoreEngine : NSObject

+ (instancetype _Nonnull)sharedEngine;
+ (instancetype _Nonnull)shared;

- (BOOL)runFullChainWithBootstrapPath:(nullable NSString *)bootstrapTarPath
                         entitlements:(nullable NSString *)entitlementsXml
                          logCallback:(nullable CoreLogCallback)logCallback;

- (BOOL)installTweakAtPath:(NSString * _Nonnull)dylibPath
                 plistPath:(nullable NSString *)plistPath
                 targetPid:(pid_t)pid;

- (BOOL)removeTweakNamed:(NSString * _Nonnull)tweakName;
- (void)shutdownAndCleanup;

@end

#endif /* CoreEngine_h */
