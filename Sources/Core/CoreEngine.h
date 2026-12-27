#ifndef CoreEngine_h
#define CoreEngine_h

#import <Foundation/Foundation.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^CoreLogCallback)(NSString * _Nullable message);

@interface CoreEngine : NSObject

+ (instancetype)sharedEngine;
+ (instancetype)shared;

- (BOOL)runFullChainWithBootstrapPath:(nullable NSString *)bootstrapTarPath
                         entitlements:(nullable NSString *)entitlementsXml
                          logCallback:(nullable CoreLogCallback)logCallback;

- (BOOL)installTweakAtPath:(NSString *)dylibPath
                 plistPath:(nullable NSString *)plistPath
                 targetPid:(pid_t)pid;

- (BOOL)removeTweakNamed:(NSString *)tweakName;
- (void)shutdownAndCleanup;

@end

NS_ASSUME_NONNULL_END

#endif /* CoreEngine_h */
