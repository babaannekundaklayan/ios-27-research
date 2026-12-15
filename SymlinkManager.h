#ifndef SymlinkManager_h
#define SymlinkManager_h

#import <Foundation/Foundation.h>

@interface SymlinkManager : NSObject

+ (instancetype)managerWithGroup:(NSString *)group;
- (BOOL)removeItemAtPath:(NSString *)path error:(NSError **)error;
- (BOOL)createSymbolicLinkAtPath:(NSString *)linkPath withDestinationPath:(NSString *)target error:(NSError **)error;
- (NSURL *)containerURLForSecurityApplicationGroupIdentifier:(NSString *)identifier;

@end

#endif /* SymlinkManager_h */