#ifndef AppGroupManager_h
#define AppGroupManager_h

#import <Foundation/Foundation.h>

@interface AppGroupManager : NSObject

+ (instancetype)managerWithGroup:(NSString *)groupId;
- (BOOL)setCurrentGroup:(NSString *)newGroupId;
- (NSString *)getCurrentGroup;
- (NSURL *)getGroupRootURL;
- (NSString *)getCachesPath;
- (BOOL)restoreCachesDirectory;
- (BOOL)removeItemAtPath:(NSString *)path error:(NSError **)error;
- (BOOL)createSymbolicLinkAtPath:(NSString *)linkPath withDestinationPath:(NSString *)target error:(NSError **)error;

@end

#endif /* AppGroupManager_h */
