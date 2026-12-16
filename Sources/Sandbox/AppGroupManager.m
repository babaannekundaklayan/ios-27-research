#import <Foundation/Foundation.h>
#include "AppGroupManager.h"

@implementation AppGroupManager {
    NSString *_currentGroup;
    NSURL *_groupRootURL;
}

+ (instancetype)managerWithGroup:(NSString *)groupId {
    if (!groupId || groupId.length == 0) return nil;
    NSFileManager *files = [NSFileManager defaultManager];
    NSURL *groupRoot = [files containerURLForSecurityApplicationGroupIdentifier:groupId];
    if (!groupRoot) return nil;

    AppGroupManager *manager = [[AppGroupManager alloc] init];
    manager->_currentGroup = [groupId copy];
    manager->_groupRootURL = groupRoot;
    return manager;
}

- (BOOL)setCurrentGroup:(NSString *)newGroupId {
    if (!newGroupId || newGroupId.length == 0) return NO;
    NSFileManager *files = [NSFileManager defaultManager];
    NSURL *newRoot = [files containerURLForSecurityApplicationGroupIdentifier:newGroupId];
    if (!newRoot) return NO;

    _currentGroup = [newGroupId copy];
    _groupRootURL = newRoot;
    return YES;
}

- (NSString *)getCurrentGroup {
    return _currentGroup ? [_currentGroup copy] : nil;
}

- (NSURL *)getGroupRootURL {
    return _groupRootURL;
}

- (NSString *)getCachesPath {
    if (!_groupRootURL) return nil;
    return [[_groupRootURL URLByAppendingPathComponent:@"Library/Caches"] path];
}

- (BOOL)restoreCachesDirectory {
    NSString *cachesPath = [self getCachesPath];
    if (!cachesPath) return NO;
    NSFileManager *files = [NSFileManager defaultManager];
    [files removeItemAtPath:cachesPath error:nil];
    return [files createDirectoryAtPath:cachesPath withIntermediateDirectories:YES attributes:nil error:nil];
}

- (BOOL)removeItemAtPath:(NSString *)path error:(NSError **)error {
    NSFileManager *files = [NSFileManager defaultManager];
    NSError *localError = nil;
    BOOL removed = [files removeItemAtPath:path error:&localError];
    if (error) *error = localError;
    return removed || (localError.code == NSFileNoSuchFileError);
}

- (BOOL)createSymbolicLinkAtPath:(NSString *)linkPath withDestinationPath:(NSString *)target error:(NSError **)error {
    NSFileManager *files = [NSFileManager defaultManager];
    return [files createSymbolicLinkAtPath:linkPath withDestinationPath:target error:error];
}

@end
