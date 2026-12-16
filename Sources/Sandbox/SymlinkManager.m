#import <Foundation/Foundation.h>
#include "SymlinkManager.h"

@implementation SymlinkManager {
    NSFileManager *_files;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _files = [NSFileManager defaultManager];
    }
    return self;
}

+ (instancetype)managerWithGroup:(NSString *)group {
    if (!group || group.length == 0) return nil;
    SymlinkManager *symlink = [[SymlinkManager alloc] init];
    NSURL *groupRoot = [symlink containerURLForSecurityApplicationGroupIdentifier:group];
    if (!groupRoot) return nil;
    return symlink;
}

- (BOOL)removeItemAtPath:(NSString *)path error:(NSError **)error {
    return [_files removeItemAtURL:[NSURL fileURLWithPath:path] error:error];
}

- (BOOL)createSymbolicLinkAtPath:(NSString *)linkPath withDestinationPath:(NSString *)target error:(NSError **)error {
    return [_files createSymbolicLinkAtPath:linkPath
                        withDestinationPath:target
                                      error:error];
}

- (NSURL *)containerURLForSecurityApplicationGroupIdentifier:(NSString *)identifier {
    return [_files containerURLForSecurityApplicationGroupIdentifier:identifier];
}

@end
