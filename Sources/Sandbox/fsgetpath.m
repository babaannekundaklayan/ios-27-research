#include <dirent.h>

NSArray<NSString *> *se_find_paths(const char *filter, uint64_t max_inode) {
    (void)max_inode;
    NSMutableArray<NSString *> *results = [NSMutableArray array];
    NSString *filterStr = (filter && filter[0] != '\0') ? [NSString stringWithUTF8String:filter] : nil;
    NSString *base = NSTemporaryDirectory();
    NSArray<NSString *> *items = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:base error:nil];
    for (NSString *item in items) {
        NSString *full = [base stringByAppendingPathComponent:item];
        if (!filterStr || [full containsString:filterStr]) {
            [results addObject:full];
        }
    }
    return [results copy];
}
