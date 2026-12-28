// transport.h
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@class KRWModelUnloadTicket;

@interface KRWModelLoadResult : NSObject
@property(nonatomic) BOOL loaded;
@property(nonatomic) BOOL exceptionRaised;
@property(nonatomic) uint64_t programHandle;
@property(nonatomic) uint32_t numInputs;
@property(nonatomic) uint32_t numOutputs;
@property(nonatomic) uint64_t loadDurationNS;
@property(nonatomic, copy) NSString *tag;
@property(nonatomic, copy) NSString *modelFilename;
@property(nonatomic, copy) NSString *errorChain;
@property(nonatomic, strong, nullable) NSError *loadError;
@property(nonatomic, strong, nullable, readonly) KRWModelUnloadTicket *unloadTicket;
@end

@interface KRWTransport : NSObject

@property(nonatomic, readonly) unsigned int qos;

+ (instancetype)sharedTransport;
- (BOOL)startWithError:(NSError * _Nullable * _Nullable)error;
- (nullable KRWModelLoadResult *)loadModelData:(NSData *)data
                                           tag:(NSString *)tag
                                         error:(NSError * _Nullable * _Nullable)error;
- (BOOL)acknowledgeObservedLoadResult:(KRWModelLoadResult *)result
                                error:(NSError * _Nullable * _Nullable)error;
- (void)beginBufferedJournal;
- (void)endBufferedJournal;
- (void)beginBatchedJournal;
- (void)checkpointBatchedJournal;
- (void)endBatchedJournal;
- (void)setStopReadRetriesAfterObservedStore:(BOOL)enabled;
- (BOOL)drainPendingUnloadsWithTimeout:(NSTimeInterval)timeout
                                 error:(NSError * _Nullable * _Nullable)error;
- (BOOL)waitForLoadCapacityWithTimeout:(NSTimeInterval)timeout
                                 error:(NSError * _Nullable * _Nullable)error;

@end

NS_ASSUME_NONNULL_END
