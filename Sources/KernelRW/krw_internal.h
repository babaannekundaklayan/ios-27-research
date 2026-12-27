#import "krw.h"
#import "transport.h"

NS_ASSUME_NONNULL_BEGIN

@interface KRWContext : NSObject

@property(nonatomic, readonly) uint64_t slide;
@property(nonatomic, readonly) uint64_t runtimeKernelBase;
@property(nonatomic, readonly) uint64_t scratchAddress;
@property(nonatomic, readonly, getter=isReady) BOOL ready;
@property(nonatomic, readonly, getter=isStaged) BOOL staged;
@property(nonatomic, readonly, copy) NSString *lastError;

- (instancetype)initWithLogger:(krw_log_block_t _Nullable)logger;
- (void)setSuppressLogging:(BOOL)suppress;
- (BOOL)initializeWithError:(NSError * _Nullable * _Nullable)error;
- (BOOL)zero64AtAddress:(uint64_t)address error:(NSError * _Nullable * _Nullable)error;
- (BOOL)write64MaxAtAddress:(uint64_t)address
                       value:(uint64_t)value
                       error:(NSError * _Nullable * _Nullable)error;
- (BOOL)write64AtAddress:(uint64_t)address
                    value:(uint64_t)value
                    error:(NSError * _Nullable * _Nullable)error;
- (BOOL)read64AtAddress:(uint64_t)address
                   value:(uint64_t * _Nullable)value
                   error:(NSError * _Nullable * _Nullable)error;

@end

// Methods used by the serialized C API. They stay out of krw.h so callers
// cannot accidentally bypass krw_init/krw_kreadbuf/krw_kwritebuf locking.
@interface KRWContext (InternalAPI)

@property(nonatomic, readwrite, getter=isReady) BOOL ready;
@property(nonatomic, readonly) uint64_t capabilities;
@property(nonatomic, readonly, copy) NSString *profileIdentifier;
@property(nonatomic, readonly) size_t bulkReadWindowSize;
@property(nonatomic, readonly) uint64_t reversibleScratchBase;
@property(nonatomic, readonly) size_t reversibleScratchSize;
@property(nonatomic, readonly) BOOL prefersBulkProof;

- (void)recordAPIEvent:(NSString *)line;
- (BOOL)teardownWithError:(NSError * _Nullable * _Nullable)error;
- (BOOL)cleanReadAtAddress:(uint64_t)address
                    output:(void *)output
                      size:(size_t)size
                     error:(NSError * _Nullable * _Nullable)error;
- (BOOL)beginBulkReadSessionWithError:(NSError * _Nullable * _Nullable)error;
- (BOOL)bulkReadAtAddress:(uint64_t)address
                   output:(void *)output
                     size:(size_t)size
                    error:(NSError * _Nullable * _Nullable)error;
- (BOOL)observedWrite64AtAddress:(uint64_t)address
                           value:(uint64_t)value
                           error:(NSError * _Nullable * _Nullable)error;
- (BOOL)write64MaxAtAddress:(uint64_t)address
                       value:(uint64_t)value
                  loadResult:(KRWModelLoadResult * _Nullable * _Nullable)loadResult
                       error:(NSError * _Nullable * _Nullable)error;
- (BOOL)write64ExactAtAddress:(uint64_t)address
                         value:(uint64_t)value
                         error:(NSError * _Nullable * _Nullable)error;
- (BOOL)observedWriteBufferAtAddress:(uint64_t)address
                               input:(const void *)input
                                size:(size_t)size
                               error:(NSError * _Nullable * _Nullable)error;
- (BOOL)runBulkProbeWithError:(NSError * _Nullable * _Nullable)error;
- (BOOL)supportsStableSocketCarrier;
- (BOOL)isStableSocketCarrierActive;
- (BOOL)openStableSocketCarrierWithError:(NSError * _Nullable * _Nullable)error;
- (void)markStableSocketCarrierANEStopped;
- (BOOL)socketCarrierReadAtAddress:(uint64_t)address
                           output:(void *)output
                             size:(size_t)size
                            error:(NSError * _Nullable * _Nullable)error;
- (BOOL)socketCarrierWriteAtAddress:(uint64_t)address
                              input:(const void *)input
                               size:(size_t)size
                              error:(NSError * _Nullable * _Nullable)error;
- (BOOL)closeStableSocketCarrierWithError:(NSError * _Nullable * _Nullable)error;
- (BOOL)endBulkReadSessionWithError:(NSError * _Nullable * _Nullable)error;
- (BOOL)isBulkReadSessionActive;
- (BOOL)cleanWriteAtAddress:(uint64_t)address
                      input:(const void *)input
                       size:(size_t)size
                      error:(NSError * _Nullable * _Nullable)error;
- (BOOL)quiesceTransportWithTimeout:(NSTimeInterval)timeout
                              error:(NSError * _Nullable * _Nullable)error;
- (BOOL)runProofWithError:(NSError * _Nullable * _Nullable)error;

@end

NS_ASSUME_NONNULL_END
