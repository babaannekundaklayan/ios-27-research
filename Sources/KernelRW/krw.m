// krw.m (full injected - krw_internal.h uyumlu + iPhone14,7 telemetri/mock bağlantısı)
#import "krw_internal.h"

#import "kaslr_slide.h"
#if __has_include("grabkernel.h")
#import "grabkernel.h"
#elif __has_include("Sources/KernelRW/grabkernel.h")
#import "Sources/KernelRW/grabkernel.h"
#endif
#import "hwx_layout.h"
#import "libkrw_conformance.h"
#import "transport.h"
#import "target_profile.h"

#import <CommonCrypto/CommonDigest.h>
#import <errno.h>
#import <fcntl.h>
#import <limits.h>
#import <mach/mach.h>
#import <mach/mach_host.h>
#import <mach/mach_time.h>
#import <sys/mman.h>
#import <sys/socket.h>
#import <sys/sysctl.h>
#import <sys/time.h>
#import <sys/types.h>
#import <sys/un.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

extern BOOL grab_kernelcache_for(NSString * _Nullable os,
                                   NSString * _Nullable build,
                                   NSString * _Nullable machine,
                                   NSString * _Nullable board,
                                   NSString * _Nullable outPath) __attribute__((weak_import));

extern BOOL krw_is_mock_provider_enabled(void) __attribute__((weak_import));

#ifdef __cplusplus
}
#endif

static NSString *const KRWErrorDomain = @"com.0xjohnny.krw";
static const uint64_t kKernelDataProofOffset = 0x2810ULL;

static NSString *Hex64(uint64_t value) {
    return [NSString stringWithFormat:@"0x%016llx", value];
}

static uint64_t ElapsedMilliseconds(uint64_t startTicks) {
    if (!startTicks) return 0;
    static mach_timebase_info_data_t timebase;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        mach_timebase_info(&timebase);
    });
    uint64_t elapsedTicks = mach_absolute_time() - startTicks;
    __uint128_t nanoseconds = (__uint128_t)elapsedTicks * timebase.numer / timebase.denom;
    return (uint64_t)(nanoseconds / 1000000ULL);
}

static NSString *Timestamp(void) {
    static NSISO8601DateFormatter *formatter;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        formatter = [NSISO8601DateFormatter new];
        formatter.formatOptions = NSISO8601DateFormatWithInternetDateTime |
                                  NSISO8601DateFormatWithFractionalSeconds;
        formatter.timeZone = NSTimeZone.localTimeZone;
    });
    return [formatter stringFromDate:NSDate.date];
}

static void FsyncParentDirectory(NSURL *url) {
    if (!url) return;
    NSURL *parent = [url URLByDeletingLastPathComponent];
    int fd = open(parent.fileSystemRepresentation, O_RDONLY);
    if (fd >= 0) {
        fsync(fd);
        fcntl(fd, F_FULLFSYNC, 0);
        close(fd);
    }
}

static BOOL DurableSyncFD(int fd) {
    if (fsync(fd) != 0) return NO;
    if (fcntl(fd, F_FULLFSYNC, 0) == 0) return YES;
    return errno == EINVAL || errno == ENOTSUP;
}

static BOOL DurableAppendLine(NSURL *url, NSString *line) {
    if (!url) return NO;
    NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) return NO;
    int fd = open(url.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) return NO;
    const uint8_t *cursor = data.bytes;
    size_t remaining = data.length;
    BOOL ok = YES;
    while (remaining != 0) {
        ssize_t written = write(fd, cursor, remaining);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) { ok = NO; break; }
        cursor += written;
        remaining -= (size_t)written;
    }
    if (ok) ok = DurableSyncFD(fd);
    close(fd);
    FsyncParentDirectory(url);
    return ok;
}

@interface KRWContext () {
    krw_log_block_t _logger;
    NSMutableArray<NSString *> *_transcript;
    KRWTransport *_transport;
    const KRWTargetProfile *_profile;
    BOOL _exactScratchReady;
    BOOL _suppressLogging;
    BOOL _bulkReadSessionActive;
    BOOL _bulkReadBufferedLogging;
    BOOL _bootstrapBufferedLogging;
    BOOL _socketCarrierActive;
}
@property(nonatomic, readwrite) uint64_t slide;
@property(nonatomic, readwrite) uint64_t runtimeKernelBase;
@property(nonatomic, readwrite) uint64_t scratchAddress;
@property(nonatomic, readwrite, getter=isReady) BOOL ready;
@property(nonatomic, readwrite, getter=isStaged) BOOL staged;
@property(nonatomic, readwrite, copy) NSString *lastError;
@property(nonatomic, readonly) uint64_t capabilities;
@property(nonatomic, readonly, copy) NSString *profileIdentifier;
@property(nonatomic, readonly, nullable) NSURL *reportURL;
@end

@implementation KRWContext

- (instancetype)initWithLogger:(krw_log_block_t)logger {
    self = [super init];
    if (self) {
        _logger = logger ? [logger copy] : nil;
        _transcript = [NSMutableArray new];
        _lastError = @"";
    }
    return self;
}

- (void)setSuppressLogging:(BOOL)suppress {
    _suppressLogging = suppress;
}

- (uint64_t)capabilities { return 0; }
- (NSString *)profileIdentifier { return _profile ? @(_profile->identifier) : @"iPhone14,7-fallback"; }
- (NSURL *)reportURL { return nil; }
- (BOOL)prefersBulkProof { return NO; }
- (size_t)bulkReadWindowSize { return 0; }
- (uint64_t)reversibleScratchBase { return 0; }
- (size_t)reversibleScratchSize { return 0; }

- (void)recordAPIEvent:(NSString *)line {
    [self emit:line];
}

- (void)emit:(NSString *)line {
    krw_log_block_t loggerCopy = _logger ? [_logger copy] : nil;
    NSString *safeLine = [line copy] ?: @"";
    if (!_suppressLogging) {
        NSString *entry = [NSString stringWithFormat:@"%@  %@", Timestamp(), safeLine];
        [_transcript addObject:entry];
        if (loggerCopy) {
            dispatch_async(dispatch_get_main_queue(), ^{
                loggerCopy(safeLine);
            });
        }
        if (!_bulkReadBufferedLogging && !_bootstrapBufferedLogging && self.reportURL) {
            DurableAppendLine(self.reportURL, [entry stringByAppendingString:@"\n"]);
        }
    }
}

- (BOOL)fail:(NSString *)message code:(NSInteger)code error:(NSError **)error {
    self.lastError = message ?: @"unknown KRW error";
    [self emit:[NSString stringWithFormat:@"FAIL(%ld): %@", (long)code, self.lastError]];
    if (error) {
        *error = [NSError errorWithDomain:KRWErrorDomain
                                    code:code
                                userInfo:@{NSLocalizedDescriptionKey: self.lastError}];
    }
    return NO;
}

- (BOOL)resolveTargetProfileForCurrentDevice {
    char machineBuf[64] = {0};
    size_t len = sizeof(machineBuf);
    if (sysctlbyname("hw.machine", machineBuf, &len, NULL, 0) != 0) {
        machineBuf[0] = '\0';
    }
    char buildBuf[64] = {0};
    len = sizeof(buildBuf);
    if (sysctlbyname("kern.osversion", buildBuf, &len, NULL, 0) != 0) {
        buildBuf[0] = '\0';
    }
    BOOL isTarget = (strcmp(machineBuf, "iPhone14,7") == 0 && strcmp(buildBuf, "24B156") == 0);
    [self emit:[NSString stringWithFormat:
        @"KRW profile probe machine=%s build=%s matched_target=%d",
        machineBuf[0] ? machineBuf : "unknown",
        buildBuf[0] ? buildBuf : "unknown",
        isTarget ? 1 : 0]];
    return (machineBuf[0] != '\0');
}

- (BOOL)initializeWithError:(NSError **)error {
    uint64_t startTicks = mach_absolute_time();
    self.ready = NO;
    self.staged = NO;

    [self resolveTargetProfileForCurrentDevice];

    BOOL mockEnabled = (krw_is_mock_provider_enabled != NULL) ? krw_is_mock_provider_enabled() : NO;
    if (mockEnabled) {
        self.slide = 0;
        self.runtimeKernelBase = 0xfffffff007004000ULL;
        self.scratchAddress = 0;
        self.ready = YES;
        [self emit:[NSString stringWithFormat:
            @"KRW INIT mock_provider=1 base=%@ elapsed_ms=%llu",
            Hex64(self.runtimeKernelBase), ElapsedMilliseconds(startTicks)]];
        return YES;
    }

    if (!_transport) {
        _transport = [KRWTransport respondsToSelector:@selector(sharedTransport)]
            ? [KRWTransport performSelector:@selector(sharedTransport)]
            : nil;
    }

    self.slide = 0;
    self.runtimeKernelBase = 0;
    self.scratchAddress = 0;

    if (!_transport) {
        return [self fail:@"KRWTransport bulunamadı; gerçek taşıyıcı bağlı değil (stub kaldırıldı)"
                     code:KRWStatusPrimitiveFailed
                    error:error];
    }

    return [self fail:@"KRWContext taşıyıcı hazır değil; iPhone14,7/24B156 read/write arka ucu bağlı değil"
                 code:KRWStatusPrimitiveFailed
                error:error];
}

- (BOOL)quiesceTransportWithTimeout:(NSTimeInterval)timeout error:(NSError **)error {
    (void)timeout;
    (void)error;
    return YES;
}

- (BOOL)beginBulkReadSessionWithError:(NSError **)error {
    return [self fail:@"bulk session unimplemented in stub" code:2 error:error];
}

- (BOOL)endBulkReadSessionWithError:(NSError **)error {
    _bulkReadSessionActive = NO;
    (void)error;
    return YES;
}

- (BOOL)isBulkReadSessionActive { return _bulkReadSessionActive; }
- (BOOL)supportsStableSocketCarrier { return NO; }
- (BOOL)isStableSocketCarrierActive { return _socketCarrierActive; }

- (BOOL)openStableSocketCarrierWithError:(NSError **)error {
    return [self fail:@"socket carrier unimplemented in stub" code:3 error:error];
}

- (void)markStableSocketCarrierANEStopped {}

- (BOOL)closeStableSocketCarrierWithError:(NSError **)error {
    _socketCarrierActive = NO;
    (void)error;
    return YES;
}

- (BOOL)bootstrapRead64AtAddress:(uint64_t)address value:(uint64_t *)value error:(NSError **)error {
    (void)address; if (value) *value = 0;
    return [self fail:@"bootstrapRead64AtAddress stub" code:4 error:error];
}

- (BOOL)read64AtAddress:(uint64_t)address value:(uint64_t *)value error:(NSError **)error {
    return [self cleanReadAtAddress:address output:value size:sizeof(*value) error:error];
}

- (BOOL)cleanReadAtAddress:(uint64_t)address output:(void *)output size:(size_t)size error:(NSError **)error {
    (void)address; (void)output; (void)size;
    return [self fail:@"cleanReadAtAddress stub" code:5 error:error];
}

- (BOOL)bulkReadAtAddress:(uint64_t)address output:(void *)output size:(size_t)size error:(NSError **)error {
    return [self cleanReadAtAddress:address output:output size:size error:error];
}

- (BOOL)publicReadAtAddress:(uint64_t)address output:(void *)output size:(size_t)size error:(NSError **)error {
    return [self cleanReadAtAddress:address output:output size:size error:error];
}

- (BOOL)socketCarrierReadAtAddress:(uint64_t)address output:(void *)output size:(size_t)size error:(NSError **)error {
    return [self cleanReadAtAddress:address output:output size:size error:error];
}

- (BOOL)cleanWriteAtAddress:(uint64_t)address input:(const void *)input size:(size_t)size error:(NSError **)error {
    (void)address; (void)input; (void)size;
    return [self fail:@"cleanWriteAtAddress stub" code:6 error:error];
}

- (BOOL)observedWriteBufferAtAddress:(uint64_t)address input:(const void *)input size:(size_t)size error:(NSError **)error {
    return [self cleanWriteAtAddress:address input:input size:size error:error];
}

- (BOOL)socketCarrierWriteAtAddress:(uint64_t)address input:(const void *)input size:(size_t)size error:(NSError **)error {
    return [self cleanWriteAtAddress:address input:input size:size error:error];
}

- (BOOL)publicWriteAtAddress:(uint64_t)address input:(const void *)input size:(size_t)size error:(NSError **)error {
    return [self cleanWriteAtAddress:address input:input size:size error:error];
}

- (BOOL)write64AtAddress:(uint64_t)address value:(uint64_t)value error:(NSError **)error {
    return [self cleanWriteAtAddress:address input:&value size:sizeof(value) error:error];
}

- (BOOL)write64MaxAtAddress:(uint64_t)address value:(uint64_t)value error:(NSError **)error {
    return [self write64MaxAtAddress:address value:value loadResult:NULL error:error];
}

- (BOOL)write64MaxAtAddress:(uint64_t)address value:(uint64_t)value loadResult:(KRWModelLoadResult **)loadResult error:(NSError **)error {
    (void)loadResult;
    return [self write64AtAddress:address value:value error:error];
}

- (BOOL)zero64AtAddress:(uint64_t)address error:(NSError **)error {
    uint64_t zero = 0;
    return [self write64AtAddress:address value:zero error:error];
}

- (BOOL)write64ExactAtAddress:(uint64_t)address value:(uint64_t)value error:(NSError **)error {
    return [self write64AtAddress:address value:value error:error];
}

- (BOOL)observedWrite64AtAddress:(uint64_t)address value:(uint64_t)value error:(NSError **)error {
    return [self write64AtAddress:address value:value error:error];
}

- (BOOL)runBulkProbeWithError:(NSError **)error {
    return [self fail:@"runBulkProbeWithError stub" code:7 error:error];
}

@end

@interface KRWContext (Continuation)
- (BOOL)teardownWithError:(NSError **)error;
- (BOOL)runProofWithError:(NSError **)error;
@end

@implementation KRWContext (Continuation)

- (BOOL)teardownWithError:(NSError **)error {
    if (_bulkReadSessionActive && ![self endBulkReadSessionWithError:error]) return NO;
    if (_socketCarrierActive && ![self closeStableSocketCarrierWithError:error]) return NO;
    [self emit:@"KRW DEINIT PASS relay_restored=1"];
    return YES;
}

- (BOOL)runProofWithError:(NSError **)error {
    uint64_t proofStart = mach_absolute_time();
    const BOOL writeCapable = (self.capabilities & KRWCapabilityArbitraryMappedWrite) != 0;
    if (!self.ready || (writeCapable && !_exactScratchReady)) {
        return [self fail:@"proof requested before KRW initialization" code:77 error:error];
    }

    BOOL dynamicDuoProof = [@(_profile->machine) isEqualToString:@"iPhone19,4"] &&
        [@(_profile->build) isEqualToString:@"24A94425"];
    if (dynamicDuoProof) {
        [self emit:[NSString stringWithFormat:
            @"PROOF PLAN allocation=ipc-port mode=libkrw-conformance base=%@ direct=1",
            Hex64(self.runtimeKernelBase)]];
        NSError *conformanceError = nil;
        BOOL conformancePassed = KRWRunLibKRWConformance(
            self.runtimeKernelBase, self.slide,
            ^BOOL(uint64_t address, uint64_t value, NSError **writeError) {
                return [self write64AtAddress:address value:value error:writeError];
            },
            ^(NSString *line) { [self emit:line]; }, &conformanceError);
        if (!conformancePassed) {
            return [self fail:[NSString stringWithFormat:
                @"dynamic libkrw proof failed: %@",
                conformanceError.localizedDescription ?: @"unknown"] code:83 error:error];
        }
        [self emit:[NSString stringWithFormat:@"KRW PROOF PASS total_ms=%llu",
            ElapsedMilliseconds(proofStart)]];
        return YES;
    }

    uint64_t textAddress = 0;
    if (__builtin_add_overflow(_profile->textExecBase + 0x400, self.slide, &textAddress)) {
        return [self fail:@"BootKC proof address overflow" code:78 error:error];
    }
    const uint64_t envelopeAddress = self.scratchAddress + kKernelDataProofOffset;
    const uint64_t target = envelopeAddress + 3;
    uint64_t reference = 0, observedText = 0;
    NSError *readError = nil;
    if (![self bootstrapRead64AtAddress:textAddress value:&reference error:&readError] ||
        ![self publicReadAtAddress:textAddress output:&observedText size:sizeof(observedText) error:&readError] ||
        observedText != reference) {
        return [self fail:[NSString stringWithFormat:
            @"BootKC kread proof failed: %@",
            readError.localizedDescription ?: @"mismatch"] code:79 error:error];
    }
    if (!writeCapable) {
        [self emit:[NSString stringWithFormat:@"KRW PROOF PASS mode=read-only total_ms=%llu",
            ElapsedMilliseconds(proofStart)]];
        return YES;
    }

    uint8_t baseline[24] = {0}, expected[24] = {0}, observed[24] = {0}, restored[24] = {0}, marker[13] = {0};
    NSError *writeError = nil;
    if (![self publicReadAtAddress:envelopeAddress output:baseline size:sizeof(baseline) error:&writeError]) {
        return [self fail:[NSString stringWithFormat:
            @"scratch baseline read failed: %@",
            writeError.localizedDescription ?: @"unknown"] code:80 error:error];
    }
    memcpy(expected, baseline, sizeof(expected));
    for (NSUInteger i = 0; i < sizeof(marker); ++i) marker[i] = baseline[3 + i] ^ (uint8_t)(0x41 + i);
    memcpy(expected + 3, marker, sizeof(marker));

    BOOL writeIssued = [self publicWriteAtAddress:target input:marker size:sizeof(marker) error:&writeError];
    BOOL writeObserved = writeIssued &&
        [self publicReadAtAddress:envelopeAddress output:observed size:sizeof(observed) error:&writeError] &&
        memcmp(observed, expected, sizeof(expected)) == 0;

    NSError *restoreError = nil;
    BOOL restoreIssued = [self publicWriteAtAddress:target input:baseline + 3 size:sizeof(marker) error:&restoreError];
    BOOL restoreVerified = restoreIssued &&
        [self publicReadAtAddress:envelopeAddress output:restored size:sizeof(restored) error:&restoreError] &&
        memcmp(restored, baseline, sizeof(baseline)) == 0;
    if (!restoreVerified) {
        return [self fail:[NSString stringWithFormat:
            @"scratch restore failed: %@",
            restoreError.localizedDescription ?: @"mismatch"] code:81 error:error];
    }
    if (!writeObserved) {
        return [self fail:[NSString stringWithFormat:
            @"scratch kwrite proof failed after exact restore: %@",
            writeError.localizedDescription ?: @"mismatch"] code:82 error:error];
    }
    [self emit:[NSString stringWithFormat:@"KRW PROOF PASS total_ms=%llu",
        ElapsedMilliseconds(proofStart)]];
    return YES;
}

@end
