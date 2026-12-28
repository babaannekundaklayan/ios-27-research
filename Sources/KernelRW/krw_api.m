// krw_api.m (full injected - Terminus hat + CoreEngine uyumluluk + birleşik log köprüsü)
#import "krw_internal.h"
#import "kernel_rw.h"

#import <mach/mach_time.h>
#import <os/lock.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static KRWContext *gContext;
static krw_log_block_t gLogger;
static krw_log_callback_t gCL_LogCallback;
static NSString *gLastError = @"";
static os_unfair_lock gStateLock = OS_UNFAIR_LOCK_INIT;
static const NSTimeInterval KRWDeinitQuiesceTimeout = 180.0;

static NSRecursiveLock *GlobalLock(void) {
    static NSRecursiveLock *lock;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        lock = [NSRecursiveLock new];
        lock.name = @"Terminus.krw";
    });
    return lock;
}

static BOOL IsCanonicalKernelAddress(uint64_t address) {
    uint64_t normalized = address | 0x0f00000000000000ULL;
    return (normalized & 0xffff800000000000ULL) ==
        0xffff800000000000ULL;
}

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
    __uint128_t nanoseconds = (__uint128_t)elapsedTicks * timebase.numer /
        timebase.denom;
    return (uint64_t)(nanoseconds / 1000000ULL);
}

static void StoreLastError(NSString *message) {
    NSString *copied = [message copy] ?: @"unknown KRW error";
    os_unfair_lock_lock(&gStateLock);
    gLastError = copied;
    os_unfair_lock_unlock(&gStateLock);
}

static NSString *CopyLastError(void) {
    os_unfair_lock_lock(&gStateLock);
    NSString *copied = [gLastError copy] ?: @"";
    os_unfair_lock_unlock(&gStateLock);
    return copied;
}

static void StoreLogger(krw_log_block_t logger) {
    krw_log_block_t copied = logger ? [logger copy] : nil;
    os_unfair_lock_lock(&gStateLock);
    gLogger = copied;
    os_unfair_lock_unlock(&gStateLock);
}

static krw_log_block_t CopyLogger(void) {
    os_unfair_lock_lock(&gStateLock);
    krw_log_block_t copied = gLogger ? [gLogger copy] : nil;
    os_unfair_lock_unlock(&gStateLock);
    return copied;
}

static void StoreCLogger(krw_log_callback_t cb) {
    os_unfair_lock_lock(&gStateLock);
    gCL_LogCallback = cb;
    os_unfair_lock_unlock(&gStateLock);
}

static void EmitCLog(NSString *message) {
    if (!message.length) return;
    krw_log_callback_t cb = nil;
    os_unfair_lock_lock(&gStateLock);
    cb = gCL_LogCallback;
    os_unfair_lock_unlock(&gStateLock);
    if (cb) {
        cb(message.UTF8String);
    }
}

static void EmitUnifiedLog(KRWContext * _Nullable ctx, NSString *message) {
    if (!message.length) return;
    EmitCLog(message);
    if (ctx) {
        [ctx recordAPIEvent:message];
        return;
    }
    krw_log_block_t logger = CopyLogger();
    if (logger) {
        NSString *logCopy = [message copy];
        dispatch_async(dispatch_get_main_queue(), ^{
            logger(logCopy);
        });
    }
}

static KRWContext * _Nullable CopyContextLocked(void) {
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        return gContext;
    } @finally {
        [lock unlock];
    }
}

static int SetError(KRWStatus status, NSString *message) {
    NSString *safeMsg = [message copy] ?: @"unknown KRW error";
    StoreLastError(safeMsg);
    NSString *formatted = [NSString stringWithFormat:@"status=%ld %@", (long)status, safeMsg];
    EmitCLog(formatted);

    KRWContext *ctx = CopyContextLocked();
    if (ctx) {
        NSString *event = [NSString stringWithFormat:
            @"KRW_API FAIL status=%ld %@", (long)status, safeMsg];
        __weak KRWContext *weakCtx = ctx;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            KRWContext *strongCtx = weakCtx;
            if (!strongCtx || !strongCtx.ready) return;
            [strongCtx recordAPIEvent:event];
        });
    } else {
        krw_log_block_t logger = CopyLogger();
        if (logger) {
            NSString *logCopy = [safeMsg copy];
            dispatch_async(dispatch_get_main_queue(), ^{
                logger(logCopy);
            });
        }
    }
    return (int)status;
}

static int ValidateBuffer(uint64_t address,
                          const void *buffer,
                          size_t size,
                          NSString *operation) {
    KRWContext *ctx = CopyContextLocked();
    if (!ctx || !ctx.ready) {
        return SetError(KRWStatusNotReady, @"KRW is not initialized");
    }
    if (size == 0) return KRWStatusOK;
    if (!buffer) {
        return SetError(KRWStatusInvalidArgument,
            [NSString stringWithFormat:@"%@ buffer is null", operation]);
    }

    uint64_t end = 0;
    if (!IsCanonicalKernelAddress(address) ||
        __builtin_add_overflow(address, (uint64_t)size - 1, &end) ||
        !IsCanonicalKernelAddress(end)) {
        return SetError(KRWStatusOutOfRange,
            [NSString stringWithFormat:
                @"%@ range %@+0x%zx is not canonical kernel memory",
                operation, Hex64(address), size]);
    }
    return KRWStatusOK;
}

static int RunProofLocked(void) {
    KRWContext *ctx = gContext;
    if (!ctx || !ctx.ready) {
        return SetError(KRWStatusNotReady, @"probe requested before init");
    }

    NSError *proofError = nil;
    BOOL bulkProof = ctx.prefersBulkProof;
    if (bulkProof) {
        EmitUnifiedLog(ctx, @"KRW_API PROOF_BULK BEGIN");
    }

    BOOL proofPassed = bulkProof ?
            [ctx runBulkProbeWithError:&proofError] :
            [ctx runProofWithError:&proofError];
    if (bulkProof && proofPassed) {
        EmitUnifiedLog(ctx, @"KRW_API PROOF_BULK END");
    }
    if (!proofPassed) {
        NSString *message = proofError.localizedDescription ?:
            @"KRW proof failed";
        return SetError(KRWStatusVerificationFailed,
            message.length ? message : (ctx.lastError ?: @"KRW proof failed"));
    }

    StoreLastError(@"");
    EmitUnifiedLog(ctx, @"KRW_API PROBE PASS");
    return KRWStatusOK;
}

static int RunStableAPIRegressionLocked(void) {
    KRWInfo info = krw_info();
    const uint64_t requiredCapabilities =
        KRWCapabilityArbitraryMappedRead |
        KRWCapabilityArbitraryMappedWrite |
        KRWCapabilityPersistentLifecycle;
    KRWContext *ctx = gContext;
    if (!ctx || ![ctx isStableSocketCarrierActive] ||
        (info.capabilities & requiredCapabilities) != requiredCapabilities ||
        info.sourceGuardSize != 0 ||
        !info.reversibleScratchBase ||
        info.reversibleScratchSize < sizeof(uint64_t)) {
        return SetError(KRWStatusVerificationFailed,
            @"stable API regression has no verified scratch or socket carrier");
    }
    uint64_t address = info.reversibleScratchBase;
    uint64_t baseline = 0, observed = 0;
    int status = krw_kreadbuf(address, &baseline, sizeof(baseline));
    if (status != KRWStatusOK) return status;
    uint64_t changed = baseline ^ UINT64_C(0x0101010101010101);
    BOOL needsRestore = YES;
    NSString *failure = nil;
    status = krw_kwritebuf(address, &changed, sizeof(changed));
    if (status != KRWStatusOK) {
        failure = krw_last_error();
    } else {
        status = krw_kreadbuf(address, &observed, sizeof(observed));
        if (status != KRWStatusOK || observed != changed) {
            failure = status == KRWStatusOK ?
                @"stable API kernel write readback differed" : krw_last_error();
        }
    }
    if (!failure) {
        status = krw_kwritebuf(address, &baseline, sizeof(baseline));
        if (status != KRWStatusOK) {
            failure = krw_last_error();
        } else {
            status = krw_kreadbuf(address, &observed, sizeof(observed));
            if (status != KRWStatusOK || observed != baseline) {
                failure = status == KRWStatusOK ?
                    @"stable API kernel restore readback differed" :
                    krw_last_error();
            } else {
                needsRestore = NO;
            }
        }
    }
    if (!failure) {
        for (unsigned iteration = 0; iteration < 128; ++iteration) {
            status = krw_kreadbuf(address, &observed, sizeof(observed));
            if (status != KRWStatusOK || observed != baseline) {
                failure = [NSString stringWithFormat:
                    @"stable API repeated kernel read failed at %u: %@",
                    iteration, status == KRWStatusOK ? @"mismatch" :
                    krw_last_error()];
                break;
            }
        }
    }
    if (needsRestore) {
        int restoreStatus = krw_kwritebuf(address, &baseline,
                                         sizeof(baseline));
        uint64_t restored = 0;
        BOOL clean = restoreStatus == KRWStatusOK &&
            krw_kreadbuf(address, &restored, sizeof(restored)) ==
                KRWStatusOK && restored == baseline;
        EmitUnifiedLog(ctx, [NSString stringWithFormat:
            @"KRW_API SOCKET_REGRESSION recovery_restored=%d", clean]);
        if (!clean) {
            return SetError(KRWStatusVerificationFailed,
                @"stable API scratch restore failed");
        }
    }
    if (failure) return SetError(KRWStatusVerificationFailed, failure);
    EmitUnifiedLog(ctx, [NSString stringWithFormat:
        @"KRW_API SOCKET_REGRESSION PASS profile=%@ scratch=%@ read=1 write_restore=1 repeated_reads=128 ane_per_operation=0 mutex_poisoned=0",
        ctx.profileIdentifier, Hex64(address)]);
    return KRWStatusOK;
}

static int krw_init_internal(krw_log_block_t logger) {
    uint64_t start = mach_absolute_time();
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        if (logger) StoreLogger(logger);
        krw_log_block_t activeLogger = CopyLogger();
        if (!gContext) {
            gContext = [[KRWContext alloc] initWithLogger:activeLogger];
        }
        EmitUnifiedLog(gContext, @"KRW_API INIT BEGIN");

        NSError *error = nil;
        if (![gContext initializeWithError:&error]) {
            NSString *detail = error.localizedDescription ?:
                (gContext.lastError ?: @"KRW init failed");
            return SetError(KRWStatusPrimitiveFailed,
                [NSString stringWithFormat:@"initializeWithError: %@", detail]);
        }
        if (gContext.staged) {
            StoreLastError(@"slide cached; invoke init again on this boot");
            EmitUnifiedLog(gContext, [NSString stringWithFormat:
                @"KRW_API INIT staged elapsed_ms=%llu",
                ElapsedMilliseconds(start)]);
            return KRWStatusSlideStaged;
        }
        if (!gContext.ready) {
            return SetError(KRWStatusNotReady,
                            @"KRW initialization returned not-ready");
        }

        if ([NSProcessInfo.processInfo.arguments containsObject:@"--krw-proof"]) {
            int proofStatus = RunProofLocked();
            if (proofStatus != KRWStatusOK) return proofStatus;
        }
        if ([NSProcessInfo.processInfo.arguments
                containsObject:@"--fast-bulk-rw-proof"]) {
            NSError *bulkError = nil;
            if (![gContext runBulkProbeWithError:&bulkError]) {
                return SetError(KRWStatusVerificationFailed,
                    bulkError.localizedDescription ?: (gContext.lastError ?: @"bulk probe failed"));
            }
            EmitUnifiedLog(gContext, @"KRW_API BULK_PROBE PASS");
        }
        if ([gContext supportsStableSocketCarrier]) {
            NSError *carrierError = nil;
            if (![gContext openStableSocketCarrierWithError:&carrierError]) {
                return SetError(KRWStatusVerificationFailed,
                    carrierError.localizedDescription ?: (gContext.lastError ?: @"socket carrier failed"));
            }
            if (![gContext quiesceTransportWithTimeout:
                    KRWDeinitQuiesceTimeout error:&carrierError]) {
                NSError *closeError = nil;
                [gContext closeStableSocketCarrierWithError:&closeError];
                return SetError(KRWStatusPrimitiveFailed,
                    [NSString stringWithFormat:@"ANE stop failed: %@; socket cleanup: %@",
                    carrierError.localizedDescription ?: @"unknown",
                    closeError.localizedDescription ?: @"complete"]);
            }
            [gContext markStableSocketCarrierANEStopped];
            EmitUnifiedLog(gContext,
                @"KRW_API SOCKET_CARRIER ready ane_stopped=1");
        }
        StoreLastError(@"");
        EmitUnifiedLog(gContext, [NSString stringWithFormat:
            @"KRW_API INIT ready slide=%@ base=%@ capabilities=0x%llx elapsed_ms=%llu",
            Hex64(gContext.slide), Hex64(gContext.runtimeKernelBase),
            (unsigned long long)gContext.capabilities,
            ElapsedMilliseconds(start)]);
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_init(void) {
    return krw_init_internal(nil);
}

int krw_init_with_logger(krw_log_block_t logger) {
    return krw_init_internal(logger);
}

int krw_deinit(void) {
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        KRWContext *ctx = gContext;
        if (ctx) {
            EmitUnifiedLog(ctx, @"KRW_API DEINIT BEGIN");
            if (ctx.isBulkReadSessionActive) {
                NSError *bulkError = nil;
                if (![ctx endBulkReadSessionWithError:&bulkError]) {
                    return SetError(KRWStatusPrimitiveFailed,
                        [NSString stringWithFormat:
                            @"bulk cleanup before deinit failed: %@",
                            bulkError.localizedDescription ?:
                                @"cache-pointer cleanup failed"]);
                }
            }
            NSError *quiesceError = nil;
            if (![ctx
                    quiesceTransportWithTimeout:KRWDeinitQuiesceTimeout
                                          error:&quiesceError]) {
                return SetError(KRWStatusPrimitiveFailed,
                    [NSString stringWithFormat:
                        @"transport quiesce before deinit failed: %@",
                        quiesceError.localizedDescription ?:
                            @"ANE unload drain failed"]);
            }
            EmitUnifiedLog(ctx, @"KRW_API DEINIT transport_quiesced=1");
            NSError *error = nil;
            if (![ctx teardownWithError:&error]) {
                return SetError(KRWStatusPrimitiveFailed,
                    error.localizedDescription ?: @"KRW teardown failed");
            }
            ctx.ready = NO;
        }
        gContext = nil;
        StoreLogger(nil);
        StoreLastError(@"");
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kreadbuf(uint64_t address, void *output, size_t size) {
    uint64_t start = mach_absolute_time();
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        int status = ValidateBuffer(address, output, size, @"kreadbuf");
        if (status != KRWStatusOK || size == 0) return status;
        KRWContext *ctx = gContext;
        if ([ctx supportsStableSocketCarrier]) {
            if (![ctx isStableSocketCarrierActive]) {
                return SetError(KRWStatusNotReady,
                    @"stable socket carrier is not ready for kreadbuf");
            }
            NSError *socketError = nil;
            if (![ctx socketCarrierReadAtAddress:address output:output
                                              size:size error:&socketError]) {
                return SetError(KRWStatusPrimitiveFailed,
                    socketError.localizedDescription ?: @"socket read failed");
            }
            StoreLastError(@"");
            EmitUnifiedLog(ctx, [NSString stringWithFormat:
                @"KRW_API kreadbuf PASS address=%@ size=0x%zx route=socket ane_per_operation=0 elapsed_ms=%llu",
                Hex64(address), size, ElapsedMilliseconds(start)]);
            return KRWStatusOK;
        }
        if (!(ctx.capabilities & KRWCapabilityArbitraryMappedRead)) {
            return SetError(KRWStatusNotReady,
                @"kreadbuf is unavailable: this profile has no sealed "
                @"arbitrary-read carrier");
        }

        NSError *error = nil;
        BOOL bulkRoute = ctx.isBulkReadSessionActive;
        BOOL readOK = bulkRoute ?
            [ctx bulkReadAtAddress:address output:output
                                size:size error:&error] :
            [ctx cleanReadAtAddress:address output:output
                                 size:size error:&error];
        if (!readOK) {
            return SetError(KRWStatusPrimitiveFailed,
                [NSString stringWithFormat:@"kreadbuf %@ failed: %@",
                    Hex64(address),
                    error.localizedDescription ?: (ctx.lastError ?: @"read failed")]);
        }
        StoreLastError(@"");
        EmitUnifiedLog(ctx, [NSString stringWithFormat:
            @"KRW_API kreadbuf PASS address=%@ size=0x%zx route=%@ elapsed_ms=%llu",
            Hex64(address), size, bulkRoute ? @"ack-cache" : @"sealed-read",
            ElapsedMilliseconds(start)]);
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kread_bulk_session_begin(void) {
    uint64_t start = mach_absolute_time();
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        KRWContext *ctx = gContext;
        if (!ctx || !ctx.ready) {
            return SetError(KRWStatusNotReady,
                @"bulk session requested before KRW initialization");
        }
        if ([ctx supportsStableSocketCarrier]) {
            return SetError(KRWStatusInvalidArgument,
                @"bulk ANE session is unavailable after socket carrier setup");
        }
        NSError *error = nil;
        if (![ctx beginBulkReadSessionWithError:&error]) {
            return SetError(KRWStatusPrimitiveFailed,
                error.localizedDescription ?: @"bulk session begin failed");
        }
        StoreLastError(@"");
        EmitUnifiedLog(ctx, [NSString stringWithFormat:
            @"KRW_API bulk_session_begin PASS elapsed_ms=%llu",
            ElapsedMilliseconds(start)]);
        [ctx setSuppressLogging:YES];
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kread_bulk_session_end(void) {
    uint64_t start = mach_absolute_time();
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        KRWContext *ctx = gContext;
        if (!ctx) {
            return SetError(KRWStatusNotReady,
                @"bulk cleanup requested without a context");
        }
        NSError *error = nil;
        if (![ctx endBulkReadSessionWithError:&error]) {
            return SetError(KRWStatusPrimitiveFailed,
                error.localizedDescription ?: @"bulk session cleanup failed");
        }
        StoreLastError(@"");
        EmitUnifiedLog(ctx, [NSString stringWithFormat:
            @"KRW_API bulk_session_end PASS elapsed_ms=%llu",
            ElapsedMilliseconds(start)]);
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kmax64(uint64_t address, uint64_t value) {
    uint64_t start = mach_absolute_time();
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        KRWContext *ctx = gContext;
        if (!ctx || !ctx.ready) {
            return SetError(KRWStatusNotReady, @"kmax64 before krw_init");
        }
        if ([ctx supportsStableSocketCarrier]) {
            return SetError(KRWStatusInvalidArgument,
                @"atomic kmax64 is unavailable after ANE stops");
        }
        NSError *error = nil;
        if (![ctx write64MaxAtAddress:address value:value
                             loadResult:NULL error:&error]) {
            return SetError(KRWStatusPrimitiveFailed,
                [NSString stringWithFormat:@"kmax64 %@ failed: %@",
                    Hex64(address),
                    error.localizedDescription ?: (ctx.lastError ?: @"kmax64 failed")]);
        }
        StoreLastError(@"");
        EmitUnifiedLog(ctx, [NSString stringWithFormat:
            @"KRW_API kmax64 PASS address=%@ value=%@ elapsed_ms=%llu",
            Hex64(address), Hex64(value), ElapsedMilliseconds(start)]);
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kzero64(uint64_t address) {
    uint64_t start = mach_absolute_time();
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        KRWContext *ctx = gContext;
        if (!ctx || !ctx.ready) {
            return SetError(KRWStatusNotReady, @"kzero64 before krw_init");
        }
        if ([ctx supportsStableSocketCarrier]) {
            uint64_t zero = 0;
            return krw_kwritebuf(address, &zero, sizeof(zero));
        }
        NSError *error = nil;
        if (![ctx zero64AtAddress:address error:&error]) {
            return SetError(KRWStatusPrimitiveFailed,
                [NSString stringWithFormat:@"kzero64 %@ failed: %@",
                    Hex64(address),
                    error.localizedDescription ?: (ctx.lastError ?: @"kzero64 failed")]);
        }
        StoreLastError(@"");
        EmitUnifiedLog(ctx, [NSString stringWithFormat:
            @"KRW_API kzero64 PASS address=%@ elapsed_ms=%llu",
            Hex64(address), ElapsedMilliseconds(start)]);
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kwrite64_exact(uint64_t address, uint64_t value) {
    uint64_t start = mach_absolute_time();
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        KRWContext *ctx = gContext;
        if (!ctx || !ctx.ready) {
            return SetError(KRWStatusNotReady, @"kwrite64_exact before krw_init");
        }
        if ([ctx supportsStableSocketCarrier]) {
            return krw_kwritebuf(address, &value, sizeof(value));
        }
        NSError *error = nil;
        if (![ctx write64ExactAtAddress:address value:value error:&error]) {
            return SetError(KRWStatusPrimitiveFailed,
                [NSString stringWithFormat:@"kwrite64_exact %@ failed: %@",
                    Hex64(address),
                    error.localizedDescription ?: (ctx.lastError ?: @"kwrite64_exact failed")]);
        }
        StoreLastError(@"");
        EmitUnifiedLog(ctx, [NSString stringWithFormat:
            @"KRW_API kwrite64_exact PASS address=%@ value=%@ elapsed_ms=%llu",
            Hex64(address), Hex64(value), ElapsedMilliseconds(start)]);
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_transport_quiesce(uint32_t timeout_ms) {
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        KRWContext *ctx = gContext;
        if (!ctx) {
            return SetError(KRWStatusNotReady,
                @"transport quiesce requested without a context");
        }
        NSError *error = nil;
        NSTimeInterval timeout = (NSTimeInterval)timeout_ms / 1000.0;
        if (![ctx quiesceTransportWithTimeout:timeout error:&error]) {
            return SetError(KRWStatusPrimitiveFailed,
                error.localizedDescription ?: @"ANE unload drain failed");
        }
        StoreLastError(@"");
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kwrite64_observed(uint64_t address, uint64_t value) {
    uint64_t start = mach_absolute_time();
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        int status = ValidateBuffer(address, &value, sizeof(value),
                                    @"kwrite64_observed");
        if (status != KRWStatusOK) return status;
        if ((address & 7) != 0) {
            return SetError(KRWStatusInvalidArgument,
                @"kwrite64_observed requires an aligned qword");
        }
        KRWContext *ctx = gContext;
        if (!ctx.isBulkReadSessionActive) {
            return SetError(KRWStatusNotReady,
                @"kwrite64_observed requires an open bulk session");
        }
        NSError *error = nil;
        if (![ctx observedWrite64AtAddress:address value:value
                                       error:&error]) {
            return SetError(KRWStatusPrimitiveFailed,
                [NSString stringWithFormat:
                    @"kwrite64_observed %@ failed: %@", Hex64(address),
                    error.localizedDescription ?: (ctx.lastError ?: @"observed write failed")]);
        }
        StoreLastError(@"");
        EmitUnifiedLog(ctx, [NSString stringWithFormat:
            @"KRW_API kwrite64_observed PASS address=%@ elapsed_ms=%llu",
            Hex64(address), ElapsedMilliseconds(start)]);
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kwritebuf(uint64_t address, const void *input, size_t size) {
    uint64_t start = mach_absolute_time();
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        int status = ValidateBuffer(address, input, size, @"kwritebuf");
        if (status != KRWStatusOK || size == 0) return status;
        KRWContext *ctx = gContext;
        if ([ctx supportsStableSocketCarrier]) {
            if (![ctx isStableSocketCarrierActive]) {
                return SetError(KRWStatusNotReady,
                    @"stable socket carrier is not ready for kwritebuf");
            }
            NSError *socketError = nil;
            if (![ctx socketCarrierWriteAtAddress:address input:input
                                               size:size error:&socketError]) {
                return SetError(KRWStatusPrimitiveFailed,
                    socketError.localizedDescription ?: @"socket write failed");
            }
            StoreLastError(@"");
            EmitUnifiedLog(ctx, [NSString stringWithFormat:
                @"KRW_API kwritebuf PASS address=%@ size=0x%zx route=socket ane_per_operation=0 neighbors_restored=1 elapsed_ms=%llu",
                Hex64(address), size, ElapsedMilliseconds(start)]);
            return KRWStatusOK;
        }
        if (!(ctx.capabilities & KRWCapabilityArbitraryMappedWrite)) {
            return SetError(KRWStatusNotReady,
                @"kwritebuf is unavailable: this profile has no sealed "
                @"arbitrary-write carrier");
        }

        NSError *error = nil;
        BOOL bulkRoute = ctx.isBulkReadSessionActive;
        BOOL written = bulkRoute ?
            [ctx observedWriteBufferAtAddress:address input:input
                                           size:size error:&error] :
            [ctx cleanWriteAtAddress:address input:input
                                  size:size error:&error];
        if (!written) {
            return SetError(KRWStatusPrimitiveFailed,
                [NSString stringWithFormat:@"kwritebuf %@ failed: %@",
                    Hex64(address),
                    error.localizedDescription ?: (ctx.lastError ?: @"write failed")]);
        }
        StoreLastError(@"");
        BOOL transientZero =
            (ctx.capabilities & KRWCapabilityTransientZeroWrite) != 0;
        EmitUnifiedLog(ctx, [NSString stringWithFormat:
            @"KRW_API kwritebuf PASS address=%@ size=0x%zx route=%@ transient_zero=%d neighbors_restored=1 elapsed_ms=%llu",
            Hex64(address), size,
            bulkRoute ? @"observed-cache" : @"sealed-exact",
            transientZero, ElapsedMilliseconds(start)]);
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

BOOL krw_is_ready(void) {
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        return gContext.ready;
    } @finally {
        [lock unlock];
    }
}

KRWInfo krw_info(void) {
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        KRWInfo info = {0};
        KRWContext *ctx = gContext;
        if (!ctx || !ctx.ready) return info;
        info.kernelSlide = ctx.slide;
        info.kernelBase = ctx.runtimeKernelBase;
        info.capabilities = ctx.capabilities;
        if (info.capabilities & KRWCapabilityArbitraryMappedRead) {
            info.readableBase = 0xffff800000000000ULL;
            info.readableSize = 0x00007fffffffffffULL;
            info.primitiveReadSize = sizeof(uint64_t);
            info.sourceGuardSize = [ctx isStableSocketCarrierActive] ?
                0 : 0x30;
            info.bulkReadWindowSize = ctx.bulkReadWindowSize;
            if (info.capabilities & KRWCapabilityArbitraryMappedWrite) {
                info.reversibleScratchBase =
                    ctx.reversibleScratchBase;
                info.reversibleScratchSize =
                    ctx.reversibleScratchSize;
            }
        }
        return info;
    } @finally {
        [lock unlock];
    }
}

NSString *krw_last_error(void) {
    return CopyLastError();
}

int krw_run_probe(void) {
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        KRWContext *ctx = gContext;
        return ctx && [ctx supportsStableSocketCarrier] ?
            RunStableAPIRegressionLocked() : RunProofLocked();
    } @finally {
        [lock unlock];
    }
}

int krw_run_bulk_probe(void) {
    NSRecursiveLock *lock = GlobalLock();
    [lock lock];
    @try {
        KRWContext *ctx = gContext;
        if (!ctx || !ctx.ready) {
            return SetError(KRWStatusNotReady,
                @"bulk probe requested before init");
        }
        if ([ctx supportsStableSocketCarrier]) {
            return SetError(KRWStatusInvalidArgument,
                @"bulk ANE probe is unavailable after socket carrier setup");
        }
        NSError *error = nil;
        if (![ctx runBulkProbeWithError:&error]) {
            return SetError(KRWStatusVerificationFailed,
                error.localizedDescription ?: (gContext.lastError ?: @"bulk probe failed"));
        }
        StoreLastError(@"");
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

/* CoreEngine & RootCheck uyumluluk katmani */
void krw_set_log_callback(krw_log_callback_t _Nullable cb) {
    StoreCLogger(cb);
}

uint64_t krw_get_agx_va(void) {
    return 0;
}

uint64_t krw_get_agx_span(void) {
    return 0;
}

uint64_t krw_get_kernel_base(void) {
    KRWInfo info = krw_info();
    return info.kernelBase;
}

uint64_t kread64(uint64_t va) {
    uint64_t val = 0;
    if (krw_kreadbuf(va, &val, sizeof(val)) != KRWStatusOK) {
        return 0;
    }
    return val;
}

uint32_t kread32(uint64_t va) {
    uint32_t val = 0;
    if (krw_kreadbuf(va, &val, sizeof(val)) != KRWStatusOK) {
        return 0;
    }
    return val;
}

int kwrite32(uint64_t va, uint32_t val) {
    return krw_kwritebuf(va, &val, sizeof(val));
}

void krw_cleanup(void) {
    (void)krw_deinit();
}
