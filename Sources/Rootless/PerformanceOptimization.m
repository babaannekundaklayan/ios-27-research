#import <Foundation/Foundation.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include "PerformanceOptimization.h"

static NSMutableDictionary<NSString *, NSNumber *> *gStageStartTicks = nil;
static mach_timebase_info_data_t gTimebaseInfo = {0, 0};

static void ensure_timer_state(void) {
    if (!gStageStartTicks) {
        gStageStartTicks = [NSMutableDictionary dictionary];
    }
    if (gTimebaseInfo.denom == 0) {
        mach_timebase_info(&gTimebaseInfo);
    }
}

void po_begin_timer(const char *stage_name) {
    if (!stage_name || stage_name[0] == '\0') return;
    ensure_timer_state();
    NSString *key = [NSString stringWithUTF8String:stage_name];
    gStageStartTicks[key] = @(mach_absolute_time());
}

double po_end_timer_ms(const char *stage_name) {
    if (!stage_name || stage_name[0] == '\0') return -1.0;
    ensure_timer_state();

    NSString *key = [NSString stringWithUTF8String:stage_name];
    NSNumber *startObj = gStageStartTicks[key];
    if (!startObj) return -1.0;

    uint64_t elapsedTicks = mach_absolute_time() - startObj.unsignedLongLongValue;
    [gStageStartTicks removeObjectForKey:key];

    double nanoseconds = (double)elapsedTicks * (double)gTimebaseInfo.numer / (double)gTimebaseInfo.denom;
    return nanoseconds / 1000000.0;
}

uint64_t po_get_resident_memory_bytes(void) {
    task_vm_info_data_t vmInfo;
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    kern_return_t kr = task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vmInfo, &count);
    if (kr != KERN_SUCCESS) return 0;
    return (uint64_t)vmInfo.phys_footprint;
}

void po_reset_metrics(void) {
    [gStageStartTicks removeAllObjects];
}