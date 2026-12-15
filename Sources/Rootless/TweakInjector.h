#ifndef TweakInjector_h
#define TweakInjector_h

#include <stdbool.h>
#include <sys/types.h>

bool ti_install_dylib(const char *dylib_path, const char *plist_path);
bool ti_inject_into_process(pid_t target_pid, const char *dylib_path);
bool ti_remove_tweak(const char *tweak_name);

#endif /* TweakInjector_h */