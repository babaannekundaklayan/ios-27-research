#ifndef BootstrapInjector_h
#define BootstrapInjector_h

#include <stdbool.h>

bool bi_extract_bootstrap(const char *tar_path, const char *dest_dir);
bool bi_prepare_jb_environment(void);
bool bi_verify_bootstrap_integrity(void);

#endif /* BootstrapInjector_h */