// kernel_rw.m içine eklenecek/güncellenecek çekirdek yönetim bloğu
static const krw_provider_t *gCustomProvider = NULL;
static uint64_t gKernelBase = 0;
static uint64_t gKernelSlide = 0;

void krw_register_provider(const krw_provider_t *provider) {
    gCustomProvider = provider;
}

uint64_t krw_get_kernel_base(void) {
    return gKernelBase;
}

uint64_t krw_get_kernel_slide(void) {
    return gKernelSlide;
}

static bool verify_kernel_va_range(uint64_t va) {
    return (va >= 0xFFFFFF8000000000ULL && (va & 0x7ULL) == 0);
}

int krw_init(void) {
    if (gAgxVa != 0 && verify_kernel_va_range(gAgxVa)) return KRW_SUCCESS;

    // 1. Özel sağlayıcı (örn. Terminus / yeni KVA+KRW modülü) kayıtlıysa onu başlat
    if (gCustomProvider != NULL && gCustomProvider->init != NULL) {
        uint64_t kbase = 0;
        uint64_t kslide = 0;
        int ret = gCustomProvider->init(&kbase, &kslide);
        if (ret != KRW_SUCCESS) {
            return ret;
        }
        if (!verify_kernel_va_range(kbase)) {
            if (gCustomProvider->cleanup) gCustomProvider->cleanup();
            return KRW_ERR_NO_KVA_LEAK;
        }
        gKernelBase = kbase;
        gKernelSlide = kslide;
        gAgxVa = kbase;
        return KRW_SUCCESS;
    }

    // 2. Mevcut AGX/IOSurface yolu (Fallback)
    // ... (mevcut IOSurface ve agx_map kodun burada kalır) ...

    uint64_t calibratedKva = calibrate_kva_from_gpu();
    if (!verify_kernel_va_range(calibratedKva)) {
        // GPUVA'yı gAgxVa'ya atayıp başarı dönmek yerine temizleyip hata dön
        krw_cleanup();
        return KRW_ERR_NO_KVA_LEAK;
    }

    gAgxVa = calibratedKva;
    gKernelBase = calibratedKva;
    return KRW_SUCCESS;
}

uint64_t kread64(uint64_t kaddr) {
    if (gCustomProvider != NULL && gCustomProvider->kread64 != NULL) {
        if (!pp_validate_kernel_address(kaddr)) return 0;
        if (!pp_acquire_execution_lock()) return 0;
        uint64_t val = gCustomProvider->kread64(kaddr);
        pp_release_execution_lock();
        return val;
    }
    // ... (mevcut Metal/AGX kread64 kodun) ...
}

bool kwrite64(uint64_t kaddr, uint64_t value) {
    if (gCustomProvider != NULL && gCustomProvider->kwrite64 != NULL) {
        if (!pp_validate_kernel_address(kaddr)) return false;
        if (!pp_acquire_execution_lock()) return false;
        bool ok = gCustomProvider->kwrite64(kaddr, value);
        pp_release_execution_lock();
        return ok;
    }
    // ... (mevcut Metal/AGX kwrite64 kodun) ...
}
