#ifndef VFP_ENGINE_H
#define VFP_ENGINE_H
#include <stddef.h>

enum {
    VFP_MODE_LIVEHOOK = 0,
    VFP_MODE_ROLLBACK = 1,
    VFP_MODE_COUNT = 2
};

int patch_file_mode(int mode, const wchar_t *src, const wchar_t *patch,
                    const wchar_t *dest, void (*progress)(int));
int patch_file(const wchar_t *src, const wchar_t *patch,
               const wchar_t *dest, void (*progress)(int));
const wchar_t *patch_mode_patch_name(int mode);
const wchar_t *patch_mode_output_name(int mode);

#endif
