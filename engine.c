#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "engine.h"

#define SRC_SIZE 5506504u
#define MAX_PATCH (1024u * 1024u)
#define MAX_DEST_PATH (MAX_PATH - 18)

typedef struct {
    DWORD dst_size;
    const char *target_sha;
    const wchar_t *patch_name;
    const wchar_t *output_name;
} ModeSpec;

static const char source_sha[] = "80dc13b70ac93d96cbe3a9af240d211acd2e12d2f798615fe157060c4d59a332";

static const ModeSpec mode_specs[VFP_MODE_COUNT] = {
    {
        5494676u,
        "cb0f8ebd30981a822ded8728fe8f644e728a98adcfec21c970f139c4e3ed581c",
        L"Viper.patch",
        L"ViperV3Pro_v1.15.09_livehook.exe"
    },
    {
        5494490u,
        "4f98c826eb38b07d3a2c99cf2b90fc3f096e09758af47585e6a6c4ecead2d935",
        L"ViperRollback.patch",
        L"ViperV3Pro_StockRollback_v1.14.00_r2.exe"
    }
};

const wchar_t *patch_mode_patch_name(int mode)
{
    if (mode < 0 || mode >= VFP_MODE_COUNT) return NULL;
    return mode_specs[mode].patch_name;
}

const wchar_t *patch_mode_output_name(int mode)
{
    if (mode < 0 || mode >= VFP_MODE_COUNT) return NULL;
    return mode_specs[mode].output_name;
}

typedef LONG (WINAPI *OpenAlg)(void **, LPCWSTR, LPCWSTR, ULONG);
typedef LONG (WINAPI *HashOnce)(void *, BYTE *, ULONG, BYTE *, ULONG, BYTE *, ULONG);
typedef LONG (WINAPI *CloseAlg)(void *, ULONG);

static int matches(BYTE *data, DWORD size, const char *hex)
{
    static const char digits[] = "0123456789abcdef";
    HMODULE lib = LoadLibraryExW(L"bcrypt.dll", NULL, 0x800);
    void *alg = NULL;
    BYTE hash[32];
    int ok = 0, i;
    OpenAlg openAlg;
    HashOnce hashOnce;
    CloseAlg closeAlg;
    if (!lib) return 0;
    openAlg = (OpenAlg)(void *)GetProcAddress(lib, "BCryptOpenAlgorithmProvider");
    hashOnce = (HashOnce)(void *)GetProcAddress(lib, "BCryptHash");
    closeAlg = (CloseAlg)(void *)GetProcAddress(lib, "BCryptCloseAlgorithmProvider");
    if (openAlg && hashOnce && closeAlg && openAlg(&alg, L"SHA256", NULL, 0) == 0) {
        ok = hashOnce(alg, NULL, 0, data, size, hash, 32) == 0;
        closeAlg(alg, 0);
        for (i = 0; ok && i < 32; i++)
            ok = digits[hash[i] >> 4] == hex[2 * i] && digits[hash[i] & 15] == hex[2 * i + 1];
    }
    FreeLibrary(lib);
    return ok;
}

static DWORD u32(const BYTE *p)
{
    return p[0] | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | ((DWORD)p[3] << 24);
}

/* All lengths are bounded by the remaining bytes before pointer arithmetic. */
static int decode(const BYTE *src, DWORD sn, const BYTE *p, DWORD left, BYTE *out, DWORD room)
{
    while (left) {
        DWORD n, off;
        BYTE op;
        if (left < 5) return 0;
        op = *p;
        n = u32(p + 1);
        p += 5;
        left -= 5;
        if (!n || n > room) return 0;
        if (op == 'C') {
            if (left < 4) return 0;
            off = u32(p);
            p += 4;
            left -= 4;
            if (off > sn || n > sn - off) return 0;
            memcpy(out, src + off, n);
        } else if (op == 'A') {
            if (left < n) return 0;
            memcpy(out, p, n);
            p += n;
            left -= n;
        } else {
            return 0;
        }
        out += n;
        room -= n;
    }
    return room == 0;
}

static int read_blob(LPCWSTR name, BYTE *buf, DWORD cap, DWORD *size)
{
    HANDLE h = CreateFileW(name, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD high = 0, got = 0;
    int ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    *size = GetFileSize(h, &high);
    ok = !high && *size <= cap && ReadFile(h, buf, *size, &got, NULL) && got == *size;
    CloseHandle(h);
    return ok;
}

static int header(const BYTE *p, DWORD n, const ModeSpec *spec)
{
    static const char digits[] = "0123456789abcdef";
    int i;
    if (n < 76 || memcmp(p, "VFP1", 4) || u32(p + 4) != SRC_SIZE || u32(p + 8) != spec->dst_size)
        return 0;
    for (i = 0; i < 64; i++) {
        const char *hex = i < 32 ? source_sha : spec->target_sha;
        int j = 2 * (i % 32);
        BYTE b = p[12 + i];
        if (digits[b >> 4] != hex[j] || digits[b & 15] != hex[j + 1]) return 0;
    }
    return 1;
}

static int save_checked(LPCWSTR dest, BYTE *buf, const ModeSpec *spec, void (*progress)(int))
{
    /* FILE_RENAME_INFO ABI. TinyCC omits this SDK declaration. */
    struct {
        DWORD flags;
        HANDLE root;
        DWORD bytes;
        WCHAR path[MAX_PATH];
    } renameInfo = {0};
    typedef BOOL (WINAPI *SetInfo)(HANDLE, int, void *, DWORD);
    SetInfo setInfo = (SetInfo)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"),
                                                      "SetFileInformationByHandle");
    WCHAR tmp[MAX_PATH];
    DWORD removeOnClose = TRUE, len, id = GetCurrentProcessId(), tick = GetTickCount();
    int i, disposed = 0;
    HANDLE h;
    DWORD got = 0, err;
    int ok, rc = 5;

    len = GetFullPathNameW(dest, MAX_PATH, renameInfo.path, NULL);
    if (!setInfo || !len) return 5;
    if (len > MAX_DEST_PATH) return 7;
    renameInfo.bytes = len * (DWORD)sizeof(WCHAR);
    if (GetFileAttributesW(renameInfo.path) != INVALID_FILE_ATTRIBUTES) return 4;

    wcscpy(tmp, renameInfo.path);
    tmp[len++] = L'.';
    for (i = 0; i < 8; i++, id >>= 4) tmp[len++] = L"0123456789abcdef"[id & 15];
    for (i = 0; i < 4; i++, tick >>= 4) tmp[len++] = L"0123456789abcdef"[tick & 15];
    wcscpy(tmp + len, L".tmp");

    h = CreateFileW(tmp, GENERIC_READ | GENERIC_WRITE | DELETE, 0, NULL,
                    CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 5;

    ok = WriteFile(h, buf, spec->dst_size, &got, NULL) && got == spec->dst_size && FlushFileBuffers(h);
    if (ok) {
        if (progress) progress(85);
        rc = 6;
        memset(buf, 0, spec->dst_size);
        if (SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0 &&
            ReadFile(h, buf, spec->dst_size, &got, NULL) &&
            got == spec->dst_size &&
            matches(buf, spec->dst_size, spec->target_sha)) {
            rc = 0;
        }
    }

    /* FileRenameInfo=3, ReplaceIfExists=false. Keep exclusive access until
       the verified file has its final name. FileDispositionInfo=4 on error. */
    if (!rc && !setInfo(h, 3, &renameInfo, sizeof(renameInfo))) {
        err = GetLastError();
        rc = (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS) ? 4 : 5;
    }
    if (rc)
        disposed = setInfo(h, 4, &removeOnClose, sizeof(removeOnClose)) ? 1 : 0;
    CloseHandle(h);
    if (rc && !disposed)
        DeleteFileW(tmp);
    return rc;
}

int patch_file_mode(int mode, LPCWSTR src, LPCWSTR patch, LPCWSTR dest, void (*progress)(int))
{
    const ModeSpec *spec;
    BYTE *s = NULL, *p = NULL, *out = NULL;
    DWORD n = 0;
    int rc = 8;

    if (mode < 0 || mode >= VFP_MODE_COUNT || !src || !patch || !dest)
        return 8;
    spec = &mode_specs[mode];

    if (progress) progress(0);
    s = (BYTE *)malloc(SRC_SIZE);
    rc = 1;
    if (!s || !read_blob(src, s, SRC_SIZE, &n)) {
        if (n > SRC_SIZE && n != INVALID_FILE_SIZE) rc = 2;
        goto done;
    }
    rc = 2;
    if (n != SRC_SIZE || !matches(s, n, source_sha)) goto done;
    if (progress) progress(30);

    rc = 3;
    p = (BYTE *)malloc(MAX_PATCH);
    out = (BYTE *)malloc(spec->dst_size);
    if (!p || !out || !read_blob(patch, p, MAX_PATCH, &n) || !header(p, n, spec)) goto done;
    if (!decode(s, SRC_SIZE, p + 76, n - 76, out, spec->dst_size)) goto done;
    if (progress) progress(60);

    if (!matches(out, spec->dst_size, spec->target_sha)) goto done;
    if (progress) progress(75);

    rc = save_checked(dest, out, spec, progress);
    if (!rc && progress) progress(100);
done:
    free(s);
    free(p);
    free(out);
    return rc;
}

int patch_file(LPCWSTR src, LPCWSTR patch, LPCWSTR dest, void (*progress)(int))
{
    return patch_file_mode(VFP_MODE_LIVEHOOK, src, patch, dest, progress);
}
