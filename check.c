#include <stdio.h>
#include "engine.c"
#ifdef __TINYC__
__declspec(dllimport) LPWSTR *WINAPI CommandLineToArgvW(LPCWSTR, int *);
#else
#include <shellapi.h>
#endif

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); return 1; } ++checks; } while (0)
static int last;
static void record(int percent) { last = percent; }

int main(void)
{
    BYTE src[] = "abcde", out[8], patch[76];
    BYTE ops[] = {'C', 2, 0, 0, 0, 3, 0, 0, 0, 'A', 1, 0, 0, 0, '!', 'C', 2, 0, 0, 0, 0, 0, 0, 0};
    BYTE *blob;
    WCHAR long_dest[300];
    DWORD n;
    int argc, checks = 0, rc, i;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    CHECK(argv != NULL);
    if (argc == 5) {
        int mode = argv[1][0] == L'1' && argv[1][1] == 0 ? VFP_MODE_ROLLBACK
                 : (argv[1][0] == L'0' && argv[1][1] == 0 ? VFP_MODE_LIVEHOOK : -1);
        rc = patch_file_mode(mode, argv[2], argv[3], argv[4], record);
        printf("patch_file_mode=%d progress=%d\n", rc, last);
        LocalFree(argv);
        return rc;
    }
    if (argc == 4) {
        rc = patch_file(argv[1], argv[2], argv[3], record);
        printf("patch_file=%d progress=%d\n", rc, last);
        LocalFree(argv);
        return rc;
    }
    LocalFree(argv);
    CHECK(argc == 1);

    /* Core hash & VFP1 decode checks */
    CHECK(matches(src, 3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    CHECK(!matches(src, 3, source_sha));
    CHECK(decode(src, 5, ops, sizeof ops, out, 5));
    CHECK(!memcmp(out, "de!ab", 5));
    CHECK(!decode(src, 5, ops, sizeof ops - 1, out, 5));
    CHECK(!decode(src, 5, ops, sizeof ops, out, 4));
    CHECK(!decode(src, 5, ops, sizeof ops, out, 6));
    CHECK(!decode(src, 5, ops + 9, 5, out, 1));
    CHECK(!decode(src, 5, ops, 4, out, 2));
    ops[5] = 4; CHECK(!decode(src, 5, ops, 9, out, 2));
    memset(ops + 5, 255, 4); CHECK(!decode(src, 5, ops, 9, out, 2));
    ops[1] = 0; CHECK(!decode(src, 5, ops, 9, out, 2));
    ops[1] = 2; ops[0] = 'X'; CHECK(!decode(src, 5, ops, 9, out, 2));

    /* Mode metadata & invalid mode checks */
    CHECK(patch_mode_patch_name(VFP_MODE_LIVEHOOK) != NULL);
    CHECK(patch_mode_patch_name(VFP_MODE_ROLLBACK) != NULL);
    CHECK(patch_mode_patch_name(-1) == NULL && patch_mode_patch_name(2) == NULL);
    CHECK(patch_mode_output_name(VFP_MODE_LIVEHOOK) != NULL);
    CHECK(patch_mode_output_name(VFP_MODE_ROLLBACK) != NULL);
    CHECK(patch_file_mode(99, L"a", L"b", L"c", NULL) == 8);

    /* Overlong output path check */
    long_dest[0] = L'C'; long_dest[1] = L':'; long_dest[2] = L'\\';
    for (i = 3; i < 255; ++i) long_dest[i] = L'a';
    long_dest[255] = 0;
    CHECK(save_checked(long_dest, src, &mode_specs[VFP_MODE_LIVEHOOK], NULL) == 7);

    /* Dual-mode patch header & cross-mode rejection checks */
    blob = (BYTE *)malloc(MAX_PATCH);
    CHECK(blob && read_blob(L"Viper.patch", blob, MAX_PATCH, &n));
    CHECK(header(blob, n, &mode_specs[VFP_MODE_LIVEHOOK]));
    CHECK(!header(blob, n, &mode_specs[VFP_MODE_ROLLBACK]));
    memcpy(patch, blob, 76);
    CHECK(!header(patch, 75, &mode_specs[VFP_MODE_LIVEHOOK]));
    patch[44] ^= 1;
    CHECK(!header(patch, 76, &mode_specs[VFP_MODE_LIVEHOOK]));
    CHECK(matches(blob, n, "ead70157aae99082c09276ad8451dbcadfcb27b1ec75c4c0e9ccb23fc562b093"));

    CHECK(read_blob(L"ViperRollback.patch", blob, MAX_PATCH, &n));
    CHECK(header(blob, n, &mode_specs[VFP_MODE_ROLLBACK]));
    CHECK(!header(blob, n, &mode_specs[VFP_MODE_LIVEHOOK]));
    CHECK(matches(blob, n, "c46e6c913ef74f6d4ed2856b950c8b181b9b3ce8cd9647dc8e5f60c66f1d4446"));
    free(blob);

    printf("PASS %d checks\n", checks);
    return 0;
}
