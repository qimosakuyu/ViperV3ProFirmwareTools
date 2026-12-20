#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#ifdef __TINYC__
typedef HANDLE HDROP;
__declspec(dllimport) void WINAPI DragAcceptFiles(HWND, BOOL);
__declspec(dllimport) UINT WINAPI DragQueryFileW(HDROP, UINT, LPWSTR, UINT);
__declspec(dllimport) void WINAPI DragFinish(HDROP);
__declspec(dllimport) LPWSTR *WINAPI CommandLineToArgvW(LPCWSTR, int *);
#else
#include <shellapi.h>
#endif
#include <stdlib.h>
#include <wchar.h>
#include <string.h>
#include "engine.h"

#ifdef __TINYC__
/* TinyCC's Windows headers omit CommCtrl.h and CommDlg.h. */
typedef struct {
    DWORD dwSize, dwICC;
} INITCOMMONCONTROLSEX;

typedef struct {
    DWORD lStructSize;
    HWND hwndOwner;
    HINSTANCE hInstance;
    LPCWSTR lpstrFilter;
    LPWSTR lpstrCustomFilter;
    DWORD nMaxCustFilter, nFilterIndex;
    LPWSTR lpstrFile;
    DWORD nMaxFile;
    LPWSTR lpstrFileTitle;
    DWORD nMaxFileTitle;
    LPCWSTR lpstrInitialDir, lpstrTitle;
    DWORD Flags;
    WORD nFileOffset, nFileExtension;
    LPCWSTR lpstrDefExt;
    LPARAM lCustData;
    UINT_PTR (CALLBACK *lpfnHook)(HWND, UINT, WPARAM, LPARAM);
    LPCWSTR lpTemplateName;
    void *pvReserved;
    DWORD dwReserved, FlagsEx;
} OPENFILENAMEW;

__declspec(dllimport) BOOL WINAPI InitCommonControlsEx(const INITCOMMONCONTROLSEX *);
__declspec(dllimport) BOOL WINAPI GetOpenFileNameW(OPENFILENAMEW *);
__declspec(dllimport) DWORD WINAPI CommDlgExtendedError(void);
#else
#include <commctrl.h>
#include <commdlg.h>
#endif

enum {
    FILE_CAPACITY = 32768,
    MAX_OUT_PATH = MAX_PATH - 18,
    ID_PICK = 100,
    ID_MODE = 101,
    PBS_SMOOTH_STYLE = 1,
    PB_SET_POS = WM_USER + 2,
    PB_GET_POS = WM_USER + 8,
    WM_APP_PROGRESS = WM_APP + 1,
    WM_APP_DONE = WM_APP + 2,
    TIMER_WATCH = 1,
    ICC_PROGRESS = 0x20,
    DIALOG_FLAGS = 0x00080000 | 0x00001000 | 0x00000800 |
                   0x00000008 | 0x02000000
};

typedef struct {
    HWND hwnd;
    int mode;
    LONG gen;
    wchar_t source[FILE_CAPACITY];
    wchar_t patch[FILE_CAPACITY];
    wchar_t output[FILE_CAPACITY];
} PatchJob;

static const wchar_t window_class[] = L"ViperV3ProFirmwareTools";
static HWND mode_label, mode_combo, status_label, status_box, progress_bar, pick_button;
static HFONT font;
static HANDLE worker_thread;
static HWND worker_hwnd;
static int busy, close_pending, last_mode = VFP_MODE_LIVEHOOK;
static LONG active_gen;
static volatile LONG worker_done_gen;
static int worker_rc;
static int chinese;
static int dpi = 96;

static const wchar_t *localize(const wchar_t *en, const wchar_t *zh)
{
    return chinese ? zh : en;
}

static const wchar_t *ready_text(void)
{
    return localize(L"Select or drop the original v1.14.00_r2 file.",
                    L"\x9009\x62e9\x6216\x62d6\x5165\x539f\x7248 v1.14.00_r2 \x6587\x4ef6\x3002");
}

static int scale(int pixels)
{
    return MulDiv(pixels, dpi, 96);
}

static void set_status(const wchar_t *text)
{
    SetWindowTextW(status_box, text);
    UpdateWindow(status_box);
}

static void set_progress(int percent)
{
    SendMessageW(progress_bar, PB_SET_POS, (WPARAM)percent, 0);
    UpdateWindow(progress_bar);
}

static int current_mode(void)
{
    int sel = (int)SendMessageW(mode_combo, CB_GETCURSEL, 0, 0);
    return (sel >= 0 && sel < VFP_MODE_COUNT) ? sel : VFP_MODE_LIVEHOOK;
}

static int sibling_path(const wchar_t *path, const wchar_t *name, wchar_t *result)
{
    const wchar_t *back = wcsrchr(path, L'\\');
    const wchar_t *slash = wcsrchr(path, L'/');
    size_t length;
    if (slash && (!back || slash > back))
        back = slash;
    if (!back)
        return 0;
    length = (size_t)(back - path) + 1;
    if (length + wcslen(name) >= FILE_CAPACITY)
        return 0;
    memcpy(result, path, length * sizeof(*result));
    wcscpy(result + length, name);
    return 1;
}

static const wchar_t *patch_result(int mode, int result)
{
    switch (result) {
    case 0:
        return localize(L"Verified. Saved beside the original file.",
                        L"\x5df2\x6821\x9a8c\x3002\x65b0\x6587\x4ef6\x5df2\x4fdd\x5b58\x5230\x539f\x6587\x4ef6\x6240\x5728\x76ee\x5f55\x3002");
    case 1:
        return localize(L"Could not read the original file.",
                        L"\x65e0\x6cd5\x8bfb\x53d6\x539f\x6587\x4ef6\x3002");
    case 2:
        return localize(L"The original file's SHA-256 does not match.",
                        L"\x539f\x6587\x4ef6\x7684 SHA-256 \x4e0d\x5339\x914d\x3002");
    case 3:
        if (mode == VFP_MODE_ROLLBACK)
            return localize(L"ViperRollback.patch is missing or invalid.",
                            L"\x627e\x4e0d\x5230 ViperRollback.patch\xff0c\x6216\x8865\x4e01\x683c\x5f0f\x6709\x8bef\x3002");
        return localize(L"Viper.patch is missing or invalid.",
                        L"\x627e\x4e0d\x5230 Viper.patch\xff0c\x6216\x8865\x4e01\x683c\x5f0f\x6709\x8bef\x3002");
    case 4:
        return localize(L"An output file already exists in this folder.",
                        L"\x8be5\x76ee\x5f55\x5df2\x6709\x540c\x540d\x6587\x4ef6\x3002");
    case 6:
        return localize(L"Output SHA-256 verification failed.",
                        L"\x8f93\x51fa\x6587\x4ef6 SHA-256 \x6821\x9a8c\x5931\x8d25\x3002");
    case 7:
        return localize(L"Output path is too long (max 242 characters).",
                        L"\x8f93\x51fa\x8def\x5f84\x8fc7\x957f\xff08\x6700\x591a 242 \x4e2a\x5b57\x7b26\xff09\x3002");
    default:
        return localize(L"Could not create the output file.",
                        L"\x65e0\x6cd5\x521b\x5efa\x8f93\x51fa\x6587\x4ef6\x3002");
    }
}

static void worker_progress(int percent)
{
    if (worker_hwnd)
        PostMessageW(worker_hwnd, WM_APP_PROGRESS, (WPARAM)percent, 0);
}

static DWORD WINAPI worker_proc(void *param)
{
    PatchJob *job = (PatchJob *)param;
    int rc = patch_file_mode(job->mode, job->source, job->patch, job->output, worker_progress);
    HWND target = job->hwnd;
    LONG gen = job->gen;
    free(job);
    worker_rc = rc;
    InterlockedExchange(&worker_done_gen, gen);
    PostMessageW(target, WM_APP_DONE, (WPARAM)rc, (LPARAM)gen);
    return 0;
}

static void start_generate(HWND root, const wchar_t *source)
{
    wchar_t executable[FILE_CAPACITY];
    const wchar_t *p_name, *o_name;
    DWORD count = GetModuleFileNameW(NULL, executable, FILE_CAPACITY);
    PatchJob *job;
    int mode;

    if (busy)
        return;

    mode = current_mode();
    last_mode = mode;
    p_name = patch_mode_patch_name(mode);
    o_name = patch_mode_output_name(mode);
    set_progress(0);

    job = (PatchJob *)malloc(sizeof(*job));
    if (!job || !count || count >= FILE_CAPACITY || !p_name || !o_name ||
        wcslen(source) >= FILE_CAPACITY ||
        !sibling_path(executable, p_name, job->patch) ||
        !sibling_path(source, o_name, job->output)) {
        free(job);
        set_status(localize(L"Could not resolve the file paths.",
                            L"\x65e0\x6cd5\x786e\x5b9a\x6587\x4ef6\x8def\x5f84\x3002"));
        return;
    }

    if (GetFullPathNameW(job->output, 0, NULL, NULL) > MAX_OUT_PATH + 1) {
        free(job);
        set_status(patch_result(mode, 7));
        return;
    }

    active_gen = (active_gen >= 0x7ffffff0) ? 1 : (active_gen + 1);
    job->hwnd = root;
    job->mode = mode;
    job->gen = active_gen;
    wcscpy(job->source, source);

    busy = 1;
    InterlockedExchange(&worker_done_gen, 0);
    worker_hwnd = root;
    EnableWindow(mode_combo, FALSE);
    EnableWindow(pick_button, FALSE);
    DragAcceptFiles(root, FALSE);
    set_status(localize(L"Checking and applying the patch...",
                        L"\x6b63\x5728\x6821\x9a8c\x6587\x4ef6\x5e76\x5e94\x7528\x8865\x4e01\x2026"));

    worker_thread = CreateThread(NULL, 0, worker_proc, job, 0, NULL);
    if (worker_thread) {
        SetTimer(root, TIMER_WATCH, 150, NULL);
    } else {
        free(job);
        busy = 0;
        worker_hwnd = NULL;
        EnableWindow(mode_combo, TRUE);
        EnableWindow(pick_button, TRUE);
        DragAcceptFiles(root, TRUE);
        set_status(patch_result(mode, 5));
    }
}

static void choose_source(HWND root)
{
    wchar_t source[FILE_CAPACITY] = {0};
    OPENFILENAMEW dialog = {0};
    if (busy)
        return;
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = root;
    dialog.lpstrFilter = localize(L"Executable files (*.exe)\0*.exe\0All files (*.*)\0*.*\0",
                                  L"\x53ef\x6267\x884c\x6587\x4ef6 (*.exe)\0*.exe\0\x6240\x6709\x6587\x4ef6 (*.*)\0*.*\0");
    dialog.nFilterIndex = 1;
    dialog.lpstrFile = source;
    dialog.nMaxFile = FILE_CAPACITY;
    dialog.lpstrTitle = localize(L"Choose the original file", L"\x9009\x62e9\x539f\x6587\x4ef6");
    dialog.Flags = DIALOG_FLAGS;
    if (GetOpenFileNameW(&dialog))
        start_generate(root, source);
    else if (CommDlgExtendedError())
        set_status(localize(L"Could not open the file picker.",
                            L"\x65e0\x6cd5\x6253\x5f00\x6587\x4ef6\x9009\x62e9\x7a97\x53e3\x3002"));
}

static void dropped_source(HWND root, HDROP drop)
{
    wchar_t source[FILE_CAPACITY];
    UINT files = DragQueryFileW(drop, 0xFFFFFFFFu, NULL, 0);
    UINT length = files == 1 ? DragQueryFileW(drop, 0, NULL, 0) : 0;
    int valid = length && length < FILE_CAPACITY &&
                DragQueryFileW(drop, 0, source, FILE_CAPACITY) == length;
    DragFinish(drop);
    if (busy)
        return;
    if (!valid) {
        set_progress(0);
        set_status(localize(L"Drop one original file into the window.",
                            L"\x8bf7\x62d6\x5165\x4e00\x4e2a\x539f\x6587\x4ef6\x3002"));
        return;
    }
    start_generate(root, source);
}

static HWND control(HWND root, const wchar_t *kind, const wchar_t *text,
                    DWORD style, DWORD exstyle, int x, int y, int w, int h,
                    int id)
{
    HWND window = CreateWindowExW(exstyle, kind, text, WS_CHILD | WS_VISIBLE | style,
                                  scale(x), scale(y), scale(w), scale(h), root,
                                  (HMENU)(INT_PTR)id,
                                  GetModuleHandleW(NULL), NULL);
    if (window && font)
        SendMessageW(window, WM_SETFONT, (WPARAM)font, FALSE);
    return window;
}

static LRESULT CALLBACK window_proc(HWND root, UINT message, WPARAM wp, LPARAM lp)
{
    switch (message) {
    case WM_CREATE:
        mode_label = control(root, L"STATIC", localize(L"Target:", L"\x76ee\x6807\xff1a"),
                             SS_CENTERIMAGE, 0, 16, 16, 48, 25, 0);
        mode_combo = control(root, L"COMBOBOX", L"",
                             WS_TABSTOP | CBS_DROPDOWNLIST | CBS_HASSTRINGS,
                             0, 67, 16, 385, 100, ID_MODE);
        status_label = control(root, L"STATIC", localize(L"Status:", L"\x72b6\x6001\xff1a"),
                               SS_CENTERIMAGE, 0, 16, 50, 48, 25, 0);
        status_box = control(root, L"EDIT", ready_text(), ES_READONLY | ES_AUTOHSCROLL,
                             WS_EX_CLIENTEDGE, 67, 50, 385, 25, 0);
        progress_bar = control(root, L"msctls_progress32", L"", PBS_SMOOTH_STYLE,
                               0, 16, 90, 436, 15, 0);
        pick_button = control(root, L"BUTTON",
                              localize(L"Select file and generate", L"\x9009\x62e9\x6587\x4ef6\x5e76\x751f\x6210"),
                              BS_DEFPUSHBUTTON | WS_TABSTOP, 0,
                              274, 120, 178, 28, ID_PICK);
        if (!mode_label || !mode_combo || !status_label || !status_box ||
            !progress_bar || !pick_button)
            return -1;
        SendMessageW(mode_combo, CB_ADDSTRING, 0,
                     (LPARAM)localize(L"Custom firmware v1.15.09 (livehook)",
                                      L"\x81ea\x5b9a\x4e49\x56fa\x4ef6 v1.15.09 (livehook)"));
        SendMessageW(mode_combo, CB_ADDSTRING, 0,
                     (LPARAM)localize(L"Restore stock firmware v1.14.00",
                                      L"\x6062\x590d\x539f\x5382\x56fa\x4ef6 v1.14.00"));
        SendMessageW(mode_combo, CB_SETCURSEL, 0, 0);
        DragAcceptFiles(root, TRUE);
        return 0;
    case WM_CTLCOLORSTATIC:
        if ((HWND)lp == status_box) {
            SetBkColor((HDC)wp, RGB(255, 255, 255));
            SetTextColor((HDC)wp, RGB(31, 31, 31));
            return (LRESULT)GetStockObject(WHITE_BRUSH);
        }
        break;
    case WM_COMMAND:
        if (LOWORD(wp) == ID_PICK && HIWORD(wp) == BN_CLICKED) {
            choose_source(root);
            return 0;
        }
        if (LOWORD(wp) == ID_MODE && HIWORD(wp) == CBN_SELCHANGE && !busy) {
            set_progress(0);
            set_status(ready_text());
            return 0;
        }
        break;
    case WM_DROPFILES:
        dropped_source(root, (HDROP)wp);
        return 0;
    case WM_APP_PROGRESS:
        set_progress((int)wp);
        return 0;
    case WM_TIMER:
        if (wp == TIMER_WATCH && busy && active_gen &&
            InterlockedCompareExchange(&worker_done_gen, 0, active_gen) == active_gen) {
            goto finish_job;
        }
        break;
    case WM_APP_DONE:
        if (!busy || (LONG)lp != active_gen || !active_gen ||
            InterlockedCompareExchange(&worker_done_gen, 0, active_gen) != active_gen) {
            return 0;
        }
    finish_job:
        KillTimer(root, TIMER_WATCH);
        if (worker_thread) {
            WaitForSingleObject(worker_thread, INFINITE);
            CloseHandle(worker_thread);
            worker_thread = NULL;
        }
        busy = 0;
        worker_hwnd = NULL;
        set_progress(worker_rc == 0 ? 100 : 0);
        set_status(patch_result(last_mode, worker_rc));
        EnableWindow(mode_combo, TRUE);
        EnableWindow(pick_button, TRUE);
        DragAcceptFiles(root, TRUE);
        SetFocus(pick_button);
        if (close_pending) {
            close_pending = 0;
            DestroyWindow(root);
        }
        return 0;
    case WM_CLOSE:
        if (busy) {
            close_pending = 1;
            set_status(localize(L"Finishing current operation...",
                                L"\x6b63\x5728\x5b8c\x6210\x5f53\x524d\x64cd\x4f5c\xff0c\x8bf7\x7a0d\x5019\x2026"));
            return 0;
        }
        DestroyWindow(root);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(root, message, wp, lp);
}

static int pump_until_idle(DWORD timeout_ms)
{
    DWORD start = GetTickCount();
    MSG msg;
    while (busy) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (!busy) return 1;
        if (GetTickCount() - start > timeout_ms) return 0;
        Sleep(10);
    }
    return 1;
}

static int test_window(HWND root)
{
    RECT mlabel, mcombo, label, status, bar, button;
    wchar_t text[160];

    if (!GetWindowTextW(status_label, text, 160) ||
        wcscmp(text, localize(L"Status:", L"\x72b6\x6001\xff1a")))
        return 10;
    if (!(GetWindowLongW(status_box, GWL_STYLE) & ES_READONLY) ||
        !GetWindowTextW(status_box, text, 160) || wcscmp(text, ready_text()))
        return 11;
    if (!GetWindowTextW(pick_button, text, 160) ||
        wcscmp(text, localize(L"Select file and generate", L"\x9009\x62e9\x6587\x4ef6\x5e76\x751f\x6210")))
        return 12;
    if (!GetWindowRect(mode_label, &mlabel) || !GetWindowRect(mode_combo, &mcombo) ||
        !GetWindowRect(status_label, &label) || !GetWindowRect(status_box, &status) ||
        !GetWindowRect(progress_bar, &bar) || !GetWindowRect(pick_button, &button) ||
        mlabel.right >= mcombo.left || label.right >= status.left ||
        status.top <= mlabel.bottom || bar.top <= status.bottom ||
        button.top <= bar.bottom || abs((int)(bar.right - button.right)) > 1)
        return 13;
    if (SendMessageW(mode_combo, CB_GETCOUNT, 0, 0) != VFP_MODE_COUNT ||
        current_mode() != VFP_MODE_LIVEHOOK)
        return 19;
    SendMessageW(mode_combo, CB_SETCURSEL, VFP_MODE_ROLLBACK, 0);
    if (current_mode() != VFP_MODE_ROLLBACK)
        return 20;
    SendMessageW(mode_combo, CB_SETCURSEL, VFP_MODE_LIVEHOOK, 0);

    set_progress(64);
    if (SendMessageW(progress_bar, PB_GET_POS, 0, 0) != 64)
        return 14;
    set_status(patch_result(VFP_MODE_LIVEHOOK, 2));
    if (!GetWindowTextW(status_box, text, 160) ||
        wcscmp(text, patch_result(VFP_MODE_LIVEHOOK, 2)))
        return 15;

    /* Send a real Unicode DROPFILES block for this small, invalid input.
       Must run in the worker thread and reject with SHA-256 mismatch (code 2). */
    {
        HGLOBAL block = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT,
                                    20 + (MAX_PATH + 1) * sizeof(WCHAR));
        DWORD *fields = block ? (DWORD *)GlobalLock(block) : NULL;
        DWORD length;
        if (!fields) {
            if (block) GlobalFree(block);
            return 16;
        }
        fields[0] = 20;
        fields[4] = TRUE;
        length = GetModuleFileNameW(NULL, (WCHAR *)(fields + 5), MAX_PATH);
        GlobalUnlock(block);
        if (!length || length >= MAX_PATH) {
            GlobalFree(block);
            return 17;
        }
        set_status(ready_text());
        SendMessageW(root, WM_DROPFILES, (WPARAM)block, 0);
        if (!pump_until_idle(10000))
            return 21;
        if (!GetWindowTextW(status_box, text, 160) ||
            wcscmp(text, patch_result(VFP_MODE_LIVEHOOK, 2)) ||
            SendMessageW(progress_bar, PB_GET_POS, 0, 0) != 0 ||
            !IsWindowEnabled(pick_button) || !IsWindowEnabled(mode_combo))
            return 18;
    }
    return 0;
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE previous, LPSTR command, int show)
{
    INITCOMMONCONTROLSEX controls = {sizeof(controls), ICC_PROGRESS};
    WNDCLASSW window = {0};
    const DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    RECT rect = {0};
    HWND root = NULL;
    HDC dc;
    MSG message;
    int argc, index, selftest = 0, result = 0;
    wchar_t **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    (void)previous;
    (void)command;
    if (!argv)
        return 1;
    chinese = PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_CHINESE;
    for (index = 1; index < argc; ++index) {
        if (!wcscmp(argv[index], L"--en")) chinese = 0;
        else if (!wcscmp(argv[index], L"--zh")) chinese = 1;
        else if (!wcscmp(argv[index], L"--selftest")) selftest = 1;
        else {
            LocalFree(argv);
            return 2;
        }
    }
    LocalFree(argv);

    if (!InitCommonControlsEx(&controls))
        return 3;
    dc = GetDC(NULL);
    if (dc) {
        int log_pixels = GetDeviceCaps(dc, LOGPIXELSY);
        if (log_pixels > 0)
            dpi = log_pixels;
        ReleaseDC(NULL, dc);
    }
    font = CreateFontW(-MulDiv(9, dpi, 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                       DEFAULT_QUALITY, DEFAULT_PITCH,
                       localize(L"Segoe UI", L"Microsoft YaHei UI"));
    window.lpfnWndProc = window_proc;
    window.hInstance = instance;
    window.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
    window.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    window.lpszClassName = window_class;
    if (!RegisterClassW(&window)) {
        result = 4;
        goto cleanup;
    }
    rect.right = scale(468);
    rect.bottom = scale(164);
    if (!AdjustWindowRectEx(&rect, style, FALSE, 0)) {
        result = 5;
        goto cleanup;
    }
    root = CreateWindowExW(0, window_class,
                           localize(L"Viper Firmware Patcher", L"Viper \x56fa\x4ef6\x8865\x4e01\x5de5\x5177"),
                           style, CW_USEDEFAULT, CW_USEDEFAULT,
                           rect.right - rect.left, rect.bottom - rect.top,
                           NULL, NULL, instance, NULL);
    if (!root) {
        result = 6;
        goto cleanup;
    }
    if (selftest) {
        result = test_window(root);
        DestroyWindow(root);
    } else {
        ShowWindow(root, show);
        SetFocus(pick_button);
        UpdateWindow(root);
        while ((result = GetMessageW(&message, NULL, 0, 0)) > 0) {
            if (!IsDialogMessageW(root, &message)) {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
        result = result == -1 ? 7 : (int)message.wParam;
    }

cleanup:
    if (worker_thread) {
        WaitForSingleObject(worker_thread, INFINITE);
        CloseHandle(worker_thread);
        worker_thread = NULL;
    }
    if (font) {
        DeleteObject(font);
        font = NULL;
    }
    return result;
}
