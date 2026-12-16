#include <windows.h>

BOOL WINAPI DllMainCRTStartup(HINSTANCE inst, DWORD reason, LPVOID reserved) {
    (void)inst; (void)reason; (void)reserved;
    return TRUE;
}

UINT WINAPI GetDpiForWindow(HWND hwnd) {
    HDC hdc;
    int dpi = 96;
    (void)hwnd;
    hdc = GetDC(NULL);
    if (hdc) {
        int value = GetDeviceCaps(hdc, LOGPIXELSY);
        if (value > 0) dpi = value;
        ReleaseDC(NULL, hdc);
    }
    return (UINT)dpi;
}

BOOL WINAPI AdjustWindowRectExForDpi(LPRECT lpRect, DWORD dwStyle, BOOL bMenu, DWORD dwExStyle, UINT dpi) {
    (void)dpi;
    return AdjustWindowRectEx(lpRect, dwStyle, bMenu, dwExStyle);
}

HRESULT WINAPI GetDpiForMonitor(HMONITOR hmonitor, int dpiType, UINT *dpiX, UINT *dpiY) {
    UINT dpi;
    (void)hmonitor; (void)dpiType;
    dpi = GetDpiForWindow(NULL);
    if (dpiX) *dpiX = dpi;
    if (dpiY) *dpiY = dpi;
    return S_OK;
}

HRESULT WINAPI SetProcessDpiAwareness(int value) {
    (void)value;
    return S_OK;
}

BOOL WINAPI IsWinEventHookInstalled(DWORD event) {
    (void)event;
    return FALSE;
}

UINT WINAPI GetCaretBlinkTime(VOID) {
    return 530;
}



static void append_chars(char **p, const char *s) {
    while (*s) *(*p)++ = *s++;
}

static void append_hex64(char **p, unsigned long long v) {
    int i;
    append_chars(p, "0x");
    for (i = 60; i >= 0; i -= 4) {
        unsigned int d = (unsigned int)((v >> i) & 15);
        *(*p)++ = (char)(d < 10 ? '0' + d : 'a' + d - 10);
    }
}

static HANDLE open_u32log(void) {
    WCHAR path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, path);
    static const WCHAR name[] = L"rexu32w7.log";
    DWORD i;
    HANDLE h;
    if (n && n + sizeof(name) / sizeof(name[0]) < MAX_PATH) {
        for (i = 0; name[i]; i++) path[n++] = name[i];
        path[n] = 0;
        h = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) return h;
    }
    return CreateFileW(L"C:\\Users\\Public\\rexu32w7.log", FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
}

static void u32log5(const char *tag, unsigned long long a, unsigned long long b, unsigned long long c, unsigned long long d, unsigned long long e) {
    char buf[256];
    char *p = buf;
    HANDLE h;
    DWORD written;
    append_chars(&p, tag);
    append_chars(&p, " a="); append_hex64(&p, a);
    append_chars(&p, " b="); append_hex64(&p, b);
    append_chars(&p, " c="); append_hex64(&p, c);
    append_chars(&p, " d="); append_hex64(&p, d);
    append_chars(&p, " e="); append_hex64(&p, e);
    append_chars(&p, "\r\n");
    h = open_u32log();
    if (h == INVALID_HANDLE_VALUE) return;
    WriteFile(h, buf, (DWORD)(p - buf), &written, NULL);
    CloseHandle(h);
}


static void append_wstr(char **p, PCWSTR s, int max) {
    int i;
    if (!s) { append_chars(p, "<null>"); return; }
    if (((ULONG_PTR)s) < 0x10000) { append_hex64(p, (ULONG_PTR)s); return; }
    for (i = 0; i < max && s[i]; i++) {
        WCHAR c = s[i];
        *(*p)++ = (c >= 32 && c < 127) ? (char)c : '.';
    }
}

static void u32log_create(DWORD ex, PCWSTR cls, PCWSTR name, DWORD style, int x, int y, int w, int h, HWND parent, HMENU menu, HINSTANCE inst, LPVOID param, HWND ret, DWORD err) {
    char buf[384];
    char *p = buf;
    HANDLE fh;
    DWORD written;
    append_chars(&p, "CreateWindowExW ex="); append_hex64(&p, ex);
    append_chars(&p, " cls="); append_wstr(&p, cls, 48);
    append_chars(&p, " name="); append_wstr(&p, name, 48);
    append_chars(&p, " style="); append_hex64(&p, style);
    append_chars(&p, " xywh="); append_hex64(&p, (unsigned int)x); append_hex64(&p, (unsigned int)y); append_hex64(&p, (unsigned int)w); append_hex64(&p, (unsigned int)h);
    append_chars(&p, " parent="); append_hex64(&p, (ULONG_PTR)parent);
    append_chars(&p, " menu="); append_hex64(&p, (ULONG_PTR)menu);
    append_chars(&p, " inst="); append_hex64(&p, (ULONG_PTR)inst);
    append_chars(&p, " param="); append_hex64(&p, (ULONG_PTR)param);
    append_chars(&p, " ret="); append_hex64(&p, (ULONG_PTR)ret);
    append_chars(&p, " err="); append_hex64(&p, err);
    append_chars(&p, "\r\n");
    fh = open_u32log();
    if (fh == INVALID_HANDLE_VALUE) return;
    WriteFile(fh, buf, (DWORD)(p - buf), &written, NULL);
    CloseHandle(fh);
}

HWND WINAPI CreateWindowExW(DWORD ex, PCWSTR cls, PCWSTR name, DWORD style, int x, int y, int w, int h, HWND parent, HMENU menu, HINSTANCE inst, LPVOID param) {
    typedef HWND (WINAPI *CWE)(DWORD, PCWSTR, PCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
    CWE realfn = (CWE)GetProcAddress(GetModuleHandleW(L"user32.dll"), "CreateWindowExW");
    HWND ret;
    DWORD err;
    if (!realfn) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return NULL;
    }
    ex &= ~(DWORD)0x00200000;
    SetLastError(0);
    ret = realfn(ex, cls, name, style, x, y, w, h, parent, menu, inst, param);
    err = GetLastError();
    u32log_create(ex, cls, name, style, x, y, w, h, parent, menu, inst, param, ret, err);
    SetLastError(err);
    return ret;
}

ATOM WINAPI RegisterClassExW(const WNDCLASSEXW *cls) {
    typedef ATOM (WINAPI *RCE)(const WNDCLASSEXW *);
    RCE realfn = (RCE)GetProcAddress(GetModuleHandleW(L"user32.dll"), "RegisterClassExW");
    ATOM ret;
    DWORD err;
    if (!realfn) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return 0;
    }
    SetLastError(0);
    ret = realfn(cls);
    err = GetLastError();
    u32log5("RegisterClassExW", (unsigned long long)(ULONG_PTR)cls, cls ? (unsigned long long)cls->style : 0, cls ? (unsigned long long)(ULONG_PTR)cls->lpszClassName : 0, ret, err);
    SetLastError(err);
    return ret;
}

BOOL WINAPI IsWindowVisible(HWND hwnd) {
    typedef BOOL (WINAPI *IWV)(HWND);
    IWV realfn = (IWV)GetProcAddress(GetModuleHandleW(L"user32.dll"), "IsWindowVisible");
    BOOL ret = realfn ? realfn(hwnd) : FALSE;
    DWORD err = GetLastError();
    u32log5("IsWindowVisible", (unsigned long long)(ULONG_PTR)hwnd, ret, err, 0, 0);
    SetLastError(err);
    return ret;
}

static int find_prop(HWND hwnd);

LONG_PTR WINAPI SetWindowLongPtrW(HWND hwnd, int index, LONG_PTR value) {
    typedef LONG_PTR (WINAPI *SWLP)(HWND, int, LONG_PTR);
    SWLP realfn = (SWLP)GetProcAddress(GetModuleHandleW(L"user32.dll"), "SetWindowLongPtrW");
    LONG_PTR ret;
    DWORD err;
    if (!realfn) {
        u32log5("SetWindowLongPtrW-noproc", (unsigned long long)(ULONG_PTR)hwnd, (unsigned long long)index, (unsigned long long)value, 0, 0);
        SetLastError(ERROR_PROC_NOT_FOUND);
        return 0;
    }
    if (index == GWLP_WNDPROC && find_prop(hwnd) >= 0) {
        LONG_PTR defproc = (LONG_PTR)GetProcAddress(GetModuleHandleW(L"user32.dll"), "DefWindowProcW");
        if (value == defproc) {
            u32log5("SetWindowLongPtrW-accesskit-uninstall-fake", (unsigned long long)(ULONG_PTR)hwnd, (unsigned long long)index, (unsigned long long)value, 0, 0);
            SetLastError(0);
            return defproc;
        }
    }
    SetLastError(0);
    ret = realfn(hwnd, index, value);
    err = GetLastError();
    u32log5("SetWindowLongPtrW", (unsigned long long)(ULONG_PTR)hwnd, (unsigned long long)index, (unsigned long long)value, (unsigned long long)ret, err);
    if (!ret && index == GWLP_WNDPROC && find_prop(hwnd) >= 0) {
        u32log5("SetWindowLongPtrW-accesskit-fake", (unsigned long long)(ULONG_PTR)hwnd, (unsigned long long)index, (unsigned long long)value, 0, err);
        SetLastError(0);
        return (LONG_PTR)GetProcAddress(GetModuleHandleW(L"user32.dll"), "DefWindowProcW");
    }
    SetLastError(err);
    return ret;
}

#define PROP_SLOTS 64
static HWND prop_hwnds[PROP_SLOTS];
static HANDLE prop_values[PROP_SLOTS];

static int is_accesskit_prop(PCWSTR s) {
    if (((ULONG_PTR)s) < 0x10000) return 0;
    return lstrcmpW(s, L"AccessKitAdapter") == 0;
}

static int find_prop(HWND hwnd) {
    int i;
    for (i = 0; i < PROP_SLOTS; i++) if (prop_hwnds[i] == hwnd) return i;
    return -1;
}

BOOL WINAPI SetPropW(HWND hwnd, PCWSTR lpString, HANDLE hData) {
    typedef BOOL (WINAPI *SPW)(HWND, PCWSTR, HANDLE); SPW realfn = (SPW)GetProcAddress(GetModuleHandleW(L"user32.dll"), "SetPropW"); BOOL ok = realfn ? realfn(hwnd, lpString, hData) : FALSE;
    DWORD realerr = GetLastError();
    int slot;
    int accesskit = is_accesskit_prop(lpString);
    if (accesskit) u32log5("SetPropW", (unsigned long long)(ULONG_PTR)hwnd, (unsigned long long)(ULONG_PTR)lpString, (unsigned long long)(ULONG_PTR)hData, ok, realerr);
    if (!accesskit) return ok;
    slot = find_prop(hwnd);
    if (slot < 0) {
        int i;
        for (i = 0; i < PROP_SLOTS; i++) if (!prop_hwnds[i]) { slot = i; break; }
    }
    if (slot < 0) slot = 0;
    prop_hwnds[slot] = hwnd;
    prop_values[slot] = hData;
    if (!ok) {
        u32log5("SetPropW-accesskit-fake", (unsigned long long)(ULONG_PTR)hwnd, (unsigned long long)(ULONG_PTR)lpString, (unsigned long long)(ULONG_PTR)hData, ok, realerr);
        SetLastError(0);
        return TRUE;
    }
    return TRUE;
}

HANDLE WINAPI GetPropW(HWND hwnd, PCWSTR lpString) {
    typedef HANDLE (WINAPI *GPW)(HWND, PCWSTR); GPW realfn = (GPW)GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetPropW"); HANDLE value = realfn ? realfn(hwnd, lpString) : NULL;
    DWORD realerr = GetLastError();
    int slot;
    if (is_accesskit_prop(lpString)) u32log5("GetPropW", (unsigned long long)(ULONG_PTR)hwnd, (unsigned long long)(ULONG_PTR)lpString, (unsigned long long)(ULONG_PTR)value, realerr, 0);
    if (value || !is_accesskit_prop(lpString)) return value;
    slot = find_prop(hwnd);
    return slot >= 0 ? prop_values[slot] : NULL;
}

HANDLE WINAPI RemovePropW(HWND hwnd, PCWSTR lpString) {
    typedef HANDLE (WINAPI *RPW)(HWND, PCWSTR); RPW realfn = (RPW)GetProcAddress(GetModuleHandleW(L"user32.dll"), "RemovePropW"); HANDLE value = realfn ? realfn(hwnd, lpString) : NULL;
    DWORD realerr = GetLastError();
    int slot;
    if (is_accesskit_prop(lpString)) u32log5("RemovePropW", (unsigned long long)(ULONG_PTR)hwnd, (unsigned long long)(ULONG_PTR)lpString, (unsigned long long)(ULONG_PTR)value, realerr, 0);
    if (!is_accesskit_prop(lpString)) return value;
    slot = find_prop(hwnd);
    if (slot < 0) return value;
    if (!value) value = prop_values[slot];
    prop_hwnds[slot] = NULL;
    prop_values[slot] = NULL;
    return value;
}

/* Windows 8+ additions needed by rex preview 806. Win7 has no per-monitor DPI
 * and no display affinity; degrade gracefully. */
int WINAPI GetSystemMetricsForDpi(int nIndex, UINT dpi) {
    (void)dpi;
    return GetSystemMetrics(nIndex);
}

BOOL WINAPI SetWindowDisplayAffinity(HWND hwnd, DWORD affinity) {
    (void)hwnd; (void)affinity;
    return TRUE;
}
