/* rexproxy: thin self-contained launcher placed as root rex.exe of the
 * Win7-compatible Rex layout. Chain-launches rex-core.exe (the real patched
 * binary) from the same directory, injecting PATH so bin\ssh.exe and friends
 * resolve, forwarding the full command line, waiting and propagating the
 * exit code.
 *
 * While the child runs, a watch thread repairs "install to custom path":
 * rex's installer copies only the process image (rex.exe/rex.com) into the
 * target directory, which then cannot start because the Win7 shim dlls are
 * missing. The proxy polls the uninstall registry key and copies the shim
 * dlls next to any install location that lacks them. The copied rex.exe is
 * the real binary; with shims beside it, it runs standalone.
 */
#include <windows.h>

void *memset(void *d, int c, size_t n) {
    unsigned char *p = (unsigned char *)d;
    while (n--) *p++ = (unsigned char)c;
    return d;
}

static DWORD len_w(LPCWSTR s) { DWORD n = 0; while (s[n]) n++; return n; }
static void cat_w(LPWSTR dst, LPCWSTR src) {
    while (*dst) dst++;
    while (*src) *dst++ = *src++;
    *dst = 0;
}

static void plog(const char *tag, DWORD val) {
    static const char hd[] = "0123456789abcdef";
    char buf[96]; DWORD n, pos = 0; int i;
    WCHAR tp[600];
    DWORD tl = GetEnvironmentVariableW(L"TEMP", tp, 480);
    if (!tl) return;
    cat_w(tp, L"\\rexproxy.log");
    HANDLE h = CreateFileW(tp, FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    SetFilePointer(h, 0, NULL, FILE_END);
    while (tag[pos] && pos < 70) { buf[pos] = tag[pos]; pos++; }
    buf[pos++] = '=';
    for (i = 0; i < 8; i++) buf[pos++] = hd[(val >> (28 - i * 4)) & 15];
    buf[pos++] = 13; buf[pos++] = 10;
    WriteFile(h, buf, pos, &n, NULL);
    CloseHandle(h);
}

static const char *shim_names[] = {
    "k32w7.dll", "ntw7.dll", "u32w7.dll", "uiaw7.dll",
    "k32w7xxx.dll", "w7bcryptprimitiv.dll",
    0
};

static WCHAR g_exedir[520];
static WCHAR g_instloc[520];
static DWORD g_haveloc = 0;

static void repair_install(void) {
    WCHAR src[600], dst[600];
    DWORD i;
    if (!g_haveloc) return;
    /* skip if install location is our own dir */
    if (len_w(g_instloc) >= len_w(g_exedir)) {
        /* crude containment check */
        DWORD k, match = 1;
        for (k = 0; k < len_w(g_exedir) && g_exedir[k]; k++) {
            WCHAR a = g_exedir[k], b = g_instloc[k];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (a != b) { match = 0; break; }
        }
        if (match) return;
    }
    for (i = 0; shim_names[i]; i++) {
        WCHAR nm[80];
        DWORD j;
        for (j = 0; shim_names[i][j] && j < 78; j++) nm[j] = (WCHAR)shim_names[i][j];
        nm[j] = 0;
        src[0] = 0; cat_w(src, g_exedir); cat_w(src, L"\\"); cat_w(src, nm);
        dst[0] = 0; cat_w(dst, g_instloc); cat_w(dst, L"\\"); cat_w(dst, nm);
        DWORD ssz = 0, dsz = 0;
        HANDLE hs = CreateFileW(src, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hs == INVALID_HANDLE_VALUE) continue;
        ssz = GetFileSize(hs, NULL);
        CloseHandle(hs);
        HANDLE hd2 = CreateFileW(dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hd2 != INVALID_HANDLE_VALUE) {
            dsz = GetFileSize(hd2, NULL);
            CloseHandle(hd2);
        }
        if (hs != INVALID_HANDLE_VALUE && dsz == ssz) continue;
        if (CopyFileW(src, dst, FALSE)) plog("repair-copy", i);
    }
}

static DWORD WINAPI watchthread(LPVOID x) {
    (void)x;
    for (;;) {
        HKEY hk;
        if (RegOpenKeyExW(HKEY_CURRENT_USER,
                L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Superlogical.Rex",
                0, KEY_READ, &hk) == ERROR_SUCCESS) {
            WCHAR buf[520];
            DWORD blen = sizeof(buf), type = 0;
            if (RegQueryValueExW(hk, L"InstallLocation", NULL, &type, (LPBYTE)buf, &blen) == ERROR_SUCCESS
                && type == REG_SZ && buf[0]) {
                DWORD k;
                /* strip trailing backslash */
                for (k = 0; buf[k]; k++) g_instloc[k] = buf[k];
                g_instloc[k] = 0;
                while (k && g_instloc[k-1] == L'\\') g_instloc[--k] = 0;
                g_haveloc = 1;
                repair_install();
            }
            RegCloseKey(hk);
        }
        Sleep(1500);
    }
    return 0;
}

int WINAPI WinMainCRTStartup(void) {
    WCHAR mod[520], real[600];
    DWORD n = GetModuleFileNameW(NULL, mod, 500);
    DWORD k;
    if (!n) return 1;
    /* exedir = path up to last backslash */
    for (k = n; k > 0 && mod[k-1] != L'\\'; k--) {}
    mod[k ? k-1 : 0] = 0;
    {
        DWORD j;
        for (j = 0; mod[j]; j++) g_exedir[j] = mod[j];
        g_exedir[j] = 0;
    }
    real[0] = 0;
    cat_w(real, g_exedir);
    cat_w(real, L"\\rex-core.exe");
    if (GetFileAttributesW(real) == INVALID_FILE_ATTRIBUTES) {
        plog("no-rexcore", 1);
        MessageBoxW(NULL,
            L"rex-core.exe not found next to this launcher.\nRun the Rex-Win7 onefile installer once first.",
            L"Rex", MB_ICONERROR);
        ExitProcess(1);
        return 1;
    }

    /* PATH = exedir;exedir\bin;<old PATH> */
    {
        WCHAR env[4096];
        DWORD tl;
        env[0] = 0;
        cat_w(env, g_exedir);
        cat_w(env, L";");
        cat_w(env, g_exedir);
        cat_w(env, L"\\bin;");
        tl = len_w(env);
        GetEnvironmentVariableW(L"PATH", env + tl, 4000 - tl);
        SetEnvironmentVariableW(L"PATH", env);
    }

    /* build child command line: "real" + original args */
    WCHAR cmd[8192];
    LPWSTR orig = GetCommandLineW();
    /* skip argv0 (quoted or not) */
    LPWSTR p = orig;
    if (*p == L'"') {
        p++;
        while (*p && *p != L'"') p++;
        if (*p) p++;
    } else {
        while (*p && *p != L' ') p++;
    }
    cmd[0] = L'"';
    cmd[1] = 0;
    cat_w(cmd, real);
    cat_w(cmd, L"\"");
    cat_w(cmd, p);

    CreateThread(NULL, 0, watchthread, NULL, 0, NULL);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    if (!CreateProcessW(real, cmd, NULL, NULL, TRUE, 0, NULL, g_exedir, &si, &pi)) {
        DWORD e = GetLastError();
        plog("spawn-fail", e);
        MessageBoxW(NULL, L"Failed to start rex-core.exe", L"Rex", MB_ICONERROR);
        return 1;
    }
    plog("spawn-ok", pi.dwProcessId);
    WaitForInputIdle(pi.hProcess, 3000);
    /* keep repairing for a while even if child exits fast, then follow exit */
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    ExitProcess((UINT)code);
    return code;
}
